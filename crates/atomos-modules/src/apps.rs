// SPDX-License-Identifier: Apache-2.0

//! `services` — what the operator asked to run.
//!
//! [§5b]'s small face, sitting on the large one. The block says four or five
//! things; this turns them into a unit through
//! [`crate::systemd`], which is where everything the operator did not
//! have to think about is decided.
//!
//! What the translation actually does is the interesting part, because it is
//! the whole of §5b in twenty lines: one `isolated: true` becomes a network
//! namespace of its own *and* no state directory *and* no port, and none of
//! those three appears in the configuration.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_config::schema::{at, postgres};
use atomos_modulekit::{Build, Error, Generated, Module, Need, Place, Step};

use crate::systemd::{self, Capability, Directories, Network, Service};

/// The name the configuration and the build log use.
pub const ID: &str = "apps";

/// Where a site listens: the loopback, which no network reaches and Caddy
/// proxies to (Q-161, Q-208).
const LOOPBACK: &str = "127.0.0.1";

/// The module.
#[derive(Debug)]
pub struct Apps;

/// What every service is started by.
const TARGET: &str = "multi-user.target";

impl Module for Apps {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The unit module has to be registered, or "this service is written
        // through it" is only a comment. That the program a unit runs is there
        // needs nothing said here: a step that runs a program comes before
        // every step that writes files (Q-106).
        &[systemd::ID]
    }

    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error> {
        let mut out = Vec::new();
        for service in &config.apps {
            // An app atomos builds is built before its unit is written.
            out.extend(build_step(service, generated)?);
            out.push({
                // Everything that decides the unit, and nothing else. The
                // description is in the unit, so it is an input; where a
                // reachable service may be reached from is not, because the
                // firewall opens the port and the unit says nothing about it.
                let name = &service.name.value;
                // The unit, its link, and a look at where a package would have
                // put a unit of the same name.
                let mut step = Step::new(ID, format!("Install service unit: {name}"))
                    .reads(Place::path(format!("{}/{name}.service", systemd::PACKAGED)))
                    .writes(Place::path(format!(
                        "{}/{name}.service",
                        systemd::DIRECTORY
                    )))
                    .writes(Place::path(format!(
                        "{}/{TARGET}.wants/{name}.service",
                        systemd::DIRECTORY
                    )))
                    .declared("apps", at(&service.name))
                    .with("name", &service.name.value)
                    .with("description", &service.description.value)
                    // One word a line: no word has a line break in it.
                    .with("command", service.argv().join("\n"))
                    .with("isolated", service.isolated.value.to_string())
                    .with("state", service.has_state().to_string());
                // Kept on a subvolume: the unit waits for it to be mounted
                // where the state directory is (Q-093).
                if service.subvolume.is_some() {
                    step = step.with("kept_on", service.state_path());
                }
                // Who it runs as, where it was said. Absent is systemd's own
                // invented user, which is a different unit and therefore a
                // different step.
                if let Some(user) = &service.user {
                    step = step.with("user", &user.value);
                }
                // A runtime that compiles while it runs, by its name; the unit
                // module decides what that costs (§15.6, Q-092).
                if let Some(runtime) = &service.runtime {
                    step = step.with("runtime", runtime.value.word());
                }
                // Whether it listens below 1024, which only a service granted
                // the right to may do -- and which it then demonstrably needs
                // (§12).
                if service.port.as_ref().is_some_and(|port| port.value < 1024) {
                    step = step.with("privileged_port", "true");
                }
                // Where it listens, handed to it as most web frameworks read
                // it (Q-208): the port, and for a site the loopback, where
                // Caddy alone reaches it.
                if let Some(port) = &service.port {
                    step = step.with("port", port.value.to_string());
                    if service.site() {
                        step = step.with("host", LOOPBACK);
                    }
                }
                // The databases it uses, which it is told where to find
                // (Q-214) and waits for.
                if !service.databases.is_empty() {
                    let names: Vec<&str> = service
                        .databases
                        .iter()
                        .map(|used| used.name.value.as_str())
                        .collect();
                    step = step.with("databases", names.join("\n"));
                }
                step
            });
        }
        Ok(out)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.contains_key("build") {
            built(step, build)
        } else {
            installed(step, build)
        }
    }
}

/// Write an app's unit, as the step says it.
fn installed(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let rootfs = &mut *build.image;

    let missing = |what: &str| Error::Unsupported {
        module: ID,
        problem: format!("a step with no {what} in it, which the planner does not produce"),
    };
    let name = step.inputs.get("name").ok_or_else(|| missing("name"))?;
    let command = step
        .inputs
        .get("command")
        .ok_or_else(|| missing("command"))?;
    let description = step
        .inputs
        .get("description")
        .ok_or_else(|| missing("description"))?;
    let isolated = step
        .inputs
        .get("isolated")
        .is_some_and(|value| value == "true");
    let state = step
        .inputs
        .get("state")
        .is_some_and(|value| value == "true");
    let privileged_port = step
        .inputs
        .get("privileged_port")
        .is_some_and(|value| value == "true");
    let kept_on: Vec<String> = step.inputs.get("kept_on").cloned().into_iter().collect();
    let databases: Vec<&str> = step
        .inputs
        .get("databases")
        .map(|names| names.lines().collect())
        .unwrap_or_default();
    let account = step.inputs.get("user").unwrap_or(name);
    let mut environment: std::collections::BTreeMap<String, String> =
        [("PORT", "port"), ("HOST", "host")]
            .into_iter()
            .filter_map(|(variable, input)| {
                step.inputs
                    .get(input)
                    .map(|value| (variable.to_owned(), value.clone()))
            })
            .collect();
    environment.extend(postgres::told(account, &databases));

    // A unit a package installed under this name: one written to
    // /etc/systemd/system would take its place, and what the package
    // meant to start would quietly stop being started. The check step
    // refuses the names atomos's own modules use; this catches what the
    // packages installed so far brought, with the step that asked for the
    // service named -- and the build's last look at the image, everything
    // a package installed after it.
    let packaged = format!("{}/{name}.service", systemd::PACKAGED);
    if rootfs.exists(&packaged) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a package installed {packaged}, and a service called {name:?} would replace \
                     it in /etc/systemd/system. Give the service a name of its own"
            ),
        });
    }

    let argv: Vec<&str> = command.lines().collect();
    // Named means a service user declared under `users`; absent means
    // systemd invents one for the life of the service -- under the app's
    // name where it uses a database, which is the role it reaches the
    // server as, found by name by libnss-systemd while it runs (Q-232).
    // The check step has already refused a name that is not a service
    // user, and an app's name an account has already (§12b).
    let user = match step.inputs.get("user") {
        Some(named) => systemd::User::Fixed(named.clone()),
        None if !databases.is_empty() => systemd::User::DynamicNamed(name.clone()),
        None => systemd::User::Dynamic,
    };

    let runtime = runtime_of(step)?;

    let service = Service {
        // One switch, three consequences, none of them in the
        // configuration: no network, nothing kept, and — because an
        // isolated service is not reached — nothing to restart it for
        // beyond its own failure.
        // Isolated, it reaches no network -- and still the database's
        // socket, which is the machine's own, where it uses one.
        network: match (isolated, databases.is_empty()) {
            (true, true) => Network::None,
            (true, false) => Network::Unix,
            (false, _) => Network::Internet,
        },
        after: if databases.is_empty() {
            Vec::new()
        } else {
            vec![format!("{}.service", postgres::DECLARING)]
        },
        wants: if databases.is_empty() {
            Vec::new()
        } else {
            vec![format!("{}.service", postgres::DECLARING)]
        },
        directories: Directories {
            state: if state {
                vec![name.clone()]
            } else {
                Vec::new()
            },
            ..Directories::default()
        },
        mounts: kept_on,
        environment,
        user,
        capabilities: if privileged_port {
            vec![Capability::BindPrivilegedPort]
        } else {
            Vec::new()
        },
        ..Service::new(name.clone(), description.clone()).running(&argv)
    }
    .wanted_by(TARGET);
    let service = match runtime {
        Some(runtime) => service.excepted(systemd::Exception::JustInTime(runtime)),
        None => service,
    };

    systemd::install(rootfs, &service)
}

/// The step that builds a web app (Q-253): its source, read with what is in
/// it, built on the runtime's release the build is pinned to -- whose pin is
/// in the step, so that another release is another step -- and its artifact
/// and its runtime placed in the image. Planned without a pin only where
/// nothing was produced, which nobody builds from.
fn build_step(
    app: &atomos_config::schema::App,
    generated: &Generated,
) -> Result<Option<Step>, Error> {
    let (Some(source), Some(runtime), Some(command), Some(artifact)) =
        (&app.source, &app.runtime, &app.build, &app.artifact)
    else {
        return Ok(None);
    };
    let name = &app.name.value;
    let word = runtime.value.word();
    let mut step = Step::new(ID, format!("Build app: {name} on {word}"))
        .writes(Place::under(app.artifact_path()))
        .writes(Place::path(format!(
            "{}/{word}",
            atomos_config::schema::RUNTIMES
        )))
        .declared("apps.build", at(command))
        .with("name", name)
        .with("build", &command.value)
        .with("artifact", &artifact.value)
        .with("runtime", word)
        .with("source", &source.value.path.value)
        .reading(Need::tree(&source.value.path.value, false));
    match generated.pinned(word) {
        Some(pin) => {
            step = step
                .with("version", &pin.version)
                .with("digest", &pin.digest);
        }
        None if !generated.produced() => {}
        None => {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "{name} is built on {word}, and the build is pinned to no release of it"
                ),
            });
        }
    }
    Ok(Some(step))
}

/// What of an app's source is never handed to its build: the project's
/// secrets, which sit beside the configuration where the source is its
/// folder -- the vault, the keys -- and its lock file, as the engine names
/// it. Dot files are read by no build at all: `.git`, `.env` and the like.
const NEVER_BUILT: [&str; 3] = [
    "atomos.project.vault",
    "atomos.project.keys",
    "atomos.project.lock",
];

/// Build a web app, and place its artifact and its runtime in the image.
fn built(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    use atomos_modulekit::rootfs::{Content, Entry, Owner};

    let missing = |what: &str| Error::Unsupported {
        module: ID,
        problem: format!("a step with no {what} in it, which the planner does not produce"),
    };
    let input = |name: &str| step.inputs.get(name).ok_or_else(|| missing(name));
    let (name, command, artifact) = (input("name")?, input("build")?, input("artifact")?);
    let (runtime, source) = (input("runtime")?, input("source")?);
    let pin = atomos_modulekit::material::Pinned {
        version: input("version")?.clone(),
        digest: input("digest")?.clone(),
    };
    let failed = |why: String| Error::Unsupported {
        module: ID,
        problem: format!("building {name}: {why}"),
    };
    let files: Vec<_> = build
        .sources
        .walk(source, false)
        .map_err(|error| failed(error.to_string()))?
        .into_iter()
        .filter(|(path, _)| {
            let top = path.split('/').next().unwrap_or(path);
            !NEVER_BUILT.contains(&top)
        })
        .collect();
    let left = build
        .builds
        .built(&atomos_modulekit::builds::Request {
            runtime: (runtime, &pin),
            source: &files,
            command,
            artifact,
        })
        .map_err(failed)?;
    let program = build.builds.runtime(runtime, &pin).map_err(failed)?;
    let image = &mut *build.image;
    let placed = |error: atomos_modulekit::rootfs::PathError| failed(error.to_string());
    let root = format!("{}/{name}", atomos_config::schema::APPS);
    image.directory(&root, 0o755, Owner::ROOT).map_err(placed)?;
    for (path, entry) in left {
        let at = format!("{root}/{path}");
        // Root's, as atomos sets it: what the build left executable runs,
        // and nothing of it is anybody's to change.
        let entry = match entry.content {
            Content::Directory => Entry::directory(0o755),
            Content::File(contents) => {
                let mode = if entry.mode & 0o111 == 0 {
                    0o644
                } else {
                    0o755
                };
                Entry::file(contents, mode)
            }
            Content::Symlink(target) => {
                image.link(&at, &target).map_err(placed)?;
                continue;
            }
            Content::HardLink(_) => {
                return Err(failed(format!(
                    "{artifact}/{path} is a hard link, which an artifact does not carry"
                )));
            }
        };
        image
            .put(&at, entry.owned_by(Owner::ROOT))
            .map_err(placed)?;
    }
    image
        .put(
            &format!("{}/{runtime}", atomos_config::schema::RUNTIMES),
            Entry::file(program, 0o755).owned_by(Owner::ROOT),
        )
        .map_err(placed)
}

/// The runtime a step names, when it names one that compiles while it runs.
fn runtime_of(step: &Step) -> Result<Option<systemd::Runtime>, Error> {
    Ok(match step.inputs.get("runtime").map(String::as_str) {
        None => None,
        Some("java") => Some(systemd::Runtime::Java),
        Some("node") => Some(systemd::Runtime::Node),
        Some("bun") => Some(systemd::Runtime::Bun),
        Some("dotnet") => Some(systemd::Runtime::Dotnet),
        Some(other) => {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step with the runtime {other:?}, which the schema does not produce"
                ),
            });
        }
    })
}
