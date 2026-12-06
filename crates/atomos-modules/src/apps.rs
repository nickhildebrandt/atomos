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
                let mut step = Step::new(
                    ID,
                    format!("Install service unit: {name}"),
                    crate::limits::WRITES,
                )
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
        .map_or_default(|names| names.lines().collect());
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
    // What it is built on: a web app's runtime, Rust's toolchain.
    let toolchain = app.preset.as_ref().and_then(|preset| {
        preset
            .value
            .toolchain(app.runtime.as_ref().map(|runtime| runtime.value))
    });
    let (Some(source), Some(word), Some(command), Some(artifact)) =
        (&app.source, toolchain, &app.build, &app.artifact)
    else {
        return Ok(None);
    };
    let name = &app.name.value;
    let mut step = Step::new(
        ID,
        format!("Build app: {name} on {word}"),
        crate::limits::BUILDS,
    )
    .kept_with_its_project()
    .writes(Place::under(app.artifact_path()));
    if ships(word) {
        step = step.writes(Place::under(format!(
            "{}/{word}",
            atomos_config::schema::RUNTIMES
        )));
    }
    let mut step = step
        .declared("apps.build", at(command))
        .with("name", name)
        .with("build", &command.value)
        .with("artifact", &artifact.value)
        .with("runtime", word)
        .with("source", &source.value.path.value)
        .reading(Need::tree(&source.value.path.value, false));
    // Its own test, where the build is tested (Q-253): another step then, as
    // a build that did not run it is not one that did.
    if let Some(test) = app.test.as_ref().filter(|_| generated.tested()) {
        step = step.with("test", &test.value);
        step.summary = format!("Build and test app: {name} on {word}");
    }
    let packages = packages_of(word);
    if !packages.is_empty() {
        step = crate::apt::installing(step, packages.iter().copied());
    }
    // What it is built with is installed in its environment, not the image:
    // named, so the archive says it has each before anything is built.
    step = step.installs(built_with(word).iter().copied());
    // Its own release, where its toolchain file names one (Q-212); the one
    // its toolchain is pinned to otherwise.
    match generated
        .pinned(&format!("{word}:{name}"))
        .or_else(|| generated.pinned(word))
    {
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

/// Whether `path`, in an app's source, is never handed to its build: a
/// vault or a keys directory of atomos's -- `atomos.project.vault`, a single
/// file's `gw.atomos.keys` -- or the project's lock file, at any depth: a
/// project kept inside the app's folder is as much a secret as the one the
/// configuration is of. Dot files are read by no build at all: `.git`,
/// `.env` and the like.
fn never_built(path: &str) -> bool {
    path.split('/').any(|part| {
        // Whatever the case: a folder may be on a filesystem that ignores it.
        let part = part.to_ascii_lowercase();
        part == "atomos.project.lock"
            || (part.contains("atomos")
                && std::path::Path::new(&part)
                    .extension()
                    .is_some_and(|extension| extension == "vault" || extension == "keys"))
    })
}

/// Build a web app, and place its artifact and its runtime in the image.
fn built(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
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
        .filter(|(path, _)| !never_built(path))
        .collect();
    // What the runtime's program needs, in the image it runs in -- and, as
    // apt installed it there, in the environment it builds in.
    let packages: Vec<String> = packages_of(runtime)
        .iter()
        .map(|package| (*package).to_owned())
        .collect();
    crate::apt::install(
        build,
        &crate::apt::Request {
            packages: packages.clone(),
        },
    )?;
    let given = packaged(build.image, &packages).map_err(failed)?;
    // What the toolchain builds with, installed by apt in the environment
    // the build runs in, and in no image.
    let with: Vec<String> = built_with(runtime)
        .iter()
        .map(|package| (*package).to_owned())
        .collect();
    let (sources, sandbox, written, images, builds) = (
        build.sources,
        build.sandbox,
        build.written,
        build.images,
        build.builds,
    );
    let prepare = |environment: &mut atomos_modulekit::Rootfs| {
        crate::apt::install(
            &mut Build {
                image: environment,
                sources,
                sandbox,
                written,
                images,
                builds,
            },
            &crate::apt::Request {
                packages: with.clone(),
            },
        )
        .map_err(|error| atomos_modulekit::said(&error))
    };
    let left = build
        .builds
        .built(&atomos_modulekit::builds::Request {
            runtime: (runtime, &pin),
            source: &files,
            command,
            test: step.inputs.get("test").map(String::as_str),
            artifact,
            given: &given,
            prepare: (!with.is_empty())
                .then_some(&prepare as atomos_modulekit::builds::Prepare<'_>),
        })
        .map_err(failed)?;
    placed_as_root(
        build.image,
        &format!("{}/{name}", atomos_config::schema::APPS),
        left,
    )
    .map_err(failed)?;
    if !ships(runtime) {
        return Ok(());
    }
    let files = build.builds.runtime(runtime, &pin).map_err(failed)?;
    placed_as_root(
        build.image,
        &format!("{}/{runtime}", atomos_config::schema::RUNTIMES),
        files,
    )
    .map_err(failed)
}

/// Whether what an app is built on is in the image as well: a runtime that
/// runs it, and not Rust's toolchain, which leaves a program that runs on
/// its own.
fn ships(toolchain: &str) -> bool {
    toolchain != "rust"
}

/// The Debian packages a toolchain builds with, in the environment and in no
/// image: for Rust's, the C compiler and linker it links with, and
/// `pkg-config`, which crates that link a library ask (Q-212).
fn built_with(toolchain: &str) -> &'static [&'static str] {
    match toolchain {
        "rust" => &["build-essential", "pkg-config"],
        _ => &[],
    }
}

/// The Debian packages a runtime's program needs beside the base image:
/// Node's official build links `libatomic.so.1`, which the base image does
/// not have.
fn packages_of(runtime: &str) -> &'static [&'static str] {
    match runtime {
        "node" => &["libatomic1"],
        _ => &[],
    }
}

/// The files and links `packages` installed in `image`, by their path, as
/// dpkg lists them -- for the environment a build runs in, which is the base
/// image's.
fn packaged(
    image: &atomos_modulekit::Rootfs,
    packages: &[String],
) -> Result<Vec<(String, atomos_modulekit::rootfs::Entry)>, String> {
    use atomos_modulekit::rootfs::Content;

    let mut out = Vec::new();
    for package in packages {
        let listed = [
            format!("/var/lib/dpkg/info/{package}:amd64.list"),
            format!("/var/lib/dpkg/info/{package}.list"),
        ]
        .iter()
        .find_map(|list| image.read(list))
        .ok_or_else(|| format!("{package} is installed with no list of its files"))?;
        let listed = String::from_utf8_lossy(listed);
        for path in listed.lines().filter(|path| path.starts_with('/')) {
            if let Some(entry) = image
                .entry(path)
                .filter(|entry| matches!(entry.content, Content::File(_) | Content::Symlink(_)))
            {
                out.push((path.to_owned(), entry.clone()));
            }
        }
    }
    Ok(out)
}

/// `files`, by path below `root`, placed there root's as atomos sets it:
/// folders `0755`, a file `0755` where it was left executable and `0644`
/// where not -- nothing of what runs is anybody's to change -- and links as
/// they are. A hard link is refused, as an artifact does not carry one.
fn placed_as_root(
    image: &mut atomos_modulekit::Rootfs,
    root: &str,
    files: Vec<(String, atomos_modulekit::rootfs::Entry)>,
) -> Result<(), String> {
    use atomos_modulekit::rootfs::{Content, Entry, Owner};

    let placed = |error: atomos_modulekit::rootfs::PathError| error.to_string();
    image.directory(root, 0o755, Owner::ROOT).map_err(placed)?;
    for (path, entry) in files {
        let at = format!("{root}/{path}");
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
                return Err(format!(
                    "{path} is a hard link, which an artifact does not carry"
                ));
            }
        };
        image
            .put(&at, entry.owned_by(Owner::ROOT))
            .map_err(placed)?;
    }
    Ok(())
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
