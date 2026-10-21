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
use atomos_config::schema::at;
use atomos_modulekit::{Build, Error, Generated, Module, Place, Step};

use crate::systemd::{self, Capability, Directories, Network, Restart, Service};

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

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        Ok(config
            .apps
            .iter()
            .map(|service| {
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
                    .with("command", service.command.value.trim())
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
            })
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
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
        environment.extend(told_of(&databases, account));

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

        let argv: Vec<&str> = command.split_ascii_whitespace().collect();
        // Named means a service user declared under `users`; absent means
        // systemd invents one for the life of the service. The check step has
        // already refused a name that is not a service user (§12b).
        let user = match step.inputs.get("user") {
            Some(named) => systemd::User::Fixed(named.clone()),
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
                vec![DECLARED.to_owned()]
            },
            wants: if databases.is_empty() {
                Vec::new()
            } else {
                vec![DECLARED.to_owned()]
            },
            directories: Directories {
                state: if state {
                    vec![name.clone()]
                } else {
                    Vec::new()
                },
                ..Directories::default()
            },
            restart: Restart::OnFailure,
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
}

/// The runtime a step names, when it names one that compiles while it runs.
fn runtime_of(step: &Step) -> Result<Option<systemd::Runtime>, Error> {
    Ok(match step.inputs.get("runtime").map(String::as_str) {
        None => None,
        Some("java") => Some(systemd::Runtime::Java),
        Some("node") => Some(systemd::Runtime::Node),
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

/// What declares the databases and the apps' roles, which an app that uses
/// one waits for.
const DECLARED: &str = "atomos-postgresql-databases.service";

/// What an app that uses databases is told of them (Q-214): for one, the
/// URL libpq and the drivers that follow it read -- over the server's
/// socket, as the role of the account it runs as -- and libpq's own
/// variables; for several, a URL for each, `DATABASE_URL_<NAME>`, and no
/// plain one, so that no app takes one for all of them.
fn told_of(databases: &[&str], account: &str) -> Vec<(String, String)> {
    use atomos_config::schema::postgres::SOCKET;
    let url = |database: &str| format!("postgresql://{account}@localhost/{database}?host={SOCKET}");
    let mut told = match databases {
        [] => return Vec::new(),
        [only] => vec![
            ("DATABASE_URL".to_owned(), url(only)),
            ("PGDATABASE".to_owned(), (*only).to_owned()),
        ],
        several => several
            .iter()
            .map(|database| {
                (
                    format!("DATABASE_URL_{}", database.to_ascii_uppercase()),
                    url(database),
                )
            })
            .collect(),
    };
    told.push(("PGHOST".to_owned(), SOCKET.to_owned()));
    told.push(("PGUSER".to_owned(), account.to_owned()));
    told
}
