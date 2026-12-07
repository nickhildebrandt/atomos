// SPDX-License-Identifier: Apache-2.0

//! The databases an app or a container uses against the machine's PostgreSQL
//! (Q-214, Q-257, Q-262): each one the `postgres` block declares, and the
//! role it reaches it as -- the account it runs as, or a container's own --
//! none of the server's own. And each client over a network (Q-264): the
//! databases it uses declared, a role no account of the machine's has, from
//! inward networks whose range the image says, on a machine with a CA to
//! vouch for the server.

use super::Anchor;
use crate::accounts;
use crate::error::{ConfigError, Contradiction};
use crate::schema::UsedDatabase;
use crate::schema::containers::Container;
use crate::schema::{Config, at as location};

/// Every check about the apps' databases, and the databases the operator's
/// tests ask.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    // A query names its database, which the test's own check makes sure of.
    let queries = config.tests.iter().filter_map(|test| {
        test.postgres.as_ref()?;
        Some((test, test.database.as_ref()?))
    });
    for (test, database) in queries {
        let declared = database.value == "postgres"
            || config.postgres.as_ref().is_some_and(|postgres| {
                postgres
                    .value
                    .databases
                    .iter()
                    .any(|declared| declared.name.value == database.value)
            });
        if declared && config.postgres.is_some() {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: if config.postgres.is_none() {
                format!(
                    "the test {:?} asks PostgreSQL, and the machine runs none",
                    test.name.value
                )
            } else {
                format!(
                    "the test {:?} asks a database called {:?}, which is not declared",
                    test.name.value, database.value
                )
            },
            primary: Anchor {
                location: location(database),
                field: "tests.database".to_owned(),
                note: format!("names {:?}", database.value),
            },
            related: Vec::new(),
            remedy: "name a database `postgres.databases` declares, or postgres, the server's own"
                .to_owned(),
        }
        .at());
    }
    for app in &config.apps {
        for used in &app.databases {
            declared(path, config, &app.name.value, used, "apps.databases.name")?;
        }
        if !app.databases.is_empty() {
            its_role_is_its_own(path, config, app)?;
        }
    }
    for container in &config.containers {
        for used in &container.databases {
            declared(
                path,
                config,
                &container.name.value,
                used,
                "containers.databases.name",
            )?;
        }
        if !container.databases.is_empty() {
            a_container_s_role_is_its_own(path, config, container)?;
        }
    }
    clients(path, config)
}

/// Each client over a network (Q-264): what it uses declared, its role its
/// own, its networks inward ones with a range, and a CA to vouch for the
/// server it connects to.
fn clients(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(postgres) = &config.postgres else {
        return Ok(());
    };
    for client in &postgres.value.clients {
        for used in &client.databases {
            declared(
                path,
                config,
                &client.name.value,
                used,
                "postgres.clients.databases.name",
            )?;
        }
        a_client_s_role_is_nobody_else_s(path, config, client)?;
        for wanted in &client.reachable_from {
            from_an_inward_network_with_a_range(path, config, &client.name.value, wanted)?;
        }
    }
    let Some(first) = postgres.value.clients.first() else {
        return Ok(());
    };
    if crate::schema::postgres::served_names(config).is_some() {
        return Ok(());
    }
    let (problem, remedy) = if config.domain.is_none() {
        (
            "the server is reached over a network, and the machine has no domain for the \
             internal CA to vouch for it under",
            "write `domain:`: a client checks the server's certificate, which the internal CA \
             issues for names under it",
        )
    } else {
        (
            "the server is reached over a network, and the machine has no vault it opens at \
             boot to issue its certificate from",
            "give the machine a vault opened at boot, with the internal CA in it (`atomos vault \
             ca`): its keyring issues the server's certificate at every start",
        )
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: problem.to_owned(),
        primary: Anchor {
            location: location(&first.name),
            field: "postgres.clients.name".to_owned(),
            note: "connects with a certificate, and checks the server's".to_owned(),
        },
        related: config
            .vault
            .iter()
            .map(|vault| Anchor {
                location: location(&vault.value.unlock),
                field: "vault.unlock".to_owned(),
                note: "opened by hand, after the boot".to_owned(),
            })
            .collect(),
        remedy: remedy.to_owned(),
    }
    .at())
}

/// A client connects as the role of its name, and an account of the machine
/// reaches the server through its socket as the role of its own name, by
/// `peer`: so no account the machine has may be called as a client is --
/// one the configuration declares, one Debian makes, an app's or a
/// container's.
fn a_client_s_role_is_nobody_else_s(
    path: &str,
    config: &Config,
    client: &crate::schema::postgres::DatabaseClient,
) -> Result<(), ConfigError> {
    let name = &client.name.value;
    let taken = config
        .users
        .iter()
        .find(|user| user.name.value == *name)
        .map(|user| (&user.name, "users.name", "an account of that name"))
        .or_else(|| {
            config
                .apps
                .iter()
                .find(|app| app.account() == name)
                .map(|app| {
                    (
                        app.user.as_ref().unwrap_or(&app.name),
                        if app.user.is_some() {
                            "apps.user"
                        } else {
                            "apps.name"
                        },
                        "an app runs as an account of that name",
                    )
                })
        })
        .or_else(|| {
            config
                .containers
                .iter()
                .find(|container| container.name.value == *name)
                .map(|container| {
                    (
                        &container.name,
                        "containers.name",
                        "a container is given an account of that name",
                    )
                })
        });
    if taken.is_none() && accounts::maker(accounts::Kind::User, name).is_none() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the client {name:?} connects as the role {name:?}, which an account of the machine \
             reaches through the server's socket as its own"
        ),
        primary: Anchor {
            location: location(&client.name),
            field: "postgres.clients.name".to_owned(),
            note: "the role it connects as".to_owned(),
        },
        related: taken
            .map(|(written, field, note)| Anchor {
                location: location(written),
                field: field.to_owned(),
                note: note.to_owned(),
            })
            .into_iter()
            .collect(),
        remedy: "name the client for who connects, a name no account of the machine has: \
                 whatever runs as that account would be the client"
            .to_owned(),
    }
    .at())
}

/// A client's network is one the configuration declares, faces inward, and
/// has a range the image says -- what the server's access file lets the
/// client in from: an address given by DHCP or a PPPoE session is not known
/// when the image is built.
fn from_an_inward_network_with_a_range(
    path: &str,
    config: &Config,
    client: &str,
    wanted: &serde_saphyr::Spanned<String>,
) -> Result<(), ConfigError> {
    let field = "postgres.clients.reachable_from";
    let Some(network) = config
        .networks
        .iter()
        .find(|network| network.name.value == wanted.value)
    else {
        let known: Vec<&str> = config
            .networks
            .iter()
            .map(|network| network.name.value.as_str())
            .collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the client {client:?} connects from a network called {:?}, which is not declared",
                wanted.value
            ),
            primary: Anchor {
                location: location(wanted),
                field: field.to_owned(),
                note: format!("names {:?}", wanted.value),
            },
            related: Vec::new(),
            remedy: if known.is_empty() {
                "no networks are declared at all; add one under `networks`".to_owned()
            } else {
                format!("the declared networks are: {}", known.join(", "))
            },
        }
        .at());
    };
    let (problem, related, remedy) = if let Some(public) = network.marked_public() {
        (
            format!(
                "the client {client:?} connects from {:?}, which is the network the public \
                 address comes from",
                wanted.value
            ),
            Anchor {
                location: location(public),
                field: "networks.public".to_owned(),
                note: "this network faces outward".to_owned(),
            },
            "connect it over an inward network -- a WireGuard access, where it is elsewhere: \
             the database is never one the internet reaches",
        )
    } else if crate::schema::networks::subnet(&network.address.value).is_none() {
        (
            format!(
                "the client {client:?} connects from {:?}, whose range is not known when the \
                 image is built",
                wanted.value
            ),
            Anchor {
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: format!("{}, given as the machine joins", network.address.value),
            },
            "give the machine a fixed address on it, or connect the client over a network that \
             has one: the server lets a client in by the range of its network",
        )
    } else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            location: location(wanted),
            field: field.to_owned(),
            note: format!("names {:?}", wanted.value),
        },
        related: vec![related],
        remedy: remedy.to_owned(),
    }
    .at())
}

/// A database something uses is one the `postgres` block declares.
fn declared(
    path: &str,
    config: &Config,
    using: &str,
    used: &UsedDatabase,
    field: &str,
) -> Result<(), ConfigError> {
    let (problem, remedy) = match &config.postgres {
        Some(postgres)
            if postgres
                .value
                .databases
                .iter()
                .any(|database| database.name.value == used.name.value) =>
        {
            return Ok(());
        }
        None => (
            format!(
                "{using:?} uses the database {:?}, and the machine runs no PostgreSQL",
                used.name.value
            ),
            "declare it under `postgres.databases`".to_owned(),
        ),
        Some(postgres) => (
            format!(
                "{using:?} uses a database called {:?}, which is not declared",
                used.name.value
            ),
            format!(
                "the declared databases are: {}",
                postgres
                    .value
                    .databases
                    .iter()
                    .map(|database| database.name.value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            location: location(&used.name),
            field: field.to_owned(),
            note: format!("names {:?}", used.name.value),
        },
        related: Vec::new(),
        remedy,
    }
    .at())
}

/// A container reaches the server as the role of its name: the account the
/// machine is given for the id it runs as (Q-262). So its name is not the
/// server's superuser -- no database's owner can be it, as an owner's name
/// has an underscore and a container's cannot -- and no account the machine
/// has already: one the configuration declares, or one Debian makes.
fn a_container_s_role_is_its_own(
    path: &str,
    config: &Config,
    container: &Container,
) -> Result<(), ConfigError> {
    let name = &container.name.value;
    let declared = config.users.iter().find(|user| user.name.value == *name);
    let problem = if name == "postgres" {
        format!("{name:?} would reach PostgreSQL as the role {name:?}, which is the server's own")
    } else if declared.is_some() || accounts::maker(accounts::Kind::User, name).is_some() {
        format!(
            "{name:?} uses a database, and is given the account {name:?} for it, which the \
             machine has already"
        )
    } else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            location: location(&container.name),
            field: "containers.name".to_owned(),
            note: "the role and the account it is given".to_owned(),
        },
        related: declared
            .map(|user| Anchor {
                location: location(&user.name),
                field: "users.name".to_owned(),
                note: "an account of that name".to_owned(),
            })
            .into_iter()
            .collect(),
        remedy: "rename the container: it reaches the server as the role of its name, and the \
                 machine gives the id it runs as an account of that name"
            .to_owned(),
    }
    .at())
}

/// The role an app reaches the server as is the account it runs as -- one
/// of its own, which the server's `peer` check can name: declared, or the
/// one systemd makes up under the app's name, which `libnss-systemd` names
/// while the app runs (Q-232) -- and no role of the server's own: not its
/// superuser, and no database's owner, which logs in as nobody.
fn its_role_is_its_own(
    path: &str,
    config: &Config,
    app: &crate::schema::App,
) -> Result<(), ConfigError> {
    // An account systemd makes up is the app's own only where the machine has
    // none of that name already: systemd runs the service as one that is
    // there, and so as somebody else.
    let name = &app.name.value;
    let declared = config.users.iter().find(|user| user.name.value == *name);
    if app.user.is_none()
        && (declared.is_some() || accounts::maker(accounts::Kind::User, name).is_some())
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{name:?} uses a database, and runs as an account systemd makes up for it under \
                 its name -- which the machine has already"
            ),
            primary: Anchor {
                location: location(&app.name),
                field: "apps.name".to_owned(),
                note: "the account and the role it is given".to_owned(),
            },
            related: declared
                .map(|user| Anchor {
                    location: location(&user.name),
                    field: "users.name".to_owned(),
                    note: "an account of that name".to_owned(),
                })
                .into_iter()
                .collect(),
            remedy: "rename the app, or name the account it runs as in `user`: systemd runs a \
                     service as an account the machine has rather than make one up"
                .to_owned(),
        }
        .at());
    }
    let account = app.account();
    let owner = config.postgres.as_ref().and_then(|postgres| {
        postgres
            .value
            .databases
            .iter()
            .find(|database| database.owner() == account)
    });
    if account != "postgres" && owner.is_none() {
        return Ok(());
    }
    let written = app.user.as_ref().unwrap_or(&app.name);
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} would reach PostgreSQL as the role {account:?}, which is the server's own",
            app.name.value
        ),
        primary: Anchor {
            location: location(written),
            field: if app.user.is_some() {
                "apps.user".to_owned()
            } else {
                "apps.name".to_owned()
            },
            note: format!("runs as {account:?}"),
        },
        related: Vec::new(),
        remedy: "an app reaches the server as the account it runs as: give it an account of \
                 its own, not postgres and not a database's owner"
            .to_owned(),
    }
    .at())
}
