// SPDX-License-Identifier: Apache-2.0

//! The databases the operator's tests ask, and each client of the machine's
//! PostgreSQL over a network (Q-264): the databases it uses declared, a role
//! no account of the machine's has, from inward networks whose range the
//! image says, on a machine with a CA to vouch for the server.

use super::Anchor;
use crate::accounts;
use crate::error::{ConfigError, Contradiction};
use crate::schema::postgres::UsedDatabase;
use crate::schema::{Config, at as location};

/// Every check about the clients' databases, and the databases the
/// operator's tests ask.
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
                "postgres.clients.databases.database",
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
/// one the configuration declares, or one Debian makes.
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
        .map(|user| (&user.name, "users.name", "an account of that name"));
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
    let (problem, related, remedy) = if let Some(public) = network.marked_exposed() {
        (
            format!(
                "the client {client:?} connects from {:?}, which is a network the internet \
                 reaches into",
                wanted.value
            ),
            Anchor {
                location: location(public),
                field: "networks.internet".to_owned(),
                note: "exposed: the internet reaches in here".to_owned(),
            },
            "connect it over an inward network -- a WireGuard access, where it is elsewhere: \
             the database is never one the internet reaches",
        )
    } else if network.inward_subnet().is_none() {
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
            "write the network's `range`, give the machine a fixed address on it, or connect \
             the client over a network that has one: the server lets a client in by the range \
             of its network",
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
                .any(|database| database.name.value == used.database.value) =>
        {
            return Ok(());
        }
        None => (
            format!(
                "{using:?} uses the database {:?}, and the machine runs no PostgreSQL",
                used.database.value
            ),
            "declare it under `postgres.databases`".to_owned(),
        ),
        Some(postgres) => (
            format!(
                "{using:?} uses a database called {:?}, which is not declared",
                used.database.value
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
            location: location(&used.database),
            field: field.to_owned(),
            note: format!("names {:?}", used.database.value),
        },
        related: Vec::new(),
        remedy,
    }
    .at())
}
