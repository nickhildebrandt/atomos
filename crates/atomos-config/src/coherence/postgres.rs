// SPDX-License-Identifier: Apache-2.0

//! The databases an app or a container uses against the machine's PostgreSQL
//! (Q-214, Q-257, Q-262): each one the `postgres` block declares, and the
//! role it reaches it as -- the account it runs as, or a container's own --
//! none of the server's own.

use super::Anchor;
use crate::accounts;
use crate::error::{ConfigError, Contradiction};
use crate::schema::UsedDatabase;
use crate::schema::containers::Container;
use crate::schema::{Config, at as location};

/// Every check about the apps' databases, and the databases the operator's
/// tests ask.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    for test in config.tests.iter().filter(|test| test.postgres.is_some()) {
        let Some(database) = &test.database else {
            continue;
        };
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
    Ok(())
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
