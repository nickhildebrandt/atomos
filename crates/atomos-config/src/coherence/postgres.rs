// SPDX-License-Identifier: Apache-2.0

//! The databases an app uses against the machine's PostgreSQL (Q-214,
//! Q-257): each one the `postgres` block declares, and the role the app
//! reaches it as -- the account it runs as -- none of the server's own.

use super::Anchor;
use crate::error::{ConfigError, Contradiction};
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
            let declared = config.postgres.as_ref().is_some_and(|postgres| {
                postgres
                    .value
                    .databases
                    .iter()
                    .any(|database| database.name.value == used.name.value)
            });
            if declared {
                continue;
            }
            let (problem, remedy) = match &config.postgres {
                None => (
                    format!(
                        "{:?} uses the database {:?}, and the machine runs no PostgreSQL",
                        app.name.value, used.name.value
                    ),
                    "declare it under `postgres.databases`".to_owned(),
                ),
                Some(postgres) => (
                    format!(
                        "{:?} uses a database called {:?}, which is not declared",
                        app.name.value, used.name.value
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
            return Err(Contradiction {
                path: path.to_owned(),
                problem,
                primary: Anchor {
                    location: location(&used.name),
                    field: "apps.databases.name".to_owned(),
                    note: format!("names {:?}", used.name.value),
                },
                related: Vec::new(),
                remedy,
            }
            .at());
        }
        if !app.databases.is_empty() {
            its_role_is_its_own(path, config, app)?;
        }
    }
    Ok(())
}

/// The role an app reaches the server as is the account it runs as -- one
/// of its own, declared, which the server's `peer` check can name -- and no
/// role of the server's own: not its superuser, and no database's owner,
/// which logs in as nobody.
fn its_role_is_its_own(
    path: &str,
    config: &Config,
    app: &crate::schema::App,
) -> Result<(), ConfigError> {
    if app.user.is_none() {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} uses a database, and runs as an account systemd makes up for it, which \
                 the server cannot name",
                app.name.value
            ),
            primary: Anchor {
                location: location(&app.name),
                field: "apps.user".to_owned(),
                note: "no user".to_owned(),
            },
            related: Vec::new(),
            remedy: "give it a service account of its own -- `users` with `service: true`, \
                     named in `user` -- which it reaches PostgreSQL as, by peer: an account \
                     systemd makes up has a name inside its unit alone"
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
