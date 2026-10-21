// SPDX-License-Identifier: Apache-2.0

//! The machine's PostgreSQL (Q-141, Q-257): Debian's server, its databases
//! declared here, each owned by a role of its own that logs in as nobody
//! (Q-216). Reached through its socket alone: the server listens on no port
//! (master prompt §20). Its data is kept on the first pool, in a subvolume of
//! atomos's; a machine with no pool keeps it in memory, and the build says so
//! (Q-172).

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// The subvolume the data is kept in, on the first pool.
pub const SUBVOLUME: &str = "atomos-postgresql";

/// Where it is mounted: the home Debian gives the account `postgres`, under
/// which every major keeps its cluster.
pub const DIRECTORY: &str = "/var/lib/postgresql";

/// Where the server's socket is, which every client on the machine reaches it
/// through.
pub const SOCKET: &str = "/run/postgresql";

/// The databases PostgreSQL makes itself, which no declared one may be.
const ITS_OWN: [&str; 3] = ["postgres", "template0", "template1"];

/// The block.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Postgres {
    /// The databases, each made on the first boot that lacks it and never
    /// dropped.
    pub databases: Vec<Database>,
}

/// One database.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    /// Its name: letters, digits and underscores, a letter first.
    pub name: Spanned<String>,
}

impl Database {
    /// The role that owns it, and logs in as nobody: what every app that
    /// writes it works as (Q-216).
    #[must_use]
    pub fn owner(&self) -> String {
        format!("{}_owner", self.name.value)
    }
}

/// Check the block: a database at least, each named once and as PostgreSQL
/// takes a name without quoting it.
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, block: &Spanned<Postgres>) -> Result<(), ConfigError> {
    let postgres = &block.value;
    if postgres.databases.is_empty() {
        return Err(invalid(
            path,
            at(block),
            "postgres.databases",
            "a server with no database to serve",
            "a database at least",
            "databases: []".to_owned(),
            "name the databases the machine keeps, or take the block out",
        ));
    }
    let names: Vec<Spanned<String>> = postgres
        .databases
        .iter()
        .map(|database| database.name.clone())
        .collect();
    super::once(path, &names, "postgres.databases.name", "database")?;
    for name in &names {
        let value = &name.value;
        // The owner's name is the database's and `_owner`, which PostgreSQL
        // takes at 63 bytes too.
        let fine = (1..=57).contains(&value.len())
            && value.starts_with(|first: char| first.is_ascii_lowercase())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if !fine {
            return Err(invalid(
                path,
                at(name),
                "postgres.databases.name",
                "not a name PostgreSQL takes as it is written",
                "1 to 57 characters of a-z, 0-9 and _, a letter first",
                format!("{value:?}"),
                "a name a client writes without quotes, and whose owner's, with _owner, \
                 still fits",
            ));
        }
        if ITS_OWN.contains(&value.as_str()) {
            return Err(invalid(
                path,
                at(name),
                "postgres.databases.name",
                "a database PostgreSQL makes itself",
                "a name other than postgres, template0 and template1",
                format!("{value:?}"),
                "name the database for what it holds",
            ));
        }
    }
    Ok(())
}

/// A refusal of one field.
fn invalid(
    path: &str,
    location: crate::error::Location,
    field: &str,
    problem: &str,
    expected: &str,
    found: String,
    remedy: &str,
) -> ConfigError {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}
