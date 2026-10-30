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
use super::units::{Limit, Memory, Share};
use crate::error::ConfigError;

/// The subvolume the data is kept in, on the first pool.
pub const SUBVOLUME: &str = "atomos-postgresql";

/// Where it is mounted: the home Debian gives the account `postgres`, under
/// which every major keeps its cluster.
pub const DIRECTORY: &str = "/var/lib/postgresql";

/// Where the server's socket is, which every client on the machine reaches it
/// through.
pub const SOCKET: &str = "/run/postgresql";

/// The unit that declares the databases, and the role of each app and
/// container that uses one, which waits for it.
pub const DECLARING: &str = "atomos-postgresql-databases";

/// What an app or a container that uses `databases` as `role` is told of
/// them (Q-214), a variable and its value each: for one, the URL libpq and
/// the drivers that follow it read -- over the server's socket, as the role
/// -- and libpq's own variables; for several, a URL for each,
/// `DATABASE_URL_<NAME>`, and no plain one, so that nothing takes one for all
/// of them.
#[must_use]
pub fn told(role: &str, databases: &[&str]) -> Vec<(String, String)> {
    let url = |database: &str| format!("postgresql://{role}@localhost/{database}?host={SOCKET}");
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
    told.push(("PGUSER".to_owned(), role.to_owned()));
    told
}

/// The databases PostgreSQL makes itself, which no declared one may be.
const ITS_OWN: [&str; 3] = ["postgres", "template0", "template1"];

/// The block.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Postgres {
    /// The databases, each made on the first boot that lacks it and never
    /// dropped.
    pub databases: Vec<Database>,

    /// PostgreSQL's share of the machine's memory, its shared buffers
    /// (Q-258): a size, or a share of what the machine has --
    /// [`MEMORY`] where nothing says, worked out at every start on the
    /// machine it starts on.
    #[serde(default)]
    pub memory: Option<Spanned<Memory>>,

    /// How many may be connected at once (Q-258): [`CONNECTIONS`] where
    /// nothing says.
    #[serde(default)]
    pub connections: Option<Spanned<u32>>,

    /// How long a statement may run before it is stopped (Q-258): no limit
    /// where nothing says, as a migration may run long.
    #[serde(default)]
    pub timeout: Option<Spanned<Limit>>,

    /// How long a statement runs before it is logged, its text with it
    /// (Q-258): none is, where nothing says -- a statement's text may carry
    /// what a person wrote, and the journal keeps it.
    #[serde(default)]
    pub slow: Option<Spanned<Limit>>,
}

/// PostgreSQL's share of the machine's memory where nothing says (Q-258):
/// an eighth, near enough -- a database beside the apps that use it, not a
/// machine of its own (measurement 0055).
pub const MEMORY: Memory = Memory::Share(Share::EIGHTH);

/// How many may be connected at once where nothing says: PostgreSQL's own.
pub const CONNECTIONS: u32 = 100;

/// The most that may be connected at once: each connection is a process.
const MOST_CONNECTIONS: u32 = 10_000;

impl Postgres {
    /// Its share of the machine's memory, as written or the default.
    #[must_use]
    pub fn memory(&self) -> Memory {
        self.memory
            .as_ref()
            .map_or(MEMORY, |memory| memory.value.clone())
    }

    /// How many may be connected at once, as written or the default.
    #[must_use]
    pub fn connections(&self) -> u32 {
        self.connections
            .as_ref()
            .map_or(CONNECTIONS, |connections| connections.value)
    }

    /// How long a statement may run, in milliseconds -- none for no limit.
    #[must_use]
    pub fn timeout(&self) -> Option<u64> {
        within(self.timeout.as_ref())
    }

    /// How long a statement runs before it is logged, in milliseconds --
    /// none where none is.
    #[must_use]
    pub fn slow(&self) -> Option<u64> {
        within(self.slow.as_ref())
    }
}

/// A limit, in milliseconds, where there is one.
fn within(limit: Option<&Spanned<Limit>>) -> Option<u64> {
    match limit.map(|limit| &limit.value) {
        Some(Limit::Within(duration)) => Some(duration.milliseconds()),
        _ => None,
    }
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
    validate_settings(path, postgres)?;
    for name in &names {
        let value = &name.value;
        // The owner's name is the database's and `_owner`, which PostgreSQL
        // takes at 63 bytes too -- and an underscore, which no name has, so
        // that it is never another role's.
        super::units::named(
            path,
            "postgres.databases.name",
            name,
            super::units::NAME - "_owner".len(),
            "is the database's, and with _owner its owner's role's",
        )?;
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

/// The settings written: memory PostgreSQL can work in, and connections that
/// are some and not too many.
fn validate_settings(path: &str, postgres: &Postgres) -> Result<(), ConfigError> {
    if let Some(memory) = &postgres.memory {
        // A buffer of a page or two is no database; a share is one per cent
        // at least, as a share is written.
        let too_little = matches!(&memory.value, Memory::Size(size) if size.bytes() < 16 << 20);
        let too_much = matches!(&memory.value, Memory::Share(share) if share.percent() > 80);
        if too_little || too_much {
            return Err(invalid(
                path,
                at(memory),
                "postgres.memory",
                if too_much {
                    "more of the machine's memory than leaves room for anything else"
                } else {
                    "too little for a database to work in"
                },
                "a size of 16MiB or more, or a share from 1% to 80%",
                format!("{}", memory.value),
                "write how much it may take: 512MiB, 25%",
            ));
        }
    }
    if let Some(connections) = postgres
        .connections
        .as_ref()
        .filter(|connections| !(1..=MOST_CONNECTIONS).contains(&connections.value))
    {
        return Err(invalid(
            path,
            at(connections),
            "postgres.connections",
            "no connection, or more than a machine runs processes for",
            "a count from 1 to 10000",
            connections.value.to_string(),
            "write how many may be connected at once: 100",
        ));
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
