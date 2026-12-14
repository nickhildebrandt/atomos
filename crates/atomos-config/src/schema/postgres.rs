// SPDX-License-Identifier: Apache-2.0

//! The machine's PostgreSQL (Q-141, Q-257): Debian's server, its databases
//! declared here, each owned by a role of its own that logs in as nobody
//! (Q-216). Reached through its socket -- and over a network by the clients
//! declared here alone, each with a certificate and nothing else (Q-264):
//! without one the server listens on no port (master prompt §20). Its data is
//! kept on the first pool, in a subvolume of atomos's; a machine with no pool
//! keeps it in memory, and the build says so (Q-172).

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::units::{Limit, Memory, Share};
use crate::error::Error;

/// The dataset the data is kept in, on the first pool.
pub const DATASET: &str = "atomos-postgresql";

/// Where it is mounted: the home Debian gives the account `postgres`, under
/// which every major keeps its cluster.
pub const DIRECTORY: &str = "/var/lib/postgresql";

/// The account Debian's package makes, which the server runs as -- and whose
/// [`DIRECTORY`] is, as the server's unit names it its state directory,
/// which systemd gives the account as it starts it.
pub const ACCOUNT: &str = "postgres";

/// Where the server's socket is, which every client on the machine reaches it
/// through.
pub const SOCKET: &str = "/run/postgresql";

/// The unit that declares the databases, and the role of each client that
/// uses one.
pub const DECLARING: &str = "atomos-postgresql-databases";

/// The port the server listens on, where a client reaches it over a network
/// (Q-264): PostgreSQL's own.
pub const PORT: u16 = 5432;

/// The names the server's certificate is for, where a client reaches it over
/// a network (Q-264): the machine's under the instance's domain, as its
/// project's resolvers answer it, and its own on each of the clients'
/// networks it runs under a subdomain. None where no client is declared, or
/// the machine has no domain for the internal CA to vouch under, or no vault
/// it opens at boot to issue from.
#[must_use]
pub fn served_names(config: &super::Config) -> Option<Vec<String>> {
    let postgres = &config.postgres.as_ref()?.value;
    let domain = &config.domain.as_ref()?.value;
    if postgres.clients.is_empty()
        || !config
            .vault
            .as_ref()
            .is_some_and(|vault| vault.value.unlock.value.opens_at_boot())
    {
        return None;
    }
    let host = config.hostname_or_default();
    let mut names = vec![format!("{host}.{domain}")];
    for client in &postgres.clients {
        for wanted in &client.reachable_from {
            let Some(subdomain) = config
                .networks
                .iter()
                .find(|network| network.name.value == wanted.value)
                .filter(|network| network.role.value == super::networks::Role::Provider)
                .and_then(|network| network.subdomain.as_ref())
            else {
                continue;
            };
            let name = format!("{host}.{}.{domain}", subdomain.value);
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    Some(names)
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

    /// How many may be connected at once (Q-258), said as a firewall
    /// group's connections are (Q-331): `concurrent`, [`CONNECTIONS`] where
    /// nothing says.
    #[serde(default)]
    pub connections: Option<Spanned<Concurrency>>,

    /// How long a statement may run before it is stopped (Q-258): no limit
    /// where nothing says, as a migration may run long.
    #[serde(default)]
    pub timeout: Option<Spanned<Limit>>,

    /// How long a statement runs before it is logged, its text with it
    /// (Q-258): none is, where nothing says -- a statement's text may carry
    /// what a person wrote, and the journal keeps it.
    #[serde(default)]
    pub slow: Option<Spanned<Limit>>,

    /// What reaches it over a network (Q-264): each a role of its name,
    /// which proves who it is with a certificate the internal CA's vault
    /// issues it -- `atomos vault postgres` -- and nothing else, from the
    /// networks it names alone. None: the server listens on no port.
    #[serde(default)]
    pub clients: Vec<DatabaseClient>,
}

/// A client over a network (Q-264).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseClient {
    /// Its name: the role it connects as, and the name its certificate is
    /// for.
    pub name: Spanned<String>,
    /// The networks of this machine it connects from, a range each that
    /// the image says.
    pub reachable_from: Vec<Spanned<String>>,
    /// The databases it uses: `write`, which reads too, unless it says
    /// `read`.
    pub databases: Vec<UsedDatabase>,
}

/// A database a client uses.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsedDatabase {
    /// The database, as `postgres.databases` names it.
    #[serde(default = "super::former::unwritten")]
    pub database: Spanned<String>,
    /// The former spelling of `database` (Q-331): read as it while the file
    /// is read, and empty after.
    #[serde(default)]
    pub name: Option<Spanned<String>>,
    /// What it does with it: `write`, which reads too, unless it says `read`.
    #[serde(default)]
    pub access: Option<Spanned<Access>>,
}

/// What a client does with a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Reads what is there, and what is made there after.
    Read,
    /// Reads and writes, making and changing tables -- working as the role
    /// that owns the database, so that what one writing client makes,
    /// another can change (Q-216).
    Write,
}

/// How many may be connected at once (Q-258), written as a firewall group's
/// connections are, `connections: {concurrent: 100}` -- one property, one
/// spelling (Q-331) -- or as the bare count it was written as before, read
/// as that while the file is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Concurrency {
    /// `concurrent: <n>`.
    Concurrent(u32),
    /// A bare count, the former spelling of `concurrent: <n>`.
    Count(u32),
}

impl Concurrency {
    /// What it expects, as a refusal says it.
    const EXPECTED: &'static str = "a map of how many may be connected at once: {concurrent: 100}";

    /// How many may be connected at once.
    #[must_use]
    pub fn concurrent(self) -> u32 {
        match self {
            Self::Concurrent(count) | Self::Count(count) => count,
        }
    }
}

impl super::former::Said for Concurrency {
    fn said(&self) -> String {
        match self {
            Self::Concurrent(count) => format!("{{concurrent: {count}}}"),
            Self::Count(count) => count.to_string(),
        }
    }
}

impl<'de> Deserialize<'de> for Concurrency {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ConcurrencyVisitor)
    }
}

/// Reads [`Concurrency`]: its map, or its former bare count.
struct ConcurrencyVisitor;

impl<'de> serde::de::Visitor<'de> for ConcurrencyVisitor {
    type Value = Concurrency;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(Concurrency::EXPECTED)
    }

    fn visit_u64<E: serde::de::Error>(self, count: u64) -> Result<Concurrency, E> {
        u32::try_from(count)
            .map(Concurrency::Count)
            .map_err(|_| E::invalid_value(serde::de::Unexpected::Unsigned(count), &self))
    }

    /// A number written with a sign, which the parser alone hands here: no
    /// count of connections has one.
    fn visit_i64<E: serde::de::Error>(self, count: i64) -> Result<Concurrency, E> {
        Err(E::invalid_value(
            serde::de::Unexpected::Signed(count),
            &self,
        ))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Concurrency, A::Error> {
        // A key the file writes twice the parser refuses before this sees it.
        let mut concurrent = None;
        while let Some(key) = map.next_key::<String>()? {
            if key != "concurrent" {
                return Err(serde::de::Error::unknown_field(&key, &["concurrent"]));
            }
            concurrent = Some(map.next_value::<u32>()?);
        }
        concurrent
            .map(Concurrency::Concurrent)
            .ok_or_else(|| serde::de::Error::missing_field("concurrent"))
    }
}

impl super::former::Spelled for Postgres {
    fn read_former_spellings(
        &mut self,
        path: &str,
        translated: &mut Vec<super::former::Translated>,
    ) -> Result<(), Error> {
        for client in &mut self.clients {
            for used in &mut client.databases {
                super::former::read_as_successor(
                    path,
                    ("postgres.clients.databases.name", used.name.take()),
                    ("postgres.clients.databases.database", &mut used.database),
                    String::clone,
                    translated,
                )?;
                super::former::required(
                    path,
                    "postgres.clients.databases.database",
                    &used.database,
                    (
                        used.access.as_ref().map_or_else(|| at(&client.name), at),
                        "the database it uses, as postgres.databases names it",
                    ),
                )?;
            }
        }
        // One key, either shape: the former count is never written beside
        // its successor, as YAML holds a key once.
        let former = self
            .connections
            .take_if(|connections| matches!(connections.value, Concurrency::Count(_)));
        super::former::read_as_successor(
            path,
            ("postgres.connections", former),
            ("postgres.connections", &mut self.connections),
            |count| Concurrency::Concurrent(count.concurrent()),
            translated,
        )
    }
}

impl UsedDatabase {
    /// Whether the client writes it.
    #[must_use]
    pub fn writes(&self) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.value == Access::Write)
    }
}

/// PostgreSQL's share of the machine's memory where nothing says (Q-258):
/// an eighth, near enough -- a database beside what else the machine runs,
/// not a machine of its own (measurement 0055).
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
            .map_or(CONNECTIONS, |connections| connections.value.concurrent())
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
    /// Its name, written as every name is (docs/schema/rules.md#names), 57
    /// characters at most: with `_owner` it is its owner's role's.
    pub name: Spanned<String>,
}

impl Database {
    /// The role that owns it, and logs in as nobody: what every client that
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
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, block: &Spanned<Postgres>) -> Result<(), Error> {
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
    validate_clients(path, postgres)?;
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
fn validate_settings(path: &str, postgres: &Postgres) -> Result<(), Error> {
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
        .filter(|connections| !(1..=MOST_CONNECTIONS).contains(&connections.value.concurrent()))
    {
        return Err(invalid(
            path,
            at(connections),
            "postgres.connections.concurrent",
            "no connection, or more than a machine runs processes for",
            "a count from 1 to 10000",
            connections.value.concurrent().to_string(),
            "write how many may be connected at once: concurrent: 100",
        ));
    }
    Ok(())
}

/// The clients: each named once, as a role is -- and never the server's own
/// -- from a network at least, and using a database at least, each once.
fn validate_clients(path: &str, postgres: &Postgres) -> Result<(), Error> {
    let names: Vec<Spanned<String>> = postgres
        .clients
        .iter()
        .map(|client| client.name.clone())
        .collect();
    super::once(path, &names, "postgres.clients.name", "client")?;
    for client in &postgres.clients {
        super::units::named(
            path,
            "postgres.clients.name",
            &client.name,
            super::units::NAME,
            "is the role it connects as, and the name its certificate is for",
        )?;
        if client.name.value == "postgres" {
            return Err(invalid(
                path,
                at(&client.name),
                "postgres.clients.name",
                "the server's own superuser",
                "a name other than postgres",
                format!("{:?}", client.name.value),
                "name the client for who connects: it is the role it connects as",
            ));
        }
        for (empty, field, what, remedy) in [
            (
                client.reachable_from.is_empty(),
                "postgres.clients.reachable_from",
                "a client that connects from nowhere",
                "name the networks it connects from, or take the client out",
            ),
            (
                client.databases.is_empty(),
                "postgres.clients.databases",
                "a client that uses no database",
                "name the databases it uses, or take the client out",
            ),
        ] {
            if empty {
                return Err(invalid(
                    path,
                    at(&client.name),
                    field,
                    what,
                    "one at least",
                    "none".to_owned(),
                    remedy,
                ));
            }
        }
        super::once(
            path,
            &client.reachable_from,
            "postgres.clients.reachable_from",
            "network",
        )?;
        let databases: Vec<Spanned<String>> = client
            .databases
            .iter()
            .map(|used| used.database.clone())
            .collect();
        super::once(
            path,
            &databases,
            "postgres.clients.databases.database",
            "database",
        )?;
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
) -> Error {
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
