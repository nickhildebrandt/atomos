// SPDX-License-Identifier: Apache-2.0

//! A database cluster and its databases, written in the project as entries of
//! their own (roadmap M5.87; research `platform-services.md` §4.3; the
//! database standards' DAS-1401, `docs/database/access.md`).
//!
//! ```yaml
//! database_clusters:
//!   - name: shop-db
//!     machines: [srv1, srv2]   # an instance on each, in no order
//!     memory: 2GiB
//!     databases:
//!       - name: shop
//!         extensions: [pg_trgm]
//! ```
//!
//! What holds state is written, and only its wiring is derived (the owner,
//! 2026-12-18 night): a cluster exists because its lines say so, never
//! because a workload asked for a database. A cluster is one `CloudNativePG`
//! `Cluster`, one per service or consistency group (Q-362 as amended), and
//! its databases restore together. Its PostgreSQL major is no field: atomos
//! releases the newest stable one (the owner, 2026-12-22 21:39), so a
//! written `postgresql` is refused at its line
//! ([`crate::schema::removed::Postgresql`]).
//!
//! What a cluster is on its own terms is checked here; where it stands,
//! which workload refers to which database and what follows from both is
//! [`crate::workload`]'s. The room an instance's data may take, `size` in
//! the study (§4.3), is not read yet, as a bucket's is not
//! ([`super::buckets`]).

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::removed::{Postgresql, Removed};
use super::units::{Size, named};
use super::{at, once};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// One cluster.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseCluster {
    /// Its name: its endpoints and objects carry it.
    pub name: Spanned<String>,
    /// The machines it has an instance on, one each, in no order: a choice
    /// where several machines hold workloads' data, a consequence elsewhere
    /// ([`crate::workload::placement`]).
    #[serde(default)]
    pub machines: Option<Spanned<Vec<Spanned<String>>>>,
    /// The memory of one instance, from which its settings and its
    /// connections are derived (DAS-301): a choice.
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// Its databases, one at least.
    pub databases: Spanned<Vec<Database>>,
    /// The PostgreSQL major: removed, and refused where written.
    #[serde(default)]
    pub postgresql: Removed<Postgresql>,
}

impl Described for DatabaseCluster {
    const BLOCK: &'static Block = {
        let (name, machines, memory, databases, postgresql) = match None::<&Self> {
            Some(Self {
                name,
                machines,
                memory,
                databases,
                postgresql,
            }) => (
                Some(name),
                Some(machines),
                Some(memory),
                Some(databases),
                Some(postgresql),
            ),
            None => (None, None, None, None, None),
        };
        &Block {
            name: "DatabaseCluster",
            help: "A PostgreSQL database cluster with its databases, which only this entry \
                creates.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the cluster's name, which its endpoints and objects carry"),
                    "Its name, which its endpoints and objects carry.",
                ),
                Field::of(
                    machines,
                    "machines",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where several single machines that provide no \
                            network may hold workloads' data, the machines with an instance each; \
                            refused written where one may, which holds them all, and naming a \
                            machine that provides a network (F11)",
                    ),
                    "The machines it runs an instance on, one each, where several machines may \
                        hold the workloads' data.",
                ),
                Field::of(
                    memory,
                    "memory",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every cluster, one instance's memory, from which \
                            its settings follow; 1GiB is recommended",
                    ),
                    "The memory of one instance, from which its settings and how many \
                        connections it takes follow.",
                )
                .recommending(crate::workload::choices::recommended_cluster_memory),
                Field::of(
                    databases,
                    "databases",
                    Kind::List,
                    Absence::Refused(
                        "a cluster holds one database at least, and one of none is nothing to run",
                    ),
                    "Its databases, one at least.",
                ),
                Field::of(
                    postgresql,
                    "postgresql",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- atomos releases the newest stable \
                            PostgreSQL major, and a new one reaches a cluster only with an atomos \
                            release that tested it (the owner's decision of 2026-12-22, 21:39)",
                    ),
                    "The PostgreSQL major version: refused, as atomos releases the newest it \
                        has tested.",
                ),
            ],
        }
    };
}

/// One database of a cluster.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    /// Its name, unique among the entries that keep data -- the project's
    /// databases, key-value stores, buckets and volumes: a workload refers
    /// to it by this name alone.
    pub name: Spanned<String>,
    /// The extensions created in it, each by PostgreSQL's name for it,
    /// from the reviewed list (DAS-108, roadmap M5.85).
    #[serde(default)]
    pub extensions: Vec<Spanned<String>>,
    /// Its share of the cluster's connections, and its login roles'
    /// `CONNECTION LIMIT`: a choice where the cluster holds several
    /// databases, a consequence where it holds one (DAS-106).
    #[serde(default)]
    pub connection_limit: Option<Spanned<u32>>,
    /// The networks an outside system reaches it from (the owner,
    /// 2026-12-18): absent, the workload that refers to it alone does.
    #[serde(default)]
    pub reachable_from: Vec<Spanned<String>>,
    /// How an outside system that cannot present a certificate proves who
    /// it is: absent, the standard, a client certificate; written, the
    /// deviation `scram-sha-256` inside TLS, acknowledged.
    #[serde(default)]
    pub password_authentication: Option<Spanned<PasswordAuthentication>>,
}

impl Described for Database {
    const BLOCK: &'static Block = {
        let (name, extensions, connection_limit, reachable_from, password_authentication) =
            match None::<&Self> {
                Some(Self {
                    name,
                    extensions,
                    connection_limit,
                    reachable_from,
                    password_authentication,
                }) => (
                    Some(name),
                    Some(extensions),
                    Some(connection_limit),
                    Some(reachable_from),
                    Some(password_authentication),
                ),
                None => (None, None, None, None, None),
            };
        &Block {
            name: "Database",
            help: "A database of a cluster.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the database's name, which a workload's `database` names; one namespace \
                            with the key-value stores, buckets and volumes",
                    ),
                    "Its name, by which a workload refers to it, and which no other database, \
                        key-value store, bucket or volume of the project has.",
                ),
                Field::of(
                    extensions,
                    "extensions",
                    Kind::Fact,
                    Absence::Nothing("none: no extension created"),
                    "The PostgreSQL extensions created in it, by their names, each one atomos \
                        has reviewed.",
                ),
                Field::of(
                    connection_limit,
                    "connection_limit",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on each database of a cluster of several, its share \
                            of the cluster's connections; refused written on a cluster's one \
                            database, whose limit follows (DAS-106)",
                    ),
                    "How many of the cluster's connections it may hold at once, where the \
                        cluster holds several databases.",
                ),
                Field::of(
                    reachable_from,
                    "reachable_from",
                    Kind::Opening,
                    Absence::Nothing("only the workloads that refer to it"),
                    "The networks from which a system outside the cluster may reach it.",
                ),
                Field::of(
                    password_authentication,
                    "password_authentication",
                    Kind::Standard,
                    Absence::Standard(
                        "a certificate alone, the standard; written `scram-sha-256` for an \
                            outside system that cannot present one, beside the networks it \
                            reaches from -- the warning `database-password` -- and turned away \
                            where a workload refers to the database",
                    ),
                    "A password method for an outside system that cannot present a \
                        certificate, which the build warns of.",
                ),
            ],
        }
    };
}

/// The one deviation from the certificate a database may be written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum PasswordAuthentication {
    /// PostgreSQL's SCRAM with SHA-256, inside TLS (RFC 7677).
    #[serde(rename = "scram-sha-256")]
    ScramSha256,
}

impl Shaped for PasswordAuthentication {
    const SHAPE: Shape = {
        let (Some(Self::ScramSha256) | None) = None::<Self>;
        Shape::Value(Value::Word(&[Word {
            word: Self::ScramSha256.word(),
            help: "PostgreSQL's SCRAM with SHA-256, inside TLS (RFC 7677).",
        }]))
    };
}

impl PasswordAuthentication {
    /// As the file writes it, PostgreSQL's name for the method.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::ScramSha256 => "scram-sha-256",
        }
    }
}

/// The longest name PostgreSQL keeps of an identifier, an extension's
/// included: `NAMEDATALEN` less its terminator.
pub const IDENTIFIER: usize = 63;

/// Whether `text` is an extension's name as the extensions PostgreSQL and
/// its distributions ship are named: lowercase letters, digits, underscores
/// and hyphens -- `pg_trgm`, `uuid-ossp` -- a letter first, [`IDENTIFIER`]
/// characters at most. Which names exist is the reviewed list's (DAS-108).
#[must_use]
pub fn is_extension_name(text: &str) -> bool {
    text.len() <= IDENTIFIER
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

/// Each cluster on its own terms: its name and its databases' names, a
/// database at least, each extension once and spelt as PostgreSQL names
/// one, a connection limit of one at least.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, clusters: &[DatabaseCluster]) -> Result<(), Error> {
    for cluster in clusters {
        named(
            path,
            "database_clusters.name",
            &cluster.name,
            NAME,
            "names the cluster, its endpoints and its objects",
        )?;
        for database in &cluster.databases.value {
            named(
                path,
                "database_clusters.databases.name",
                &database.name,
                NAME,
                "names the database, and the binding a workload that refers to it reads",
            )?;
            once(
                path,
                &database.extensions,
                "database_clusters.databases.extensions",
                "extension",
            )?;
            for extension in &database.extensions {
                if !is_extension_name(&extension.value) {
                    return Err(crate::error::Invalid {
                        path: path.to_owned(),
                        location: at(extension),
                        field: "database_clusters.databases.extensions".to_owned(),
                        problem: "not an extension's name".to_owned(),
                        expected: format!(
                            "PostgreSQL's name for it: lowercase letters, digits, underscores \
                             and hyphens, a letter first, {IDENTIFIER} characters at most -- \
                             pg_trgm, uuid-ossp"
                        ),
                        found: format!("{:?}", extension.value),
                        remedy: "write the name `CREATE EXTENSION` takes, from the reviewed \
                                 list (DAS-108)"
                            .to_owned(),
                    }
                    .at());
                }
            }
            if let Some(limit) = &database.connection_limit
                && limit.value == 0
            {
                return Err(crate::error::Invalid {
                    path: path.to_owned(),
                    location: at(limit),
                    field: "database_clusters.databases.connection_limit".to_owned(),
                    problem: "a database no connection reaches".to_owned(),
                    expected: "a count of one at least".to_owned(),
                    found: "0".to_owned(),
                    remedy: "give the database its share of the cluster's connections; a \
                             database nothing may connect to is a cluster's dead weight"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
}
