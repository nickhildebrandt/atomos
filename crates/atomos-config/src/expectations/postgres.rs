// SPDX-License-Identifier: Apache-2.0

//! The claims the `postgres` block makes (Q-141, Q-257): Debian's server, run
//! by atomos's units, reached through its socket alone and by `peer` alone,
//! answering there; each declared database owned by its own role and open to
//! no other; no port answering for it from any network; and its data, where
//! the machine has a pool, on the subvolume mounted for it.
//!
//! Asked as the server's own superuser asks, over the socket: what a
//! database is, is what PostgreSQL says of it, and not what a file the build
//! wrote says it should be.

use super::{Breaker, Check, Expectation, Level, Origin, PathKind, quoted};
use crate::schema::{Config, Port, postgres};

/// The major the machine runs: Debian 13's (Q-141). The module reads it out
/// of the release, and this claim holds the image's programs to it.
const MAJOR: u32 = 17;

/// Where the build writes the server's configuration and its access file.
const CONFIGURATION: &str = "/etc/atomos/postgresql/postgresql.conf";
const ACCESS: &str = "/etc/atomos/postgresql/pg_hba.conf";

/// The port PostgreSQL would listen on, which nothing does.
const PORT: u16 = 5432;

/// The server's unit.
const SERVER: &str = "atomos-postgresql.service";

/// Every claim the block makes.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(block) = &config.postgres else {
        return Vec::new();
    };
    let origin = Origin::declared("postgres", block.defined.line());
    let mut out = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "postgres:installed".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::PathIs {
                path: format!("/usr/lib/postgresql/{MAJOR}/bin/postgres"),
                kind: PathKind::File,
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "postgres:socket_only".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                needle: "\nlisten_addresses = ''\n".to_owned(),
            },
        },
        peer_only(origin.clone()),
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {SERVER}"),
                mends: format!("systemctl start {SERVER}"),
            },
            id: "postgres:answers".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: asked("select 'answered'"),
                needle: "answered\n".to_owned(),
            },
        },
    ];
    for database in &block.value.databases {
        out.extend(database_claims(database));
    }
    // No port of PostgreSQL's answers from any network: the server listens
    // on none, and the firewall opens none for it.
    for network in &config.networks {
        let name = &network.name.value;
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("postgres:no_port/{name}"),
            level: Level::Four,
            origin: origin.clone(),
            check: Check::PortNotReachableFrom {
                network: name.clone(),
                on: name.clone(),
                port: Port::tcp(PORT),
            },
        });
    }
    if config.postgres_pool().is_some() {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                "the data area's mount, which the server holds open: taken away, it would \
                 take the server with it",
            ),
            id: "postgres:kept".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: [
                    "findmnt",
                    "--noheadings",
                    "--mountpoint",
                    postgres::DIRECTORY,
                ]
                .map(str::to_owned)
                .to_vec(),
            },
        });
    }
    out
}

/// The access file says the socket, by peer, and nothing else: every line
/// that is not a comment is that one.
fn peer_only(origin: Origin) -> Expectation {
    let aside = "/run/atomos-broken-pg_hba.conf";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "cp -a {ACCESS} {aside} && printf 'host\\tall\\tall\\t0.0.0.0/0\\ttrust\\n' >> \
                 {ACCESS}"
            ),
            mends: format!("cat {aside} > {ACCESS} && rm {aside}"),
        },
        id: "postgres:peer_only".to_owned(),
        level: Level::One,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "! grep -Ev '^(#|local[[:space:]]+all[[:space:]]+all[[:space:]]+peer$)' {ACCESS}"
                ),
            ],
        },
    }
}

/// A database's two claims: owned by its own role, and open to no other.
fn database_claims(database: &postgres::Database) -> [Expectation; 2] {
    let name = &database.name.value;
    let owner = database.owner();
    let origin = Origin::declared("postgres.databases.name", database.name.defined.line());
    let sql = |statement: String| {
        format!(
            "runuser -u postgres -- /usr/lib/postgresql/{MAJOR}/bin/psql --no-psqlrc --quiet \
             --dbname=postgres --command {}",
            quoted(&statement)
        )
    };
    [
        Expectation {
            breaker: Breaker::Commands {
                breaks: sql(format!("ALTER DATABASE {name} RENAME TO {name}_broken")),
                mends: sql(format!("ALTER DATABASE {name}_broken RENAME TO {name}")),
            },
            id: format!("postgres:database/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: asked(&format!(
                    "select pg_get_userbyid(datdba) from pg_database where datname = '{name}'"
                )),
                needle: format!("{owner}\n"),
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: sql(format!("GRANT CONNECT ON DATABASE {name} TO PUBLIC")),
                mends: sql(format!("REVOKE ALL ON DATABASE {name} FROM PUBLIC")),
            },
            id: format!("postgres:closed/{name}"),
            level: Level::Three,
            origin,
            // PUBLIC is the grantee nobody is; an access list the database
            // was never given is the default, which lets PUBLIC in.
            check: Check::CommandOutputContains {
                argv: asked(&format!(
                    "select case when count(*) = 0 then 'closed' else 'open' end \
                     from pg_database, aclexplode(coalesce(datacl, acldefault('d', datdba))) \
                     where datname = '{name}' and grantee = 0"
                )),
                needle: "closed\n".to_owned(),
            },
        },
    ]
}

/// What the server's superuser answers `statement` with, over the socket, a
/// line for each row.
fn asked(statement: &str) -> Vec<String> {
    [
        "runuser",
        "-u",
        "postgres",
        "--",
        &format!("/usr/lib/postgresql/{MAJOR}/bin/psql"),
        "--no-psqlrc",
        "--no-align",
        "--tuples-only",
        "--dbname=postgres",
        "--command",
        statement,
    ]
    .map(str::to_owned)
    .to_vec()
}
