// SPDX-License-Identifier: Apache-2.0

//! The claims the `postgres` block makes (Q-141, Q-257): Debian's server, run
//! by atomos's units, reached through its socket alone and by `peer` alone,
//! answering there; each declared database owned by its own role and open to
//! no other; no port answering for it from any network -- but, where a client
//! connects over one (Q-264), TLS 1.3 alone there, with a certificate the
//! instance's root vouches for, and a stranger without one refused -- and its
//! data, where the machine has a pool, on the dataset mounted for it.
//!
//! Asked as the server's own superuser asks, over the socket: what a
//! database is, is what PostgreSQL says of it, and not what a file the build
//! wrote says it should be.

use super::{Breaker, Check, Expectation, Level, Origin, PathKind, Speaks, TlsFrom, Why, quoted};
use crate::schema::Config;
use crate::schema::firewall::Port;
use crate::schema::postgres::{self, UsedDatabase};
use crate::schema::units::Memory;

/// The major the machine runs: Debian 13's (Q-141). The module reads it out
/// of the release, and this claim holds the image's programs to it.
pub(super) const MAJOR: u32 = 17;

/// Where the build writes the server's configuration and its access file.
const CONFIGURATION: &str = "/etc/atomos/postgresql/postgresql.conf";
const ACCESS: &str = "/etc/atomos/postgresql/pg_hba.conf";

/// The port PostgreSQL listens on where a client reaches it over a network
/// (Q-264), and else nothing does.
const PORT: u16 = 5432;

/// The server's unit.
pub(super) const SERVER: &str = "atomos-postgresql.service";

/// The server's client, which every claim asks it with.
pub(super) const PSQL: &str = "/usr/lib/postgresql/17/bin/psql";

/// Every claim the block makes.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(block) = &config.postgres else {
        return Vec::new();
    };
    let origin = Origin::declared("postgres", block.defined.line());
    let served = postgres::served_names(config);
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
        listened(block, served.is_some(), &origin),
        peer_only(origin.clone(), served.is_some()),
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
    out.extend(settings(block));
    for database in &block.value.databases {
        out.extend(database_claims(database));
    }
    if let Some(names) = &served {
        out.extend(clients_claims(config, block, names));
    }
    out.extend(no_ports(config, block, served.is_some(), &origin));
    if config.postgres_pool().is_some() {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                Why::StoodOn,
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

/// What the server listens on, as its configuration says: its socket alone
/// -- or, where it is `served` to a client over a network (Q-264), TLS 1.3
/// alone there.
fn listened(
    block: &serde_saphyr::Spanned<postgres::Postgres>,
    served: bool,
    origin: &Origin,
) -> Expectation {
    match (served, block.value.clients.first()) {
        (true, Some(client)) => Expectation {
            breaker: Breaker::OfItsKind,
            id: "postgres:tls_only".to_owned(),
            level: Level::One,
            origin: Origin::declared("postgres.clients.name", client.name.defined.line()),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                needle: "\nssl = on\nssl_min_protocol_version = 'TLSv1.3'\n\
                         ssl_ecdh_curve = 'secp384r1'\n"
                    .to_owned(),
            },
        },
        _ => Expectation {
            breaker: Breaker::OfItsKind,
            id: "postgres:socket_only".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                needle: "\nlisten_addresses = ''\n".to_owned(),
            },
        },
    }
}

/// No port of PostgreSQL's answers from any network but a client's -- where
/// the server is `served` to one: it listens on none, or the firewall opens
/// it on those alone.
fn no_ports(
    config: &Config,
    block: &serde_saphyr::Spanned<postgres::Postgres>,
    served: bool,
    origin: &Origin,
) -> Vec<Expectation> {
    let mut out = Vec::new();
    let reached: Vec<&str> = block
        .value
        .clients
        .iter()
        .filter(|_| served)
        .flat_map(|client| &client.reachable_from)
        .map(|network| network.value.as_str())
        .collect();
    for network in &config.networks {
        let name = &network.name.value;
        if reached.contains(&name.as_str()) {
            continue;
        }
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
    out
}

/// The access file says the socket, by peer, and nothing else: every line
/// that is not a comment is that one -- or, where the server `serves`
/// clients over a network (Q-264), one of theirs: over TLS, from a range, by
/// a certificate.
fn peer_only(origin: Origin, serves: bool) -> Expectation {
    let aside = "/run/atomos-broken-pg_hba.conf";
    let (id, lines) = if serves {
        (
            "postgres:certificate_only",
            "^(#|$|local[[:space:]]+all[[:space:]]+all[[:space:]]+peer$|hostssl[[:space:]]+\
             [^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[0-9./]+[[:space:]]+cert$)",
        )
    } else {
        (
            "postgres:peer_only",
            "^(#|local[[:space:]]+all[[:space:]]+all[[:space:]]+peer$)",
        )
    };
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "cp -a {ACCESS} {aside} && printf 'host\\tall\\tall\\t0.0.0.0/0\\ttrust\\n' >> \
                 {ACCESS}"
            ),
            mends: format!("cat {aside} > {ACCESS} && rm {aside}"),
        },
        id: id.to_owned(),
        level: Level::One,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("! grep -Ev '{lines}' {ACCESS}"),
            ],
        },
    }
}

/// What a client over a network is met with (Q-264), on each network one
/// connects from: the server, audited as a client meets it over PostgreSQL's
/// direct TLS -- TLS 1.3 alone, a certificate for the machine's name there
/// that the instance's root vouches for -- and a stranger who says it is the
/// first client there, and shows no certificate, refused; and each client,
/// with the certificate the test issues it, let in. And each client's role
/// given what it uses.
fn clients_claims(
    config: &Config,
    block: &serde_saphyr::Spanned<postgres::Postgres>,
    names: &[String],
) -> Vec<Expectation> {
    let mut out = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for client in &block.value.clients {
        for used in &client.databases {
            out.push(given_to(
                (&client.name.value, &client.name.value),
                used,
                "postgres.clients.databases.access",
            ));
        }
        for network in &client.reachable_from {
            let on = network.value.as_str();
            // Its name there: on a network it runs under a subdomain, the
            // name it has there, else the instance's -- as the server's
            // certificate is for both.
            let instance = names.first().map_or("", String::as_str);
            let name = config
                .networks
                .iter()
                .find(|declared| declared.name.value == on)
                .filter(|declared| declared.role.value == crate::schema::networks::Role::Provider)
                .and_then(|declared| declared.subdomain.as_ref())
                .zip(instance.split_once('.'))
                .map_or_else(
                    || instance.to_owned(),
                    |(subdomain, (host, domain))| format!("{host}.{}.{domain}", subdomain.value),
                );
            let origin =
                Origin::declared("postgres.clients.reachable_from", network.defined.line());
            let Some(database) = client.databases.first() else {
                continue;
            };
            // The client itself, with the certificate the test issued it:
            // let in as its role. Broken by the role told it may not log in.
            let role = &client.name.value;
            out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: run_in("postgres", &format!("ALTER ROLE \"{role}\" NOLOGIN")),
                    mends: run_in("postgres", &format!("ALTER ROLE \"{role}\" LOGIN")),
                },
                id: format!("postgres:reached/{role}/{on}"),
                level: Level::Four,
                origin: origin.clone(),
                check: Check::PostgresConnects {
                    network: on.to_owned(),
                    on: on.to_owned(),
                    name: name.clone(),
                    port: postgres::PORT,
                    role: role.clone(),
                    database: database.database.value.clone(),
                },
            });
            // The server as any client meets it, once on each network.
            if seen.contains(&on) {
                continue;
            }
            seen.push(on);
            out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("postgres:audited/{on}"),
                level: Level::Four,
                origin: origin.clone(),
                check: Check::TlsAudited(TlsFrom {
                    network: on.to_owned(),
                    on: on.to_owned(),
                    name: name.clone(),
                    port: postgres::PORT,
                    speaks: Speaks::Postgres,
                }),
            });
            // Broken by letting in whoever says they are a client: `trust`
            // in place of `cert`, and the server told to read its access
            // file again.
            let aside = "/run/atomos-broken-pg_hba.conf";
            let reread = format!("systemctl kill --kill-whom=main --signal=HUP {SERVER}");
            out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "cp -a {ACCESS} {aside} && sed -i 's/\\tcert$/\\ttrust/' {ACCESS} && \
                         {reread} && sleep 1"
                    ),
                    mends: format!("cat {aside} > {ACCESS} && rm {aside} && {reread} && sleep 1"),
                },
                id: format!("postgres:strangers_refused/{on}"),
                level: Level::Four,
                origin: Origin::declared(
                    "postgres.clients.databases.database",
                    database.database.defined.line(),
                ),
                check: Check::PostgresRefused {
                    network: on.to_owned(),
                    on: on.to_owned(),
                    name,
                    port: postgres::PORT,
                    role: client.name.value.clone(),
                    database: database.database.value.clone(),
                },
            });
        }
    }
    out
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

/// A statement run as the server's superuser in `database`, as a breaker
/// runs it.
fn run_in(database: &str, statement: &str) -> String {
    format!(
        "runuser -u postgres -- /usr/lib/postgresql/{MAJOR}/bin/psql --no-psqlrc --quiet \
         --dbname={database} --command {}",
        quoted(statement)
    )
}

/// What the role `account` -- of `name`, as the claims' ids carry it -- is
/// given in a database it uses: a writer the owner's membership, a reader
/// what the owner makes. Asked as the server's superuser.
fn given_to((name, account): (&str, &str), used: &UsedDatabase, accessed: &str) -> Expectation {
    let database = &used.database.value;
    let owner = format!("{database}_owner");
    let access = Origin::written(
        accessed,
        used.access.as_ref().map(|access| access.defined.line()),
    );
    if used.writes() {
        Expectation {
            breaker: Breaker::Commands {
                breaks: run_in(
                    "postgres",
                    &format!("REVOKE \"{owner}\" FROM \"{account}\""),
                ),
                mends: run_in("postgres", &format!("GRANT \"{owner}\" TO \"{account}\"")),
            },
            id: format!("postgres:writes/{name}/{database}"),
            level: Level::Three,
            origin: access,
            check: Check::CommandOutputContains {
                argv: asked_in(
                    "postgres",
                    &format!(
                        "select case when pg_has_role('{account}', '{owner}', 'member') \
                         then 'member' else 'not' end"
                    ),
                ),
                needle: "member\n".to_owned(),
            },
        }
    } else {
        let default = |verb: &str, to: &str| {
            run_in(
                database,
                &format!(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE \"{owner}\" IN SCHEMA public {verb} \
                     SELECT ON TABLES {to} \"{account}\""
                ),
            )
        };
        Expectation {
            breaker: Breaker::Commands {
                breaks: default("REVOKE", "FROM"),
                mends: default("GRANT", "TO"),
            },
            id: format!("postgres:reads/{name}/{database}"),
            level: Level::Three,
            origin: access,
            // What the owner makes after, which a reader is granted in
            // advance: the default privileges are the database's own.
            check: Check::CommandOutputContains {
                argv: asked_in(
                    database,
                    &format!(
                        "select case when count(*) > 0 then 'reads' else 'not' end \
                         from pg_default_acl, aclexplode(defaclacl) \
                         where defaclrole = '{owner}'::regrole and grantee = '{account}'::regrole \
                         and privilege_type = 'SELECT'"
                    ),
                ),
                needle: "reads\n".to_owned(),
            },
        }
    }
}

/// What the server's superuser answers `statement` with in `database`,
/// over the socket, a line for each row.
fn asked_in(database: &str, statement: &str) -> Vec<String> {
    [
        "runuser",
        "-u",
        "postgres",
        "--",
        &format!("/usr/lib/postgresql/{MAJOR}/bin/psql"),
        "--no-psqlrc",
        "--no-align",
        "--tuples-only",
        &format!("--dbname={database}"),
        "--command",
        statement,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The settings the configuration gives (Q-258), as the running server holds
/// them -- each by the line that gives it, or as the default -- and each
/// broken by another set where the server keeps its own, and mended by that
/// taken back: started anew for the two it reads only when it starts.
fn settings(block: &serde_saphyr::Spanned<postgres::Postgres>) -> Vec<Expectation> {
    let postgres = &block.value;
    let origin = |field: &str, written: Option<u64>| match written {
        Some(line) => Origin::declared(field, line),
        None => Origin::defaulted(field),
    };
    let line = |defined: Option<&serde_saphyr::Location>| defined.map(serde_saphyr::Location::line);
    // The name dollar-quoted, so that no quote is inside the shell's.
    let held = |name: &str| {
        format!(
            "runuser -u postgres -- /usr/lib/postgresql/{MAJOR}/bin/psql --no-psqlrc --no-align \
             --tuples-only --dbname=postgres --command 'select setting from pg_settings where \
             name = $${name}$$'"
        )
    };
    let changed = |name: &str, set: &str, then: &str| Breaker::Commands {
        breaks: format!(
            "runuser -u postgres -- /usr/lib/postgresql/{MAJOR}/bin/psql --no-psqlrc --quiet \
             --dbname=postgres --command 'alter system set {name} = {set}' && {then}"
        ),
        mends: format!(
            "runuser -u postgres -- /usr/lib/postgresql/{MAJOR}/bin/psql --no-psqlrc --quiet \
             --dbname=postgres --command 'alter system reset {name}' && {then}"
        ),
    };
    let restarted = format!("systemctl restart {SERVER}");
    let reloaded = format!(
        "runuser -u postgres -- /usr/lib/postgresql/{MAJOR}/bin/psql --no-psqlrc --quiet \
         --dbname=postgres --command 'select pg_reload_conf()' >/dev/null && sleep 1"
    );
    // Its shared buffers in PostgreSQL's pages of eight kibibytes, whole as
    // the build writes them: a size, or its share of what the kernel says
    // the machine has, worked out as the server's start works it out.
    let memory = match postgres.memory() {
        Memory::Size(size) => (size.bytes() / 1024 / 8).to_string(),
        Memory::Share(share) => format!(
            "$(( $(getconf _PHYS_PAGES) * ($(getconf PAGESIZE) / 1024) * {} / 100 / 8 ))",
            share.percent()
        ),
    };
    let milliseconds = |limit: Option<u64>, none: &str| {
        limit.map_or_else(|| none.to_owned(), |limit| limit.to_string())
    };
    [
        (
            "postgres.memory",
            "shared_buffers",
            memory,
            line(postgres.memory.as_ref().map(|memory| &memory.defined)),
            changed("shared_buffers", "$$16MB$$", &restarted),
        ),
        (
            "postgres.connections.concurrent",
            "max_connections",
            postgres.connections().to_string(),
            line(
                postgres
                    .connections
                    .as_ref()
                    .map(|connections| &connections.defined),
            ),
            changed("max_connections", "7", &restarted),
        ),
        (
            "postgres.timeout",
            "statement_timeout",
            milliseconds(postgres.timeout(), "0"),
            line(postgres.timeout.as_ref().map(|timeout| &timeout.defined)),
            changed("statement_timeout", "4321", &reloaded),
        ),
        (
            "postgres.logged_after",
            "log_min_duration_statement",
            milliseconds(postgres.logged_after(), "-1"),
            line(postgres.logged_after.as_ref().map(|after| &after.defined)),
            changed("log_min_duration_statement", "4321", &reloaded),
        ),
    ]
    .into_iter()
    .map(|(field, name, value, written, breaker)| Expectation {
        breaker,
        // Named for the setting, its block's name for a block's one value:
        // `postgres:connections`.
        id: format!(
            "postgres:{}",
            field
                .strip_prefix("postgres.")
                .and_then(|setting| setting.split('.').next())
                .unwrap_or(field)
        ),
        level: Level::Three,
        origin: origin(field, written),
        // What the server holds and what it should, both said where they
        // differ.
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "held=$({}); wanted={value}; test \"$held\" = \"$wanted\" || {{ echo \"the \
                     server holds $held, and $wanted is what it should\"; exit 1; }}",
                    held(name)
                ),
            ],
        },
    })
    .collect()
}

/// What the server's superuser answers `statement` with in its own
/// database, `postgres`.
fn asked(statement: &str) -> Vec<String> {
    asked_in("postgres", statement)
}

#[cfg(test)]
mod tests {
    use super::clients_claims;

    #[test]
    fn a_client_that_uses_no_database_is_claimed_reaching_none() {
        // Level one refuses a client with no database, so the machine read
        // loses its client's after it: nothing to connect to, so no
        // connection is claimed.
        let mut config = crate::project::on(
            "domain: office.example.com\nnetworks:\n  - name: lan\n    range: \
             192.168.10.0/24\n    vlan: 10\n  - name: uplink\n    internet: exposed\n",
            "networks:\n  - network: lan\n    role: provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nvault:\n  unlock: \
             passphrase\npostgres:\n  databases:\n    - name: wiki\n  clients:\n    - name: \
             reporting\n      reachable_from: [lan]\n      databases:\n        - database: \
             wiki\n",
        )
        .expect("a machine");
        let block = config.postgres.as_mut().expect("a block");
        block.value.clients[0].databases.clear();
        let block = config.postgres.as_ref().expect("a block");
        let claims = clients_claims(&config, block, &["gw.office.example.com".to_owned()]);
        assert!(claims.is_empty(), "{claims:?}");
    }
}
