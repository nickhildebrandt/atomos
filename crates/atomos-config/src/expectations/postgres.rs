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
use crate::schema::{App, Config, Port, UsedDatabase, postgres};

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

/// The server's client, which every claim asks it with.
pub(super) const PSQL: &str = "/usr/lib/postgresql/17/bin/psql";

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
    for app in config.apps.iter().filter(|app| !app.databases.is_empty()) {
        out.push(given(app));
        for used in &app.databases {
            out.extend(used_claims(app, used));
        }
    }
    // No port of PostgreSQL's answers from any network: the server listens
    // on none, and the firewall opens none for it.
    for network in config.hosts_networks() {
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

/// A statement run as the server's superuser in `database`, as a breaker
/// runs it.
fn run_in(database: &str, statement: &str) -> String {
    format!(
        "runuser -u postgres -- /usr/lib/postgresql/{MAJOR}/bin/psql --no-psqlrc --quiet \
         --dbname={database} --command {}",
        quoted(statement)
    )
}

/// What an app's account reaches a database it uses as, and what it is
/// given there: a writer the owner's membership, a reader what the owner
/// makes.
fn used_claims(app: &App, used: &UsedDatabase) -> [Expectation; 2] {
    let (name, database) = (&app.name.value, &used.name.value);
    let account = app.account();
    let owner = format!("{database}_owner");
    let origin = Origin::declared("apps.databases.name", used.name.defined.line());
    let access = Origin::written(
        "apps.databases.access",
        used.access.as_ref().map(|access| access.defined.line()),
    );
    // As the account itself, by peer, over the socket: whom the server takes
    // it for once it is in -- the owner, for a writer, which a role that is
    // set at login makes it.
    let connects = Expectation {
        breaker: Breaker::Commands {
            breaks: run_in("postgres", &format!("ALTER ROLE \"{account}\" NOLOGIN")),
            mends: run_in("postgres", &format!("ALTER ROLE \"{account}\" LOGIN")),
        },
        id: format!("postgres:connects/{name}/{database}"),
        level: Level::Four,
        origin,
        check: Check::CommandOutputContains {
            argv: [
                "runuser",
                "-u",
                account,
                "--",
                &format!("/usr/lib/postgresql/{MAJOR}/bin/psql"),
                "--no-psqlrc",
                "--no-align",
                "--tuples-only",
                &format!("--host={}", postgres::SOCKET),
                &format!("--dbname={database}"),
                "--command",
                "select current_user",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: format!(
                "{}\n",
                if used.writes() {
                    owner.as_str()
                } else {
                    account
                }
            ),
        },
    };
    let given = if used.writes() {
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
    };
    [connects, given]
}

/// The running app was told where its databases are (Q-214): what its
/// process's environment holds.
fn given(app: &App) -> Expectation {
    let name = &app.name.value;
    let account = app.account();
    let unit = quoted(&format!("{name}.service"));
    let url = |database: &str| {
        format!(
            "postgresql://{account}@localhost/{database}?host={}",
            postgres::SOCKET
        )
    };
    let mut wanted: Vec<String> = match &app.databases[..] {
        [only] => vec![
            format!("DATABASE_URL={}", url(&only.name.value)),
            format!("PGDATABASE={}", only.name.value),
        ],
        several => several
            .iter()
            .map(|used| {
                format!(
                    "DATABASE_URL_{}={}",
                    used.name.value.to_ascii_uppercase(),
                    url(&used.name.value)
                )
            })
            .collect(),
    };
    wanted.push(format!("PGHOST={}", postgres::SOCKET));
    wanted.push(format!("PGUSER={account}"));
    let held = wanted
        .iter()
        .map(|word| {
            format!(
                "tr '\\0' '\\n' < /proc/$pid/environ | grep -qx {}",
                quoted(word)
            )
        })
        .collect::<Vec<_>>()
        .join(" && ");
    let dropped = format!("/run/systemd/system/{name}.service.d/99-atomos-broken.conf");
    let told = wanted.first().map_or("DATABASE_URL", |first| {
        first
            .split_once('=')
            .map_or("DATABASE_URL", |(variable, _)| variable)
    });
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p /run/systemd/system/{name}.service.d && printf \
                 '[Service]\\nEnvironment={told}=postgresql:///elsewhere\\n' > {dropped} && \
                 systemctl daemon-reload && systemctl restart {unit}"
            ),
            mends: format!("rm {dropped} && systemctl daemon-reload && systemctl restart {unit}"),
        },
        id: format!("apps:given/{name}"),
        level: Level::Three,
        origin: Origin::declared(
            "apps.databases.name",
            app.databases
                .first()
                .map_or(app.name.defined.line(), |used| used.name.defined.line()),
        ),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "pid=$(systemctl show --property=MainPID --value {unit}) && test \"$pid\" -gt 0 \
                     && {held}"
                ),
            ],
        },
    }
}

/// What the server's superuser answers `statement` with in `database`.
fn asked_in(database: &str, statement: &str) -> Vec<String> {
    let mut argv = asked(statement);
    if let Some(at) = argv.iter_mut().find(|word| *word == "--dbname=postgres") {
        *at = format!("--dbname={database}");
    }
    argv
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
