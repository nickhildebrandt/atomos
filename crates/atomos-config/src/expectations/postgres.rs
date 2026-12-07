// SPDX-License-Identifier: Apache-2.0

//! The claims the `postgres` block makes (Q-141, Q-257): Debian's server, run
//! by atomos's units, reached through its socket alone and by `peer` alone,
//! answering there; each declared database owned by its own role and open to
//! no other; no port answering for it from any network -- but, where a client
//! connects over one (Q-264), TLS 1.3 alone there, with a certificate the
//! instance's root vouches for, and a stranger without one refused -- and its
//! data, where the machine has a pool, on the subvolume mounted for it.
//!
//! Asked as the server's own superuser asks, over the socket: what a
//! database is, is what PostgreSQL says of it, and not what a file the build
//! wrote says it should be.

use super::{Breaker, Check, Expectation, Level, Origin, PathKind, Speaks, TlsFrom, Why, quoted};
use crate::schema::containers::Container;
use crate::schema::units::Memory;
use crate::schema::{App, Config, Port, UsedDatabase, postgres};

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
    for app in config.apps.iter().filter(|app| !app.databases.is_empty()) {
        out.push(given(app));
        let using = Uses::App(app);
        for used in &app.databases {
            out.extend(used_claims(&using, used));
        }
    }
    for container in config
        .containers
        .iter()
        .filter(|container| !container.databases.is_empty())
    {
        out.extend(container_claims(container));
        let using = Uses::Container(container);
        for used in &container.databases {
            out.extend(used_claims(&using, used));
        }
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
                needle: "\nssl = on\nssl_min_protocol_version = 'TLSv1.3'\n".to_owned(),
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
    for network in config.hosts_networks() {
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
/// given what it uses, as an app's is.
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
                .filter(|declared| declared.role.value == crate::schema::Role::Provider)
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
                    database: database.name.value.clone(),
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
                    public: false,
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
                    "postgres.clients.databases.name",
                    database.name.defined.line(),
                ),
                check: Check::PostgresRefused {
                    network: on.to_owned(),
                    on: on.to_owned(),
                    name,
                    port: postgres::PORT,
                    role: client.name.value.clone(),
                    database: database.name.value.clone(),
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

/// What uses a database: an app, as the account it runs as; or a container,
/// as the account of its name, which the machine has for the id it runs as
/// (Q-262).
enum Uses<'a> {
    App(&'a App),
    Container(&'a Container),
}

impl Uses<'_> {
    /// Its name, as the claims' ids carry it.
    fn name(&self) -> &str {
        match self {
            Self::App(app) => &app.name.value,
            Self::Container(container) => &container.name.value,
        }
    }

    /// The account -- and the role -- it reaches the server as.
    fn account(&self) -> &str {
        match self {
            Self::App(app) => app.account(),
            Self::Container(container) => &container.name.value,
        }
    }

    /// The fields its databases are written under: their names, and what it
    /// does with them.
    fn fields(&self) -> (&'static str, &'static str) {
        match self {
            Self::App(_) => ("apps.databases.name", "apps.databases.access"),
            Self::Container(_) => ("containers.databases.name", "containers.databases.access"),
        }
    }

    /// What its account answers `statement` with in `database`, at the
    /// server's socket -- for a container, once the socket is seen to be in
    /// it, under its process's root: root looks there, as the account may
    /// not trace a process that changed its ids to start; and the account
    /// asks at the one socket the mount shows it, its id the container's.
    fn asking(&self, database: &str, statement: &str) -> Vec<String> {
        let account = self.account();
        let psql = |host: &str| {
            format!(
                "runuser -u {} -- {PSQL} --no-psqlrc --no-align --tuples-only --host={host} \
                 --dbname={} --command {}",
                quoted(account),
                quoted(database),
                quoted(statement)
            )
        };
        match self {
            Self::App(_) => [
                "runuser",
                "-u",
                account,
                "--",
                PSQL,
                "--no-psqlrc",
                "--no-align",
                "--tuples-only",
                &format!("--host={}", postgres::SOCKET),
                &format!("--dbname={database}"),
                "--command",
                statement,
            ]
            .map(str::to_owned)
            .to_vec(),
            Self::Container(_) => vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "{} && test -S /proc/$pid/root{}/.s.PGSQL.5432 && {}",
                    main_process(account),
                    postgres::SOCKET,
                    psql(postgres::SOCKET)
                ),
            ],
        }
    }
}

/// `pid=` a container's main process, once there is one.
fn main_process(container: &str) -> String {
    format!(
        "pid=$(podman container inspect --format '{{{{.State.Pid}}}}' {}) && test \"$pid\" -gt 0",
        quoted(container)
    )
}

/// What an app's or a container's account reaches a database it uses as,
/// and what it is given there: a writer the owner's membership, a reader
/// what the owner makes.
fn used_claims(using: &Uses<'_>, used: &UsedDatabase) -> [Expectation; 2] {
    let (name, database) = (using.name(), &used.name.value);
    let account = using.account();
    let owner = format!("{database}_owner");
    let (named, accessed) = using.fields();
    let origin = Origin::declared(named, used.name.defined.line());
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
            argv: using.asking(database, "select current_user"),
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
    let given = given_to((name, account), used, accessed);
    [connects, given]
}

/// What the role `account` -- of `name`, as the claims' ids carry it -- is
/// given in a database it uses: a writer the owner's membership, a reader
/// what the owner makes. Asked as the server's superuser.
fn given_to((name, account): (&str, &str), used: &UsedDatabase, accessed: &str) -> Expectation {
    let database = &used.name.value;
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

/// What something that uses `databases` as `account` is told of them
/// (Q-214), as `variable=value` each.
fn told(account: &str, databases: &[UsedDatabase]) -> Vec<String> {
    let names: Vec<&str> = databases
        .iter()
        .map(|used| used.name.value.as_str())
        .collect();
    postgres::told(account, &names)
        .into_iter()
        .map(|(variable, value)| format!("{variable}={value}"))
        .collect()
}

/// That the environment of the process `$pid` holds every one of `wanted`.
fn held(wanted: &[String]) -> String {
    wanted
        .iter()
        .map(|word| {
            format!(
                "tr '\\0' '\\n' < /proc/$pid/environ | grep -qx {}",
                quoted(word)
            )
        })
        .collect::<Vec<_>>()
        .join(" && ")
}

/// The variable a breaker points elsewhere: the first one told.
fn first_told(wanted: &[String]) -> &str {
    wanted.first().map_or("DATABASE_URL", |first| {
        first
            .split_once('=')
            .map_or("DATABASE_URL", |(variable, _)| variable)
    })
}

/// What a container that uses databases claims of itself (Q-262): it runs
/// as the id of the machine's account of its name -- the role PostgreSQL's
/// `peer` names it -- and it was told where its databases are.
fn container_claims(container: &Container) -> [Expectation; 2] {
    let name = &container.name.value;
    let origin = Origin::declared(
        "containers.databases.name",
        container
            .databases
            .first()
            .map_or(container.name.defined.line(), |used| {
                used.name.defined.line()
            }),
    );
    let pid = main_process(name);
    let account = quoted(name);
    let unit = quoted(&format!("{name}.service"));
    let quadlet = format!("/etc/containers/systemd/{name}.container");
    let wanted = told(name, &container.databases);
    let told = first_told(&wanted);
    [
        // Broken by moving the account to another id, which the container,
        // started in its range, does not follow.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "cp /etc/passwd /run/atomos-broken-passwd && sed -i \
                     's/^{name}:x:[0-9]*:/{name}:x:1:/' /etc/passwd"
                ),
                mends: "cp /run/atomos-broken-passwd /etc/passwd".to_owned(),
            },
            id: format!("containers:known_as/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!("{pid} && test \"$(stat -c %u /proc/$pid)\" = \"$(id -u {account})\""),
                ],
            },
        },
        // Broken by telling it something else: its Quadlet file changed and
        // the container started again from what the generator makes of it.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "cp {quadlet} /run/atomos-broken.container && sed -i \
                     's|^Environment={told}=.*|Environment={told}=postgresql:///elsewhere|' \
                     {quadlet} && systemctl daemon-reload && systemctl restart {unit}"
                ),
                mends: format!(
                    "cp /run/atomos-broken.container {quadlet} && systemctl daemon-reload && \
                     systemctl restart {unit}"
                ),
            },
            id: format!("containers:given/{name}"),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!("{pid} && {}", held(&wanted)),
                ],
            },
        },
    ]
}

/// The running app was told where its databases are (Q-214): what its
/// process's environment holds.
fn given(app: &App) -> Expectation {
    let name = &app.name.value;
    let account = app.account();
    let unit = quoted(&format!("{name}.service"));
    let wanted = told(account, &app.databases);
    let held = held(&wanted);
    let dropped = format!("/run/systemd/system/{name}.service.d/99-atomos-broken.conf");
    let told = first_told(&wanted);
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
            "postgres.connections",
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
            "postgres.slow",
            "log_min_duration_statement",
            milliseconds(postgres.slow(), "-1"),
            line(postgres.slow.as_ref().map(|slow| &slow.defined)),
            changed("log_min_duration_statement", "4321", &reloaded),
        ),
    ]
    .into_iter()
    .map(|(field, name, value, written, breaker)| Expectation {
        breaker,
        id: format!(
            "postgres:{}",
            field.strip_prefix("postgres.").unwrap_or(field)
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
    use crate::schema::Config;

    #[test]
    fn a_client_that_uses_no_database_is_claimed_reaching_none() {
        // Read as written, before level one refuses a client with no
        // database: nothing to connect to, so no connection is claimed.
        let config: Config = serde_saphyr::from_str(
            "name: gw\npostgres:\n  databases:\n    - name: wiki\n  clients:\n    - name: \
             reporting\n      reachable_from: [lan]\n      databases: []\n",
        )
        .expect("a configuration");
        let block = config.postgres.as_ref().expect("a block");
        let claims = clients_claims(&config, block, &["gw.office.example.com".to_owned()]);
        assert!(claims.is_empty(), "{claims:?}");
    }
}
