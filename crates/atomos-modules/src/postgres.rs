// SPDX-License-Identifier: Apache-2.0

//! `postgres` — the machine's PostgreSQL (Q-141, Q-257): Debian's programs,
//! run by units of atomos's own.
//!
//! ## What this module decides, and no caller can
//!
//! - **A socket, and no port** (master prompt §20): the server listens on no
//!   address, and is reached through `/run/postgresql` alone, by `peer` -- the
//!   account a client runs as is the role it is. The access file says that
//!   and nothing else: no `trust`, no password over a socket.
//! - **The configuration is the build's**: `postgresql.conf`, the access file
//!   and the ident file under `/etc/atomos/postgresql/`, read where the build
//!   wrote them, so a claim reads what the server reads. Debian's cluster
//!   directory under `/etc/postgresql/` is not made.
//! - **Every line in the journal** (§12): the server writes to its standard
//!   error, which systemd keeps. Debian's `pg_ctlcluster` writes a log file
//!   under `/var/log/postgresql/`, which the journal rule forbids, so the
//!   server is run by a unit of this module's, `Type=notify`, and told to
//!   stop as PostgreSQL's own documentation writes its unit.
//! - **The data area is made at the first boot that finds it empty**, by
//!   `initdb` -- the one thing a first boot makes that belongs nowhere else
//!   (master prompt §14) -- on the first pool, in a subvolume of its own; and
//!   a data area of another major is left as it is, and the server is not
//!   started, naming both (Q-141).
//! - **What the package's scripts make in the build is taken out again**: the
//!   cluster `pg_createcluster` made, its log, and the snakeoil key `ssl-cert`
//!   made, which would be the same in every image (§12a) -- as the SSH host
//!   keys are.
//! - **Each declared database, and the role that owns it**, logging in as
//!   nobody (Q-216), made at every boot where missing and never dropped; no
//!   database is open to every role.
//! - **No code compiled at run time** (`jit = off`): compiling a query makes
//!   memory writable and then executable, which every unit here forbids.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::postgres::{self, DECLARING};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd::{self, Directories, Kind, Network, Restart, Service, Stopped, User};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "postgres";

/// What is installed: Debian's PostgreSQL, whose major moves with the
/// release (Q-141).
const PACKAGE: &str = "postgresql";

/// The major of each Debian release this module knows, by the codename its
/// `os-release` says. The module reads the release out of the image, as the
/// package module does, and a release it does not know is refused rather than
/// guessed at.
const MAJORS: [(&str, u32); 1] = [("trixie", 17)];

/// The account Debian's package makes, which the server runs as.
const ACCOUNT: &str = "postgres";

/// The server's unit; the one that declares the databases is the schema's
/// [`DECLARING`], which what uses them waits for.
const SERVER: &str = "atomos-postgresql";

/// Where the build writes what the server reads.
const CONFIGURATION: &str = "/etc/atomos/postgresql";

/// What makes the data area at the first boot that finds it empty.
const CLUSTER: &str = "/usr/lib/atomos/postgresql-cluster";

/// What declares the databases and their owners.
const DECLARED: &str = "/usr/lib/atomos/postgresql-databases.sql";

/// Debian's unit, which runs every cluster through `pg_ctlcluster`.
const DEBIANS: &str = "postgresql.service";

/// The step's input that names the databases, a line each.
const DATABASES: &str = "databases";

/// The step's input that names the pool the data is kept on.
const KEPT: &str = "kept_on";

/// The step's input that names what each app is given: its role, the
/// database and `read` or `write`, a line each.
const CONNECTORS: &str = "connectors";

/// The module.
#[derive(Debug)]
pub struct Postgres;

impl Module for Postgres {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(block) = &config.postgres else {
            return Ok(Vec::new());
        };
        let names: Vec<&str> = block
            .value
            .databases
            .iter()
            .map(|database| database.name.value.as_str())
            .collect();
        let step = apt::installing(
            Step::new(
                ID,
                format!("Serve PostgreSQL's databases: {}", names.join(", ")),
            ),
            [PACKAGE],
        )
        .declared("postgres", atomos_config::schema::at(block))
        .with(DATABASES, names.join("\n"));
        // Each role and what it uses: an app's account's, and a container's
        // own name's -- the account the machine has for the id it runs as
        // (Q-262).
        let users = config
            .apps
            .iter()
            .map(|app| (app.account(), &app.databases))
            .chain(
                config
                    .containers
                    .iter()
                    .map(|container| (container.name.value.as_str(), &container.databases)),
            );
        let connectors: Vec<String> = users
            .flat_map(|(role, databases)| {
                databases.iter().map(move |used| {
                    let access = if used.writes() { "write" } else { "read" };
                    format!("{role}\t{}\t{access}", used.name.value)
                })
            })
            .collect();
        let step = if connectors.is_empty() {
            step
        } else {
            step.with(CONNECTORS, connectors.join("\n"))
        };
        Ok(vec![match config.postgres_pool() {
            Some(pool) => step.with(KEPT, pool.name.value.clone()),
            None => step,
        }])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let databases: Vec<&str> = step
            .inputs
            .get(DATABASES)
            .map(|names| names.lines().collect())
            .unwrap_or_default();
        if databases.is_empty() {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no database in it, which the planner does not produce"
                    .to_owned(),
            });
        }
        let major = major(build.image)?;
        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;
        take_away_what_the_package_brought(build.image, major)?;
        systemd::disable(build.image, DEBIANS, "multi-user.target")?;
        for (name, contents, because) in [
            (
                "postgresql.conf",
                configuration(major),
                "PostgreSQL's configuration, whole (postgres, Q-141)",
            ),
            (
                "pg_hba.conf",
                ACCESS.to_owned(),
                "who reaches which database, and how: the socket, by peer, and nothing else",
            ),
            (
                "pg_ident.conf",
                IDENT.to_owned(),
                "no account is mapped to a role of another name",
            ),
        ] {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: format!("{CONFIGURATION}/{name}"),
                    contents,
                    because: because.to_owned(),
                },
            )?;
        }
        build
            .image
            .write(CLUSTER, cluster(major).as_bytes(), 0o755)
            .map_err(|error| Error::tree(ID, "the script that makes the data area", error))?;
        // SQL, whose comments begin with two dashes: the header is its own.
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: DECLARED.to_owned(),
                contents: declared(
                    &databases,
                    &step
                        .inputs
                        .get(CONNECTORS)
                        .map(|lines| lines.lines().filter_map(connector).collect::<Vec<_>>())
                        .unwrap_or_default(),
                ),
                because: "the databases postgres.databases declares, each with the role that \
                          owns it"
                    .to_owned(),
            },
        )?;
        let kept: Vec<String> = step
            .inputs
            .get(KEPT)
            .map(|_| postgres::DIRECTORY.to_owned())
            .into_iter()
            .collect();
        systemd::install(build.image, &server(major, kept))?;
        systemd::install(build.image, &declaring(major))
    }
}

/// The major the image's release brings, by the codename its `os-release`
/// says.
fn major(image: &Rootfs) -> Result<u32, Error> {
    let release = apt::suite_of(image)?;
    MAJORS
        .iter()
        .find(|(codename, _)| *codename == release)
        .map(|(_, major)| *major)
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: format!(
                "the image is Debian {release}, whose PostgreSQL this module does not know: it \
                 knows {}",
                MAJORS
                    .iter()
                    .map(|(codename, major)| format!("{codename}'s, {major}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })
}

/// The data area of `major`, as Debian lays one out: under the account's
/// home, by major and cluster.
fn data(major: u32) -> String {
    format!("{}/{major}/main", postgres::DIRECTORY)
}

/// Take out what the package's maintainer scripts made in the build sandbox,
/// which is not a machine: the cluster `pg_createcluster` made -- its
/// configuration, its data and its log -- and the snakeoil key and
/// certificate `ssl-cert` made, with the link that names the certificate by
/// its hash. Each would be the same in every image built from this
/// configuration.
fn take_away_what_the_package_brought(image: &mut Rootfs, major: u32) -> Result<(), Error> {
    let snakeoil = "ssl-cert-snakeoil.pem";
    let mut doomed: Vec<String> = vec![
        format!("/etc/postgresql/{major}"),
        format!("{}/{major}", postgres::DIRECTORY),
        "/var/log/postgresql".to_owned(),
        "/etc/ssl/private/ssl-cert-snakeoil.key".to_owned(),
        format!("/etc/ssl/certs/{snakeoil}"),
    ];
    doomed.extend(
        image
            .entries()
            .iter()
            .filter(|(path, entry)| {
                path.starts_with("etc/ssl/certs/")
                    && matches!(
                        &entry.content,
                        atomos_modulekit::rootfs::Content::Symlink(target) if target == snakeoil
                    )
            })
            .map(|(path, _)| format!("/{path}")),
    );
    for path in doomed {
        if image.exists(&path) {
            image.remove(&path).map_err(|error| {
                Error::tree(
                    ID,
                    format!("taking {path} out again, which the package made"),
                    error,
                )
            })?;
        }
    }
    Ok(())
}

/// The server's configuration, whole.
fn configuration(major: u32) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "data_directory = '{}'", data(major));
    let _ = writeln!(out, "hba_file = '{CONFIGURATION}/pg_hba.conf'");
    let _ = writeln!(out, "ident_file = '{CONFIGURATION}/pg_ident.conf'");
    out.push_str(
        "cluster_name = 'atomos'\n\
         \n\
         # A socket, and no port (master prompt §20): reached through /run/postgresql\n\
         # alone, by the account a client runs as.\n\
         listen_addresses = ''\n",
    );
    let _ = writeln!(out, "unix_socket_directories = '{}'", postgres::SOCKET);
    out.push_str(
        "ssl = off\n\
         password_encryption = scram-sha-256\n\
         \n\
         # Every line in the journal (§12): to standard error, which systemd keeps, and\n\
         # no log file; systemd says when and which process, the line who and where.\n\
         log_destination = 'stderr'\n\
         logging_collector = off\n\
         log_line_prefix = '%q%u@%d '\n\
         \n\
         # No code compiled at run time: it makes memory writable and then executable,\n\
         # which the unit forbids. And no huge pages to look for, which the unit's\n\
         # view of the machine does not show.\n\
         jit = off\n\
         huge_pages = off\n",
    );
    out
}

/// Who reaches which database, and how.
const ACCESS: &str = "# The socket alone, by peer: the account a client runs as is the role it is.\n\
                      # No host line, as the server listens on no address, and never trust.\n\
                      local\tall\tall\tpeer\n";

/// No account mapped to a role of another name.
const IDENT: &str = "# Empty: an account reaches PostgreSQL as the role of its own name, or not.\n";

/// What makes the data area at the first boot that finds it empty -- and
/// refuses one of another major, which is left as it is (Q-141).
fn cluster(major: u32) -> String {
    let home = postgres::DIRECTORY;
    let data = data(major);
    format!(
        "#!/bin/sh\n\
         # Written by atomos: the data area of PostgreSQL {major}, made where none is\n\
         # (postgres, Q-141). One of another major is left as it is, and the server is\n\
         # not started: the upgrade is designed when a Debian release brings one.\n\
         set -eu\n\
         for found in {home}/*/main/PG_VERSION; do\n\
         \t[ -f \"$found\" ] || continue\n\
         \twas=$(cat \"$found\")\n\
         \tif [ \"$was\" != {major} ]; then\n\
         \t\techo \"$found says PostgreSQL $was, and this image runs {major}: the data is left as it is, and the server is not started\" >&2\n\
         \t\texit 1\n\
         \tfi\n\
         done\n\
         [ -f {data}/PG_VERSION ] && exit 0\n\
         mkdir -p {data}\n\
         exec /usr/lib/postgresql/{major}/bin/initdb --pgdata={data} --auth-local=peer --auth-host=reject --encoding=UTF8 --locale=C.UTF-8 --no-instructions\n"
    )
}

/// One line of the connectors' input: the role, the database, and whether
/// it writes.
fn connector(line: &str) -> Option<(&str, &str, bool)> {
    let mut fields = line.split('\t');
    let (role, database, access) = (fields.next()?, fields.next()?, fields.next()?);
    Some((role, database, access == "write"))
}

/// The databases and their owners, made where missing, at every boot; no
/// database open to every role, and nothing ever dropped -- and each app's
/// role, given what it uses: a writer works as the database's owner (Q-216),
/// a reader reads what is there and what the owner makes there after.
fn declared(databases: &[&str], connectors: &[(&str, &str, bool)]) -> String {
    let mut out = String::from(
        "-- Written by atomos: the databases postgres.databases declares (Q-141).\n\
         -- Changes here are replaced on the next build; change the configuration instead.\n\
         -- Made where missing, at every boot: a role that owns each database and logs\n\
         -- in as nobody (Q-216), and the database. Nothing is ever dropped.\n",
    );
    for name in databases {
        let owner = format!("{name}_owner");
        let _ = write!(
            out,
            "\nSELECT format('CREATE ROLE %I NOLOGIN', '{owner}')\n\
             \x20 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{owner}')\\gexec\n\
             SELECT format('CREATE DATABASE %I OWNER %I', '{name}', '{owner}')\n\
             \x20 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{name}')\\gexec\n\
             REVOKE ALL ON DATABASE \"{name}\" FROM PUBLIC;\n"
        );
    }
    for (role, database, writes) in connectors {
        let owner = format!("{database}_owner");
        let _ = write!(
            out,
            "\n-- {role}, an app's or a container's account, {} {database}.\n\
             SELECT format('CREATE ROLE %I LOGIN', '{role}')\n\
             \x20 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}')\\gexec\n\
             GRANT CONNECT ON DATABASE \"{database}\" TO \"{role}\";\n",
            if *writes { "writing" } else { "reading" }
        );
        if *writes {
            let _ = write!(
                out,
                "GRANT \"{owner}\" TO \"{role}\";\n\
                 ALTER ROLE \"{role}\" IN DATABASE \"{database}\" SET role = '{owner}';\n"
            );
        } else {
            let _ = write!(
                out,
                "\\connect \"{database}\"\n\
                 GRANT USAGE ON SCHEMA public TO \"{role}\";\n\
                 GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{role}\";\n\
                 ALTER DEFAULT PRIVILEGES FOR ROLE \"{owner}\" IN SCHEMA public GRANT SELECT ON \
                 TABLES TO \"{role}\";\n\
                 \\connect postgres\n"
            );
        }
    }
    out
}

/// The server: Debian's `postgres`, run as its account, ready when it says
/// so, and stopped as it asks to be -- after the data area is made where
/// none is, on the pool where it is kept.
fn server(major: u32, kept: Vec<String>) -> Service {
    let program = format!("/usr/lib/postgresql/{major}/bin/postgres");
    let configuration = format!("config_file={CONFIGURATION}/postgresql.conf");
    Service {
        kind: Kind::Notify,
        user: User::Fixed(ACCOUNT.to_owned()),
        restart: Restart::OnFailure,
        stopped: Stopped::AsADatabase,
        network: Network::Unix,
        directories: Directories {
            state: vec!["postgresql".to_owned()],
            runtime: vec!["postgresql".to_owned()],
            ..Directories::default()
        },
        start_before: vec![vec![CLUSTER.to_owned()]],
        mounts: kept,
        ..Service::new(
            SERVER,
            "PostgreSQL, serving the databases the configuration declares",
        )
        .running(&[&program, "-c", &configuration])
    }
    .wanted_by("multi-user.target")
}

/// What declares the databases, once the server answers, as its superuser
/// over the socket.
fn declaring(major: u32) -> Service {
    let psql = format!("/usr/lib/postgresql/{major}/bin/psql");
    Service {
        kind: Kind::Oneshot,
        user: User::Fixed(ACCOUNT.to_owned()),
        restart: Restart::Never,
        network: Network::Unix,
        requires: vec![format!("{SERVER}.service")],
        after: vec![format!("{SERVER}.service")],
        ..Service::new(
            DECLARING,
            "The databases the configuration declares, and the roles that own them",
        )
        .running(&[
            &psql,
            "--no-psqlrc",
            "--quiet",
            "--set=ON_ERROR_STOP=1",
            "--dbname=postgres",
            "--file",
            DECLARED,
        ])
    }
    .wanted_by("multi-user.target")
}

#[cfg(test)]
mod tests {
    use super::{cluster, configuration, declared};

    #[test]
    fn the_server_listens_on_nothing_and_says_everything_to_the_journal() {
        let written = configuration(17);
        for line in [
            "data_directory = '/var/lib/postgresql/17/main'\n",
            "listen_addresses = ''\n",
            "unix_socket_directories = '/run/postgresql'\n",
            "logging_collector = off\n",
            "jit = off\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
    }

    #[test]
    fn a_data_area_of_another_major_is_left_alone_and_none_is_made() {
        let script = cluster(17);
        assert!(script.contains("if [ \"$was\" != 17 ]"), "{script}");
        assert!(
            script.contains("--pgdata=/var/lib/postgresql/17/main --auth-local=peer"),
            "{script}"
        );
    }

    #[test]
    fn each_database_is_made_where_missing_and_closed_to_every_role() {
        let sql = declared(&["wiki", "shop"], &[]);
        for line in [
            "WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'wiki_owner')\\gexec\n",
            "SELECT format('CREATE DATABASE %I OWNER %I', 'shop', 'shop_owner')\n",
            "REVOKE ALL ON DATABASE \"wiki\" FROM PUBLIC;\n",
        ] {
            assert!(sql.contains(line), "{line:?} in:\n{sql}");
        }
        assert!(
            sql.lines()
                .filter(|line| !line.starts_with("--"))
                .all(|line| !line.to_ascii_uppercase().contains("DROP")),
            "nothing is ever dropped:\n{sql}"
        );
    }
}
