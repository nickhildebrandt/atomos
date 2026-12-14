// SPDX-License-Identifier: Apache-2.0

//! The `postgres` module (Q-141, Q-257): what it writes, read by Debian's
//! PostgreSQL itself. The server's configuration and the declared databases
//! are taken from an in-process build and given to `initdb`, `postgres` and
//! `psql` in a directory of the test's own, as the account that runs the
//! test -- whatever PostgreSQL the machine runs for itself is not touched.

mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;

/// A machine with two databases.
const DECLARED: &str = "postgres:\n  databases:\n    - name: wiki\n    - name: shop\n";

/// Where Debian keeps the programs of the major this module runs.
const PROGRAMS: &str = "/usr/lib/postgresql/17/bin";

/// A program of PostgreSQL's, run to its end: whether it worked, and what
/// it said.
fn ran(program: &str, arguments: &[&str]) -> (bool, String) {
    let out = std::process::Command::new(format!("{PROGRAMS}/{program}"))
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_journal::said(&error)));
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
    )
}

/// A directory of the test's own, with the build's configuration in it --
/// its paths the directory's -- the access and ident files, and the
/// declarations.
///
/// Under the system's temporary directory, not `CARGO_TARGET_TMPDIR`: the
/// server binds its socket in it by its path, which deep in a checkout is
/// longer than a socket's address holds (108 bytes).
fn prepared(built: &common::Built, test: &str) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-postgresql-{test}-"))
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    std::fs::create_dir_all(at.join("socket")).expect("a directory");
    let place = |name: &str| at.join(name).display().to_string();
    let configuration = built
        .text("/etc/atomos/postgresql/postgresql.conf")
        .replace("/var/lib/postgresql/17/main", &place("data"))
        .replace("/etc/atomos/postgresql", &at.display().to_string())
        .replace("/run/postgresql", &place("socket"));
    for (name, contents) in [
        ("postgresql.conf", configuration),
        (
            "pg_hba.conf",
            built.text("/etc/atomos/postgresql/pg_hba.conf"),
        ),
        (
            "pg_ident.conf",
            built.text("/etc/atomos/postgresql/pg_ident.conf"),
        ),
        (
            "databases.sql",
            built.text("/usr/lib/atomos/postgresql-databases.sql"),
        ),
    ] {
        std::fs::write(at.join(name), contents).expect("written");
    }
    // Its share of the memory, worked out by the build's own script as the
    // server's start does it, where the configuration reads it.
    let sharing = built
        .text("/usr/lib/atomos/postgresql-memory")
        .replace("/run/postgresql", &place("socket"));
    std::fs::write(at.join("sharing"), sharing).expect("written");
    let shared = std::process::Command::new("sh")
        .arg(place("sharing"))
        .output()
        .expect("sh runs");
    assert!(
        shared.status.success(),
        "the memory is shared out: {}",
        String::from_utf8_lossy(&shared.stderr)
    );
    temporary
}

/// The settings the configuration gives (Q-258), as the server holds them.
const SETTINGS: &str = "select string_agg(name || '=' || setting, ' ' order by name) from \
                        pg_settings where name in ('max_connections', 'statement_timeout', \
                        'log_min_duration_statement', 'shared_buffers')";

/// The shared buffers `percent` of this machine's memory comes to, in
/// PostgreSQL's whole pages of eight kibibytes, as the build's script works
/// it out from what the kernel says.
fn shared_pages(percent: u64) -> u64 {
    let getconf = |name: &str| -> u64 {
        String::from_utf8_lossy(
            &std::process::Command::new("getconf")
                .arg(name)
                .output()
                .expect("getconf runs")
                .stdout,
        )
        .trim()
        .parse()
        .expect("a number")
    };
    getconf("_PHYS_PAGES") * (getconf("PAGESIZE") / 1024) * percent / 100 / 8
}

#[test]
#[ignore = "an oracle: needs Debian's PostgreSQL 17, and the mechanism stage runs it"]
fn postgresql_reads_what_the_build_writes_and_declares_each_database() {
    let temporary = prepared(&common::built(DECLARED), "declared");
    let at = temporary.path();
    let place = |name: &str| at.join(name).display().to_string();
    let (made, said) = ran(
        "initdb",
        &[
            &format!("--pgdata={}", place("data")),
            "--auth-local=peer",
            "--auth-host=reject",
            "--encoding=UTF8",
            "--locale=C.UTF-8",
            "--no-instructions",
        ],
    );
    assert!(made, "initdb: {said}");
    let mut server = std::process::Command::new(format!("{PROGRAMS}/postgres"))
        .arg("-c")
        .arg(format!("config_file={}", place("postgresql.conf")))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("postgres runs");
    let socket = place("socket");
    let asked = |sql: &str| {
        ran(
            "psql",
            &[
                "--no-psqlrc",
                "--no-align",
                "--tuples-only",
                "--host",
                &socket,
                "--dbname=postgres",
                "--command",
                sql,
            ],
        )
    };
    let until = std::time::Instant::now() + Timeout::Start.duration();
    while !asked("select 1").0 && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    // Declared twice: the second time finds everything there, and does
    // nothing, as every boot after the first does.
    let declared: Vec<(bool, String)> = (0..2)
        .map(|_| {
            ran(
                "psql",
                &[
                    "--no-psqlrc",
                    "--quiet",
                    "--set=ON_ERROR_STOP=1",
                    "--host",
                    &socket,
                    "--dbname=postgres",
                    "--file",
                    &place("databases.sql"),
                ],
            )
        })
        .collect();
    let owners = asked(
        "select datname || ' ' || pg_get_userbyid(datdba) from pg_database \
         where datname in ('wiki', 'shop') order by datname",
    );
    let logins =
        asked("select count(*) from pg_roles where rolname like '%_owner' and rolcanlogin");
    let open = asked(
        "create role stranger login; \
         select has_database_privilege('stranger', 'wiki', 'connect')",
    );
    let listening = asked("show listen_addresses");
    // The configuration's settings where it gives none (Q-258), as the
    // server holds them: a share of the machine, as the kernel says, in
    // PostgreSQL's pages of eight kibibytes.
    let settings = asked(SETTINGS);
    let pages = shared_pages(12);
    let _ = std::process::Command::new("kill")
        .args(["-INT", &server.id().to_string()])
        .status();
    let _ = server.wait();
    for (worked, said) in &declared {
        assert!(worked, "the databases are declared: {said}");
    }
    assert_eq!(owners.1, "shop shop_owner\nwiki wiki_owner\n", "{owners:?}");
    assert_eq!(logins.1, "0\n", "no owner logs in: {logins:?}");
    assert!(
        open.1.ends_with("f\n"),
        "no database open to every role: {open:?}"
    );
    assert_eq!(listening.1, "\n", "no address listened on: {listening:?}");
    assert_eq!(
        settings.1,
        format!(
            "log_min_duration_statement=-1 max_connections=100 shared_buffers={pages} \
             statement_timeout=0\n"
        ),
        "{settings:?}"
    );
    assert!(
        Path::new(PROGRAMS).join("postgres").exists(),
        "the programs the build's units name"
    );
}

/// A machine whose server a client reaches over a network (Q-264).
const SERVED: common::Case<'static> = (
    OFFICE,
    "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\npostgres:\n  \
     databases:\n    - name: wiki\n  clients:\n    - name: reporting\n      reachable_from: \
     [lan]\n      databases:\n        - database: wiki\n",
);

/// The project of [`SERVED`] and [`USED`]: a network of the office's.
const OFFICE: &str = "domain: office.example.com\nnetworks:\n  - name: lan\n    range: \
                      192.168.10.0/24\n    vlan: 10\n";

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_server_under_its_ceiling() {
    // The ceiling the booted machine is held to
    // (`hardening:confined/atomos-postgresql.service`), asked of the unit the
    // build writes, offline, with the programs it names there: on its socket
    // alone, and reached over a network (Q-264).
    use atomos_config::expectations::{DATABASE_EXPOSURE, SERVED_DATABASE_EXPOSURE};
    for (built, ceiling) in [
        (common::built(DECLARED), DATABASE_EXPOSURE),
        (
            common::built_on(SERVED.0, SERVED.1),
            SERVED_DATABASE_EXPOSURE,
        ),
    ] {
        scored(&built, ceiling);
    }
}

/// The server's unit as `built` writes it, scored offline: under `ceiling`.
fn scored(built: &common::Built, ceiling: u32) {
    let unit = "atomos-postgresql.service";
    let temporary = tempfile::Builder::new()
        .prefix("atomos-postgresql-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    for program in [
        "usr/lib/postgresql/17/bin/postgres",
        "usr/lib/atomos/postgresql-cluster",
        "usr/lib/atomos/postgresql-memory",
    ] {
        let at = root.join(program);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, b"").expect("the program");
    }
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(
        units.join(unit),
        built.text(&format!("/etc/systemd/system/{unit}")),
    )
    .expect("the unit");
    let out = std::process::Command::new("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={ceiling}"))
        .arg(unit)
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(out.status.success(), "over {ceiling}: {score}\n{said}");
}

/// Two clients of one database over a network: one that writes it, one that
/// reads it -- with hyphens in every name, which every name may have and SQL
/// takes only quoted.
const USED: common::Case<'static> = (
    OFFICE,
    "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\npostgres:\n  \
     databases:\n    - name: team-notes\n  clients:\n    - name: note-keeper\n      \
     reachable_from: [lan]\n      databases:\n        - database: team-notes\n          \
     access: write\n    - name: note-seer\n      reachable_from: [lan]\n      databases:\n        \
     - database: team-notes\n          access: read\n",
);

/// The built configuration, served on the socket alone: what a test asks is
/// the roles, not the network or the TLS, whose certificates the keyring
/// issues at a boot.
fn on_the_socket_alone(file: &std::path::Path) {
    let configuration = std::fs::read_to_string(file).expect("written");
    assert!(
        configuration.contains("listen_addresses = '*'\n"),
        "{configuration}"
    );
    assert!(configuration.contains("\nssl = on\n"), "{configuration}");
    std::fs::write(
        file,
        configuration
            .replace("listen_addresses = '*'\n", "listen_addresses = ''\n")
            .replace("\nssl = on\n", "\nssl = off\n"),
    )
    .expect("written");
}

#[test]
#[ignore = "an oracle: needs Debian's PostgreSQL 17, and the mechanism stage runs it"]
fn each_client_works_in_its_database_as_it_is_given() {
    // Q-216, Q-264: the declarations as the build writes them, run by the
    // server, and each client's role logged in -- by `trust` in the test's
    // copy of the access file, as `cert` would need a certificate for each.
    // The writer works as the owner, and makes a table; the reader reads it,
    // as itself, and may not write it.
    let temporary = prepared(&common::built_on(USED.0, USED.1), "used");
    let at = temporary.path();
    let place = |name: &str| at.join(name).display().to_string();
    std::fs::write(at.join("pg_hba.conf"), "local\tall\tall\ttrust\n").expect("written");
    on_the_socket_alone(&at.join("postgresql.conf"));
    let (made, said) = ran(
        "initdb",
        &[
            &format!("--pgdata={}", place("data")),
            "--auth-local=trust",
            "--encoding=UTF8",
            "--locale=C.UTF-8",
            "--no-instructions",
        ],
    );
    assert!(made, "initdb: {said}");
    let mut server = std::process::Command::new(format!("{PROGRAMS}/postgres"))
        .arg("-c")
        .arg(format!("config_file={}", place("postgresql.conf")))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("postgres runs");
    let socket = place("socket");
    let as_role = |role: &str, database: &str, sql: &str| {
        ran(
            "psql",
            &[
                "--no-psqlrc",
                "--no-align",
                "--tuples-only",
                "--set=ON_ERROR_STOP=1",
                "--host",
                &socket,
                &format!("--username={role}"),
                &format!("--dbname={database}"),
                "--command",
                sql,
            ],
        )
    };
    let until = std::time::Instant::now() + Timeout::Start.duration();
    while !as_role(&whoami(), "postgres", "select 1").0 && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let declared = ran(
        "psql",
        &[
            "--no-psqlrc",
            "--quiet",
            "--set=ON_ERROR_STOP=1",
            "--host",
            &socket,
            &format!("--username={}", whoami()),
            "--dbname=postgres",
            "--file",
            &place("databases.sql"),
        ],
    );
    let writer = as_role("note-keeper", "team-notes", "select current_user");
    let made = as_role(
        "note-keeper",
        "team-notes",
        "create table note (said text); insert into note values ('kept')",
    );
    let read = as_role(
        "note-seer",
        "team-notes",
        "select current_user || ' ' || said from note",
    );
    let wrote = as_role(
        "note-seer",
        "team-notes",
        "insert into note values ('not hers')",
    );
    let _ = std::process::Command::new("kill")
        .args(["-INT", &server.id().to_string()])
        .status();
    let _ = server.wait();
    assert!(declared.0, "declared: {declared:?}");
    assert_eq!(
        writer.1, "team-notes_owner\n",
        "the writer works as the owner"
    );
    assert!(made.0, "and makes a table: {made:?}");
    assert_eq!(
        read.1, "note-seer kept\n",
        "the reader reads it, as itself: {read:?}"
    );
    assert!(!wrote.0, "and may not write it: {wrote:?}");
}

/// The account that runs the test, which `initdb` makes the superuser.
fn whoami() -> String {
    String::from_utf8(
        std::process::Command::new("id")
            .arg("-un")
            .output()
            .expect("id runs")
            .stdout,
    )
    .expect("a name")
    .trim()
    .to_owned()
}

/// A sandbox that does, installing PostgreSQL, what Debian's scripts do: dpkg
/// records the packages and the units they ship, and `postgresql-common`'s
/// script enables `postgresql.service`, with deb-systemd-helper's record of
/// it.
struct DebiansScript;

impl atomos_modulekit::sandbox::Sandbox for DebiansScript {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(
        &self,
        image: &mut atomos_modulekit::rootfs::Rootfs,
        commands: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        use atomos_modulekit::rootfs::{Content, Entry};
        // The module asks for `postgresql`, a plain list for `postgresql-17`.
        if !common::sandboxes::handed(commands)
            .iter()
            .any(|name| name == "postgresql" || name == "postgresql-17")
        {
            return Ok(());
        }
        let record = "var/lib/systemd/deb-systemd-helper-enabled";
        let link = "etc/systemd/system/multi-user.target.wants/postgresql.service";
        let mut entries = image.entries().clone();
        let mut put = |path: &str, entry: Entry| {
            let mut parent = std::path::Path::new(path).parent();
            while let Some(directory) = parent.filter(|directory| !directory.as_os_str().is_empty())
            {
                entries
                    .entry(directory.display().to_string())
                    .or_insert_with(|| Entry::directory(0o755));
                parent = directory.parent();
            }
            entries.insert(path.to_owned(), entry);
        };
        let status = format!(
            "{}\nPackage: postgresql-17\nStatus: install ok installed\nDepends: postgresql-common\n\
             Version: 17.6-1\n\nPackage: postgresql-common\nStatus: install ok installed\n\
             Version: 278\n",
            String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
        );
        put("var/lib/dpkg/status", Entry::file(status, 0o644));
        put(
            "var/lib/dpkg/info/postgresql-common.list",
            Entry::file("/usr/lib/systemd/system/postgresql.service\n", 0o644),
        );
        put(
            "usr/lib/systemd/system/postgresql.service",
            Entry::file("[Unit]\n", 0o644),
        );
        put(
            &format!("{record}/postgresql.service.dsh-also"),
            Entry::file(format!("/{link}\n"), 0o644),
        );
        put(
            &format!("{record}/multi-user.target.wants/postgresql.service"),
            Entry::file("", 0o644),
        );
        put(
            link,
            Entry {
                content: Content::Symlink("/usr/lib/systemd/system/postgresql.service".to_owned()),
                ..Entry::file("", 0o777)
            },
        );
        image
            .undergo(&[], entries.into_iter().collect())
            .map_err(|error| atomos_modulekit::sandbox::Refusal(atomos_journal::said(&error)))
    }
}

/// What the build says of the units it left disabled, for `source` built
/// with [`DebiansScript`].
fn noticed(source: &str) -> (atomos_modulekit::rootfs::Rootfs, Vec<String>) {
    let config = common::alone(source);
    let registry = atomos_modules::registry().expect("it registers");
    let plan =
        atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
            .expect("a plan");
    let image = common::build_config(&config, &DebiansScript);
    let notices = atomos_engine::disabled::notices(&config, &plan, &registry, &image)
        .into_iter()
        .map(|notice| notice.text)
        .collect();
    (image, notices)
}

#[test]
fn the_module_s_server_is_enabled_and_debian_s_unit_is_not() {
    // A service runs only through a module (Q-398): the package facility
    // takes back what Debian's script enabled, and the module's own unit,
    // written after the install, starts the server.
    let (image, notices) = noticed(DECLARED);
    assert!(
        enabling_in(&image, "atomos-postgresql.service"),
        "the module's server starts"
    );
    assert!(
        !enabling_in(&image, "postgresql.service"),
        "Debian's unit is left disabled"
    );
    assert!(
        image.exists("/var/lib/systemd/deb-systemd-helper-enabled/postgresql.service.dsh-also")
    );
    // Nothing asked for the package by name in `packages`: nothing to say.
    assert_eq!(notices, Vec::<String>::new());

    // Named in `packages` as well, beside the block: the module decides the
    // unit, so the build has nothing to say of it.
    let (_, notices) = noticed(&format!("{DECLARED}packages:\n  - postgresql-17\n"));
    assert_eq!(notices, Vec::<String>::new());

    // As a plain package alone, the build says so, naming the module.
    let (image, notices) = noticed("packages:\n  - postgresql-17\n");
    assert!(!enabling_in(&image, "postgresql.service"));
    assert_eq!(
        notices,
        [
            "postgresql-17 brings postgresql.service (from postgresql-common); it is left disabled \
          -- the `postgres` module runs it"
        ]
    );
}

/// Whether a link in a `.wants` directory of `image` starts `unit`.
fn enabling_in(image: &atomos_modulekit::rootfs::Rootfs, unit: &str) -> bool {
    image.entries().keys().any(|path| {
        path.starts_with("etc/systemd/system/") && path.ends_with(&format!(".wants/{unit}"))
    })
}
