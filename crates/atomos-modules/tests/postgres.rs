// SPDX-License-Identifier: Apache-2.0

//! The `postgres` module (Q-141, Q-257): what it writes, read by Debian's
//! PostgreSQL itself. The server's configuration and the declared databases
//! are taken from an in-process build and given to `initdb`, `postgres` and
//! `psql` in a directory of the test's own, as the account that runs the
//! test -- whatever PostgreSQL the machine runs for itself is not touched.

mod base;

use std::path::Path;

/// A machine with two databases.
const DECLARED: &str = "name: gw\npostgres:\n  databases:\n    - name: wiki\n    - name: shop\n";

/// Where Debian keeps the programs of the major this module runs.
const PROGRAMS: &str = "/usr/lib/postgresql/17/bin";

/// A file of the build's, as text.
fn written(built: &base::Built, path: &str) -> String {
    String::from_utf8(built.image.read(path).expect("written").to_vec()).expect("text")
}

/// A program of PostgreSQL's, run to its end: whether it worked, and what
/// it said.
fn ran(program: &str, arguments: &[&str]) -> (bool, String) {
    let out = std::process::Command::new(format!("{PROGRAMS}/{program}"))
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{program} runs: {error}"));
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
    )
}

/// A directory of the test's own, with the build's configuration in it --
/// its paths the directory's -- the access and ident files, and the
/// declarations.
fn prepared(built: &base::Built) -> std::path::PathBuf {
    let at = std::env::temp_dir().join(format!("atomos-postgresql-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(at.join("socket")).expect("a directory");
    let place = |name: &str| at.join(name).display().to_string();
    let configuration = written(built, "/etc/atomos/postgresql/postgresql.conf")
        .replace("/var/lib/postgresql/17/main", &place("data"))
        .replace("/etc/atomos/postgresql", &at.display().to_string())
        .replace("/run/postgresql", &place("socket"));
    for (name, contents) in [
        ("postgresql.conf", configuration),
        (
            "pg_hba.conf",
            written(built, "/etc/atomos/postgresql/pg_hba.conf"),
        ),
        (
            "pg_ident.conf",
            written(built, "/etc/atomos/postgresql/pg_ident.conf"),
        ),
        (
            "databases.sql",
            written(built, "/usr/lib/atomos/postgresql-databases.sql"),
        ),
    ] {
        std::fs::write(at.join(name), contents).expect("written");
    }
    at
}

#[test]
#[ignore = "an oracle: needs Debian's PostgreSQL 17, and the mechanism stage runs it"]
fn postgresql_reads_what_the_build_writes_and_declares_each_database() {
    let at = prepared(&base::built(DECLARED));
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
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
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
    let _ = std::process::Command::new("kill")
        .args(["-INT", &server.id().to_string()])
        .status();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&at);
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
    assert!(
        Path::new(PROGRAMS).join("postgres").exists(),
        "the programs the build's units name"
    );
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_server_under_its_ceiling() {
    // The ceiling the booted machine is held to
    // (`hardening:confined/atomos-postgresql.service`), asked of the unit the
    // build writes, offline, with the programs it names there.
    use atomos_config::expectations::DATABASE_EXPOSURE;
    let built = base::built(DECLARED);
    let unit = "atomos-postgresql.service";
    let root = std::env::temp_dir().join(format!("atomos-postgresql-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for program in [
        "usr/lib/postgresql/17/bin/postgres",
        "usr/lib/atomos/postgresql-cluster",
    ] {
        let at = root.join(program);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, b"").expect("the program");
    }
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(
        units.join(unit),
        written(&built, &format!("/etc/systemd/system/{unit}")),
    )
    .expect("the unit");
    let out = std::process::Command::new("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={DATABASE_EXPOSURE}"))
        .arg(unit)
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let _ = std::fs::remove_dir_all(&root);
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(out.status.success(), "over {DATABASE_EXPOSURE}: {score}");
}
