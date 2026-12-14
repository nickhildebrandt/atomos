// SPDX-License-Identifier: Apache-2.0

//! Former spellings (Q-331): a field rebuilt for rules that hold together is
//! read once more as it was spelt, as what that meant -- said as the warning
//! `former-spelling` at its line, refused beside its successor naming both
//! lines, and nothing said where the file writes the successor alone. One
//! case for each row of the rulebook's former spellings a machine's own file
//! may write; a project's are in `project.rs`.

mod common;

use atomos_config::error::Error;
use atomos_config::read;
use atomos_config::schema::Config;

use common::caveats::former_spellings;

/// One former spelling, every way a file may write it.
struct Former<'a> {
    /// The file in the former spelling.
    old: &'a str,
    /// The file in the spelling it is read as.
    new: &'a str,
    /// The file with both: the former spelling on `lines.0`, its successor
    /// on `lines.1`.
    both: &'a str,
    lines: (u64, u64),
    /// The former field and its successor, as a refusal names them.
    fields: (&'a str, &'a str),
    /// What the warning says of the former file.
    said: &'a str,
}

/// `former` read, said, refused beside its successor and silent without it;
/// `check` holds of what the former file and the successor's are read as.
fn holds(former: &Former<'_>, check: impl Fn(&Config)) {
    let old = read("test.yaml", former.old)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    check(&old);
    assert_eq!(former_spellings(&old), [former.said]);
    let new = read("test.yaml", former.new)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    check(&new);
    assert_eq!(new.translated, []);
    assert_eq!(former_spellings(&new), Vec::<String>::new());
    let Err(Error::Contradiction(both)) = read("test.yaml", former.both) else {
        panic!("both spellings refused: {}", former.both);
    };
    assert_eq!(
        (
            (both.primary.field.as_str(), both.primary.location.line),
            (
                both.related[0].field.as_str(),
                both.related[0].location.line
            )
        ),
        (
            (former.fields.0, former.lines.0),
            (former.fields.1, former.lines.1)
        )
    );
    assert!(
        both.remedy.starts_with("keep `"),
        "{}: {}",
        former.fields.0,
        both.remedy
    );
}

/// A machine with a pool, `subvolume` the lines of its one subvolume, each
/// at six spaces.
fn pooled(subvolume: &str) -> String {
    format!(
        "name: t\nstorage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        \
         - name: srv\n{subvolume}"
    )
}

#[test]
fn a_subvolume_s_mount_is_read_as_its_path() {
    holds(
        &Former {
            old: &pooled("          mount: /srv\n"),
            new: &pooled("          path: /srv\n"),
            both: &pooled("          mount: /srv\n          path: /srv\n"),
            lines: (8, 9),
            fields: (
                "storage.pools.subvolumes.mount",
                "storage.pools.subvolumes.path",
            ),
            said: "storage.pools.subvolumes.mount, line 8: `mount: /srv` is a former spelling, \
                   read as `path: /srv`; write that instead",
        },
        |config| {
            let mounted = config.storage.as_ref().expect("storage").mounted();
            assert_eq!(
                mounted
                    .iter()
                    .map(|one| (one.path.as_str(), one.said.line))
                    .collect::<Vec<_>>(),
                [("/srv", 8)],
                "at the line it is written on"
            );
            assert!(
                config.storage.as_ref().expect("storage").pools[0].subvolumes[0]
                    .mount
                    .is_none(),
                "read, and taken out"
            );
        },
    );
}

#[test]
fn a_subvolume_with_neither_its_path_nor_its_former_spelling_is_refused() {
    let Err(Error::Invalid(invalid)) = read("test.yaml", &pooled("")) else {
        panic!("a subvolume mounted nowhere");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("storage.pools.subvolumes.path", 7),
        "said at the subvolume's name"
    );
    assert_eq!(invalid.problem, "an entry without its `path`");
}

/// The project of one machine, `t`, and the target its backup names.
const BACKED_UP_PROJECT: &str = "name: office\nsites:\n  - name: here\n    timezone: UTC\n\
                                 machines:\n  - name: t\n    instances: one\nbackups:\n  - name: \
                                 nas\n    to: sftp://restic@192.0.2.10/srv/restic\n    host_key: \
                                 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\n";

/// A machine of [`BACKED_UP_PROJECT`] with a pool and a backup, `every`
/// written as it says, read and assembled.
fn backed_up(every: &str) -> Result<Config, Error> {
    use atomos_config::project;
    let read = project::read(project::FILE, BACKED_UP_PROJECT)?;
    let entry = &read.machines[0];
    let file = entry.file();
    let source = format!(
        "vault:\n  unlock: passphrase\nstorage:\n  pools:\n    - name: data\n      disks: 1\n      \
         mirrored: false\n      subvolumes:\n        - name: srv\n          path: \
         /srv\nbackup:\n  to: nas\n  key: vault:backup-ssh\n  repository: \
         vault:backup-repository\n{every}"
    );
    let machine = project::machine(&file, &source, entry)?;
    project::assemble(&read, project::FILE, entry, machine, &file)
}

#[test]
fn a_backup_s_daily_and_weekly_are_read_as_a_day_and_a_week() {
    for (word, days, calendar) in [("daily", 1, "daily"), ("weekly", 7, "weekly")] {
        let old = backed_up(&format!("  every: {word}\n"))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let backup = old.backup.as_ref().expect("a backup");
        assert_eq!(
            (backup.days(), backup.calendar().as_str()),
            (days, calendar)
        );
        assert_eq!(
            backup.every.as_ref().map(|every| every.defined.line()),
            Some(15),
            "at the line it is written on"
        );
        assert_eq!(
            former_spellings(&old),
            [format!(
                "backup.every, line 15: `every: {word}` is a former spelling, read as `every: \
                 {days}d`; write that instead"
            )]
        );
        let new = backed_up(&format!("  every: {days}d\n"))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(
            new.backup
                .as_ref()
                .map(atomos_config::schema::backup::Backup::days),
            Some(days)
        );
        assert_eq!(new.translated, []);
    }
    // A key YAML holds once: the former word and the duration cannot both be
    // written, and the parser says so.
    assert!(matches!(
        backed_up("  every: daily\n  every: 1d\n"),
        Err(Error::Parse { .. })
    ));
}

#[test]
fn a_backup_is_made_every_whole_number_of_days_up_to_thirty() {
    for (every, days, calendar) in [
        ("", 1, "daily"),
        ("1d", 1, "daily"),
        ("24h", 1, "daily"),
        ("7d", 7, "weekly"),
        ("2d", 2, "*-*-1/2"),
        ("30d", 30, "*-*-1/30"),
    ] {
        let written = if every.is_empty() {
            String::new()
        } else {
            format!("  every: {every}\n")
        };
        let config =
            backed_up(&written).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let backup = config.backup.as_ref().expect("a backup");
        assert_eq!(
            (backup.days(), backup.calendar().as_str()),
            (days, calendar),
            "{every}"
        );
    }
    for refused in ["12h", "36h", "31d", "90d"] {
        let Err(Error::Invalid(invalid)) = backed_up(&format!("  every: {refused}\n")) else {
            panic!("{refused} refused");
        };
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            ("backup.every", 15),
            "{refused}"
        );
        assert_eq!(
            invalid.expected,
            "a duration in whole days, 1d to 30d: 1d, 7d"
        );
    }
    // Neither a duration nor a former word is no interval at all.
    assert!(matches!(
        backed_up("  every: monthly\n"),
        Err(Error::Parse { .. })
    ));
}

/// A machine that lets `nick` in over SSH, `grant` the lines of its one
/// grant, each at six spaces.
fn granted(grant: &str) -> String {
    format!(
        "name: t\nusers:\n  - name: nick\nnetworks:\n  - name: lan\n    role: consumer\n    \
         address: dhcp\nssh:\n  reachable_from: [lan]\n  users:\n    - keys: [generate]\n\
         {grant}"
    )
}

#[test]
fn an_ssh_grant_s_name_is_read_as_its_user() {
    holds(
        &Former {
            old: &granted("      name: nick\n"),
            new: &granted("      user: nick\n"),
            both: &granted("      name: nick\n      user: nick\n"),
            lines: (12, 13),
            fields: ("ssh.users.name", "ssh.users.user"),
            said: "ssh.users.name, line 12: `name: nick` is a former spelling, read as `user: \
                   nick`; write that instead",
        },
        |config| {
            let grant = &config.ssh.as_ref().expect("ssh").users.value[0];
            assert_eq!(
                (grant.user.value.as_str(), grant.user.defined.line()),
                ("nick", 12)
            );
            assert!(grant.name.is_none(), "read, and taken out");
        },
    );
    let Err(Error::Invalid(invalid)) = read("test.yaml", &granted("")) else {
        panic!("a grant of nobody");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("ssh.users.user", 11),
        "said at its keys"
    );
}

/// A machine whose PostgreSQL a client reaches, `used` the lines of the one
/// database it uses, each at ten spaces.
fn reached(used: &str) -> String {
    format!(
        "name: t\ndomain: office.example.com\nvault:\n  unlock: passphrase\nnetworks:\n  - name: \
         office\n    role: consumer\n    address: 192.168.40.5/24\npostgres:\n  databases:\n    - \
         name: notes\n  clients:\n    - name: reporting\n      reachable_from: [office]\n      \
         databases:\n        - access: read\n{used}"
    )
}

#[test]
fn a_client_s_database_named_by_name_is_read_as_its_database() {
    holds(
        &Former {
            old: &reached("          name: notes\n"),
            new: &reached("          database: notes\n"),
            both: &reached("          name: notes\n          database: notes\n"),
            lines: (17, 18),
            fields: (
                "postgres.clients.databases.name",
                "postgres.clients.databases.database",
            ),
            said: "postgres.clients.databases.name, line 17: `name: notes` is a former \
                   spelling, read as `database: notes`; write that instead",
        },
        |config| {
            let used = &config.postgres.as_ref().expect("postgres").value.clients[0].databases[0];
            assert_eq!(
                (used.database.value.as_str(), used.database.defined.line()),
                ("notes", 17)
            );
            assert!(used.name.is_none(), "read, and taken out");
            assert!(!used.writes(), "the rest of the entry as written");
        },
    );
    // Neither: said at what the entry does write, or at its client.
    let Err(Error::Invalid(invalid)) = read("test.yaml", &reached("")) else {
        panic!("a database of no name");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("postgres.clients.databases.database", 16)
    );
    let bare = reached("").replace("        - access: read\n", "        - {}\n");
    let Err(Error::Invalid(invalid)) = read("test.yaml", &bare) else {
        panic!("a database of no name");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("postgres.clients.databases.database", 13),
        "said at its client"
    );
}

#[test]
fn a_network_s_public_is_read_as_what_the_internet_is_to_it() {
    let network = |lines: &str| {
        format!(
            "name: t\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n{lines}"
        )
    };
    holds(
        &Former {
            old: &network("    public: true\n"),
            new: &network("    internet: exposed\n"),
            both: &network("    public: true\n    internet: exposed\n"),
            lines: (6, 7),
            fields: ("networks.public", "networks.internet"),
            said: "networks.public, line 6: `public: true` is a former spelling, read as \
                   `internet: exposed`; write that instead",
        },
        |config| {
            assert_eq!(
                config.networks[0].internet(),
                atomos_config::schema::networks::Internet::Exposed
            );
        },
    );
}

/// A machine with a database, `connections` the lines that say how many may
/// be connected to it at once, at two spaces.
fn connected(connections: &str) -> String {
    format!("name: t\npostgres:\n  databases:\n    - name: notes\n{connections}")
}

#[test]
fn postgresql_s_bare_count_of_connections_is_read_as_its_concurrent() {
    use atomos_config::schema::postgres::Concurrency;
    // Q-331: how many may be connected at once is `concurrent`, in a map
    // of connections, as a firewall group says it; the bare count it was
    // written as is read as that.
    let old = read("test.yaml", &connected("  connections: 40\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let postgres = &old.postgres.as_ref().expect("postgres").value;
    assert_eq!(postgres.connections(), 40);
    assert_eq!(
        postgres
            .connections
            .as_ref()
            .map(|connections| (connections.value, connections.defined.line())),
        Some((Concurrency::Concurrent(40), 5)),
        "read as its successor, at the line it is written on"
    );
    assert_eq!(
        former_spellings(&old),
        [
            "postgres.connections, line 5: `connections: 40` is a former spelling, read as \
             `connections: {concurrent: 40}`; write that instead"
        ]
    );
    for written in [
        "  connections:\n    concurrent: 40\n",
        "  connections: {concurrent: 40}\n",
    ] {
        let new = read("test.yaml", &connected(written))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(
            new.postgres
                .as_ref()
                .map(|postgres| postgres.value.connections()),
            Some(40),
            "{written}"
        );
        assert_eq!(new.translated, [], "{written}");
        assert_eq!(former_spellings(&new), Vec::<String>::new());
    }
    // Unwritten, PostgreSQL's own, and nothing said.
    let unwritten = read("test.yaml", &connected(""))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(
        unwritten
            .postgres
            .as_ref()
            .map(|postgres| postgres.value.connections()),
        Some(atomos_config::schema::postgres::CONNECTIONS)
    );
    assert_eq!(unwritten.translated, []);
    // A key YAML holds once: the former count and the map cannot both be
    // written, and the parser says so.
    assert!(matches!(
        read(
            "test.yaml",
            &connected("  connections: 40\n  connections: {concurrent: 40}\n")
        ),
        Err(Error::Parse { .. })
    ));
    // The count read is held to the bounds the map's is, and said as it.
    let Err(Error::Invalid(invalid)) = read("test.yaml", &connected("  connections: 10001\n"))
    else {
        panic!("more connections than a machine runs processes for");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("postgres.connections.concurrent", 5)
    );
}

/// A router serving `lan`, `test` the lines of its one test of what it
/// hands a client there, each at four spaces.
fn leasing(test: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
         internet: exposed\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
         192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\ntests:\n  - name: \
         leases\n{test}    from: lan\ndomain: home.arpa\nvault:\n  unlock: passphrase\n"
    )
}

/// What the test of [`leasing`] claims an address is handed within.
fn leased_within(config: &Config) -> String {
    atomos_config::expectations::derive(config)
        .into_iter()
        .find_map(|claim| match claim.check {
            atomos_config::expectations::Check::Leased { within, .. }
                if claim.id == "tests:leases" =>
            {
                Some(within)
            }
            _ => None,
        })
        .expect("tests:leases is claimed")
}

#[test]
fn a_test_s_dhcp_by_a_network_s_range_is_read_as_the_run_it_spans() {
    // Q-331: a test's `dhcp` is `any` or a run of addresses, as a network's
    // `dhcp` is written; a network's range, which it took as well, is read
    // as the run it spans -- any host bit written cleared, as the prober
    // cleared it.
    for (range, run) in [
        ("192.168.10.0/24", "192.168.10.0-192.168.10.255"),
        ("192.168.10.77/25", "192.168.10.0-192.168.10.127"),
        ("192.168.10.5/32", "192.168.10.5-192.168.10.5"),
        ("0.0.0.0/0", "0.0.0.0-255.255.255.255"),
    ] {
        let old = read("test.yaml", &leasing(&format!("    dhcp: {range}\n")))
            .unwrap_or_else(|error| panic!("{range}: {}", atomos_journal::said(&error)));
        assert_eq!(
            old.tests[0]
                .dhcp
                .as_ref()
                .map(|within| (within.value.as_str(), within.defined.line())),
            Some((run, 15)),
            "{range}: read as its run, at the line it is written on"
        );
        assert_eq!(leased_within(&old), run, "{range}");
        assert_eq!(
            former_spellings(&old),
            [format!(
                "tests.dhcp, line 15: `dhcp: {range}` is a former spelling, read as `dhcp: \
                 {run}`; write that instead"
            )]
        );
        let new = read("test.yaml", &leasing(&format!("    dhcp: {run}\n")))
            .unwrap_or_else(|error| panic!("{run}: {}", atomos_journal::said(&error)));
        assert_eq!(leased_within(&new), run);
        assert_eq!(new.translated, [], "{run}");
    }
    // `any` is no range, and stays what it is.
    let any = read("test.yaml", &leasing("    dhcp: any\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(leased_within(&any), "any");
    assert_eq!(any.translated, []);
    // What is no range at all is not translated, and is refused as the
    // field is: a run, or `any`.
    let Err(Error::Invalid(invalid)) = read("test.yaml", &leasing("    dhcp: 192.168.10.0/33\n"))
    else {
        panic!("a prefix past 32 refused");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("tests.dhcp", 15)
    );
    assert_eq!(
        invalid.expected,
        "any, or a run of addresses, first and last: 192.168.10.100-192.168.10.200"
    );
}
