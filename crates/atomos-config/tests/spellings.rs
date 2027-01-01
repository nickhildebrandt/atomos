// SPDX-License-Identifier: Apache-2.0

//! One spelling, and nothing else (Q-331, the owner's decision of
//! 2026-12-14): until 1.0 a file says what this atomos reads, or it is
//! refused -- no former spelling is read, translated or warned of. A key the
//! language does not have is refused at its line, naming the key and the
//! ones its block does have, among them what is written now; a value it does
//! not read is refused as its field's reader says. One case for each
//! spelling the language once had and has no more, so that none comes back
//! as a reader by accident.

mod common;

use atomos_config::error::Error;
use atomos_config::project;

use common::projects::{FILE, on};
use common::refusals::{expect_invalid, expect_invalid_on};

/// A machine's file, refused as it is read: the parser's words, and the
/// line they are at -- of the key the test writes, where the file says more
/// than one refusal: a fragment misses fields a whole file has, and every
/// refusal of a reading is said (D-20261225-0413-6).
fn refused_as_read(source: &str) -> (String, u64) {
    the_key_s(source, project::image(FILE, source).map(|_| ()))
}

/// A project file, refused as it is read: the parser's words and their line.
fn project_refused_as_read(source: &str) -> (String, u64) {
    the_key_s(source, project::read(project::FILE, source).map(|_| ()))
}

/// Of `read`'s refusals as it is read, the first of a key written rather
/// than a field missing, where there is one: its words and its line.
fn the_key_s(source: &str, read: Result<(), Error>) -> (String, u64) {
    let refusals = match read {
        Err(Error::Refusals(refusals)) => refusals,
        Err(one) => vec![one],
        Ok(()) => panic!("read: {source}"),
    };
    let said: Vec<(String, u64)> = refusals
        .iter()
        .filter_map(|refused| match refused {
            Error::Parse {
                message,
                location: Some(location),
                ..
            } => Some((message.clone(), location.line)),
            _ => None,
        })
        .collect();
    said.iter()
        .find(|(message, _)| !message.starts_with("missing field"))
        .or_else(|| said.first())
        .cloned()
        .unwrap_or_else(|| panic!("refused as it is read: {source}\n{refusals:?}"))
}

/// The parser's `refused` words, at `at`: `field` no key of its block, at
/// `line`, and the keys the block takes named, `successor` among them.
fn offered((message, at): (String, u64), field: &str, line: u64, successor: &str) {
    assert!(
        message.contains(&format!("unknown field `{field}`")),
        "{field}: {message}"
    );
    let offered: Vec<&str> = message
        .split_once("expected one of ")
        .map_or("", |(_, offered)| offered)
        .split(", ")
        .map(str::trim)
        .collect();
    assert!(
        offered.contains(&successor),
        "{field}: the refusal offers `{successor}`: {message}"
    );
    assert!(
        !offered.contains(&field),
        "{field}: is no key it takes: {message}"
    );
    assert_eq!(at, line, "{field}: {message}");
}

/// `field` refused at `line` of a machine's file as no key of its block,
/// its successor among the keys the refusal offers.
fn no_key(source: &str, field: &str, line: u64, successor: &str) {
    offered(refused_as_read(source), field, line, successor);
}

/// `field` refused at `line` of a project file as no key of its block, its
/// successor among the keys the refusal offers.
fn no_project_key(source: &str, field: &str, line: u64, successor: &str) {
    offered(project_refused_as_read(source), field, line, successor);
}

// --- a machine's file -----------------------------------------------------

/// A machine with a pool, `dataset` the lines of its one dataset, each at
/// eight spaces.
fn pooled_dataset(dataset: &str) -> String {
    format!("pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n{dataset}")
}

#[test]
fn a_dataset_s_mount_is_no_key_and_its_path_is_said() {
    no_key(&pooled_dataset("        mount: /srv\n"), "mount", 6, "path");
    // Neither: the dataset is refused for what it lacks.
    let (message, _) = refused_as_read(&pooled_dataset(""));
    assert!(message.contains("missing field `path`"), "{message}");
}

#[test]
fn a_pool_s_enforce_integrity_is_no_key_and_survives_is_said() {
    no_key(
        "pools:\n  - name: data\n    disks: 2\n    enforce_integrity: true\n",
        "enforce_integrity",
        4,
        "survives",
    );
}

#[test]
fn a_pool_s_mirrored_is_no_key_and_survives_is_said() {
    // Decision 0082 and Q-331: `survives` took `mirrored`'s place (Q-509),
    // and the word is refused at its line as any key the language does not
    // have, the keys of its block offered -- never read as a number.
    no_key(
        "pools:\n  - name: data\n    disks: 2\n    mirrored: false\n",
        "mirrored",
        4,
        "survives",
    );
}

#[test]
fn a_pool_s_subvolumes_are_no_key_and_datasets_are_said() {
    no_key(
        "pools:\n  - name: data\n    disks: 2\n    subvolumes:\n      - name: srv\n",
        "subvolumes",
        4,
        "datasets",
    );
}

#[test]
fn storage_system_and_vm_are_no_blocks_and_what_was_in_them_is_said_at_the_top() {
    // `storage.pools` and `vm.pools` are `pools`, `system.*` each its own
    // key at the top.
    no_key("storage:\n  pools: []\n", "storage", 1, "pools");
    no_key("system:\n  locale: C.UTF-8\n", "system", 1, "locale");
    no_key("vm:\n  pools: []\n", "vm", 1, "pools");
}

#[test]
fn drivers_is_no_key_and_hardware_is_said() {
    no_key("drivers: [wifi]\n", "drivers", 1, "hardware");
}

/// Verifies: S-FILE-2, S-CLASS-16.
#[test]
fn what_is_the_project_s_to_say_is_no_key_of_a_machine_s_file() {
    // Its name, its domain, its host name, its clock and its country are its
    // entry's and its site's, and a tunnel is its network's: each refused
    // at its line, with the keys a machine's file takes.
    for (source, field) in [
        ("name: gw\n", "name"),
        ("domain: home.arpa\n", "domain"),
        ("hostname: gw01\n", "hostname"),
        ("timezone: Europe/Berlin\n", "timezone"),
        ("country: DE\n", "country"),
        ("wireguard:\n  - network: vpn\n    peers: []\n", "wireguard"),
    ] {
        no_key(&format!("locale: C.UTF-8\n{source}"), field, 2, "networks");
        no_key(
            &format!("locale: C.UTF-8\n{source}"),
            field,
            2,
            "description",
        );
    }
}

/// A machine that lets `nick` in over SSH, `grant` the lines of its one
/// grant, each at six spaces.
fn granted(grant: &str) -> String {
    format!(
        "users:\n  - name: nick\n    service: false\nnetworks:\n  - network: lan\nssh:\n  reachable_from: [lan]\n  \
         users:\n    - keys: [generate]\n{grant}"
    )
}

#[test]
fn an_ssh_grant_s_name_is_no_key_and_its_user_is_said() {
    no_key(&granted("      name: nick\n"), "name", 10, "user");
    let (message, _) = refused_as_read(&granted(""));
    assert!(message.contains("missing field `user`"), "{message}");
    on(
        "networks:\n  - name: lan\n    internet: none\n",
        &granted("      user: nick\n"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: S-PRINCIPLE-6, S-CLASS-12.
#[test]
fn postgres_is_no_key_and_cloudnativepg_in_k3s_is_said() {
    // A key whose function left the language (Q-362): no successor to
    // offer, so the refusal names the decision and the roadmap row that
    // follows it -- written as a block, written empty, and as a test's kind,
    // each at its key, which is what is wrong, whatever is written under it.
    for (source, line) in [
        ("postgres:\n  databases:\n    - name: notes\n", 1),
        ("locale: C.UTF-8\npostgres:\n", 2),
        (
            "tests:\n  - name: notes\n    postgres: SELECT true\n    database: notes\n",
            3,
        ),
    ] {
        let (message, at) = refused_as_read(source);
        for part in [
            "postgres is no key any more",
            "CloudNativePG in k3s",
            "Q-362",
            "M5.9",
        ] {
            assert!(message.contains(part), "{part}: {message}");
        }
        assert_eq!(at, line, "{source}: {message}");
    }
    // Nor is it offered among the keys a block takes, where a key nobody
    // knows is refused: no file may write it.
    for (source, block) in [
        ("keybord: de\n", "dns"),
        ("tests:\n  - name: notes\n    querry: SELECT true\n", "unit"),
    ] {
        let (message, _) = refused_as_read(source);
        let offered: Vec<&str> = message
            .split_once("expected one of ")
            .map_or("", |(_, offered)| offered)
            .split(", ")
            .map(str::trim)
            .collect();
        assert!(
            offered.contains(&block) && !offered.contains(&"postgres"),
            "{message}"
        );
    }
}

#[test]
fn dns_s_tls_is_no_key_and_tls_name_is_said() {
    no_key(
        "dns:\n  upstream: [9.9.9.9]\n  tls: dns.quad9.net\n",
        "tls",
        3,
        "tls_name",
    );
}

#[test]
fn a_kiosk_s_display_weston_or_console_is_refused_for_graphical_or_text() {
    for former in ["weston", "console"] {
        let (message, line) = refused_as_read(&format!(
            "kiosk:\n  user: kiosk\n  display: {former}\n  url: https://example.com/\n"
        ));
        assert!(
            message.contains("expected one of graphical, text here, and found another word"),
            "{former}: {message}"
        );
        assert_eq!(line, 3, "{former}: {message}");
    }
}

/// Verifies: S-PRINCIPLE-6.
#[test]
fn client_groups_are_no_key_and_a_network_of_their_own_is_said() {
    // A key whose function left the language (the owner's decision of
    // 2026-12-16): atomos manages networks alone. No successor to offer, so
    // the refusal names the decision and what follows it -- the firewall's
    // groups and a route's narrowing to them in a machine's file, and an
    // allowance's scope in the project's, each at its key.
    let parts = [
        "client_groups is no key any more",
        "802.1X certificate or its port",
        "2026-12-16",
        "a network of its own",
    ];
    for (source, line) in [
        (
            "firewall:\n  client_groups:\n    - name: printers\n      network: lan\n",
            2,
        ),
        ("firewall:\n  client_groups: []\n", 2),
        (
            "firewall:\n  routes:\n    - from: lan\n      to: wan\n      client_groups: [admins]\n",
            5,
        ),
    ] {
        let (message, at) = refused_as_read(source);
        for part in parts {
            assert!(message.contains(part), "{part}: {message}");
        }
        assert_eq!(at, line, "{source}: {message}");
    }
    let (message, at) = project_refused_as_read(
        "name: club\ndomain: club.example.org\nallowances:\n  - name: a.example.net\n    because: \
         one\n    client_groups: [printers]\n",
    );
    for part in parts {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert_eq!(at, 6, "{message}");
    // Nor is it offered among the keys a block takes, where a key nobody
    // knows is refused; and the spellings before it, `groups` and a route's
    // `only`, are keys nobody knows, with nothing offered in their place.
    for (source, field, line) in [
        ("firewall:\n  groups: []\n", "groups", 2),
        (
            "firewall:\n  routes:\n    - from: lan\n      to: wan\n      only: [admins]\n",
            "only",
            5,
        ),
        (
            "firewall:\n  routes:\n    - from: lan\n      to: wan\n      groups: [admins]\n",
            "groups",
            5,
        ),
    ] {
        let (message, at) = refused_as_read(source);
        assert!(
            message.contains(&format!("unknown field `{field}`")),
            "{message}"
        );
        assert!(!message.contains("client_groups"), "{message}");
        assert_eq!(at, line, "{message}");
    }
}

#[test]
fn a_near_miss_of_a_removed_key_hears_why_it_went() {
    // `client_group`, a letter short: a key nobody knows, refused as one,
    // with the keys the block takes offered -- the removal not among them --
    // and the refusal of the removed key it is near said beside them.
    for (source, line) in [
        ("firewall:\n  client_group: []\n", 2),
        (
            "firewall:\n  routes:\n    - from: lan\n      to: wan\n      clientgroups: [a]\n",
            5,
        ),
    ] {
        let (message, at) = refused_as_read(source);
        assert!(message.contains("unknown field `client"), "{message}");
        assert!(message.contains("expected one of "), "{message}");
        assert!(
            message.contains("client_groups is no key any more"),
            "{message}"
        );
        assert!(message.contains("a network of its own"), "{message}");
        assert!(
            !message.contains("expected one of client_groups"),
            "{message}"
        );
        assert!(!message.contains(", client_groups"), "{message}");
        assert_eq!(at, line, "{message}");
    }
    // A block that refuses no such removal hears no such word: `postgre`
    // in the firewall is a key nobody knows, and nothing else.
    let (message, _) = refused_as_read("firewall:\n  postgre: []\n");
    assert!(!message.contains("is no key any more"), "{message}");
}

/// Verifies: S-CLASS-12.
#[test]
fn logged_by_is_no_key_and_steps_are_said() {
    // A command and a unit's line after it are a test's steps (decision
    // 0277 §3): `logged_by` refused, on a test and on a step, in a machine's
    // file and in a project's, naming the decision and the steps that say
    // it; nothing translated (decision 0082).
    let test = "  - name: refused\n    command: [/usr/bin/dig, listed.example]\n    logged_by: \
                unbound.service\n    contains: rpz\n";
    let step = "  - name: refused\n    steps:\n      - command: [/usr/bin/dig, listed.example]\n        \
                logged_by: unbound.service\n";
    for (source, line) in [(test, 4), (step, 5)] {
        let (message, at) = refused_as_read(&format!("tests:\n{source}"));
        for part in [
            "logged_by is no key any more",
            "0277",
            "0082",
            "steps:",
            "journal:",
        ] {
            assert!(message.contains(part), "{part}: {message}");
        }
        assert_eq!(at, line, "{source}: {message}");
        let (message, _) = project_refused_as_read(&format!(
            "name: office\nmachines:\n  - name: gw\n    instances: one\ntests:\n{}",
            source.replace("  - name: refused\n", "  - name: refused\n    on: gw\n")
        ));
        assert!(
            message.contains("logged_by is no key any more"),
            "{message}"
        );
    }
}

/// Verifies: REQ-VAULT-357, REQ-CONFIG-84. Technique: partition over what a
/// file can write under the key -- `true`, `false`, a number, a word and nothing.
/// Oracle: D-20261230-0009 (the owner, 2026-12-30: no machine has a start
/// PIN, and no setting makes a start ask for one), written into decision
/// 0080. `vault.pin` is refused at its line, naming the decision, whatever
/// it says -- a `false` too, since every machine is so.
#[test]
fn a_start_pin_is_no_key_and_its_decision_is_said_whatever_is_written() {
    for written in ["true", "false", "1234", "tpm", ""] {
        let source = format!("vault:\n  unlock: tpm\n  pin: {written}\n");
        let (message, at) = refused_as_read(&source);
        for part in [
            "vault.pin is no key any more",
            "no machine has a start PIN",
            "D-20261230-0009",
            "decision 0080",
        ] {
            assert!(message.contains(part), "{written}: {part}: {message}");
        }
        assert_eq!(at, 3, "{written}: {message}");
    }
}

/// Verifies: REQ-CONFIG-84. Technique: partition over the three levels the
/// field once had and nothing. Oracle: D-20261230-0026 (the coordinator,
/// 2026-12-30: `physical_access` goes whole with the start PIN), written into
/// decision 0080. A machine's `physical_access` in the project is refused at
/// its line, naming the decision, whatever level it says.
#[test]
fn physical_access_is_no_key_and_its_decision_is_said_whatever_is_written() {
    for written in ["restricted", "controlled", "open", ""] {
        let source = format!(
            "name: office\nmachines:\n  - name: gw\n    instances: one\n    physical_access: \
             {written}\n"
        );
        let (message, at) = project_refused_as_read(&source);
        for part in [
            "physical_access is no key any more",
            "it served the start PIN alone",
            "D-20261230-0026",
            "decision 0080",
        ] {
            assert!(message.contains(part), "{written}: {part}: {message}");
        }
        assert_eq!(at, 5, "{written}: {message}");
    }
}

/// Verifies: REQ-VAULT-357, REQ-CONFIG-84. Technique: decision-table over
/// the way `vault.unlock` names (`tpm`, `passphrase`, `hypervisor`), a
/// machine's `vault.pin` absent or written, and its `physical_access` in the
/// project absent or written: twelve rules. Oracle: D-20261230-0009 (the
/// owner, 2026-12-30: no machine has a start PIN, and no setting makes a
/// start ask for one) and D-20261230-0026 (the coordinator: `physical_access`
/// goes whole with it), written into decision 0080. Whatever way a machine
/// opens its vault, a written `physical_access` refuses the project -- whose
/// machines are then not read -- and a written `vault.pin` the machine; with
/// neither written, nothing is said of either key.
#[test]
fn no_way_of_opening_a_vault_takes_a_start_pin_or_a_physical_access() {
    const PROJECT: &str = "name: evidence\ndomain: evidence.example.com\nnetworks:\n  - name: \
                           lan\n    range: 192.168.10.0/24\n    internet: outbound\nmachines:\n  \
                           - name: evidence\n    instances: one\n";
    const PIN: &str = "vault.pin is no key any more";
    const PHYSICAL: &str = "physical_access is no key any more";
    for way in ["tpm", "passphrase", "hypervisor"] {
        for pin in [false, true] {
            for physical in [false, true] {
                let project = format!(
                    "{PROJECT}{}",
                    if physical {
                        "    physical_access: open\n"
                    } else {
                        ""
                    }
                );
                let machine = format!(
                    "vault:\n  unlock: {way}\n{}",
                    if pin { "  pin: false\n" } else { "" }
                );
                let said = atomos_config::recommended::assembled(
                    project::FILE,
                    &project,
                    &[("evidence", "evidence.atomos.yaml", &machine)],
                )
                .map_or_else(|error| atomos_error::said(&error), |_| String::new());
                let rule = format!("{way}, pin {pin}, physical_access {physical}");
                assert_eq!(said.contains(PHYSICAL), physical, "{rule}: {said}");
                assert_eq!(said.contains(PIN), pin && !physical, "{rule}: {said}");
                if pin || physical {
                    assert!(said.contains("decision 0080"), "{rule}: {said}");
                }
            }
        }
    }
}

#[test]
fn a_removed_key_is_a_key_of_no_block_but_as_its_refusal() {
    // A removal's word is left out of the keys the blocks that refuse it
    // offer, and every path it is refused at is a row of kind `removed`:
    // no other row is (Q-331). A block that takes the word as a key of its
    // own -- the project's cache its `size` -- is told apart by the keys a
    // refusing block takes beside it (`Removal::BESIDE`).
    let mut refusals = 0;
    for ((file, path), row) in common::fields::rows() {
        let removed = atomos_config::schema::removed::is_removed_at(&file, &path);
        assert_eq!(
            removed,
            row.kind == "removed",
            "{file}: {path} is {}, and a removal's path is {removed}",
            row.kind
        );
        refusals += usize::from(removed);
    }
    let paths: usize = atomos_config::schema::removed::REMOVALS
        .iter()
        .map(|removal| removal.paths.len())
        .sum();
    assert_eq!(
        refusals, paths,
        "every removal's path has a row of its refusal"
    );
}

#[test]
fn every_removal_is_refused_at_paths_ending_in_its_key_and_listed_once() {
    // A removal is listed as its type says it -- key, reason, the keys
    // beside it and its paths -- each once, and each path it is refused at
    // ends in the key a file writes there: a path elsewhere would refuse
    // another word.
    use atomos_config::schema::removed::{
        DyndnsEvery, FeedsKey, Journal, LoggedBy, OwnAccess, PhysicalAccess, Postgres,
        ProjectFirewall, Proprietary, REMOVALS, Refusal, UseOfFeeds, VaultPin,
    };
    for one in [
        Refusal::of::<OwnAccess>(),
        Refusal::of::<Postgres>(),
        Refusal::of::<Journal>(),
        Refusal::of::<DyndnsEvery>(),
        Refusal::of::<UseOfFeeds>(),
        Refusal::of::<FeedsKey>(),
        Refusal::of::<ProjectFirewall>(),
        Refusal::of::<LoggedBy>(),
        Refusal::of::<Proprietary>(),
        Refusal::of::<VaultPin>(),
        Refusal::of::<PhysicalAccess>(),
    ] {
        assert_eq!(
            REMOVALS.iter().filter(|listed| **listed == one).count(),
            1,
            "{}",
            one.key
        );
    }
    for removal in REMOVALS {
        assert!(
            !removal.paths.is_empty(),
            "{} is refused somewhere",
            removal.key
        );
        for (file, path) in removal.paths {
            assert_eq!(
                path.rsplit('.').next(),
                Some(removal.key),
                "{file}: {path} refuses {}",
                removal.key
            );
        }
        assert!(
            !removal.beside.contains(&removal.key),
            "{} is told apart by other keys",
            removal.key
        );
    }
}

#[test]
fn a_pool_s_size_is_no_key_and_capacity_is_said() {
    // An extent, the partition the pool is on: its capacity.
    no_key(
        "target: vm\npools:\n  - name: data\n    disks: 1\n    size: 8GiB\n",
        "size",
        5,
        "capacity",
    );
}

#[test]
fn a_test_s_dnssec_is_no_key_and_authenticated_is_said() {
    // `dnssec` is the resolver's choice; a test asks whether an answer was
    // authenticated.
    no_key(
        "tests:\n  - name: found\n    resolves: example.org\n    dnssec: true\n",
        "dnssec",
        4,
        "authenticated",
    );
}

#[test]
fn a_network_s_port_is_no_key_and_socket_is_said() {
    no_key(
        "networks:\n  - network: lan\n    port: pci-0000:03:00.0\n",
        "port",
        3,
        "socket",
    );
}

#[test]
fn a_bond_s_ports_are_no_key_and_sockets_are_said() {
    no_key(
        "bonds:\n  - name: trunk\n    mode: lacp\n    ports: [pci-0000:03:00.0, pci-0000:03:00.1]\n",
        "ports",
        4,
        "sockets",
    );
}

#[test]
fn a_machine_s_network_by_name_is_no_key_and_network_is_said() {
    no_key(
        "networks:\n  - name: lan\n    role: consumer\n",
        "name",
        2,
        "network",
    );
}

#[test]
fn an_address_pppoe_is_refused_and_the_pppoe_block_is_said() {
    // The session is the address's source where its block is written, and
    // nowhere else.
    let refused = expect_invalid_on(
        "networks:\n  - name: external\n    internet: exposed\n",
        "networks:\n  - network: external\n    address: pppoe\n",
    );
    assert_eq!(
        (
            refused.path.as_str(),
            refused.field.as_str(),
            refused.location.line
        ),
        (FILE, "networks.address", 3)
    );
    assert_eq!(refused.expected, "dhcp, or the machine's fixed address");
    assert!(refused.remedy.contains("`pppoe:`"), "{}", refused.remedy);
}

#[test]
fn dyndns_s_protocol_and_server_are_no_keys_and_the_kind_s_own_field_is_said() {
    let source = "dyndns:\n  protocol: dyndns2\n  server: \
                  https://dyndns.example.net/nic/update\n  username: t\n  password: \
                  vault:dyndns\n";
    no_key(source, "protocol", 2, "dyndns2");
}

#[test]
fn a_machine_s_backup_is_no_key_and_a_pool_that_holds_the_backups_is_said() {
    // Q-454: nobody writes where a machine backs up; a pool that `holds:
    // backups` makes its site's hub, which pulls it.
    no_key("backup:\n  to: nas\n", "backup", 1, "pools");
}

#[test]
fn a_backup_every_day_is_written_as_days() {
    let (message, line) = project_refused_as_read(&project_with("backup:\n  every: daily\n"));
    assert!(message.contains("a duration"), "{message}");
    assert_eq!(line, 15, "{message}");
}

/// A machine's test, `lines` its fields at four spaces.
fn tested(lines: &str) -> String {
    format!("tests:\n  - name: claim\n{lines}")
}

#[test]
fn a_test_s_not_is_no_key_and_holds_is_said() {
    no_key(
        &tested("    file: /usr/sbin/telnetd\n    not: true\n"),
        "not",
        4,
        "holds",
    );
}

#[test]
fn the_test_kind_exposed_is_no_key_and_reachable_is_said() {
    no_key(
        &tested("    exposed: [tcp/22]\n"),
        "exposed",
        3,
        "reachable",
    );
}

#[test]
fn a_link_test_s_target_is_no_key_and_to_is_said() {
    no_key(
        &tested("    link: ber-ham\n    target: gw-hamburg\n"),
        "target",
        4,
        "to",
    );
}

#[test]
fn a_test_s_dhcp_by_a_network_s_range_is_refused_for_a_run() {
    let source =
        tested("    dhcp: 192.168.10.0/24\n    from: lan\n") + "networks:\n  - network: lan\n";
    let invalid = expect_invalid_on("networks:\n  - name: lan\n    internet: none\n", &source);
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("tests.dhcp", 3)
    );
    assert_eq!(
        invalid.expected,
        "any, or a run of addresses, first and last: 192.168.10.100-192.168.10.200"
    );
}

/// A machine that copies one file, `lines` more of the copy's at four
/// spaces.
fn copied(lines: &str) -> String {
    format!("files:\n  - from: ./motd\n    to: /etc/motd.d/office\n{lines}")
}

#[test]
fn a_symbolic_mode_and_an_account_by_its_id_are_refused_for_what_is_written_now() {
    let invalid = expect_invalid(&copied("    mode: rw-r--r--\n"));
    assert_eq!(
        (
            invalid.field.as_str(),
            invalid.location.line,
            invalid.expected.as_str()
        ),
        ("files.mode", 4, "octal, quoted: \"0644\"")
    );
    for field in ["owner", "group"] {
        let invalid = expect_invalid(&copied(&format!("    {field}: \"0\"\n")));
        assert_eq!(
            (invalid.field, invalid.problem.as_str()),
            (format!("files.{field}"), "an account by its numeric id")
        );
    }
}

// --- the project's file ---------------------------------------------------

/// The project of two machines, `t` and `u`, with one network; `tests` its
/// further blocks, at two spaces.
fn project_with(tests: &str) -> String {
    format!(
        "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: t\n    instances: one\n  - \
         name: u\n    instances: one\n{tests}"
    )
}

#[test]
fn a_project_s_network_clients_is_no_key_and_isolation_is_said() {
    // `clients` is a list wherever it is written: what a network keeps
    // apart is its `isolation` (S-CLASS-13).
    no_project_key(
        &project_with("").replace("    vlan: 10\n", "    vlan: 10\n    clients: isolated\n"),
        "clients",
        9,
        "isolation",
    );
}

#[test]
fn a_project_s_network_public_and_wlan_are_no_keys() {
    no_project_key(
        &project_with("").replace("    vlan: 10\n", "    public: true\n"),
        "public",
        8,
        "internet",
    );
    no_project_key(
        &project_with("").replace(
            "    vlan: 10\n",
            "    vlan: 10\n    wlan:\n      ssid: Floor\n      passphrase: vault:floor\n",
        ),
        "wlan",
        9,
        "wifi",
    );
}

#[test]
fn a_project_s_test_from_a_machine_is_refused_and_by_is_said() {
    let Err(Error::Invalid(refused)) = project::read(
        project::FILE,
        &project_with("tests:\n  - name: ssh\n    from: u\n    on: t\n    port: tcp/22\n"),
    ) else {
        panic!("a test from a machine, where `from` names a network");
    };
    assert_eq!(
        (refused.field.as_str(), refused.location.line),
        ("tests.from", 16)
    );
    assert!(refused.remedy.contains("`by: u`"), "{}", refused.remedy);
}

#[test]
fn a_project_s_test_s_machine_is_no_key_and_by_is_said() {
    no_project_key(
        &project_with("tests:\n  - name: ssh\n    machine: u\n    on: t\n    port: tcp/22\n"),
        "machine",
        16,
        "by",
    );
}

#[test]
fn a_project_s_backup_targets_are_no_key_and_its_backup_settings_are_said() {
    // Q-454: restic's SFTP targets are gone; the project's `backup` says how
    // often and how long its hubs keep what they pull.
    no_project_key(
        &project_with(
            "backups:\n  - name: nas\n    url: sftp://restic@nas.example.com/srv/restic\n",
        ),
        "backups",
        14,
        "backup",
    );
}
