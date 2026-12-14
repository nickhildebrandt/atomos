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

use common::projects::{FILE, alone, on};
use common::refusals::{expect_invalid, expect_invalid_on};

/// A machine's file, refused as it is read: the parser's words, and the
/// line they are at.
fn refused_as_read(source: &str) -> (String, u64) {
    match project::machine(FILE, source) {
        Err(Error::Parse {
            message,
            location: Some(location),
            ..
        }) => (message, location.line),
        other => panic!("refused as it is read: {source}\n{other:?}"),
    }
}

/// A project file, refused as it is read: the parser's words and their line.
fn project_refused_as_read(source: &str) -> (String, u64) {
    match project::read(project::FILE, source) {
        Err(Error::Parse {
            message,
            location: Some(location),
            ..
        }) => (message, location.line),
        other => panic!("refused as it is read: {source}\n{other:?}"),
    }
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
fn a_pool_s_enforce_integrity_is_no_key_and_mirrored_is_said() {
    no_key(
        "pools:\n  - name: data\n    disks: 2\n    enforce_integrity: true\n",
        "enforce_integrity",
        4,
        "mirrored",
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
        "users:\n  - name: nick\nnetworks:\n  - network: lan\nssh:\n  reachable_from: [lan]\n  \
         users:\n    - keys: [generate]\n{grant}"
    )
}

#[test]
fn an_ssh_grant_s_name_is_no_key_and_its_user_is_said() {
    no_key(&granted("      name: nick\n"), "name", 9, "user");
    let (message, _) = refused_as_read(&granted(""));
    assert!(message.contains("missing field `user`"), "{message}");
    on(
        "networks:\n  - name: lan\n    internet: none\n",
        &granted("      user: nick\n"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
}

/// The project's office network, its range somebody else's.
const OFFICE: &str = "domain: office.example.com\nnetworks:\n  - name: office\n    range: \
                      192.168.40.0/24\n    internet: none\n";

/// A machine whose PostgreSQL a client reaches, `used` the lines of the one
/// database it uses, each at ten spaces.
fn reached(used: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: office\n    address: \
         192.168.40.5\npostgres:\n  databases:\n    - name: notes\n  clients:\n    - name: \
         reporting\n      reachable_from: [office]\n      databases:\n        - access: read\n\
         {used}"
    )
}

#[test]
fn a_client_s_database_by_name_is_no_key_and_database_is_said() {
    no_key(&reached("          name: notes\n"), "name", 14, "database");
    let (message, _) = refused_as_read(&reached(""));
    assert!(message.contains("missing field `database`"), "{message}");
    let config = on(OFFICE, &reached("          database: notes\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let used = &config.postgres.as_ref().expect("postgres").value.clients[0].databases[0];
    assert_eq!(
        (used.database.value.as_str(), used.writes()),
        ("notes", false)
    );
}

/// A machine with a database, `connections` the lines that say how many may
/// be connected to it at once, at two spaces.
fn connected(connections: &str) -> String {
    format!("postgres:\n  databases:\n    - name: notes\n{connections}")
}

#[test]
fn postgresql_s_bare_count_of_connections_is_refused_for_its_map() {
    let (message, line) = refused_as_read(&connected("  connections: 40\n"));
    assert!(
        message.contains("`key: value` lines"),
        "the refusal asks for the map: {message}"
    );
    assert_eq!(line, 4);
    for written in [
        "  connections:\n    concurrent: 40\n",
        "  connections: {concurrent: 40}\n",
    ] {
        let config = alone(&connected(written))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(
            config
                .postgres
                .as_ref()
                .map(|postgres| postgres.value.connections()),
            Some(40),
            "{written}"
        );
    }
    no_key(
        &connected("  connections:\n    concurrently: 40\n"),
        "concurrently",
        5,
        "concurrent",
    );
}

#[test]
fn postgresql_s_slow_is_no_key_and_logged_after_is_said() {
    no_key(&connected("  slow: 500ms\n"), "slow", 4, "logged_after");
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
            message.contains(&format!(
                "unknown variant `{former}`, expected one of graphical, text"
            )),
            "{former}: {message}"
        );
        assert_eq!(line, 3, "{former}: {message}");
    }
}

#[test]
fn a_route_s_only_and_groups_are_no_keys_and_client_groups_is_said() {
    // `groups` is an account's Unix groups alone: the firewall's are its
    // client groups, the word a route names them by (N1, P3).
    for former in ["only", "groups"] {
        no_key(
            &format!(
                "firewall:\n  routes:\n    - from: lan\n      to: wan\n      {former}: [admins]\n"
            ),
            former,
            5,
            "client_groups",
        );
    }
}

#[test]
fn the_firewall_s_groups_are_no_key_and_client_groups_is_said() {
    no_key(
        "firewall:\n  groups:\n    - name: admins\n      network: lan\n",
        "groups",
        2,
        "client_groups",
    );
}

#[test]
fn a_pool_s_size_is_no_key_and_capacity_is_said() {
    // An extent, not a bound: `size` is the journal's most.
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
        "bonds:\n  - name: trunk\n    ports: [pci-0000:03:00.0, pci-0000:03:00.1]\n",
        "ports",
        3,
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

/// A machine's backup to the project's target `nas`, `lines` more of it at
/// two spaces.
fn backed_up(lines: &str) -> String {
    format!("backup:\n  to: nas\n{lines}")
}

#[test]
fn a_backup_s_key_and_repository_are_no_keys_and_its_two_keys_are_said() {
    no_key(&backed_up("  key: vault:backup\n"), "key", 3, "login_key");
    no_key(
        &backed_up("  repository: vault:backup\n"),
        "repository",
        3,
        "repository_key",
    );
}

#[test]
fn a_backup_s_host_key_is_no_key_and_the_target_is_said() {
    // The host key is the target's, written once in the project.
    no_key(
        &backed_up("  host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly\n"),
        "host_key",
        3,
        "to",
    );
}

#[test]
fn a_backup_every_day_is_written_as_days() {
    let (message, line) = refused_as_read(&backed_up("  every: daily\n"));
    assert!(message.contains("a duration"), "{message}");
    assert_eq!(line, 3, "{message}");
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
    format!("files:\n  - from: ./motd\n    to: /etc/motd\n{lines}")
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
    // apart is its `isolation` (N1).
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
fn a_project_s_target_s_to_is_no_key_and_url_is_said() {
    no_project_key(
        &project_with(
            "backups:\n  - name: nas\n    to: sftp://restic@nas.example.com/srv/restic\n    \
             host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\n",
        ),
        "to",
        16,
        "url",
    );
}
