// SPDX-License-Identifier: Apache-2.0

//! Level two: files that are valid line by line and wrong as a whole.
//!
//! Every case here parses cleanly and passes level one. That is the point —
//! these are the errors that do not announce themselves, and each one must be
//! reported naming every line involved.

use atomos_config::error::Contradiction;
use atomos_config::{ConfigError, parse};
use indoc::indoc;

fn expect_contradiction(source: &str) -> Contradiction {
    match parse("gw.yaml", source) {
        Err(ConfigError::Contradiction(c)) => *c,
        Err(other) => panic!("expected a contradiction, got:\n{other}"),
        Ok(_) => panic!("expected this to be rejected as a whole:\n{source}"),
    }
}

fn accepts(source: &str) {
    parse("gw.yaml", source).unwrap_or_else(|e| panic!("should be accepted:\n{e}"));
}

// --- networks ----------------------------------------------------------

#[test]
fn two_networks_under_one_name_are_rejected_naming_both() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
          - name: private
            role: provider
            address: 192.168.20.1/24
    "});
    assert_eq!(c.primary.location.line, 7);
    assert_eq!(
        c.related[0].location.line, 4,
        "the first one must be named too"
    );
}

#[test]
fn a_provider_that_asks_for_an_address_is_rejected() {
    for address in ["dhcp", "pppoe"] {
        let c = expect_contradiction(&format!(
            "schema: 2\nname: gw\nnetworks:\n  - name: lan\n    role: provider\n    address: {address}\n"
        ));
        assert_eq!(c.primary.field, "networks.role");
        assert_eq!(c.related[0].field, "networks.address");
        assert!(
            c.remedy.contains("nobody else on this network to ask"),
            "{}",
            c.remedy
        );
    }
}

#[test]
fn a_participant_may_ask_for_an_address() {
    accepts(
        "schema: 2\nname: gw\nnetworks:\n  - name: wan\n    role: participant\n    address: dhcp\n",
    );
}

#[test]
fn a_provider_cannot_sit_on_the_network_or_broadcast_address() {
    for (address, expected) in [
        ("192.168.10.0/24", "network address"),
        ("192.168.10.255/24", "broadcast address"),
    ] {
        let c = expect_contradiction(&format!(
            "schema: 2\nname: gw\nnetworks:\n  - name: lan\n    role: provider\n    address: {address}\n"
        ));
        assert!(
            c.primary.note.contains(expected),
            "for {address}: {}",
            c.primary.note
        );
    }
}

#[test]
fn a_provider_needs_room_to_hand_out_addresses() {
    for address in ["192.168.10.1/31", "192.168.10.1/32"] {
        let c = expect_contradiction(&format!(
            "schema: 2\nname: gw\nnetworks:\n  - name: lan\n    role: provider\n    address: {address}\n"
        ));
        assert!(
            c.primary.note.contains("no room"),
            "for {address}: {}",
            c.primary.note
        );
    }
}

#[test]
fn a_subnet_inside_another_network_is_an_overlap() {
    // The case a naive mask comparison misses: the second is contained in the
    // first, and they have different prefix lengths.
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
          - name: guest
            role: provider
            address: 192.168.10.129/25
    "});
    assert!(c.problem.contains("same addresses"), "{}", c.problem);
    assert_eq!(c.primary.location.line, 9);
    assert_eq!(c.related[0].location.line, 6);
}

#[test]
fn networks_that_do_not_overlap_are_accepted() {
    accepts(indoc! {"
        schema: 2
        name: gw
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
          - name: guest
            role: provider
            address: 192.168.20.1/24
          - name: external
            role: participant
            address: pppoe
    "});
}

// --- ssh ---------------------------------------------------------------

#[test]
fn ssh_cannot_answer_on_an_undeclared_network() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [guest]
          users:
            - name: nick
              keys: generate
    "});
    assert_eq!(c.primary.field, "ssh.reachable_from");
    assert!(
        c.remedy.contains("private"),
        "it should say what does exist: {}",
        c.remedy
    );
}

#[test]
fn ssh_cannot_grant_access_to_an_account_that_does_not_exist() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: ops
              keys: generate
    "});
    assert_eq!(c.primary.field, "ssh.users.name");
    assert!(
        c.remedy.contains("nick"),
        "it should list what exists: {}",
        c.remedy
    );
}

#[test]
fn declared_keys_that_do_not_exist_are_a_contradiction() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: declared
    "});
    assert_eq!(c.primary.field, "ssh.users.keys");
    assert_eq!(c.related[0].field, "users.name");
    assert!(c.remedy.contains("generate"), "{}", c.remedy);
}

#[test]
fn generating_a_key_for_an_account_that_declares_one_is_a_contradiction() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
            ssh_keys:
              - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: generate
    "});
    assert_eq!(c.primary.field, "ssh.users.keys");
    assert_eq!(c.related[0].field, "users.ssh_keys");
    assert_eq!(c.related[0].location.line, 6, "the declared key's own line");
    assert!(c.remedy.contains("two ways in"), "{}", c.remedy);
}

#[test]
fn keys_with_no_ssh_block_are_a_contradiction() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
            ssh_keys:
              - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws
    "});
    assert!(c.problem.contains("nothing serves"), "{}", c.problem);
    assert!(
        c.remedy
            .contains("looks like it grants access and does not"),
        "{}",
        c.remedy
    );
}

#[test]
fn keys_for_an_account_the_ssh_block_omits_are_a_contradiction() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
            ssh_keys:
              - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws
          - name: ops
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: ops
              keys: generate
    "});
    assert!(
        c.related[0].note.contains("does not name this account"),
        "{}",
        c.related[0].note
    );
}

#[test]
fn an_ssh_block_reachable_from_nowhere_is_rejected() {
    // Level one, not level two: it is wrong on its own terms.
    let source = indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
        ssh:
          reachable_from: []
          users:
            - name: nick
              keys: generate
    "};
    let err = parse("gw.yaml", source).expect_err("rejected");
    assert!(matches!(err, ConfigError::Invalid(_)), "{err}");
}

#[test]
fn a_coherent_file_is_accepted() {
    accepts(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
            ssh_keys:
              - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
          - name: external
            role: participant
            address: pppoe
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: declared
    "});
}

#[test]
fn a_contradiction_renders_every_line_it_involves() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        networks:
          - name: lan
            role: provider
            address: dhcp
    "});
    let rendered = c.to_string();
    assert!(rendered.starts_with("gw.yaml:5:11:"), "{rendered}");
    assert!(rendered.contains("line 5:"), "{rendered}");
    assert!(
        rendered.contains("line 6:"),
        "the second line must appear: {rendered}"
    );
}

#[test]
fn an_empty_file_says_so_rather_than_listing_nothing() {
    // The remedy has to be useful when there is nothing to list.
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        ssh:
          reachable_from: [private]
          users: []
    "});
    assert!(
        c.remedy.contains("no networks are declared at all"),
        "{}",
        c.remedy
    );
}

#[test]
fn granting_access_with_no_accounts_at_all_says_so() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: generate
    "});
    assert!(
        c.remedy.contains("no accounts are declared at all"),
        "{}",
        c.remedy
    );
}

#[test]
fn the_missing_account_is_reported_once_not_twice() {
    // `keys: declared` for an account that does not exist could be reported
    // either as a missing account or as missing keys. It is the first, because
    // the second would send the reader to fix the wrong thing.
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: ops
              keys: declared
    "});
    assert!(c.problem.contains("no account creates"), "{}", c.problem);
}

// --- storage -----------------------------------------------------------

/// Wraps a list of pools in the surrounding block. The body is written
/// unindented -- `indoc!` strips the common prefix anyway -- and the
/// indentation the YAML needs is added here.
fn pool(body: &str) -> String {
    let mut indented = String::new();
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        indented.push_str("    ");
        indented.push_str(line);
        indented.push('\n');
    }
    format!("schema: 2\nname: gw\nstorage:\n  pools:\n{indented}")
}

#[test]
fn integrity_enforcement_against_one_disk_is_the_canonical_contradiction() {
    // btrfs detects a checksum error on one disk and cannot repair it:
    // repair needs a second good copy.
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 1
              subvolumes:
                - name: srv
                  mount: /srv
    "}));
    assert_eq!(c.primary.field, "storage.pools.disks");
    assert!(c.related.is_empty(), "nothing was written to point at: {c}");
    assert!(
        c.remedy.contains("on by default"),
        "a default-derived failure must say the setting was not written: {}",
        c.remedy
    );
}

#[test]
fn opting_out_of_integrity_explicitly_is_accepted() {
    // §12: the safe setting is the default, the unsafe one is named.
    accepts(&pool(indoc! {"
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: srv
                  mount: /srv
    "}));
}

#[test]
fn integrity_declared_against_one_disk_names_both_lines() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 1
              enforce_integrity: true
              subvolumes:
                - name: srv
                  mount: /srv
    "}));
    assert_eq!(c.related.len(), 1, "the declaration has a line to point at");
    assert_eq!(c.related[0].field, "storage.pools.enforce_integrity");
}

#[test]
fn two_pools_under_one_name_are_rejected() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 2
              subvolumes:
                - name: a
                  mount: /srv/a
            - name: data
              disks: 2
              subvolumes:
                - name: b
                  mount: /srv/b
    "}));
    assert_eq!(c.primary.field, "storage.pools.name");
    assert_eq!(c.related.len(), 1);
}

#[test]
fn one_pool_cannot_declare_a_subvolume_name_twice() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
                - name: srv
                  mount: /home
    "}));
    assert_eq!(c.primary.field, "storage.pools.subvolumes.name");
}

#[test]
fn two_subvolumes_cannot_share_a_mount_point() {
    let c = expect_contradiction(&pool(indoc! {"
            - name: data
              disks: 2
              subvolumes:
                - name: a
                  mount: /srv
                - name: b
                  mount: /srv
    "}));
    assert!(c.problem.contains("both mounted at /srv"), "{}", c.problem);
    assert!(c.remedy.contains("hides the first"), "{}", c.remedy);
}

#[test]
fn nesting_within_one_pool_is_fine_and_across_pools_is_not() {
    // One pool mounts or does not as a unit, so nesting inside it is safe.
    accepts(&pool(indoc! {"
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
                - name: archive
                  mount: /srv/archive
    "}));

    // Across pools, the inner mount silently becomes an empty directory
    // whenever the outer pool is missing.
    let c = expect_contradiction(&pool(indoc! {"
            - name: system
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
            - name: backup
              disks: 2
              subvolumes:
                - name: archive
                  mount: /srv/archive
    "}));
    assert!(c.problem.contains("different pools"), "{}", c.problem);
    assert!(c.remedy.contains("empty directory"), "{}", c.remedy);
}

#[test]
fn data_cannot_be_mounted_over_a_path_the_image_owns() {
    for mount in ["/usr", "/usr/local", "/etc", "/boot", "/"] {
        let c = expect_contradiction(&pool(&format!(
            "- name: data\n  disks: 2\n  subvolumes:\n    - name: d\n      mount: {mount}\n"
        )));
        assert!(
            c.remedy.contains("hides the running system"),
            "for {mount}: {}",
            c.remedy
        );
    }
}

#[test]
fn a_pool_that_is_never_mounted_is_rejected() {
    let c = expect_contradiction(&pool("- name: data\n  disks: 2\n"));
    assert!(c.problem.contains("never mounted"), "{}", c.problem);
    assert!(c.remedy.contains("claim disks"), "{}", c.remedy);
}

#[test]
fn a_realistic_two_pool_layout_is_accepted() {
    accepts(&pool(indoc! {"
            - name: system
              disks: 2
              subvolumes:
                - name: postgres
                  mount: /var/lib/postgresql
                - name: srv
                  mount: /srv
            - name: backup
              disks: 2
              encrypted: true
              subvolumes:
                - name: archive
                  mount: /var/backups
    "}));
}

// --- files -------------------------------------------------------------

#[test]
fn two_copies_to_one_destination_are_rejected() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        files:
          - from: ./a
            to: /etc/motd
          - from: ./b
            to: /etc/motd
    "});
    assert_eq!(c.primary.field, "files.to");
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_file_written_under_a_mount_point_is_rejected() {
    // The copy succeeds, the mount covers it, and the running system never
    // sees the file. Nothing fails; the file is simply not there.
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        files:
          - from: ./config
            to: /srv/app/config
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
    "});
    assert!(c.problem.contains("covered by a mount"), "{}", c.problem);
    assert_eq!(c.related[0].field, "storage.pools.subvolumes.mount");
}

#[test]
fn a_copy_that_fights_a_generated_file_is_rejected() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        system:
          hostname: gw01
        files:
          - from: ./hostname
            to: /etc/hostname
    "});
    assert!(c.problem.contains("system.hostname"), "{}", c.problem);
    assert_eq!(c.related[0].location.line, 4, "the hostname's own line");
    assert!(
        c.remedy.contains("order the builder runs them in"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_copy_fighting_a_defaulted_generated_file_is_still_rejected() {
    // /etc/locale.conf is written from a default the file does not contain,
    // so there is no line to point at -- and the report says so rather than
    // inventing one.
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        files:
          - from: ./locale
            to: /etc/locale.conf
    "});
    assert!(c.related.is_empty(), "nothing was written to point at: {c}");
}

#[test]
fn a_copy_into_a_filesystem_replaced_at_boot_is_rejected() {
    for to in ["/run/app.conf", "/tmp/seed", "/proc/x", "/sys/y", "/dev/z"] {
        let c = expect_contradiction(&format!(
            "schema: 2\nname: gw\nfiles:\n  - from: ./f\n    to: {to}\n"
        ));
        assert!(
            c.problem.contains("replaced at boot"),
            "for {to}: {}",
            c.problem
        );
    }
}

#[test]
fn an_ordinary_file_copy_is_accepted() {
    accepts(indoc! {"
        schema: 2
        name: gw
        files:
          - from: ./motd
            to: /etc/motd
          - from: ./issue
            to: /etc/issue
            mode: \"0644\"
            owner: root
            group: root
    "});
}

#[test]
fn every_generated_path_is_recognised() {
    // Each entry in the generated-path table is a separate contradiction, and
    // a table with an untested row is a table with a typo in it.
    for (to, field) in [
        ("/etc/hostname", "system.hostname"),
        ("/etc/localtime", "system.timezone"),
        ("/etc/default/keyboard", "system.keyboard"),
        ("/etc/locale.conf", "system.locale"),
    ] {
        let c = expect_contradiction(&format!(
            "schema: 2\nname: gw\nfiles:\n  - from: ./f\n    to: {to}\n"
        ));
        assert!(c.problem.contains(field), "for {to}: {}", c.problem);
    }
}

#[test]
fn a_copy_over_the_generated_ssh_configuration_is_rejected() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: generate
        files:
          - from: ./sshd
            to: /etc/ssh/sshd_config.d/10-atomos.conf
    "});
    assert!(c.problem.contains("generated from ssh"), "{}", c.problem);
}

#[test]
fn a_file_outside_every_mount_point_is_accepted() {
    // The mount check has to let the ordinary case through: a file in /etc
    // alongside a pool mounted at /srv.
    accepts(indoc! {"
        schema: 2
        name: gw
        files:
          - from: ./motd
            to: /etc/motd
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
    "});
}

#[test]
fn an_ordinary_mode_is_not_mistaken_for_a_privilege_grant() {
    for mode in ["0644", "0755", "0600", "1777"] {
        accepts(&format!(
            "schema: 2\nname: gw\nfiles:\n  - from: ./f\n    to: /etc/thing\n    mode: {mode:?}\n"
        ));
    }
}

// --- firewall ----------------------------------------------------------

const TWO_NETWORKS: &str = indoc! {"
    networks:
      - name: private
        role: provider
        address: 192.168.10.1/24
      - name: external
        role: participant
        address: pppoe
"};

fn with_networks(rules: &str) -> String {
    format!("schema: 2\nname: gw\n{TWO_NETWORKS}firewall:\n{rules}")
}

#[test]
fn the_router_case_is_accepted() {
    accepts(&with_networks(
        "  - from: private\n    to: external\n    allow: all\n",
    ));
}

#[test]
fn routing_inbound_from_a_network_we_do_not_control_is_refused() {
    // The reverse of the router case exposes the DNS, DHCP and NTP that live
    // on the network we provide. Section 12 says that must not be expressible.
    let c = expect_contradiction(&with_networks(
        "  - from: external\n    to: private\n    allow: all\n",
    ));
    assert!(
        c.primary.note.contains("DNS, DHCP and NTP"),
        "{}",
        c.primary.note
    );
    assert!(c.remedy.contains("reachable_from"), "{}", c.remedy);
    assert_eq!(
        c.related[0].note, "participant",
        "roles read as the file spells them"
    );
    assert_eq!(c.related[1].note, "provider");
}

#[test]
fn denying_a_pair_explicitly_is_always_allowed() {
    accepts(&with_networks(
        "  - from: external\n    to: private\n    allow: none\n",
    ));
}

#[test]
fn a_rule_naming_an_undeclared_network_is_refused() {
    let c = expect_contradiction(&with_networks(
        "  - from: private\n    to: guest\n    allow: all\n",
    ));
    assert_eq!(c.primary.field, "firewall.to");
    assert!(c.remedy.contains("private, external"), "{}", c.remedy);
}

#[test]
fn a_rule_from_a_network_to_itself_is_refused() {
    let c = expect_contradiction(&with_networks(
        "  - from: private\n    to: private\n    allow: none\n",
    ));
    assert!(c.problem.contains("to itself"), "{}", c.problem);
    assert!(c.remedy.contains("no effect"), "{}", c.remedy);
}

#[test]
fn the_same_pair_decided_twice_is_refused() {
    let c = expect_contradiction(&with_networks(indoc! {"
          - from: private
            to: external
            allow: all
          - from: private
            to: external
            allow: none
    "}));
    assert!(c.problem.contains("decided twice"), "{}", c.problem);
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_firewall_rule_with_no_networks_at_all_says_so() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        firewall:
          - from: private
            to: external
            allow: none
    "});
    assert!(
        c.remedy.contains("no networks are declared at all"),
        "{}",
        c.remedy
    );
}

#[test]
fn routing_between_two_networks_we_only_join_is_refused() {
    // Neither end is ours, so `allow: all` makes this host a transit router
    // between two networks it does not control.
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        networks:
          - name: uplink_a
            role: participant
            address: dhcp
          - name: uplink_b
            role: participant
            address: dhcp
        firewall:
          - from: uplink_a
            to: uplink_b
            allow: all
    "});
    assert!(
        c.primary.note.contains("somewhere we do not control"),
        "{}",
        c.primary.note
    );
}

// --- delivery ----------------------------------------------------------

#[test]
fn an_artefact_asked_for_twice_is_refused() {
    let c = expect_contradiction("schema: 2\nname: gw\noutput:\n  - uki\n  - uki\n");
    assert!(c.problem.contains("asked for twice"), "{}", c.problem);
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_network_booted_system_cannot_ship_an_installer() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        target: network_boot
        output:
          - uki
          - live_installer
    "});
    assert_eq!(c.primary.field, "output");
    assert_eq!(c.related[0].field, "target");
    assert!(c.remedy.contains("no installation step"), "{}", c.remedy);
}

#[test]
fn a_network_booted_system_cannot_declare_pools() {
    // Disks are bound to pools by the installer. A machine that boots over
    // the network never runs that step, so the pools stay unassigned.
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        target: network_boot
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
    "});
    assert_eq!(c.primary.field, "storage.pools.name");
    assert!(c.remedy.contains("settings file on disk"), "{}", c.remedy);
}

#[test]
fn an_installation_with_pools_and_a_live_medium_is_accepted() {
    accepts(indoc! {"
        schema: 2
        name: gw
        target: installation
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
        output:
          - uki
          - live_installer
    "});
}

#[test]
fn an_explicit_setuid_mode_is_permitted() {
    // Reversed deliberately. The danger is the *inherited* bit, which reaches
    // the image without appearing anywhere in the configuration; an explicit
    // one is visible and reviewable. The inherited case is caught by the
    // input part of the check step, which can see the source file.
    for mode in ["4755", "rwsr-xr-x"] {
        accepts(&format!(
            "schema: 2\nname: gw\nfiles:\n  - from: ./tool\n    to: /usr/local/bin/tool\n    mode: {mode:?}\n"
        ));
    }
}

#[test]
fn a_file_owned_by_an_account_the_image_does_not_create_is_refused() {
    let c = expect_contradiction(indoc! {"
        schema: 2
        name: gw
        files:
          - from: ./app.conf
            to: /etc/app.conf
            owner: appuser
    "});
    assert_eq!(c.primary.field, "files.owner");
    assert!(c.remedy.contains("numeric id"), "{}", c.remedy);
}

#[test]
fn a_file_owned_by_a_declared_account_or_by_root_is_accepted() {
    accepts(indoc! {"
        schema: 2
        name: gw
        users:
          - name: appuser
            groups: [appgroup]
        files:
          - from: ./a
            to: /etc/a
            owner: appuser
            group: appgroup
          - from: ./b
            to: /etc/b
            owner: root
          - from: ./c
            to: /etc/c
            owner: \"33\"
    "});
}
