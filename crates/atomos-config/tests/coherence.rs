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

/// A whole file refused for one field it has, which only the rest of the
/// file can show is wrong.
fn expect_invalid(source: &str) -> atomos_config::error::Invalid {
    match parse("gw.yaml", source) {
        Err(ConfigError::Invalid(invalid)) => *invalid,
        Err(other) => panic!("expected a refused field, got:\n{other}"),
        Ok(_) => panic!("expected this to be refused:\n{source}"),
    }
}

// --- networks ----------------------------------------------------------

#[test]
fn two_networks_under_one_name_are_rejected_naming_both() {
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 10
            address: 192.168.10.1/24
          - name: private
            role: provider
            vlan: 20
            address: 192.168.20.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.location.line, 7);
    assert_eq!(
        c.related[0].location.line, 3,
        "the first one must be named too"
    );
}

#[test]
fn a_provider_that_asks_for_an_address_is_rejected() {
    for address in ["dhcp", "pppoe"] {
        let c = expect_contradiction(&format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: {address}\n"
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
fn a_consumer_may_ask_for_an_address() {
    accepts("name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: dhcp\n");
}

#[test]
fn no_interface_sits_on_an_address_no_host_holds() {
    // Whatever the role: a consumer on its network's broadcast address
    // answers every ARP query for the whole segment, and a provider there
    // has clients looking for it at an address nobody can answer from.
    for role in ["role: provider\n    vlan: 20", "role: consumer"] {
        for (address, expected) in [
            ("192.168.10.0/24", "network's own address"),
            ("192.168.10.255/24", "broadcast address"),
            ("127.0.0.1/8", "loopback"),
            ("224.0.0.5/24", "multicast"),
            ("255.255.255.255/24", "reserved"),
            ("0.1.2.3/24", "0.0.0.0/8"),
            // A /0 is a mask of nothing, not a shift past the width of the
            // number: refused, and without a panic.
            ("10.0.0.5/0", "a /0"),
        ] {
            let invalid = expect_invalid(&format!(
                "name: gw\nnetworks:\n  - name: lan\n    {role}\n    address: {address}\n"
            ));
            assert_eq!(invalid.field, "networks.address", "for {address}");
            assert!(
                invalid.problem.contains(expected),
                "for {address}: {}",
                invalid.problem
            );
        }
    }
    // The two ends of a point-to-point link, and one address alone.
    for address in ["100.64.0.0/31", "100.64.0.1/31", "100.64.0.7/32"] {
        accepts(&format!(
            "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: {address}\n"
        ));
    }
}

#[test]
fn an_upstream_resolver_cannot_be_this_machine() {
    // Forwarding to ourselves is the loop the loopback refusal is about, by
    // another address: every query waits for itself and times out.
    for (resolver, expected) in [
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.255", "broadcast address"),
    ] {
        let c = expect_contradiction(&format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 20\n    \
             address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, {resolver}]\n"
        ));
        assert!(
            c.problem.contains(expected),
            "for {resolver}: {}",
            c.problem
        );
        assert_eq!(c.primary.field, "dns.upstream");
        assert_eq!(c.related[0].field, "networks.address");
    }
}

#[test]
fn the_far_end_of_a_point_to_point_link_may_be_the_resolver() {
    // A /31 has no broadcast address: 100.64.0.1 is the provider's router
    // across the link from 100.64.0.0, and often its resolver too.
    let file = |resolver: &str| {
        format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 20\n    \
             address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    \
             address: 100.64.0.0/31\n    public: true\n    gateway: 100.64.0.1\ndns:\n  upstream: [{resolver}, 9.9.9.9]\n"
        )
    };
    accepts(&file("100.64.0.1"));
    let c = expect_contradiction(&file("100.64.0.0"));
    assert!(c.problem.contains("own address"), "{}", c.problem);
}

#[test]
fn a_provider_needs_room_to_hand_out_addresses() {
    for address in ["192.168.10.1/31", "192.168.10.1/32"] {
        let c = expect_contradiction(&format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 30\n    address: {address}\n"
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
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 30
            address: 192.168.10.1/24
          - name: guest
            role: provider
            vlan: 40
            address: 192.168.10.129/25
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert!(c.problem.contains("same addresses"), "{}", c.problem);
    assert_eq!(c.primary.location.line, 10);
    assert_eq!(c.related[0].location.line, 6);
}

#[test]
fn networks_that_do_not_overlap_are_accepted() {
    accepts(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 50
            address: 192.168.10.1/24
          - name: guest
            role: provider
            vlan: 60
            address: 192.168.20.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "});
}

// --- ssh ---------------------------------------------------------------

#[test]
fn ssh_cannot_answer_on_an_undeclared_network() {
    let c = expect_contradiction(indoc! {"
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 70
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        ssh:
          reachable_from: [guest]
          users:
            - name: nick
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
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
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 80
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        ssh:
          reachable_from: [private]
          users:
            - name: ops
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "ssh.users.name");
    assert!(
        c.remedy.contains("nick"),
        "it should list what exists: {}",
        c.remedy
    );
}

#[test]
fn root_logs_in_by_a_generated_key_or_by_a_key_of_its_own() {
    // Q-178, Q-250: root is every image's, with no entry under `users` -- its
    // keys are the ones the ssh block gives it, as everybody's are.
    let root = |keys: &str| {
        format!(
            "name: gw\nusers:\n  - name: nick\nnetworks:\n  - name: private\n    role: provider\n    \
             vlan: 90\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    \
             address: dhcp\n    public: true\nssh:\n  reachable_from: [private]\n  users:\n    \
             - name: nick\n      keys: [generate]\n    - name: root\n      keys: {keys}\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\n"
        )
    };
    atomos_config::parse("gw.yaml", &root("[generate]")).expect("root by a generated key");
    atomos_config::parse(
        "gw.yaml",
        &root("[\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse root@desk\"]"),
    )
    .expect("root by a key of its own");
}

#[test]
fn an_ssh_block_reachable_from_nowhere_is_rejected() {
    // Level one, not level two: it is wrong on its own terms.
    let source = indoc! {"
        name: gw
        users:
          - name: nick
        ssh:
          reachable_from: []
          users:
            - name: nick
              keys: [generate]
    "};
    let err = parse("gw.yaml", source).expect_err("rejected");
    assert!(matches!(err, ConfigError::Invalid(_)), "{err}");
}

#[test]
fn a_coherent_file_is_accepted() {
    accepts(indoc! {"
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 120
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
          - name: wan
            role: consumer
            address: dhcp
            public: true
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "});
}

#[test]
fn a_contradiction_renders_every_line_it_involves() {
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: lan
            role: provider
            vlan: 130
            address: dhcp
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    let rendered = c.to_string();
    assert!(rendered.starts_with("gw.yaml:4:11:"), "{rendered}");
    assert!(rendered.contains("line 4:"), "{rendered}");
    assert!(
        rendered.contains("line 6:"),
        "the second line must appear: {rendered}"
    );
}

#[test]
fn an_empty_file_says_so_rather_than_listing_nothing() {
    // The remedy has to be useful when there is nothing to list.
    let c = expect_contradiction(indoc! {"
        name: gw
        users:
          - name: nick
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: [generate]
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
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 140
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert!(
        c.remedy.contains("no accounts are declared at all"),
        "{}",
        c.remedy
    );
}

#[test]
fn the_missing_account_is_reported_once_not_twice() {
    // Keys for an account that does not exist are reported as the missing
    // account, which is what the reader has to fix.
    let c = expect_contradiction(indoc! {"
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 150
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        ssh:
          reachable_from: [private]
          users:
            - name: ops
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ops@desk
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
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
    format!("name: gw\nstorage:\n  pools:\n{indented}")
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
    assert!(c.remedy.contains("two disks"), "{}", c.remedy);
}

#[test]
fn integrity_on_a_virtual_machine_is_not_told_to_add_a_disk() {
    // A virtual machine refuses a pool on two disks, so that remedy would lead
    // straight into the next refusal.
    for integrity in ["      enforce_integrity: true\n", ""] {
        let c = expect_contradiction(&VM.replace("      enforce_integrity: false\n", integrity));
        assert_eq!(c.primary.field, "storage.pools.disks");
        assert!(!c.remedy.contains("two disks"), "{}", c.remedy);
        assert!(
            c.remedy.contains("enforce_integrity: false"),
            "{}",
            c.remedy
        );
    }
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
    // /var and /var/lib hold the image's own state beside room for data, and
    // a mount at either hides dpkg's database: every package's record, and
    // every claim about one.
    for mount in [
        "/usr",
        "/usr/local",
        "/etc",
        "/boot",
        "/",
        "/var",
        "/var/lib",
        "/var/lib/dpkg",
        "/var/lib/dpkg/info",
    ] {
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
        name: gw
        system:
          hostname: gw01
        files:
          - from: ./hostname
            to: /etc/hostname
    "});
    assert!(c.problem.contains("system.hostname"), "{}", c.problem);
    assert_eq!(c.related[0].location.line, 3, "the hostname's own line");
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
        let c = expect_contradiction(&format!("name: gw\nfiles:\n  - from: ./f\n    to: {to}\n"));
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
        let c = expect_contradiction(&format!("name: gw\nfiles:\n  - from: ./f\n    to: {to}\n"));
        assert!(c.problem.contains(field), "for {to}: {}", c.problem);
    }
}

#[test]
fn a_file_outside_every_mount_point_is_accepted() {
    // The mount check has to let the ordinary case through: a file in /etc
    // alongside a pool mounted at /srv.
    accepts(indoc! {"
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
            "name: gw\nfiles:\n  - from: ./f\n    to: /etc/thing\n    mode: {mode:?}\n"
        ));
    }
}

// --- delivery ----------------------------------------------------------

#[test]
fn an_artefact_asked_for_twice_is_refused() {
    let c = expect_contradiction("name: gw\noutputs:\n  - uki\n  - uki\n");
    assert!(c.problem.contains("asked for twice"), "{}", c.problem);
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_network_booted_system_cannot_ship_an_installer() {
    let c = expect_contradiction(indoc! {"
        name: gw
        target: network_boot
        outputs:
          - uki
          - live_installer
    "});
    assert_eq!(c.primary.field, "outputs");
    assert_eq!(c.related[0].field, "target");
    assert!(c.remedy.contains("no installation step"), "{}", c.remedy);
}

#[test]
fn a_network_booted_system_cannot_declare_pools() {
    // Disks are bound to pools by the installer. A machine that boots over
    // the network never runs that step, so the pools stay unassigned.
    let c = expect_contradiction(indoc! {"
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
        name: gw
        target: installation
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  mount: /srv
        outputs:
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
            "name: gw\nfiles:\n  - from: ./tool\n    to: /usr/local/bin/tool\n    mode: {mode:?}\n"
        ));
    }
}

#[test]
fn a_file_owned_by_an_account_the_image_does_not_create_is_refused() {
    let c = expect_contradiction(indoc! {"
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
        name: gw
        users:
          - name: appuser
            groups: [audio]
        files:
          - from: ./a
            to: /etc/a
            owner: appuser
            group: appuser
          - from: ./b
            to: /etc/b
            owner: root
          - from: ./c
            to: /etc/c
            owner: \"33\"
    "});
}

#[test]
fn a_file_may_belong_to_an_account_debian_makes() {
    // base-passwd's, on every image, and one a package creates when it is
    // installed (Q-090): whether that package is, the build finds out.
    accepts(indoc! {"
        name: gw
        files:
          - from: ./a
            to: /etc/a
            owner: www-data
            group: www-data
          - from: ./b
            to: /etc/b
            owner: postgres
            group: ssl-cert
    "});
}

#[test]
fn a_misspelt_account_is_refused_with_the_one_that_was_meant() {
    let c = expect_contradiction(indoc! {"
        name: gw
        files:
          - from: ./a
            to: /etc/a
            owner: postgress
    "});
    assert!(
        c.remedy.contains("`postgres` is a user Debian has"),
        "{}",
        c.remedy
    );
    let c = expect_contradiction(indoc! {"
        name: gw
        files:
          - from: ./a
            to: /etc/a
            group: www-dat
    "});
    assert_eq!(c.primary.field, "files.group");
    assert!(c.remedy.contains("`www-data`"), "{}", c.remedy);
}

#[test]
fn a_person_joins_only_groups_the_image_has() {
    accepts(indoc! {"
        name: gw
        users:
          - name: nick
            groups: [sudo, audio, docker, anna]
          - name: anna
    "});
    let invalid = expect_invalid(indoc! {"
        name: gw
        users:
          - name: nick
            groups: [sudo, audoi]
    "});
    assert_eq!(invalid.field, "users.groups");
    assert_eq!(invalid.location.line, 4);
    assert!(
        invalid.remedy.contains("`audio` is a group Debian has"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn a_person_is_not_named_like_an_account_every_image_has() {
    for (name, said) in [
        ("backup", "user \"backup\" with id 34"),
        ("audio", "group \"audio\" with id 29"),
    ] {
        let invalid = expect_invalid(&format!("name: gw\nusers:\n  - name: {name}\n"));
        assert_eq!(invalid.field, "users.name");
        assert!(invalid.remedy.contains(said), "{}", invalid.remedy);
    }
    // An account a package makes is not one every image has: not refused
    // as one.
    accepts("name: gw\nusers:\n  - name: postgres\n");
}

// --- networks, the parts that are new ----------------------------------

fn nets(body: &str) -> String {
    format!("name: gw\n{body}")
}

const LAN_AND_UPLINK: &str = indoc! {"
    networks:
      - name: private
        role: provider
        vlan: 170
        address: 192.168.10.1/24
      - name: external
        role: consumer
        address: pppoe
        pppoe:
          username: ISP-user
          password: vault:pppoe-isp
      - name: wan
        role: consumer
        address: dhcp
        public: true
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

#[test]
fn two_networks_on_one_vlan_are_refused() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
            vlan: 10
          - name: guest
            role: provider
            address: 192.168.20.1/24
            vlan: 10
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    assert_eq!(c.primary.field, "networks.vlan");
    assert!(c.remedy.contains("one broadcast domain"), "{}", c.remedy);
}

#[test]
fn only_one_network_can_be_the_public_one() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: wan-a
            role: consumer
            address: dhcp
            public: true
          - name: wan-b
            role: consumer
            address: dhcp
            public: true
    "}));
    assert!(
        c.problem.contains("two networks are marked"),
        "{}",
        c.problem
    );
}

#[test]
fn a_network_we_run_cannot_be_where_the_public_address_comes_from() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: private
            role: provider
            vlan: 180
            address: 192.168.10.1/24
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    assert_eq!(c.primary.field, "networks.role");
    assert!(c.remedy.contains("somebody else gives us"), "{}", c.remedy);
}

#[test]
fn a_subdomain_needs_a_network_we_run_and_a_domain() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            subdomain: lan
    "}));
    assert_eq!(
        c.related[0].note,
        "consumer: somebody else answers DNS here"
    );

    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: private
            role: provider
            vlan: 190
            address: 192.168.10.1/24
            subdomain: lan
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    assert!(c.problem.contains("no domain"), "{}", c.problem);
}

#[test]
fn two_networks_cannot_answer_under_one_subdomain() {
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: office.example.com
        networks:
          - name: private
            role: provider
            vlan: 200
            address: 192.168.10.1/24
            subdomain: lan
          - name: guest
            role: provider
            vlan: 210
            address: 192.168.20.1/24
            subdomain: lan
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "networks.subdomain");
}

#[test]
fn we_do_not_hand_out_addresses_on_somebody_elses_network() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            dhcp:
              range: 192.168.1.100-192.168.1.200
    "}));
    assert!(c.remedy.contains("two DHCP servers"), "{}", c.remedy);
}

#[test]
fn a_dhcp_range_outside_its_own_network_is_refused() {
    // Wholly outside, or reaching out of it at either end.
    for range in [
        "192.168.99.100-192.168.99.200",
        "192.168.10.100-192.168.11.20",
        "192.168.9.250-192.168.10.20",
    ] {
        let c = expect_contradiction(&nets(&format!(
            "networks:\n  - name: private\n    role: provider\n    vlan: 220\n    \
             address: 192.168.10.1/24\n    dhcp:\n      range: {range}\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )));
        assert!(
            c.problem.contains("not inside it"),
            "{range}: {}",
            c.problem
        );
        assert!(
            c.remedy.contains("cannot reach its gateway"),
            "{}",
            c.remedy
        );
    }
}

#[test]
fn a_dhcp_range_containing_the_gateway_is_refused() {
    // Some client would be handed the gateway's own address, and the network
    // would work until it did not -- at either end of the range as anywhere
    // in it.
    for (address, range) in [
        ("192.168.10.1", "192.168.10.1-192.168.10.200"),
        ("192.168.10.254", "192.168.10.100-192.168.10.254"),
        ("192.168.10.150", "192.168.10.100-192.168.10.200"),
    ] {
        let c = expect_contradiction(&nets(&format!(
            "networks:\n  - name: private\n    role: provider\n    vlan: 230\n    \
             address: {address}/24\n    dhcp:\n      range: {range}\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )));
        assert!(c.problem.contains("own address"), "{range}: {}", c.problem);
    }
}

#[test]
fn a_dhcp_range_holds_no_network_or_broadcast_address() {
    // Inside the network by its mask, and still nobody's to be handed.
    for (range, expected) in [
        (
            "192.168.10.0-192.168.10.200",
            "starts at the network's own address",
        ),
        (
            "192.168.10.100-192.168.10.255",
            "ends at the network's broadcast address",
        ),
    ] {
        let c = expect_contradiction(&nets(&format!(
            "networks:\n  - name: private\n    role: provider\n    vlan: 230\n    \
             address: 192.168.10.1/24\n    dhcp:\n      range: {range}\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )));
        assert!(c.problem.contains(expected), "for {range}: {}", c.problem);
        assert_eq!(c.primary.field, "networks.dhcp.range");
    }
    accepts(&nets(
        "networks:\n  - name: private\n    role: provider\n    vlan: 230\n    \
         address: 192.168.10.1/24\n    dhcp:\n      range: 192.168.10.2-192.168.10.254\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    ));
}

#[test]
fn being_a_wireless_access_point_is_refused_rather_than_ignored() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: private
            role: provider
            vlan: 240
            address: 192.168.10.1/24
            wlan:
              ssid: OfficeNet
              passphrase: vault:office-wifi
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "}));
    assert!(c.remedy.contains("does not run one"), "{}", c.remedy);
}

#[test]
fn joining_a_wireless_network_is_accepted() {
    accepts(&nets(indoc! {"
        drivers: [wifi]
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: OfficeNet
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "}));
}

#[test]
fn a_wireless_network_needs_the_machine_to_say_it_has_a_wireless_card() {
    // Q-096: the hardware a machine has is something the configuration says.
    // Without `wifi` nothing installs the firmware, what authenticates, or the
    // table of where a card may transmit.
    let wlan = indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: OfficeNet
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "};

    // With other hardware named, that line is pointed at as the one to add to.
    let refused = expect_contradiction(&nets(&format!("drivers: [audio]\n{wlan}")));
    assert_eq!(refused.primary.field, "networks.wlan.ssid");
    assert_eq!(refused.primary.location.line, 8);
    assert!(
        refused.problem.contains("\"office\""),
        "{}",
        refused.problem
    );
    assert!(refused.remedy.contains("`wifi`"), "{}", refused.remedy);
    assert_eq!(refused.related.len(), 1);
    assert_eq!(refused.related[0].field, "drivers");
    assert_eq!(refused.related[0].location.line, 2);

    // With no `drivers` at all, there is no line to point at but the network.
    let refused = expect_contradiction(&nets(wlan));
    assert_eq!(refused.primary.field, "networks.wlan.ssid");
    assert_eq!(refused.related, []);
}

// --- firewall ----------------------------------------------------------

/// Wraps a firewall body in the surrounding blocks. The body is dedented and
/// re-indented here so that a fixture written with `indoc!` and one written as
/// a plain literal end up the same -- getting that right per fixture is how
/// the last three of these tests failed.
fn fw(body: &str) -> String {
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    let common = lines
        .iter()
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let mut indented = String::new();
    for line in lines {
        indented.push_str("  ");
        indented.push_str(&line[common..]);
        indented.push('\n');
    }
    format!("name: gw\n{LAN_AND_UPLINK}firewall:\n{indented}")
}

#[test]
fn a_plain_route_is_accepted() {
    accepts(&fw("  routes:\n    - from: private\n      to: external\n"));
}

#[test]
fn a_route_naming_an_undeclared_network_is_refused() {
    let c = expect_contradiction(&fw("  routes:\n    - from: private\n      to: guest\n"));
    assert_eq!(c.primary.field, "firewall.routes.to");
    assert!(c.remedy.contains("private, external"), "{}", c.remedy);
}

#[test]
fn a_route_to_itself_is_refused() {
    let c = expect_contradiction(&fw("  routes:\n    - from: private\n      to: private\n"));
    assert!(c.problem.contains("to itself"), "{}", c.problem);
}

#[test]
fn the_same_permission_twice_is_refused() {
    let c = expect_contradiction(&fw(indoc! {"
          routes:
            - from: private
              to: external
            - from: private
              to: external
    "}));
    assert!(c.problem.contains("permitted twice"), "{}", c.problem);
}

#[test]
fn a_port_twice_in_one_entry_is_refused() {
    // Written differently, the same port: nftables would carry it once, and
    // the reader of the file would wonder which of the two was meant.
    let c = expect_contradiction(&fw(indoc! {"
          routes:
            - from: private
              to: external
              ports: [tcp/443, udp/443, tcp/0443]
    "}));
    assert_eq!(c.primary.field, "firewall.routes.ports");
    assert!(
        c.problem.contains("tcp/0443 is written twice"),
        "{}",
        c.problem
    );
}

#[test]
fn an_entry_that_carries_every_port_of_another_is_the_same_permission_twice() {
    let c = expect_contradiction(&fw(indoc! {"
          routes:
            - from: private
              to: external
              ports: [tcp/80, tcp/443]
            - from: private
              to: external
              ports: [tcp/443]
    "}));
    assert!(c.problem.contains("permitted twice"), "{}", c.problem);
    assert!(c.remedy.contains("every port"), "{}", c.remedy);
}

#[test]
fn the_same_clients_on_other_ports_are_one_entry_and_said_to_be() {
    // Not "permitted twice": neither entry permits what the other does. One
    // entry with both ports says the same, and the remedy says so.
    let c = expect_contradiction(&fw(indoc! {"
          routes:
            - from: private
              to: external
              ports: [tcp/80]
            - from: private
              to: external
              ports: [tcp/443]
              rate: 100/s
    "}));
    assert!(
        c.problem.contains("two entries for the same clients"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("ports of both"), "{}", c.remedy);
    assert!(!c.problem.contains("twice"), "{}", c.problem);
}

#[test]
fn a_port_open_to_everyone_and_narrowed_to_groups_is_refused() {
    // Q-095: two answers to who may use one port, and the open one is what
    // holds. An open entry with no ports carries every port.
    let groups = "  groups:\n    - name: printers\n      network: private\n      clients:\n        \
                  - address: 192.168.10.50\n";
    for (open, narrowed, port) in [
        ("", "\n      ports: [tcp/22]", None),
        (
            "\n      ports: [tcp/80, tcp/22]",
            "\n      ports: [tcp/22]",
            Some("tcp/22"),
        ),
        ("", "", None),
    ] {
        let c = expect_contradiction(&fw(&format!(
            "{groups}  routes:\n    - from: private\n      to: external{open}\n    \
             - from: private\n      to: external\n      only: [printers]{narrowed}\n"
        )));
        assert_eq!(c.primary.field, "firewall.routes.only");
        match port {
            Some(port) => assert!(c.problem.contains(port), "{}", c.problem),
            None => assert!(c.problem.contains("every port"), "{}", c.problem),
        }
        assert!(
            c.remedy.contains("either everyone's or the groups'"),
            "{}",
            c.remedy
        );
    }
}

#[test]
fn an_entry_for_every_port_beside_one_for_some_permits_them_twice() {
    // The same clients twice, once on every port and once on one: the one
    // with every port already carries it, whichever is written first.
    for (first, second) in [
        ("\n      ports: [tcp/22]", ""),
        ("", "\n      ports: [tcp/22]"),
    ] {
        let c = expect_contradiction(&fw(&format!(
            "  routes:\n    - from: private\n      to: external{first}\n    \
             - from: private\n      to: external{second}\n"
        )));
        assert!(c.problem.contains("is permitted twice"), "{}", c.problem);
    }
}

#[test]
fn a_pair_may_be_open_on_some_ports_and_narrowed_on_others() {
    // Q-095: the web for everyone and SSH for the administrators -- and
    // everything else for the administrators, beside the web for everyone.
    for narrowed in ["\n      ports: [tcp/22]", ""] {
        accepts(&fw(&format!(
            "  groups:\n    - name: admins\n      network: private\n      clients:\n        \
             - address: 192.168.10.50\n  routes:\n    - from: private\n      to: external\n      \
             ports: [tcp/80]\n    - from: private\n      to: external\n      only: [admins]\
             {narrowed}\n"
        )));
    }
}

#[test]
fn a_group_with_nobody_in_it_is_refused() {
    // The built version works and does nothing: the route exists, the set
    // exists, and nothing ever crosses. That is the shape of a file somebody
    // edited halfway, and it is worth saying rather than building.
    let c = expect_contradiction(&fw(indoc! {"
          groups:
            - name: printers
              network: private
              clients: []
          routes:
            - from: private
              to: external
              only: [printers]
    "}));
    assert_eq!(c.primary.field, "firewall.groups.clients");
    assert!(c.remedy.contains("permit nothing"), "{}", c.remedy);
}

#[test]
fn ceilings_no_route_carries_are_refused_and_ones_a_route_carries_are_kept() {
    // A group's ceilings hold its clients' forwarded connections; with no
    // route from their network, or only one narrowed to somebody else, they
    // hold nothing (Q-156).
    let group = |connections: &str| {
        format!(
            "  groups:\n    - name: printers\n      network: private\n      clients:\n        \
             - address: 192.168.10.50\n      connections: {connections}\n    - name: admins\n      \
             network: private\n      clients:\n        - address: 192.168.10.60\n"
        )
    };
    for routes in [
        String::new(),
        "  routes:\n    - from: private\n      to: external\n      only: [admins]\n".to_owned(),
    ] {
        let c = expect_contradiction(&fw(&format!("{}{routes}", group("{concurrent: 20000}"))));
        assert_eq!(c.primary.field, "firewall.groups.connections");
        assert!(
            c.remedy.contains("a route from its network"),
            "{}",
            c.remedy
        );
        assert!(c.remedy.contains("the group may stay"), "{}", c.remedy);
    }
    for (connections, only) in [
        ("{concurrent: 1}", ""),
        ("{concurrent: 131072}", "      only: [printers]\n"),
        ("{new: 1/s}", "      only: [admins, printers]\n"),
        ("{new: 65535/s}", ""),
        ("{concurrent: 20000, new: 1000/s}", ""),
    ] {
        accepts(&fw(&format!(
            "{}  routes:\n    - from: private\n      to: external\n{only}",
            group(connections)
        )));
    }
}

#[test]
fn a_rate_no_route_applies_is_refused_and_the_group_stays_allowed() {
    // A group's rates limit the routes narrowed to it; with none, the rate is
    // a line that does nothing (Q-089) -- on the group or on a client in it.
    for (rated, field) in [
        (
            "      rate: 100/min\n      clients:\n        - address: 192.168.10.50\n",
            "firewall.groups.rate",
        ),
        (
            "      clients:\n        - address: 192.168.10.50\n          rate: 10/s\n",
            "firewall.groups.clients.rate",
        ),
    ] {
        let c = expect_contradiction(&fw(&format!(
            "  groups:\n    - name: printers\n      network: private\n{rated}"
        )));
        assert_eq!(c.primary.field, field);
        assert!(c.remedy.contains("routes narrowed to it"), "{}", c.remedy);
        assert!(c.remedy.contains("the group may stay"), "{}", c.remedy);
    }

    // Without a rate it is a group for its reservations, and stays.
    accepts(&fw(
        "  groups:\n    - name: printers\n      network: private\n      clients:\n        \
         - address: 192.168.10.50\n          mac: \"52:54:00:12:34:56\"\n",
    ));
    // And with a route narrowed to it, its rates limit that route.
    accepts(&fw(
        "  groups:\n    - name: printers\n      network: private\n      rate: 100/min\n      \
         clients:\n        - address: 192.168.10.50\n  routes:\n    - from: private\n      \
         to: external\n      only: [printers]\n",
    ));
}

#[test]
fn a_route_limited_to_an_unknown_group_is_refused() {
    let c = expect_contradiction(&fw(
        "  routes:\n    - from: private\n      to: external\n      only: [printers]\n",
    ));
    assert_eq!(c.primary.field, "firewall.routes.only");
    assert!(c.remedy.contains("no groups are declared"), "{}", c.remedy);
}

#[test]
fn a_group_used_from_the_wrong_network_is_refused() {
    // None of those clients is ever the source of that traffic, so the limit
    // permits nothing while reading as though it permits something.
    let c = expect_contradiction(&fw(indoc! {"
          groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
          routes:
            - from: external
              to: private
              only: [printers]
    "}));
    assert!(
        c.problem.contains("and the route comes from"),
        "{}",
        c.problem
    );
}

#[test]
fn a_client_outside_its_own_network_is_refused() {
    let c = expect_contradiction(&fw(indoc! {"
          groups:
            - name: printers
              network: private
              clients:
                - address: 10.0.0.5
          routes:
            - from: private
              to: external
              only: [printers]
    "}));
    assert_eq!(c.primary.field, "firewall.groups.clients.address");
    assert!(c.remedy.contains("never matches"), "{}", c.remedy);
}

#[test]
fn a_client_is_another_host_on_its_network() {
    // On the network by its mask, and still not a client: this machine, or an
    // address no host answers from.
    for (address, expected) in [
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.0", "network or broadcast address"),
        ("192.168.10.255", "network or broadcast address"),
    ] {
        let c = expect_contradiction(&fw(&format!(
            "groups:\n  - name: printers\n    network: private\n    clients:\n      \
             - address: {address}\nroutes:\n  - from: private\n    to: external\n    \
             only: [printers]\n"
        )));
        assert_eq!(c.primary.field, "firewall.groups.clients.address");
        assert!(c.problem.contains(expected), "for {address}: {}", c.problem);
    }
}

/// A served network with a pool, and a group of one client on it.
fn pooled(client: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: private\n    role: provider\n    \
         vlan: 170\n    address: 192.168.10.1/24\n    dhcp:\n      \
         range: 192.168.10.100-192.168.10.200\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         firewall:\n  groups:\n    - name: printers\n      network: private\n      \
         clients:\n{client}"
    )
}

#[test]
fn a_client_in_the_pool_that_nothing_reserves_is_refused() {
    // DHCP may hand its address to another machine, and the rule written for
    // this one then applies to that one.
    for address in ["192.168.10.100", "192.168.10.150", "192.168.10.200"] {
        let c = expect_contradiction(&pooled(&format!("        - address: {address}\n")));
        assert_eq!(
            c.primary.field, "firewall.groups.clients.address",
            "{address}"
        );
        assert_eq!(c.related[0].field, "networks.dhcp.range");
        assert!(c.remedy.contains("mac"), "{}", c.remedy);
    }
}

#[test]
fn a_client_outside_the_pool_or_reserved_in_it_is_accepted() {
    // The edges just outside, and an address inside that a reservation keeps
    // for the machine it was written for.
    accepts(&pooled("        - address: 192.168.10.99\n"));
    accepts(&pooled("        - address: 192.168.10.201\n"));
    accepts(&pooled(
        "        - address: 192.168.10.150\n          mac: \"aa:bb:cc:dd:ee:ff\"\n",
    ));
}

#[test]
fn a_mac_rule_used_across_a_boundary_is_refused() {
    // Refused by the rule that a group is only usable from its own network,
    // which subsumes this: once a packet has been routed the MAC is the
    // router's, and a group can never be used on routed traffic.
    let c = expect_contradiction(&fw(indoc! {"
          groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
                  mac: \"aa:bb:cc:dd:ee:ff\"
          routes:
            - from: external
              to: private
              only: [printers]
    "}));
    assert_eq!(c.primary.field, "firewall.routes.only");
    assert!(
        c.problem.contains("and the route comes from"),
        "{}",
        c.problem
    );
}

#[test]
fn a_port_number_is_just_a_number() {
    // There used to be a blanket refusal of 53, 67, 68 and 123 here, and it
    // was too blunt: a user may run their own service on any of them. What
    // needs protecting is atomos's own resolver and time service, and that
    // follows from the network role and the matrix rather than from a rule
    // about numbers -- see the derived service claims.
    for port in ["udp/53", "udp/67", "udp/123", "tcp/53"] {
        accepts(&fw(&format!(
            "routes:\n  - from: private\n    to: external\n    ports: [{port:?}]\n"
        )));
    }
}

#[test]
fn a_machine_that_runs_no_network_cannot_route() {
    let c = expect_contradiction(indoc! {"
        name: laptop
        networks:
          - name: office
            role: consumer
            address: dhcp
          - name: home
            role: consumer
            address: dhcp
        firewall:
          routes:
            - from: office
              to: home
    "});
    assert!(
        c.problem.contains("runs no network of its own"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("role: provider"), "{}", c.remedy);
}

#[test]
fn a_full_router_configuration_is_accepted() {
    accepts(indoc! {"
        name: gw
        domain: office.example.com
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
            subdomain: lan
            vlan: 10
            dhcp:
              range: 192.168.10.100-192.168.10.200
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            public: true
        firewall:
          groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
                  mac: \"aa:bb:cc:dd:ee:ff\"
              rate: 100/min
          routes:
            - from: private
              to: external
              ports: [tcp/443, tcp/80]
              rate: 1000/s
            - from: private
              to: external
              only: [printers]
              ports: [tcp/631]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "});
}

#[test]
fn two_groups_under_one_name_are_refused() {
    let c = expect_contradiction(&fw(indoc! {"
        groups:
          - name: printers
            network: private
            clients:
              - address: 192.168.10.50
          - name: printers
            network: private
            clients:
              - address: 192.168.10.51
    "}));
    assert_eq!(c.primary.field, "firewall.groups.name");
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_group_on_an_undeclared_network_is_refused() {
    let c = expect_contradiction(&fw(indoc! {"
        groups:
          - name: printers
            network: guest
            clients:
              - address: 192.168.10.50
    "}));
    assert_eq!(c.primary.field, "firewall.groups.network");
    assert!(c.remedy.contains("private, external"), "{}", c.remedy);
}

#[test]
fn a_group_on_a_network_with_no_fixed_range_is_accepted() {
    // There is no range for a client to be outside of, so there is nothing to
    // check -- and inventing a check would mean inventing an answer.
    accepts(&fw(indoc! {"
        groups:
          - name: laptops
            network: external
            clients:
              - address: 10.0.0.5
        routes:
          - from: external
            to: private
            only: [laptops]
    "}));
}

#[test]
fn a_route_naming_the_wrong_group_lists_the_groups_that_exist() {
    let c = expect_contradiction(&fw(indoc! {"
        groups:
          - name: printers
            network: private
            clients:
              - address: 192.168.10.50
        routes:
          - from: private
            to: external
            only: [scanners]
    "}));
    assert!(c.remedy.contains("printers"), "{}", c.remedy);
}

#[test]
fn a_firewall_route_with_no_networks_at_all_says_so() {
    let c = expect_contradiction(indoc! {"
        name: gw
        firewall:
          routes:
            - from: private
              to: external
    "});
    assert!(
        c.remedy.contains("no networks are declared at all"),
        "{}",
        c.remedy
    );
}

// --- ssh facing outward ------------------------------------------------

#[test]
fn ssh_reachable_from_the_public_network_is_refused_naming_both_lines() {
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 250
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            public: true
        users:
          - name: nick
        ssh:
          reachable_from: [external]
          users:
            - name: nick
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "ssh.reachable_from");
    assert_eq!(
        c.related[0].field, "networks.public",
        "the line that makes it outward-facing must be named too"
    );
    assert_eq!(
        c.related[0].location.line, 10,
        "`public: true` itself, not the network's name"
    );
}

#[test]
fn ssh_on_an_inward_network_is_accepted_even_when_a_public_one_exists() {
    accepts(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 260
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            public: true
        users:
          - name: nick
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
}

// --- identity ----------------------------------------------------------

#[test]
fn a_hostname_carrying_its_own_domain_beside_a_domain_is_refused() {
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: office.example.com
        system:
          hostname: gw.other.test
    "});
    assert_eq!(c.primary.field, "system.hostname");
    assert_eq!(c.related[0].field, "domain");
    assert!(
        c.remedy.contains("hostname: gw"),
        "the remedy names the label to keep: {}",
        c.remedy
    );
}

#[test]
fn a_bare_hostname_below_a_domain_is_the_normal_case() {
    accepts(indoc! {"
        name: gw
        domain: office.example.com
        system:
          hostname: gw
    "});
}

#[test]
fn a_hostname_with_dots_and_no_domain_is_its_own_fully_qualified_name() {
    // Nothing contradicts it: a machine that is not under an atomos-managed
    // domain may carry its full name here, and often does.
    accepts(indoc! {"
        name: gw
        system:
          hostname: gw.other.test
    "});
}

#[test]
fn a_system_block_that_sets_no_hostname_says_nothing_about_the_domain() {
    // The hostname then defaults to the build name, which is one label.
    accepts(indoc! {"
        name: gw
        domain: office.example.com
        system:
          timezone: Europe/Berlin
    "});
}

// --- services ----------------------------------------------------------

/// A configuration with one service, whose fields the test fills in.
fn svc(body: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: private\n    role: provider\n    vlan: 40\n    \
         address: 192.168.10.1/24\n  - name: external\n    role: consumer\n    \
         address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         apps:\n  - name: metrics\n    description: A thing\n    \
         command: [/usr/bin/thing]\n{body}"
    )
}

#[test]
fn two_services_under_one_name_are_refused_naming_both() {
    let c = expect_contradiction(indoc! {"
        name: gw
        apps:
          - name: metrics
            description: One
            command: [/usr/bin/one]
            isolated: true
          - name: metrics
            description: Another
            command: [/usr/bin/another]
            isolated: true
    "});
    assert_eq!(c.primary.location.line, 7);
    assert_eq!(c.related[0].location.line, 3, "the first must be named too");
    assert!(c.remedy.contains("overwrite"), "{}", c.remedy);
}

#[test]
fn an_isolated_service_that_also_asks_for_something_is_refused() {
    // isolated is one switch over several things, so it contradicts each of
    // them rather than quietly winning.
    for (body, field) in [
        ("    isolated: true\n    port: 9100\n", "apps.port"),
        (
            "    isolated: true\n    port: 9100\n    reachable_from: [private]\n",
            "apps.port",
        ),
        ("    isolated: true\n    state: true\n", "apps.state"),
    ] {
        let c = expect_contradiction(&svc(body));
        assert_eq!(c.primary.field, field, "for {body:?}");
        assert!(
            c.remedy.contains("not isolated"),
            "the message has to say which way out: {}",
            c.remedy
        );
    }
}

#[test]
fn a_service_that_may_be_reached_has_to_say_on_which_port() {
    // The firewall opens a port, not a service. Without one there is nothing
    // to open and nothing to check afterwards.
    let c = expect_contradiction(&svc("    isolated: false\n    reachable_from: [private]\n"));
    assert_eq!(c.primary.field, "apps.reachable_from");
    // The missing port has no line, so nothing is pointed at in its name.
    assert!(c.related.is_empty(), "{c}");
    assert!(c.primary.note.contains("no `port`"), "{}", c.primary.note);
}

#[test]
fn a_service_cannot_answer_on_a_network_that_is_not_declared() {
    let c = expect_contradiction(&svc(
        "    isolated: false\n    port: 9100\n    reachable_from: [nowhere]\n",
    ));
    assert!(c.remedy.contains("private, external"), "{}", c.remedy);
}

#[test]
fn a_service_reachable_from_the_public_network_is_refused_naming_both() {
    // The same rule as ssh: whether anything outside reaches this machine is
    // one decision for the whole machine, not one a service list makes.
    let c = expect_contradiction(&svc(
        "    isolated: false\n    port: 9100\n    reachable_from: [external]\n",
    ));
    assert_eq!(c.primary.field, "apps.reachable_from");
    assert_eq!(c.related[0].field, "networks.public");
}

#[test]
fn a_service_that_is_consistent_is_accepted() {
    accepts(&format!(
        "{}{KEPT}",
        svc(
            "    isolated: false\n    port: 9100\n    proxied: false\n    \
             reachable_from: [private]\n    subvolume: metrics\n"
        )
    ));
    accepts(&svc("    isolated: true\n"));
}

/// A pool whose subvolume `metrics` waits for the service of that name.
const KEPT: &str = "storage:\n  pools:\n    - name: data\n      disks: 1\n      \
                    enforce_integrity: false\n      subvolumes:\n        - name: metrics\n";

// --- where a service keeps its state (Q-093) -------------------------------

#[test]
fn a_service_has_a_state_directory_where_it_asks_for_one_or_is_given_a_subvolume() {
    let has_state = |source: &str| parse("gw.yaml", source).expect("accepted").apps[0].has_state();
    assert!(!has_state(&svc("    isolated: true\n")));
    assert!(has_state(&format!(
        "{}{KEPT}",
        svc("    isolated: false\n    subvolume: metrics\n")
    )));
    assert!(has_state(&format!(
        "{}storage:\n  pools:\n    - name: data\n      disks: 1\n      \
         enforce_integrity: false\n      subvolumes:\n        - name: lib\n          \
         mount: /var/lib/private\n",
        svc("    isolated: false\n    state: true\n")
    )));
}

#[test]
fn a_runtime_is_said_by_the_word_it_was_written_as() {
    for word in ["java", "node", "dotnet"] {
        let config = parse(
            "gw.yaml",
            &svc(&format!("    isolated: true\n    runtime: {word}\n")),
        )
        .expect("accepted");
        let runtime = config.apps[0].runtime.as_ref().expect("a runtime");
        assert_eq!(runtime.value.word(), word);
    }
}

#[test]
fn state_in_memory_is_refused_with_a_subvolume_to_name() {
    // The writable layer is memory: a state directory on it is gone at the
    // next boot, which `state: true` reads as the opposite of.
    let c = expect_contradiction(&svc("    isolated: false\n    state: true\n"));
    assert_eq!(c.primary.field, "apps.state");
    assert!(c.remedy.contains("`subvolume: metrics`"), "{}", c.remedy);
    assert!(
        c.remedy.contains("/var/lib/private/metrics"),
        "{}",
        c.remedy
    );

    // A subvolume whose own mount covers the state directory keeps it too --
    // below /var/lib, which holds dpkg's database and is not a mount point.
    accepts(&format!(
        "{}storage:\n  pools:\n    - name: data\n      disks: 1\n      \
         enforce_integrity: false\n      subvolumes:\n        - name: lib\n          \
         mount: /var/lib/private\n",
        svc("    isolated: false\n    state: true\n")
    ));
    // And naming one says everything `state: true` would.
    accepts(&format!(
        "{}{KEPT}",
        svc("    isolated: false\n    state: true\n    subvolume: metrics\n")
    ));
}

#[test]
fn a_named_subvolume_is_one_declared_waiting_for_the_service() {
    // Nobody declares it.
    let c = expect_contradiction(&svc("    isolated: false\n    subvolume: metrics\n"));
    assert_eq!(c.primary.field, "apps.subvolume");
    assert!(c.remedy.contains("Declared: none"), "{}", c.remedy);
    // A name a letter off the one declared: the remedy says which there are.
    let c = expect_contradiction(&format!(
        "{}{KEPT}        - name: logs\n",
        svc("    isolated: false\n    subvolume: metric\n")
    ));
    assert!(c.remedy.contains("Declared: metrics, logs"), "{}", c.remedy);

    // It has a mount of its own: one place says where it goes.
    let c = expect_contradiction(&format!(
        "{}{KEPT}          mount: /srv/metrics\n",
        svc("    isolated: false\n    subvolume: metrics\n")
    ));
    assert_eq!(c.related[0].field, "storage.pools.subvolumes.mount");
    assert!(c.remedy.contains("take its mount out"), "{}", c.remedy);

    // Two pools have one of that name.
    let c = expect_contradiction(&format!(
        "{}{KEPT}    - name: more\n      disks: 1\n      enforce_integrity: false\n      \
         subvolumes:\n        - name: metrics\n",
        svc("    isolated: false\n    subvolume: metrics\n")
    ));
    assert!(
        c.problem.contains("two subvolumes are called"),
        "{}",
        c.problem
    );
}

#[test]
fn a_subvolume_is_one_services_and_mounted_somewhere() {
    let two = format!(
        "{}  - name: other\n    description: Another\n    command: [/usr/bin/other]\n    \
         isolated: false\n    subvolume: metrics\n{KEPT}",
        svc("    isolated: false\n    subvolume: metrics\n")
    );
    let c = expect_contradiction(&two);
    assert!(
        c.problem.contains("two services keep their state"),
        "{}",
        c.problem
    );

    let c = expect_contradiction(&format!("{}{KEPT}", svc("    isolated: true\n")));
    assert!(c.problem.contains("mounted nowhere"), "{}", c.problem);
}

#[test]
fn a_service_that_keeps_nothing_names_nothing_to_keep_it_on() {
    let c = expect_contradiction(&format!(
        "{}{KEPT}",
        svc("    isolated: false\n    state: false\n    subvolume: metrics\n")
    ));
    assert_eq!(c.primary.field, "apps.state");

    // Isolated is the same sentence as no state, and says so first.
    let c = expect_contradiction(&format!(
        "{}{KEPT}",
        svc("    isolated: true\n    subvolume: metrics\n")
    ));
    assert_eq!(c.primary.field, "apps.subvolume");
    assert!(c.problem.contains("isolated"), "{}", c.problem);
}

#[test]
fn a_network_booted_machine_keeps_nothing() {
    let c = expect_contradiction(&format!(
        "{}target: network_boot\n",
        svc("    isolated: false\n    state: true\n")
    ));
    assert_eq!(c.related[0].field, "target");
    assert!(c.remedy.contains("starts from its image"), "{}", c.remedy);
}

#[test]
fn an_isolated_service_that_names_a_network_is_refused_even_without_a_port() {
    // The three consequences of `isolated` are checked in the order a reader
    // would notice them, so each has to be reachable on its own.
    let c = expect_contradiction(&svc("    isolated: true\n    reachable_from: [private]\n"));
    assert_eq!(c.primary.field, "apps.reachable_from");
}

#[test]
fn a_service_reaching_for_a_network_in_a_file_with_none_says_so() {
    let c = expect_contradiction(indoc! {"
        name: gw
        apps:
          - name: metrics
            description: A thing
            command: [/usr/bin/thing]
            isolated: false
            port: 9100
            reachable_from: [private]
    "});
    assert!(
        c.remedy.contains("no networks are declared at all"),
        "{}",
        c.remedy
    );
}

// --- sites (Q-161) -----------------------------------------------------

/// `svc` with the instance's domain, and the vault its internal CA's root is
/// in.
fn site(body: &str) -> String {
    format!(
        "{}domain: office.example.com\nvault:\n  unlock: passphrase\n",
        svc(body)
    )
}

/// What a site is reached from, in `site`'s file.
const SITED: &str = "    isolated: false\n    port: 8080\n    reachable_from: [private]\n";

#[test]
fn a_site_with_a_domain_and_a_vault_is_accepted() {
    accepts(&site(SITED));
    // `proxied: true` says what saying nothing says.
    accepts(&site(&format!("{SITED}    proxied: true\n")));
}

#[test]
fn a_site_without_a_domain_is_refused_with_both_ways_out() {
    // A port is a site's unless the file says otherwise, and a site is a name
    // under the domain.
    let c = expect_contradiction(&svc(SITED));
    assert_eq!(
        (c.primary.field.as_str(), c.primary.location.line),
        ("apps.port", 18)
    );
    assert!(c.problem.contains("metrics.<domain>"), "{}", c.problem);
    for way in ["`domain:`", "`proxied: false`"] {
        assert!(c.remedy.contains(way), "{way}: {}", c.remedy);
    }
}

#[test]
fn a_site_needs_the_vault_its_ca_s_root_is_in() {
    let c = expect_contradiction(&format!("{}domain: office.example.com\n", svc(SITED)));
    assert_eq!(c.primary.field, "apps.port");
    assert!(
        c.primary.note.contains("vault:ca_root"),
        "{}",
        c.primary.note
    );
}

#[test]
fn a_service_that_does_not_speak_http_keeps_its_port_and_needs_neither() {
    accepts(&svc(&format!("{SITED}    proxied: false\n")));
}

#[test]
fn proxied_without_a_port_is_refused() {
    let c = expect_contradiction(&svc("    isolated: false\n    proxied: false\n"));
    assert_eq!(c.primary.field, "apps.proxied");
    assert!(c.remedy.contains("the port it is about"), "{}", c.remedy);
}

#[test]
fn a_site_s_name_is_one_label_of_the_name_it_is_served_as() {
    // Every name is one label at most (RFC 1035), which is what a site's
    // name has to be: 64 characters are refused as a name, site or not.
    let named = |length: usize| {
        site(SITED).replacen(
            "name: metrics",
            &format!("name: m{}", "e".repeat(length - 1)),
            1,
        )
    };
    let refused = expect_invalid(&named(64));
    assert_eq!(refused.field, "apps.name");
    accepts(&named(63));
}

/// Two sites, `wiki` reached from `private` and `office`, and `books` from
/// what `books` writes: `office`'s addresses come from somebody else's DHCP
/// server, `lab`'s are this machine's own.
fn two_sites(books: &str) -> String {
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: private\n    \
         role: provider\n    vlan: 40\n    address: 192.168.10.1/24\n  - name: lab\n    \
         role: provider\n    vlan: 50\n    address: 192.168.20.1/24\n  - name: office\n    \
         role: consumer\n    address: dhcp\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         apps:\n  - name: wiki\n    description: The wiki\n    command: [/usr/bin/wiki]\n    \
         isolated: false\n    port: 8080\n    reachable_from: [private, lab, office]\n  - \
         name: books\n    description: The books\n    command: [/usr/bin/books]\n    \
         isolated: false\n    port: 8081\n    reachable_from: [{books}]\nvault:\n  unlock: \
         passphrase\n"
    )
}

#[test]
fn a_site_kept_from_a_network_whose_addresses_are_somebody_else_s_is_refused() {
    // 443 is open on office for the wiki, and Caddy could not tell the
    // books' clients from office's.
    let c = expect_contradiction(&two_sites("private, lab"));
    assert_eq!(
        (c.primary.field.as_str(), c.primary.location.line),
        ("apps.reachable_from", 27)
    );
    assert!(c.primary.note.contains("\"office\""), "{}", c.primary.note);
    assert_eq!(
        (c.related[0].field.as_str(), c.related[0].location.line),
        ("apps.port", 32)
    );
    assert!(c.problem.contains("\"books\""), "{}", c.problem);
    // Reached from office like the wiki, and kept from what Caddy knows the
    // addresses of: fine.
    accepts(&two_sites("private, office"));
    accepts(&two_sites("office"));
}

// --- what the internet reaches (Q-132) ---------------------------------

/// `body`'s service named in the exposure block.
fn exposing(source: &str) -> String {
    format!("{source}exposure:\n  apps: [metrics]\n")
}

#[test]
fn an_exposed_site_and_an_exposed_port_are_accepted() {
    accepts(&exposing(&site(SITED)));
    accepts(&exposing(&svc(&format!("{SITED}    proxied: false\n"))));
}

#[test]
fn the_exposure_block_names_a_service_on_a_port_of_a_machine_with_a_public_network() {
    let c = expect_contradiction(&exposing(&site(SITED)).replace("[metrics]", "[shop]"));
    assert_eq!(c.primary.field, "exposure.apps");
    assert!(c.remedy.contains("metrics"), "{}", c.remedy);
    let c = expect_contradiction(&exposing(&svc("    isolated: false\n")));
    assert_eq!(
        (c.primary.field.as_str(), c.related[0].field.as_str()),
        ("exposure.apps", "apps.name")
    );
    assert!(c.remedy.contains("port"), "{}", c.remedy);
    let c = expect_contradiction(&exposing(&site(SITED)).replace("    public: true\n", ""));
    assert!(c.remedy.contains("`public: true`"), "{}", c.remedy);
    // A file with none of its kind at all is told so.
    let c = expect_contradiction("name: gw\nexposure:\n  apps: [shop]\n");
    assert!(c.remedy.contains("none are declared"), "{}", c.remedy);
}

#[test]
fn an_exposure_block_that_exposes_nothing_or_a_service_twice_is_refused() {
    let invalid = expect_invalid(&format!("{}exposure:\n  apps: []\n", site(SITED)));
    assert_eq!(invalid.field, "exposure.apps");
    assert!(
        invalid.problem.contains("exposes nothing"),
        "{}",
        invalid.problem
    );
    let invalid = expect_invalid(&format!(
        "{}exposure:\n  apps: [metrics, metrics]\n",
        site(SITED)
    ));
    assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
    // A block with no list at all says so of itself.
    let invalid = expect_invalid(&format!("{}exposure: {{}}\n", site(SITED)));
    assert_eq!(invalid.field, "exposure");
    assert!(
        invalid.problem.contains("the block exposes nothing"),
        "{}",
        invalid.problem
    );
}

/// The wiki the internet reaches, and `wiki` too, and the books from `books`
/// alone: `lab`'s addresses are this machine's own, `office`'s somebody
/// else's.
fn exposed_wiki(wiki: &str, books: &str) -> String {
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: private\n    \
         role: provider\n    vlan: 40\n    address: 192.168.10.1/24\n  - name: lab\n    \
         role: provider\n    vlan: 50\n    address: 192.168.20.1/24\n  - name: office\n    \
         role: consumer\n    vlan: 60\n    address: dhcp\n  - name: external\n    \
         role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\napps:\n  - name: wiki\n    description: The wiki\n    \
         command: [/usr/bin/wiki]\n    isolated: false\n    port: 8080\n    \
         reachable_from: [{wiki}]\n  - name: books\n    description: The books\n    \
         command: [/usr/bin/books]\n    isolated: false\n    port: 8081\n    \
         reachable_from: [{books}]\nexposure:\n  apps: [wiki]\nvault:\n  unlock: \
         passphrase\n"
    )
}

#[test]
fn a_site_kept_from_the_internet_is_refused_where_its_own_addresses_are_somebody_else_s() {
    // 443 is open to the internet for the wiki, so the books let in their
    // own networks' clients by their ranges -- and office's are not known.
    let c = expect_contradiction(&exposed_wiki("private, office", "office"));
    assert_eq!(c.primary.field, "exposure.apps");
    assert!(c.primary.note.contains("\"wiki\""), "{}", c.primary.note);
    assert!(c.problem.contains("from the internet"), "{}", c.problem);
    assert!(c.problem.contains("\"office\""), "{}", c.problem);
    assert_eq!(c.related[0].field, "apps.port");
    // Its own networks' ranges known, it is told apart from the internet.
    accepts(&exposed_wiki("private, office", "lab"));
    accepts(&exposed_wiki("private", "private, lab"));
    // And reached from office like the wiki, office is no network it is
    // kept from -- but the internet still is.
    expect_contradiction(&exposed_wiki("private, office", "private, office"));
}

// --- whose certificate (Q-202) ------------------------------------------

#[test]
fn a_site_may_be_served_with_a_certificate_of_let_s_encrypt_s() {
    accepts(&format!(
        "{}acme:\n  email: ops@office.example.com\n",
        site(&format!("{SITED}    certificate: public\n"))
    ));
    accepts(&site(&format!("{SITED}    certificate: internal\n")));
    // Told an address nobody could read, the issuer is told nothing.
    let long = format!("{}@office.example.com", "o".repeat(65));
    for email in [
        "ops",
        "@office.example.com",
        "ops@",
        "\"o p\"@office.example.com",
        long.as_str(),
        "ops@office..example.com",
    ] {
        let invalid = expect_invalid(&format!(
            "{}acme:\n  email: '{email}'\n",
            site(&format!("{SITED}    certificate: public\n"))
        ));
        assert_eq!(invalid.field, "acme.email", "{email}");
        assert!(
            invalid
                .problem
                .contains("not an address an issuer can be told"),
            "{email}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_certificate_is_a_site_s_and_a_public_one_is_asked_for_from_the_internet() {
    // A port opened as it is answers with whatever it has itself.
    let c = expect_contradiction(&svc(&format!(
        "{SITED}    proxied: false\n    certificate: public\n"
    )));
    assert_eq!(c.primary.field, "apps.certificate");
    assert!(c.remedy.contains("take `certificate` out"), "{}", c.remedy);
    // Let's Encrypt asks from the internet, which needs a public network.
    let c = expect_contradiction(
        &site(&format!("{SITED}    certificate: public\n")).replace("    public: true\n", ""),
    );
    assert_eq!(c.primary.field, "apps.certificate");
    assert!(c.remedy.contains("`public: true`"), "{}", c.remedy);
    // The internal CA's needs no internet -- and a machine with no way out
    // names no resolver it could not reach (Q-268).
    accepts(
        &site(&format!("{SITED}    certificate: internal\n"))
            .replace("    public: true\n", "")
            .replace("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n", ""),
    );
}

// --- the certificates a site's clients show (Q-180, Q-181) ---------------

#[test]
fn a_site_s_clients_show_certificates_an_app_issues() {
    // The site's own app issues them, or another under `apps`.
    accepts(&site(&format!("{SITED}    clients: metrics\n")));
    accepts(&site(&format!(
        "{SITED}    clients: enrol\n  - name: enrol\n    description: Issues the devices' \
         certificates\n    command: [/usr/bin/enrol]\n    isolated: true\n"
    )));
    // No app of that name: the ones there are, named.
    let c = expect_contradiction(&site(&format!("{SITED}    clients: nobody\n")));
    assert_eq!(c.primary.field, "apps.clients");
    assert!(c.problem.contains("\"nobody\""), "{}", c.problem);
    assert!(c.remedy.ends_with("metrics"), "{}", c.remedy);
    // A port opened as it is asks its clients for nothing of Caddy's.
    let c = expect_contradiction(&site(&format!(
        "{SITED}    proxied: false\n    clients: metrics\n"
    )));
    assert_eq!(c.primary.field, "apps.clients");
    assert!(c.problem.contains("it is no site"), "{}", c.problem);
}

// --- one listener on each port -------------------------------------------

#[test]
fn two_services_on_one_port_are_refused_naming_both() {
    let source = format!(
        "{}  - name: other\n    description: Another\n    command: [/usr/bin/other]\n    \
         isolated: false\n    port: 9100\n    proxied: false\n",
        svc("    isolated: false\n    port: 9100\n    proxied: false\n")
    );
    let c = expect_contradiction(&source);
    assert_eq!(c.primary.location.line, 24);
    assert_eq!(
        c.related[0].location.line, 18,
        "the first must be named too"
    );
    assert!(
        c.problem.contains("\"metrics\" listens on too"),
        "{}",
        c.problem
    );
}

#[test]
fn a_service_is_refused_the_ports_the_machine_answers_on_itself() {
    // 53 on a network the machine serves, which `svc` has.
    let c = expect_contradiction(&svc(
        "    isolated: false\n    port: 53\n    proxied: false\n",
    ));
    assert_eq!(c.related[0].field, "networks.role");
    assert!(c.problem.contains("resolver"), "{}", c.problem);
    // 22 where SSH is on.
    let c = expect_contradiction(&format!(
        "{}users:\n  - name: ada\nssh:\n  reachable_from: [private]\n  users:\n    - name: \
         ada\n      keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse \
         ada@ws\n",
        svc("    isolated: false\n    port: 22\n    proxied: false\n")
    ));
    assert_eq!(c.related[0].field, "ssh.reachable_from");
    // 443 and 80 where there is a site, a site or not itself.
    for port in [443, 80] {
        let c = expect_contradiction(&site(&format!(
            "{SITED}  - name: other\n    description: Another\n    command: [/usr/bin/other]\n    \
             isolated: false\n    port: {port}\n    proxied: false\n"
        )));
        assert_eq!(c.related[0].field, "apps.port", "{port}");
        assert!(c.problem.contains("Caddy"), "{}", c.problem);
        let c = expect_contradiction(&site(&SITED.replace("8080", &port.to_string())));
        assert!(c.related.is_empty(), "nothing but itself to point at: {c}");
    }
    // Without a site, 443 is any service's.
    accepts(&svc(
        "    isolated: false\n    port: 443\n    proxied: false\n",
    ));
}

// --- where this machine asks -------------------------------------------

#[test]
fn a_machine_that_serves_a_network_has_to_say_where_it_asks() {
    // Its clients are told to ask it, and it would have nowhere to forward to.
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 270
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            public: true
    "});
    assert_eq!(c.primary.field, "networks.role");
    assert_eq!(c.related[0].field, "networks.name");
    assert!(
        c.remedy.contains("your network and your contract"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_machine_with_no_way_out_asks_nobody_and_names_no_resolver_it_cannot_reach() {
    // Q-268: it answers its own names and refuses every other at once.
    let alone = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 270
            address: 192.168.10.1/24
    "};
    accepts(alone);
    // A resolver on a network of its own is one it reaches.
    accepts(&format!(
        "{alone}dns:\n  upstream: [192.168.10.53, 192.168.10.54]\n"
    ));
    // One on the internet is not, without a way out to it.
    let c = expect_contradiction(&format!(
        "{alone}dns:\n  upstream: [192.168.10.53, 9.9.9.9]\n"
    ));
    assert_eq!(c.primary.field, "dns.upstream");
    assert_eq!(c.primary.location.line, 8);
    assert!(c.problem.contains("\"9.9.9.9\""), "{}", c.problem);
    assert!(c.remedy.contains("take the block out"), "{}", c.remedy);
}

#[test]
fn a_machine_that_serves_nothing_has_nothing_to_forward() {
    // §11b: a field that does nothing is a field somebody will believe in.
    let c = expect_contradiction(indoc! {"
        name: laptop
        networks:
          - name: office
            role: consumer
            address: dhcp
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "dns.upstream");
    assert!(c.remedy.contains("take the block out"), "{}", c.remedy);
}

#[test]
fn the_same_resolver_twice_is_not_two_resolvers() {
    // A list of length two and a single point of failure, which is the thing
    // two resolvers are for.
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 280
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 9.9.9.9]
    "});
    assert_eq!(c.primary.field, "dns.upstream");
    assert_eq!(c.related[0].note, "already named here");
}

#[test]
fn two_different_resolvers_on_a_machine_that_serves_are_accepted() {
    accepts(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 290
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
}

// --- pppoe --------------------------------------------------------------

#[test]
fn dialling_pppoe_without_saying_who_is_logging_in_is_refused() {
    // A session that cannot log in, and nothing finds out until the machine is
    // on somebody's desk.
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: pppoe
    "});
    assert_eq!(c.primary.field, "networks.address");
    assert!(
        c.problem.contains("does not say who is logging in"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("vault:"), "{}", c.remedy);
}

#[test]
fn saying_who_is_logging_in_without_dialling_is_refused_too() {
    // Two fields nothing reads are two fields somebody will later believe.
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: dhcp
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        vault:
          unlock: passphrase
    "});
    assert_eq!(c.primary.field, "networks.pppoe.username");
    assert_eq!(c.related[0].field, "networks.address");
    assert!(c.related[0].note.contains("dhcp"), "{}", c.related[0].note);
}

#[test]
fn a_pppoe_connection_with_its_credentials_is_accepted() {
    accepts(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: pppoe
            vlan: 7
            pppoe:
              username: ISP-user-12345
              password: vault:pppoe-isp
              authentication: ms_chap_v2
        vault:
          unlock: passphrase
    "});
}

// --- a service user is not a person -----------------------------------

#[test]
fn a_service_user_with_a_shell_is_refused() {
    // The marker decides six things (§12b), and a shell contradicts one of them
    // outright. Refused rather than ignored, because a field that silently does
    // nothing is a field somebody trusts.
    let error = expect_contradiction(indoc! {"
        name: gw
        users:
          - name: backups
            service: true
            shell: /bin/bash
    "});
    assert!(error.to_string().contains("no shell at all"), "{error}");
    assert!(error.to_string().contains("users.service"), "{error}");
}

#[test]
fn a_service_user_granted_ssh_access_is_refused() {
    // The ssh block letting it in: it has no shell, so what is granted is
    // access to nothing -- a sentence in a file that says something it does
    // not do.
    let error = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 30
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: backups
            service: true
        ssh:
          reachable_from: [private]
          users:
            - name: backups
              keys: [generate]
    "});
    assert!(error.to_string().contains("granted SSH access"), "{error}");
}

#[test]
fn a_kiosk_runs_as_a_declared_service_account() {
    // A requirement, named and never made up; and a service account, because
    // the kiosk is shown to whoever walks past.
    let kiosk = |users: &str| {
        format!("name: lobby\n{users}kiosk:\n  user: kiosk\n  url: https://example.com/\n")
    };
    accepts(&kiosk("users:\n  - name: kiosk\n    service: true\n"));

    let error = expect_contradiction(&kiosk(""));
    assert!(error.to_string().contains("no account declares"), "{error}");
    assert!(
        error.to_string().contains("service: true"),
        "and how: {error}"
    );
    assert_eq!(error.primary.field, "kiosk.user");

    let error = expect_contradiction(&kiosk(
        "users:\n  - name: screen\n    service: true\n  - name: kiosky\n",
    ));
    assert!(
        error
            .to_string()
            .contains("the service users declared are: screen."),
        "only the service accounts are offered: {error}"
    );

    let error = expect_contradiction(&kiosk("users:\n  - name: kiosk\n"));
    assert!(error.to_string().contains("a person's account"), "{error}");
    assert_eq!(error.related[0].field, "users.name");
}

#[test]
fn a_service_that_runs_as_nobody_declared_is_refused() {
    let error = expect_contradiction(indoc! {"
        name: gw
        apps:
          - name: nightly
            description: Copies what matters
            command: [/usr/local/bin/backup]
            isolated: false
            user: backups
    "});
    assert!(error.to_string().contains("no account declares"), "{error}");
    assert!(
        error.to_string().contains("service: true"),
        "and says how: {error}"
    );
}

#[test]
fn a_service_naming_an_unknown_user_is_told_which_ones_exist() {
    // The same refusal with something to suggest: a file that names the wrong
    // account is nearly always a spelling mistake, and the list is the answer.
    let error = expect_contradiction(indoc! {"
        name: gw
        users:
          - name: backups
            service: true
          - name: metrics
            service: true
        apps:
          - name: nightly
            description: Copies what matters
            command: [/usr/local/bin/backup]
            isolated: false
            user: backup
    "});
    assert!(error.to_string().contains("no account declares"), "{error}");
    assert!(
        error.to_string().contains("backups, metrics"),
        "and names the ones there are: {error}"
    );
}

#[test]
fn a_service_that_runs_as_a_person_is_refused() {
    // §12b: a service never runs as a person's account. An account that is both
    // is an account whose files somebody can read by logging in.
    let error = expect_contradiction(indoc! {"
        name: gw
        users:
          - name: ada
        apps:
          - name: nightly
            description: Copies what matters
            command: [/usr/local/bin/backup]
            isolated: false
            user: ada
    "});
    assert!(error.to_string().contains("person's account"), "{error}");
}

#[test]
fn a_service_and_the_service_user_it_names_are_coherent() {
    // The shape this is all for, and it has to pass: the account is declared
    // where accounts are declared, and the service refers to it (§11c).
    accepts(indoc! {"
        name: gw
        users:
          - name: backups
            service: true
        apps:
          - name: nightly
            description: Copies what matters
            command: [/usr/local/bin/backup]
            isolated: false
            subvolume: nightly
            user: backups
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: nightly
    "});
}

// --- the vm target -------------------------------------------------------

/// A virtual machine with one pool, sized at the level of the image (Q-070).
const VM: &str = "\
name: runner
target: vm
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: work
          mount: /srv/work
vm:
  pools:
    - pool: data
      size: 8GiB
";

#[test]
fn a_virtual_machine_with_its_pools_sized_at_the_image_is_valid() {
    let config = atomos_config::parse("vm.yaml", VM).expect("a valid vm");
    assert_eq!(
        config.artefacts(),
        [atomos_config::schema::Artefact::Qcow2],
        "built as its disk when the file does not say"
    );
    // And the stateless one, with no storage at all.
    atomos_config::parse("vm.yaml", "name: runner\ntarget: vm\n")
        .expect("a VM needs no data partition");
}

#[test]
fn each_target_takes_every_format_that_fits_it_at_once() {
    // A virtual machine as every disk a hypervisor takes, and the bare UKI
    // beside them (Q-085).
    let config = atomos_config::parse(
        "vm.yaml",
        &format!("{VM}outputs: [qcow2, vmdk, vhd, raw, uki]\n"),
    )
    .expect("a vm built as every disk");
    assert_eq!(config.artefacts().len(), 5);
    // A real machine as its UKI and a boot stick, and one booted over the
    // network as a stick as well.
    for source in [
        "name: gw\noutputs: [uki, raw]\n",
        "name: gw\ntarget: network_boot\noutputs: [uki, raw]\n",
    ] {
        atomos_config::parse("gw.yaml", source).unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn a_target_nobody_wrote_is_said_rather_than_pointed_at() {
    // A default has no line. Pointing at line 1 sent the reader to whatever
    // was there -- a comment, the schema -- so the problem says it instead.
    let c = expect_contradiction(&VM.replace("target: vm\n", ""));
    assert!(c.related.is_empty(), "{c}");
    assert!(
        c.problem
            .contains("`target` is not written, so it is installation"),
        "{}",
        c.problem
    );
    let c = expect_contradiction(&VM.replace("target: vm\n", "target: installation\n"));
    assert_eq!(c.related.len(), 1, "a written target is pointed at: {c}");
    assert!(!c.problem.contains("not written"), "{}", c.problem);

    let c = expect_contradiction("name: gw\noutputs: [qcow2]\n");
    assert!(c.related.is_empty(), "{c}");
    assert!(c.problem.contains("not written"), "{}", c.problem);
}

#[test]
fn what_would_make_a_virtual_machine_contradict_itself_is_refused() {
    use atomos_config::ConfigError;
    use std::fmt::Write as _;

    // Sixteen more beside the one there is.
    let seventeen = (0..16).fold("      subvolumes:\n".to_owned(), |mut out, i| {
        let _ = write!(
            out,
            "        - name: extra{i}\n          mount: /srv/extra{i}\n"
        );
        out
    });

    for (source, says) in [
        (
            VM.replace("target: vm\n", ""),
            "sizes for a virtual machine's disk",
        ),
        (
            VM.replace(
                "      size: 8GiB\n",
                "      size: 8GiB\n    - pool: logs\n      size: 1GiB\n",
            ),
            "a pool that does not exist",
        ),
        (
            VM.replace("vm:\n  pools:\n    - pool: data\n      size: 8GiB\n", ""),
            "has no size",
        ),
        (VM.replace("disks: 1", "disks: 2"), "more than one disk"),
        // What the build cannot make of the pool it makes (Q-118).
        (
            VM.replace("disks: 1", "disks: 1\n      encrypted: true"),
            "an encrypted pool on a virtual machine",
        ),
        (
            VM.replace("      subvolumes:\n", &seventeen),
            "more subvolumes than a virtual machine's pool",
        ),
        (format!("{VM}outputs: [uki]\n"), "asked for no disk"),
        (
            format!("{VM}outputs: [qcow2, live_installer]\n"),
            "asked for an installer",
        ),
        ("name: gw\noutputs: [qcow2]\n".to_owned(), "not virtual"),
        ("name: gw\noutputs: [uki, vmdk]\n".to_owned(), "not virtual"),
        (
            "name: gw\ntarget: network_boot\noutputs: [vhd]\n".to_owned(),
            "not virtual",
        ),
    ] {
        let error = match atomos_config::parse("vm.yaml", &source) {
            Err(error @ (ConfigError::Contradiction(_) | ConfigError::Invalid(_))) => error,
            other => panic!("expected a refusal for:\n{source}\ngot {other:?}"),
        };
        assert!(error.to_string().contains(says), "{error}\nfor:\n{source}");
    }
}

#[test]
fn a_pool_s_size_is_large_enough_for_a_filesystem_and_small_enough_for_a_disk() {
    use atomos_config::ConfigError;
    use atomos_config::schema::vm::MINIMUM_POOL;

    let Err(ConfigError::Parse { message, .. }) =
        atomos_config::parse("vm.yaml", &VM.replace("size: 8GiB", "size: 8GB"))
    else {
        panic!("8GB is no size");
    };
    assert!(message.contains("a size"), "{message}");
    for (size, problem) in [
        ("64MiB", "smaller than a filesystem"),
        // Past what a qcow2 disk can be and still be opened.
        ("1025TiB", "larger than a virtual machine's disk"),
    ] {
        let source = VM.replace("size: 8GiB", &format!("size: {size}"));
        let Err(ConfigError::Invalid(invalid)) = atomos_config::parse("vm.yaml", &source) else {
            panic!("{size} should be refused");
        };
        assert_eq!(invalid.field, "vm.pools.size");
        assert!(invalid.problem.contains(problem), "{}", invalid.problem);
    }
    const { assert!(MINIMUM_POOL >= 110 << 20) };
}

/// The floor under a pool's size is btrfs's own, asked of `mkfs.btrfs`.
///
/// It refuses a filesystem much under 110 MiB; [`MINIMUM_POOL`] is 128 MiB, and
/// this is what says both halves still hold — a partition at the floor can be
/// made into a filesystem, and one well under it cannot.
#[test]
#[ignore = "an oracle: needs mkfs.btrfs, and the mechanism stage runs it"]
fn the_smallest_pool_is_one_btrfs_can_use() {
    use atomos_config::schema::vm::MINIMUM_POOL;

    let at = std::env::temp_dir().join(format!("atomos-btrfs-{}", std::process::id()));
    let make = |bytes: u64| {
        let file = std::fs::File::create(&at).expect("a file");
        file.set_len(bytes).expect("room");
        drop(file);
        std::process::Command::new("/usr/sbin/mkfs.btrfs")
            .args(["-q", "-f"])
            .arg(&at)
            .output()
            .expect("mkfs.btrfs runs")
            .status
            .success()
    };
    assert!(make(MINIMUM_POOL), "btrfs refused a pool at the floor");
    assert!(
        !make(64 << 20),
        "btrfs made a filesystem well under the floor"
    );
    let _ = std::fs::remove_file(&at);
}

#[test]
fn a_size_on_a_virtual_machine_with_no_pools_says_there_are_none() {
    use atomos_config::ConfigError;

    let Err(ConfigError::Invalid(invalid)) = atomos_config::parse(
        "vm.yaml",
        "name: runner\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 8GiB\n",
    ) else {
        panic!("a size for a pool that is not there");
    };
    assert_eq!(invalid.field, "vm.pools.pool");
    assert!(
        invalid.expected.contains("there are none"),
        "{}",
        invalid.expected
    );
}

#[test]
fn a_copy_replaces_only_what_atomos_writes_of_its_own_accord() {
    // Q-099: `replaces_atomos` lets a copy replace a file atomos writes -- not
    // one another block of the configuration describes, which would be two
    // answers in one file.
    let c = expect_contradiction(
        "name: gw\nsystem:\n  hostname: gw01\nfiles:\n  - from: ./hosts\n    \
         to: /etc/hosts\n    replaces_atomos: true\n",
    );
    assert!(c.remedy.contains("of its own accord"), "{}", c.remedy);

    // Described by a block through its claim rather than a known path: the
    // target the image was built for, which every image's claims check.
    let c = expect_contradiction(
        "name: gw\nfiles:\n  - from: ./target\n    to: /etc/atomos/target\n    \
         replaces_atomos: true\n",
    );
    assert!(c.problem.contains("/etc/atomos/target"), "{}", c.problem);
    assert!(c.remedy.contains("of its own accord"), "{}", c.remedy);
    // With the target written out, its line is pointed at as well.
    let c = expect_contradiction(
        "name: gw\ntarget: installation\nfiles:\n  - from: ./target\n    \
         to: /etc/atomos/target\n    replaces_atomos: true\n",
    );
    assert_eq!(c.related.len(), 1, "{c:?}");
    assert_eq!(c.related[0].location.line, 2);

    // What no block describes: accepted, and said with the build's decisions.
    let config = atomos_config::parse(
        "gw.yaml",
        "name: gw\nfiles:\n  - from: ./sources.list\n    \
         to: /etc/apt/sources.list\n    replaces_atomos: true\n",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let replaced: Vec<_> = atomos_config::decisions::derive(&config)
        .into_iter()
        .filter(|decision| decision.about == "replaced")
        .collect();
    assert_eq!(replaced.len(), 1, "{replaced:?}");
    assert_eq!(
        replaced[0].decided,
        "/etc/apt/sources.list by ./sources.list"
    );
    assert!(
        replaced[0].because.contains("line 5"),
        "{}",
        replaced[0].because
    );
    // And claimed, at that line: the file is the copy's.
    let claim = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "files:replaced/etc/apt/sources.list")
        .expect("the replacement is claimed");
    assert_eq!(claim.origin.field, "files.replaces_atomos");
    assert_eq!(claim.origin.line, Some(5));
}

#[test]
fn a_copy_onto_what_every_image_generates_is_refused_before_the_build() {
    for (to, owner) in [
        ("/etc/nftables.conf", "firewall"),
        ("/etc/hosts", "system.hostname"),
        ("/usr/lib/os-release", "name"),
        ("/etc/vconsole.conf", "system.keyboard"),
    ] {
        let c = expect_contradiction(&format!("name: gw\nfiles:\n  - from: ./x\n    to: {to}\n"));
        assert!(c.problem.contains(to), "{}", c.problem);
        assert!(c.problem.contains(owner), "{to}: {}", c.problem);
    }
}

// --- mounts (Q-114) ------------------------------------------------------

#[test]
fn a_mount_over_a_path_the_image_owns_is_refused() {
    for at in ["/usr", "/etc/ssl", "/", "/var", "/var/lib", "/var/lib/dpkg"] {
        let refused = expect_contradiction(&format!(
            "name: gw\nmounts:\n  - path: {at}\n    label: scratch\n"
        ));
        assert!(
            refused.problem.contains("is mounted over"),
            "{at}: {}",
            refused.problem
        );
    }
    // Below /var/lib is a place for data, and so is a name that only starts
    // like one of the image's.
    for at in [
        "/srv/cache",
        "/var/lib/builds",
        "/var/log",
        "/usrdata",
        "/var/lib/dpkgs",
    ] {
        accepts(&format!(
            "name: gw\nmounts:\n  - path: {at}\n    label: scratch\n"
        ));
    }
}

#[test]
fn one_path_is_one_mount_whatever_mounts_it() {
    let twice = expect_contradiction(
        "name: gw\nmounts:\n  - path: /srv\n    label: one\n  - path: /srv\n    \
         label: two\n",
    );
    assert!(
        twice
            .problem
            .contains("two filesystems are mounted at /srv"),
        "{}",
        twice.problem
    );
    let with_a_pool = expect_contradiction(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: srv
                  mount: /srv
        mounts:
          - path: /srv
            label: scratch
    "});
    assert!(
        with_a_pool.related[0]
            .note
            .contains("the subvolume srv of the pool data"),
        "{:?}",
        with_a_pool.related
    );
}

#[test]
fn a_file_copied_where_a_mount_covers_it_is_refused() {
    let refused = expect_contradiction(indoc! {"
        name: gw
        files:
          - from: ./motd
            to: /srv/cache/motd
        mounts:
          - path: /srv/cache
            uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
    "});
    assert!(
        refused.problem.contains("covered by a mount"),
        "{}",
        refused.problem
    );
    assert!(
        refused.related[0].note.contains("the filesystem 0e5c1d2b"),
        "{:?}",
        refused.related
    );
    // A path that only begins with the mount's name is beside it, not in it.
    accepts(indoc! {"
        name: gw
        files:
          - from: ./motd
            to: /srv/cache-old/motd
        mounts:
          - path: /srv/cache
            uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
    "});
}

#[test]
fn a_kiosk_shows_one_thing_on_what_it_can_be_shown_on() {
    let kiosk = |body: &str| {
        format!(
            "name: lobby\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  \
             user: kiosk\n{body}"
        )
    };
    for (body, problem) in [
        (
            "  url: https://example.com/\n  command: [/usr/bin/foot]\n",
            "shows a page and an application",
        ),
        ("  display: weston\n", "the kiosk shows nothing"),
        (
            "  command: [/usr/bin/foot]\n  allow: [https://cdn.example.com]\n",
            "where a page may go, for a kiosk that shows no page",
        ),
        (
            "  command: [/usr/bin/foot]\n  deny: [https://cdn.example.com]\n",
            "where a page may go, for a kiosk that shows no page",
        ),
        // Its own page denied: by a wildcard over its domain that says no
        // less than its origin, and by a path that says more.
        (
            "  url: https://intranet.example.com/lobby\n  deny: [\"https://intranet.example.com\"]\n",
            "the page the kiosk shows is one `deny` keeps it from",
        ),
        (
            "  url: https://intranet.example.com/lobby\n  deny: [\"https://intranet.example.com/lob\"]\n",
            "the page the kiosk shows is one `deny` keeps it from",
        ),
        (
            "  url: https://example.com/\n  display: console\n",
            "a web page on a console",
        ),
    ] {
        let refused = expect_contradiction(&kiosk(body));
        assert!(
            refused.problem.contains(problem),
            "{body}: {}",
            refused.problem
        );
    }
    accepts(&kiosk("  command: [/usr/bin/htop]\n  display: console\n"));
    accepts(&kiosk(
        "  url: https://example.com/\n  allow: [https://cdn.example.com]\n",
    ));
}

#[test]
fn a_kiosk_runs_as_its_account_and_never_as_root() {
    accepts(
        "name: lobby\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
         command: [/usr/bin/console-app]\n  display: console\n",
    );
    // Root is no account a kiosk may name (Q-226): neither by the field that
    // once said so, which no longer exists, nor by its name.
    let said = atomos_config::parse(
        "lobby.yaml",
        "name: lobby\nkiosk:\n  needs_root: true\n  command: [/usr/bin/console-app]\n",
    )
    .expect_err("needs_root is gone");
    assert!(said.to_string().contains("needs_root"), "{said}");
    let as_root = expect_contradiction(
        "name: lobby\nkiosk:\n  user: root\n  command: [/usr/bin/console-app]\n",
    );
    assert!(as_root.problem.contains("\"root\""), "{}", as_root.problem);
    let nobody = expect_contradiction("name: lobby\nkiosk:\n  command: [/usr/bin/console-app]\n");
    assert!(
        nobody.problem.contains("as nobody in particular"),
        "{}",
        nobody.problem
    );
    assert_eq!(nobody.primary.field, "kiosk");
}

#[test]
fn a_kiosk_waits_for_a_declared_service() {
    let waits = |services: &str| {
        format!(
            "name: lobby\nusers:\n  - name: kiosk\n    service: true\n{services}\
             kiosk:\n  user: kiosk\n  url: http://localhost:8080/\n  app: dashboard\n"
        )
    };
    let refused = expect_contradiction(&waits(""));
    assert!(
        refused.problem.contains("which no app declares"),
        "{}",
        refused.problem
    );
    assert!(
        refused.remedy.contains("under `apps`"),
        "{}",
        refused.remedy
    );
    let app = |name: &str| {
        format!(
            "apps:\n  - name: {name}\n    description: The dashboard\n    command: \
             [/usr/bin/dashboard]\n    isolated: true\n"
        )
    };
    // Another app than the one it waits for: named, as what there is.
    let other = expect_contradiction(&waits(&app("board")));
    assert!(
        other.remedy.contains("the apps declared are: board"),
        "{}",
        other.remedy
    );
    accepts(&waits(&app("dashboard")));
}

#[test]
fn a_device_a_session_runs_over_is_named_apart_from_every_network() {
    // Q-112: the port and the VLAN device of a PPPoE session have names of
    // their own, and a name is one device's. No network's name has the
    // underscore they end in; two sessions whose names are cut alike to fit
    // the kernel's fifteen characters would still share one.
    let source = "name: gw\nnetworks:\n  - name: uplink-office-a\n    role: consumer\n    \
                  address: pppoe\n    pppoe:\n      username: isp\n      password: vault:isp\n    \
                  public: true\n  - name: uplink-office-b\n    role: consumer\n    address: \
                  pppoe\n    pppoe:\n      username: isp\n      password: vault:isp\n\
                  vault:\n  unlock: passphrase\n";
    let error = atomos_config::parse("gw.yaml", source).expect_err("one name, two devices");
    let said = error.to_string();
    assert!(
        said.contains("the PPPoE session \"uplink-office-b\" runs over \"uplink-off_port\""),
        "{said}"
    );
    atomos_config::parse("gw.yaml", &source.replace("uplink-office-b", "branch"))
        .expect("named apart");
}

#[test]
fn a_reserved_address_is_one_machine_s_in_every_group_it_is_in() {
    // A machine in two groups is one reservation; two machines on one
    // address, or one machine on two, are a contradiction dnsmasq would not
    // start with.
    let groups = |first: (&str, &str), second: (&str, &str)| {
        format!(
            "name: gw\nnetworks:\n  - name: private\n    role: provider\n    vlan: 20\n    \
             address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             firewall:\n  groups:\n    - name: admins\n      network: private\n      clients:\n\
             \x20       - address: {}\n          mac: \"{}\"\n    - name: backup\n      network: \
             private\n      clients:\n        - address: {}\n          mac: \"{}\"\n",
            first.0, first.1, second.0, second.1
        )
    };
    let laptop = ("192.168.10.5", "aa:bb:cc:dd:ee:ff");
    accepts(&groups(laptop, laptop));
    let c = expect_contradiction(&groups(laptop, ("192.168.10.5", "aa:bb:cc:dd:ee:00")));
    assert!(
        c.problem.contains("reserved for two machines"),
        "{}",
        c.problem
    );
    let c = expect_contradiction(&groups(laptop, ("192.168.10.6", "aa:bb:cc:dd:ee:ff")));
    assert!(
        c.problem.contains("reserved two addresses"),
        "{}",
        c.problem
    );
}

#[test]
fn accounts_that_join_each_other_s_groups_are_refused() {
    // Each is made after the one whose group it joins, and a circle has no
    // first.
    let source = "name: gw\nusers:\n  - name: app\n    service: true\n    groups: [web]\n  \
                  - name: web\n    service: true\n    groups: [app]\n";
    let c = expect_contradiction(source);
    assert!(c.problem.contains("leads back to its own"), "{}", c.problem);
    accepts(&source.replace("    groups: [app]\n", ""));
    // Two ways to one group is no circle.
    accepts(
        "name: gw\nusers:\n  - name: app\n    service: true\n    groups: [web, cache]\n  \
         - name: web\n    service: true\n    groups: [base]\n  - name: cache\n    service: \
         true\n    groups: [base]\n  - name: base\n    service: true\n",
    );
}

// --- the vault (Q-123) ---------------------------------------------------

/// A machine whose uplink is a PPPoE session, its password in the vault,
/// with `rest` added at the end of the file.
fn dialled(rest: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
         pppoe:\n      username: isp\n      password: vault:pppoe-isp\n{rest}"
    )
}

#[test]
fn a_referenced_secret_needs_the_way_its_vault_opens_and_there_is_no_default() {
    let c = expect_contradiction(&dialled(""));
    assert_eq!(c.primary.field, "networks.pppoe.password");
    assert_eq!(c.primary.location.line, 8);
    for way in ["`passphrase`", "`tpm`", "`hypervisor`", "no default"] {
        assert!(c.remedy.contains(way), "{way}: {}", c.remedy);
    }
    accepts(&dialled("vault:\n  unlock: passphrase\n"));
    accepts(&dialled("vault:\n  unlock: tpm\n"));
}

#[test]
fn a_vault_nothing_reads_is_refused() {
    let c = expect_contradiction("name: gw\nvault:\n  unlock: passphrase\n");
    assert_eq!(c.primary.field, "vault.unlock");
    assert!(
        c.problem.contains("nothing references a secret"),
        "{}",
        c.problem
    );
}

/// A machine with SSH on, an account to let in, and a pool: what keeps its
/// host key (Q-128).
fn keeping(rest: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: lan\n    role: consumer\n    address: \
         dhcp\nusers:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - name: \
         ada\n      keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse \
         ada@laptop\nstorage:\n  pools:\n    - name: data\n      disks: \
         1\n      enforce_integrity: false\n\x20     subvolumes:\n        - name: \
         home\n          mount: /srv/home\n{rest}"
    )
}

#[test]
fn a_host_key_kept_needs_the_way_its_vault_opens() {
    // SSH and a pool: the key is made once and kept in the vault's runtime
    // half, so the vault has to open -- and, opened for that alone, it is
    // not a vault nothing reads.
    let c = expect_contradiction(&keeping(""));
    assert_eq!(c.primary.field, "ssh");
    assert!(
        c.problem.contains("kept in the vault's runtime half"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("atomos vault init"), "{}", c.remedy);
    accepts(&keeping("vault:\n  unlock: tpm\n"));
    accepts(&keeping(
        "target: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\nvault:\n  unlock: hypervisor\n",
    ));
    // Without a pool there is nothing to keep it on, and no vault is needed.
    let without_a_pool = keeping("");
    let at = without_a_pool.find("storage:").expect("the pool");
    accepts(&without_a_pool[..at]);
}

#[test]
fn the_runtime_vault_s_subvolume_is_one_no_configuration_can_declare() {
    // The keyring's subvolume is named so that no pool's own can be called the
    // same: `atomos-`, which a configuration's subvolume name may not begin
    // with -- and every other subvolume of atomos's own begins with it too.
    let name = atomos_config::schema::vault::RUNTIME_SUBVOLUME;
    let refused = expect_invalid(&pool(&format!(
        "- name: data\n  disks: 1\n  enforce_integrity: false\n  subvolumes:\n    \
         - name: {name}\n      mount: /srv/a\n"
    )));
    assert_eq!(refused.field, "storage.pools.subvolumes.name");
    assert!(
        refused.problem.contains("atomos keeps for its own"),
        "{}",
        refused.problem
    );
    for own in [
        atomos_config::schema::journal::SUBVOLUME,
        atomos_config::schema::sites::SUBVOLUME,
        atomos_config::schema::postgres::SUBVOLUME,
    ] {
        assert!(own.starts_with("atomos-"), "{own}");
    }
}

#[test]
fn a_virtual_machine_s_first_pool_makes_room_for_the_journal_and_the_runtime_vault() {
    // Sixteen subvolumes a pool. The first pool holds the journal's always
    // (Q-136), and the runtime vault's where the vault opens at boot (Q-128);
    // a second pool holds the configuration's alone.
    let subvolumes = |count: usize| {
        use std::fmt::Write as _;
        (0..count).fold(String::new(), |mut out, i| {
            let _ = write!(out, "        - name: s{i}\n          mount: /srv/s{i}\n");
            out
        })
    };
    let machine = |count: usize, vault: &str| {
        format!(
            "name: runner\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\nstorage:\n  pools:\n    \
             - name: data\n      disks: 1\n      enforce_integrity: false\n      \
             subvolumes:\n{}{vault}",
            subvolumes(count)
        )
    };
    accepts(&machine(15, ""));
    let refused = expect_invalid(&machine(16, ""));
    assert_eq!(
        refused.expected,
        "at most 15: of the 16 the pool is made with, the journal's is atomos's"
    );
    let dialled = "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
                   pppoe:\n      username: isp\n      password: vault:pppoe-isp\n\
                   vault:\n  unlock: hypervisor\n";
    accepts(&machine(14, dialled));
    let refused = expect_invalid(&machine(15, dialled));
    assert_eq!(
        refused.expected,
        "at most 14: of the 16 the pool is made with, the journal's and the runtime vault's \
         are atomos's"
    );
    // And Caddy's, where a site is of Let's Encrypt's (Q-202).
    let site = format!(
        "{dialled}domain: office.example.com\napps:\n  - name: shop\n    description: A \
         thing\n    command: [/usr/bin/thing]\n    isolated: false\n    port: 8080\n    \
         certificate: public\nacme:\n  email: ops@office.example.com\n"
    )
    .replace(
        "    address: pppoe\n",
        "    address: pppoe\n    public: true\n",
    );
    accepts(&machine(13, &site));
    let refused = expect_invalid(&machine(14, &site));
    assert_eq!(
        refused.expected,
        "at most 13: of the 16 the pool is made with, the journal's, the runtime vault's and \
         Caddy's are atomos's"
    );
    // The second pool is the configuration's alone.
    let second = |count: usize| {
        format!(
            "name: runner\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\n    - pool: more\n      size: 1GiB\n\
             storage:\n  pools:\n    - name: data\n      disks: 1\n      \
             enforce_integrity: false\n      subvolumes:\n        - name: srv\n          \
             mount: /srv\n    - name: more\n      disks: 1\n      enforce_integrity: false\n      \
             subvolumes:\n{}",
            subvolumes(count).replace("/srv/", "/var/lib/")
        )
    };
    accepts(&second(16));
    expect_invalid(&second(17));
}

#[test]
fn a_tpm_is_an_installations_and_a_hypervisor_a_virtual_machines() {
    // The installer seals to a TPM, and only a virtual machine has a
    // hypervisor to hand it a credential: each refused elsewhere, by target.
    for (target, unlock, refused) in [
        ("vm", "tpm", true),
        ("network_boot", "tpm", true),
        ("installation", "tpm", false),
        ("installation", "hypervisor", true),
        ("network_boot", "hypervisor", true),
        ("vm", "hypervisor", false),
        ("network_boot", "passphrase", false),
        ("vm", "passphrase", false),
    ] {
        let source = dialled(&format!("target: {target}\nvault:\n  unlock: {unlock}\n"));
        if !refused {
            accepts(&source);
            continue;
        }
        let c = expect_contradiction(&source);
        assert_eq!(c.primary.field, "vault.unlock", "{target}/{unlock}");
        assert!(
            c.problem.contains(target),
            "{target}/{unlock}: {}",
            c.problem
        );
        assert_eq!(c.related[0].field, "target");
        assert!(c.remedy.contains("`passphrase`"), "{}", c.remedy);
    }
    // And with the target left to its default, which the refusal says.
    let c = expect_contradiction(&dialled("vault:\n  unlock: hypervisor\n"));
    assert!(c.problem.contains("(the default"), "{}", c.problem);
    assert_eq!(c.related.len(), 0, "{:?}", c.related);
}

// --- wireguard --------------------------------------------------------

/// A gateway with an office network whose clients the laptop joins, and a
/// network of the VPN's own for the phone (Q-132).
const WIREGUARD: &str = indoc! {"
    name: gw
    networks:
      - name: uplink
        role: consumer
        address: dhcp
        public: true
      - name: office
        role: provider
        vlan: 10
        address: 192.168.10.1/24
        dhcp:
          range: 192.168.10.100-192.168.10.200
      - name: vpn
        role: provider
        address: 10.99.0.1/24
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    users:
      - name: nick
    wireguard:
      - network: office
        peers:
          - name: branch-office
            address: 192.168.10.201
            key: generate
      - network: vpn
        port: 51821
        peers:
          - name: sensor-hall
            address: 10.99.0.2
            key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
"};

fn wireguard(old: &str, new: &str) -> String {
    assert_eq!(WIREGUARD.matches(old).count(), 1, "{old}");
    WIREGUARD.replace(old, new)
}

#[test]
fn a_generated_peer_needs_a_file_that_says_where_it_reaches_the_machine() {
    // Q-158: the device's file names the machine by the instance's domain,
    // else by the public network's fixed address -- and with neither, the
    // file would lead nowhere, which is refused at the peer's key.
    let vaulted = WIREGUARD.replace(
        "users:\n  - name: nick\n",
        "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
    );
    let nowhere = expect_contradiction(&vaulted);
    assert_eq!(nowhere.primary.field, "wireguard.peers.key");
    assert!(
        nowhere.problem.contains("\"branch-office\" on \"office\""),
        "{nowhere:?}"
    );
    assert!(nowhere.remedy.contains("`domain`"), "{}", nowhere.remedy);
    // Its domain, or a fixed address on the public network: built.
    accepts(&vaulted.replace("name: gw\n", "name: gw\ndomain: office.example.com\n"));
    accepts(&vaulted.replace(
        "    role: consumer\n    address: dhcp\n",
        "    role: consumer\n    address: 203.0.113.7/24\n    gateway: 203.0.113.1\n",
    ));
    // Its peers' keys written, both are built without either: the network
    // with a wire the branch office joins, and the sensor's network of its
    // own -- its server key in the vault, which says how it opens.
    let written = wireguard(
        "key: generate",
        "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
    )
    .replace(
        "users:\n  - name: nick\n",
        "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
    );
    accepts(&written);
    // Without saying how the vault its server key is in opens, not.
    let unsaid = expect_contradiction(&written.replace("vault:\n  unlock: passphrase\n", ""));
    assert_eq!(unsaid.primary.field, "wireguard.network");
}

#[test]
fn a_whole_tunnel_needs_the_machine_as_its_way_out() {
    // Q-197: a device that sends everything through the tunnel is routed to
    // the public network -- by a route for its network, or for a group that
    // lists it -- or it would reach nothing.
    let whole = wireguard(
        "key: generate",
        "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
    )
    .replace(
        "key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        "key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n        tunnel: full\n",
    )
    .replace(
        "users:\n  - name: nick\n",
        "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
    );
    let nowhere = expect_contradiction(&whole);
    assert_eq!(nowhere.primary.field, "wireguard.peers.tunnel");
    assert!(
        nowhere.problem.contains("from \"vpn\" to uplink"),
        "{}",
        nowhere.problem
    );
    // With no public network, the access itself is refused first: nothing
    // is reached from outside.
    let private = expect_contradiction(&whole.replace("    public: true\n", ""));
    assert_eq!(private.primary.field, "wireguard.network");
    assert!(
        private.problem.contains("no network is the public one"),
        "{}",
        private.problem
    );
    let routed = |route: &str| format!("{whole}firewall:\n{route}");
    accepts(&routed("  routes:\n    - from: vpn\n      to: uplink\n"));
    // A route for a group the device is not in is no way out for it.
    let grouped = |client: &str| {
        routed(&format!(
            "  groups:\n    - name: sensors\n      network: vpn\n      clients:\n        \
             - address: {client}\n  routes:\n    - from: vpn\n      to: uplink\n      only: \
             [sensors]\n"
        ))
    };
    accepts(&grouped("10.99.0.2"));
    assert_eq!(
        expect_contradiction(&grouped("10.99.0.3")).primary.field,
        "wireguard.peers.tunnel"
    );
    // Said as anything else, refused, naming the two it may be.
    let sideways = parse(
        "gw.yaml",
        &whole.replace("tunnel: full", "tunnel: sideways"),
    )
    .expect_err("refused")
    .to_string();
    assert!(sideways.contains("split, full"), "{sideways}");
}

#[test]
fn the_tunnel_beside_a_wire_is_the_one_its_access_makes() {
    // One access, to a network with a wire: its tunnel is beside that
    // network and no other.
    let config = parse(
        "gw.yaml",
        &wireguard(
            "  - network: vpn\n    port: 51821\n    peers:\n      - name: sensor-hall\n        \
             address: 10.99.0.2\n        key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "",
        )
        .replace(
            "  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n",
            "",
        )
        .replace(
            "key: generate",
            "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
        )
        .replace(
            "users:\n  - name: nick\n",
            "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
        ),
    )
    .expect("accepted");
    let beside = |name: &str| {
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == name)
            .expect("declared");
        config.beside(network)
    };
    assert_eq!(beside("office"), Some("office-wg".to_owned()));
    assert_eq!(beside("uplink"), None);
}

#[test]
fn two_tunnels_beside_wires_are_two_interfaces() {
    // Fifteen characters for an interface's name: the tunnel beside a
    // network is its first twelve and -wg, and two networks alike that far
    // would be one interface.
    let alike = |first: &str, second: &str| {
        WIREGUARD
            .replace(
                "key: generate",
                "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
            )
            .replace(
                "users:\n  - name: nick\n",
                "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
            )
            .replace("name: office", &format!("name: {first}"))
            .replace("network: office", &format!("network: {first}"))
            .replace("name: vpn", &format!("name: {second}"))
            .replace("network: vpn", &format!("network: {second}"))
            .replace(
                "address: 10.99.0.1/24\n",
                "address: 10.99.0.1/24\n    vlan: 11\n",
            )
    };
    let one = expect_contradiction(&alike("headquarters1", "headquarters2"));
    assert!(
        one.problem
            .contains("would both be the interface headquarters-wg"),
        "{one:?}"
    );
    assert_eq!(one.related.len(), 1, "both accesses named");
    accepts(&alike("headquarters", "branch-office"));

    // A wire no access joins has no tunnel beside it, alike or not.
    accepts(&alike("headquarters1", "vpn").replace(
        "dns:\n",
        "  - name: headquarters2\n    role: provider\n    vlan: 12\n    address: \
         192.168.12.1/24\ndns:\n",
    ));
    // Nor has a network of the VPN's own: its interface is the tunnel, by
    // the network's whole name.
    accepts(
        &alike("headquarters1", "headquarters2")
            .replace("    vlan: 10\n", "")
            .replace("    vlan: 11\n", "")
            .replace(
                "    dhcp:\n      range: 192.168.10.100-192.168.10.200\n",
                "",
            ),
    );
}

#[test]
fn an_access_joins_a_declared_network_this_machine_runs() {
    let nowhere = expect_contradiction(&wireguard("  - network: office\n", "  - network: hall\n"));
    assert!(
        nowhere.problem.contains("no network is called"),
        "{nowhere:?}"
    );
    assert!(
        nowhere.remedy.contains("office"),
        "names the networks there are"
    );
    let theirs = expect_contradiction(&wireguard("  - network: office\n", "  - network: uplink\n"));
    assert!(theirs.problem.contains("does not run"), "{theirs:?}");
    assert_eq!(theirs.related[0].field, "networks.role");
}

#[test]
fn a_network_of_the_vpn_s_own_has_no_pool_and_no_socket() {
    let pooled = expect_contradiction(&wireguard(
        "    address: 10.99.0.1/24\n",
        "    address: 10.99.0.1/24\n    dhcp:\n      range: 10.99.0.100-10.99.0.200\n",
    ));
    assert!(
        pooled
            .problem
            .contains("a pool on a network no wire carries"),
        "{pooled:?}"
    );
    let wired = expect_contradiction(&wireguard(
        "    address: 10.99.0.1/24\n",
        "    address: 10.99.0.1/24\n    port: pci-0000:00:12.0\n    tagged: false\n",
    ));
    assert!(wired.problem.contains("a socket"), "{wired:?}");
    assert_eq!(wired.related[0].field, "wireguard.network");
}

#[test]
fn a_peer_sits_on_its_network_at_an_address_of_its_own() {
    for (address, said) in [
        ("192.168.11.5", "is not on"),
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.255", "broadcast address"),
        ("192.168.10.150", "in the pool"),
    ] {
        let refused = expect_contradiction(&wireguard(
            "address: 192.168.10.201\n",
            &format!("address: {address}\n"),
        ));
        assert!(refused.problem.contains(said), "{address}: {refused:?}");
        assert_eq!(refused.primary.field, "wireguard.peers.address");
    }
    let twice = expect_contradiction(&wireguard(
        "        key: generate\n",
        "        key: generate\n      - name: camera-gate\n        \
         address: 192.168.10.201\n        key: generate\n",
    ));
    assert!(twice.problem.contains("two peers' address"), "{twice:?}");
}

#[test]
fn an_access_is_reached_over_the_public_network_on_a_port_of_its_own() {
    let shut_in = expect_contradiction(&wireguard("    public: true\n", ""));
    assert!(
        shut_in.problem.contains("no network is the public one"),
        "{shut_in:?}"
    );
    let shared = expect_contradiction(&wireguard("    port: 51821\n", "    port: 51820\n"));
    assert!(
        shared.problem.contains("both answer on port 51820"),
        "{shared:?}"
    );
    assert_eq!(shared.related.len(), 1, "both accesses named");
}

// --- dyndns (Q-135) -------------------------------------------------------

const DYNDNS: &str = indoc! {"
    name: gw
    domain: office.example.com
    networks:
      - name: uplink
        role: consumer
        address: dhcp
        public: true
    vault:
      unlock: passphrase
    dyndns:
      protocol: dyndns2
      server: https://dyndns.example.net/nic/update
      username: office
      password: vault:dyndns
"};

#[test]
fn dyndns_keeps_the_instance_s_domain_and_there_has_to_be_one() {
    let nameless = expect_contradiction(&DYNDNS.replace("domain: office.example.com\n", ""));
    assert!(nameless.problem.contains("has no domain"), "{nameless:?}");
    assert_eq!(nameless.primary.field, "dyndns.protocol");
}

#[test]
fn dyndns_needs_a_public_network_or_somewhere_to_ask() {
    let private = DYNDNS.replace("    public: true\n", "");
    let nowhere = expect_contradiction(&private);
    assert!(
        nowhere.problem.contains("nothing says where it comes from"),
        "{nowhere:?}"
    );
    // Behind somebody else's NAT, asking is enough.
    let asking = private.replace(
        "  password: vault:dyndns\n",
        "  password: vault:dyndns\n  address_from: https://checkip.example.net\n",
    );
    accepts(&asking);
}

#[test]
fn a_dyndns_block_that_holds_is_built() {
    accepts(DYNDNS);
    let keyed = DYNDNS
        .replace("protocol: dyndns2", "protocol: rfc2136")
        .replace(
            "https://dyndns.example.net/nic/update",
            "ns1.example.net:5353",
        )
        .replace(
            "  username: office\n  password: vault:dyndns\n",
            "  key_name: office-update.example.net\n  key: vault:tsig\n",
        );
    accepts(&keyed);
}

#[test]
fn a_dyndns_secret_needs_a_vault_that_opens() {
    let unsaid = expect_contradiction(&DYNDNS.replace("vault:\n  unlock: passphrase\n", ""));
    assert_eq!(unsaid.primary.field, "dyndns.password");
    let keyed = DYNDNS
        .replace("vault:\n  unlock: passphrase\n", "")
        .replace("protocol: dyndns2", "protocol: rfc2136")
        .replace("https://dyndns.example.net/nic/update", "ns1.example.net")
        .replace(
            "  username: office\n  password: vault:dyndns\n",
            "  key_name: office-update\n  key: vault:tsig\n",
        );
    let unsaid = expect_contradiction(&keyed);
    assert_eq!(unsaid.primary.field, "dyndns.key");
}

#[test]
fn whether_clients_reach_each_other_is_said_where_this_machine_runs_the_network() {
    // Q-199: a property of a network this machine runs; on one it only joins,
    // nothing between its clients passes here.
    let joined = expect_contradiction(
        "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
         clients: isolated\n",
    );
    assert_eq!(joined.primary.field, "networks.clients");
    assert!(joined.problem.contains("we do not run it"), "{joined:?}");
    for clients in ["together", "isolated"] {
        accepts(&format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\n    clients: {clients}\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        ));
    }
}

#[test]
fn a_test_asked_from_outside_names_networks_a_wire_carries() {
    // Q-186: the prober stands on the machine's wires, and on nothing else.
    let with = |tests: &str| {
        format!(
            "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
             public: true\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
             192.168.10.1/24\n  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nwireguard:\n  - network: vpn\n    \
             peers:\n      - name: sensor\n        address: 10.99.0.2\n        key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nvault:\n  unlock: passphrase\n\
             tests:\n{tests}"
        )
    };
    accepts(&with(
        "  - name: out\n    route: uplink\n    from: lan\n  - name: ssh\n    port: tcp/22\n    \
         network: lan\n    from: uplink\n    not: true\n",
    ));
    for (tests, field, said) in [
        (
            "  - name: x\n    port: tcp/22\n    from: office\n",
            "tests.from",
            "not declared",
        ),
        (
            "  - name: x\n    port: tcp/22\n    network: office\n    from: lan\n",
            "tests.network",
            "not declared",
        ),
        (
            "  - name: x\n    route: office\n    from: lan\n",
            "tests.route",
            "not declared",
        ),
        (
            "  - name: x\n    ping: vpn\n    from: lan\n    not: true\n",
            "tests.ping",
            "no wire carries",
        ),
        (
            "  - name: x\n    port: tcp/22\n    from: vpn\n",
            "tests.from",
            "no wire carries",
        ),
        (
            "  - name: x\n    ntp: office\n    from: lan\n",
            "tests.ntp",
            "not declared",
        ),
    ] {
        let refused = expect_contradiction(&with(tests));
        assert_eq!(refused.primary.field, field, "{tests}");
        assert!(refused.problem.contains(said), "{tests}: {refused:?}");
    }
}

#[test]
fn an_app_uses_declared_databases_as_an_account_of_its_own() {
    // Q-214, Q-257: what it uses is the machine's, and it reaches the server
    // as the account it runs as, which the server's peer check can name --
    // declared, or the one systemd makes up under the app's name, which
    // libnss-systemd names while it runs (Q-232).
    let with = |app: &str| {
        format!(
            "name: gw\nusers:\n  - name: keeper\n    service: true\npostgres:\n  databases:\n    \
             - name: notes\nacknowledge:\n  - warning: databases-in-memory\n    because: a test \
             bench\napps:\n  - name: notekeeper\n    description: Keeps the notes\n    command: \
             [/usr/bin/sleep, infinity]\n    isolated: true\n{app}"
        )
    };
    accepts(&with(
        "    user: keeper\n    databases:\n      - name: notes\n",
    ));
    accepts(&with("    databases:\n      - name: notes\n"));
    let refused = expect_contradiction(&with(
        "    user: keeper\n    databases:\n      - name: books\n",
    ));
    assert_eq!(refused.primary.field, "apps.databases.name");
    assert!(refused.problem.contains("not declared"), "{refused:?}");
    // An account systemd makes up is the app's own only where the machine has
    // none of its name: one the configuration declares, or one Debian makes.
    for taken in ["keeper", "www-data"] {
        let source = with("    databases:\n      - name: notes\n")
            .replace("  - name: notekeeper\n", &format!("  - name: {taken}\n"));
        let refused = expect_contradiction(&source);
        assert_eq!(refused.primary.field, "apps.name", "{taken}");
        assert!(
            refused.problem.contains("has already"),
            "{taken}: {refused:?}"
        );
    }
    let nothing_runs = expect_contradiction(
        "name: gw\nusers:\n  - name: keeper\n    service: true\napps:\n  - name: notekeeper\n    \
         description: Keeps the notes\n    command: [/usr/bin/sleep, infinity]\n    isolated: true\n    \
         user: keeper\n    databases:\n      - name: notes\n",
    );
    assert!(
        nothing_runs.problem.contains("runs no PostgreSQL"),
        "{nothing_runs:?}"
    );
}

#[test]
fn a_query_asks_a_database_the_machine_has() {
    let refused = expect_contradiction(
        "name: gw\npostgres:\n  databases:\n    - name: notes\nacknowledge:\n  - warning: \
         databases-in-memory\n    because: a test bench\ntests:\n  - name: q\n    postgres: \
         select true\n    database: books\n",
    );
    assert_eq!(refused.primary.field, "tests.database");
    let nothing = expect_contradiction(
        "name: gw\ntests:\n  - name: q\n    postgres: select true\n    database: postgres\n",
    );
    assert!(nothing.problem.contains("runs none"), "{nothing:?}");
}

/// A machine with a network of containers, `pods`, and `body` after it.
fn boxed(body: &str) -> String {
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: provider\n    \
         vlan: 10\n    address: 192.168.10.1/24\n  - name: pods\n    role: provider\n    \
         address: 10.88.0.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
         unlock: passphrase\n{body}"
    )
}

/// One container on `pods`, a site from `lan`.
const WHOAMI: &str = "containers:\n  - name: whoami\n    image: docker.io/traefik/whoami:v1.10\n    \
                      network: pods\n    port: 80\n    reachable_from: [lan]\n";

/// A pod on `pods` with one container in it.
const WIKI: &str = "  - name: wikiweb\n    image: docker.io/traefik/whoami:v1.10\n    pod: wiki\n\
                    pods:\n  - name: wiki\n    network: pods\n    port: 80\n    reachable_from: \
                    [lan]\n";

#[test]
fn a_container_and_a_pod_on_a_network_of_containers_are_accepted() {
    accepts(&boxed(WHOAMI));
    accepts(&boxed(&format!("{WHOAMI}{WIKI}")));
}

#[test]
fn a_container_uses_declared_databases_as_the_role_of_its_name() {
    // Q-262: what it uses is the machine's, and it reaches the server as the
    // account the machine is given for it -- so its name is no role of the
    // server's, and no account the machine has already.
    let with = |name: &str, used: &str, users: &str| {
        boxed(&format!(
            "{users}postgres:\n  databases:\n    - name: notes\nacknowledge:\n  - warning: \
             databases-in-memory\n    because: a test bench\ncontainers:\n  - name: {name}\n    \
             image: redis:7\n    network: pods\n    port: 80\n    reachable_from: [lan]\n    \
             databases:\n      - name: {used}\n"
        ))
    };
    accepts(&with("jotter", "notes", ""));
    for (name, used, users, field, said) in [
        (
            "jotter",
            "books",
            "",
            "containers.databases.name",
            "not declared",
        ),
        ("postgres", "notes", "", "containers.name", "server's own"),
        (
            "keeper",
            "notes",
            "users:\n  - name: keeper\n    service: true\n",
            "containers.name",
            "has already",
        ),
        ("www-data", "notes", "", "containers.name", "has already"),
    ] {
        let refused = expect_contradiction(&with(name, used, users));
        assert_eq!(refused.primary.field, field, "{name} {used}");
        assert!(refused.problem.contains(said), "{name} {used}: {refused:?}");
    }
    let nothing_runs = expect_contradiction(&boxed(
        "containers:\n  - name: jotter\n    image: redis:7\n    network: pods\n    port: 80\n    \
         reachable_from: [lan]\n    databases:\n      - name: notes\n",
    ));
    assert!(
        nothing_runs.problem.contains("runs no PostgreSQL"),
        "{nothing_runs:?}"
    );
}

#[test]
fn a_postgresql_client_over_a_network_is_nobody_else_and_comes_from_inward() {
    // Q-264: each a role of its own, which no account of the machine's is
    // -- the socket lets an account in as the role of its name -- using what
    // is declared, from an inward network whose range the image says, on a
    // machine with a CA to vouch for the server.
    let with = |client: &str, uses: &str, from: &str, more: &str| {
        boxed(&format!(
            "{WHOAMI}{more}postgres:\n  databases:\n    - name: notes\n  clients:\n    - name: {client}\n      \
             reachable_from: [{from}]\n      databases:\n        - name: {uses}\n          \
             access: read\nacknowledge:\n  - warning: databases-in-memory\n    because: a test \
             bench\n"
        ))
    };
    accepts(&with("reporting", "notes", "lan", ""));
    let app = "apps:\n  - name: reporting\n    description: d\n    command: [/usr/bin/sleep, \
               infinity]\n    isolated: true\n";
    let keeper = "users:\n  - name: keeper\n    service: true\n";
    for (client, uses, from, more, field, said) in [
        (
            "reporting",
            "books",
            "lan",
            "",
            "postgres.clients.databases.name",
            "not declared",
        ),
        (
            "keeper",
            "notes",
            "lan",
            keeper,
            "postgres.clients.name",
            "reaches through the server's socket",
        ),
        (
            "www-data",
            "notes",
            "lan",
            "",
            "postgres.clients.name",
            "reaches through the server's socket",
        ),
        (
            "reporting",
            "notes",
            "lan",
            app,
            "postgres.clients.name",
            "reaches through the server's socket",
        ),
        (
            "whoami",
            "notes",
            "lan",
            "",
            "postgres.clients.name",
            "reaches through the server's socket",
        ),
        (
            "reporting",
            "notes",
            "office",
            "",
            "postgres.clients.reachable_from",
            "not declared",
        ),
        (
            "reporting",
            "notes",
            "wan",
            "",
            "postgres.clients.reachable_from",
            "the public address comes from",
        ),
    ] {
        let refused = expect_contradiction(&with(client, uses, from, more));
        assert_eq!(refused.primary.field, field, "{client} {from}");
        assert!(
            refused.problem.contains(said),
            "{client} {from}: {refused:?}"
        );
    }
    // On a machine with no network at all, it is told so.
    let nowhere = expect_contradiction(
        "name: gw\npostgres:\n  databases:\n    - name: notes\n  clients:\n    - name: \
         reporting\n      reachable_from: [lan]\n      databases:\n        - name: notes\n\
         acknowledge:\n  - warning: databases-in-memory\n    because: a test bench\n",
    );
    assert_eq!(nowhere.primary.field, "postgres.clients.reachable_from");
    assert!(
        nowhere.remedy.contains("no networks are declared at all"),
        "{nowhere:?}"
    );
}

#[test]
fn a_postgresql_client_needs_a_range_a_domain_and_a_vault_and_a_name_of_its_own() {
    // Q-264: the range it is let in from, said when the image is built; a
    // domain the internal CA vouches for the server under, and a vault it
    // issues from at boot; and never the superuser.
    let with = |client: &str, uses: &str, from: &str, more: &str| {
        boxed(&format!(
            "{WHOAMI}{more}postgres:\n  databases:\n    - name: notes\n  clients:\n    - name: {client}\n      \
             reachable_from: [{from}]\n      databases:\n        - name: {uses}\n          \
             access: read\nacknowledge:\n  - warning: databases-in-memory\n    because: a test \
             bench\n"
        ))
    };
    let given = with("reporting", "notes", "wan", "").replace("    public: true\n", "");
    let refused = expect_contradiction(&given);
    assert!(
        refused
            .problem
            .contains("not known when the image is built")
            && refused.related[0].field == "networks.address",
        "{refused:?}"
    );
    // No domain to vouch under, no vault to issue from, or one opened only
    // after the boot.
    for (from, to, said) in [
        ("domain: office.example.com\n", "", "no domain"),
        (
            "vault:\n  unlock: passphrase\n",
            "",
            "no vault it opens at boot",
        ),
        (
            "unlock: passphrase",
            "unlock: tpm",
            "no vault it opens at boot",
        ),
    ] {
        let source = with("reporting", "notes", "lan", "").replace(from, to);
        let refused = expect_contradiction(&source);
        assert_eq!(refused.primary.field, "postgres.clients.name", "{to}");
        assert!(refused.problem.contains(said), "{to}: {refused:?}");
    }
    // And the block's own: never the superuser, from somewhere, using
    // something, each once.
    for (replaced, by, field) in [
        (
            "- name: reporting\n",
            "- name: postgres\n",
            "postgres.clients.name",
        ),
        (
            "      reachable_from: [lan]",
            "      reachable_from: []",
            "postgres.clients.reachable_from",
        ),
        (
            "      reachable_from: [lan]",
            "      reachable_from: [lan, lan]",
            "postgres.clients.reachable_from",
        ),
    ] {
        let source = with("reporting", "notes", "lan", "").replacen(replaced, by, 1);
        let refused = expect_invalid(&source);
        assert_eq!(refused.field, field, "{by}");
    }
}

#[test]
fn a_container_joins_one_network_its_own_or_its_pod_s() {
    let c = expect_contradiction(&boxed(&format!(
        "{}{WIKI}",
        WHOAMI.replace("    network: pods\n", "    network: pods\n    pod: wiki\n")
    )));
    assert_eq!(
        (c.primary.field.as_str(), c.related[0].field.as_str()),
        ("containers.network", "containers.pod")
    );
    let c = expect_contradiction(&boxed(&format!(
        "{WHOAMI}  - name: other\n    image: redis:7\n"
    )));
    assert_eq!(c.primary.field, "containers.name");
    assert!(c.remedy.contains("Q-219"), "{}", c.remedy);
}

#[test]
fn a_container_in_a_pod_is_reached_as_the_pod_and_the_pod_has_one() {
    let c = expect_contradiction(&boxed(&format!(
        "{WHOAMI}  - name: cache\n    image: redis:7\n    pod: wiki\n"
    )));
    assert_eq!(c.primary.field, "containers.pod");
    assert!(c.remedy.contains("no pods are declared"), "{}", c.remedy);
    let c = expect_contradiction(&boxed(&format!(
        "containers:\n{}",
        WIKI.replace("    pod: wiki\n", "    pod: wiki\n    port: 8080\n")
    )));
    assert_eq!(
        (c.primary.field.as_str(), c.related[0].field.as_str()),
        ("containers.port", "containers.pod")
    );
    let c = expect_contradiction(&boxed(&format!(
        "{WHOAMI}pods:\n  - name: wiki\n    network: pods\n"
    )));
    assert_eq!(c.primary.field, "pods.name");
    assert!(c.problem.contains("no container"), "{}", c.problem);
}

#[test]
fn a_container_joins_a_network_of_containers_the_file_declares() {
    let c = expect_contradiction(&boxed(&format!(
        "{WHOAMI}  - name: other\n    image: redis:7\n    network: boxes\n"
    )));
    assert_eq!(c.primary.field, "containers.network");
    assert!(c.remedy.contains("lan, pods"), "{}", c.remedy);
    // On a wire, somebody else's, outward or in Podman's own range: not one.
    for (from, to, field) in [
        (
            "    address: 10.88.0.1/24\n",
            "    address: 10.88.0.1/24\n    vlan: 20\n",
            "networks.vlan",
        ),
        (
            "    role: provider\n    address: 10.88.0.1/24\n",
            "    role: consumer\n    address: 10.88.0.1/24\n",
            "networks.role",
        ),
        ("10.88.0.1/24", "192.0.2.1/24", "networks.address"),
    ] {
        let c = expect_contradiction(&boxed(WHOAMI).replace(from, to));
        assert_eq!(
            (c.primary.field.as_str(), c.related[0].field.as_str()),
            ("containers.network", field),
            "{to}"
        );
    }
}

#[test]
fn every_address_on_a_network_of_containers_is_one_and_its_own() {
    for (address, why) in [
        ("10.88.1.5", "is not on the network"),
        ("10.88.0.0", "the network's own address"),
        ("10.88.0.255", "broadcast"),
        ("10.88.0.1", "the machine's own"),
    ] {
        let c = expect_contradiction(&boxed(&WHOAMI.replace(
            "    network: pods\n",
            &format!("    network: pods\n    address: {address}\n"),
        )));
        assert_eq!(c.primary.field, "containers.address", "{address}");
        assert!(c.problem.contains(why), "{address}: {}", c.problem);
    }
    // Two written alike.
    let twice = format!(
        "{}  - name: other\n    image: redis:7\n    network: pods\n    address: 10.88.0.9\n",
        WHOAMI.replace(
            "    network: pods\n",
            "    network: pods\n    address: 10.88.0.9\n"
        )
    );
    let c = expect_contradiction(&boxed(&twice));
    assert!(c.problem.contains("are both at 10.88.0.9"), "{}", c.problem);
    // Two derived alike, from two names that pick one host: written apart.
    let derived = |name: &str| {
        atomos_config::schema::containers::derived_address("10.88.0.1/24", name).expect("one")
    };
    let names: Vec<String> = (0..2000).map(|n| format!("box{n}")).collect();
    let (one, other) = names
        .iter()
        .enumerate()
        .find_map(|(at, one)| {
            names[..at]
                .iter()
                .find(|other| derived(other) == derived(one))
                .map(|other| (one.clone(), other.clone()))
        })
        .expect("two names that pick one host");
    let c = expect_contradiction(&boxed(&format!(
        "containers:\n  - name: {one}\n    image: redis:7\n    network: pods\n  - name: \
         {other}\n    image: redis:7\n    network: pods\n"
    )));
    assert!(c.remedy.contains("write an `address`"), "{}", c.remedy);
}

#[test]
fn no_two_ranges_of_ids_meet() {
    let first = atomos_config::schema::containers::first_id;
    let names: Vec<String> = (0..20_000).map(|n| format!("c{n}")).collect();
    let mut seen = std::collections::BTreeMap::new();
    let (one, other) = names
        .iter()
        .find_map(|name| {
            seen.insert(first(name), name.clone())
                .map(|other| (name.clone(), other))
        })
        .expect("two names that pick one block");
    let c = expect_contradiction(&boxed(&format!(
        "containers:\n  - name: {one}\n    image: redis:7\n    network: pods\n    address: \
         10.88.0.2\n  - name: {other}\n    image: redis:7\n    network: pods\n    address: \
         10.88.0.3\n"
    )));
    assert!(c.problem.contains("pick one range of ids"), "{}", c.problem);
    assert!(c.remedy.contains("Q-259"), "{}", c.remedy);
}

#[test]
fn a_name_is_one_app_s_one_container_s_or_one_pod_s() {
    let c = expect_contradiction(&boxed(&format!(
        "{WHOAMI}{WIKI}apps:\n  - name: wiki\n    description: The wiki\n    command: \
         [/usr/bin/wiki]\n    isolated: true\n"
    )));
    assert!(c.problem.contains("\"wiki\""), "{}", c.problem);
    assert_eq!(
        (c.primary.field.as_str(), c.related[0].field.as_str()),
        ("pods.name", "apps.name")
    );
}

#[test]
fn a_container_s_port_opened_as_it_is_is_forwarded_where_nothing_else_answers() {
    // Forwarded from the networks it is reached from, where the port is then
    // the container's: none the machine answers on there, and no other's.
    // Beside the pod's site, which Caddy answers for on lan.
    let forwarded = |port: u16, after: &str| {
        boxed(&format!(
            "{}{after}{WIKI}",
            WHOAMI.replace(
                "    port: 80\n",
                &format!("    port: {port}\n    proxied: false\n"),
            )
        ))
    };
    accepts(&forwarded(1883, ""));
    let refused = |source: &str, said: &str| {
        let c = expect_contradiction(source);
        assert_eq!(c.primary.field, "containers.port", "{said}");
        assert!(c.problem.contains(said), "{said}: {}", c.problem);
        c
    };
    let c = refused(&forwarded(80, ""), "Caddy");
    assert_eq!(c.related.len(), 0, "{:?}", c.related);
    refused(&forwarded(53, ""), "resolver");
    let c = refused(
        &format!(
            "{}users:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - name: \
             ada\n      keys:\n        - ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@ws\n",
            forwarded(22, "")
        ),
        "SSH",
    );
    assert_eq!(c.related[0].field, "ssh.reachable_from");
    let c = refused(
        &forwarded(
            1883,
            "  - name: echo\n    image: redis:7\n    network: pods\n    port: 1883\n    proxied: \
             false\n    reachable_from: [lan]\n",
        ),
        "\"whoami\" is reached on it",
    );
    assert_eq!(c.related[0].field, "containers.port");
    let c = refused(
        &format!(
            "{}apps:\n  - name: broker\n    description: A broker\n    command: [/usr/bin/broker]\n    \
             isolated: false\n    port: 1883\n    proxied: false\n    reachable_from: [lan]\n",
            forwarded(1883, "")
        ),
        "\"broker\" is reached on it",
    );
    assert_eq!(c.related[0].field, "apps.port");
    // Forwarded from the internet, on 80, where Let's Encrypt asks Caddy for
    // a site's certificate; on another port, nothing does.
    let exposed = |port: u16| {
        forwarded(port, "")
            .replace(
                "    proxied: false\n    reachable_from: [lan]\n",
                "    proxied: false\n",
            )
            .replace(
                "    port: 80\n    reachable_from: [lan]\n",
                "    port: 80\n    certificate: public\n    reachable_from: [lan]\n",
            )
            + "exposure:\n  containers: [whoami]\nacme:\n  email: ops@office.example.com\n"
    };
    accepts(&exposed(1883));
    let c = refused(&exposed(80), "Let's Encrypt");
    assert_eq!(c.related.len(), 0, "{:?}", c.related);
}

#[test]
fn the_exposure_block_names_containers_and_pods_by_their_kind() {
    let exposed = |list: &str| boxed(&format!("{WHOAMI}{WIKI}exposure:\n{list}"));
    accepts(&exposed("  containers: [whoami]\n  pods: [wiki]\n"));
    // A pod is not a container in no pod, and a container in a pod is not
    // one either.
    let c = expect_contradiction(&exposed("  containers: [wiki]\n"));
    assert_eq!(c.primary.field, "exposure.containers");
    assert!(c.remedy.contains("whoami"), "{}", c.remedy);
    let c = expect_contradiction(&exposed("  pods: [wikiweb]\n"));
    assert_eq!(c.primary.field, "exposure.pods");
}

// --- apps atomos builds (Q-253) -------------------------------------------

/// A web app built from `shop` on Bun, with `extra` beside its fields and
/// `drop` taken out of them.
fn web_app(extra: &str, drop: &str) -> String {
    let fields = "    source: { path: shop }\n    preset: web\n    runtime: bun\n    build: bun \
                  build index.ts --outdir dist\n    artifact: dist\n    start: index.js\n    \
                  isolated: false\n    port: 3000\n    reachable_from: [private]\n";
    let mut fields: String = fields
        .lines()
        .filter(|line| drop.is_empty() || !line.trim_start().starts_with(drop))
        .collect::<Vec<_>>()
        .join("\n");
    fields.push('\n');
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: private\n    role: \
         provider\n    vlan: 40\n    address: 192.168.10.1/24\n  - name: external\n    role: \
         consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\napps:\n  - name: shop\n    description: The shop\n{fields}{extra}vault:\n  \
         unlock: passphrase\n"
    )
}

#[test]
fn a_web_app_is_built_from_what_it_writes_and_needs_no_command() {
    accepts(&web_app("", ""));
    // A command beside the preset wins, and is accepted.
    accepts(&web_app(
        "    command: [/usr/lib/atomos/runtimes/bun/bin/bun, run, start]\n",
        "",
    ));
    // Built on Node as well.
    accepts(
        &web_app("", "runtime:")
            .replace("    preset: web\n", "    preset: web\n    runtime: node\n")
            .replace("bun build index.ts --outdir dist", "npm run build"),
    );
    // Each of what it is built from, missing, is named.
    for (field, says) in [
        ("source:", "`source`"),
        ("runtime:", "`runtime`"),
        ("build:", "`build`"),
        ("artifact:", "`artifact`"),
        ("start:", "`start`"),
        ("port:", "`port`"),
    ] {
        // Without a port, nothing is reached: `reachable_from` goes with it.
        let source = web_app("", field).replace(
            if field == "port:" {
                "    reachable_from: [private]\n"
            } else {
                "\u{0}"
            },
            "",
        );
        let c = expect_contradiction(&source);
        assert_eq!(c.primary.field, "apps.preset", "{field}");
        assert!(c.problem.contains(says), "{field}: {}", c.problem);
    }
    // A runtime atomos does not fetch.
    let c = expect_contradiction(
        &web_app("", "runtime:")
            .replace("    preset: web\n", "    preset: web\n    runtime: java\n"),
    );
    assert_eq!(c.primary.field, "apps.runtime");
    assert!(
        c.remedy.contains("`runtime: bun` or `runtime: node`"),
        "{}",
        c.remedy
    );
    // With a test of its own.
    accepts(&web_app("    test: bun test\n", ""));
    // A web app is a site.
    let c = expect_contradiction(&web_app("    proxied: false\n", ""));
    assert_eq!(c.primary.field, "apps.proxied");
}

#[test]
fn a_rust_app_is_built_from_what_it_writes_and_runs_on_nothing_but_itself() {
    let rust = web_app("", "")
        .replace("    preset: web\n    runtime: bun\n", "    preset: rust\n")
        .replace(
            "bun build index.ts --outdir dist",
            "cargo build --release --locked --offline",
        )
        .replace(
            "    artifact: dist\n    start: index.js\n",
            "    artifact: target/release/shop\n",
        );
    assert!(rust.contains("preset: rust"), "{rust}");
    accepts(&rust);
    // Without a port too: a Rust program need be no site.
    accepts(&rust.replace("    port: 3000\n    reachable_from: [private]\n", ""));
    for (field, says) in [
        ("source:", "`source`"),
        ("build:", "`build`"),
        ("artifact:", "`artifact`"),
    ] {
        let without = rust
            .lines()
            .filter(|line| !line.trim_start().starts_with(field))
            .fold(String::new(), |mut kept, line| {
                kept.push_str(line);
                kept.push('\n');
                kept
            });
        let c = expect_contradiction(&without);
        assert_eq!(c.primary.field, "apps.preset", "{field}");
        assert!(c.problem.contains(says), "{field}: {}", c.problem);
    }
    // No runtime runs it.
    let c = expect_contradiction(&rust.replace(
        "    preset: rust\n",
        "    preset: rust\n    runtime: node\n",
    ));
    assert_eq!(c.primary.field, "apps.runtime");
    assert!(c.remedy.contains("take `runtime` out"), "{}", c.remedy);
}

#[test]
fn what_only_a_build_has_needs_a_preset_and_an_app_needs_something_to_run() {
    // What only a preset reads, without one: the first named.
    let c = expect_contradiction(&web_app("    command: [/usr/bin/shop]\n", "preset:"));
    assert_eq!(c.primary.field, "apps.source");
    assert!(c.remedy.contains("`preset: web`"), "{}", c.remedy);
    // A test, too, is a build's.
    let c = expect_contradiction(&site(SITED).replace(
        "    command: [/usr/bin/thing]\n",
        "    command: [/usr/bin/thing]\n    test: make check\n",
    ));
    assert_eq!(c.primary.field, "apps.test");
    // Neither a command nor a preset.
    let c = expect_contradiction(&site(SITED).replace("    command: [/usr/bin/thing]\n", ""));
    assert_eq!(c.primary.field, "apps.name");
    assert!(
        c.problem.contains("says nothing of what it runs"),
        "{}",
        c.problem
    );
}

#[test]
fn a_build_s_paths_stay_within_its_source() {
    for (from, to, field) in [
        (
            "    source: { path: shop }\n",
            "    source: { path: ../shop }\n",
            "apps.source.path",
        ),
        (
            "    source: { path: shop }\n",
            "    source: { path: /srv/shop }\n",
            "apps.source.path",
        ),
        (
            "    artifact: dist\n",
            "    artifact: ../dist\n",
            "apps.artifact",
        ),
        ("    artifact: dist\n", "    artifact: .\n", "apps.artifact"),
        (
            "    start: index.js\n",
            "    start: /index.js\n",
            "apps.start",
        ),
        (
            "    build: bun build index.ts --outdir dist\n",
            "    build: \"  \"\n",
            "apps.build",
        ),
        (
            "    build: bun build index.ts --outdir dist\n",
            "    build: \"bun\\x07\"\n",
            "apps.build",
        ),
        (
            "    artifact: dist\n",
            "    artifact: \"\"\n",
            "apps.artifact",
        ),
        (
            "    start: index.js\n",
            "    start: \"index\\x01.js\"\n",
            "apps.start",
        ),
    ] {
        let invalid = expect_invalid(&web_app("", "").replace(from, to));
        assert_eq!(invalid.field, field, "{to}");
    }
    // A test is a command as a build is.
    let invalid = expect_invalid(&web_app("    test: \"\"\n", ""));
    assert_eq!(invalid.field, "apps.test");
    assert!(
        invalid.expected.contains("to test the app"),
        "{}",
        invalid.expected
    );
    // An app read without the check step, with nothing that says what it
    // runs, runs nothing -- which the check step refuses.
    let app: atomos_config::schema::App =
        serde_saphyr::from_str("name: x\ndescription: d\nisolated: true\n").expect("an app");
    assert_eq!(app.argv(), Vec::<String>::new());
    // The configuration's own folder is a source.
    accepts(&web_app("", "").replace("    source: { path: shop }\n", "    source: { path: . }\n"));
}
