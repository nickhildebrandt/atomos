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
