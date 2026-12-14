// SPDX-License-Identifier: Apache-2.0

//! The ssh block against the networks and accounts it names, and how a
//! contradiction is said.

use atomos_config::error::Error;
use atomos_config::read;
use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn ssh_cannot_answer_on_an_undeclared_network() {
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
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
            internet: exposed
        ssh:
          reachable_from: [guest]
          users:
            - user: nick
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
        domain: home.arpa
        vault:
          unlock: passphrase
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
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: ops
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "ssh.users.user");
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
            "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
             users:\n  - name: nick\nnetworks:\n  - name: private\n    role: provider\n    \
             vlan: 90\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    \
             address: dhcp\n    internet: exposed\nssh:\n  reachable_from: [private]\n  users:\n    \
             - user: nick\n      keys: [generate]\n    - user: root\n      keys: {keys}\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\n"
        )
    };
    atomos_config::read("gw.yaml", &root("[generate]")).expect("root by a generated key");
    atomos_config::read(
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
            - user: nick
              keys: [generate]
    "};
    let error = read("gw.yaml", source).expect_err("rejected");
    assert!(
        matches!(error, Error::Invalid(_)),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_coherent_file_is_accepted() {
    accepts(indoc! {"
        name: gw
        domain: home.arpa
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
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: nick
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
            internet: exposed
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
            - user: nick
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
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 140
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: nick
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
        domain: home.arpa
        vault:
          unlock: passphrase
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
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: ops
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ops@desk
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert!(c.problem.contains("no account creates"), "{}", c.problem);
}

#[test]
fn ssh_reachable_from_the_internet_is_an_ordinary_setting() {
    // Q-336: the network the internet reaches into is named like any
    // other; the build warns, with the reason (`reached-from-the-internet`).
    accepts(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 250
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            internet: exposed
        users:
          - name: nick
        ssh:
          reachable_from: [external]
          users:
            - user: nick
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
}

#[test]
fn ssh_on_an_inward_network_is_accepted_even_when_a_public_one_exists() {
    accepts(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 260
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            internet: exposed
        users:
          - name: nick
        ssh:
          reachable_from: [private]
          users:
            - user: nick
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
}
