// SPDX-License-Identifier: Apache-2.0

//! The ssh block: who may log in, and from where.

use indoc::indoc;

use super::expect_invalid_body;

#[test]
fn an_ssh_block_that_lets_nobody_in_is_refused() {
    // The names become AllowUsers; with none, sshd would restrict nobody.
    let invalid = expect_invalid_body(
        "networks:\n  - name: private\n    role: provider\n    vlan: 140\n    address: \
         192.168.10.1/24\n\
         ssh:\n  reachable_from: [private]\n  users: []\n",
    );
    assert_eq!(invalid.field, "ssh.users");
    // An empty list has no entry to point at, so the error points at the list
    // (two lines below where the body starts: the preamble comes first).
    assert_eq!((invalid.location.line, invalid.location.column), (9, 10));
    assert!(
        invalid.remedy.contains("restrict no account"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn an_ssh_block_reachable_from_nowhere_points_at_the_empty_list() {
    let invalid = expect_invalid_body(
        "users:\n  - name: nick\n\
         ssh:\n  reachable_from: []\n  users:\n    - user: nick\n      keys: [generate]\n",
    );
    assert_eq!(invalid.field, "ssh.reachable_from");
    assert_eq!((invalid.location.line, invalid.location.column), (5, 19));
}

#[test]
fn granting_the_same_account_access_twice_is_rejected() {
    let invalid = expect_invalid_body(indoc! {"
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 10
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
            - user: nick
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(invalid.field, "ssh.users.user");
    assert!(
        invalid.remedy.contains("silently ignored"),
        "{}",
        invalid.remedy
    );
}
