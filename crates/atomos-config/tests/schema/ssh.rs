// SPDX-License-Identifier: Apache-2.0

//! The ssh block: who may log in, and from where.

use super::{SERVED, SERVING};
use crate::common::refusals::{expect_invalid, expect_invalid_on};

#[test]
fn an_ssh_block_that_lets_nobody_in_is_refused() {
    // The names become AllowUsers; with none, sshd would restrict nobody.
    let invalid = expect_invalid_on(
        SERVED,
        &format!("{SERVING}ssh:\n  reachable_from: [lan]\n  users: []\n"),
    );
    assert_eq!(invalid.field, "ssh.users");
    // An empty list has no entry to point at, so the error points at the list.
    assert_eq!(invalid.path, "gw.atomos.yaml");
    assert_eq!((invalid.location.line, invalid.location.column), (9, 10));
    assert!(
        invalid.remedy.contains("restrict no account"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn an_ssh_block_reachable_from_nowhere_points_at_the_empty_list() {
    let invalid = expect_invalid(
        "users:\n  - name: nick\n    service: false\n\
         ssh:\n  reachable_from: []\n  users:\n    - user: nick\n      keys: [generate]\n",
    );
    assert_eq!(invalid.field, "ssh.reachable_from");
    assert_eq!((invalid.location.line, invalid.location.column), (5, 19));
}

#[test]
fn granting_the_same_account_access_twice_is_rejected() {
    let invalid = expect_invalid_on(
        SERVED,
        concat!(
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "vault:\n",
            "  unlock: passphrase\n",
            "networks:\n",
            "  - network: lan\n",
            "    role: provider\n",
            "  - network: wan\n",
            "ssh:\n",
            "  reachable_from: [lan]\n",
            "  users:\n",
            "    - user: nick\n",
            "      keys: [generate]\n",
            "    - user: nick\n",
            "      keys: [generate]\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
    );
    assert_eq!(invalid.field, "ssh.users.user");
    assert!(
        invalid.remedy.contains("silently ignored"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn an_ssh_block_that_names_no_network_is_refused_at_its_users() {
    // Unwritten, `reachable_from` reaches nothing: refused, at the block's
    // users -- their first, line 6 -- as nothing written is there to point
    // at.
    let invalid = expect_invalid(
        "users:\n  - name: nick\n    service: false\n\
         ssh:\n  users:\n    - user: nick\n      keys: [generate]\n",
    );
    assert_eq!(invalid.field, "ssh.reachable_from");
    assert_eq!(invalid.location.line, 6);
    assert_eq!(invalid.found, "none written, so nothing reaches it");
}
