// SPDX-License-Identifier: Apache-2.0

//! The ssh block: who may log in, and from where.

use indoc::indoc;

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
        indoc! {"
        users:
          - name: nick
            service: false
        vault:
          unlock: passphrase
        networks:
          - network: lan
            role: provider
          - network: wan
        ssh:
          reachable_from: [lan]
          users:
            - user: nick
              keys: [generate]
            - user: nick
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "},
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

/// Verifies: S-CLASS-1, S-DOC-1. Technique: example. Oracle: specification.
///
/// An opening is never required but as its block's one field (the
/// rulebook's "The kinds"): the `ssh` block's networks, left out, open
/// nothing, and the block then does nothing and is refused (above). What
/// an editor reads of the key -- its absence in the registry and the JSON
/// Schema's `x-atomos-absent` -- says so, so that the refusal `validate`
/// gives is the one the editor showed.
#[test]
fn the_networks_an_ssh_block_is_refused_without_are_said_to_be_needed() {
    use atomos_config::schema::registry::{File, registry};
    let field = registry()
        .field(File::Image, "ssh.reachable_from")
        .expect("the ssh block's networks");
    assert!(!field.required(), "an opening beside the block's users");
    let absent = field.absent();
    assert!(
        absent.contains("an `ssh` block nothing reaches, refused"),
        "{absent}"
    );
    let schema = registry().json_schema(File::Image);
    let ssh = &schema[schema
        .find("\"Ssh\": {")
        .expect("the ssh block's definition")..];
    let networks = &ssh[ssh.find("\"reachable_from\"").expect("its networks")..];
    let said = &networks[networks
        .find("\"x-atomos-absent\"")
        .expect("what its absence means")..];
    assert!(
        said[..said.find('\n').unwrap_or(said.len())]
            .contains("an `ssh` block nothing reaches, refused"),
        "{said}"
    );
}
