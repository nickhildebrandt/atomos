// SPDX-License-Identifier: Apache-2.0

//! The accounts a file declares: their passwords, keys, groups and shells.

use atomos_config::expectations::{Check, Level};
use indoc::indoc;

use super::common::claims::{claims, claims_on};
use super::{COHERENT, HOME};

#[test]
fn an_account_is_claimed_to_have_no_usable_password() {
    // Section 20: key pairs only. The claim that matters is the negative one.
    let source = "users:\n  - name: nick\n    service: false\n";
    let expectations = claims(source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:no_password/nick")
        .expect("the no-password claim");
    // Locked, asked for positively: an empty password field (`NP`) is a way
    // in too, and it does not contain `P ` after the name.
    assert!(
        matches!(&claim.check, Check::CommandOutputContains { needle, .. } if needle == "nick L "),
        "{:?}",
        claim.check
    );
    // The account database's answer, and said as such: trying a password on
    // the running system would need a password to try.
    assert_eq!(claim.level, Level::Two);

    // What runs as the account is the kernel's answer.
    let runs = expectations
        .iter()
        .find(|expectation| expectation.id == "users:runs_as/nick")
        .expect("a process runs as it");
    assert_eq!(runs.level, Level::Three);
}

#[test]
fn a_declared_key_is_claimed_present_by_its_body_not_its_comment() {
    let expectations = claims_on(HOME, COHERENT);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:key/nick/0")
        .expect("the key claim");
    let Check::FileContains { path, needle } = &claim.check else {
        panic!("expected a file check");
    };
    // Root's file for the account, never its home (`SSH_AUTHORISED_KEYS`).
    assert_eq!(path, "/etc/atomos/ssh/nick");
    assert_eq!(path, &atomos_config::expectations::authorised_keys("nick"));
    assert_eq!(needle, "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse");
    assert!(!needle.contains("@ws"), "the comment is free text");
}

#[test]
fn group_membership_is_proven_against_the_running_system() {
    let source = "users:\n  - name: nick\n    service: false\n    groups: [sudo]\n";
    let expectations = claims(source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:group/nick/sudo")
        .expect("the group claim");
    assert!(
        claim.level >= Level::Three,
        "reading /etc/group is not proof"
    );
}

#[test]
fn a_declared_shell_is_claimed_against_the_line_it_was_written_on() {
    let source = indoc! {"
        users:
          - name: svc
            service: false
            shell: /usr/sbin/nologin
    "};
    let expectations = claims(source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:shell/svc")
        .expect("the shell claim");
    assert_eq!(claim.origin.field, "users.shell");
    assert_eq!(claim.origin.line, Some(4));
}

/// Verifies: R18.4. Technique: partition. Oracle: specification.
#[test]
fn a_person_is_claimed_a_range_of_subordinate_ids_and_a_service_none() {
    // Partition over the kind of account (Q-575: a user namespace of the
    // person's own maps a range of subordinate ids, subuid(5)): a
    // person has the range its name leads to, in both files; a service
    // account, which logs in nowhere, has none.
    let source = "users:\n  - name: ada\n    service: false\n  - name: wiki\n    service: true\n";
    let expectations = claims(source);
    let config = super::common::projects::alone(source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let range = &atomos_config::accounts::subordinates(&config.users)["ada"];
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:subordinate/ada")
        .expect("the person's range is claimed");
    let line = format!("ada:{}:65536", range.start);
    assert_eq!(
        claim.check,
        Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("grep -qx '{line}' /etc/subuid && grep -qx '{line}' /etc/subgid"),
            ],
        }
    );
    assert_eq!(claim.level, Level::Two);
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id.starts_with("users:subordinate/wiki")),
        "a service account maps no user namespace of its own"
    );
}
