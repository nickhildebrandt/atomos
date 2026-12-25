// SPDX-License-Identifier: Apache-2.0

//! Accounts against the files they own and the groups they join; a
//! service user is not a person.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::{expect_contradiction, expect_contradiction_on, expect_invalid};

/// Verifies: REQ-PERM-2. Technique: partition. Oracle: specification.
#[test]
fn a_file_owned_by_an_account_the_image_does_not_create_is_refused() {
    let c = expect_contradiction(indoc! {"
        files:
          - from: ./app.conf
            to: /etc/app.conf
            owner: appuser
    "});
    assert_eq!(c.primary.field, "files.owner");
    assert!(
        c.remedy.contains("under `users`") && !c.remedy.contains("numeric id"),
        "{}",
        c.remedy
    );
}

/// Verifies: REQ-PERM-2. Technique: partition. Oracle: specification.
#[test]
fn a_file_owned_by_a_declared_account_or_by_root_is_accepted() {
    accepts(indoc! {"
        users:
          - name: appuser
            service: false
            groups: [audio]
        files:
          - from: ./a
            to: /etc/a
            owner: appuser
            group: appuser
          - from: ./b
            to: /etc/b
            owner: root
    "});
}

/// Verifies: REQ-PERM-36. Technique: syntax. Oracle: specification.
#[test]
fn a_file_s_owner_is_a_name_and_never_an_id() {
    // C-4, Q-337: an account is named; an id is nothing to check against --
    // not even `0`, which is written `root`.
    for id in ["33", "0"] {
        let refused = expect_invalid(&format!(
            "files:\n  - from: ./c\n    to: /etc/c\n    owner: \"{id}\"\n"
        ));
        assert_eq!(
            (refused.field.as_str(), refused.problem.as_str()),
            ("files.owner", "an account by its numeric id"),
            "{id}"
        );
    }
}

/// Verifies: REQ-PERM-2. Technique: partition. Oracle: specification.
#[test]
fn a_file_may_belong_to_an_account_debian_makes() {
    // base-passwd's, on every image, and one a package creates when it is
    // installed (Q-090): whether that package is, the build finds out.
    accepts(indoc! {"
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

/// Verifies: REQ-PERM-2. Technique: partition. Oracle: specification.
#[test]
fn a_misspelt_account_is_refused_with_the_one_that_was_meant() {
    let c = expect_contradiction(indoc! {"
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
        files:
          - from: ./a
            to: /etc/a
            group: www-dat
    "});
    assert_eq!(c.primary.field, "files.group");
    assert!(c.remedy.contains("`www-data`"), "{}", c.remedy);
}

/// Verifies: REQ-PERM-2. Technique: partition. Oracle: specification.
#[test]
fn a_person_joins_only_groups_the_image_has() {
    accepts(indoc! {"
        users:
          - name: nick
            service: false
            groups: [sudo, audio, docker, anna]
          - name: anna
            service: false
    "});
    let invalid = expect_invalid(indoc! {"
        users:
          - name: nick
            service: false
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

/// Verifies: REQ-PERM-4. Technique: partition. Oracle: specification.
#[test]
fn a_person_is_not_named_like_an_account_every_image_has() {
    for (name, said) in [
        ("backup", "user \"backup\" with id 34"),
        ("audio", "group \"audio\" with id 29"),
    ] {
        let invalid = expect_invalid(&format!("users:\n  - name: {name}\n    service: false\n"));
        assert_eq!(invalid.field, "users.name");
        assert!(invalid.remedy.contains(said), "{}", invalid.remedy);
    }
    // An account a package makes is not one every image has: not refused
    // as one.
    accepts("users:\n  - name: postgres\n    service: false\n");
}

/// Verifies: REQ-PERM-4. Technique: partition. Oracle: specification.
#[test]
fn an_account_is_not_named_like_one_atomos_makes_for_itself() {
    // The restore's account (§12b), whichever kind the declared one is.
    for service in ["false", "true"] {
        let invalid = expect_invalid(&format!(
            "users:\n  - name: atomos-restore\n    service: {service}\n"
        ));
        assert_eq!(invalid.field, "users.name");
        assert!(
            invalid
                .remedy
                .contains("atomos makes the service account \"atomos-restore\""),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn a_service_user_with_a_shell_is_refused() {
    // The marker decides six things (§12b), and a shell contradicts one of them
    // outright. Refused rather than ignored, because a field that silently does
    // nothing is a field somebody trusts.
    let error = expect_contradiction(indoc! {"
        users:
          - name: backups
            service: true
            shell: /bin/bash
    "});
    assert!(
        error.to_string().contains("no shell at all"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("users.service"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_service_user_granted_ssh_access_is_refused() {
    // The ssh block letting it in: it has no shell, so what is granted is
    // access to nothing -- a sentence in a file that says something it does
    // not do.
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: private
            range: 192.168.10.0/24
            vlan: 30
          - name: wan
            internet: exposed
    "};
    let error = expect_contradiction_on(
        blocks,
        indoc! {"
        vault:
          unlock: passphrase
        networks:
          - network: private
            role: provider
          - network: wan
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: backups
            service: true
        ssh:
          reachable_from: [private]
          users:
            - user: backups
              keys: [generate]
    "},
    );
    assert!(
        error.to_string().contains("granted SSH access"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn accounts_that_join_each_other_s_groups_are_refused() {
    // Each is made after the one whose group it joins, and a circle has no
    // first.
    let source = "users:\n  - name: app\n    service: true\n    groups: [web]\n  \
                  - name: web\n    service: true\n    groups: [app]\n";
    let c = expect_contradiction(source);
    assert!(c.problem.contains("leads back to its own"), "{}", c.problem);
    accepts(&source.replace("    groups: [app]\n", ""));
    // Two ways to one group is no circle.
    accepts(
        "users:\n  - name: app\n    service: true\n    groups: [web, cache]\n  \
         - name: web\n    service: true\n    groups: [base]\n  - name: cache\n    service: \
         true\n    groups: [base]\n  - name: base\n    service: true\n",
    );
}
