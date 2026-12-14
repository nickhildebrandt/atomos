// SPDX-License-Identifier: Apache-2.0

//! Accounts against the files they own and the groups they join; a
//! service user is not a person.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::{expect_contradiction, expect_invalid};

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
    "});
}

#[test]
fn a_file_s_owner_is_a_name_and_id_0_is_read_as_root() {
    // C-4, Q-337: an account is named; an id is nothing to check against.
    // `0`, the one id every system names alike, is the former spelling of
    // `root`.
    let refused = expect_invalid(indoc! {"
        name: gw
        files:
          - from: ./c
            to: /etc/c
            owner: \"33\"
    "});
    assert_eq!(
        (refused.field.as_str(), refused.problem.as_str()),
        ("files.owner", "an account by its numeric id")
    );
    let config = atomos_config::read(
        "gw.yaml",
        indoc! {"
            name: gw
            files:
              - from: ./c
                to: /etc/c
                owner: \"0\"
                group: \"0\"
        "},
    )
    .expect("id 0, read as root");
    assert_eq!(config.files[0].owner_or_default(), "root");
    assert_eq!(
        config
            .translated
            .iter()
            .map(|translated| translated.read_as.as_str())
            .collect::<Vec<_>>(),
        ["owner: root", "group: root"]
    );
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

#[test]
fn an_account_is_not_named_like_one_atomos_makes_for_itself() {
    // The restore's account (§12b), whichever kind the declared one is.
    for service in ["false", "true"] {
        let invalid = expect_invalid(&format!(
            "name: gw\nusers:\n  - name: atomos-restore\n    service: {service}\n"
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
        name: gw
        users:
          - name: backups
            service: true
            shell: /bin/bash
    "});
    assert!(
        error.to_string().contains("no shell at all"),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("users.service"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_service_user_granted_ssh_access_is_refused() {
    // The ssh block letting it in: it has no shell, so what is granted is
    // access to nothing -- a sentence in a file that says something it does
    // not do.
    let error = expect_contradiction(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 30
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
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
    "});
    assert!(
        error.to_string().contains("granted SSH access"),
        "{}",
        atomos_journal::said(&error)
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
