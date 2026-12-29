// SPDX-License-Identifier: Apache-2.0

//! Accounts against the files they own and the groups they join; a
//! service user is not a person.

use super::accepts;
use crate::common::refusals::{expect_contradiction, expect_contradiction_on, expect_invalid};

#[test]
fn a_file_owned_by_an_account_the_image_does_not_create_is_refused() {
    let c = expect_contradiction(concat!(
        "files:\n",
        "  - from: ./app.conf\n",
        "    to: /etc/app.conf\n",
        "    owner: appuser\n",
    ));
    assert_eq!(c.primary.field, "files.owner");
    assert!(
        c.remedy.contains("under `users`") && !c.remedy.contains("numeric id"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_file_owned_by_a_declared_account_or_by_root_is_accepted() {
    accepts(concat!(
        "users:\n",
        "  - name: appuser\n",
        "    service: false\n",
        "    groups: [audio]\n",
        "files:\n",
        "  - from: ./a\n",
        "    to: /etc/a\n",
        "    owner: appuser\n",
        "    group: appuser\n",
        "  - from: ./b\n",
        "    to: /etc/b\n",
        "    owner: root\n",
    ));
}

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

#[test]
fn a_file_may_belong_to_an_account_debian_makes() {
    // base-passwd's, on every image, and one a package creates when it is
    // installed (Q-090): whether that package is, the build finds out.
    accepts(concat!(
        "files:\n",
        "  - from: ./a\n",
        "    to: /etc/a\n",
        "    owner: www-data\n",
        "    group: www-data\n",
        "  - from: ./b\n",
        "    to: /etc/b\n",
        "    owner: postgres\n",
        "    group: ssl-cert\n",
    ));
}

#[test]
fn a_misspelt_account_is_refused_with_the_one_that_was_meant() {
    let c = expect_contradiction(concat!(
        "files:\n",
        "  - from: ./a\n",
        "    to: /etc/a\n",
        "    owner: postgress\n",
    ));
    assert!(
        c.remedy.contains("`postgres` is a user Debian has"),
        "{}",
        c.remedy
    );
    let c = expect_contradiction(concat!(
        "files:\n",
        "  - from: ./a\n",
        "    to: /etc/a\n",
        "    group: www-dat\n",
    ));
    assert_eq!(c.primary.field, "files.group");
    assert!(c.remedy.contains("`www-data`"), "{}", c.remedy);
}

#[test]
fn a_person_joins_only_groups_the_image_has() {
    accepts(concat!(
        "users:\n",
        "  - name: nick\n",
        "    service: false\n",
        "    groups: [sudo, audio, docker, anna]\n",
        "  - name: anna\n",
        "    service: false\n",
    ));
    let invalid = expect_invalid(concat!(
        "users:\n",
        "  - name: nick\n",
        "    service: false\n",
        "    groups: [sudo, audoi]\n",
    ));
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
        let invalid = expect_invalid(&format!("users:\n  - name: {name}\n    service: false\n"));
        assert_eq!(invalid.field, "users.name");
        assert!(invalid.remedy.contains(said), "{}", invalid.remedy);
    }
    // An account a package makes is not one every image has: not refused
    // as one.
    accepts("users:\n  - name: postgres\n    service: false\n");
}

#[test]
fn an_account_is_not_named_like_one_atomos_makes_for_itself() {
    // Every account of atomos's own (§12b) -- the restore's, the feeds',
    // the ingress program's, the time service's among them -- and a
    // member of a family, whichever kind the declared one is; and any name
    // that begins as a family's, a member's number after it or not, as the
    // text says.
    let names = atomos_config::accounts::ATOMOS
        .iter()
        .map(|own| own.name)
        .chain([
            "atomos-receive-2",
            "atomos-receive-0",
            "atomos-receive-01",
            "atomos-receive-x",
        ]);
    for name in names {
        for service in ["false", "true"] {
            let invalid = expect_invalid(&format!(
                "users:\n  - name: {name}\n    service: {service}\n"
            ));
            assert_eq!(invalid.field, "users.name");
            assert!(
                invalid.remedy.contains(&format!(
                    "atomos keeps the name \"{name}\" for a service account"
                )),
                "{}",
                invalid.remedy
            );
            assert!(
                invalid.expected.starts_with(
                    "a name none of atomos-backup, atomos-snapshot, atomos-thin, \
                     atomos-restore, atomos-receive, atomos-quorum, atomos-networks, atomos-kiosk-screen, \
                     atomos-feeds, atomos-feeds-sets, atomos-ingress, atomos-node, atomos-time, \
                     atomos-time-steer, atomos-time-serve, atomos-wpa-supplicant, atomos-bluetoothd, atomos-realtime, \
                     atomos-search-feed, atomos-drawing, atomos-greeter, atomos-scand, atomos-signer is, nor one \
                     beginning with atomos-receive-"
                ),
                "{}",
                invalid.expected
            );
        }
    }
}

#[test]
fn a_service_user_with_a_shell_is_refused() {
    // The marker decides six things (§12b), and a shell contradicts one of them
    // outright. Refused rather than ignored, because a field that silently does
    // nothing is a field somebody trusts.
    let error = expect_contradiction(concat!(
        "users:\n",
        "  - name: backups\n",
        "    service: true\n",
        "    shell: /bin/bash\n",
    ));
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
    let blocks = concat!(
        "domain: home.arpa\n",
        "networks:\n",
        "  - name: private\n",
        "    range: 192.168.10.0/24\n",
        "    vlan: 30\n",
        "  - name: wan\n",
        "    internet: exposed\n",
    );
    let error = expect_contradiction_on(
        blocks,
        concat!(
            "vault:\n",
            "  unlock: passphrase\n",
            "networks:\n",
            "  - network: private\n",
            "    role: provider\n",
            "  - network: wan\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "users:\n",
            "  - name: backups\n",
            "    service: true\n",
            "ssh:\n",
            "  reachable_from: [private]\n",
            "  users:\n",
            "    - user: backups\n",
            "      keys: [generate]\n",
        ),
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
    assert!(c.problem.contains("back to its own"), "{}", c.problem);
    // Every account on the circle is named, each where it joins the next.
    assert!(
        c.problem
            .ends_with("app joins the group web, web joins the group app"),
        "{}",
        c.problem
    );
    assert_eq!(c.primary.note, "app joins web's group");
    let related: Vec<&str> = c
        .related
        .iter()
        .map(|anchor| anchor.note.as_str())
        .collect();
    assert_eq!(related, ["web joins app's group"]);
    accepts(&source.replace("    groups: [app]\n", ""));
    // Two ways to one group is no circle.
    accepts(
        "users:\n  - name: app\n    service: true\n    groups: [web, cache]\n  \
         - name: web\n    service: true\n    groups: [base]\n  - name: cache\n    service: \
         true\n    groups: [base]\n  - name: base\n    service: true\n",
    );
}
