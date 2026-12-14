// SPDX-License-Identifier: Apache-2.0

//! Files copied against each other, the mount points, and what the image
//! generates.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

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
                  path: /srv
    "});
    assert!(c.problem.contains("covered by a mount"), "{}", c.problem);
    assert_eq!(c.related[0].field, "storage.pools.subvolumes.path");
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
                  path: /srv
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
    let config = atomos_config::read(
        "gw.yaml",
        "name: gw\nfiles:\n  - from: ./sources.list\n    \
         to: /etc/apt/sources.list\n    replaces_atomos: true\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
