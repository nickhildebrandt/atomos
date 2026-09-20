// SPDX-License-Identifier: Apache-2.0

//! The expectations a configuration implies.
//!
//! Derivation is a pure function of the parsed model, so all of this runs in
//! microseconds and belongs in the ordinary test run rather than behind a VM.

use std::collections::BTreeSet;

use atomos_config::expectations::{Check, Level, derive};
use atomos_config::parse;
use indoc::indoc;

fn config(source: &str) -> atomos_config::Config {
    parse("test.yaml", source).expect("fixture must parse")
}

#[test]
fn a_minimal_file_still_makes_claims() {
    // Defaults are claims too. A file that declares no timezone still promises
    // the system is on UTC, and that promise is checkable.
    let expectations = derive(&config("schema: 2\nname: minimal\n"));
    let ids: BTreeSet<&str> = expectations.iter().map(|e| e.id.as_str()).collect();
    for expected in [
        "system:hostname/file",
        "system:hostname/live",
        "system:timezone/link",
        "system:timezone/live",
        "system:keyboard/file",
        "system:locale/file",
        "identity:image_id",
    ] {
        assert!(ids.contains(expected), "missing {expected} from {ids:?}");
    }
}

#[test]
fn the_hostname_defaults_to_the_build_name() {
    let expectations = derive(&config("schema: 2\nname: minimal\n"));
    let hostname = expectations
        .iter()
        .find(|e| e.id == "system:hostname/file")
        .expect("hostname claim");
    assert_eq!(
        hostname.check,
        Check::FileEquals {
            path: "/etc/hostname".to_owned(),
            content: "minimal".to_owned()
        }
    );
    assert_eq!(
        hostname.origin.line, None,
        "a default was not written on any line"
    );
}

#[test]
fn a_declared_value_carries_the_line_it_was_written_on() {
    let source = indoc! {"
        schema: 2
        name: gw
        system:
          hostname: gw01
    "};
    let expectations = derive(&config(source));
    let hostname = expectations
        .iter()
        .find(|e| e.id == "system:hostname/live")
        .expect("hostname claim");
    assert_eq!(
        hostname.origin.line,
        Some(4),
        "a failure must be able to point at the declaration"
    );
    assert_eq!(hostname.origin.field, "system.hostname");
}

#[test]
fn every_setting_is_proven_against_the_running_system_not_only_the_file() {
    // Level 1 is never proof on its own (§7). Each setting must have a claim
    // that asks the system, not only one that reads back a file.
    let expectations = derive(&config("schema: 2\nname: minimal\n"));
    for area in ["hostname", "timezone", "keyboard", "locale"] {
        let has_live = expectations
            .iter()
            .any(|e| e.id.starts_with(&format!("system:{area}")) && e.level >= Level::Three);
        assert!(has_live, "{area} is only checked at level 1");
    }
}

#[test]
fn negative_claims_are_derived_too() {
    let expectations = derive(&config("schema: 2\nname: minimal\n"));
    let negatives = expectations
        .iter()
        .filter(|e| matches!(e.check, Check::CommandOutputExcludes { .. }))
        .count();
    assert!(
        negatives > 0,
        "nothing is checked from the side that should fail"
    );
}

#[test]
fn derivation_is_deterministic() {
    // §13: the same configuration yields a byte-identical expectation set. Two
    // separate parses, because a stray pointer or hash order would show here.
    let source = indoc! {"
        schema: 2
        name: gw
        description: a gateway
        system:
          hostname: gw01
          timezone: Europe/Berlin
          keyboard: de
          locale: de_DE.UTF-8
    "};
    let first = derive(&config(source));
    let second = derive(&config(source));
    assert_eq!(first, second);
    assert_eq!(
        format!("{first:?}"),
        format!("{second:?}"),
        "the rendered form must match too, since it is what gets embedded"
    );
}

#[test]
fn identifiers_are_unique() {
    // Two claims sharing an identifier means one of them cannot be reported or
    // skipped by name.
    let source = indoc! {"
        schema: 2
        name: gw
        description: a gateway
        system:
          hostname: gw01
          timezone: Europe/Berlin
          keyboard: de
          locale: de_DE.UTF-8
    "};
    let expectations = derive(&config(source));
    let unique: BTreeSet<&str> = expectations.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(unique.len(), expectations.len(), "duplicate expectation id");
}

#[test]
fn a_description_is_claimed_when_present_and_not_when_absent() {
    let with = derive(&config("schema: 2\nname: gw\ndescription: a gateway\n"));
    assert!(with.iter().any(|e| e.id == "identity:pretty_name"));

    let without = derive(&config("schema: 2\nname: gw\n"));
    assert!(!without.iter().any(|e| e.id == "identity:pretty_name"));
}

#[test]
fn an_expectation_renders_for_a_person_to_read() {
    // A failure report shows the expectation itself, so its rendered form is
    // part of the §6 contract rather than a debugging convenience.
    let expectations = derive(&config("schema: 2\nname: gw\n"));
    let rendered = expectations
        .iter()
        .find(|e| e.id == "system:hostname/live")
        .expect("hostname claim")
        .to_string();
    assert!(rendered.contains("system:hostname/live"), "{rendered}");
    assert!(
        rendered.contains("Three"),
        "the level must be visible: {rendered}"
    );
    assert!(
        rendered.contains("system.hostname"),
        "the origin must be visible: {rendered}"
    );
}

#[test]
fn every_declared_package_is_claimed_installed() {
    let source = indoc! {"
        schema: 2
        name: gw
        packages:
          - vim
          - tcpdump
    "};
    let expectations = derive(&config(source));
    for package in ["vim", "tcpdump"] {
        assert!(
            expectations
                .iter()
                .any(|e| e.id == format!("packages:installed/{package}")),
            "no claim for {package}"
        );
    }
}

#[test]
fn declaring_packages_claims_none_was_left_half_installed() {
    // The negative half. A package left unpacked but unconfigured reports
    // success from apt and breaks at first boot.
    let source = "schema: 2\nname: gw\npackages:\n  - vim\n";
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|e| e.id == "packages:none_half_installed")
        .expect("the half-installed claim");
    assert!(matches!(claim.check, Check::CommandOutputExcludes { .. }));
}

#[test]
fn a_file_with_no_packages_makes_no_package_claims() {
    let expectations = derive(&config("schema: 2\nname: gw\n"));
    assert!(
        !expectations.iter().any(|e| e.id.starts_with("packages:")),
        "claims must follow from declarations, not exist regardless"
    );
}

#[test]
fn an_account_is_claimed_to_have_no_usable_password() {
    // Section 20: key pairs only. The claim that matters is the negative one.
    let source = "schema: 2\nname: gw\nusers:\n  - name: nick\n";
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|e| e.id == "users:no_password/nick")
        .expect("the no-password claim");
    assert!(matches!(claim.check, Check::CommandOutputExcludes { .. }));
    assert!(claim.level >= Level::Three, "asking the file is not enough");
}

#[test]
fn a_declared_key_is_claimed_present_by_its_body_not_its_comment() {
    let source = indoc! {"
        schema: 2
        name: gw
        users:
          - name: nick
            ssh_keys:
              - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
    "};
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|e| e.id == "users:ssh_key/nick/0")
        .expect("the key claim");
    let Check::FileContains { path, needle } = &claim.check else {
        panic!("expected a file check");
    };
    assert_eq!(path, "/home/nick/.ssh/authorized_keys");
    assert_eq!(needle, "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse");
    assert!(!needle.contains("workstation"), "the comment is free text");
}

#[test]
fn group_membership_is_proven_against_the_running_system() {
    let source = "schema: 2\nname: gw\nusers:\n  - name: nick\n    groups: [sudo]\n";
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|e| e.id == "users:group/nick/sudo")
        .expect("the group claim");
    assert!(
        claim.level >= Level::Three,
        "reading /etc/group is not proof"
    );
}

#[test]
fn a_declared_shell_is_claimed_against_the_line_it_was_written_on() {
    let source = indoc! {"
        schema: 2
        name: gw
        users:
          - name: svc
            shell: /usr/sbin/nologin
    "};
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|e| e.id == "users:shell/svc")
        .expect("the shell claim");
    assert_eq!(claim.origin.field, "users.shell");
    assert_eq!(claim.origin.line, Some(5));
}
