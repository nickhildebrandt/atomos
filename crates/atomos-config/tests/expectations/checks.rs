// SPDX-License-Identifier: Apache-2.0

//! The words a claim looks for: whole answers, files and programs.

use atomos_test_world::claim::{Argv, Check};
use indoc::indoc;

use super::check_of;
use super::common::claims::claims_on;

#[test]
fn a_claim_looks_for_the_whole_answer_and_not_a_word_inside_another() {
    // The needle is the claim. "active" is inside "inactive", "Data, " is in
    // every profile, and "default" is in every default route: each would
    // pass on a machine where the claim is false. So each is pinned whole.
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 70
                range: 192.168.10.0/24
              - name: external
                internet: exposed
        "},
        indoc! {"
            vault:
              unlock: passphrase
            target: installation
            networks:
              - network: private
                role: provider
              - network: external
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
        "},
    );
    // A unit's activity as its manager says it, the one check of it.
    assert_eq!(
        check_of(&expectations, "networks:backend"),
        Check::UnitActive {
            unit: "NetworkManager.service".to_owned()
        }
    );
    // And only root drives it: asked as `nobody`, every permission a plain
    // `no` -- something is printed, and nothing that is not.
    let Check::CommandSucceeds { argv: asked } = check_of(&expectations, "networks:root_only")
    else {
        panic!("a command that succeeds");
    };
    assert!(
        asked[2].starts_with("said=$(setpriv --reuid=65534 --regid=65534 --clear-groups"),
        "{asked:?}"
    );
    assert!(asked[2].contains("test -n \"$said\""), "{asked:?}");
    assert!(asked[2].ends_with("grep -qv ':no$'"), "{asked:?}");
    // The route the kernel would take, not a list of routes: the kernel's
    // own lookup, its link named whole -- a default route through
    // "external_lte" is another link -- and a second default route of
    // higher metric listed but never taken.
    assert_eq!(
        check_of(&expectations, "networks:way_out/external"),
        Check::Routed {
            asked: vec![atomos_test_world::claim::RouteAsked {
                destination: std::net::IpAddr::from([192, 0, 2, 1]),
                arriving: None,
                mark: None,
                leaves: "external".to_owned(),
                via: None,
                found: None,
            }],
        }
    );
    // A mirror's line in a pool's layout whole, not a device's name with
    // `mirror-` inside it: the storage claims' own test asks it.
}

#[test]
fn a_claim_about_a_file_names_the_file_and_one_about_a_program_does_not() {
    // What decides whether a copy that replaces a file is a second answer in
    // it (Q-099): only the claims about a file's contents or shape name one.
    use atomos_test_world::claim::{Check, PathKind};

    for (check, file) in [
        (
            Check::FileEquals {
                path: "/etc/a".to_owned(),
                content: "x".to_owned(),
            },
            Some("/etc/a"),
        ),
        (
            Check::FileContains {
                path: "/etc/b".to_owned(),
                needle: "x".to_owned(),
            },
            Some("/etc/b"),
        ),
        (
            Check::PathIs {
                path: "/etc/c".to_owned(),
                kind: PathKind::Anything,
            },
            Some("/etc/c"),
        ),
        (
            Check::SymlinkTargetEndsWith {
                path: "/etc/d".to_owned(),
                suffix: "x".to_owned(),
            },
            Some("/etc/d"),
        ),
        (
            Check::CommandSucceeds {
                argv: Argv::new("/usr/bin/true".to_owned(), vec![]),
            },
            None,
        ),
    ] {
        assert_eq!(check.file(), file, "{check:?}");
    }
}

#[test]
fn a_unit_is_active_by_the_one_check_of_a_running_unit_and_its_negation() {
    // Partition: a unit asked active, and asked not active -- each the
    // one check testd answers by the unit's whole state
    // (`docs/boot/testd.md`, `unit-active` and `unit-inactive`).
    assert_eq!(
        Check::unit_active("wiki.service"),
        Check::UnitActive {
            unit: "wiki.service".to_owned()
        }
    );
    assert_eq!(
        Check::unit_not_active("wiki.service"),
        Check::UnitInactive {
            unit: "wiki.service".to_owned()
        }
    );
}
