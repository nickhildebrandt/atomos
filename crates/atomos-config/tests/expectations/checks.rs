// SPDX-License-Identifier: Apache-2.0

//! The words a claim looks for: whole answers, files and programs.

use atomos_config::expectations::Check;

use super::common::claims::claims_on;
use super::{argv, check_of};

#[test]
fn a_claim_looks_for_the_whole_answer_and_not_a_word_inside_another() {
    // The needle is the claim. "active" is inside "inactive", "Data, " is in
    // every profile, and "default" is in every default route: each would
    // pass on a machine where the claim is false. So each is pinned whole.
    let expectations = claims_on(
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: private\n",
            "    vlan: 70\n",
            "    range: 192.168.10.0/24\n",
            "  - name: external\n",
            "    internet: exposed\n",
        ),
        concat!(
            "vault:\n",
            "  unlock: passphrase\n",
            "target: installation\n",
            "networks:\n",
            "  - network: private\n",
            "    role: provider\n",
            "  - network: external\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
    );
    let running = |unit: &str| Check::CommandOutputContains {
        argv: argv(&["systemctl", "show", "--property=ActiveState", unit]),
        needle: "ActiveState=active".to_owned(),
    };
    assert_eq!(
        check_of(&expectations, "networks:backend"),
        running("NetworkManager.service")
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
    // The route the kernel would take, not a list of routes: a default route
    // through "external_lte" names "external" as well, and a second default
    // route of higher metric is listed but never taken.
    assert_eq!(
        check_of(&expectations, "networks:way_out/external"),
        Check::CommandOutputContains {
            argv: argv(&["ip", "route", "get", "192.0.2.1"]),
            needle: " dev external ".to_owned(),
        }
    );
    // A mirror's line in a pool's layout whole, not a device's name with
    // `mirror-` inside it: the storage claims' own test asks it.
}

#[test]
fn a_claim_about_a_file_names_the_file_and_one_about_a_program_does_not() {
    // What decides whether a copy that replaces a file is a second answer in
    // it (Q-099): only the claims about a file's contents or shape name one.
    use atomos_config::expectations::{Check, PathKind};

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
                argv: vec!["/usr/bin/true".to_owned()],
            },
            None,
        ),
    ] {
        assert_eq!(check.file(), file, "{check:?}");
    }
}
