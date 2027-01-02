// SPDX-License-Identifier: Apache-2.0

//! The atomos Shell: claimed on every machine, whatever its configuration
//! (D-20261223-0301, roadmap M24.47), and claimed alike on each -- its
//! version line, its language's data read where the build laid it, and its
//! own places, never fish's, to look for functions and completions in.

use atomos_config::expectations::{Breaker, Check, Expectation, Level, Origin, derive};
use atomos_programs::AOSH;

use super::common::claims::{claims, claims_on};
use super::common::configurations;
use super::{COHERENT, HOME};

/// The claims of the Shell, `aosh:`, of `claims`, in their order.
fn shell_s(claims: &[Expectation]) -> Vec<&Expectation> {
    claims
        .iter()
        .filter(|claim| claim.id.starts_with("aosh:"))
        .collect()
}

/// The Shell given `script` as its one command.
fn the_shell_running(script: &str) -> Vec<String> {
    vec![AOSH.path.to_owned(), "-c".to_owned(), script.to_owned()]
}

/// Verifies: M24.47, REQ-SHELL-191, REQ-SHELL-291, REQ-SHELL-295, REQ-SHELL-403.
/// Technique: partition. Oracle: specification.
/// every machine claims its Shell's version line, its
/// language's data read from `/usr/share/aosh` and its own places, each
/// broken by its module's commands (D-20261223-0301; REQ-SHELL-191,
/// REQ-SHELL-291, REQ-SHELL-295, REQ-SHELL-403). The inputs: the machine of
/// no declaration, every claim and breaker whole. What decides: the rows of
/// docs/specification/shell.md, and the table's places of the Shell.
#[test]
fn a_machine_of_no_declaration_claims_its_shell_s_version_language_and_places() {
    let derived = claims("");
    let shell = shell_s(&derived);
    let expected = [
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mount --bind /usr/bin/true /usr/bin/aosh".to_owned(),
                mends: "umount /usr/bin/aosh".to_owned(),
            },
            id: "aosh:version".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("aosh"),
            check: Check::CommandOutputContains {
                argv: vec!["/usr/bin/aosh".to_owned(), "--version".to_owned()],
                needle: format!("aosh {} (", env!("CARGO_PKG_VERSION")),
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /usr/share/aosh /usr/share/aosh-atomos-broken".to_owned(),
                mends: "mv /usr/share/aosh-atomos-broken /usr/share/aosh".to_owned(),
            },
            id: "aosh:language".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("aosh"),
            check: Check::CommandOutputContains {
                argv: the_shell_running("echo $__fish_data_dir; status list-files config.fish"),
                needle: "/usr/share/aosh\nconfig.fish\n".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: "cp /usr/share/aosh/config.fish /run/atomos-broken-aosh-config.fish \
                         && printf 'set -g fish_function_path $fish_function_path \
                         /usr/share/fish/functions\\n' >> /run/atomos-broken-aosh-config.fish \
                         && mount --bind /run/atomos-broken-aosh-config.fish \
                         /usr/share/aosh/config.fish"
                    .to_owned(),
                mends: "umount /usr/share/aosh/config.fish && rm \
                        /run/atomos-broken-aosh-config.fish"
                    .to_owned(),
            },
            id: "aosh:own_places".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("aosh"),
            check: Check::CommandSucceeds {
                argv: the_shell_running(
                    "test \"$__fish_sysconf_dir\" = /etc/aosh -a \"$__fish_data_dir\" = \
                     /usr/share/aosh; and not string match -- '*/fish*' $fish_function_path \
                     $fish_complete_path",
                ),
            },
        },
    ];
    assert_eq!(shell, expected.iter().collect::<Vec<_>>());
    // Each asked of the program, and each place, where the table of
    // programs places it: the one statement the build lays from.
    assert_eq!(AOSH.path, "/usr/bin/aosh");
    assert_eq!(AOSH.share().as_deref(), Some("/usr/share/aosh"));
    assert_eq!(AOSH.configuration().as_deref(), Some("/etc/aosh"));
}

/// Verifies: M24.47. Technique: partition. Oracle: relation.
/// the Shell is claimed alike on every machine, whatever its
/// configuration (D-20261223-0301): the same three claims on a kiosk, a
/// desktop's machine, a router and every configuration there is to derive
/// from. The inputs: equivalence classes of machine against the machine of
/// no declaration. What decides: the claims of the machine of no declaration.
#[test]
fn every_machine_claims_its_shell_alike() {
    let bare = claims("");
    let bare = shell_s(&bare);
    assert_eq!(bare.len(), 3);
    let kiosk = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
                 \"https://example.com/lobby\"\n";
    for (image, derived) in [
        ("a kiosk", claims(kiosk)),
        ("a router", claims_on(HOME, COHERENT)),
    ] {
        assert_eq!(shell_s(&derived), bare, "{image}");
    }
    let configurations = configurations();
    assert_ne!(configurations.len(), 0);
    for (from, config) in configurations {
        assert_eq!(shell_s(&derive(&config)), bare, "{from}");
    }
}
