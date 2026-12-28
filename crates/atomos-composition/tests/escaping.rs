// SPDX-License-Identifier: Apache-2.0

//! The one escaping of every writer of units (`atomos_composition::escaping`):
//! each function against what systemd does to the directive it writes for
//! (systemd.service(5), "Command lines"; systemd.unit(5), "Specifiers";
//! systemd.syntax(7); systemd.exec(5)).

use atomos_composition::escaping::{command_line, listed, literal, quoted};

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// A command line's words: a plain word as it is, a lone `;` -- which
/// systemd reads as the start of the next command -- escaped, a word with a
/// blank or none at all quoted, a quote and a backslash escaped, `%` and
/// `$` doubled, an ASCII control character and one beyond ASCII named by
/// the escape systemd resolves back into it.
#[test]
fn a_command_s_words_are_read_back_as_they_are() {
    let words = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(command_line(&words(&["/usr/bin/a", "-x"])), "/usr/bin/a -x");
    assert_eq!(command_line(&words(&["/usr/bin/a", ";"])), "/usr/bin/a \\;");
    assert_eq!(
        command_line(&words(&["/usr/bin/a", "b c", ""])),
        "/usr/bin/a \"b c\" \"\""
    );
    assert_eq!(command_line(&words(&["a\"b'c\\d"])), "a\\\"b\\'c\\\\d");
    assert_eq!(command_line(&words(&["50%$HOME"])), "50%%$$HOME");
    assert_eq!(command_line(&words(&["a\tb\u{85}"])), "a\\x09b\\u0085");
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// An assignment's word, where systemd expands no variable: `$` as it is,
/// `%` doubled; and the same word in a command line, `$` doubled.
#[test]
fn an_assignment_doubles_a_dollar_only_where_systemd_expands_it() {
    assert_eq!(quoted("A=$x 5%", false), "\"A=$x 5%%\"");
    assert_eq!(quoted("A=$x", true), "A=$$x");
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// Paths as `ReadWritePaths=` reads them: one beside another, a quote, a
/// backslash and a colon escaped and the path quoted, a blank quoted, `%`
/// doubled.
#[test]
fn paths_are_listed_as_systemd_reads_each() {
    let paths = |paths: &[&str]| {
        paths
            .iter()
            .map(|path| (*path).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(&paths(&["/srv/a", "/srv/b"])), "/srv/a /srv/b");
    assert_eq!(
        listed(&paths(&["/srv/a:b", "/srv/c d", "/srv/'e\""])),
        "\"/srv/a\\:b\" \"/srv/c d\" \"/srv/\\'e\\\"\""
    );
    assert_eq!(listed(&paths(&["/srv/50%"])), "/srv/50%%");
    assert_eq!(listed(&paths(&["/srv/a\\b"])), "\"/srv/a\\\\b\"");
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// A value said as it is: every `%` doubled anywhere -- `%n` is the unit's
/// name when systemd loads it --, every `$` doubled in a command line alone,
/// and nothing else changed, its quotes and prefixes its own.
#[test]
fn a_value_said_as_it_is_doubles_what_systemd_would_replace() {
    assert_eq!(literal("/srv/50%n", false), "/srv/50%%n");
    assert_eq!(literal("100% $HOME", false), "100%% $HOME");
    assert_eq!(
        literal("-/usr/bin/a \"$x\" 5%", true),
        "-/usr/bin/a \"$$x\" 5%%"
    );
    assert_eq!(literal("plain", true), "plain");
}
