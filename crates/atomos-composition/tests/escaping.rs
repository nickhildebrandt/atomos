// SPDX-License-Identifier: Apache-2.0

//! The one escaping of every writer of units (`atomos_composition::escaping`):
//! each function against what systemd does to the directive it writes for
//! (systemd.service(5), "Command lines"; systemd.unit(5), "Specifiers";
//! systemd.syntax(7); systemd.exec(5)).

use atomos_composition::escaping::{Unreadable, command_line, listed, literal, next_word, quoted};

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

/// The words of a unit's command line `line`, or why systemd does not
/// read it as written.
fn unit_words(line: &str) -> Result<Vec<String>, Unreadable> {
    let mut rest = line;
    let mut words = Vec::new();
    while let Some(word) = next_word(&mut rest)? {
        words.push(word);
    }
    Ok(words)
}

/// Verifies: REQ-RESOURCE-54, REQ-IMAGE-7. Technique: equivalence
/// partitioning over systemd.syntax(7)'s escapes, each class and its
/// boundaries. Oracle: specification -- the manual's table, and
/// `cunescape_one`'s limits (no NUL, no byte past 255, a character's code
/// only).
#[test]
fn a_unit_s_word_is_decoded_as_systemd_decodes_it() {
    for (line, decoded) in [
        ("a 'b c' \"d \\\" e\"", &["a", "b c", "d \" e"][..]),
        ("x\"y z\"w", &["xy zw"]),
        ("'a\\tb'", &["a\tb"]),
        ("\\a\\b\\f\\n\\r\\t\\v", &["\x07\x08\x0c\n\r\t\x0b"]),
        ("\\\\ \\\" \\' \\s", &["\\", "\"", "'", " "]),
        ("\\x41\\x7e\\x01", &["A~\x01"]),
        ("\\101\\001\\177", &["A\x01\x7f"]),
        ("\\u00e9\\U0001F600", &["\u{e9}\u{1F600}"]),
        ("/bin/\\u0073h", &["/bin/sh"]),
        ("''", &[""]),
        ("  a\t\tb  ", &["a", "b"]),
    ] {
        assert_eq!(
            unit_words(line),
            Ok(decoded.iter().map(|word| (*word).to_owned()).collect()),
            "{line}"
        );
    }
    for line in [
        "\\q",
        "a\\ b",
        "\\x0",
        "\\x00",
        "\\xg1",
        "\\000",
        "\\400",
        "\\18",
        "\\u0000",
        "\\U00110000",
        "\\U0000D800",
        "\\U0000FFFE",
        "\\U0000FDD0",
        "\\u12",
        "\\",
        "'a",
        "\"a",
    ] {
        assert!(unit_words(line).is_err(), "{line}");
    }
    // `\u` takes any code but 0, as systemd does; bytes that are no
    // text are a word no path of the tree's is.
    assert_eq!(
        unit_words("\\uFFFE\\uFDD0"),
        Ok(vec!["\u{FFFE}\u{FDD0}".to_owned()])
    );
    assert_eq!(unit_words("\\uD800"), Ok(vec!["\u{FFFD}".repeat(3)]));
    assert_eq!(unit_words("a\\xffb"), Ok(vec!["a\u{FFFD}b".to_owned()]));
}

/// Verifies: REQ-RESOURCE-53, REQ-RESOURCE-54. Technique: metamorphic.
/// Oracle: relation -- what the writer quotes, the reader reads back as
/// the word it was: a blank, both quotes, a backslash, a control character
/// and one beyond ASCII among them.
#[test]
fn a_word_the_writer_quotes_is_read_back_as_it_was() {
    for word in [
        "plain",
        "",
        "a b",
        "it's \"so\"",
        "back\\slash",
        "tab\there",
        "\u{85}next",
        "LD_PRELOAD=/srv/x.so",
    ] {
        let said = quoted(word, false);
        let mut rest = said.as_str();
        assert_eq!(next_word(&mut rest), Ok(Some(word.to_owned())), "{said}");
        assert_eq!(rest, "", "{said}");
    }
    assert_eq!(
        unit_words("'a").map_err(|error| error.to_string()),
        Err("a ' it opens is never closed".to_owned())
    );
    assert_eq!(
        unit_words("\\q").map_err(|error| error.to_string()),
        Err("\\q is no escape systemd decodes".to_owned())
    );
}
