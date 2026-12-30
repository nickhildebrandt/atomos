// SPDX-License-Identifier: Apache-2.0

//! The typed form's one rendering, what it refuses to say, and the words a
//! value says, read back by the reader.

use super::{
    Line, Part, Unit, Unsaid, Unsayable, command_line, listed, literal, quoted, unsayable,
};
use crate::command::word;
use crate::{LONGEST_LINE, UnitFile};

#[test]
fn a_unit_is_written_in_one_fixed_shape() {
    let mut first = Part::new("Unit");
    first
        .directive("Description", "a  b")
        .comment("why")
        .comment("")
        .blank()
        .directive("After", "");
    let mut second = Part::new("Service");
    second.directive("ExecStart", "/bin/a");
    let mut unit = Unit::new();
    unit.opening("written by atomos").push(first).push(second);
    assert_eq!(
        unit.text(),
        Ok(
            "# written by atomos\n[Unit]\nDescription=a  b\n# why\n#\n\nAfter=\n\n\
            [Service]\nExecStart=/bin/a\n"
                .to_owned()
        )
    );
    assert_eq!(
        unit.sections().iter().map(Part::name).collect::<Vec<_>>(),
        ["Unit", "Service"]
    );
    assert_eq!(
        unit.sections().first().map(Part::lines),
        Some(
            &[
                Line::Directive {
                    name: "Description".to_owned(),
                    value: "a  b".to_owned(),
                },
                Line::Comment("why".to_owned()),
                Line::Comment(String::new()),
                Line::Blank,
                Line::Directive {
                    name: "After".to_owned(),
                    value: String::new(),
                },
            ][..]
        )
    );
    assert_eq!(Unit::new().text(), Ok(String::new()));
    // Each line's own text is the unit's, without its line's end; a line
    // given whole is kept as it is.
    let first = unit.sections().first().expect("its first section").clone();
    let mut given = Part::new("Unit");
    for line in first.lines() {
        given.line(line.clone());
    }
    assert_eq!(given, first);
    assert_eq!(
        first.lines().iter().map(Line::text).collect::<Vec<_>>(),
        ["Description=a  b", "# why", "#", "", "After="]
    );
    assert_eq!(
        Line::directive("A", "b"),
        Line::Directive {
            name: "A".to_owned(),
            value: "b".to_owned(),
        }
    );
}

#[test]
fn what_its_text_cannot_carry_is_refused() {
    // Technique: one case per class of what systemd would read otherwise:
    // a line's end, a blank it strips, a backslash that continues, a name
    // read as a header, a comment or after a byte order mark, a header's
    // character systemd refuses, a line of `LONG_LINE_MAX`.
    let refused = |part: Part| {
        let mut unit = Unit::new();
        unit.push(part);
        unit.text().map_err(|unsayable| unsayable.what)
    };
    let with = |name: &str, value: &str| {
        let mut part = Part::new("S");
        part.directive(name, value);
        let said = refused(part);
        // The one check of a directive, asked alone, answers as the text
        // does.
        assert_eq!(
            unsayable(name, value),
            said.clone().err(),
            "{name:?}={value:?}"
        );
        said
    };
    for name in [
        "",
        "a=b",
        "a\nb",
        " a",
        "a\t",
        "[a",
        "#a",
        ";a",
        "\u{feff}a",
    ] {
        assert_eq!(
            with(name, "v"),
            Err(Unsaid::Name(name.to_owned())),
            "{name:?}"
        );
    }
    for value in ["a\nb", "a\rb", "a\0b", " a", "a ", "a\\", "a\\\\\\"] {
        assert_eq!(
            with("K", value),
            Err(Unsaid::Value {
                name: "K".to_owned(),
                value: value.to_owned(),
            }),
            "{value:?}"
        );
    }
    assert_eq!(with("K", "a\\\\"), Ok("[S]\nK=a\\\\\n".to_owned()));
    // A line of `LONG_LINE_MAX` is refused by systemd; one byte less is
    // read.
    let long = "a".repeat(LONGEST_LINE - 2);
    assert_eq!(
        with("K", &long),
        Err(Unsaid::Value {
            name: "K".to_owned(),
            value: long.clone(),
        })
    );
    assert!(with("K", &long[1..]).is_ok());
    for name in [
        "a]", "a\n", " a", "a\"b", "a'b", "a\\b", "a\tb", "a\x7fb", &long,
    ] {
        assert_eq!(
            refused(Part::new(name)),
            Err(Unsaid::Section(name.to_owned()))
        );
    }
    let mut commented = Part::new("S");
    commented.comment("a\nb");
    assert_eq!(refused(commented), Err(Unsaid::Comment("a\nb".to_owned())));
    let mut commented = Part::new("S");
    commented.comment(long.clone());
    assert_eq!(refused(commented), Err(Unsaid::Comment(long.clone())));
    let mut opening = Unit::new();
    opening.opening("a\rb");
    assert_eq!(
        opening.text(),
        Err(Unsayable {
            section: String::new(),
            what: Unsaid::Comment("a\rb".to_owned()),
        })
    );
    assert_eq!(
        with("K", "a\n").map_err(|what| {
            Unsayable {
                section: "S".to_owned(),
                what,
            }
            .to_string()
        }),
        Err("in [S], the value \"a\\n\" of K is no value systemd reads as it is".to_owned())
    );
}

#[test]
fn every_word_a_value_says_is_read_back_as_it_was() {
    // Oracle: the reader of a command line's words (systemd's
    // `extract_first_word`), over the classes a word may hold.
    let argv: Vec<String> = [
        "/bin/a", "", "a b", "\"", "'", "\\", "%i", "$HOME", "\n\t\x7f", "\u{85}", "\u{e9}",
    ]
    .iter()
    .map(|word| (*word).to_owned())
    .collect();
    let line = command_line(&argv);
    let mut rest = line.as_str();
    let mut read = Vec::new();
    while let Some(next) = word(&mut rest).expect("decoded") {
        read.push(next);
    }
    // What systemd resolves after reading the words -- `%%` a `%`, `$$` a
    // `$` -- is still doubled here.
    let resolved: Vec<String> = read
        .iter()
        .map(|word| word.replace("%%", "%").replace("$$", "$"))
        .collect();
    assert_eq!(resolved, argv);
    // A `;` alone would part two commands: it is said `\;`, which
    // systemd.service(5) takes for a literal `;`. The words' reader here
    // leaves `\;` undecoded (`Unread`); no command atomos reads holds one.
    assert_eq!(command_line(&[";".to_owned()]), "\\;");
    assert_eq!(command_line(&argv[..1]), "/bin/a");
    assert_eq!(quoted("a$b", false), "a$b");
    assert_eq!(quoted("a$b", true), "a$$b");
    assert_eq!(
        listed(&["/a".to_owned(), "/b c:d".to_owned(), "/e%".to_owned()]),
        "/a \"/b c\\:d\" /e%%"
    );
    assert_eq!(literal("100%"), "100%%");
}

#[test]
fn a_written_unit_is_read_back_to_its_assignments() {
    let mut service = Part::new("Service");
    service
        .directive(
            "ExecStart",
            command_line(&["/bin/a".to_owned(), "b c".to_owned()]),
        )
        .comment("a comment \\\\")
        .directive("Environment", quoted("A=x y", false));
    let mut unit = Unit::new();
    unit.push(service);
    let text = unit.text().expect("sayable");
    let read = UnitFile::read(&text).expect("read back");
    assert_eq!(read.last("Service", "ExecStart"), Some("/bin/a \"b c\""));
    assert_eq!(read.last("Service", "Environment"), Some("\"A=x y\""));
}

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

/// The words of a unit's command line `line`, or why systemd does not
/// read it as written.
fn unit_words(line: &str) -> Result<Vec<String>, crate::command::Unread> {
    let mut rest = line;
    let mut words = Vec::new();
    while let Some(next) = word(&mut rest)? {
        words.push(next);
    }
    Ok(words)
}

/// Verifies: REQ-RESOURCE-53, REQ-RESOURCE-54. Technique: metamorphic.
/// Oracle: relation -- what the writer quotes, the reader reads back as
/// the word it was: a blank, both quotes, a backslash, a control character
/// and one beyond ASCII among them.
#[test]
fn a_word_the_writer_quotes_is_read_back_as_it_was() {
    for said_word in [
        "plain",
        "",
        "a b",
        "it's \"so\"",
        "back\\slash",
        "tab\there",
        "\u{85}next",
        "LD_PRELOAD=/srv/x.so",
    ] {
        let said = quoted(said_word, false);
        let mut rest = said.as_str();
        assert_eq!(word(&mut rest), Ok(Some(said_word.to_owned())), "{said}");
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
