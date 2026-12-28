// SPDX-License-Identifier: Apache-2.0

//! The typed form's one rendering, what it refuses to say, and the words a
//! value says, read back by the reader.

use super::{Line, Part, Unit, Unsaid, Unsayable, command_line, listed, literal, quoted};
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
        refused(part)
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
