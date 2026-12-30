// SPDX-License-Identifier: Apache-2.0

//! The reader against systemd.syntax(7)'s example and the lines systemd
//! 257 was measured reading (`systemd --test`, 2026-12-28): each class of a
//! line's end, a comment's and a continuation's place, a header, and each
//! line systemd passes over or refuses, with its place.

use atomos_text_location::Location;

use super::{
    Assignment, LONGEST_LINE, PassedOver, Passing, Refusal, Refused, SPECIFIERS, Statement,
    UnitFile, statements, unknown_specifier,
};

/// The assignments of the sections named `section` of `text`, each its key
/// and its value.
fn pairs(text: &str, section: &str) -> Vec<(String, String)> {
    UnitFile::read(text)
        .expect("systemd loads it")
        .assigned(section)
        .map(|assignment| (assignment.key.clone(), assignment.value.clone()))
        .collect()
}

/// `(key, value)` pairs of `written`, owned.
fn owned(written: &[(&str, &str)]) -> Vec<(String, String)> {
    written
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn the_manual_s_example_is_read_as_the_manual_says() {
    // Oracle: systemd.syntax(7)'s example, verbatim; its last section's
    // value is the one the manual's text describes and systemd 257 printed
    // (`Description: value 3        value 3 continued`).
    let text = "[Section A]\nKeyOne=value 1\nKeyTwo=value 2\n\n# a comment\n\n\
                [Section B]\nSetting=\"something\" \"some thing\" \"\u{2026}\"\n\
                KeyTwo=value 2 \\\n       value 2 continued\n\n\
                [Section C]\nKeyThree=value 3\\\n# this line is ignored\n\
                ; this line is ignored too\n       value 3 continued\n";
    let read = UnitFile::read(text).expect("systemd loads it");
    let names: Vec<&str> = read
        .sections()
        .iter()
        .map(|section| section.name.as_str())
        .collect();
    assert_eq!(names, ["Section A", "Section B", "Section C"]);
    assert_eq!(
        pairs(text, "Section A"),
        owned(&[("KeyOne", "value 1"), ("KeyTwo", "value 2")])
    );
    assert_eq!(
        pairs(text, "Section B"),
        owned(&[
            ("Setting", "\"something\" \"some thing\" \"\u{2026}\""),
            ("KeyTwo", "value 2         value 2 continued"),
        ])
    );
    assert_eq!(
        pairs(text, "Section C"),
        owned(&[("KeyThree", "value 3        value 3 continued")])
    );
    assert_eq!(read.passed_over(), []);
}

#[test]
fn a_continuation_and_a_comment_are_joined_where_systemd_joins_them() {
    // Technique: equivalence partitioning of where a comment and a
    // backslash stand, each class one of the lines measured; oracle:
    // systemd 257's `systemd --test` (the module's documentation).
    for (text, description) in [
        // A comment ending in a backslash continues nothing (t04, t15).
        ("[Unit]\n# x \\\nDescription=after\n", "after"),
        ("[Unit]\n  ; x \\\nDescription=after\n", "after"),
        // A blank after the backslash ends the line there (t02).
        ("[Unit]\nDescription=a \\  \nDocumentation=b\n", "a \\"),
        // An even run of backslashes is no continuation (t03).
        (
            "[Unit]\nDescription=a\\\\\\\\\nDocumentation=c\n",
            "a\\\\\\\\",
        ),
        // An odd run is, its last backslash a blank (t20).
        ("[Unit]\nDescription=a\\\\\\\n b\n", "a\\\\  b"),
        // A continuation into an empty line ends there (t12).
        ("[Unit]\nDescription=a\\\n\nDocumentation=d\n", "a"),
        // A continued line swallows a header (t11, t19).
        ("[Unit]\nDescription=a \\\n[Service]\n", "a  [Service]"),
        // An indented comment inside a continuation is dropped (t18).
        ("[Unit]\nDescription=a\\\n  # not read\nb\n", "a b"),
        // A backslash alone on a line continues again (t23).
        ("[Unit]\nDescription=a\\\n\\\nb\n", "a  b"),
        // A continuation the file ends in is read (t08).
        ("[Unit]  \nDescription=t08 \\", "t08"),
        // Blanks about the key and the value go, within the value stay
        // (t16, t22).
        ("[Unit]\nDescription = spaced   key  \n", "spaced   key"),
        ("[Unit]\nDescription\t=\ttabbed\t\n", "tabbed"),
    ] {
        assert_eq!(
            UnitFile::read(text)
                .expect("systemd loads it")
                .last("Unit", "Description"),
            Some(description),
            "{text:?}"
        );
    }
}

#[test]
fn a_line_ends_where_systemd_s_read_line_ends_it() {
    // Technique: boundary values of `read_line_full`'s ends; oracle:
    // systemd's fileio.c, and t09, t10 and t17 measured.
    let ends = |text: &str| -> Vec<String> {
        UnitFile::read(&format!("[S]\n{text}"))
            .expect("systemd loads it")
            .assigned("S")
            .map(|assignment| assignment.key.clone())
            .collect()
    };
    assert_eq!(
        ends("a=\nb=\r\nc=\rd=\0e=\n\nf="),
        ["a", "b", "c", "d", "e", "f"]
    );
    assert_eq!(ends("a=\n\rb="), ["a", "b"]);
    assert_eq!(ends("a=\r\n\0b="), ["a", "b"]);
    assert_eq!(ends("a=\0\nb="), ["a", "b"]);
    // The same ends, which a `tmpfiles.d` file's reader takes by `lines`.
    assert_eq!(
        crate::lines("a\nb\r\nc\rd\0e\n\nf"),
        ["a", "b", "c", "d", "e", "", "f"]
    );
    // A NUL ends a line last, so a line feed after it begins the next.
    assert_eq!(crate::lines("a\n\rb\r\n\0c\0\nd"), ["a", "b", "c", "", "d"]);
    // A byte order mark is no part of the first line (t10).
    assert_eq!(
        pairs("\u{feff}[Unit]\nDescription=bom\n", "Unit"),
        owned(&[("Description", "bom")])
    );
}

#[test]
fn a_header_names_its_section_as_written() {
    // t13, t21: blanks inside the brackets are the name's, and an empty
    // name is a section systemd does not know; a section named twice
    // counts both, in order.
    let read = UnitFile::read("[ Unit ]\nA=1\n[]\nB=2\n[S]\nC=3\n[S]\nC=4\n").expect("loaded");
    let names: Vec<&str> = read
        .sections()
        .iter()
        .map(|section| section.name.as_str())
        .collect();
    assert_eq!(names, [" Unit ", "", "S", "S"]);
    assert_eq!(read.last("S", "C"), Some("4"));
    assert_eq!(read.last("S", "D"), None);
    assert_eq!(read.last("Unit", "A"), None);
    assert_eq!(
        read.sections().get(2).map(|section| section.at),
        Some(Location::new(5, 1, 20))
    );
}

#[test]
fn a_line_systemd_passes_over_is_named_with_its_place() {
    // t06, t07: before any header, `.include` too; no `=`; no key.
    let text = ".include /dev/null\nDescription=outside\n[Unit]\nnoequals\n  =novalue\nA=\n";
    let read = UnitFile::read(text).expect("systemd loads it");
    assert_eq!(
        read.passed_over(),
        [
            PassedOver {
                at: Location::new(1, 1, 0),
                why: Passing::Outside,
            },
            PassedOver {
                at: Location::new(2, 1, 19),
                why: Passing::Outside,
            },
            PassedOver {
                at: Location::new(4, 1, 46),
                why: Passing::Unassigned,
            },
            PassedOver {
                at: Location::new(5, 3, 57),
                why: Passing::Keyless,
            },
        ]
    );
    assert_eq!(
        read.assigned("Unit").collect::<Vec<_>>(),
        [&Assignment {
            key: "A".to_owned(),
            value: String::new(),
            at: Location::new(6, 1, 66),
        }]
    );
    assert_eq!(
        [Passing::Outside, Passing::Unassigned, Passing::Keyless].map(|why| why.to_string()),
        [
            "an assignment outside of any section",
            "a line without `=`",
            "no key before `=`",
        ]
    );
}

#[test]
fn an_assignment_s_place_is_its_key_s_first_character() {
    // A key on a line a continuation began on an empty one: its place is
    // where the key is, on the second line.
    let read = UnitFile::read("[S]\n  \\\n  Key=a\n").expect("loaded");
    assert_eq!(
        read.assigned("S")
            .map(|assignment| assignment.at)
            .collect::<Vec<_>>(),
        [Location::new(3, 3, 10)]
    );
}

#[test]
fn what_systemd_loads_no_unit_for_is_refused_at_its_place() {
    // t05, t14: a header that does not end in `]`; the statements stop
    // there, as systemd's parser does.
    for (text, at, header) in [
        ("[Unit\nDescription=x\n", Location::new(1, 1, 0), "[Unit"),
        (
            "[Unit]\nDescription=x [Service] y\n  [Unit]extra\nDescription=tail\n",
            Location::new(3, 3, 35),
            "[Unit]extra",
        ),
    ] {
        let refused = UnitFile::read(text).expect_err("systemd loads nothing of it");
        assert_eq!(
            refused,
            Refused {
                at,
                why: Refusal::Header {
                    header: header.to_owned(),
                },
            }
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "{}:{}: the section header {header:?} does not end in `]`",
                at.line(),
                at.column()
            )
        );
        assert!(matches!(
            statements(text).last(),
            Some(Statement::Refused(_))
        ));
    }
    // A header whose name holds a character systemd's `string_is_safe`
    // refuses (m2, m3, m8, m9, n1).
    for header in ["[Un\"it]", "[Un\\it]", "[Un\tit]", "[Un'it]", "[Un\x7fit]"] {
        let refused = UnitFile::read(&format!("{header}\nA=1\n")).expect_err("refused");
        assert_eq!(
            refused.why,
            Refusal::Characters {
                header: header.to_owned(),
            }
        );
        assert!(refused.to_string().starts_with("1:1: the section header"));
    }
    // A line of LONG_LINE_MAX, a comment too (len1048576, n5); one byte
    // less is read (len1048575).
    let line = |bytes: usize| format!("A={}", "a".repeat(bytes - 2));
    for text in [
        format!("[S]\n{}\n", line(LONGEST_LINE)),
        format!("[S]\n#{}\n", "a".repeat(LONGEST_LINE - 1)),
    ] {
        let refused = UnitFile::read(&text).expect_err("too long");
        assert_eq!(refused.at, Location::new(2, 1, 4));
        assert_eq!(
            refused.to_string(),
            format!("2:1: a line of {LONGEST_LINE} bytes, past systemd's {LONGEST_LINE}")
        );
    }
    assert!(UnitFile::read(&format!("[S]\n{}\n", line(LONGEST_LINE - 1))).is_ok());
    // A continued line past it, refused where the line is that grows it
    // past (c1048577); one that reaches it is read (c1048576).
    let continued = |bytes: usize| {
        format!(
            "[S]\n{}\\\n{}\n",
            line(LONGEST_LINE / 2 - 1),
            "b".repeat(bytes - LONGEST_LINE / 2)
        )
    };
    let refused = UnitFile::read(&continued(LONGEST_LINE + 1)).expect_err("too long");
    assert_eq!(refused.at, Location::new(3, 1, 5 + LONGEST_LINE / 2));
    assert_eq!(
        refused.why,
        Refusal::Long {
            bytes: LONGEST_LINE + 1
        }
    );
    assert!(UnitFile::read(&continued(LONGEST_LINE)).is_ok());
}

#[test]
fn the_first_byte_order_mark_that_begins_a_line_is_none_of_it() {
    // n2, n3, n4, m4, m5: the first mark that begins a line besides a
    // comment is taken off, wherever that line is; a mark after it is the
    // line's own; a comment behind a mark is no comment.
    let keys = |text: &str| -> Vec<String> {
        UnitFile::read(text)
            .expect("loaded")
            .assigned("Unit")
            .map(|assignment| assignment.key.clone())
            .collect()
    };
    assert_eq!(
        keys("\u{feff}[Unit]\n\u{feff}Description=n2\n"),
        ["\u{feff}Description"]
    );
    assert_eq!(
        keys("[Unit]\n\u{feff}Description=a\n\u{feff}Documentation=b\n"),
        ["Description", "\u{feff}Documentation"]
    );
    let read =
        UnitFile::read("[Unit]\n# a\n\u{feff}# c\n\u{feff}Description=n4\n").expect("loaded");
    assert_eq!(
        read.passed_over(),
        [PassedOver {
            at: Location::new(3, 2, 14),
            why: Passing::Unassigned,
        }]
    );
    assert_eq!(read.last("Unit", "\u{feff}Description"), Some("n4"));
    // Its place is the key's, past the mark.
    assert_eq!(
        UnitFile::read("[Unit]\n\u{feff}A=1\n")
            .expect("loaded")
            .assigned("Unit")
            .map(|assignment| assignment.at)
            .collect::<Vec<_>>(),
        [Location::new(2, 2, 10)]
    );
}

#[test]
fn the_statements_before_a_refusal_stand() {
    // m1: a drop-in keeps what it assigned before a header systemd refuses.
    let read = statements("[Service]\nEnvironment=B=2\n[Broken\nEnvironment=C=3\n");
    assert_eq!(read.len(), 3);
    assert!(matches!(
        read.get(1),
        Some(Statement::Assigned(Assignment { value, .. })) if value == "B=2"
    ));
    assert!(matches!(read.last(), Some(Statement::Refused(_))));
}

#[test]
fn every_line_is_one_statement_in_order() {
    let text = "x\n[S]\nA=1\n";
    assert_eq!(
        statements(text),
        [
            Statement::PassedOver(PassedOver {
                at: Location::new(1, 1, 0),
                why: Passing::Outside,
            }),
            Statement::Header {
                name: "S".to_owned(),
                at: Location::new(2, 1, 2),
            },
            Statement::Assigned(Assignment {
                key: "A".to_owned(),
                value: "1".to_owned(),
                at: Location::new(3, 1, 6),
            }),
        ]
    );
    assert_eq!(UnitFile::read(""), Ok(UnitFile::default()));
}

/// Technique: partition -- a value with no `%`, a percent sign said `%%`,
/// each specifier systemd.unit(5) names for systemd 257, one it names for
/// none, a deprecated one and a `%` at the end. Oracle: systemd.unit(5),
/// "Specifiers": systemd refuses to load a value whose specifier it cannot
/// resolve.
#[test]
fn a_specifier_systemd_does_not_know_is_found() {
    assert_eq!(unknown_specifier("plain"), None);
    assert_eq!(unknown_specifier("100%% sure"), None);
    for specifier in SPECIFIERS.chars() {
        let value = format!("/srv/%{specifier}/x");
        assert_eq!(unknown_specifier(&value), None, "{value}");
    }
    assert_eq!(unknown_specifier("/srv/%z"), Some("%z".to_owned()));
    assert_eq!(unknown_specifier("/srv/%c"), Some("%c".to_owned()));
    assert_eq!(unknown_specifier("50%% %% 5%"), Some("%".to_owned()));
    assert_eq!(unknown_specifier("%%%x"), Some("%x".to_owned()));
}
