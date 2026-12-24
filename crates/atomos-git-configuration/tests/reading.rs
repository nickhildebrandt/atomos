// SPDX-License-Identifier: Apache-2.0

//! The reader held to git-config(1)'s grammar, the value's written form to
//! its reading, and a file's text after an addition to what it said: each
//! test names its requirement, its technique and its oracle.

use std::fmt::Write as _;

use atomos_git_configuration::{
    Assignment, Configuration, Error, Kind, MOST_BYTES, appended, quoted, truth,
};
use proptest::prelude::*;

/// What `text` assigns, each as its section, subsection, variable and
/// value.
fn read(text: &str) -> Vec<(String, Option<String>, String, Option<String>)> {
    Configuration::read(text)
        .unwrap_or_else(|error| panic!("{text:?} reads: {}", atomos_error::said(&error)))
        .assignments()
        .iter()
        .map(|assignment| {
            (
                assignment.section.clone(),
                assignment.subsection.clone(),
                assignment.key.clone(),
                assignment.value.clone(),
            )
        })
        .collect()
}

/// One assignment of `section`, `subsection`, `key` and `value`.
fn one(
    section: &str,
    subsection: Option<&str>,
    key: &str,
    value: Option<&str>,
) -> (String, Option<String>, String, Option<String>) {
    (
        section.to_owned(),
        subsection.map(ToOwned::to_owned),
        key.to_owned(),
        value.map(ToOwned::to_owned),
    )
}

/// The refusal of `text`.
fn refused(text: &str) -> Error {
    Configuration::read(text).expect_err(text)
}

/// The value Git takes for `variable` in `text`: its last assignment's,
/// none where nothing assigns it.
fn assigned(text: &str, variable: &str) -> Option<Assignment> {
    Configuration::read(text)
        .expect("reads")
        .last(variable)
        .cloned()
}

/// The value of `assignment`, where there is one.
fn value_of(assignment: Option<Assignment>) -> Option<String> {
    assignment.and_then(|assignment| assignment.value)
}

/// Requirement: a section header is read as Git reads it (git-config(1),
/// "Syntax"). Technique: partition over the header's forms -- plain, in any
/// case, the deprecated dotted subsection, the quoted subsection with its
/// escapes and white space, a base with a dot before a quoted subsection,
/// and a variable on the header's own line. Oracle: git-config(1)'s
/// grammar, and Git's own reading in the oracle test of `tests/git.rs`.
#[test]
fn a_section_header_names_its_section_and_subsection_as_git_reads_them() {
    assert_eq!(
        read("[core]\n\tbare = false\n"),
        [one("core", None, "bare", Some("false"))]
    );
    assert_eq!(
        read("[Core]\n\tBare = x\n"),
        [one("core", None, "bare", Some("x"))]
    );
    assert_eq!(
        read("[Remote.Origin]\nurl = x\n"),
        [one("remote", Some("origin"), "url", Some("x"))]
    );
    assert_eq!(
        read("[Remote \"Origin\"]\nurl = x\n"),
        [one("remote", Some("Origin"), "url", Some("x"))]
    );
    assert_eq!(
        read("[a \t  \"q\\\"b\\\\c\\td ]#;\"]\nk = 1\n"),
        [one("a", Some("q\"b\\ctd ]#;"), "k", Some("1"))]
    );
    assert_eq!(
        read("[a.B \"c\"]\nk = 1\n"),
        [one("a", Some("b.c"), "k", Some("1"))]
    );
    assert_eq!(
        read("[ \"x\"]\nk = 1\n[a \"\"]\nl = 2\n"),
        [
            one("", Some("x"), "k", Some("1")),
            one("a", Some(""), "l", Some("2"))
        ]
    );
    assert_eq!(
        read("[core] bare = true\n[x]k=1[y]\n"),
        [
            one("core", None, "bare", Some("true")),
            one("x", None, "k", Some("1[y]"))
        ]
    );
    assert_eq!(read("[a-1]\n[b][c]\nk\n"), [one("c", None, "k", None)]);
}

/// Requirement: a variable's name and its value are read as Git reads
/// them. Technique: partition over a value's classes -- absent, empty,
/// plain, white space at either end and inside, quoted, quotes inside,
/// every escape, a continued line, a comment of either kind in quotes and
/// out, a carriage return alone and before a line feed, a byte order mark
/// first, a variable before any section, and non-ASCII. Oracle:
/// git-config(1)'s grammar, and Git's own reading in `tests/git.rs`.
#[test]
fn a_value_is_read_as_git_reads_it() {
    for (text, read_as) in [
        ("k\n", None),
        ("k", None),
        ("k \t\n", None),
        ("k =\n", Some("")),
        ("k = \"\"\n", Some("")),
        ("k=v", Some("v")),
        ("k   =   v  \t\n", Some("v")),
        ("k = a b\t c\n", Some("a b\t c")),
        ("k = \"  x  \"  \n", Some("  x  ")),
        ("k = a\"  \"b\n", Some("a  b")),
        ("k = a \" \" \n", Some("a  ")),
        ("k = \\\\\\\"\\n\\t\\b\n", Some("\\\"\n\t\u{8}")),
        ("k = a\\\n  b\n", Some("a  b")),
        ("k = a \\\n\n", Some("a ")),
        ("k = a\\", Some("a")),
        ("k = a\\\r\nb\n", Some("ab")),
        ("k = a # c\n", Some("a")),
        ("k = a ; c\n", Some("a")),
        ("k = \"a # b ; c\"\n", Some("a # b ; c")),
        ("k = a#b\n", Some("a")),
        ("k = a\rb\n", Some("a\rb")),
        ("k = a\r\n", Some("a")),
        ("k = gr\u{fc}n \u{1f511}\n", Some("gr\u{fc}n \u{1f511}")),
    ] {
        assert_eq!(
            read(&format!("[s]\n{text}")),
            [one("s", None, "k", read_as)],
            "{text:?}"
        );
    }
    assert_eq!(
        read("\u{feff}[a]\r\nKey-2 = v\r\n"),
        [one("a", None, "key-2", Some("v"))]
    );
    assert_eq!(read("k = v\n"), [one("", None, "k", Some("v"))]);
    assert_eq!(read(""), []);
    assert_eq!(
        read("# a\n; b\n\n  \t\r\n[a] # c\n# k = 1\nk = 2 ; d\n"),
        [one("a", None, "k", Some("2"))]
    );
}

/// Requirement: every assignment says the line its name begins on.
/// Technique: partition -- the first line, after a continued value, after
/// carriage returns and line feeds. Oracle: the text's lines, counted by
/// hand.
#[test]
fn an_assignment_says_the_line_its_name_begins_on() {
    let configuration = Configuration::read("[a]\nk = 1\\\n2\r\n\n  l\n[b] m = 3").expect("reads");
    let lines: Vec<usize> = configuration
        .assignments()
        .iter()
        .map(|assignment| assignment.line)
        .collect();
    assert_eq!(lines, [2, 5, 6]);
    assert_eq!(
        configuration.assignments()[0],
        Assignment {
            section: "a".to_owned(),
            subsection: None,
            key: "k".to_owned(),
            value: Some("12".to_owned()),
            line: 2,
        }
    );
}

/// Requirement: what Git refuses is refused, at the line Git names
/// ("bad config line N"). Technique: partition over the refusals -- each
/// way a header, a line, a name, a quote and an escape go wrong, at the
/// end of the text and before it -- and boundary at the length's bound.
/// Oracle: Git's `config.c`, its line counted as it counts it, and Git's
/// own refusals in `tests/git.rs`.
#[test]
fn what_git_refuses_is_refused_at_the_line_git_names() {
    for (text, line, kind) in [
        ("[a", 2, Kind::Section),
        ("[a\n", 1, Kind::Section),
        ("[a\nk = 1\n", 1, Kind::Section),
        ("[a b]\n", 1, Kind::Section),
        ("[a \"b]\n", 1, Kind::Section),
        ("[a \"b\\\n\"]\n", 1, Kind::Section),
        ("[a \"b", 1, Kind::Section),
        ("[a \"b\"x]\n", 1, Kind::Section),
        ("[a \"b\"\n", 2, Kind::Section),
        ("[]\n", 1, Kind::Section),
        ("[a!]\n", 1, Kind::Section),
        ("[a]\n1k = v\n", 2, Kind::Line),
        ("[a]\n-k = v\n", 2, Kind::Line),
        ("[a]\n\u{fc} = v\n", 2, Kind::Line),
        ("\u{feff}\u{feff}[a]\n", 1, Kind::Line),
        ("[a]\nk x\n", 2, Kind::Assignment),
        ("[a]\nk.l = v\n", 2, Kind::Assignment),
        ("[a]\nk # c\n", 2, Kind::Assignment),
        ("[a]\nk = \"v\n", 2, Kind::Quote),
        ("[a]\nk = \"v", 2, Kind::Quote),
        ("[a]\nk = \\x\n", 2, Kind::Escape),
        ("[a]\nk = \\\rx\n", 2, Kind::Escape),
        ("[a]\n\nk = v\0\n", 3, Kind::Null),
    ] {
        assert_eq!(refused(text), Error { line, kind }, "{text:?}");
    }
    assert_eq!(
        refused("[a]\nk = \\x\n").to_string(),
        "line 2: an escape other than `\\\\`, `\\\"`, `\\n`, `\\t` and `\\b`"
    );
    // The bound: as long as it may be, read; a byte longer, refused, at
    // the line the bound falls on.
    let longest = format!("#{}", "-".repeat(MOST_BYTES - 1));
    assert_eq!(read(&longest), []);
    assert_eq!(
        refused(&format!("\n\n{}", "#".repeat(MOST_BYTES - 1))),
        Error {
            line: 3,
            kind: Kind::Long
        }
    );
}

/// Requirement: the value Git takes for a variable is its last
/// assignment's, section and name compared without case and a subsection
/// exactly, and a name Git does not look up is no variable. Technique:
/// partition over the variable's forms and over the names Git refuses to
/// look up. Oracle: git-config(1) ("the last value wins") and Git's
/// `git_config_parse_key`.
#[test]
fn the_value_git_takes_is_the_last_one_assigned() {
    let text = "[user]\nsigningKey = a\n[user]\nsigningkey = b\n[user \"X\"]\nk = 1\n\
                [user \"x\"]\nk = 2\n[user.y]\nk = 3\n[a \"\"]\nk = 4\n[b]\nflag\n";
    assert_eq!(
        value_of(assigned(text, "user.signingKey")),
        Some("b".to_owned())
    );
    assert_eq!(
        value_of(assigned(text, "USER.SIGNINGKEY")),
        Some("b".to_owned())
    );
    assert_eq!(value_of(assigned(text, "user.X.k")), Some("1".to_owned()));
    assert_eq!(value_of(assigned(text, "User.x.K")), Some("2".to_owned()));
    assert_eq!(assigned(text, "user.Y.k"), None);
    assert_eq!(value_of(assigned(text, "user.y.k")), Some("3".to_owned()));
    assert_eq!(value_of(assigned(text, "a..k")), Some("4".to_owned()));
    let flag = assigned(text, "b.flag").expect("assigned");
    assert_eq!((flag.key.as_str(), flag.value), ("flag", None));
    for unnamed in [
        "",
        "signingkey",
        ".k",
        "user.",
        "user.1k",
        "us!er.k",
        "user.k!",
        "user.x.",
    ] {
        assert_eq!(
            assigned("k = 1\n[user]\nk = 2\n", unnamed),
            None,
            "{unnamed:?}"
        );
    }
    assert_eq!(assigned(text, "user.email"), None);
}

/// Requirement: a value is taken for a truth value as Git takes it.
/// Technique: partition over Git's words in every case, the variable
/// alone, the empty value, numbers of each base and unit, and what Git
/// refuses. Oracle: Git's `git_parse_maybe_bool`, and Git's own
/// `--type=bool` reading in `tests/git.rs`.
#[test]
fn a_truth_value_is_taken_as_git_takes_it() {
    for (said, taken) in [
        (None, Some(true)),
        (Some(""), Some(false)),
        (Some("true"), Some(true)),
        (Some("TRUE"), Some(true)),
        (Some("Yes"), Some(true)),
        (Some("on"), Some(true)),
        (Some("false"), Some(false)),
        (Some("No"), Some(false)),
        (Some("OFF"), Some(false)),
        (Some("1"), Some(true)),
        (Some("0"), Some(false)),
        (Some("-1"), Some(true)),
        (Some("0x0"), Some(false)),
        (Some("010"), Some(true)),
        (Some("2k"), Some(true)),
        (Some("0g"), Some(false)),
        (Some(" 1"), Some(true)),
        (Some(" yes"), None),
        (Some("maybe"), None),
        (Some("2147483648"), None),
        (Some("1 "), None),
    ] {
        assert_eq!(truth(said), taken, "{said:?}");
    }
}

/// Requirement: a value written by `quoted` reads back as itself, whatever
/// it holds, and nothing holding a NUL is written. Technique: partition
/// over what a value's grammar treats specially -- `#`, `;`, `\`, `"`,
/// white space at either end and inside, a tab, a line feed, a backspace, a
/// carriage return, a backslash at the end, non-ASCII, the empty value.
/// Oracle: git-config(1)'s value grammar: the written value read in a
/// section gives the value back.
#[test]
fn a_quoted_value_reads_back_as_itself() {
    for value in [
        "",
        "/home/a/.ssh/id_atomos",
        "/home/a b/#key;x",
        "  leading and trailing  ",
        "back\\slash\\",
        "quote\"d\"",
        "tab\there",
        "line\nfeed",
        "back\u{8}space",
        "carriage\rreturn\r",
        "\r\n",
        "\\\n",
        "/home/j\u{f6}rg/\u{1f511}",
        "\\n\\t\\b",
        "=[]",
    ] {
        let written = quoted(value).expect("quotable");
        assert!(
            written.starts_with('"') && written.ends_with('"'),
            "{written}"
        );
        assert!(!written.contains('\n'), "{written:?}");
        assert_eq!(
            value_of(assigned(&format!("[s]\n\tk = {written}\n"), "s.k")),
            Some(value.to_owned()),
            "{value:?} as {written:?}"
        );
    }
    assert_eq!(quoted("a b").expect("quotable"), "\"a b\"");
    assert_eq!(
        quoted("\\\"\n\t\u{8}").expect("quotable"),
        "\"\\\\\\\"\\n\\t\\b\""
    );
    let unquotable = quoted("a\0b").expect_err("a NUL");
    assert_eq!(
        unquotable.to_string(),
        "a value holding a NUL character, which no value of Git's configuration holds"
    );
}

/// Requirement: text appended to a file's leaves every assignment the file
/// made as it was, the last line's continuation among them. Technique:
/// partition over a file's ends -- empty, a line feed, none, a value whose
/// last line ends in a backslash with and without a line feed, a comment,
/// a carriage return. Oracle: the file read alone, then the addition read
/// alone.
#[test]
fn what_is_appended_leaves_what_the_file_said() {
    let more = "[s]\n\tk = v\n";
    for text in [
        "",
        "[a]\nk = 1\n",
        "[a]\nk = 1",
        "[a]\nk = 1\\",
        "[a]\nk = 1\\\n",
        "[a]\nk = 1 \\\r\n",
        "[a]\nk = 1 # c",
        "[a]\nk = 1\r",
        "[a]\nk",
    ] {
        let mut before = read(text);
        before.extend(read(more));
        assert_eq!(read(&appended(text, more)), before, "{text:?}");
    }
    assert_eq!(appended("", more), more);
    assert_eq!(appended("[a]", more), format!("[a]\n\n{more}"));
}

/// The characters a value or a subsection is made of in the properties:
/// any, the ones the grammar reads otherwise more often.
fn character() -> impl Strategy<Value = char> {
    prop_oneof![
        any::<char>(),
        prop::sample::select(vec![
            '#', ';', '\\', '"', ' ', '\t', '\n', '\r', '\u{8}', '[', ']', '=', '.'
        ]),
    ]
}

/// Text of the characters `character` gives, without `excluded`.
fn text(excluded: &'static [char]) -> impl Strategy<Value = String> {
    prop::collection::vec(
        character().prop_filter("excluded", move |character| !excluded.contains(character)),
        0..24,
    )
    .prop_map(|characters| characters.into_iter().collect())
}

/// A section of the model: its name, its subsection, its assignments.
type Section = (String, Option<String>, Vec<(String, Option<String>)>);

/// A section written as Git's grammar writes it: the header, a quoted
/// subsection with its backslash and quote escaped, and each assignment
/// on its own line.
fn written(section: &Section) -> String {
    let (name, subsection, assignments) = section;
    let mut out = match subsection {
        Some(subsection) => format!(
            "[{name} \"{}\"]\n",
            subsection.replace('\\', "\\\\").replace('"', "\\\"")
        ),
        None => format!("[{name}]\n"),
    };
    for (key, value) in assignments {
        match value {
            Some(value) => {
                let _ = writeln!(out, "\t{key} = {}", quoted(value).expect("no NUL"));
            }
            None => {
                let _ = writeln!(out, "\t{key}");
            }
        }
    }
    out
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: any value without a NUL, written by `quoted`, reads
    /// back as itself. Technique: property over all of Unicode, the
    /// characters the grammar reads otherwise weighted. Oracle:
    /// git-config(1)'s value grammar (the identity).
    #[test]
    fn any_quoted_value_reads_back_as_itself(value in text(&['\0'])) {
        let written = quoted(&value).expect("no NUL");
        let configuration = Configuration::read(&format!("[s]\n\tk = {written}\n"))
            .expect("reads");
        prop_assert_eq!(
            configuration.last("s.k").and_then(|assignment| assignment.value.clone()),
            Some(value)
        );
    }

    /// Requirement: a configuration written in Git's grammar reads as the
    /// assignments it was written from. Technique: property over generated
    /// models -- sections in any case, quoted subsections of any
    /// character but a line feed and a NUL, variables alone and with any
    /// value. Oracle: the model (the identity, section and name in lower
    /// case).
    #[test]
    fn a_written_configuration_reads_as_its_model(
        model in prop::collection::vec(
            (
                "[a-zA-Z0-9-]{1,8}",
                prop::option::of(text(&['\0', '\n'])),
                prop::collection::vec(
                    ("[a-zA-Z][a-zA-Z0-9-]{0,8}", prop::option::of(text(&['\0']))),
                    0..4,
                ),
            ),
            0..5,
        ),
    ) {
        let text: String = model.iter().map(written).collect();
        let expected: Vec<_> = model
            .iter()
            .flat_map(|(name, subsection, assignments)| {
                assignments.iter().map(move |(key, value)| {
                    (
                        name.to_ascii_lowercase(),
                        subsection.clone(),
                        key.to_ascii_lowercase(),
                        value.clone(),
                    )
                })
            })
            .collect();
        prop_assert_eq!(read(&text), expected);
    }

    /// Requirement: a section appended to any file that reads leaves what
    /// the file said, and its own assignments read after it. Technique:
    /// property over texts of the grammar's own characters. Oracle: the
    /// file read alone, then the addition read alone.
    #[test]
    fn a_section_appended_to_any_file_leaves_what_it_said(
        text in prop::collection::vec(
            prop::sample::select(vec![
                "[a]", "[b \"x\"]", "k", " = ", "v", "\"", "\\", "#", ";", " ", "\n", "\r",
                "\t", "[",
            ]),
            0..16,
        ),
    ) {
        let text: String = text.concat();
        if let Ok(configuration) = Configuration::read(&text) {
            let more = "[user]\n\tsigningKey = \"/k\"\n";
            let mut before: Vec<_> = configuration
                .assignments()
                .iter()
                .map(|assignment| (assignment.section.clone(), assignment.key.clone(), assignment.value.clone()))
                .collect();
            before.push(("user".to_owned(), "signingkey".to_owned(), Some("/k".to_owned())));
            let after: Vec<_> = Configuration::read(&appended(&text, more))
                .expect("reads")
                .assignments()
                .iter()
                .map(|assignment| (assignment.section.clone(), assignment.key.clone(), assignment.value.clone()))
                .collect();
            prop_assert_eq!(after, before);
        }
    }
}
