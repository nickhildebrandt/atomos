// SPDX-License-Identifier: GPL-3.0-or-later

//! What a document's modelines say: GNOME Text Editor 51.0's
//! src/modelines/modeline-parser.c, src/modelines/language-mappings and
//! src/modelines/editor-modeline-settings-provider.c. Upstream has no test
//! of them; the rows of tests/fixtures/modeline/rows.tsv and each test here
//! derive their expectations from the upstream lines they cite.

mod common;

use atomos_text_editor_model::modeline::{
    Dialect, HEAD_LINES, LANGUAGE_MAPPINGS, Language, MAXIMUM_LANGUAGE_LENGTH, MAXIMUM_LINE_LENGTH,
    Modeline, TAIL_LINES, scanned_lines,
};
use proptest::prelude::*;

use common::layers::answered;

/// The rows.
const MODELINE_ROWS: &str = include_str!("fixtures/modeline/rows.tsv");

/// Upstream's src/modelines/language-mappings, as upstream has it.
const LANGUAGE_MAPPINGS_FILE: &str = include_str!("fixtures/modeline/language-mappings");

/// A row's text with its escapes taken: `\n`, `\r`, `\t`, `\\` and
/// `\u{...}`.
fn unescaped(text: &str) -> String {
    let mut result = String::new();
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            result.push(character);
            continue;
        }
        match characters.next() {
            Some('n') => result.push('\n'),
            Some('r') => result.push('\r'),
            Some('t') => result.push('\t'),
            Some('u') => {
                let code: String = characters
                    .by_ref()
                    .skip(1)
                    .take_while(|character| *character != '}')
                    .collect();
                let value = u32::from_str_radix(&code, 16)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                result.push(
                    char::from_u32(value).unwrap_or_else(|| panic!("U+{code} is a character")),
                );
            }
            other => result.push(other.unwrap_or('\\')),
        }
    }
    result
}

/// What a modeline says, in the rows' words: the language it names
/// first, then what its layer answers.
fn modeline_words(modeline: &Modeline) -> String {
    let language = match &modeline.language {
        Some(Language::PlainText) => Some("language=plain".to_owned()),
        Some(Language::Identifier(identifier)) => Some(format!("language={identifier}")),
        None => None,
    };
    let settings = answered(&modeline.settings);
    match language {
        Some(language) if settings == "-" => language,
        Some(language) => format!("{language} {settings}"),
        None => settings,
    }
}

/// A text's lines as `GtkTextBuffer` divides them, written here apart from
/// the crate's own division: at a line feed, a carriage return, both, or a
/// paragraph separator.
fn buffer_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut characters = text.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        match character {
            '\r' if characters.peek().map(|(_, next)| *next) == Some('\n') => {
                lines.push(&text[start..at]);
                characters.next();
                start = at + 2;
            }
            '\n' | '\r' | '\u{2029}' => {
                lines.push(&text[start..at]);
                start = at + character.len_utf8();
            }
            _ => {}
        }
    }
    lines.push(&text[start..]);
    lines
}

/// What the program finds handing the lines [`scanned_lines`] names.
fn of_scanned_lines(text: &str) -> Modeline {
    let lines = buffer_lines(text);
    let [head, tail] = scanned_lines(lines.len());
    Modeline::of_lines(
        lines.len(),
        head.chain(tail).map(|index| (index, lines[index])),
    )
}

/// A document of `count` lines, each `filler`, with `line` at the index.
fn document(count: usize, index: usize, line: &str) -> String {
    (0..count)
        .map(|at| if at == index { line } else { "filler" })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_row_says_what_upstream_reads_of_it() {
    let mut failures = Vec::new();
    let mut rows = 0;
    for line in MODELINE_ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 3, "a row of three fields: {line}");
        let text = unescaped(fields[0]);
        let modeline = Modeline::of_text(&text);
        let said = modeline_words(&modeline);
        if said != fields[1] {
            failures.push(format!("{}\t{said}\t{}", fields[0], fields[2]));
        }
        assert_eq!(
            of_scanned_lines(&text),
            modeline,
            "the lines handed say what the text says: {line}"
        );
        rows += 1;
    }
    assert!(rows > 80, "the rows are read: {rows}");
    assert!(
        failures.is_empty(),
        "{} rows differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn the_mappings_are_upstreams_key_file_row_for_row() {
    // modeline-parser.c:62-129 loads the key file's three groups.
    let mut group = None;
    let mut mappings = Vec::new();
    for line in LANGUAGE_MAPPINGS_FILE.lines() {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            group = Some(match name {
                "vim" => Dialect::Vim,
                "emacs" => Dialect::Emacs,
                "kate" => Dialect::Kate,
                other => panic!("the key file has no group {other}"),
            });
        } else if let Some((name, language)) = line.split_once('=') {
            let dialect = group.unwrap_or_else(|| panic!("{line} stands in a group"));
            mappings.push((dialect, name.to_owned(), language.to_owned()));
        }
    }
    let table: Vec<_> = LANGUAGE_MAPPINGS
        .iter()
        .map(|mapping| {
            (
                mapping.dialect,
                mapping.name.to_owned(),
                mapping.language.to_owned(),
            )
        })
        .collect();
    assert_eq!(table, mappings);
    assert_eq!(
        [Dialect::Vim, Dialect::Emacs, Dialect::Kate].map(Dialect::word),
        ["vim", "emacs", "kate"]
    );
}

#[test]
fn the_head_and_the_tail_are_read_of_a_long_document() {
    // modeline-parser.c:603-640: the first ten lines, and the last ten
    // where more than ten follow those.
    assert_eq!(scanned_lines(0), [0..0, 0..0]);
    assert_eq!(scanned_lines(1), [0..1, 1..1]);
    assert_eq!(scanned_lines(10), [0..10, 10..10]);
    assert_eq!(scanned_lines(21), [0..10, 10..21]);
    assert_eq!(scanned_lines(22), [0..10, 12..22]);
    assert_eq!(scanned_lines(1000), [0..10, 990..1000]);
    assert_eq!((HEAD_LINES, TAIL_LINES), (10, 10));
}

#[test]
fn vim_is_read_on_the_first_three_and_the_last_three_lines() {
    // modeline-parser.c:551.
    for (index, read) in [
        (0, true),
        (2, true),
        (3, false),
        (6, false),
        (7, true),
        (9, true),
    ] {
        let text = document(10, index, "vim: ts=4");
        assert_eq!(
            modeline_words(&Modeline::of_text(&text)),
            if read { "tab=4" } else { "-" },
            "line {} of 10",
            index + 1
        );
    }
}

#[test]
fn a_final_line_end_makes_an_empty_last_line_that_counts() {
    // gtk_text_buffer_get_line_count counts the empty line after a final
    // line end, and modeline-parser.c:551 counts from it.
    let mut text = document(10, 7, "vim: ts=4");
    assert_eq!(modeline_words(&Modeline::of_text(&text)), "tab=4");
    text.push('\n');
    assert_eq!(modeline_words(&Modeline::of_text(&text)), "-");
}

#[test]
fn emacs_is_read_on_the_first_two_lines_alone() {
    // modeline-parser.c:561.
    let shebang = "#!/bin/sh\n# -*- mode: sh -*-\nfiller";
    assert_eq!(modeline_words(&Modeline::of_text(shebang)), "language=sh");
    let third = "a\nb\n# -*- mode: sh -*-";
    assert_eq!(modeline_words(&Modeline::of_text(third)), "-");
}

#[test]
fn kate_is_read_on_the_first_ten_and_the_last_ten_lines() {
    // modeline-parser.c:567, and :603-658 for which lines are read at all.
    let line = "kate: tab-width 4;";
    for (count, index, read) in [
        (30, 9, true),
        (30, 10, false),
        (30, 19, false),
        (30, 20, true),
        (30, 29, true),
        (21, 10, false),
        (21, 11, true),
        (22, 11, false),
        (22, 12, true),
    ] {
        let text = document(count, index, line);
        assert_eq!(
            modeline_words(&Modeline::of_text(&text)),
            if read { "tab=4" } else { "-" },
            "line {} of {count}",
            index + 1
        );
        assert_eq!(of_scanned_lines(&text), Modeline::of_text(&text));
    }
}

#[test]
fn every_line_end_of_a_text_buffer_divides_lines() {
    // GtkTextBuffer ends a line at a line feed, a carriage return, both
    // together, and a paragraph separator: the fourth line is too far from
    // either end of seven for Vim's modeline.
    for end in ["\n", "\r", "\r\n", "\u{2029}"] {
        let text = ["a", "b", "c", "vim: ts=4", "e", "f", "g"].join(end);
        assert_eq!(modeline_words(&Modeline::of_text(&text)), "-", "{end:?}");
        let text = ["a", "b", "vim: ts=4", "d", "e", "f", "g"].join(end);
        assert_eq!(
            modeline_words(&Modeline::of_text(&text)),
            "tab=4",
            "{end:?}"
        );
        let long = (0..40)
            .map(|index| if index == 37 { "vim: ts=4" } else { "x" })
            .collect::<Vec<_>>()
            .join(end);
        assert_eq!(
            modeline_words(&Modeline::of_text(&long)),
            "tab=4",
            "{end:?}"
        );
    }
}

#[test]
fn the_tail_of_a_long_document_is_found_from_behind() {
    // A carriage return and a line feed are one line end, also when the
    // last line is empty; the first line of a short last stretch is read.
    let mut text = document(30, 29, "vim: sw=2");
    text = text.replace('\n', "\r\n");
    assert_eq!(modeline_words(&Modeline::of_text(&text)), "indent=2");
    text.push_str("\r\n");
    assert_eq!(modeline_words(&Modeline::of_text(&text)), "indent=2");
    let lines = buffer_lines(&text);
    assert_eq!(lines.len(), 31);
    assert_eq!(of_scanned_lines(&text), Modeline::of_text(&text));
}

#[test]
fn a_line_longer_than_the_bound_is_passed_over() {
    let modeline = "vim: ts=4";
    let longest = format!(
        "{}{modeline}",
        " ".repeat(MAXIMUM_LINE_LENGTH - modeline.len())
    );
    assert_eq!(modeline_words(&Modeline::of_text(&longest)), "tab=4");
    let longer = format!(" {longest}");
    assert_eq!(modeline_words(&Modeline::of_text(&longer)), "-");
}

#[test]
fn a_language_longer_than_an_identifier_may_be_is_passed_over() {
    let longest = "a".repeat(MAXIMUM_LANGUAGE_LENGTH);
    let named = Modeline::of_text(&format!("vim: ft=c ft={longest}"));
    assert_eq!(named.language, Some(Language::Identifier(longest.clone())));
    let longer = Modeline::of_text(&format!("vim: ft=c ft={longest}a"));
    assert_eq!(longer.language, Some(Language::Identifier("c".to_owned())));
}

#[test]
fn the_lines_handed_are_read_in_order_once_each() {
    // Of lines handed out of order, twice, or outside what is read, the
    // ones read are those scanned_lines names, the later of two with one
    // index, in the order of the document.
    let lines = [
        (1, "vim: ts=6"),
        (0, "vim: ts=2"),
        (1, "vim: ts=3"),
        (5, "vim: ts=8"),
        (40, "vim: ts=5"),
        (39, "vim: sw=4"),
    ];
    let modeline = Modeline::of_lines(40, lines);
    assert_eq!(modeline_words(&modeline), "tab=3 indent=4");
    let beyond = Modeline::of_lines(3, [(3, "vim: ts=4")]);
    assert_eq!(beyond, Modeline::default());
    assert_eq!(
        Modeline::of_lines(0, [(0, "vim: ts=4")]),
        Modeline::default()
    );
}

#[test]
fn an_empty_document_says_nothing() {
    assert_eq!(Modeline::of_text(""), Modeline::default());
    assert_eq!(Modeline::of_text("\n\n"), Modeline::default());
}

/// Pieces a text is made of, modelines' words among them.
const PIECES: &[&str] = &[
    "vim:",
    "vi:",
    "ex:",
    " ",
    "\t",
    ":",
    "set ",
    "se ",
    "no",
    "ts=",
    "sw=",
    "tw=",
    "et",
    "wrap",
    "ft=",
    "=",
    "4",
    "0",
    "33",
    "-",
    "+",
    "9999999999",
    "-*-",
    "mode",
    "tab-width",
    ";",
    "kate:",
    "indent-width",
    "space-indent",
    "on",
    "word-wrap-column",
    "hl",
    "c",
    "nil",
    "\n",
    "\r",
    "\r\n",
    "\u{2029}",
    "\u{e9}",
    "x",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the text, its modelines answer bounded settings, the same
    /// whether the text or its lines are handed.
    #[test]
    fn any_text_says_the_same_as_its_lines(
        pieces in prop::collection::vec(prop::sample::select(PIECES), 0..120),
    ) {
        let text = pieces.concat();
        let modeline = Modeline::of_text(&text);
        prop_assert_eq!(&of_scanned_lines(&text), &modeline);
        if let Some(Language::Identifier(identifier)) = &modeline.language {
            prop_assert!(!identifier.is_empty() && identifier.len() <= MAXIMUM_LANGUAGE_LENGTH);
            prop_assert_eq!(identifier.to_ascii_lowercase(), identifier.clone());
        }
        let _ = modeline_words(&modeline);
    }

    /// Any text at all reads without a panic, the same either way.
    #[test]
    fn any_characters_read_the_same_either_way(text in any::<String>()) {
        prop_assert_eq!(of_scanned_lines(&text), Modeline::of_text(&text));
    }
}
