// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings a language has by default: GNOME Text Editor 51.0's
//! src/defaults/editor-page-defaults.c, whose rows
//! tests/fixtures/defaults/rows.tsv holds as upstream writes them, each
//! with what the layer of its language answers.

mod common;

use atomos_text_editor_model::defaults::{DEFAULTS, Defaults, layer, of};

use common::layers::answered;

/// The rows.
const DEFAULTS_ROWS: &str = include_str!("fixtures/defaults/rows.tsv");

/// A row's initialiser read back: `{ "c", 80, 8, 2, TRUE },`.
fn initialiser(text: &str) -> Defaults {
    let inner = text
        .strip_prefix("{ ")
        .and_then(|text| text.strip_suffix(" },"))
        .unwrap_or_else(|| panic!("{text} is an initialiser"));
    let fields: Vec<&str> = inner.split(", ").collect();
    assert_eq!(fields.len(), 5, "{text} has five fields");
    let number = |field: &str| -> i64 {
        field
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    };
    let unsigned = |field: &str| -> u32 {
        u32::try_from(number(field))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    };
    let language = DEFAULTS
        .iter()
        .map(|defaults| defaults.language)
        .find(|language| format!("\"{language}\"") == fields[0])
        .unwrap_or_else(|| panic!("{} is a language of the table", fields[0]));
    Defaults {
        language,
        right_margin_position: unsigned(fields[1]),
        tab_width: unsigned(fields[2]),
        indent_width: i32::try_from(number(fields[3]))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error))),
        insert_spaces_instead_of_tabs: fields[4] == "TRUE",
    }
}

#[test]
fn the_table_is_upstreams_row_for_row() {
    let rows: Vec<(&str, &str, &str)> = DEFAULTS_ROWS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 3, "a row of three fields: {line}");
            (fields[0], fields[1], fields[2])
        })
        .collect();
    assert_eq!(
        rows.len(),
        DEFAULTS.len(),
        "a row for every row of the table"
    );
    for ((line, text, expected), defaults) in rows.into_iter().zip(DEFAULTS) {
        assert_eq!(
            &initialiser(text),
            defaults,
            "editor-page-defaults.c:{line}"
        );
        assert_eq!(
            of(defaults.language),
            Some(defaults),
            "{}",
            defaults.language
        );
        assert_eq!(
            answered(&layer(Some(defaults.language))),
            expected,
            "editor-page-defaults.c:{line}"
        );
    }
}

#[test]
fn a_language_without_a_row_answers_only_the_trailing_newline() {
    // editor-page-defaults.c:85-98 finds no row; :166-171 answers the
    // newline for every document.
    assert_eq!(of("sh"), None);
    assert_eq!(answered(&layer(Some("sh"))), "newline=true");
    assert_eq!(answered(&layer(None)), "newline=true");
}

#[test]
fn a_language_is_found_by_its_identifier_exactly() {
    // The hash table of editor-page-defaults.c:219-222 is keyed by the
    // identifier as written.
    assert_eq!(of("C"), None);
    assert_eq!(of("python").map(|defaults| defaults.tab_width), Some(4));
    assert_eq!(
        of("python3").map(|defaults| defaults.right_margin_position),
        Some(79)
    );
}
