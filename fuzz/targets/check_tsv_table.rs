// SPDX-License-Identifier: Apache-2.0

//! A table of tab-separated values, as `atomos-tsv` reads every table of
//! the workspace -- the CI's lists and the product's tables alike (roadmap
//! M0.296, M0.579; CONTRIBUTING.md 7: every parser boundary -- files a
//! person edits by hand and files a program writes). What is checked, and
//! nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read row by row
//!   or each line refused without a panic, and the same each time, by a
//!   form of fixed columns, one with an optional column, an escaped form
//!   and a kinded form;
//! - a row read is its form's columns, none empty but an optional one, and
//!   its line is the line it stands on, counted from one; a refusal's place
//!   is a line of the text and a column on it, counted from one;
//! - a row read, written again by the one writer, reads back as it was:
//!   no column is lost, split, made up or escaped otherwise -- a kinded row
//!   as well, its prefix, its kind and its kind's columns;
//! - a column that unescapes is the escape of what it reads as, and an
//!   escaped column holds no tab and no line's end;
//! - a line's cells under no form are its columns as written, or the line
//!   is refused for a carriage return;
//! - the header is held to the form, or refused, without a panic.
//!
//! Checksums: none.

use atomos_tsv::{Escaped, Form, Kinded, Refused, cells, escape, unescape};

/// The form the input is read by: three columns, as a list's subject,
/// detail and reason.
const FORM: Form<3> = Form::new(["subject", "detail", "why"]);

/// The same columns, the detail optional.
const OPTIONAL: Form<3> = FORM.with_optional(&["detail"]);

/// The same columns, the detail and the reason escaped.
const ESCAPED: Escaped<3> = FORM.with_escaped(&["detail", "why"]);

/// A row's kinds, as a kinded table's reader declares them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A row whose kind's columns are two.
    Pair,
    /// A row whose kind's column is one, escaped.
    Said,
}

/// A kinded table: an id and a kind, then the kind's own columns.
const KINDED: Kinded<2, Kind> = Kinded::new(
    Form::new(["id", "kind"]),
    "kind",
    &[
        ("pair", Kind::Pair, PAIR.names().as_slice()),
        ("said", Kind::Said, SAID.form().names().as_slice()),
    ],
);

/// A pair's columns.
const PAIR: Form<2> = Form::new(["left", "right"]);

/// A saying's column, escaped.
const SAID: Escaped<1> = Form::new(["text"]).with_escaped(&["text"]);

/// Whether `refused` names a place in `text`: a line it has, a column on
/// it, both from one.
fn placed(refused: &Refused, text: &str) -> bool {
    let lines = text.split('\n').count();
    refused.at.column() >= 1
        && usize::try_from(refused.at.line()).is_ok_and(|line| line >= 1 && line <= lines)
        && refused.at.offset() <= text.len()
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let read: Vec<_> = FORM.rows(&text).collect();
    assert_eq!(
        FORM.rows(&text).collect::<Vec<_>>(),
        read,
        "read twice, the same"
    );
    let lines: Vec<&str> = text.lines().collect();
    for row in &read {
        match row {
            Ok(row) => {
                assert!(
                    row.values.iter().all(|value| !value.trim().is_empty()),
                    "{row:?}: no column is empty"
                );
                assert_eq!(
                    lines.get(row.line - 1).copied(),
                    Some(row.values.join("\t").as_str()),
                    "{row:?} stands on its line"
                );
                let written = FORM.write(row.values).expect("a row read is written");
                assert_eq!(
                    FORM.row(&written),
                    Ok(row.values),
                    "{written:?}, written again, reads back"
                );
            }
            Err(refused) => assert!(placed(refused, &text), "{refused:?} is at a place"),
        }
    }
    for row in OPTIONAL.rows(&text).flatten() {
        let written = OPTIONAL.write(row.values).expect("a row read is written");
        assert_eq!(OPTIONAL.row(&written), Ok(row.values), "{written:?}");
    }
    for row in ESCAPED.rows(&text) {
        match row {
            Ok(row) => {
                let values = row.values.each_ref().map(|value| value.as_ref());
                let written = ESCAPED.write(values).expect("a row read is written");
                assert_eq!(ESCAPED.row(&written), Ok(row.values.clone()), "{written:?}");
            }
            Err(refused) => assert!(placed(&refused, &text), "{refused:?} is at a place"),
        }
    }
    for row in KINDED.rows(&text) {
        let row = match row {
            Ok(row) => row,
            Err(refused) => {
                assert!(placed(&refused, &text), "{refused:?} is at a place");
                continue;
            }
        };
        let prefix = row.prefix();
        match row.kind() {
            Kind::Pair => match row.rest(&PAIR) {
                Ok(rest) => {
                    let written = KINDED.write(prefix, &PAIR, rest).expect("written");
                    let again = KINDED
                        .row(&written)
                        .expect("a kinded row written reads back");
                    assert_eq!((again.prefix(), again.kind()), (prefix, Kind::Pair));
                    assert_eq!(again.rest(&PAIR), Ok(rest), "{written:?}");
                }
                Err(refused) => assert!(placed(&refused, &text), "{refused:?} is at a place"),
            },
            Kind::Said => match row.rest_escaped(&SAID) {
                Ok(said) => {
                    let written = KINDED
                        .write_escaped(prefix, &SAID, said.each_ref().map(std::ops::Deref::deref))
                        .expect("written");
                    let again = KINDED
                        .row(&written)
                        .expect("a kinded row written reads back");
                    assert_eq!((again.prefix(), again.kind()), (prefix, Kind::Said));
                    assert_eq!(again.rest_escaped(&SAID), Ok(said.clone()), "{written:?}");
                }
                Err(refused) => assert!(placed(&refused, &text), "{refused:?} is at a place"),
            },
        }
    }
    for line in &lines {
        assert!(!escape(line).contains(['\t', '\n', '\r']), "{line:?}");
        let Some(found) = cells(line) else { continue };
        let found: Vec<&str> = found.collect();
        assert_eq!(found.join("\t"), *line, "{line:?}");
        for cell in found {
            if let Ok(unescaped) = unescape(cell) {
                assert_eq!(escape(&unescaped), cell, "{cell:?}");
            }
        }
    }
    let _ = FORM.declared(&text);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
