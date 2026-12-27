// SPDX-License-Identifier: Apache-2.0

//! A table of tab-separated values, as `atomos-tsv` reads every table of
//! the workspace -- the CI's lists and the product's tables alike (roadmap
//! M0.296; CONTRIBUTING.md 7: every parser boundary -- files a person edits
//! by hand and files a program writes). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read row by row
//!   or each line refused without a panic, and the same each time;
//! - a row read is its form's columns, none empty, and its line is the line
//!   it stands on, counted from one;
//! - a row read, written again by the one writer, reads back as it was:
//!   no column is lost, split or made up;
//! - the header is held to the form, or refused, without a panic.
//!
//! Checksums: none.

use atomos_tsv::Form;

/// The form the input is read by: three columns, as a list's subject,
/// detail and reason.
const FORM: Form<3> = Form::new(["subject", "detail", "why"]);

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
    for row in read.iter().flatten() {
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
    let _ = FORM.declared(&text);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
