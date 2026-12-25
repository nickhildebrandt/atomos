// SPDX-License-Identifier: GPL-3.0-or-later

//! A place in a document as a person names it -- the go-to-line bar's `12`
//! or `12:4`, the command line's `+12:4` past its plus -- read by
//! `atomos-text-editor-model` (CONTRIBUTING.md 7: every parser boundary; the
//! person typing, or whatever launches the program with arguments). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic;
//! - a position read is written again as a person writes it, and that text
//!   reads as the same position: the reading and the writing agree;
//! - a position is read only from digits and at most one colon, as the
//!   format allows; anything else is refused;
//! - the indices `GtkTextBuffer` is handed are below the numbers named, or
//!   zero for a zero named, never past them.
//!
//! Checksums: none.

use atomos_text_editor_model::position::{self, Position};

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(read) = position::read(&text) else {
        return;
    };
    assert!(
        text.chars()
            .all(|character| character.is_ascii_digit() || character == ':')
            && text.matches(':').count() <= 1,
        "only digits and one colon name a position: {text:?}"
    );
    let written = read.to_string();
    assert_eq!(
        position::read(&written),
        Ok(read),
        "{written:?} reads as the position it was written from"
    );
    assert_eq!(
        written.parse::<Position>(),
        Ok(read),
        "the two ways of reading agree"
    );
    assert!(
        read.line_index() <= read.line,
        "the line index is within the line named"
    );
    if let (Some(column), Some(index)) = (read.column, read.column_index()) {
        assert!(
            index <= column,
            "the column index is within the column named"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_position: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
