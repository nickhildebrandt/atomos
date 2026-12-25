// SPDX-License-Identifier: GPL-3.0-or-later

//! A document's text, its modelines looked for by `atomos-text-editor-model`
//! as GNOME Text Editor 51.0's modeline parser looks for them (CONTRIBUTING.md
//! 7: every parser boundary; the Text Editor reads every document it opens).
//! What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is scanned without a
//!   panic, and the scanning ends within AFL's timeout however long a line
//!   or how many lines the text has;
//! - the lines the program would hand, those `scanned_lines` names, say the
//!   same as the text: the two ways of reading a document agree, the lines
//!   divided here apart from the crate's own division;
//! - a language named is a lowered identifier of at most
//!   `MAXIMUM_LANGUAGE_LENGTH` bytes, never empty;
//! - a right margin is shown exactly where one is answered.
//!
//! The settings' bounds -- a width of 1 to 32, a margin of 1 to 1000 -- are
//! the settings' types, which hold no other value.
//!
//! Checksums: none.

use atomos_text_editor_model::modeline::{
    Language, MAXIMUM_LANGUAGE_LENGTH, Modeline, scanned_lines,
};

/// A text's lines as GtkTextBuffer divides them: at a line feed, a carriage
/// return, both together, or a paragraph separator.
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

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let modeline = Modeline::of_text(&text);
    let lines = buffer_lines(&text);
    let [head, tail] = scanned_lines(lines.len());
    let handed = Modeline::of_lines(
        lines.len(),
        head.chain(tail).map(|index| (index, lines[index])),
    );
    assert_eq!(handed, modeline, "the lines handed say what the text says");
    if let Some(Language::Identifier(identifier)) = &modeline.language {
        assert!(
            !identifier.is_empty() && identifier.len() <= MAXIMUM_LANGUAGE_LENGTH,
            "a language identifier of {} bytes is within the bound",
            identifier.len()
        );
        assert_eq!(
            &identifier.to_ascii_lowercase(),
            identifier,
            "a language identifier is lowered"
        );
    }
    assert_eq!(
        modeline.settings.show_right_margin.is_some(),
        modeline.settings.right_margin_position.is_some(),
        "a margin is shown exactly where one is answered"
    );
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
        eprintln!("scan_modeline: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
