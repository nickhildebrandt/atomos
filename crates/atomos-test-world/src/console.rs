// SPDX-License-Identifier: Apache-2.0

//! A machine's console as a test reads it: the text its serial line
//! carried, without the terminal's own half of it -- the escape sequences a
//! boot colours its words with and moves the cursor by -- read by one
//! definition wherever a test reads a console (the harness's lines, and the
//! kernel's records on them, [`crate::refusal::Console`]).
//!
//! Two shapes are recognised, because those are the two a Linux console
//! writes: a control sequence, `ESC [`, which ends at the first character
//! between `@` and `~`, and an operating-system command, `ESC ]`, which
//! ends at a bell or at the string terminator `ESC \` -- the one systemd
//! writes after a hyperlink. Any other escape takes the one character after
//! it. Carriage returns are kept: where a line was begun again is a reader's
//! to know.

/// The escape that begins every sequence.
const ESCAPE: char = '\u{1b}';

/// What ends an operating-system command, beside `ESC \`.
const BELL: char = '\u{7}';

/// `said` without its escape sequences, every other character kept.
#[must_use]
pub fn without_escapes(said: &str) -> String {
    let mut out = String::with_capacity(said.len());
    let mut characters = said.chars().peekable();
    // An escape read inside a command that it ended, whose own sequence is
    // still to come. A loop rather than a call, because a console is not
    // trusted to be short.
    let mut escaped = false;
    loop {
        let character = if escaped {
            escaped = false;
            ESCAPE
        } else {
            match characters.next() {
                Some(character) => character,
                None => break,
            }
        };
        if character != ESCAPE {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('[') => {
                for inside in characters.by_ref() {
                    if ('@'..='~').contains(&inside) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(inside) = characters.next() {
                    if inside == BELL {
                        break;
                    }
                    if inside == ESCAPE {
                        // `ESC \` ends the command; any other escape ends it
                        // too, and starts a sequence of its own.
                        escaped = characters.next_if_eq(&'\\').is_none();
                        break;
                    }
                }
            }
            // A two-character sequence, or a stray escape at the end: both are
            // one character and it has already been taken.
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::without_escapes;

    /// Verifies: M4.97.
    ///
    /// M4.97 (one reader of a console). Technique: partition over
    /// the sequences a console writes (a control sequence, a command ended by
    /// a bell, by `ESC \`, by another escape, never ended; a two-character
    /// sequence; a stray escape). Oracle: ECMA-48's sequence shapes.
    #[test]
    fn every_sequence_a_console_writes_is_taken_out_and_carriage_returns_kept() {
        assert_eq!(
            without_escapes("\u{1b}[0;1;39mWelcome to \u{1b}[0m\u{1b}[1mgw\u{1b}[0m!\r\n"),
            "Welcome to gw!\r\n"
        );
        assert_eq!(without_escapes("a\u{1b}[6nb"), "ab");
        assert_eq!(without_escapes("a\u{1b}]0;title\u{7}b"), "ab");
        assert_eq!(without_escapes("a\u{1b}]8;;file:///\u{1b}\\b"), "ab");
        assert_eq!(without_escapes("a\u{1b}]0;title\u{1b}[1mb"), "ab");
        assert_eq!(without_escapes("a\u{1b}]0;never ended\u{1b}"), "a");
        assert_eq!(without_escapes("a\u{1b}]0;never ended"), "a");
        assert_eq!(without_escapes("a\u{1b}=b"), "ab");
        assert_eq!(without_escapes("done\u{1b}"), "done");
        assert_eq!(without_escapes("a\u{1b}[1"), "a");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M4.97. Technique: property. Oracle: text without an
        /// escape is itself, and whatever a console wrote, what is left
        /// holds no escape.
        #[test]
        fn text_without_an_escape_is_itself_and_none_is_left(
            text in "[a-z0-9;\\[\\]\\\\\\x1b\\x07 ]{0,200}",
        ) {
            let plain: String = text.chars().filter(|character| *character != super::ESCAPE).collect();
            prop_assert_eq!(without_escapes(&plain), plain.clone());
            let left = without_escapes(&text);
            prop_assert!(!left.contains(super::ESCAPE), "an escape left in {:?}", left);
        }
    }
}
