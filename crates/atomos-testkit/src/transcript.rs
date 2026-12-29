// SPDX-License-Identifier: Apache-2.0

//! What a transcript shows, held to what the program printed: the one rule
//! for every transcript of the documentation and of the manual
//! (CONTRIBUTING.md §8 and §8a), so that a page in `docs/` and a page of
//! the manual can never read one notation two ways. The notation's markers
//! are `atomos_terminal_text::transcript`'s, which renders it for readers
//! too.
//!
//! The notation is trycmd's, and narrower where trycmd's is wide:
//!
//! - **Every line is held whole, in order**, and the output ends where the
//!   transcript does. White space at the end of a line is not held, as an
//!   editor strips it.
//! - **`...` on a line of its own** stands for any number of lines, none
//!   among them: what the page leaves out.
//! - **`[..]` stands for one field of the line**: one or more characters
//!   that are not white space -- a cache key, a digest, a path that is each
//!   reader's own -- or a whole duration as `atomos_output::duration` writes
//!   one, `0.4 s` or `3 min 07 s`, read by that function's own forms
//!   (`atomos_output::duration_at`), so that a step of a minute reads as
//!   one of a second (amended 2026-12-29). White space beside it stands
//!   for any run of white space, so that a column the field fills keeps
//!   its width on the page. Every other character is held as it is:
//!   `[..]  2 min` does not pass `12 min`, and `error: [..]` does not pass
//!   an error of several words, which the page shows as it is.

use atomos_terminal_text::transcript::{FIELD, is_left_out};

/// One part of a shown line, as [`line_holds`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part<'a> {
    /// Characters held as they are.
    Literal(&'a str),
    /// One or more characters of white space.
    Space,
    /// One or more characters that are not white space, or a whole
    /// duration.
    Field,
}

/// The parts of `shown`, its white space at the end already gone.
fn parts(shown: &str) -> Vec<Part<'_>> {
    let pieces: Vec<&str> = shown.split(FIELD).collect();
    let last = pieces.len() - 1;
    let mut found = Vec::new();
    for (index, piece) in pieces.into_iter().enumerate() {
        let mut piece = piece;
        // White space after the field before it: any run of it.
        if index > 0 && piece.starts_with(char::is_whitespace) {
            found.push(Part::Space);
            piece = piece.trim_start();
        }
        if index == last {
            found.push(Part::Literal(piece));
            continue;
        }
        // White space before the field after it: any run of it.
        let trimmed = piece.trim_end();
        found.push(Part::Literal(trimmed));
        if trimmed.len() < piece.len() {
            found.push(Part::Space);
        }
        found.push(Part::Field);
    }
    found
}

/// Whether `said` is what `parts` stand for, to its end.
fn parts_hold(parts: &[Part<'_>], said: &str) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return said.is_empty();
    };
    let wanted: fn(char) -> bool = match first {
        Part::Literal(text) => {
            return said
                .strip_prefix(text)
                .is_some_and(|after| parts_hold(rest, after));
        }
        Part::Space => char::is_whitespace,
        Part::Field => |character: char| !character.is_whitespace(),
    };
    // Every length the run could have, the longest first.
    let run = said
        .char_indices()
        .find(|&(_, character)| !wanted(character))
        .map_or(said.len(), |(at, _)| at);
    let ends: Vec<usize> = said[..run]
        .char_indices()
        .map(|(at, _)| at)
        .skip(1)
        .chain(std::iter::once(run))
        .filter(|&end| end > 0)
        .collect();
    // A field may be a whole duration too, its white space within it.
    let duration = (*first == Part::Field)
        .then(|| atomos_output::duration_at(said))
        .flatten();
    duration
        .into_iter()
        .chain(ends.into_iter().rev())
        .any(|end| parts_hold(rest, &said[end..]))
}

/// Whether the line a transcript shows, `shown`, holds of a line the
/// program printed, `said`: each [`FIELD`] one field, white space beside
/// it any run of white space, every other character as it is.
#[must_use]
pub fn line_holds(shown: &str, said: &str) -> bool {
    parts_hold(&parts(shown.trim_end()), said.trim_end())
}

/// Where what a transcript shows stops holding of what was printed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    /// A line the transcript shows that was not printed where it stands:
    /// its number in the transcript's output, from 1, and the line.
    #[error("its line {number}, `{line}`, is not printed where it stands")]
    NotPrinted {
        /// The line's number in the output shown, from 1.
        number: usize,
        /// The line, as the transcript shows it.
        line: String,
    },
    /// The program printed more after the transcript's last line, and the
    /// transcript does not leave it out with a line of
    /// [`LINES_LEFT_OUT`](atomos_terminal_text::transcript::LINES_LEFT_OUT).
    #[error("the program prints `{line}` after the last line it shows, and it leaves nothing out")]
    PrintsMore {
        /// The first line printed after the last the transcript shows.
        line: String,
    },
}

/// Whether the output a transcript shows, `shown`, holds of what the
/// program printed, `said`: every line in order and whole, each line of
/// [`LINES_LEFT_OUT`](atomos_terminal_text::transcript::LINES_LEFT_OUT) any
/// number of lines, and nothing after the last.
///
/// # Errors
///
/// The first line shown that no way of reading the transcript finds where
/// it stands, or the first line printed after the last one shown.
pub fn holds(shown: &str, said: &str) -> Result<(), Mismatch> {
    let shown: Vec<&str> = shown.lines().collect();
    let said: Vec<&str> = said.lines().collect();
    // Where the transcript's first lines can have ended in what was
    // printed: after every shown line, every count of printed lines that
    // the lines before it can stand for.
    let mut reached = vec![false; said.len() + 1];
    reached[0] = true;
    for (index, line) in shown.iter().enumerate() {
        let mut next = vec![false; said.len() + 1];
        if is_left_out(line) {
            let first = reached.iter().position(|&at| at).unwrap_or(said.len());
            next[first..].fill(true);
        } else {
            for (at, printed) in said.iter().enumerate() {
                next[at + 1] = reached[at] && line_holds(line, printed);
            }
        }
        if !next.contains(&true) {
            return Err(Mismatch::NotPrinted {
                number: index + 1,
                line: (*line).to_owned(),
            });
        }
        reached = next;
    }
    if reached[said.len()] {
        return Ok(());
    }
    let last = reached.iter().rposition(|&at| at).unwrap_or(0);
    Err(Mismatch::PrintsMore {
        line: said.get(last).copied().unwrap_or_default().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Mismatch, holds, line_holds};

    const ROW: &str = "\u{2502} 2.   bus        [..]          2 min   Install \u{2502}";

    #[test]
    fn a_field_is_one_value_and_the_white_space_beside_it_any_run() {
        assert!(line_holds(
            ROW,
            "\u{2502} 2.   bus        3f1c09ab77de  2 min   Install \u{2502}"
        ));
        assert!(
            line_holds(
                ROW,
                "\u{2502} 2.   bus        3f1c  2 min   Install \u{2502}"
            ),
            "a shorter key, its column narrower"
        );
        assert!(line_holds(
            "atomos 0.1.0 ([..] [..])",
            "atomos 0.1.0 (7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf-dirty 2026-12-13)"
        ));
        assert!(line_holds(
            " \u{2713} [1/1] Read settings                [..] s",
            " \u{2713} [1/1] Read settings     0.0 s"
        ));
        assert!(
            line_holds(
                "\u{250c}\u{2500} Configuration valid \u{2500}[..]",
                "\u{250c}\u{2500} Configuration valid \u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2510}"
            ),
            "the rest of a border is one field"
        );
        assert!(
            line_holds(
                "\u{2502} File   ./a.yaml [..]",
                "\u{2502} File   ./a.yaml        \u{2502}"
            ),
            "the rest of a box's row: its white space and its border"
        );
        assert!(line_holds("[..]", "anything"));
    }

    #[test]
    fn a_field_is_never_white_space_more_or_less_nor_another_character() {
        for (said, why) in [
            (
                "\u{2502} 2.   bus        3f1c09ab77de  12 min   Install \u{2502}",
                "a count beside a field is held",
            ),
            (
                "\u{2502} 2.   busybox    3f1c09ab77de  2 min   Install \u{2502}",
                "the text before a field is held",
            ),
            (
                "\u{2502} 2.   bus        3f1c 09ab77de  2 min   Install \u{2502}",
                "a field holds no white space",
            ),
            (
                "\u{2502} 2.   bus                     2 min   Install \u{2502}",
                "a field is never empty",
            ),
            (
                "x \u{2502} 2.   bus        3f1c09ab77de  2 min   Install \u{2502}",
                "the line is held from its start",
            ),
            (
                "\u{2502} 2.   bus        3f1c09ab77de  2 min   Install \u{2502} x",
                "the line is held to its end",
            ),
        ] {
            assert!(!line_holds(ROW, said), "{why}: {said}");
        }
        assert!(!line_holds(
            "atomos 0.1.0 ([..] [..])",
            "atomos 0.1.10 (7d6ca9a5 2026-12-13)"
        ));
        assert!(!line_holds(
            "atomos 0.1.0 ([..] [..])",
            "atomos 0.1.0 (unknown)"
        ));
        assert!(
            !line_holds(
                " \u{2713} [1/1] Read settings     [..] s",
                " \u{2713} [1/1] Read settings     cached"
            ),
            "the unit after a field is held"
        );
        assert!(
            !line_holds("error: [..]", "error: the file is not there"),
            "an error of several words is shown as it is"
        );
        assert!(
            !line_holds("a  b", "a b"),
            "white space away from a field is held as it is"
        );
        assert!(!line_holds("[..]", ""), "a field is one character at least");
    }

    #[test]
    fn every_other_character_is_held_as_it_is() {
        let shown = "a.b*c (d) [e] {f} |g| ^h$ \\i [.] [..";
        assert!(line_holds(shown, shown));
        assert!(!line_holds(shown, "axb*c (d) [e] {f} |g| ^h$ \\i [.] [.."));
        assert!(
            line_holds("trailing   ", "trailing"),
            "white space at the end is not held"
        );
        assert!(line_holds("trailing", "trailing \t"));
        assert!(
            line_holds("\u{e9} [..] \u{fc}", "\u{e9} \u{df}\u{f1} \u{fc}"),
            "a field of characters beyond ASCII"
        );
    }

    #[test]
    fn the_output_is_held_whole_and_in_order() {
        assert_eq!(holds("a\nb\n", "a\nb\n"), Ok(()));
        assert_eq!(holds("", ""), Ok(()));
        assert_eq!(
            holds("b\na\n", "a\nb\n"),
            Err(Mismatch::NotPrinted {
                number: 1,
                line: "b".to_owned()
            }),
            "in order"
        );
        assert_eq!(
            holds("a\n", "a\nb\n"),
            Err(Mismatch::PrintsMore {
                line: "b".to_owned()
            }),
            "to its end"
        );
        assert_eq!(
            holds("a\nc\n", "a\nb\nc\n"),
            Err(Mismatch::NotPrinted {
                number: 2,
                line: "c".to_owned()
            }),
            "a line left out is left out with `...`"
        );
        assert_eq!(
            holds("a\nb\n", "a\n"),
            Err(Mismatch::NotPrinted {
                number: 2,
                line: "b".to_owned()
            }),
            "a line not printed at all"
        );
        assert_eq!(
            holds("", "a\n"),
            Err(Mismatch::PrintsMore {
                line: "a".to_owned()
            })
        );
    }

    #[test]
    fn lines_left_out_are_any_number_of_lines() {
        assert_eq!(holds("a\n...\nd\n", "a\nb\nc\nd\n"), Ok(()));
        assert_eq!(holds("a\n...\nb\n", "a\nb\n"), Ok(()), "or none");
        assert_eq!(holds("...\n", ""), Ok(()));
        assert_eq!(holds("...\nz\n", "z\ny\nz\n"), Ok(()), "to the last z");
        assert_eq!(holds("a\n  ...  \n", "a\nb\nc\n"), Ok(()));
        assert_eq!(
            holds("x\n...\n", "a\n"),
            Err(Mismatch::NotPrinted {
                number: 1,
                line: "x".to_owned()
            })
        );
        assert_eq!(
            holds("...\nz\ny\n", "z\ny\nz\n"),
            Err(Mismatch::PrintsMore {
                line: "z".to_owned()
            }),
            "the output ends where the transcript does"
        );
        assert_eq!(
            holds("a ... b\n", "a\n"),
            Err(Mismatch::NotPrinted {
                number: 1,
                line: "a ... b".to_owned()
            }),
            "`...` within a line is held as it is"
        );
    }

    /// Verifies: REQ-DOCS-272. Technique: partition. Oracle: specification.
    ///
    /// A field where a time stands holds the whole of one, a minute's as a
    /// second's, and its white space within it is no other field's.
    #[test]
    fn a_field_holds_a_whole_duration() {
        for said in ["Sign it 0.4 s", "Sign it 3 min 07 s", "Sign it 75 min 00 s"] {
            assert!(line_holds("Sign it [..]", said), "{said}");
            assert!(line_holds("Sign it   [..]", said), "{said}");
        }
        assert!(line_holds("Sign it [..] s", "Sign it 0.4 s"));
        assert!(line_holds("[..] [..]", "/srv/run 3 min 07 s"));
        assert!(line_holds(
            "failed after [..] cached",
            "failed after 3 min 07 s cached"
        ));
        for said in [
            "Sign it 3 min",
            "Sign it 3 min 7 s",
            "Sign it 0.4 s 0.4 s",
            "Sign it 3 min 07 s x",
        ] {
            assert!(!line_holds("Sign it [..]", said), "{said}");
        }
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-DOCS-272. Technique: property. Oracle: specification.
        ///
        /// Every duration `atomos_output::duration` writes -- below a
        /// minute, above it and above an hour -- is held whole by one
        /// field, at the end of a line and before more of it.
        #[test]
        fn every_duration_written_is_one_field(millis in 0_u64..30_000_000) {
            let written = atomos_output::duration(Duration::from_millis(millis));
            let said = format!(" \u{2713} [ 8/67] Open build cache  {written}");
            prop_assert!(line_holds(" \u{2713} [ 8/67] Open build cache [..]", &said), "{}", said);
            let said = format!("{written} cached");
            prop_assert!(line_holds("[..] cached", &said), "{}", said);
        }
    }

    #[test]
    fn a_mismatch_says_the_line() {
        assert_eq!(
            Mismatch::NotPrinted {
                number: 3,
                line: "x".to_owned()
            }
            .to_string(),
            "its line 3, `x`, is not printed where it stands"
        );
        assert_eq!(
            Mismatch::PrintsMore {
                line: "y".to_owned()
            }
            .to_string(),
            "the program prints `y` after the last line it shows, and it leaves nothing out"
        );
    }
}
