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
//!   that are not white space -- a cache key, a digest, a duration, a path
//!   that is each reader's own. White space beside it stands for any run of
//!   white space, so that a column the field fills keeps its width on the
//!   page. Every other character is held as it is: `[..]  2 min` does not
//!   pass `12 min`, and `error: [..]` does not pass an error of several
//!   words, which the page shows as it is.
//!
//! And the one writer of the notation, [`written`]: what a page shows,
//! written anew to hold what the program printed, for a test that blesses
//! the page as `atomos_testkit::golden` blesses a golden file. What a
//! transcript tells its reader -- a count of claims, of steps -- is shown
//! as the program said it and held to it, and written by the bless in the
//! commit whose change moves it (CONTRIBUTING.md §8): never typed, never a
//! field.

use atomos_terminal_text::transcript::{FIELD, is_left_out};

/// One part of a shown line, as [`line_holds`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part<'a> {
    /// Characters held as they are.
    Literal(&'a str),
    /// One or more characters of white space.
    Space,
    /// One or more characters that are not white space.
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
    ends.into_iter()
        .rev()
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

/// What blessing a line or an output costs where it does not hold: a
/// shown line written as the printed one, a printed line written where the
/// page shows none, a shown line taken out. A line kept, and a line of
/// [`LINES_LEFT_OUT`](atomos_terminal_text::transcript::LINES_LEFT_OUT)
/// standing for what it stands for, cost nothing; a line rewritten costs
/// less than one taken out and one written, so that a count moved is the
/// line rewritten in its place, its fields kept, and taking a line out
/// costs most, so that a line the page shows is rewritten rather than lost
/// where either would do.
const REWRITTEN: usize = 2;

/// See [`REWRITTEN`].
const ADDED: usize = 2;

/// See [`REWRITTEN`].
const TAKEN_OUT: usize = 3;

/// What becomes of a shown line, or a printed one, as [`written`] aligns
/// the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The shown line holds the printed one, or is `...` and stands for
    /// the lines it takes: kept as it is.
    Kept,
    /// `...` takes the printed line: the shown one stays where it is.
    LeftOut,
    /// The shown line, which does not hold the printed one, rewritten as
    /// it, its fields kept where they hold ([`line_written`]).
    Rewritten,
    /// The printed line, which no shown line stands for, written.
    Added,
    /// The shown line, which no printed line answers, taken out.
    TakenOut,
}

/// The output a transcript shows, `shown`, written anew so that it holds
/// what the program printed, `said`, a line each, each ending in a line
/// feed: the bless of a transcript.
///
/// - **What still holds stays as it is**, byte for byte: every line that
///   holds the line printed where it stands, every `...` and the lines it
///   stands for, so that where `shown` holds `said` ([`holds`]) it is
///   written unchanged, and a second bless writes nothing.
/// - **A line that no longer holds is written as the program printed it**,
///   each `[..]` of it kept where the field still holds the value printed
///   at its place ([`line_written`]): a count is written as it is now.
/// - **A line the program printed where the page shows none** -- a `...`
///   the page no longer holds, a row the program added -- is written; a
///   shown line no printed line answers is taken out.
///
/// The two are aligned at the least cost of what is written -- a line
/// rewritten costing less than one taken out and one added -- so that a
/// count moved rewrites its own line, and lines left out stay left out.
/// Whatever `shown` is, the output written holds `said`.
#[must_use]
pub fn written(shown: &str, said: &str) -> String {
    let shown: Vec<&str> = shown.lines().collect();
    let said: Vec<&str> = said.lines().collect();
    let steps = aligned(&shown, &said);
    let mut out = String::new();
    let (mut at_shown, mut at_said) = (0, 0);
    for step in steps {
        match step {
            Step::Kept => {
                out.push_str(shown[at_shown]);
                out.push('\n');
                // A line left out stays where it is, and takes nothing;
                // any other kept line answers the printed line.
                if !is_left_out(shown[at_shown]) {
                    at_said += 1;
                }
                at_shown += 1;
            }
            Step::LeftOut => at_said += 1,
            Step::Rewritten => {
                out.push_str(&line_written(shown[at_shown], said[at_said]));
                out.push('\n');
                at_shown += 1;
                at_said += 1;
            }
            Step::Added => {
                out.push_str(said[at_said].trim_end());
                out.push('\n');
                at_said += 1;
            }
            Step::TakenOut => at_shown += 1,
        }
    }
    out
}

/// The steps of the least cost that take `shown` to what holds `said`, in
/// order: a table of each pair of suffixes' least cost, filled from the
/// ends, walked from the starts. Of steps that cost alike, the first of
/// [`Step`]'s order is taken, a `...` taking a printed line before it
/// ends.
fn aligned(shown: &[&str], said: &[&str]) -> Vec<Step> {
    let (rows, columns) = (shown.len() + 1, said.len() + 1);
    let mut cost = vec![usize::MAX; rows * columns];
    let at = |row: usize, column: usize| row * columns + column;
    // The cost of each step from (row, column), and where it leads.
    let steps = |row: usize, column: usize| -> Vec<(Step, usize, usize, usize)> {
        let mut found = Vec::with_capacity(4);
        let printed = (column < said.len()).then(|| said[column]);
        match (shown.get(row), printed) {
            (Some(line), printed) if is_left_out(line) => {
                if printed.is_some() {
                    found.push((Step::LeftOut, 0, row, column + 1));
                }
                found.push((Step::Kept, 0, row + 1, column));
            }
            (Some(line), Some(printed)) => {
                if line_holds(line, printed) {
                    found.push((Step::Kept, 0, row + 1, column + 1));
                } else {
                    found.push((Step::Rewritten, REWRITTEN, row + 1, column + 1));
                }
                found.push((Step::Added, ADDED, row, column + 1));
                found.push((Step::TakenOut, TAKEN_OUT, row + 1, column));
            }
            // Past the end of one side: the other's line taken out or
            // added.
            (line, printed) => {
                if line.is_some() {
                    found.push((Step::TakenOut, TAKEN_OUT, row + 1, column));
                }
                if printed.is_some() {
                    found.push((Step::Added, ADDED, row, column + 1));
                }
            }
        }
        found
    };
    for row in (0..rows).rev() {
        for column in (0..columns).rev() {
            cost[at(row, column)] = if row == shown.len() && column == said.len() {
                0
            } else {
                steps(row, column)
                    .into_iter()
                    .map(|(_, step, next_row, next_column)| {
                        step.saturating_add(cost[at(next_row, next_column)])
                    })
                    .min()
                    .unwrap_or(usize::MAX)
            };
        }
    }
    let mut taken = Vec::new();
    let mut place = Some((0, 0));
    while let Some((row, column)) = place.filter(|&here| here != (shown.len(), said.len())) {
        let here = cost[at(row, column)];
        place = steps(row, column)
            .into_iter()
            .find(|(_, step, next_row, next_column)| {
                step.saturating_add(cost[at(*next_row, *next_column)]) == here
            })
            .map(|(step, _, next_row, next_column)| {
                taken.push(step);
                (next_row, next_column)
            });
    }
    taken
}

/// The words of `line`, each with the white space before it; the white
/// space at its end left out.
fn words(line: &str) -> Vec<(&str, &str)> {
    let mut found = Vec::new();
    let mut rest = line.trim_end();
    while !rest.is_empty() {
        let gap = rest.len() - rest.trim_start().len();
        let after = &rest[gap..];
        let word = after
            .char_indices()
            .find(|&(_, character)| character.is_whitespace())
            .map_or(after.len(), |(end, _)| end);
        found.push((&rest[..gap], &after[..word]));
        rest = &after[word..];
    }
    found
}

/// The line printed, `said`, as a page writes it where it shows `shown`
/// and `shown` no longer holds it: `said` itself, but that each of its
/// words a word of `shown` with a [`FIELD`] holds, where the two lines'
/// words align, is written as that word, and white space beside a field
/// is written as `shown` spaces it. The words are aligned as the longest
/// run of words in order of which each shown one holds its printed one;
/// of the runs as long, the first and the last, the one whose line is
/// nearer `shown`, by characters changed, the first where they are as
/// near. The line written holds `said`.
#[must_use]
pub fn line_written(shown: &str, said: &str) -> String {
    let printed = words(said);
    if !shown.contains(FIELD) {
        return said.trim_end().to_owned();
    }
    let page = words(shown);
    let first = spelled(&page, &printed, &aligned_words(&page, &printed));
    // The last run: the first of the two lines read backwards.
    let page_back: Vec<(&str, &str)> = page.iter().rev().copied().collect();
    let printed_back: Vec<(&str, &str)> = printed.iter().rev().copied().collect();
    let matched_back = aligned_words(&page_back, &printed_back);
    let mut matched = vec![None; printed.len()];
    for (index, row) in matched_back.into_iter().enumerate() {
        matched[printed.len() - 1 - index] = row.map(|row| page.len() - 1 - row);
    }
    let last = spelled(&page, &printed, &matched);
    let page_line = shown.trim_end();
    if distance(&last, page_line) < distance(&first, page_line) {
        last
    } else {
        first
    }
}

/// Which word of `page` each word of `printed` aligns with, where one
/// does: the longest run of words in order of which each word of `page`
/// holds its word of `printed`, each matched as early as the run allows.
fn aligned_words(page: &[(&str, &str)], printed: &[(&str, &str)]) -> Vec<Option<usize>> {
    // The lengths of the runs of each pair of suffixes, from the ends.
    let columns = printed.len() + 1;
    let mut longest = vec![0_usize; (page.len() + 1) * columns];
    for row in (0..page.len()).rev() {
        for column in (0..printed.len()).rev() {
            longest[row * columns + column] = if line_holds(page[row].1, printed[column].1) {
                longest[(row + 1) * columns + column + 1] + 1
            } else {
                longest[(row + 1) * columns + column].max(longest[row * columns + column + 1])
            };
        }
    }
    let mut matched: Vec<Option<usize>> = vec![None; printed.len()];
    let (mut row, mut column) = (0, 0);
    while row < page.len() && column < printed.len() {
        if line_holds(page[row].1, printed[column].1)
            && longest[row * columns + column] == longest[(row + 1) * columns + column + 1] + 1
        {
            matched[column] = Some(row);
            row += 1;
            column += 1;
        } else if longest[(row + 1) * columns + column] >= longest[row * columns + column + 1] {
            row += 1;
        } else {
            column += 1;
        }
    }
    matched
}

/// The line `printed` spells where each of its words `matched` names a
/// word of `page` with a [`FIELD`]: that word, with `page`'s white space
/// beside the field where the printed line has white space there too.
fn spelled(page: &[(&str, &str)], printed: &[(&str, &str)], matched: &[Option<usize>]) -> String {
    let mut out = String::new();
    let mut after_field: Option<&str> = None;
    for (index, (gap, word)) in printed.iter().enumerate() {
        let kept = matched[index].filter(|&row| page[row].1.contains(FIELD));
        let written_word = kept.map_or(*word, |row| page[row].1);
        // White space beside a field holds any run of white space: where
        // the line has some there, the page's own spacing is kept.
        let page_gap = kept
            .filter(|_| written_word.starts_with(FIELD))
            .map(|row| page[row].0)
            .or(after_field);
        match page_gap {
            Some(spaced) if !gap.is_empty() && !spaced.is_empty() => out.push_str(spaced),
            _ => out.push_str(gap),
        }
        out.push_str(written_word);
        after_field = kept
            .filter(|_| written_word.ends_with(FIELD))
            .and_then(|row| page.get(row + 1).map(|(gap, _)| *gap));
    }
    out
}

/// How many characters must be put in, taken out or changed to make `one`
/// of `other`: Levenshtein's distance, over characters.
fn distance(one: &str, other: &str) -> usize {
    let other: Vec<char> = other.chars().collect();
    let mut previous: Vec<usize> = (0..=other.len()).collect();
    for (row, character) in one.chars().enumerate() {
        let mut current = Vec::with_capacity(other.len() + 1);
        current.push(row + 1);
        for (column, theirs) in other.iter().enumerate() {
            let changed = previous[column] + usize::from(character != *theirs);
            current.push(
                changed
                    .min(previous[column + 1] + 1)
                    .min(current[column] + 1),
            );
        }
        previous = current;
    }
    previous[other.len()]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Mismatch, distance, holds, line_holds, line_written, written};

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

    /// Verifies: REQ-CI-6250. Technique: example, one change a case.
    /// Oracle: the notation's rules: what holds is kept, a value moved is
    /// written as printed, a field kept where it holds.
    #[test]
    fn a_count_is_rewritten_and_a_field_kept_where_it_holds() {
        let shown = "Validate ./a.yaml \u{b7} 6 steps\n \u{2713} [1/6] Read [..] s\n...\n\
                     \u{2502} Expectations  496   \u{2502}\n";
        let said = "Validate ./a.yaml \u{b7} 7 steps\n \u{2713} [1/7] Read      0.0 s\n \
                    \u{2713} [2/7] Check     0.1 s\n\u{2502} Expectations  498   \u{2502}\n";
        assert_eq!(
            written(shown, said),
            "Validate ./a.yaml \u{b7} 7 steps\n \u{2713} [1/7] Read [..] s\n...\n\
             \u{2502} Expectations  498   \u{2502}\n"
        );
        // A count both merged sides raised by one is not their sum: the
        // run on the merged tree says 498, the merge of 497 and 497 shows
        // 497, and the count is written as the run says it.
        assert_eq!(
            written("Expectations  497\n", "Expectations  498\n"),
            "Expectations  498\n"
        );
    }

    /// Verifies: REQ-CI-6250. Technique: example. Oracle: the notation's
    /// rules: a `...` the page no longer holds is filled with the lines
    /// printed there, a line no longer printed is taken out.
    #[test]
    fn a_removed_ellipsis_is_filled_and_a_line_no_longer_printed_taken_out() {
        assert_eq!(written("a\nd\n", "a\nb\nc\nd\n"), "a\nb\nc\nd\n");
        assert_eq!(written("a\nb\nc\n", "a\nc\n"), "a\nc\n");
        assert_eq!(
            written("a\n...\nz\n", "a\nb\nc\ny\n"),
            "a\n...\ny\n",
            "the line after `...` rewritten in its place, the rest left out"
        );
        assert_eq!(written("x\n", ""), "");
        assert_eq!(
            written("", "a  \n"),
            "a\n",
            "white space at the end not written"
        );
    }

    /// Verifies: REQ-CI-6250. Technique: state transition -- blessed once,
    /// then again. Oracle: a golden blessed twice is written once.
    #[test]
    fn what_holds_is_written_as_it_is_and_a_second_bless_writes_nothing() {
        let shown = "atomos 0.1.0 ([..] [..])\n...\nend   \n";
        let said = "atomos 0.1.0 (7d6ca9a5 2026-12-13)\nb\nc\nend\n";
        assert_eq!(holds(shown, said), Ok(()));
        assert_eq!(written(shown, said), shown, "byte for byte, its spaces too");
        let once = written("count 1\n[..] s\n", "count 2\n0.4 s\n");
        assert_eq!(once, "count 2\n[..] s\n");
        assert_eq!(written(&once, "count 2\n0.9 s\n"), once);
    }

    /// Verifies: REQ-CI-6250. Technique: partition over where a field
    /// stands -- alone, inside a word, before and after a column's gap,
    /// at a line's start and end -- whether it still holds, and which of
    /// the words it could stand for is nearer the page's line. Oracle:
    /// [`line_holds`] of the line written.
    #[test]
    fn a_line_is_written_with_the_fields_that_still_hold() {
        for (shown, said, wanted) in [
            (
                "\u{2502} 2.   bus        [..]          2 min   Install \u{2502}",
                "\u{2502} 3.   bus        3f1c09ab77de  2 min   Install \u{2502}",
                "\u{2502} 3.   bus        [..]          2 min   Install \u{2502}",
            ),
            (
                "atomos 0.1.0 ([..] [..])",
                "atomos 0.2.0 (7d6ca9a5 2026-12-13)",
                "atomos 0.2.0 ([..] [..])",
            ),
            (
                "\u{2502} File   ./a.yaml [..]",
                "\u{2502} File   ./b.yaml        \u{2502}",
                "\u{2502} File   ./b.yaml [..]",
            ),
            ("[..] steps", "  40 steps", "  [..] steps"),
            ("a [..]", "b", "[..]"),
            ("key: [..]", "key:", "key:"),
            ("no field here", "something else  ", "something else"),
            ("(x[..]) y", "(xab) z", "(x[..]) z"),
            (
                "Validate [..]",
                "Validate x.yaml \u{b7} 6 steps",
                "Validate [..] \u{b7} 6 steps",
            ),
            (
                "[..]",
                "Validate ./a.yaml \u{b7} 6 steps",
                "[..] ./a.yaml \u{b7} 6 steps",
            ),
        ] {
            let line = line_written(shown, said);
            assert_eq!(line, wanted, "{shown:?} over {said:?}");
            assert!(line_holds(&line, said), "{line:?} holds {said:?}");
        }
    }

    /// A line of a transcript or of a program's output, of the words both
    /// are made of: fields, counts, a box's sides, white space.
    fn a_line() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            prop_oneof![
                Just("[..]".to_owned()),
                Just("...".to_owned()),
                Just(" ".to_owned()),
                Just("   ".to_owned()),
                Just("\u{2502}".to_owned()),
                "[a-c]{1,3}",
                "[0-9]{1,3}",
            ],
            0..6,
        )
        .prop_map(|parts| parts.concat())
    }

    /// Lines of [`a_line`], each ending in a line feed.
    fn lines() -> impl Strategy<Value = String> {
        proptest::collection::vec(a_line(), 0..8).prop_map(|lines| {
            lines.iter().fold(String::new(), |mut text, line| {
                text.push_str(line);
                text.push('\n');
                text
            })
        })
    }

    /// Verifies: REQ-CI-6250. Technique: boundary. Oracle: Levenshtein's
    /// distance as its definition counts it.
    #[test]
    fn the_distance_of_two_lines_is_the_characters_changed() {
        assert_eq!(distance("", ""), 0);
        assert_eq!(distance("abc", ""), 3);
        assert_eq!(distance("", "ab"), 2);
        assert_eq!(distance("kitten", "sitting"), 3);
        assert_eq!(
            distance("\u{2502} a", "\u{2502} b"),
            1,
            "a character, not a byte"
        );
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]

        /// Verifies: REQ-CI-6250. Technique: property. Oracle: [`holds`],
        /// the one rule a transcript is held by.
        #[test]
        fn whatever_a_page_shows_what_is_written_holds_what_was_printed(
            shown in lines(),
            said in lines(),
        ) {
            let once = written(&shown, &said);
            prop_assert_eq!(holds(&once, &said), Ok(()), "{:?}", once);
            prop_assert_eq!(written(&once, &said), once.clone(), "written twice");
            if holds(&shown, &said).is_ok() {
                prop_assert_eq!(once, shown);
            }
        }

        /// Verifies: REQ-CI-6250. Technique: property. Oracle:
        /// [`line_holds`].
        #[test]
        fn whatever_a_line_shows_the_line_written_holds_the_line_printed(
            shown in a_line(),
            said in a_line(),
        ) {
            let line = line_written(&shown, &said);
            prop_assert!(line_holds(&line, &said), "{:?} over {:?}: {:?}", shown, said, line);
        }
    }
}
