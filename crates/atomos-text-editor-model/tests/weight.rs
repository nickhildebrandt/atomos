// SPDX-License-Identifier: GPL-3.0-or-later

//! The weight the large-file policy reads of a text (measurement 0483): its
//! characters and its longest line's, counted slice by slice as a read
//! moves the text in, lines ended as GTK's text buffer ends them.

use atomos_text_editor_model::weight::{Weight, end_of_lines};
use proptest::prelude::*;

/// The lines of `text` as GTK's buffer parts them, Pango's paragraphs -- at
/// `\r\n`, `\r`, `\n` and U+2029 -- written independently of the module:
/// character by character, a carriage return looking at the character
/// after it.
fn pango_paragraphs(text: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                lines.push(String::new());
            }
            '\n' | '\u{2029}' => lines.push(String::new()),
            other => lines
                .last_mut()
                .into_iter()
                .for_each(|line| line.push(other)),
        }
    }
    lines
}

/// The oracle's weight of `text`: its characters, and its longest line's.
fn weighed(text: &str) -> (u64, u64) {
    let count = |text: &str| u64::try_from(text.chars().count()).unwrap_or(u64::MAX);
    let longest = pango_paragraphs(text)
        .iter()
        .map(|line| count(line))
        .max()
        .unwrap_or(0);
    (count(text), longest)
}

/// Verifies: R12.6. Technique: partition, boundary. Oracle: specification.
///
/// A text's weight counts its characters and its longest line's as GTK's
/// buffer ends lines -- `\n`, `\r`, `\r\n` as one end, U+2029 --, the end
/// not counted, the last line though it has none: each line end a
/// partition, and the empty text, one line end alone, a longest line
/// first, last and between; the counts worked out by hand.
#[test]
fn a_text_weighs_its_characters_and_its_longest_line_as_gtk_ends_lines() {
    let cases: [(&str, u64, u64); 11] = [
        ("", 0, 0),
        ("\n", 1, 0),
        ("abc", 3, 3),
        ("abcd\nab", 7, 4),
        ("ab\nabcd", 7, 4),
        ("ab\nabcde\nab", 11, 5),
        ("ab\r\nabc", 7, 3),
        ("abc\rab", 6, 3),
        ("ab\u{2029}abcd", 7, 4),
        // U+2028 LINE SEPARATOR ends no line in GTK's buffer.
        ("ab\u{2028}abcd", 7, 7),
        // Characters, not bytes: four of two bytes each.
        ("\u{e4}\u{f6}\u{fc}\u{df}\nab", 7, 4),
    ];
    for (text, characters, longest) in cases {
        let weight = Weight::of(text);
        assert_eq!(
            (weight.characters(), weight.longest_line()),
            (characters, longest),
            "{text:?}"
        );
    }
}

/// Verifies: R12.6. Technique: boundary. Oracle: relation.
///
/// The weight a read counts slice by slice is the whole text's, wherever
/// its slices end -- a line's characters carried from one slice into the
/// next, `\r\n` parted between two: every place one cut can part a text
/// holding each line end, held to the weight of the whole counted at once.
#[test]
fn a_text_weighs_the_same_cut_anywhere() {
    let text = "first line\r\nsecond, the longest of all\rthird\u{2029}\u{e4}\nlast";
    let whole = Weight::of(text);
    for (at, _) in text.char_indices().skip(1) {
        let (before, after) = text.split_at(at);
        let mut weight = Weight::default();
        weight.add(before);
        weight.add(after);
        assert_eq!(weight, whole, "cut at {at}");
    }
}

/// Verifies: R12.6. Technique: partition, boundary. Oracle: specification.
///
/// A read's step of lines ends after the line ends it counts, each of
/// `\r\n` taken whole, and a text with fewer has none: each line end a
/// partition, and no lines asked for, as many as the text has, one more;
/// the places counted by hand.
#[test]
fn a_step_of_lines_ends_after_their_line_ends() {
    let text = "ab\r\ncd\ref\u{2029}gh\nij";
    let cases: [(usize, Option<usize>); 6] = [
        (0, Some(0)),
        (1, Some(4)),
        (2, Some(7)),
        (3, Some(12)),
        (4, Some(15)),
        (5, None),
    ];
    for (count, end) in cases {
        assert_eq!(end_of_lines(text, count), end, "{count} lines");
    }
}

/// Text of every kind of line end and of characters one to four bytes
/// long, short lines and long.
fn texts() -> impl Strategy<Value = String> {
    "([a-z\u{e4}\u{20ac}\u{1f600}]{0,40}(\r\n|\r|\n|\u{2029}|\u{2028})){0,12}[a-z]{0,20}"
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R12.6. Technique: property. Oracle: specification.
    ///
    /// A text's weight, counted in any slices, is its characters and its
    /// longest line's as GTK ends lines: texts of every line end and their
    /// cuts into slices, held to an independent count of the whole text,
    /// character by character ([`weighed`]).
    #[test]
    fn a_text_weighs_as_its_lines_counted_one_by_one_in_any_slices(
        text in texts(),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..6),
    ) {
        let mut places: Vec<usize> = cuts
            .iter()
            .map(|cut| cut.index(text.len() + 1))
            .filter(|place| text.is_char_boundary(*place))
            .collect();
        places.sort_unstable();
        let mut weight = Weight::default();
        let mut from = 0;
        for place in places.into_iter().chain(std::iter::once(text.len())) {
            weight.add(&text[from..place]);
            from = place;
        }
        prop_assert_eq!((weight.characters(), weight.longest_line()), weighed(&text));
    }

    /// Verifies: R12.6. Technique: property. Oracle: specification.
    ///
    /// The first `count` lines of a text end where the text before holds
    /// `count` line ends and the text after begins a line, wherever they
    /// are, and nowhere where it holds fewer: texts of every line end and
    /// counts of lines, held to the lines counted one by one
    /// ([`pango_paragraphs`]).
    #[test]
    fn a_step_of_lines_ends_where_its_lines_do(text in texts(), count in 0_usize..16) {
        let ends = pango_paragraphs(&text).len() - 1;
        match end_of_lines(&text, count) {
            Some(end) => {
                prop_assert!(count <= ends);
                let (before, after) = text.split_at(end);
                prop_assert_eq!(pango_paragraphs(before).len() - 1, count);
                prop_assert_eq!(pango_paragraphs(before).len() + pango_paragraphs(after).len() - 1, ends + 1);
            }
            None => prop_assert!(count > ends),
        }
    }
}
