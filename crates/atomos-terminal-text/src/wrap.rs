// SPDX-License-Identifier: MIT OR Apache-2.0

//! A text broken into the lines a terminal of a given width shows: the one
//! word wrap of every atomos command line (coretech-r20).
//!
//! - **A break is only ever at a space**, U+0020: never inside a word, and
//!   never at a no-break space (U+00A0, U+202F), which keeps a number with
//!   its unit. A word wider than its line stands whole on a line of its own
//!   and runs past the line's end: a path or a digest cut in two is one
//!   nobody can copy or search for (decision 0028, 2026-12-13).
//! - **Each paragraph keeps its own indentation.** A text's line feeds end
//!   its paragraphs; the spaces a paragraph begins with are kept, and its
//!   continuation lines stand under them, a hanging step further in
//!   ([`Margins::hang`]).
//! - **Where the lines stand is the caller's** ([`Margins`]): the columns
//!   its first line has beside it -- a label, a mark, which the caller
//!   writes -- and the indentation of every later line, which the wrap
//!   writes as spaces.
//!
//! Width is measured by the one table ([`crate::width`]). The text is plain:
//! colour is put on after it is wrapped.

use crate::width;

/// Where the lines of a wrapped text stand ([`wrap`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Margins {
    /// The columns before the first line, which the caller writes -- a
    /// label, a mark -- and [`wrap`] does not.
    pub first: usize,
    /// The columns before every later line, which [`wrap`] writes as spaces.
    pub indent: usize,
    /// How much further in than its paragraph's first line a continuation
    /// line stands: the hanging step.
    pub hang: usize,
}

/// `text` broken into lines of at most `width` columns, as [`Margins`]
/// place them: the first line without the columns the caller writes before
/// it, every later line with its indentation as spaces. A paragraph's own
/// leading spaces are kept after that indentation, and its continuation
/// lines stand under them, [`Margins::hang`] further in. Within a line the
/// spaces between words are kept as written; at a break they are dropped, as
/// are the spaces a paragraph ends in. A paragraph with no word is an empty
/// line. A line has room for one column at least.
#[must_use]
pub fn wrap(text: &str, width: usize, margins: Margins) -> Vec<String> {
    let mut lines = Vec::new();
    for (number, paragraph) in text.split('\n').enumerate() {
        let body = paragraph.trim_start_matches(' ');
        let lead = paragraph.len() - body.len();
        let (before, written) = if number == 0 {
            (margins.first, 0)
        } else {
            (margins.indent, margins.indent)
        };
        let words = words(body);
        if words.is_empty() {
            lines.push(String::new());
            continue;
        }
        let hanging = margins.indent + lead + margins.hang;
        let mut room = width.saturating_sub(before + lead).max(1);
        let mut line = " ".repeat(written + lead);
        let mut used = 0;
        for (gap, word) in words {
            let wide = self::width(word);
            if used > 0 && used + gap.len() + wide > room {
                lines.push(std::mem::replace(&mut line, " ".repeat(hanging)));
                room = width.saturating_sub(hanging).max(1);
                used = 0;
            } else if used > 0 {
                line.push_str(gap);
                used += gap.len();
            }
            line.push_str(word);
            used += wide;
        }
        lines.push(line);
    }
    lines
}

/// How wide the widest word of `text` is, a word as [`wrap`] has it --
/// what stands between two spaces or line feeds: the narrowest a column can
/// be that shows it without cutting one.
#[must_use]
pub fn widest_word(text: &str) -> usize {
    text.split([' ', '\n']).map(width).max().unwrap_or(0)
}

/// The words of a paragraph without its leading spaces, each with the spaces
/// before it; the spaces after the last are none of them.
fn words(body: &str) -> Vec<(&str, &str)> {
    let mut words = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let word_at = rest.len() - rest.trim_start_matches(' ').len();
        let (gap, after) = rest.split_at(word_at);
        if after.is_empty() {
            break;
        }
        let end = after.find(' ').unwrap_or(after.len());
        let (word, next) = after.split_at(end);
        words.push((gap, word));
        rest = next;
    }
    words
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Margins, widest_word, wrap};

    const PLAIN: Margins = Margins {
        first: 0,
        indent: 0,
        hang: 0,
    };

    /// Technique: partition (a text that fits, one broken at its spaces, a
    /// word wider than the line, line feeds, nothing, no room). Oracle:
    /// specification (decision 0028, 2026-12-13: at spaces, never inside a
    /// word).
    #[test]
    fn text_wraps_at_spaces_and_a_word_too_long_stands_whole_on_its_own_line() {
        assert_eq!(
            wrap("the quick brown fox", 9, PLAIN),
            ["the quick", "brown fox"]
        );
        assert_eq!(wrap("abcdefghij", 4, PLAIN), ["abcdefghij"], "never cut");
        assert_eq!(
            wrap("in /var/tmp/a-long-path/image.raw now", 12, PLAIN),
            ["in", "/var/tmp/a-long-path/image.raw", "now"],
            "a path wider than the line on a line of its own"
        );
        assert_eq!(wrap("one\ntwo", 10, PLAIN), ["one", "two"]);
        assert_eq!(wrap("", 10, PLAIN), [""]);
        assert_eq!(
            wrap("a b", 0, PLAIN),
            ["a", "b"],
            "a width of nothing is one"
        );
        assert_eq!(
            wrap("a  b", 10, PLAIN),
            ["a  b"],
            "two spaces kept where it fits"
        );
        assert_eq!(
            wrap("a  b", 2, PLAIN),
            ["a", "b"],
            "and dropped at the break"
        );
        assert_eq!(wrap("end  ", 10, PLAIN), ["end"], "trailing spaces dropped");
    }

    /// Technique: partition (U+00A0 and U+202F, either side of a break).
    /// Oracle: specification (coretech-r20: a no-break space is never a
    /// break, which keeps a number with its unit).
    #[test]
    fn a_no_break_space_is_never_a_break() {
        assert_eq!(
            wrap("takes 512\u{a0}MiB of memory", 9, PLAIN),
            ["takes", "512\u{a0}MiB", "of memory"]
        );
        assert_eq!(
            wrap("12\u{202f}s left", 3, PLAIN),
            ["12\u{202f}s", "left"],
            "nor a narrow one, even where the word runs past the line"
        );
    }

    /// Technique: partition (a paragraph with no indentation, one with its
    /// own, a later paragraph, an empty one). Oracle: specification (the
    /// brief's item 2: a line's leading spaces are kept and its continuation
    /// stands under them).
    #[test]
    fn a_paragraph_keeps_its_leading_spaces_and_its_continuation_stands_under_them() {
        assert_eq!(
            wrap("acknowledge:\n  - warning: reached", 14, PLAIN),
            ["acknowledge:", "  - warning:", "  reached"]
        );
        assert_eq!(
            wrap("   = mend it or acknowledge it", 16, PLAIN),
            ["   = mend it or", "   acknowledge", "   it"]
        );
        assert_eq!(
            wrap("one\n\n  two", 10, PLAIN),
            ["one", "", "  two"],
            "an empty paragraph is an empty line"
        );
        assert_eq!(wrap("   ", 10, PLAIN), [""], "spaces alone are no word");
    }

    /// Technique: partition (the first line beside a label, later lines
    /// indented, a hanging step, a later paragraph's own spaces on top).
    /// Oracle: specification ([`Margins`]: the caller writes the first
    /// line's columns, the wrap every later line's).
    #[test]
    fn the_margins_place_the_first_line_beside_a_label_and_the_rest_under_the_step() {
        let labelled = Margins {
            first: 7,
            indent: 2,
            hang: 0,
        };
        assert_eq!(
            wrap("the file is refused here\n  --> gw.yaml", 20, labelled),
            ["the file is", "  refused here", "    --> gw.yaml"]
        );
        let hanging = Margins {
            first: 0,
            indent: 4,
            hang: 2,
        };
        assert_eq!(
            wrap("a b c d\n= e f g h", 9, hanging),
            ["a b c d", "    = e f", "      g h"],
            "a later paragraph at the indent, its continuation a step further"
        );
        assert_eq!(
            wrap("one two three", 9, hanging),
            ["one two", "      three"],
            "the first paragraph's continuation hangs from the indent too"
        );
    }

    /// Technique: partition (words on one line, on several, none).
    /// Oracle: specification ([`widest_word`]: a word ends at a space or a
    /// line's end).
    #[test]
    fn the_widest_word_is_measured_across_lines() {
        assert_eq!(widest_word("a /long/path b"), 10);
        assert_eq!(widest_word("short\nlongest"), 7);
        assert_eq!(
            widest_word("512\u{a0}MiB"),
            7,
            "a no-break space is in a word"
        );
        assert_eq!(widest_word(""), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the width and the margins, every word comes back whole
        /// and in its place: each paragraph's lines, their margins taken
        /// off and joined by the single spaces the breaks took, are the
        /// paragraph without its indentation; every line after the first
        /// stands at its margin; and a line wider than its room is one word
        /// that is.
        #[test]
        fn wrapping_never_cuts_a_word(
            paragraphs in proptest::collection::vec(
                (0_usize..4, proptest::collection::vec("[a-z/.:\u{a0}-]{1,30}", 0..12)),
                1..4,
            ),
            width in 0_usize..60,
            (first, indent, hang) in (0_usize..20, 0_usize..10, 0_usize..6),
        ) {
            let margins = Margins { first, indent, hang };
            let text: Vec<String> = paragraphs
                .iter()
                .map(|(lead, words)| format!("{}{}", " ".repeat(*lead), words.join(" ")))
                .collect();
            let lines = wrap(&text.join("\n"), width, margins);
            let mut at = 0;
            for (number, (lead, words)) in paragraphs.iter().enumerate() {
                let lead = if words.is_empty() { 0 } else { *lead };
                let own = if number == 0 { 0 } else { indent };
                let mut said = Vec::new();
                let mut index = 0;
                loop {
                    let line = &lines[at];
                    let margin = if index == 0 { own + lead } else { indent + lead + hang };
                    let before = if number == 0 && index == 0 { first } else { 0 };
                    prop_assert!(
                        words.is_empty() || line.starts_with(&" ".repeat(margin)),
                        "{:?} not at {}", line, margin
                    );
                    let text = line.get(margin.min(line.len())..).unwrap_or_default();
                    prop_assert!(!text.starts_with(' ') || words.is_empty(), "{:?}", line);
                    let room = width.saturating_sub(before + margin.max(own + lead)).max(1);
                    prop_assert!(
                        crate::width(text) <= room || !text.contains(' '),
                        "{:?} wider than {}", line, room
                    );
                    if !text.is_empty() {
                        said.push(text.to_owned());
                    }
                    at += 1;
                    index += 1;
                    if said.join(" ") == words.join(" ") {
                        break;
                    }
                    prop_assert!(at < lines.len(), "{:?} lost words of {:?}", lines, words);
                }
            }
            prop_assert_eq!(at, lines.len());
        }
    }
}
