// SPDX-License-Identifier: GPL-3.0-or-later

//! Duplicating the lines a selection touches and trimming the blanks lines
//! end in (roadmap M12.22): the module's arithmetic held to a text it is
//! applied to, as the program applies it to its buffer.

use atomos_text_editor_model::editing::{
    Lines, Place, duplicated, is_trailing_blank, occupied, touched, trailing_blanks,
};
use proptest::prelude::*;

/// A place on `line` at `column`.
const fn at(line: usize, column: usize) -> Place {
    Place { line, column }
}

/// The text of `lines`, each without its line end, joined by line feeds,
/// as `GtkTextBuffer` holds them.
fn joined(lines: &[String]) -> String {
    lines.join("\n")
}

/// The text of the lines `run` touches.
fn block(lines: &[String], run: Lines) -> String {
    joined(&lines[run.first..=run.last])
}

/// The text with `inserted` put at the end of line `last`: what the program
/// does to its buffer.
fn inserted_after(lines: &[String], last: usize, inserted: &str) -> String {
    let before = joined(&lines[..=last]);
    let after = &lines[last + 1..];
    if after.is_empty() {
        format!("{before}{inserted}")
    } else {
        format!("{before}{inserted}\n{}", joined(after))
    }
}

/// The lines of `text`, split at its line feeds.
fn lines_of(text: &str) -> Vec<String> {
    text.split('\n').map(str::to_owned).collect()
}

/// The text between two places of `lines`, in either order.
fn between(lines: &[String], one: Place, other: Place) -> String {
    let (start, end) = if one <= other {
        (one, other)
    } else {
        (other, one)
    };
    let offset = |place: Place| -> usize {
        lines[..place.line]
            .iter()
            .map(|line| line.chars().count() + 1)
            .sum::<usize>()
            + place.column
    };
    joined(lines)
        .chars()
        .skip(offset(start))
        .take(offset(end) - offset(start))
        .collect()
}

/// Requirement: M12.22, duplicate lines duplicates the cursor's line or
/// every line the selection touches, a selection ending at the first column
/// of a line not taking that line. Technique: equivalence partitioning of
/// selections -- a cursor, a selection within a line, across lines,
/// backwards, ending at a later line's first column, ending at its own
/// line's first column. Oracle: the lines a person selecting them sees
/// highlighted, written out.
#[test]
fn a_selection_touches_its_lines_but_a_line_it_only_reaches_the_start_of() {
    assert_eq!(touched(at(2, 3), at(2, 3)), Lines { first: 2, last: 2 });
    assert_eq!(touched(at(0, 0), at(0, 0)), Lines { first: 0, last: 0 });
    assert_eq!(touched(at(1, 1), at(1, 4)), Lines { first: 1, last: 1 });
    assert_eq!(touched(at(1, 1), at(3, 2)), Lines { first: 1, last: 3 });
    assert_eq!(touched(at(3, 2), at(1, 1)), Lines { first: 1, last: 3 });
    assert_eq!(touched(at(1, 0), at(3, 0)), Lines { first: 1, last: 2 });
    assert_eq!(touched(at(3, 0), at(1, 0)), Lines { first: 1, last: 2 });
    assert_eq!(touched(at(4, 0), at(4, 0)), Lines { first: 4, last: 4 });
    assert_eq!(Lines { first: 1, last: 3 }.count(), 3);
    assert_eq!(Lines { first: 5, last: 5 }.count(), 1);
}

/// Requirement: M12.22, the copy goes below the lines and the selection
/// moves onto it at the same place, the last line of a text and an empty
/// text duplicated as well as any other. Technique: boundary values -- an
/// empty text, a last line without a line end, a first line, a selection of
/// whole lines. Oracle: the texts and places worked out by hand.
#[test]
fn duplicating_puts_the_copy_below_and_moves_the_selection_onto_it() {
    let cases = [
        // text, insert, bound, the text after, insert and bound after.
        ("", at(0, 0), at(0, 0), "\n", at(1, 0), at(1, 0)),
        (
            "ab cd",
            at(0, 1),
            at(0, 1),
            "ab cd\nab cd",
            at(1, 1),
            at(1, 1),
        ),
        (
            "ab cd",
            at(0, 5),
            at(0, 5),
            "ab cd\nab cd",
            at(1, 5),
            at(1, 5),
        ),
        (
            "one\ntwo\nthree",
            at(1, 0),
            at(1, 2),
            "one\ntwo\ntwo\nthree",
            at(2, 0),
            at(2, 2),
        ),
        (
            "one\ntwo\nthree",
            at(0, 1),
            at(1, 1),
            "one\ntwo\none\ntwo\nthree",
            at(2, 1),
            at(3, 1),
        ),
        (
            "one\ntwo\nthree",
            at(2, 0),
            at(0, 0),
            "one\ntwo\none\ntwo\nthree",
            at(4, 0),
            at(2, 0),
        ),
        (
            "one\ntwo\n",
            at(1, 3),
            at(1, 3),
            "one\ntwo\ntwo\n",
            at(2, 3),
            at(2, 3),
        ),
        ("one\n", at(1, 0), at(1, 0), "one\n\n", at(2, 0), at(2, 0)),
    ];
    for (text, insert, bound, expected, insert_after, bound_after) in cases {
        let lines = lines_of(text);
        let run = touched(insert, bound);
        let duplication = duplicated(&block(&lines, run), run, insert, bound);
        assert_eq!(
            inserted_after(&lines, run.last, &duplication.inserted),
            expected,
            "{text:?} from {insert:?} to {bound:?}"
        );
        assert_eq!(
            (duplication.insert, duplication.bound),
            (insert_after, bound_after),
            "{text:?} from {insert:?} to {bound:?}"
        );
    }
}

/// Requirement: M12.22 and the decided reading of `EditorConfig`'s
/// `trim_trailing_whitespace`: spaces and tabs at a line's end are trimmed,
/// no other blank. Technique: equivalence partitioning of characters --
/// space, tab, the other Unicode blanks, a form feed, letters. Oracle: the
/// set the module's documentation names, Visual Studio Code's and Vim's.
#[test]
fn only_spaces_and_tabs_are_trailing_blanks() {
    assert!(is_trailing_blank(' '));
    assert!(is_trailing_blank('\t'));
    for other in ['\u{a0}', '\u{3000}', '\u{2009}', '\u{c}', '\u{b}', 'a', '.'] {
        assert!(!is_trailing_blank(other), "{other:?}");
    }
}

/// Requirement: M12.22, the trim command and trimming on save take the
/// trailing spaces and tabs of a line. Technique: boundary values -- no
/// blanks, blanks alone, blanks after text, a blank inside the line, a
/// letter beyond ASCII before the blanks, a blank that is no space or tab.
/// Oracle: the columns counted by hand.
#[test]
fn a_line_s_trailing_blanks_are_its_last_spaces_and_tabs() {
    assert_eq!(trailing_blanks(""), None);
    assert_eq!(trailing_blanks("text"), None);
    assert_eq!(trailing_blanks("a b"), None);
    assert_eq!(trailing_blanks("  "), Some(0..2));
    assert_eq!(trailing_blanks("text \t "), Some(4..7));
    assert_eq!(trailing_blanks("caf\u{e9}  "), Some(4..6));
    assert_eq!(trailing_blanks("end\u{a0}"), None);
}

/// Lines of letters, blanks and characters beyond ASCII.
fn lines() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec("[ab \t\u{e9}\u{a0}]{0,6}", 1..6)
}

/// A text's lines and two places within it.
fn selected() -> impl Strategy<Value = (Vec<String>, Place, Place)> {
    lines().prop_flat_map(|lines| {
        let place = {
            let lines = lines.clone();
            (0..lines.len()).prop_flat_map(move |line| {
                (Just(line), 0..=lines[line].chars().count())
                    .prop_map(|(line, column)| Place { line, column })
            })
        };
        (Just(lines), place.clone(), place)
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: M12.22, duplicating lines leaves the text with the
    /// lines touched repeated once below them and the selection on the
    /// copy, still within the text and selecting what it selected.
    /// Technique: property-based testing over texts and selections.
    /// Oracle: the text before with the block repeated, built independently
    /// line by line; the selected text read back from the text after.
    #[test]
    fn a_duplication_repeats_the_block_once_and_keeps_the_selection_within_the_text(
        (lines, insert, bound) in selected(),
    ) {
        let run = touched(insert, bound);
        prop_assert!(run.first <= run.last && run.last < lines.len());
        let duplication = duplicated(&block(&lines, run), run, insert, bound);
        let after = lines_of(&inserted_after(&lines, run.last, &duplication.inserted));
        let mut expected = lines[..=run.last].to_vec();
        expected.extend_from_slice(&lines[run.first..=run.last]);
        expected.extend_from_slice(&lines[run.last + 1..]);
        prop_assert_eq!(&after, &expected);
        for place in [duplication.insert, duplication.bound] {
            prop_assert!(place.line < after.len(), "{:?} beyond {} lines", place, after.len());
            prop_assert!(place.column <= after[place.line].chars().count(), "{:?}", place);
        }
        prop_assert_eq!(
            between(&after, duplication.insert, duplication.bound),
            between(&lines, insert, bound)
        );
    }

    /// Requirement: M12.22, trimming takes a line's trailing spaces and
    /// tabs and nothing else. Technique: property-based testing over lines.
    /// Oracle: the line kept is a prefix of the line, the part taken is
    /// spaces and tabs alone, and the line kept ends in neither.
    #[test]
    fn trimming_takes_the_trailing_spaces_and_tabs_and_nothing_else(
        line in "[ab \t\u{e9}\u{a0}]{0,12}",
    ) {
        let characters: Vec<char> = line.chars().collect();
        let range = trailing_blanks(&line).unwrap_or(characters.len()..characters.len());
        prop_assert_eq!(range.end, characters.len());
        prop_assert!(characters[range.clone()].iter().all(|character| is_trailing_blank(*character)));
        prop_assert!(!characters[..range.start].last().is_some_and(|character| is_trailing_blank(*character)));
        prop_assert_eq!(trailing_blanks(&line).is_none(), range.is_empty());
    }

    /// Requirement: M12.22 and the coordinator's decision of 2026-12-22, a
    /// save made by itself spares the lines the cursor and the selection
    /// occupy -- every line from the selection's start to its end, the
    /// end's line too where it stands at its first column -- and no other.
    /// Technique: property-based testing over texts and selections, either
    /// end first. Oracle: each line held exactly where the selected text
    /// read back from the text spans it or the cursor stands on it.
    #[test]
    fn a_cursor_and_a_selection_occupy_the_lines_they_span(
        (lines, insert, bound) in selected(),
    ) {
        let run = occupied(insert, bound);
        prop_assert_eq!(run, occupied(bound, insert), "either end first");
        let start = insert.min(bound);
        let spanned = between(&lines, insert, bound).split('\n').count();
        for line in 0..lines.len() {
            prop_assert_eq!(
                run.contains(line),
                start.line <= line && line < start.line + spanned,
                "line {}", line
            );
        }
        let touched_run = touched(insert, bound);
        prop_assert!(run.first == touched_run.first && run.last >= touched_run.last);
    }
}

/// Requirement: the coordinator's decision of 2026-12-22, a cursor alone
/// occupies its own line, and a selection that ends at a line's first
/// column occupies that line, which `touched` leaves out. Technique:
/// boundary value analysis at the first column. Oracle: the lines named by
/// the decision.
#[test]
fn a_selection_ending_at_a_line_s_start_occupies_that_line() {
    assert_eq!(occupied(at(2, 3), at(2, 3)), Lines { first: 2, last: 2 });
    assert_eq!(occupied(at(4, 0), at(1, 2)), Lines { first: 1, last: 4 });
    assert_eq!(touched(at(4, 0), at(1, 2)), Lines { first: 1, last: 3 });
    let run = occupied(at(1, 2), at(4, 0));
    assert!(!run.contains(0));
    assert!(run.contains(1) && run.contains(4));
    assert!(!run.contains(5));
}
