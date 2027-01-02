// SPDX-License-Identifier: GPL-3.0-or-later

//! The bidirectional text of the rows a view shows, as VTE 0.80.1's
//! bidi.cc and ringview.cc lay them out: explicit and implicit paragraphs
//! in each direction, set or detected, their context beyond the view,
//! box drawing mirrored, the joining forms of letters, and the arrow keys
//! swapped; every case of Unicode's `BidiCharacterTest.txt` the terminal's
//! cells can hold, resolved through the emulator; and, whatever the rows
//! hold, a visual order that is a permutation of the logical one and maps
//! back to it.

use atomos_terminal_emulator::bidi::BidiRow;
use atomos_terminal_emulator::ringview::RingView;
use atomos_terminal_emulator::terminal::{Size, Terminal};
use atomos_text::joining::Form;
use proptest::prelude::*;

/// A terminal of `columns` and `rows`, no history, fed `input`.
fn terminal(columns: u16, rows: u16, input: &str) -> Terminal {
    let mut terminal = Terminal::new(Size::new(columns, rows).unwrap(), 0);
    terminal.feed(input.as_bytes());
    terminal
}

/// The layout of `count` rows of `terminal` from `first`.
fn view(terminal: &mut Terminal, first: i64, count: usize) -> RingView {
    let mut view = RingView::new();
    terminal.update_ring_view(&mut view, first, count);
    view
}

/// The logical column of each visual column of the row `row`, alone in a
/// view.
fn order(terminal: &mut Terminal, row: i64) -> Vec<i64> {
    let view = view(terminal, row, 1);
    let layout = view.row(row).expect("the row laid out");
    (0..terminal.columns())
        .map(|col| layout.vis2log(col))
        .collect()
}

/// Verifies: REQ-TERMINAL-19. Technique: specification (VTE's own worked
/// example). Oracle: VTE 0.80.1's bidi.cc (the comment of
/// `implicit_paragraph`: "A", the Hebrew word Shalom with its points, "12",
/// a full-width less-than and Alef, shown "Ax>12oi7w").
#[test]
fn vte_s_own_example_is_laid_out_as_bidi_cc_lays_it_out() {
    let mut terminal = terminal(
        10,
        3,
        "A\u{5e9}\u{5b8}\u{5c1}\u{5dc}\u{5d5}\u{5b9}\u{5dd}12\u{ff1c}\u{5d0}",
    );
    assert_eq!(order(&mut terminal, 0), [0, 9, 8, 7, 5, 6, 4, 3, 2, 1]);
    let view = view(&mut terminal, 0, 1);
    let layout = view.row(0).expect("the row laid out");
    assert!(!layout.base_is_rtl());
    assert!(layout.has_foreign());
    let rtl: Vec<bool> = (0..10).map(|col| layout.vis_is_rtl(col)).collect();
    assert_eq!(
        rtl,
        [
            false, true, true, true, false, false, true, true, true, true
        ]
    );
    assert!(layout.log_is_rtl(9) && !layout.log_is_rtl(5));
    assert_eq!(layout.log2vis(8), 2);
    // The less-than sign, right to left, is shown mirrored.
    assert_eq!(layout.vis_mirror(2, '\u{ff1c}'), '\u{ff1e}');
    assert_eq!(layout.vis_mirror(0, '<'), '<');
    assert_eq!(view.row(1), None);
    assert_eq!(view.row(-1), None);
}

/// Verifies: REQ-TERMINAL-19. Technique: partition (explicit left to
/// right, explicit right to left; a column beyond the row). Oracle: VTE
/// 0.80.1's bidi.cc (`explicit_line`; `log2vis` and `vis2log` mirror an
/// offscreen column in a right-to-left row).
#[test]
fn an_explicit_row_is_shown_as_written_or_mirrored_whole() {
    let mut left = terminal(6, 2, "\x1b[8l\u{5d0}\u{5d1}c");
    assert_eq!(order(&mut left, 0), [0, 1, 2, 3, 4, 5]);
    let view_left = view(&mut left, 0, 1);
    let layout = view_left.row(0).expect("the row laid out");
    assert!(!layout.vis_is_rtl(0) && !layout.base_is_rtl() && !layout.has_foreign());
    assert_eq!((layout.log2vis(7), layout.vis2log(-1)), (7, -1));
    let mut right = terminal(6, 2, "\x1b[8l\x1b[2 kab(c");
    assert_eq!(order(&mut right, 0), [5, 4, 3, 2, 1, 0]);
    let view_right = view(&mut right, 0, 1);
    let layout = view_right.row(0).expect("the row laid out");
    assert!(layout.base_is_rtl() && layout.vis_is_rtl(0) && layout.vis_is_rtl(9));
    assert_eq!((layout.log2vis(-1), layout.vis2log(6)), (6, -1));
    // The parenthesis, logical column 2, is shown at 3, mirrored.
    assert_eq!(layout.vis_mirror(3, '('), ')');
    assert_eq!(layout.vis_form(3), None);
}

/// Verifies: REQ-TERMINAL-19. Technique: partition (a right-to-left
/// paragraph with Latin in it; numbers in it; a wide character in it; an
/// erased cell between letters). Oracle: specification (Unicode Standard
/// Annex 9, W1 to L2; the unused columns on the left of a right-to-left
/// row, bidi.cc).
#[test]
fn an_implicit_row_is_reordered_by_the_algorithm() {
    let mut mixed = terminal(8, 2, "\x1b[2 kab \u{5d0}\u{5d1}");
    assert_eq!(order(&mut mixed, 0), [7, 6, 5, 4, 3, 2, 0, 1]);
    let mut numbers = terminal(8, 2, "\x1b[2 k123");
    assert_eq!(order(&mut numbers, 0), [7, 6, 5, 4, 3, 0, 1, 2]);
    let view_numbers = view(&mut numbers, 0, 1);
    let layout = view_numbers.row(0).expect("the row laid out");
    assert!(layout.base_is_rtl() && layout.has_foreign() && !layout.vis_is_rtl(5));
    let mut wide = terminal(5, 2, "\x1b[2 k\u{5d0}\u{4e2d}");
    assert_eq!(order(&mut wide, 0), [4, 3, 1, 2, 0]);
    let mut erased = terminal(8, 2, "\u{5d0}\x1b[3C\u{5d1}");
    assert_eq!(order(&mut erased, 0), [4, 3, 2, 1, 0, 5, 6, 7]);
    let mut uniform = terminal(4, 2, "\x1b[2 k\u{5d0}");
    let view_uniform = view(&mut uniform, 0, 1);
    assert!(!view_uniform.row(0).is_some_and(BidiRow::has_foreign));
}

/// Verifies: REQ-TERMINAL-19. Technique: partition (mode 2501 with a
/// Hebrew first strong character, a Latin one, and none under each set
/// direction). Oracle: VTE 0.80.1's bidi.cc (`FRIBIDI_PAR_WRTL` and
/// `FRIBIDI_PAR_WLTR`: the first strong character's direction, the one set
/// where there is none).
#[test]
fn a_detected_paragraph_takes_its_first_strong_character_s_direction() {
    let mut terminal = terminal(
        8,
        4,
        "\x1b[?2501h\u{5d0}bc\r\nabc\r\n\x1b[2 k123\r\n\x1b[1 k!!",
    );
    let view = view(&mut terminal, 0, 4);
    let base = |row| view.row(row).map(BidiRow::base_is_rtl);
    assert_eq!(
        [base(0), base(1), base(2), base(3)],
        [Some(true), Some(false), Some(true), Some(false)]
    );
    assert_eq!(order(&mut terminal, 2), [7, 6, 5, 4, 3, 0, 1, 2]);
}

/// Verifies: REQ-TERMINAL-19. Technique: state transition (a paragraph
/// wrapped over rows, shown whole and in part; its direction detected
/// from a row above the view). Oracle: VTE 0.80.1's ringview.cc (the
/// context rows read up to a hard line end) and bidi.cc (each row a line
/// of its paragraph).
#[test]
fn a_wrapped_paragraph_is_resolved_whole_whatever_part_is_shown() {
    let mut hebrew = terminal(
        5,
        4,
        "\u{5d0}\u{5d1}\u{5d2}\u{5d3}\u{5d4}\u{5d5}\u{5d6}\u{5d7}\u{5d8}\u{5d9}",
    );
    let whole = view(&mut hebrew, 0, 2);
    let part = view(&mut hebrew, 1, 1);
    for view in [&whole, &part] {
        let layout = view.row(1).expect("the row laid out");
        let shown: Vec<i64> = (0..5).map(|col| layout.vis2log(col)).collect();
        assert_eq!(shown, [4, 3, 2, 1, 0]);
    }
    assert_eq!(order(&mut hebrew, 0), [4, 3, 2, 1, 0]);
    // Detected right to left by its first row, which the view of the
    // second leaves out.
    let mut detected = terminal(5, 4, "\x1b[?2501h\u{5d0}bcdefghij");
    let second = view(&mut detected, 1, 1);
    let layout = second.row(1).expect("the row laid out");
    assert!(layout.base_is_rtl());
    assert_eq!(layout.vis2log(0), 0);
    // A view whose first row lies above the screen sees empty rows there.
    let above = view(&mut detected, -2, 3);
    assert_eq!(above.row(-2).map(|layout| layout.vis2log(1)), Some(1));
    assert!(above.row(0).is_some_and(BidiRow::base_is_rtl));
}

/// Verifies: REQ-TERMINAL-19. Technique: boundary (a paragraph of 500
/// rows and one of 501). Oracle: VTE 0.80.1's bidi.cc and ringview.cc
/// (`VTE_RINGVIEW_PARAGRAPH_LENGTH_MAX`: a longer paragraph is shown
/// explicitly).
#[test]
fn a_paragraph_longer_than_vte_s_bound_is_shown_explicitly() {
    let letters = |count| "\u{5d0}".repeat(count);
    let mut within = terminal(2, 502, &letters(1000));
    assert_eq!(order(&mut within, 0), [1, 0]);
    let mut beyond = terminal(2, 502, &letters(1002));
    assert_eq!(order(&mut beyond, 0), [0, 1]);
    assert_eq!(order(&mut beyond, 500), [0, 1]);
}

/// Verifies: REQ-TERMINAL-19. Technique: partition (box drawing with mode
/// 2500 and without, in a right-to-left cell and a left-to-right one).
/// Oracle: VTE 0.80.1's bidi.cc (`vte_bidi_get_mirror_char`'s table of
/// U+2500 to U+257F).
#[test]
fn box_drawing_is_mirrored_in_a_paragraph_of_mode_2500_alone() {
    let mut mirrored = terminal(
        4,
        3,
        "\x1b[8l\x1b[2 k\x1b[?2500h\u{250c}\u{2500}\u{2510}\r\n\x1b[?2500l\u{250c}",
    );
    let view = view(&mut mirrored, 0, 2);
    let first = view.row(0).expect("the row laid out");
    // The corner at logical column 0 stands at visual column 3.
    assert_eq!(first.vis_mirror(3, '\u{250c}'), '\u{2510}');
    assert_eq!(first.vis_mirror(2, '\u{2500}'), '\u{2500}');
    assert_eq!(first.vis_mirror(3, '\u{2570}'), '\u{256f}');
    let second = view.row(1).expect("the row laid out");
    assert_eq!(second.vis_mirror(3, '\u{250c}'), '\u{250c}');
    assert_eq!(second.vis_mirror(3, '['), ']');
    assert_eq!(second.vis_mirror(3, 'a'), 'a');
}

/// Verifies: REQ-TERMINAL-19, REQ-TEXT-7. Technique: partition (a word in
/// implicit mode, one written in visual order in explicit mode, beside a
/// Hebrew word that takes no form). Oracle: specification (the Unicode
/// Standard, section 9.2: seen, lam, alef and meem join as
/// initial, medial, final and isolated).
#[test]
fn the_letters_of_a_word_take_their_joining_forms() {
    let mut implicit = terminal(10, 2, "\u{633}\u{644}\u{627}\u{645}");
    assert_eq!(&order(&mut implicit, 0)[..5], [3, 2, 1, 0, 4]);
    let shown = view(&mut implicit, 0, 1);
    let layout = shown.row(0).expect("the row laid out");
    let forms: Vec<Option<Form>> = (0..5).map(|col| layout.vis_form(col)).collect();
    assert_eq!(
        forms,
        [
            Some(Form::Isolated),
            Some(Form::Final),
            Some(Form::Medial),
            Some(Form::Initial),
            None
        ]
    );
    assert_eq!(layout.vis_form(-1), None);
    // In visual order, right to left as read, beside a Hebrew word.
    let mut explicit = terminal(10, 2, "\x1b[8l\u{5d0}\u{5d1} \u{645}\u{627}\u{644}\u{633}");
    let shown = view(&mut explicit, 0, 1);
    let layout = shown.row(0).expect("the row laid out");
    let forms: Vec<Option<Form>> = (0..8).map(|col| layout.vis_form(col)).collect();
    assert_eq!(
        forms,
        [
            None,
            None,
            None,
            Some(Form::Isolated),
            Some(Form::Final),
            Some(Form::Medial),
            Some(Form::Initial),
            None
        ]
    );
    assert_eq!(layout.vis2log(3), 3);
    // Explicit right to left: the letters are shown mirrored and joined
    // as read.
    let mut mirrored = terminal(4, 2, "\x1b[8l\x1b[2 k\u{628}\u{628}");
    let shown = view(&mut mirrored, 0, 1);
    let layout = shown.row(0).expect("the row laid out");
    assert_eq!(
        (layout.vis_form(3), layout.vis_form(2)),
        (Some(Form::Initial), Some(Form::Final))
    );
}

/// The joining forms of the visual columns `columns` of the row `row`.
fn forms(terminal: &mut Terminal, row: i64, columns: std::ops::Range<i64>) -> Vec<Option<Form>> {
    let view = view(terminal, row, 1);
    let layout = view.row(row).expect("the row laid out");
    columns.map(|col| layout.vis_form(col)).collect()
}

/// Verifies: REQ-TERMINAL-19, REQ-TEXT-7. Technique: partition (Mongolian
/// in a paragraph of no right-to-left text, implicit and explicit; Arabic
/// joined across a soft wrap; Arabic an override sets left to right).
/// Oracle: specification (the Unicode Standard, section 9.2: MA, O and NGA
/// are dual-joining and join as initial, medial and final in the order
/// they are written; a paragraph's letters join across its rows, as VTE
/// shapes the paragraph whole; a letter shown against its script's
/// direction takes no form, as VTE's left-to-right shortcut shapes none).
#[test]
fn letters_join_in_either_direction_across_rows_and_not_against_their_script() {
    let mongolian = "\u{182e}\u{1823}\u{1829}";
    let expected = [
        Some(Form::Initial),
        Some(Form::Medial),
        Some(Form::Final),
        None,
    ];
    assert_eq!(forms(&mut terminal(6, 2, mongolian), 0, 0..4), expected);
    let mut explicit = terminal(6, 2, &format!("\x1b[8l{mongolian}"));
    assert_eq!(forms(&mut explicit, 0, 0..4), expected);
    assert_eq!(order(&mut explicit, 0), [0, 1, 2, 3, 4, 5]);
    // BEH BEH BEH BEH over two rows of two columns: the paragraph's first
    // letter initial, its last final, each row reversed.
    let mut wrapped = terminal(2, 3, "\u{628}\u{628}\u{628}\u{628}");
    assert_eq!(
        forms(&mut wrapped, 0, 0..2),
        [Some(Form::Medial), Some(Form::Initial)]
    );
    assert_eq!(
        forms(&mut wrapped, 1, 0..2),
        [Some(Form::Final), Some(Form::Medial)]
    );
    // "a", LEFT-TO-RIGHT OVERRIDE (a mark of its cell), BEH BEH: shown
    // left to right, not joined.
    let mut overridden = terminal(6, 2, "a\u{202d}\u{628}\u{628}");
    assert_eq!(forms(&mut overridden, 0, 0..3), [None, None, None]);
    assert_eq!(order(&mut overridden, 0), [0, 1, 2, 3, 4, 5]);
}

/// Verifies: REQ-TERMINAL-20. Technique: decision-table (mode 1243 as it
/// starts, reset and set; the direction set, detected right to left and
/// left to right, in explicit mode; the cursor moved below the text, where
/// no row is yet, with detection off and on). Oracle: VTE 0.80.1's vte.cc
/// (the keypress handling under `VTE_BIDI_SWAP_ARROW_KEYS`; the cursor's
/// row made by `ensure_row` with the terminal's flags, and an empty
/// paragraph detected as the direction set).
#[test]
fn the_arrow_keys_are_swapped_in_a_right_to_left_paragraph_under_mode_1243() {
    let swaps = |input: &str| terminal(8, 8, input).swaps_arrow_keys();
    assert!(swaps("\x1b[2 k\u{5d0}"), "mode 1243 is set at the start");
    assert!(!swaps("\x1b[?1243l\x1b[2 k\u{5d0}"));
    assert!(!swaps("\x1b[?1243ha"));
    assert!(swaps("\x1b[?1243h\x1b[2 ka"));
    assert!(swaps("\x1b[?1243h\x1b[?2501h\u{5d0}"));
    assert!(!swaps("\x1b[?1243h\x1b[?2501ha"));
    assert!(!swaps("\x1b[8l\x1b[?1243h\x1b[?2501h\u{5d0}"));
    assert!(swaps("\x1b[?1243h\x1b[6H\x1b[2 k"));
    assert!(!swaps("\x1b[?1243h\x1b[6H"));
    assert!(swaps("\x1b[?1243h\x1b[?2501h\x1b[2 k\x1b[6H"));
    assert!(!swaps("\x1b[?1243h\x1b[?2501h\x1b[6H"));
}

/// The characters of a case of `BidiCharacterTest.txt`.
fn characters(codes: &str) -> String {
    codes
        .split_whitespace()
        .map(|code| {
            u32::from_str_radix(code, 16)
                .ok()
                .and_then(char::from_u32)
                .unwrap_or_else(|| panic!("a character: {code}"))
        })
        .collect()
}

/// Verifies: REQ-TEXT-3, REQ-TERMINAL-19. Technique: exhaustive (every
/// case of Unicode's file of the tree's version whose characters the
/// terminal gives a cell each, in one row). Oracle: specification
/// (Unicode Standard Annex 9 of Unicode 18.0.0, `BidiCharacterTest.txt`:
/// the paragraph's direction, each character's direction and the order
/// the row shows them in).
#[test]
fn every_case_of_bidi_character_test_a_row_can_hold_is_shown_as_the_file_says() {
    let path = format!(
        "{}/../atomos-terminal-text/data/character-database/BidiCharacterTest.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let file = std::fs::read_to_string(&path).expect(&path);
    let (mut count, mut applied) = (0, 0);
    let mut failed = Vec::new();
    for (index, line) in file.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        count += 1;
        let fields: Vec<&str> = line.split(';').collect();
        let [codes, direction, paragraph, levels, written_order] = fields[..] else {
            panic!("a case of five fields, line {}", index + 1);
        };
        let text = characters(codes);
        let setting = match direction {
            "0" => "",
            "1" => "\x1b[2 k",
            _ => "\x1b[?2501h",
        };
        let mut terminal = terminal(256, 2, &format!("{setting}{text}"));
        // The columns of each character's cell, where each has its own.
        let row = terminal.row(0).expect("the row written").clone();
        let columns: Vec<i64> = (0_i64..)
            .zip(row.cells())
            .filter(|(_, cell)| !cell.attr.fragment())
            .map(|(column, _)| column)
            .collect();
        if terminal.text(0) != text || columns.len() != text.chars().count() {
            continue;
        }
        applied += 1;
        let view = view(&mut terminal, 0, 1);
        let layout = view.row(0).expect("the row laid out");
        let levels: Vec<Option<u8>> = levels
            .split_whitespace()
            .map(|level| level.parse().ok())
            .collect();
        let mut shown: Vec<(i64, usize)> = Vec::new();
        let mut wrong = layout.base_is_rtl() != (paragraph == "1");
        for (at, &column) in columns.iter().enumerate() {
            let end = columns
                .get(at + 1)
                .copied()
                .unwrap_or(i64::try_from(row.len()).unwrap_or(0));
            let left = (column..end)
                .map(|col| layout.log2vis(col))
                .min()
                .unwrap_or(0);
            if let Some(Some(level)) = levels.get(at) {
                wrong |= layout.vis_is_rtl(left) != (level % 2 == 1);
                shown.push((left, at));
            }
        }
        shown.sort_unstable();
        let found: Vec<String> = shown.iter().map(|(_, at)| at.to_string()).collect();
        wrong |= found.join(" ") != written_order.trim();
        if wrong {
            failed.push(format!("line {}: {line}", index + 1));
        }
    }
    assert_eq!(count, 91_707, "the cases of BidiCharacterTest 18.0.0");
    assert!(
        failed.is_empty(),
        "{} of {applied} failed, the first: {:#?}",
        failed.len(),
        failed.get(..20).unwrap_or(&failed)
    );
    assert_eq!(applied, 91_586, "the cases a row can hold");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-19, REQ-TERMINAL-2. Technique: property.
    /// Oracle: the logical row: whatever the rows hold, in whichever mode,
    /// direction and size, each row a view shows is a permutation of its
    /// columns, and the cells read in visual order and mapped back are the
    /// row's own, a wide character's two cells side by side.
    #[test]
    fn the_visual_order_of_a_row_is_a_permutation_that_maps_back(
        pieces in proptest::collection::vec(proptest::sample::select(vec![
            "a", "b", "1", "2", "(", ")", "[", " ", "\u{5d0}", "\u{5d1}", "\u{627}", "\u{628}",
            "\u{644}", "\u{64e}", "\u{300}", "\u{4e2d}", "\u{ff1c}", "\u{200d}", "\u{200c}",
            "\u{202b}", "\u{2067}", "\u{2069}", "\u{2029}", "\u{2500}", "\u{250c}", "\u{ad}",
            "\r\n", "\x1b[8l", "\x1b[8h", "\x1b[2 k", "\x1b[1 k", "\x1b[?2501h", "\x1b[?2501l",
            "\x1b[?2500h", "\x1b[3C", "\x1b[H", "\x1b[2;3H",
        ]), 0..80),
        columns in 2_u16..12,
        rows in 1_u16..5,
        narrower in 0_u16..3,
        first in -2_i64..6,
        count in 1_usize..6,
    ) {
        let mut terminal = terminal(columns, rows, &pieces.concat());
        // Narrowed, the rows are cut at the new edge (departure 53).
        let columns = columns.saturating_sub(narrower).max(2);
        terminal.resize(Size::new(columns, rows).unwrap());
        let view = view(&mut terminal, first, count);
        let width = i64::from(columns);
        for row in first..first + i64::try_from(count).unwrap_or(0) {
            let layout = view.row(row).expect("each row of the view laid out");
            let mut seen: Vec<i64> = (0..width).map(|col| layout.vis2log(col)).collect();
            for col in 0..width {
                prop_assert_eq!(layout.log2vis(layout.vis2log(col)), col);
            }
            seen.sort_unstable();
            prop_assert_eq!(seen, (0..width).collect::<Vec<_>>());
            let cells = terminal.row(row).map_or_else(Vec::new, |data| data.cells().to_vec());
            let visual: Vec<_> = (0..width)
                .map(|col| usize::try_from(layout.vis2log(col)).ok().and_then(|at| cells.get(at)))
                .collect();
            for (col, cell) in (0_i64..).zip(cells.iter()).take(usize::from(columns)) {
                let back = usize::try_from(layout.log2vis(col)).ok().and_then(|at| visual.get(at)).copied().flatten();
                prop_assert_eq!(back, Some(cell));
                if cell.attr.fragment() && col > 0 {
                    prop_assert_eq!((layout.log2vis(col) - layout.log2vis(col - 1)).abs(), 1);
                }
            }
        }
    }
}
