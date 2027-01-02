// SPDX-License-Identifier: GPL-3.0-or-later

//! What a cell holds and how wide it is: VTE's rule, a character of no
//! width joined to the cell before it, and mode 2027's, an addition past
//! VTE 0.80.1 after contour's terminal-unicode-core, every character that
//! continues an extended grapheme cluster (Unicode Standard Annex 29)
//! joined to that cluster's cell, two columns wide where its text asks.

use atomos_terminal_emulator::modes::PrivateMode;
use atomos_terminal_emulator::terminal::{Position, Terminal};
use proptest::prelude::{any, proptest};

/// MAN, ZERO WIDTH JOINER, WOMAN: one emoji of two.
const COUPLE: &str = "\u{1f468}\u{200d}\u{1f469}";

/// HEAVY BLACK HEART, an emoji of text presentation, and VARIATION
/// SELECTOR-16, which asks for it as an emoji.
const HEART: &str = "\u{2764}\u{fe0f}";

/// REGIONAL INDICATOR SYMBOL LETTERS D and E: a flag.
const FLAG: &str = "\u{1f1e9}\u{1f1ea}";

/// A terminal of 10 columns, mode 2027 set if `clustering`.
fn fresh(clustering: bool) -> Terminal {
    let mut terminal = Terminal::new(10, 3, 0);
    if clustering {
        terminal.feed(b"\x1b[?2027h");
        assert!(terminal.private_mode(PrivateMode::GraphemeClustering));
    }
    terminal
}

/// The columns the cell at `col` of the first row takes.
fn columns(terminal: &Terminal, col: i64) -> u32 {
    terminal.cell(0, col).map_or(0, |cell| cell.attr.columns())
}

/// Verifies: REQ-TERMINAL-6. Technique: partition. Oracle: VTE 0.80.1's
/// `insert_char`, a combining mark joined to the cell before it.
#[test]
fn a_combining_mark_joins_the_cell_before_it() {
    for clustering in [false, true] {
        let mut terminal = fresh(clustering);
        terminal.feed("e\u{301}x".as_bytes());
        assert_eq!(terminal.text(0), "e\u{301}x");
        assert_eq!(columns(&terminal, 0), 1);
        assert_eq!(terminal.cursor(), Position { row: 0, col: 2 });
    }
}

/// Verifies: REQ-TERMINAL-6. Technique: partition. Oracle: VTE 0.80.1's
/// rule, per code point: the joiner joins the man's cell, the woman takes
/// cells of her own.
#[test]
fn without_mode_2027_each_code_point_keeps_its_width() {
    let mut terminal = fresh(false);
    terminal.feed(COUPLE.as_bytes());
    assert_eq!(terminal.cursor().col, 4);
    terminal.feed(b"\r\n");
    terminal.feed(HEART.as_bytes());
    assert_eq!(terminal.cursor().col, 1);
    terminal.feed(b"\r\n");
    terminal.feed(FLAG.as_bytes());
    assert_eq!(terminal.cursor().col, 4);
}

/// Verifies: REQ-TERMINAL-6, REQ-TERMINAL-8. Technique: partition. Oracle:
/// Unicode Standard Annex 29 (GB11, GB9, GB12) and terminal-unicode-core:
/// a cluster takes one cell of the cluster's width.
#[test]
fn with_mode_2027_a_cluster_is_one_cell() {
    let mut terminal = fresh(true);
    terminal.feed(COUPLE.as_bytes());
    assert_eq!(terminal.text(0), COUPLE);
    assert_eq!(columns(&terminal, 0), 2);
    assert_eq!(terminal.cursor().col, 2);
    terminal.feed(HEART.as_bytes());
    assert_eq!(
        columns(&terminal, 2),
        2,
        "VARIATION SELECTOR-16 widens the heart"
    );
    assert_eq!(terminal.cursor().col, 4);
    terminal.feed(FLAG.as_bytes());
    assert_eq!(columns(&terminal, 4), 2);
    assert_eq!(terminal.cursor().col, 6);
    assert_eq!(terminal.text(0), format!("{COUPLE}{HEART}{FLAG}"));
}

/// Verifies: REQ-TERMINAL-6, REQ-TERMINAL-8. Technique: boundary. Oracle:
/// the addition's rule: a cluster widens only where the row has room.
#[test]
fn a_cluster_at_the_last_column_stays_narrow() {
    let mut terminal = fresh(true);
    terminal.feed(b"\x1b[10G");
    terminal.feed(HEART.as_bytes());
    assert_eq!(columns(&terminal, 9), 1);
    assert_eq!(terminal.cursor().col, 10);
}

/// Verifies: REQ-TERMINAL-6, REQ-TERMINAL-8. Technique: boundary. Oracle:
/// the addition's rule, after VTE's for a wide character (`vte.cc:3343`):
/// a cluster widens only within the right margin it stands inside, and
/// the next character wraps at the margin.
#[test]
fn a_cluster_at_the_right_margin_stays_narrow() {
    let mut terminal = fresh(true);
    terminal.feed("\x1b[?69h\x1b[1;10s\x1b[1;10H\u{263a}\u{fe0f}z".as_bytes());
    assert_eq!(columns(&terminal, 9), 1);
    assert_eq!(terminal.text(1), "z");
}

/// Verifies: REQ-TERMINAL-6, REQ-TERMINAL-8. Technique: boundary. Oracle:
/// the addition's rule, after VTE's for a wide character (`vte.cc:3340`):
/// right of the right margin, a cluster widens up to the screen's edge.
#[test]
fn a_cluster_right_of_the_right_margin_widens_to_the_edge() {
    let mut terminal = fresh(true);
    terminal.feed("\x1b[?69h\x1b[1;5s\x1b[1;8H".as_bytes());
    terminal.feed(HEART.as_bytes());
    assert_eq!(columns(&terminal, 7), 2);
    assert_eq!(terminal.cursor().col, 9);
}

/// Verifies: REQ-TERMINAL-6, REQ-TERMINAL-8, REQ-TERMINAL-1. Technique:
/// state transition. Oracle: Unicode Standard Annex 29 (`GB9b`: no
/// boundary after a prepended concatenation mark) and VTE 0.80.1's end of
/// stream: the U+FFFD that ends the input joins the cluster before it.
#[test]
fn the_end_of_input_joins_the_cluster_before_it() {
    let mut terminal = fresh(true);
    // MALAYALAM LETTER DOT REPH, of Grapheme_Cluster_Break Prepend.
    terminal.feed("\u{d4e}".as_bytes());
    terminal.feed(b"\xe2");
    terminal.feed_end();
    let text = terminal
        .shown_row(0)
        .map_or_else(String::new, |row| row.cell_text(0).to_owned());
    assert_eq!(text, "\u{d4e}\u{fffd}");
    assert_eq!(terminal.text(0), "\u{d4e}\u{fffd}");
}

/// Verifies: REQ-TERMINAL-6, REQ-TERMINAL-8. Technique: state transition.
/// Oracle: the addition's rule: a function between two characters ends
/// the cluster, and resetting the mode brings VTE's rule back.
#[test]
fn a_function_between_ends_the_cluster_and_the_mode_resets() {
    let mut terminal = fresh(true);
    terminal.feed("\u{1f468}\x1b[m\u{200d}\u{1f469}".as_bytes());
    assert_eq!(
        terminal.cursor().col,
        4,
        "the joiner joins by VTE's rule; the woman stands apart"
    );
    let mut terminal = fresh(true);
    terminal.feed(b"\x1b[?2027l");
    terminal.feed(FLAG.as_bytes());
    assert_eq!(terminal.cursor().col, 4);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-6, REQ-TERMINAL-2. Technique: property.
    /// Oracle: the screen's bounds: whatever is written in mode 2027, the
    /// cursor stays on the screen and no cell is wider than two.
    #[test]
    fn clusters_stay_on_the_screen(text in any::<String>()) {
        let mut terminal = fresh(true);
        terminal.feed(text.as_bytes());
        let cursor = terminal.cursor();
        assert!((0..=10).contains(&cursor.col));
        assert!((0..3).contains(&cursor.row));
        for row in 0..3 {
            for col in 0..10 {
                if let Some(cell) = terminal.cell(row, col) {
                    assert!(cell.attr.columns() <= 2);
                }
            }
        }
    }
}
