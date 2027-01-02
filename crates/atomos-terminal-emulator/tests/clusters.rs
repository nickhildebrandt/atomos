// SPDX-License-Identifier: GPL-3.0-or-later

//! What a cell holds and how wide it is: VTE's rule, a character of no
//! width joined to the cell before it, each code point counted on its own
//! (the terminal counts one character at a time, D-20270101-2317); and the
//! table of a terminal's clusters, a character and its marks each,
//! collected once full and emptied by RIS.

mod common;

use atomos_terminal_emulator::cluster::CLUSTERS_MAX;
use atomos_terminal_emulator::terminal::{Position, Size, Terminal};

use common::cell_text;

/// MAN, ZERO WIDTH JOINER, WOMAN: one emoji of two.
const COUPLE: &str = "\u{1f468}\u{200d}\u{1f469}";

/// HEAVY BLACK HEART, an emoji of text presentation, and VARIATION
/// SELECTOR-16, which asks for it as an emoji.
const HEART: &str = "\u{2764}\u{fe0f}";

/// REGIONAL INDICATOR SYMBOL LETTERS D and E: a flag.
const FLAG: &str = "\u{1f1e9}\u{1f1ea}";

/// A terminal of `columns` and `rows`, keeping no history.
fn without_history(columns: u16, rows: u16) -> Terminal {
    Terminal::new(Size::new(columns, rows).unwrap(), 0)
}

/// The columns the cell at `col` of the first row takes.
fn columns(terminal: &Terminal, col: i64) -> u32 {
    terminal.cell(0, col).map_or(0, |cell| cell.attr.columns())
}

/// Verifies: REQ-TERMINAL-6. Technique: partition. Oracle: VTE 0.80.1's
/// `insert_char`, a combining mark joined to the cell before it.
#[test]
fn a_combining_mark_joins_the_cell_before_it() {
    let mut terminal = without_history(10, 3);
    terminal.feed("e\u{301}x".as_bytes());
    assert_eq!(terminal.text(0), "e\u{301}x");
    assert_eq!(columns(&terminal, 0), 1);
    assert_eq!(terminal.cursor(), Position { row: 0, col: 2 });
}

/// Verifies: REQ-TERMINAL-6. Technique: partition. Oracle: VTE 0.80.1's
/// rule, per code point: the joiner joins the man's cell, the woman takes
/// cells of her own; the selector joins the heart, which stays narrow; each
/// regional indicator takes its own cells.
#[test]
fn each_code_point_keeps_its_width() {
    let mut terminal = without_history(10, 3);
    terminal.feed(COUPLE.as_bytes());
    assert_eq!(terminal.cursor().col, 4);
    terminal.feed(b"\r\n");
    terminal.feed(HEART.as_bytes());
    assert_eq!(terminal.cursor().col, 1);
    terminal.feed(b"\r\n");
    terminal.feed(FLAG.as_bytes());
    assert_eq!(terminal.cursor().col, 4);
    assert_eq!(terminal.text(1), HEART);
}

/// Verifies: REQ-TERMINAL-21, REQ-TERMINAL-6. Technique: boundary.
/// Oracle: departure 54 of the port's page (archreview-r192 R192-5 filled
/// VTE's table of 100,000 for the terminal's life): past the table's
/// bound in pairs of a character and a mark, each written over, a new
/// cluster still shows its marks, and no mark is refused.
#[test]
fn past_the_table_s_bound_a_new_cluster_shows_its_marks() {
    let mut terminal = without_history(10, 3);
    let mut text = String::new();
    for number in 0..=u32::try_from(CLUSTERS_MAX).unwrap() {
        text.push(char::from_u32(0x4e00 + number / 100).unwrap());
        text.push(char::from_u32(0x300 + number % 100).unwrap());
    }
    terminal.feed(text.as_bytes());
    terminal.feed("\x1b[Hq\u{301}\u{302}".as_bytes());
    assert_eq!(cell_text(&mut terminal, 0, 0), "q\u{301}\u{302}");
    assert_eq!(terminal.held_bytes().marks_refused, 0);
}

/// Verifies: REQ-TERMINAL-21, REQ-TERMINAL-6. Technique: boundary.
/// Oracle: VTE 0.80.1's bound (no new cluster past 100,000) and departure
/// 54 of the port's page: with every cluster of the table named by a cell,
/// a new mark is dropped and counted, as VTE drops it; RIS empties the
/// table and gives its memory back, and a mark joins again.
#[test]
fn a_table_full_of_named_clusters_drops_a_mark_and_counts_it_until_ris() {
    let mut terminal = without_history(1000, 100);
    let mut text = String::new();
    for number in 0..100_000_u32 {
        let letter = u8::try_from(number % 52).unwrap();
        let base = if letter < 26 {
            b'A' + letter
        } else {
            b'a' + letter - 26
        };
        text.push(char::from(base));
        text.push(char::from_u32(0x300 + number / 52 % 112).unwrap());
        text.push(char::from_u32(0x300 + number / (52 * 112)).unwrap());
    }
    terminal.feed(text.as_bytes());
    let held = terminal.held_bytes();
    assert!(held.marks_refused > 0, "{held:?}");
    assert!(held.clusters > 0);
    terminal.feed(b"\x1bc");
    assert_eq!(terminal.held_bytes().clusters, 0);
    terminal.feed("e\u{301}".as_bytes());
    assert_eq!(cell_text(&mut terminal, 0, 0), "e\u{301}");
    assert_eq!(
        terminal.held_bytes().marks_refused,
        held.marks_refused,
        "the count stays"
    );
}
