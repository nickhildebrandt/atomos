// SPDX-License-Identifier: GPL-3.0-or-later

//! The functions that move the cursor and set tab stops, and the C0
//! controls that do, through the terminal's public interface: what each
//! leaves on the screen, at the cursor and among the tab stops, at its
//! default, 0, 1 and huge parameters, inside and outside the margins.

mod common;

use atomos_terminal_emulator::terminal::{Event, Size, Terminal};
use proptest::prelude::{prop, proptest};

use common::{cursor, fed};

/// A terminal of `columns` and `rows` and some history.
fn sized(columns: u16, rows: u16) -> Terminal {
    Terminal::new(Size::new(columns, rows).unwrap(), 100)
}

/// The cursor of a terminal of 80 columns and 24 rows fed `input`.
fn cursor_after(input: &str) -> (i64, i64) {
    cursor(&fed(input))
}

/// The columns that hold a tab stop, of the first 80.
fn stops(terminal: &Terminal) -> Vec<u32> {
    (0..80).filter(|&at| terminal.tabstops().get(at)).collect()
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (BEL sets `m_bell_pending`, rung once a chunk).
#[test]
fn bel_rings_the_bell_once_for_a_run() {
    let mut terminal = fed("\u{7}");
    assert_eq!(terminal.take_events(), [Event::Bell]);
    terminal.feed(b"\x07a\x07\x07");
    assert_eq!(terminal.take_events(), [Event::Bell]);
    assert_eq!(terminal.take_events(), []);
    assert_eq!(cursor(&terminal), (0, 1));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.5 and
/// VTE 0.80.1's vteseq.cc (`move_cursor_backward` after `maybe_retreat_cursor`).
#[test]
fn bs_moves_a_column_left_and_stops_at_the_first() {
    assert_eq!(cursor_after("abc\u{8}"), (0, 2));
    assert_eq!(cursor_after("\u{8}"), (0, 0));
    // After the last column, the cursor first comes back to it.
    let full = "x".repeat(80);
    assert_eq!(cursor_after(&full), (0, 80));
    assert_eq!(cursor_after(&format!("{full}\u{8}")), (0, 78));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.7 and
/// VTE 0.80.1's vteseq.cc (`move_cursor_tab_backward`).
#[test]
fn cbt_moves_back_by_tab_stops() {
    assert_eq!(cursor_after("\x1b[30G\x1b[Z"), (0, 24));
    assert_eq!(cursor_after("\x1b[30G\x1b[2Z"), (0, 16));
    assert_eq!(cursor_after("\x1b[30G\x1b[0Z"), (0, 29));
    assert_eq!(cursor_after("\x1b[30G\x1b[65535Z"), (0, 0));
    assert_eq!(cursor_after("\x1b[Z"), (0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.9 and
/// VTE 0.80.1's vteseq.cc (CHA).
#[test]
fn cha_moves_to_a_column_of_the_row() {
    assert_eq!(cursor_after("\x1b[3;9H\x1b[5G"), (2, 4));
    assert_eq!(cursor_after("\x1b[9G\x1b[G"), (0, 0));
    assert_eq!(cursor_after("\x1b[9G\x1b[0G"), (0, 0));
    assert_eq!(cursor_after("\x1b[1G"), (0, 0));
    assert_eq!(cursor_after("\x1b[65535G"), (0, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.10
/// and VTE 0.80.1's vteseq.cc (`move_cursor_tab_forward`).
#[test]
fn cht_moves_on_by_tab_stops() {
    assert_eq!(cursor_after("\x1b[I"), (0, 8));
    assert_eq!(cursor_after("\x1b[3I"), (0, 24));
    assert_eq!(cursor_after("\x1b[0I"), (0, 0));
    assert_eq!(cursor_after("\x1b[65535I"), (0, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.12
/// and VTE 0.80.1's vteseq.cc (CNL: `carriage_return`, `move_cursor_down`).
#[test]
fn cnl_moves_down_to_the_first_column() {
    assert_eq!(cursor_after("\x1b[5;10H\x1b[E"), (5, 0));
    assert_eq!(cursor_after("\x1b[5;10H\x1b[2E"), (6, 0));
    assert_eq!(cursor_after("\x1b[5;10H\x1b[0E"), (5, 0));
    assert_eq!(cursor_after("\x1b[5;10H\x1b[65535E"), (23, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.13
/// and VTE 0.80.1's vteseq.cc (CPL: `carriage_return`, `move_cursor_up`).
#[test]
fn cpl_moves_up_to_the_first_column() {
    assert_eq!(cursor_after("\x1b[5;10H\x1b[F"), (3, 0));
    assert_eq!(cursor_after("\x1b[5;10H\x1b[2F"), (2, 0));
    assert_eq!(cursor_after("\x1b[5;10H\x1b[65535F"), (0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.15
/// and VTE 0.80.1's vteseq.cc (`carriage_return`).
#[test]
fn cr_moves_to_the_first_column() {
    assert_eq!(cursor_after("abc\r"), (0, 0));
    assert_eq!(cursor_after(&format!("{}\r", "x".repeat(80))), (0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.17
/// and VTE 0.80.1's vteseq.cc (CTC 0, 2, 4, 5; line tab stops not kept).
#[test]
fn ctc_sets_and_clears_tab_stops() {
    let terminal = fed("\x1b[5G\x1b[W");
    assert!(terminal.tabstops().get(4));
    let terminal = fed("\x1b[5G\x1b[0W\x1b[2W");
    assert!(!terminal.tabstops().get(4));
    let terminal = fed("\x1b[9G\x1b[2W");
    assert!(!terminal.tabstops().get(8));
    assert!(terminal.tabstops().get(16));
    for clear in ["\x1b[4W", "\x1b[5W"] {
        assert_eq!(stops(&fed(clear)), Vec::<u32>::new());
    }
    for nothing in ["\x1b[1W", "\x1b[3W", "\x1b[6W", "\x1b[7W"] {
        assert_eq!(stops(&fed(nothing)), [0, 8, 16, 24, 32, 40, 48, 56, 64, 72]);
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.18
/// and VTE 0.80.1's vteseq.cc (`move_cursor_backward`, 0 read as 1).
#[test]
fn cub_moves_left_and_stops_at_the_first_column() {
    assert_eq!(cursor_after("\x1b[10G\x1b[D"), (0, 8));
    assert_eq!(cursor_after("\x1b[10G\x1b[3D"), (0, 6));
    assert_eq!(cursor_after("\x1b[10G\x1b[0D"), (0, 8));
    assert_eq!(cursor_after("\x1b[10G\x1b[65535D"), (0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.19
/// and VTE 0.80.1's vteseq.cc (`move_cursor_down`).
#[test]
fn cud_moves_down_and_stops_at_the_bottom() {
    assert_eq!(cursor_after("\x1b[5G\x1b[B"), (1, 4));
    assert_eq!(cursor_after("\x1b[0B"), (1, 0));
    assert_eq!(cursor_after("\x1b[3B"), (3, 0));
    assert_eq!(cursor_after("\x1b[65535B"), (23, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.20
/// and VTE 0.80.1's vteseq.cc (`move_cursor_forward`).
#[test]
fn cuf_moves_right_and_stops_at_the_last_column() {
    assert_eq!(cursor_after("\x1b[C"), (0, 1));
    assert_eq!(cursor_after("\x1b[0C"), (0, 1));
    assert_eq!(cursor_after("\x1b[5C"), (0, 5));
    assert_eq!(cursor_after("\x1b[65535C"), (0, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.21
/// and VTE 0.80.1's vteseq.cc (CUP: row first, 0 read as 1, clamped).
#[test]
fn cup_moves_to_a_row_and_column() {
    let mut terminal = sized(80, 24);
    terminal.feed(b"hello\x1b[2;3Hworld");
    assert_eq!(terminal.text(0), "hello");
    assert_eq!(terminal.text(1), "  world");
    assert_eq!(cursor(&terminal), (1, 7));
    assert_eq!(cursor_after("\x1b[5;5H\x1b[H"), (0, 0));
    assert_eq!(cursor_after("\x1b[5;5H\x1b[0;0H"), (0, 0));
    assert_eq!(cursor_after("\x1b[5H"), (4, 0));
    assert_eq!(cursor_after("\x1b[;5H"), (0, 4));
    assert_eq!(cursor_after("\x1b[65535;65535H"), (23, 79));
    // A parameter with subparameters is not final: its default.
    assert_eq!(cursor_after("\x1b[3:4;5H"), (0, 4));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.22
/// and VTE 0.80.1's vteseq.cc (`move_cursor_up`).
#[test]
fn cuu_moves_up_and_stops_at_the_top() {
    assert_eq!(cursor_after("\x1b[10;5H\x1b[A"), (8, 4));
    assert_eq!(cursor_after("\x1b[10;5H\x1b[0A"), (8, 4));
    assert_eq!(cursor_after("\x1b[10;5H\x1b[4A"), (5, 4));
    assert_eq!(cursor_after("\x1b[10;5H\x1b[65535A"), (0, 4));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VT525's
/// DECBI and VTE 0.80.1's vteseq.cc (`cursor_left_with_scrolling`).
#[test]
fn decbi_moves_left_or_scrolls_the_text_right_at_the_margin() {
    let terminal = fed("abc\x1b6");
    assert_eq!(cursor(&terminal), (0, 2));
    assert_eq!(terminal.text(0), "abc");
    let terminal = fed("abc\r\n12\x1b[H\x1b6");
    assert_eq!(cursor(&terminal), (0, 0));
    assert_eq!(terminal.text(0), " abc");
    assert_eq!(terminal.text(1), " 12");
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VT525's
/// DECFI and VTE 0.80.1's vteseq.cc (`cursor_right_with_scrolling`).
#[test]
fn decfi_moves_right_or_scrolls_the_text_left_at_the_margin() {
    let terminal = fed("abc\x1b9");
    assert_eq!(cursor(&terminal), (0, 4));
    let terminal = fed("abc\x1b[80G\x1b9");
    assert_eq!(cursor(&terminal), (0, 79));
    assert_eq!(terminal.text(0), "bc");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VT525's DECST8C
/// and VTE 0.80.1's vteseq.cc (only parameter 5; no stop at the first).
#[test]
fn decst8c_sets_a_stop_every_eight_columns() {
    let terminal = fed("\x1b[3g\x1b[?5W");
    assert_eq!(stops(&terminal), [8, 16, 24, 32, 40, 48, 56, 64, 72]);
    for nothing in ["\x1b[3g\x1b[?W", "\x1b[3g\x1b[?0W", "\x1b[3g\x1b[?4W"] {
        assert_eq!(stops(&fed(nothing)), Vec::<u32>::new());
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.74,
/// 8.3.51, 8.3.161 and F.8.2, and VTE 0.80.1's vteseq.cc (FF, VT and IND
/// are LF; `line_feed` keeps the column).
#[test]
fn lf_ff_vt_and_ind_move_a_row_down_in_the_column() {
    for control in ["\n", "\u{c}", "\u{b}", "\x1bD", "\u{84}"] {
        let terminal = fed(&format!("ab{control}c"));
        assert_eq!(cursor(&terminal), (1, 3), "{control:?}");
        assert_eq!(terminal.text(1), "  c", "{control:?}");
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.74
/// and VTE 0.80.1's vteseq.cc (`cursor_down_with_scrolling` at the bottom).
#[test]
fn lf_at_the_bottom_scrolls_the_screen_up() {
    let mut terminal = sized(10, 3);
    terminal.feed(b"one\r\ntwo\r\nthree\n");
    assert_eq!(cursor(&terminal), (2, 5));
    assert_eq!(terminal.text(0), "two");
    assert_eq!(terminal.text(1), "three");
    assert_eq!(terminal.text(2), "");
    // After the last column, the cursor comes back to it first.
    terminal.feed(b"\r0123456789\n");
    assert_eq!(cursor(&terminal), (2, 9));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.57
/// and VTE 0.80.1's vteseq.cc (HPA as CHA).
#[test]
fn hpa_moves_to_a_column_of_the_row() {
    assert_eq!(cursor_after("\x1b[3;9H\x1b[5`"), (2, 4));
    assert_eq!(cursor_after("\x1b[9G\x1b[`"), (0, 0));
    assert_eq!(cursor_after("\x1b[9G\x1b[0`"), (0, 0));
    assert_eq!(cursor_after("\x1b[65535`"), (0, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (HPR and VPR do nothing there).
#[test]
fn hpr_and_vpr_do_nothing_as_in_vte() {
    assert_eq!(cursor_after("\x1b[3;9H\x1b[5a"), (2, 8));
    assert_eq!(cursor_after("\x1b[3;9H\x1b[5e"), (2, 8));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.60
/// and VTE 0.80.1's vteseq.cc (`move_cursor_tab_forward`, smart tabs).
#[test]
fn ht_moves_to_the_next_stop_and_writes_a_tab_where_nothing_follows() {
    assert_eq!(cursor_after("\t"), (0, 8));
    assert_eq!(cursor_after("\t\t"), (0, 16));
    assert_eq!(cursor_after("\x1b[80G\t"), (0, 79));
    let terminal = fed("a\tb");
    assert_eq!(terminal.text(0), "a\tb");
    assert_eq!(terminal.cell(0, 1).map(|cell| cell.attr.columns()), Some(7));
    assert!(terminal.cell(0, 2).is_some_and(|cell| cell.attr.fragment()));
    // Over written cells, no tab: the cells stay.
    let terminal = fed("abcdefghij\r\tX");
    assert_eq!(terminal.text(0), "abcdefghXj");
    // About to wrap, a tab does nothing.
    let full = "x".repeat(80);
    assert_eq!(cursor_after(&format!("{full}\t")), (0, 80));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.61
/// and VTE 0.80.1's vteseq.cc (HTJ as HT).
#[test]
fn htj_moves_to_the_next_stop() {
    assert_eq!(cursor_after("\x1bI"), (0, 8));
    assert_eq!(cursor_after("ab\u{89}"), (0, 8));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: ECMA-48
/// 8.3.62 and VTE 0.80.1's vteseq.cc (HTS at the xterm cursor column).
#[test]
fn hts_sets_a_stop_at_the_cursor() {
    let terminal = fed("\x1b[3g\x1b[5G\x1bH\x1b[20G\u{88}\r\t");
    assert_eq!(stops(&terminal), [4, 19]);
    assert_eq!(cursor(&terminal), (0, 4));
    // About to wrap, the stop goes at the last column.
    let terminal = fed(&format!("\x1b[3g{}\x1bH", "x".repeat(80)));
    assert_eq!(stops(&terminal), [79]);
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.63
/// and VTE 0.80.1's vteseq.cc (HVP as CUP).
#[test]
fn hvp_moves_to_a_row_and_column() {
    assert_eq!(cursor_after("\x1b[3;4f"), (2, 3));
    assert_eq!(cursor_after("\x1b[3;4H\x1b[f"), (0, 0));
    assert_eq!(cursor_after("\x1b[65535;0f"), (23, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.86
/// and VTE 0.80.1's vteseq.cc (NEL: down with scrolling, then the
/// carriage).
#[test]
fn nel_moves_to_the_start_of_the_next_row() {
    assert_eq!(cursor_after("abc\x1bE"), (1, 0));
    assert_eq!(cursor_after("abc\u{85}"), (1, 0));
    let mut terminal = sized(10, 2);
    terminal.feed(b"one\x1bEtwo\x1bE");
    assert_eq!(cursor(&terminal), (1, 0));
    assert_eq!(terminal.text(0), "two");
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.104
/// and VTE 0.80.1's vteseq.cc (`cursor_up_with_scrolling` at the top).
#[test]
fn ri_moves_up_or_scrolls_the_screen_down_at_the_top() {
    assert_eq!(cursor_after("\x1b[4;3H\x1bM"), (2, 2));
    let mut terminal = sized(10, 3);
    terminal.feed(b"abc\r\ndef\x1b[H\x1bM");
    assert_eq!(cursor(&terminal), (0, 0));
    assert_eq!(terminal.text(0), "");
    assert_eq!(terminal.text(1), "abc");
    assert_eq!(terminal.text(2), "def");
    terminal.feed("\u{8d}".as_bytes());
    assert_eq!(terminal.text(2), "abc");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.148
/// and VTE 0.80.1's vteseq.cc (SUB writes U+2426, vte issue 2843).
#[test]
fn sub_writes_the_substitute_symbol() {
    let terminal = fed("a\u{1a}b");
    assert_eq!(terminal.text(0), "a\u{2426}b");
    let terminal = fed("a\x1b[1;2\u{1a}b");
    assert_eq!(terminal.text(0), "a\u{2426}b");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.154
/// and VTE 0.80.1's vteseq.cc (TBC 0, 2, 3, 5; line tab stops not kept).
#[test]
fn tbc_clears_tab_stops() {
    let terminal = fed("\x1b[9G\x1b[g");
    assert!(!terminal.tabstops().get(8));
    assert!(terminal.tabstops().get(16));
    let terminal = fed("\x1b[17G\x1b[0g");
    assert!(!terminal.tabstops().get(16));
    for clear in ["\x1b[2g", "\x1b[3g", "\x1b[5g"] {
        assert_eq!(stops(&fed(clear)), Vec::<u32>::new());
    }
    for nothing in ["\x1b[9G\x1b[1g", "\x1b[9G\x1b[4g", "\x1b[9G\x1b[6g"] {
        assert_eq!(stops(&fed(nothing)).len(), 10);
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (TCC does nothing there).
#[test]
fn tcc_does_nothing_as_in_vte() {
    let terminal = fed("\x1b[5G\x1b[9;32 c");
    assert_eq!(cursor(&terminal), (0, 4));
    assert_eq!(stops(&terminal).len(), 10);
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.156
/// and VTE 0.80.1's vteseq.cc (TSR: no default, 1 to the columns).
#[test]
fn tsr_clears_the_stop_at_a_column() {
    let terminal = fed("\x1b[9 d");
    assert!(!terminal.tabstops().get(8));
    assert_eq!(stops(&terminal).len(), 9);
    for nothing in ["\x1b[ d", "\x1b[0 d", "\x1b[81 d", "\x1b[65535 d"] {
        assert_eq!(stops(&fed(nothing)).len(), 10);
    }
    let terminal = fed("\x1b[1 d");
    assert!(!terminal.tabstops().get(0));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.158
/// and VTE 0.80.1's vteseq.cc (VPA: the column kept).
#[test]
fn vpa_moves_to_a_row_in_the_column() {
    assert_eq!(cursor_after("\x1b[3;9H\x1b[5d"), (4, 8));
    assert_eq!(cursor_after("\x1b[3;9H\x1b[d"), (0, 8));
    assert_eq!(cursor_after("\x1b[3;9H\x1b[0d"), (0, 8));
    assert_eq!(cursor_after("\x1b[65535d"), (23, 0));
    // About to wrap, the cursor comes back to the last column.
    assert_eq!(cursor_after(&format!("{}\x1b[3d", "x".repeat(80))), (2, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: DEC STD 070 page
/// 5-41 and VTE 0.80.1's vteseq.cc (`move_cursor_up/down` stop at the margin
/// they start inside of, else at the screen's edge).
#[test]
fn vertical_moves_stop_at_the_margins() {
    assert_eq!(cursor_after("\x1b[5;20r\x1b[10;1H\x1b[99A"), (4, 0));
    assert_eq!(cursor_after("\x1b[5;20r\x1b[2;1H\x1b[99A"), (0, 0));
    assert_eq!(cursor_after("\x1b[5;20r\x1b[10;1H\x1b[99B"), (19, 0));
    assert_eq!(cursor_after("\x1b[5;20r\x1b[22;1H\x1b[99B"), (23, 0));
    assert_eq!(cursor_after("\x1b[5;20r\x1b[10;1H\x1b[99F"), (4, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: DEC STD 070 and
/// VTE 0.80.1's vteseq.cc (`move_cursor_backward/forward`, `carriage_return`,
/// the tab moves stop at the left and right margins).
#[test]
fn horizontal_moves_stop_at_the_margins() {
    let margins = "\x1b[?69h\x1b[10;20s";
    assert_eq!(
        cursor_after(&format!("{margins}\x1b[1;15H\x1b[99D")),
        (0, 9)
    );
    assert_eq!(cursor_after(&format!("{margins}\x1b[1;5H\x1b[99D")), (0, 0));
    assert_eq!(
        cursor_after(&format!("{margins}\x1b[1;15H\x1b[99C")),
        (0, 19)
    );
    assert_eq!(
        cursor_after(&format!("{margins}\x1b[1;25H\x1b[99C")),
        (0, 79)
    );
    assert_eq!(cursor_after(&format!("{margins}\x1b[1;15H\r")), (0, 9));
    assert_eq!(cursor_after(&format!("{margins}\x1b[1;5H\r")), (0, 0));
    assert_eq!(
        cursor_after(&format!("{margins}\x1b[1;15H\x1b[9I")),
        (0, 19)
    );
    assert_eq!(cursor_after(&format!("{margins}\x1b[1;15H\x1b[9Z")), (0, 9));
    // Outside the margins, the tab moves stop at the screen's edges.
    assert_eq!(cursor_after(&format!("{margins}\x1b[1;5H\x1b[9Z")), (0, 0));
    assert_eq!(cursor_after(&format!("{margins}\x1b[1;25H\t")), (0, 32));
    assert_eq!(
        cursor_after(&format!("{margins}\x1b[1;25H\x1b[9I")),
        (0, 79)
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VT525's DECFI
/// and VTE 0.80.1's vteseq.cc (`DECFI`: a cursor beyond the last column,
/// right of the right margin, comes back to the last column first, and
/// then stays at the screen's edge).
#[test]
fn decfi_right_of_the_margin_at_the_edge_stays() {
    let mut terminal = sized(10, 3);
    terminal.feed(b"\x1b[?69h\x1b[1;5s\x1b[1;8Habc");
    assert_eq!(cursor(&terminal), (0, 10));
    terminal.feed(b"\x1b9");
    assert_eq!(cursor(&terminal), (0, 9));
    assert_eq!(terminal.text(0), "       abc");
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: DEC STD 070 and
/// VTE 0.80.1's vteseq.cc (`set_cursor_row/column` from the margins in
/// DECOM; `home_cursor`).
#[test]
fn origin_mode_positions_from_the_margins() {
    let origin = "\x1b[5;20r\x1b[?69h\x1b[10;30s\x1b[?6h";
    assert_eq!(cursor_after(&format!("{origin}\x1b[H")), (4, 9));
    assert_eq!(cursor_after(&format!("{origin}\x1b[2;3H")), (5, 11));
    assert_eq!(cursor_after(&format!("{origin}\x1b[99;99H")), (19, 29));
    assert_eq!(cursor_after(&format!("{origin}\x1b[99G")), (4, 29));
    assert_eq!(cursor_after(&format!("{origin}\x1b[99d")), (19, 9));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: ECMA-48
/// 8.3.74 and VTE 0.80.1's vteseq.cc (`scroll_text_up` of the margins only).
#[test]
fn lf_at_the_bottom_margin_scrolls_only_the_margins() {
    let mut terminal = sized(10, 5);
    terminal.feed(b"0\r\n1\r\n2\r\n3\r\n4\x1b[2;4r\x1b[4;1H\n");
    assert_eq!(cursor(&terminal), (3, 0));
    let rows: Vec<String> = (0..5).map(|row| terminal.text(row)).collect();
    assert_eq!(rows, ["0", "2", "3", "", "4"]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: VTE 0.80.1's
    /// vteseq.cc (every move clamps to the screen): whatever the moves and
    /// their parameters, the cursor stays on the screen, at most one past
    /// the last column. From two columns, VTE's least
    /// (`VTE_MIN_GRID_WIDTH`, room for one wide character).
    #[test]
    fn the_cursor_stays_on_the_screen(
        moves in prop::collection::vec((0_usize..20, 0_u32..70_000), 0..40),
        columns in 2_u16..40,
        rows in 1_u16..12,
    ) {
        const FINALS: [&str; 20] = [
            "A", "B", "C", "D", "E", "F", "G", "H", "I", "Z",
            "`", "d", "f", "a", "e", " d", "W", "g", "r", "x",
        ];
        let mut terminal = Terminal::new(Size::new(columns, rows).unwrap(), 10);
        for (which, parameter) in moves {
            let final_bytes = FINALS.get(which).copied().unwrap_or("A");
            terminal.feed(format!("\x1b[{parameter}{final_bytes}").as_bytes());
            terminal.feed(b"\t\x08\r\n\x1bM\x1bD\x1bE\x1b6\x1b9");
            let (row, col) = cursor(&terminal);
            assert!((0..i64::from(rows)).contains(&row), "row {row}");
            assert!((0..=i64::from(columns)).contains(&col), "column {col}");
        }
    }
}
