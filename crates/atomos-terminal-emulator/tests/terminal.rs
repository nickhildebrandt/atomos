// SPDX-License-Identifier: GPL-3.0-or-later

//! The terminal's own methods, beside the handlers: the decoding of what
//! it is fed and the fast paths of graphic characters, VTE's `insert_char`
//! wrapping, combining and cutting, the screens' scrolls and sizes, and
//! the API's getters and setters.

mod common;

use atomos_terminal_emulator::cell::DEFAULT_FOREGROUND;
use atomos_terminal_emulator::colour::Rgb;
use atomos_terminal_emulator::modes::EcmaMode;
use atomos_terminal_emulator::row::Row;
use atomos_terminal_emulator::shown::ShownCell;
use atomos_terminal_emulator::terminal::{ALTERNATE, Changes, NORMAL, Terminal};

use common::{cursor, every_row, fed, replies, standard};

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`insert_char` calling `apply_bidi_attributes` with
/// every flag on the row a wrap begins, `vte.cc:3360`).
#[test]
fn a_wrapped_row_takes_the_flags_of_the_row_it_continues() {
    let mut terminal = standard();
    // BDSM, set at the start, gives the first row the implicit flag; reset
    // before the row wraps, the new row would have none of its own.
    terminal.feed(b"x\x1b[8l");
    terminal.feed(&[b'y'; 80]);
    let flags = |row| terminal.row(row).map(|data| data.bidi_flags);
    assert_eq!(flags(0), Some(1));
    assert_eq!(flags(1), Some(1));
    assert_eq!(terminal.row(0).map(|data| data.soft_wrapped), Some(true));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`reset` resets the parser once, then a control inside
/// a control sequence is executed and the sequence goes on, ECMA-48 section
/// 5.4).
#[test]
fn a_reset_through_the_api_leaves_the_next_sequence_whole() {
    let mut terminal = standard();
    terminal.reset(true);
    terminal.feed(b"\x1b[5\x08Cx");
    assert_eq!(terminal.text(0), "     x");
    assert_eq!(cursor(&terminal), (0, 6));
}

/// The background colour SGR 44 sets: the legacy colours' blue.
const BLUE: u32 = 516;

/// The background colour of the cell at `row` and `col`, if written.
fn back(terminal: &Terminal, row: i64, col: i64) -> Option<u32> {
    terminal.cell(row, col).map(|cell| cell.attr.back())
}

/// The characters of the cell at `row` and `column` as its row is shown,
/// empty if not written.
fn cell_text(terminal: &mut Terminal, row: u16, column: usize) -> String {
    terminal
        .shown_row(i64::from(row))
        .map_or_else(String::new, |shown| shown.cell_text(column).to_owned())
}

/// Verifies: REQ-TERMINAL-1. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`process_incoming_utf8`: an ill-formed byte, consumed, and a
/// sequence ended early, its byte read again, each one U+FFFD; the fast
/// path after a graphic character stops at an ill-formed byte).
#[test]
fn ill_formed_utf8_shows_replacement_characters() {
    assert_eq!(fed(b"\xff").text(0), "\u{fffd}");
    assert_eq!(fed(b"\xc3A").text(0), "\u{fffd}A");
    assert_eq!(fed(b"a\xffb").text(0), "a\u{fffd}b");
    assert_eq!(fed(b"a\xe2\x82").text(0), "a", "a sequence begun waits");
}

/// Verifies: REQ-TERMINAL-1. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`process_incoming` at the end of the stream: a
/// sequence begun and not ended is one U+FFFD; nothing begun, nothing).
#[test]
fn the_end_of_input_shows_a_sequence_begun() {
    let mut terminal = fed(b"x\xe2\x82");
    terminal.take_changes();
    terminal.feed_end();
    assert_eq!(terminal.text(0), "x\u{fffd}");
    assert_eq!(cursor(&terminal), (0, 2));
    assert!(terminal.take_changes().contents);
    terminal.feed_end();
    assert_eq!(terminal.text(0), "x\u{fffd}");
    assert_eq!(terminal.take_changes(), Changes::default());
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`process_incoming_utf8`'s fast path: after a graphic
/// character, wide characters and combining marks are written one by one
/// between runs of single-width ones; a C1 control ends the path).
#[test]
fn the_fast_path_writes_wide_and_combining_characters() {
    let mut terminal = fed("a\u{4e2d}\u{301}b\u{e9}".as_bytes());
    assert_eq!(terminal.text(0), "a\u{4e2d}\u{301}b\u{e9}");
    assert_eq!(cell_text(&mut terminal, 0, 1), "\u{4e2d}\u{301}");
    assert_eq!(cursor(&terminal), (0, 5));
    let terminal = fed("a\u{85}b".as_bytes());
    assert_eq!(terminal.text(1), "b", "NEL, U+0085, is carried out");
}

/// Verifies: REQ-TERMINAL-4, REQ-TERMINAL-2. Technique: boundary. Oracle:
/// VTE 0.80.1's vte.cc (`insert_single_width_chars` writes any run as the
/// characters one by one): a run longer than the 4096 characters written
/// at once lands as a shorter one.
#[test]
fn a_run_longer_than_the_buffer_is_written_whole() {
    let terminal = fed(&[b'a'; 5000]);
    // 5000 characters: 62 full rows and 40 columns.
    assert_eq!(cursor(&terminal), (23, 40));
    assert_eq!(terminal.text(23), "a".repeat(40));
    assert_eq!(terminal.text(22), "a".repeat(80));
    assert_eq!(terminal.screen().ring.length(), 63);
}

/// Verifies: REQ-TERMINAL-4. Technique: decision table. Oracle: VTE
/// 0.80.1's vte.cc (`insert_char` without DECAWM: a character that does
/// not fit stays at the last column, or at the right margin it would
/// pass).
#[test]
fn without_autowrap_the_last_column_is_written_over() {
    let mut line = vec![b'a'; 79];
    line.extend_from_slice(b"bc");
    let mut input = b"\x1b[?7l".to_vec();
    input.extend_from_slice(&line);
    let terminal = fed(&input);
    assert_eq!(terminal.text(0), format!("{}c", "a".repeat(79)));
    assert_eq!(cursor(&terminal), (0, 80));
    let terminal = fed(b"\x1b[?7l\x1b[?69h\x1b[1;10s\x1b[1;1Habcdefghijk");
    assert_eq!(terminal.text(0), "abcdefghik");
    assert!(terminal.row(1).is_none_or(|row| row.nonempty_length() == 0));
    // Right of the right margin, the screen's edge holds the character.
    let mut terminal = fed("\x1b[?7l\x1b[?69h\x1b[1;10s\x1b[1;80Hab\x1b[2;80H\u{4e2d}".as_bytes());
    assert_eq!(cell_text(&mut terminal, 0, 79), "b");
    assert_eq!(cell_text(&mut terminal, 1, 78), "\u{4e2d}");
    assert_eq!(cursor(&terminal), (1, 80));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`insert_char` in IRM moves the text from the cursor to the
/// right margin right by the character's width).
#[test]
fn insert_mode_moves_the_text_right() {
    assert_eq!(fed(b"abc\r\x1b[4hX").text(0), "Xabc");
    assert_eq!(
        fed("abc\r\x1b[4h\u{4e2d}".as_bytes()).text(0),
        "\u{4e2d}abc"
    );
}

/// A terminal with "a" in its 39 first columns, a wide character in the
/// columns 39 and 40 and "b" after it, made 40 columns wide.
fn narrowed() -> Terminal {
    let mut input = vec![b'a'; 39];
    input.extend_from_slice("\u{4e2d}".as_bytes());
    input.extend_from_slice(&[b'b'; 39]);
    let mut terminal = fed(&input);
    assert_eq!(terminal.row(0).map(Row::len), Some(80));
    terminal.resize(40, 24);
    terminal
}

/// Verifies: REQ-TERMINAL-4, REQ-TERMINAL-2. Technique: boundary. Oracle:
/// VTE 0.80.1's vte.cc (`insert_char`, `vte.cc:3486`, and
/// `insert_single_width_chars`, `vte.cc:3594`: a row longer than the
/// columns after a resize is cut at the edge, a wide character the edge
/// cuts becoming a space).
#[test]
fn a_row_longer_than_the_screen_is_cut_when_written() {
    let mut terminal = narrowed();
    terminal.feed("\x1b[1;1H\u{65e5}".as_bytes());
    assert_eq!(terminal.text(0), format!("\u{65e5}{} ", "a".repeat(37)));
    assert_eq!(terminal.row(0).map(Row::len), Some(40));
    let mut terminal = narrowed();
    terminal.feed(b"\x1b[1;1Hxy");
    assert_eq!(terminal.text(0), format!("xy{} ", "a".repeat(37)));
    assert_eq!(terminal.row(0).map(Row::len), Some(40));
    let mut terminal = fed(&[b'a'; 80]);
    terminal.resize(40, 24);
    terminal.feed(b"\x1b[1;1Hxy");
    assert_eq!(terminal.text(0), format!("xy{}", "a".repeat(38)));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`insert_single_width_chars` calls `cleanup_fragments`: the
/// halves of wide characters a run writes over become spaces).
#[test]
fn a_run_over_halves_of_wide_characters_leaves_spaces() {
    let terminal = fed("\u{4e2d}\u{4e2d}\x1b[1;2Hab".as_bytes());
    assert_eq!(terminal.text(0), " ab ");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`cleanup_fragments`: a tab cut on its right leaves the rest of
/// the tab, cut on its left spaces; a wide character's half a space).
#[test]
fn writing_into_a_tab_mends_it() {
    let terminal = fed(b"\t\x1b[1;4Hx");
    assert_eq!(terminal.text(0), "   x\t");
    assert_eq!(terminal.cell(0, 4).map(|cell| cell.attr.columns()), Some(4));
    let terminal = fed("\u{4e2d}\x1b[1;1H\u{65e5}\x1b[1;2H\u{65e5}".as_bytes());
    assert_eq!(terminal.text(0), " \u{65e5}");
}

/// Verifies: REQ-TERMINAL-6. Technique: decision table. Oracle: VTE
/// 0.80.1's vte.cc (`insert_char`'s combining case, `vte.cc:3388`: at
/// column 0 the mark joins the end of a row that wrapped into the
/// cursor's, else it is dropped; it is dropped where no cell is before
/// the cursor or the cell is a tab).
#[test]
fn a_combining_mark_joins_only_a_character_before_it() {
    let mut input = vec![b'a'; 80];
    input.extend_from_slice("b\r\u{301}".as_bytes());
    let mut terminal = fed(&input);
    assert_eq!(cell_text(&mut terminal, 0, 79), "a\u{301}");
    assert_eq!(terminal.text(1), "b");
    let terminal = fed("x\r\n\u{301}".as_bytes());
    assert_eq!(terminal.text(0), "x");
    assert_eq!(terminal.text(1), "");
    // A wide character crossing the right margin wraps the empty row.
    let mut terminal = fed("\x1b[?69h\x1b[1;2s\x1b[1;2H\u{4e2d}\r\u{301}".as_bytes());
    assert_eq!(terminal.text(0), "");
    assert_eq!(cell_text(&mut terminal, 1, 0), "\u{4e2d}");
    let terminal = fed("\x1b[5;5H\u{301}".as_bytes());
    assert_eq!(terminal.text(4), "");
    let terminal = fed("x\x1b[1;5H\u{301}".as_bytes());
    assert_eq!(terminal.text(0), "x");
    let mut terminal = fed("\t\u{301}".as_bytes());
    assert_eq!(cell_text(&mut terminal, 0, 0), "\t");
}

/// Verifies: REQ-TERMINAL-4. Technique: specification-based. Oracle: the
/// terminal's API: the cell's characters, none for an empty cell, and a
/// row's text with a space for each empty cell before the last written.
#[test]
fn cells_and_rows_read_back_their_characters() {
    let mut terminal = fed("e\u{301}\x1b[1;5Hb".as_bytes());
    assert_eq!(cell_text(&mut terminal, 0, 0), "e\u{301}");
    assert_eq!(cell_text(&mut terminal, 0, 1), "");
    assert_eq!(cell_text(&mut terminal, 0, 4), "b");
    assert_eq!(terminal.text(0), "e\u{301}   b");
    assert_eq!(terminal.text(30), "");
}

/// Verifies: REQ-TERMINAL-4. Technique: specification-based. Oracle: VTE
/// 0.80.1's defaults (`VTE_COLUMNS`, `VTE_ROWS`) and the terminal's API.
#[test]
fn the_getters_read_the_state() {
    let mut terminal = Terminal::default();
    assert_eq!((terminal.columns(), terminal.rows()), (80, 24));
    assert!(!terminal.is_alternate_screen());
    assert!(terminal.screen_of(NORMAL).is_some());
    assert!(terminal.screen_of(ALTERNATE).is_some());
    assert!(terminal.screen_of(2).is_none());
    terminal.feed(b"\x1b[?1049h");
    assert!(terminal.is_alternate_screen());
    assert_eq!(
        terminal
            .screen_of(ALTERNATE)
            .map(|screen| screen.insert_delta),
        Some(terminal.screen().insert_delta)
    );
    terminal.feed(b"\x1b]7;file://host/tmp\x07");
    assert_ne!(terminal.take_property_changes(), Vec::new());
    assert_eq!(terminal.take_property_changes(), Vec::new());
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_scrollback_lines`: the oldest rows dropped, the
/// screen's top kept).
#[test]
fn fewer_rows_of_history_drop_the_oldest() {
    let mut terminal = standard();
    for line in 0..60 {
        terminal.feed(format!("{line}\r\n").as_bytes());
    }
    assert_eq!(terminal.screen().ring.length(), 61);
    terminal.set_scrollback_lines(30);
    assert_eq!(terminal.screen().ring.length(), 30);
    assert_eq!(terminal.screen().ring.delta(), 31);
    assert_eq!(terminal.text(0), "37");
    assert_eq!(terminal.text(-1), "36");
    assert_eq!(cursor(&terminal), (23, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_allow_hyperlink`: turned off, the hyperlink being
/// written ends and the screen is drawn again; set as it is, nothing).
#[test]
fn hyperlinks_turned_off_end_the_one_written() {
    let linked = |terminal: &mut Terminal, column| {
        terminal
            .shown_row(0)
            .and_then(|row| row.cell(column).and_then(ShownCell::hyperlink))
            .is_some()
    };
    let mut terminal = standard();
    terminal.set_allow_hyperlink(true);
    terminal.feed(b"\x1b]8;;https://example.org/\x1b\\a");
    assert!(linked(&mut terminal, 0));
    terminal.take_damage();
    terminal.set_allow_hyperlink(true);
    assert!(terminal.take_damage().is_empty());
    terminal.set_allow_hyperlink(false);
    assert!(every_row(&terminal.take_damage()));
    terminal.feed(b"b\x1b]8;;https://example.org/\x1b\\c");
    assert!(!linked(&mut terminal, 1) && !linked(&mut terminal, 2));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_color` and `reset_color` of the API source draw
/// again only on a change; `set_colors` always).
#[test]
fn the_views_colours_are_set_and_unset() {
    let red = Rgb {
        red: 0xffff,
        green: 0,
        blue: 0,
    };
    let mut terminal = standard();
    terminal.take_damage();
    terminal.set_colour(1, Some(red));
    assert_eq!(terminal.palette().colour(1), Some(red));
    assert!(every_row(&terminal.take_damage()));
    terminal.set_colour(1, Some(red));
    assert!(terminal.take_damage().is_empty());
    terminal.set_colour(1, None);
    assert_eq!(terminal.palette().colour(1), None);
    assert!(every_row(&terminal.take_damage()));
    terminal.set_colours(Some(red), None, &[]);
    assert_eq!(terminal.palette().colour(DEFAULT_FOREGROUND), Some(red));
    assert!(every_row(&terminal.take_damage()));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`reset`: with the history, the screens emptied and
/// the cursor home; without, the text kept).
#[test]
fn a_reset_through_the_api_keeps_the_text_unless_full() {
    let mut terminal = fed(b"abc\x1b[4h\x1b[5;5H");
    terminal.reset(false);
    assert_eq!(terminal.text(0), "abc");
    assert!(!terminal.ecma_mode(EcmaMode::Irm));
    terminal.reset(true);
    assert_eq!(terminal.text(0), "");
    assert_eq!(cursor(&terminal), (0, 0));
    assert_eq!(terminal.screen().ring.length(), 0);
}

/// Verifies: REQ-TERMINAL-4, REQ-TERMINAL-2. Technique: boundary. Oracle:
/// VTE 0.80.1's vte.cc (`screen_set_size`: fewer rows drop the rows below
/// the cursor's paragraph first, as xterm does, then move the screen's
/// top down).
#[test]
fn fewer_rows_drop_the_rows_below_the_cursor_first() {
    let lines: Vec<String> = (0..10).map(|line| line.to_string()).collect();
    let text = lines.join("\r\n");
    let mut terminal = Terminal::new(80, 10, 0);
    terminal.feed(text.as_bytes());
    terminal.feed(b"\x1b[3;1H");
    terminal.resize(80, 5);
    assert_eq!(terminal.screen().ring.length(), 5);
    assert_eq!(terminal.text(0), "0");
    assert_eq!(terminal.text(4), "4");
    assert_eq!(cursor(&terminal), (2, 0));
    // The cursor on the last row: nothing below it, the top moves down.
    let mut terminal = Terminal::new(80, 10, 0);
    terminal.feed(text.as_bytes());
    terminal.resize(80, 5);
    assert_eq!(terminal.text(0), "5");
    assert_eq!(terminal.text(4), "9");
    assert_eq!(cursor(&terminal), (4, 1));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vte.cc (`screen_set_size`: the rows the cursor's row wraps into belong
/// to its paragraph and stay).
#[test]
fn fewer_rows_keep_the_cursors_paragraph() {
    let mut terminal = Terminal::new(10, 6, 0);
    terminal.feed(&[b'a'; 25]);
    terminal.feed(b"\r\n3\r\n4\r\n5\x1b[1;1H");
    terminal.resize(10, 3);
    assert_eq!(terminal.screen().ring.length(), 3);
    assert_eq!(terminal.text(0), "a".repeat(10));
    assert_eq!(terminal.text(2), "a".repeat(5));
    assert_eq!(cursor(&terminal), (0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_size`: the alternate screen shown is fitted too;
/// the same size changes nothing but draws again).
#[test]
fn a_resize_fits_the_alternate_screen_and_a_same_size_draws_again() {
    let mut terminal = fed(b"\x1b[?1049halt");
    terminal.resize(40, 10);
    assert!(terminal.is_alternate_screen());
    assert_eq!((terminal.columns(), terminal.rows()), (40, 10));
    assert_eq!(terminal.text(0), "alt");
    terminal.take_damage();
    terminal.take_changes();
    terminal.resize(40, 10);
    assert!(every_row(&terminal.take_damage()));
    assert!(terminal.take_changes().contents);
    assert_eq!(terminal.text(0), "alt");
}

/// Five rows of five letters each, "abcde" to "uvwxy".
const LETTERS: &[u8] = b"abcde\r\nfghij\r\nklmno\r\npqrst\r\nuvwxy";

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`scroll_text_up` with left and right margins: the text inside
/// them moves up, the rows freed take the erased cells' colours).
#[test]
fn scrolling_up_inside_side_margins_moves_only_their_text() {
    let mut terminal = fed(LETTERS);
    terminal.feed(b"\x1b[?69h\x1b[1;3r\x1b[2;4s\x1b[44m\x1b[S");
    assert_eq!(terminal.text(0), "aghie");
    assert_eq!(terminal.text(1), "flmnj");
    assert_eq!(terminal.text(2), "k   o");
    assert_eq!(terminal.text(3), "pqrst");
    assert_eq!(back(&terminal, 2, 1), Some(BLUE));
    assert_ne!(back(&terminal, 2, 0), Some(BLUE));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`insert_char` wraps at the bottom margin by
/// `cursor_down_with_scrolling(false)`: the rows freed are not filled
/// with the background colour, vte issue 2219).
#[test]
fn wrapping_inside_side_margins_scrolls_without_colour() {
    let terminal = fed(b"\x1b[?69h\x1b[1;3r\x1b[2;4s\x1b[44m\x1b[3;2Hxyzw");
    assert_eq!(terminal.text(1), " xyz");
    assert_eq!(terminal.text(2), " w");
    assert_ne!(back(&terminal, 2, 2), Some(BLUE));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`scroll_text_down` with left and right margins).
#[test]
fn scrolling_down_inside_side_margins_moves_only_their_text() {
    let mut terminal = fed(LETTERS);
    terminal.feed(b"\x1b[?69h\x1b[1;3r\x1b[2;4s\x1b[44m\x1b[T");
    assert_eq!(terminal.text(0), "a   e");
    assert_eq!(terminal.text(1), "fbcdj");
    assert_eq!(terminal.text(2), "kghio");
    assert_eq!(terminal.text(3), "pqrst");
    assert_eq!(back(&terminal, 0, 2), Some(BLUE));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`scroll_text_up` with the top margin at the screen's top and
/// the full width: the row scrolled off goes to the history, the rows
/// below the bottom margin stay).
#[test]
fn scrolling_up_from_the_top_keeps_the_history() {
    let mut terminal = fed(LETTERS);
    terminal.feed(b"\x1b[1;3r\x1b[44m\x1b[S");
    assert_eq!(terminal.text(-1), "abcde");
    assert_eq!(terminal.text(0), "fghij");
    assert_eq!(terminal.text(1), "klmno");
    assert_eq!(terminal.text(2), "");
    assert_eq!(back(&terminal, 2, 0), Some(BLUE));
    assert_eq!(terminal.text(3), "pqrst");
    assert_eq!(terminal.text(4), "uvwxy");
    // The full screen: the new bottom row takes the background colour.
    let terminal = fed(b"a\x1b[44m\x1b[S");
    assert_eq!(terminal.text(-1), "a");
    assert_eq!(back(&terminal, 23, 0), Some(BLUE));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`scroll_text_left` and `scroll_text_right`, SL and SR: the
/// columns freed take the erased cells' colours).
#[test]
fn scrolling_sideways_fills_with_the_background() {
    let mut terminal = fed(b"abcde\x1b[44m\x1b[2 @");
    assert_eq!(cell_text(&mut terminal, 0, 0), "c");
    assert!(terminal.text(0).starts_with("cde"));
    assert_eq!(back(&terminal, 0, 79), Some(BLUE));
    let terminal = fed(b"abcde\x1b[44m\x1b[2 A");
    assert!(terminal.text(0).starts_with("  abcde"));
    assert_eq!(back(&terminal, 0, 0), Some(BLUE));
}

/// Verifies: REQ-TERMINAL-3. Technique: boundary. Oracle: VTE 0.80.1's
/// vte.cc (`get_xterm_cursor_column`: a cursor a graphic character left
/// just past the right margin reads as on it).
#[test]
fn a_cursor_past_the_right_margin_reads_as_on_it() {
    assert_eq!(
        replies(b"\x1b[?69h\x1b[1;10s\x1b[1;1Habcdefghij\x1b[6n"),
        b"\x1b[1;10R"
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: decision table. Oracle: VTE
/// 0.80.1's vte.cc (`cursor_down_with_scrolling`,
/// `cursor_up_with_scrolling`, `cursor_right_with_scrolling` and
/// `cursor_left_with_scrolling`: at a margin, outside the region's other
/// margins, nothing scrolls; at the screen's edge outside the region,
/// the cursor stays).
#[test]
fn moves_outside_the_region_neither_scroll_nor_leave_the_screen() {
    let region = b"x\x1b[?69h\x1b[1;5r\x1b[6;10s";
    let cases: [(&[u8], (i64, i64)); 7] = [
        (b"\x1b[5;20H\n", (4, 19)),
        (b"\x1b[1;20H\x1bM", (0, 19)),
        (b"\x1b[10;10H\x1b9", (9, 9)),
        (b"\x1b[1;80H\x1b9", (0, 79)),
        (b"\x1b[10;6H\x1b6", (9, 5)),
        (b"\x1b[1;1H\x1b6", (0, 0)),
        (b"\x1b[24;1H\n", (23, 0)),
    ];
    for (input, expected) in cases {
        let mut terminal = fed(region);
        terminal.feed(input);
        assert_eq!(cursor(&terminal), expected, "{input:?}");
        assert_eq!(terminal.text(0), "x", "{input:?}");
    }
    let terminal = fed(b"x\x1b[3;5r\x1b[1;1H\x1bM");
    assert_eq!(cursor(&terminal), (0, 0));
    assert_eq!(terminal.text(0), "x");
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`drop_scrollback`: ED 3 drops the normal screen's
/// history even while the alternate screen is shown).
#[test]
fn erasing_the_history_on_the_alternate_screen_drops_the_normals() {
    let mut terminal = standard();
    for line in 0..30 {
        terminal.feed(format!("{line}\r\n").as_bytes());
    }
    terminal.feed(b"\x1b[?1049h\x1b[3J");
    let normal = terminal
        .screen_of(NORMAL)
        .map(|screen| (screen.ring.delta(), screen.insert_delta));
    assert_eq!(normal, Some((7, 7)));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_soft_wrapped`: a row wrapping into a paragraph of
/// other bidirectional flags gives the whole paragraph its own).
#[test]
fn a_wrap_gives_the_paragraph_below_the_flags_of_the_row_above() {
    let mut terminal = fed(b"x\x1b[8l\x1b[2;1H");
    terminal.feed(&[b'y'; 81]);
    let flags = |terminal: &Terminal, row| terminal.row(row).map(|data| data.bidi_flags);
    assert_eq!(flags(&terminal, 0), Some(1));
    assert_eq!(flags(&terminal, 1), Some(0));
    assert_eq!(flags(&terminal, 2), Some(0));
    terminal.feed(b"\x1b[1;80Hzw");
    assert_eq!(flags(&terminal, 1), Some(1));
    assert_eq!(flags(&terminal, 2), Some(1));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`save_cursor` and `restore_cursor` keep a cursor each
/// screen).
#[test]
fn the_alternate_screen_saves_its_own_cursor() {
    let terminal = fed(b"\x1b[?1049h\x1b[5;5H\x1b7\x1b[1;1H\x1b8");
    assert!(terminal.is_alternate_screen());
    assert_eq!(cursor(&terminal), (4, 4));
}
