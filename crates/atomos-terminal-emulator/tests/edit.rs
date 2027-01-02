// SPDX-License-Identifier: GPL-3.0-or-later

//! The functions that insert, delete, erase, scroll and repeat text, and
//! DEC's functions over rectangles, through the terminal's public
//! interface: what each leaves on the screen and at the cursor, at its
//! default, 0, 1 and huge parameters, inside and outside the margins.

mod common;

use atomos_terminal_emulator::row::Row;
use atomos_terminal_emulator::terminal::{Size, Terminal};
use proptest::prelude::{prop, proptest};

use common::cursor;

/// The characters of the cell at `row` and `column` as its row is shown,
/// if the program wrote the cell: empty for one erased.
fn shown_text(terminal: &mut Terminal, row: u16, column: u16) -> Option<String> {
    terminal.cell(i64::from(row), i64::from(column))?;
    let shown = terminal.shown_row(i64::from(row))?;
    Some(shown.cell_text(usize::from(column)).to_owned())
}

/// A terminal of `columns` and `rows` fed `input`.
fn fed_sized(columns: u16, rows: u16, input: &str) -> Terminal {
    let mut terminal = Terminal::new(Size::new(columns, rows).unwrap(), 100);
    terminal.feed(input.as_bytes());
    terminal
}

/// The text of a terminal of 10 columns and 5 rows fed `input`, row by
/// row.
fn screen_after(input: &str) -> Vec<String> {
    texts(&fed_sized(10, 5, input))
}

/// The text of every row of the screen.
fn texts(terminal: &Terminal) -> Vec<String> {
    (0..terminal.rows()).map(|row| terminal.text(row)).collect()
}

/// Five rows of four characters each, the cursor at the end of the last.
const FIVE_ROWS: &str = "0abc\r\n1abc\r\n2abc\r\n3abc\r\n4abc";

/// Five rows of one letter each.
const LETTERS: &str = "a\r\nb\r\nc\r\nd\r\ne";

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.64
/// and VTE 0.80.1's vteseq.cc (ICH: `scroll_text_right` of the cursor's row
/// to the right margin).
#[test]
fn ich_inserts_blank_cells_at_the_cursor() {
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[2@")[0], "ab  cdef");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[@")[0], "ab cdef");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[0@")[0], "ab cdef");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[65535@")[0], "ab");
    assert_eq!(screen_after("0123456789\x1b[3G\x1b[2@")[0], "01  234567");
    // About to wrap, the cursor comes back to the last column first.
    let terminal = fed_sized(10, 5, "0123456789\x1b[@");
    assert_eq!(terminal.text(0), "012345678");
    assert_eq!(cursor(&terminal), (0, 9));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.26
/// and VTE 0.80.1's vteseq.cc (DCH: `scroll_text_left` of the cursor's row).
#[test]
fn dch_deletes_cells_at_the_cursor() {
    let terminal = fed_sized(10, 5, "abcdef\x1b[3G\x1b[2P");
    assert_eq!(terminal.text(0), "abef");
    assert_eq!(cursor(&terminal), (0, 2));
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[P")[0], "abdef");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[0P")[0], "abdef");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[65535P")[0], "ab");
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.38
/// and VTE 0.80.1's vteseq.cc (`erase_characters`, the cursor kept).
#[test]
fn ech_erases_cells_without_moving_the_cursor() {
    let terminal = fed_sized(10, 5, "abcdef\x1b[3G\x1b[2X");
    assert_eq!(terminal.text(0), "ab  ef");
    assert_eq!(cursor(&terminal), (0, 2));
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[X")[0], "ab def");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[0X")[0], "ab def");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[65535X")[0], "ab");
    assert_eq!(screen_after("0123456789\x1b[X")[0], "012345678");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.39
/// and VTE 0.80.1's vteseq.cc (`erase_in_display` 0, 1, 2, and others).
#[test]
fn ed_erases_below_above_or_the_whole_screen() {
    let at = format!("{FIVE_ROWS}\x1b[3;2H");
    assert_eq!(
        screen_after(&format!("{at}\x1b[J")),
        ["0abc", "1abc", "2", "", ""]
    );
    assert_eq!(
        screen_after(&format!("{at}\x1b[0J")),
        ["0abc", "1abc", "2", "", ""]
    );
    assert_eq!(
        screen_after(&format!("{at}\x1b[1J")),
        ["", "", "  bc", "3abc", "4abc"]
    );
    assert_eq!(screen_after(&format!("{at}\x1b[2J")), ["", "", "", "", ""]);
    assert_eq!(
        screen_after(&format!("{at}\x1b[4J")),
        ["0abc", "1abc", "2abc", "3abc", "4abc"]
    );
    let terminal = fed_sized(10, 5, &format!("{at}\x1b[2J"));
    assert_eq!(cursor(&terminal), (2, 1));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: xterm's
/// ctlseqs (ED 3) and VTE 0.80.1's vteseq.cc (`drop_scrollback` for ED only;
/// ED 2 moves the text into the history).
#[test]
fn ed_3_drops_the_history_and_decsed_3_does_not() {
    let mut terminal = fed_sized(10, 5, &format!("{FIVE_ROWS}\r\n5\r\n6"));
    let history = |terminal: &Terminal| terminal.screen().ring.length();
    assert_eq!(history(&terminal), 7);
    terminal.feed(b"\x1b[?3J");
    assert_eq!(history(&terminal), 7);
    terminal.feed(b"\x1b[2J");
    assert_eq!(history(&terminal), 12);
    terminal.feed(b"\x1b[3J");
    assert_eq!(history(&terminal), 5);
    assert_eq!(texts(&terminal), ["", "", "", "", ""]);
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-162 and VTE 0.80.1's vteseq.cc (DECSED as ED, no protected
/// attribute kept).
#[test]
fn decsed_erases_as_ed() {
    let at = format!("{FIVE_ROWS}\x1b[3;2H");
    assert_eq!(
        screen_after(&format!("{at}\x1b[?J")),
        ["0abc", "1abc", "2", "", ""]
    );
    assert_eq!(
        screen_after(&format!("{at}\x1b[?1J")),
        ["", "", "  bc", "3abc", "4abc"]
    );
    assert_eq!(screen_after(&format!("{at}\x1b[?2J")), ["", "", "", "", ""]);
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 8.3.41
/// and VTE 0.80.1's vteseq.cc (`erase_in_line` 0, 1, 2, and others).
#[test]
fn el_erases_to_the_end_the_start_or_the_whole_row() {
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[K")[0], "ab");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[0K")[0], "ab");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[1K")[0], "   def");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[2K")[0], "");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[3K")[0], "abcdef");
    // About to wrap, EL 0 leaves the row as Konsole does (GNOME bug 740789
    // (<https://bugzilla.gnome.org/show_bug.cgi?id=740789>)).
    let terminal = fed_sized(10, 5, "0123456789\x1b[K");
    assert_eq!(terminal.text(0), "0123456789");
    assert_eq!(cursor(&terminal), (0, 10));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-159 and VTE 0.80.1's vteseq.cc (DECSEL as EL).
#[test]
fn decsel_erases_as_el() {
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[?K")[0], "ab");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[?1K")[0], "   def");
    assert_eq!(screen_after("abcdef\x1b[3G\x1b[?2K")[0], "");
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.67
/// and VTE 0.80.1's vteseq.cc (IL: `scroll_text_down` from the cursor's
/// row, `carriage_return`).
#[test]
fn il_inserts_blank_rows_at_the_cursor() {
    let terminal = fed_sized(10, 5, &format!("{LETTERS}\x1b[2;4H\x1b[L"));
    assert_eq!(texts(&terminal), ["a", "", "b", "c", "d"]);
    assert_eq!(cursor(&terminal), (1, 0));
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[2;4H\x1b[0L")),
        ["a", "", "b", "c", "d"]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[2;4H\x1b[2L")),
        ["a", "", "", "b", "c"]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[2;4H\x1b[65535L")),
        ["a", "", "", "", ""]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.32
/// and VTE 0.80.1's vteseq.cc (DL: `scroll_text_up` from the cursor's row,
/// `carriage_return`).
#[test]
fn dl_deletes_rows_at_the_cursor() {
    let terminal = fed_sized(10, 5, &format!("{LETTERS}\x1b[2;4H\x1b[M"));
    assert_eq!(texts(&terminal), ["a", "c", "d", "e", ""]);
    assert_eq!(cursor(&terminal), (1, 0));
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[2;4H\x1b[2M")),
        ["a", "d", "e", "", ""]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[2;4H\x1b[65535M")),
        ["a", "", "", "", ""]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-146 and VTE 0.80.1's vteseq.cc (IL and DL do nothing with the
/// cursor outside the margins, and stop at the bottom margin).
#[test]
fn il_and_dl_keep_to_the_margins() {
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[1;3r\x1b[5;1H\x1b[L")),
        ["a", "b", "c", "d", "e"]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[1;3r\x1b[5;1H\x1b[M")),
        ["a", "b", "c", "d", "e"]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[1;3r\x1b[2;1H\x1b[L")),
        ["a", "", "b", "d", "e"]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[1;3r\x1b[2;1H\x1b[M")),
        ["a", "c", "", "d", "e"]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.147
/// and VTE 0.80.1's vteseq.cc (SU: `scroll_text_up`, the cursor kept).
#[test]
fn su_scrolls_the_text_up() {
    let terminal = fed_sized(10, 5, &format!("{LETTERS}\x1b[S"));
    assert_eq!(texts(&terminal), ["b", "c", "d", "e", ""]);
    assert_eq!(cursor(&terminal), (4, 1));
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[0S")),
        ["b", "c", "d", "e", ""]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[2S")),
        ["c", "d", "e", "", ""]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[65535S")),
        ["", "", "", "", ""]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.113
/// and VTE 0.80.1's vteseq.cc (SD, and `SD_OR_XTERM_IHMT` by the parameter
/// count).
#[test]
fn sd_scrolls_the_text_down() {
    let terminal = fed_sized(10, 5, &format!("{LETTERS}\x1b[T"));
    assert_eq!(texts(&terminal), ["", "a", "b", "c", "d"]);
    assert_eq!(cursor(&terminal), (4, 1));
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[0T")),
        ["", "a", "b", "c", "d"]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[2T")),
        ["", "", "a", "b", "c"]
    );
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[65535T")),
        ["", "", "", "", ""]
    );
    // Five parameters are xterm's IHMT, which VTE does not carry out.
    assert_eq!(
        screen_after(&format!("{LETTERS}\x1b[1;2;3;4;5T")),
        ["a", "b", "c", "d", "e"]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.121
/// and 8.3.135, and VTE 0.80.1's vteseq.cc (SL and SR: the text inside the
/// margins sideways, the cursor kept).
#[test]
fn sl_and_sr_scroll_the_text_sideways() {
    let rows = "abcdef\r\n123456";
    let terminal = fed_sized(10, 2, &format!("{rows}\x1b[2 @"));
    assert_eq!(texts(&terminal), ["cdef", "3456"]);
    assert_eq!(cursor(&terminal), (1, 6));
    assert_eq!(
        texts(&fed_sized(10, 2, &format!("{rows}\x1b[ @"))),
        ["bcdef", "23456"]
    );
    assert_eq!(
        texts(&fed_sized(10, 2, &format!("{rows}\x1b[0 @"))),
        ["bcdef", "23456"]
    );
    assert_eq!(
        texts(&fed_sized(10, 2, &format!("{rows}\x1b[65535 @"))),
        ["", ""]
    );
    assert_eq!(
        texts(&fed_sized(10, 2, &format!("{rows}\x1b[2 A"))),
        ["  abcdef", "  123456"]
    );
    assert_eq!(
        texts(&fed_sized(10, 2, &format!("{rows}\x1b[ A"))),
        [" abcdef", " 123456"]
    );
    assert_eq!(
        texts(&fed_sized(10, 2, &format!("{rows}\x1b[65535 A"))),
        ["", ""]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 8.3.103
/// and VTE 0.80.1's vteseq.cc (REP: the last graphic character, up to the
/// columns right of the cursor, none after another function).
#[test]
fn rep_repeats_the_last_graphic_character() {
    let terminal = fed_sized(10, 5, "a\x1b[3b");
    assert_eq!(terminal.text(0), "aaaa");
    assert_eq!(cursor(&terminal), (0, 4));
    assert_eq!(screen_after("a\x1b[b")[0], "aa");
    assert_eq!(screen_after("a\x1b[0b")[0], "aa");
    assert_eq!(screen_after("\x1b[3b")[0], "");
    assert_eq!(screen_after("a\x1b[C\x1b[3b")[0], "a");
    assert_eq!(screen_after("a\x1b[b\x1b[b")[0], "aa");
    let terminal = fed_sized(10, 5, "a\x1b[65535b");
    assert_eq!(texts(&terminal), ["aaaaaaaaaa", "", "", "", ""]);
    assert_eq!(cursor(&terminal), (0, 10));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VT525's
/// DECALN and VTE 0.80.1's vteseq.cc (margins reset, DECOM off, home, the
/// screen full of E).
#[test]
fn decaln_fills_the_screen_with_e() {
    let terminal = fed_sized(10, 3, "abc\x1b[2;3r\x1b[?6h\x1b#8");
    assert_eq!(texts(&terminal), ["EEEEEEEEEE", "EEEEEEEEEE", "EEEEEEEEEE"]);
    assert_eq!(cursor(&terminal), (0, 0));
    assert!(!terminal.scrolling_region().is_restricted());
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: DEC STD 070
/// page 5-171 and VTE 0.80.1's vteseq.cc (DECERA: `rewrite_rect` with the
/// erased cell; an empty rectangle ignored).
#[test]
fn decera_erases_a_rectangle() {
    let full = "\x1b#8";
    assert_eq!(
        texts(&fed_sized(10, 3, &format!("{full}\x1b[2;3;3;5$z"))),
        ["EEEEEEEEEE", "EE   EEEEE", "EE   EEEEE"]
    );
    assert_eq!(
        texts(&fed_sized(10, 3, &format!("{full}\x1b[$z"))),
        ["", "", ""]
    );
    assert_eq!(
        texts(&fed_sized(10, 3, &format!("{full}\x1b[0;0;0;0$z"))),
        [" EEEEEEEEE", "EEEEEEEEEE", "EEEEEEEEEE"]
    );
    assert_eq!(
        texts(&fed_sized(10, 3, &format!("{full}\x1b[3;1;2;10$z"))),
        ["EEEEEEEEEE", "EEEEEEEEEE", "EEEEEEEEEE"]
    );
    let mut terminal = fed_sized(10, 3, &format!("{full}\x1b[2;3;3;5$z"));
    assert_eq!(shown_text(&mut terminal, 1, 2), Some(String::new()));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-170 and VTE 0.80.1's vteseq.cc (DECFRA: `collect_char`, `fill_rect`,
/// a character of no width or a control ignored).
#[test]
fn decfra_fills_a_rectangle_with_a_character() {
    assert_eq!(
        texts(&fed_sized(10, 3, "\x1b[42;2;3;3;5$x")),
        ["", "  ***", "  ***"]
    );
    assert_eq!(texts(&fed_sized(10, 3, "\x1b[;1;1;1;3$x"))[0], "   ");
    assert_eq!(texts(&fed_sized(10, 3, "\x1b[0;1;1;1;3$x"))[0], "   ");
    // A wide character as many times as it fits, the rest erased.
    let mut terminal = fed_sized(10, 3, "\x1b[12354;1;1;1;5$x");
    assert_eq!(terminal.text(0), "\u{3042}\u{3042}");
    assert_eq!(shown_text(&mut terminal, 0, 4), Some(String::new()));
    // A surrogate pair, and a number of two 16-bit halves.
    assert_eq!(
        texts(&fed_sized(10, 3, "\x1b[55357:56832;1;1;1;2$x"))[0],
        "\u{1f600}"
    );
    assert_eq!(
        texts(&fed_sized(10, 3, "\x1b[1:62976;1;1;1;2$x"))[0],
        "\u{1f600}"
    );
    for ignored in [
        "\x1b[7;1;1;1;3$x",
        "\x1b[127;1;1;1;3$x",
        "\x1b[769;1;1;1;3$x",
        "\x1b[42;2;1;1;3$x",
    ] {
        assert_eq!(
            texts(&fed_sized(10, 3, ignored)),
            ["", "", ""],
            "{ignored:?}"
        );
    }
    let terminal = fed_sized(10, 3, "\x1b[42;1;1;1;3$x");
    assert_eq!(cursor(&terminal), (0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-169 and VTE 0.80.1's vteseq.cc (DECCRA: `copy_rect` through a
/// buffer, the destination clipped to the screen).
#[test]
fn deccra_copies_a_rectangle() {
    assert_eq!(
        texts(&fed_sized(10, 3, "abc\x1b[1;1;1;3;1;3;5$v"))[2],
        "    abc"
    );
    // Overlapping, the source as it was.
    assert_eq!(
        texts(&fed_sized(10, 3, "abcdef\x1b[1;1;1;6;1;1;3$v"))[0],
        "ababcdef"
    );
    assert_eq!(
        texts(&fed_sized(10, 3, "abcdef\x1b[1;3;1;6;1;1;1$v"))[0],
        "cdefef"
    );
    // Clipped to the screen's edge.
    assert_eq!(
        texts(&fed_sized(10, 3, "abcdef\x1b[1;1;1;6;1;2;8$v"))[1],
        "       abc"
    );
    // An empty source is ignored.
    assert_eq!(
        texts(&fed_sized(10, 3, "abcdef\x1b[1;4;1;3;1;2;1$v"))[1],
        ""
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-172 and VTE 0.80.1's vteseq.cc (DECSERA: spaces, the attributes
/// kept).
#[test]
fn decsera_writes_spaces_over_a_rectangle() {
    let mut terminal = fed_sized(10, 3, "abcdef\x1b[1;2;1;3${");
    assert_eq!(terminal.text(0), "a  def");
    assert_eq!(shown_text(&mut terminal, 0, 1), Some(" ".to_owned()));
    let terminal = fed_sized(10, 3, "\x1b[${");
    assert_eq!(terminal.text(2), "          ");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VT525's DECIC
/// and DECDC, and VTE 0.80.1's vteseq.cc (columns inserted or deleted at
/// the cursor's in every row inside the margins).
#[test]
fn decic_and_decdc_insert_and_delete_columns() {
    let rows = "abcdef\r\n123456\r\nuvwxyz\x1b[2;3H";
    let terminal = fed_sized(10, 3, &format!("{rows}\x1b['}}"));
    assert_eq!(texts(&terminal), ["ab cdef", "12 3456", "uv wxyz"]);
    assert_eq!(cursor(&terminal), (1, 2));
    assert_eq!(
        texts(&fed_sized(10, 3, &format!("{rows}\x1b[2'}}"))),
        ["ab  cdef", "12  3456", "uv  wxyz"]
    );
    assert_eq!(
        texts(&fed_sized(10, 3, &format!("{rows}\x1b['~"))),
        ["abdef", "12456", "uvxyz"]
    );
    assert_eq!(
        texts(&fed_sized(10, 3, &format!("{rows}\x1b[65535'~"))),
        ["ab", "12", "uv"]
    );
    // Outside the margins, nothing.
    assert_eq!(
        texts(&fed_sized(
            10,
            3,
            &format!("{rows}\x1b[1;2r\x1b[3;3H\x1b['~")
        )),
        ["abcdef", "123456", "uvwxyz"]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-173 and VTE 0.80.1's vteseq.cc (DECCARA: mask and value from SGR
/// on all-clear and all-set attributes; stream by default, DECSACE 2 a
/// rectangle).
#[test]
fn deccara_changes_attributes_in_a_rectangle() {
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;2;1;4$r");
    let bold = |terminal: &Terminal, row, col| {
        terminal.cell(row, col).is_some_and(|cell| cell.attr.bold())
    };
    assert!(bold(&terminal, 0, 0) && bold(&terminal, 0, 1) && !bold(&terminal, 0, 2));
    assert_eq!(
        terminal.cell(0, 1).map(|cell| cell.attr.underline()),
        Some(1)
    );
    assert_eq!(terminal.text(0), "abc");
    // A reset clears its attribute and keeps the others.
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;3;1;4$r\x1b[1;1;1;3;22$r");
    assert!(!bold(&terminal, 0, 0));
    assert_eq!(
        terminal.cell(0, 0).map(|cell| cell.attr.underline()),
        Some(1)
    );
    // No SGR parameter is SGR 0.
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;3;1$r\x1b[1;1;1;3$r");
    assert!(!bold(&terminal, 0, 0));
    // Colours.
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;31;42$r");
    assert_eq!(terminal.cell(0, 0).map(|cell| cell.attr.fore()), Some(513));
    assert_eq!(terminal.cell(0, 0).map(|cell| cell.attr.back()), Some(514));
    assert_eq!(terminal.cell(0, 1).map(|cell| cell.attr.fore()), Some(256));
    // As a stream: from the top left to the bottom right, erased cells
    // left alone.
    let terminal = fed_sized(10, 3, "abc\r\nde\x1b[1;2;2;2;1$r");
    assert!(!bold(&terminal, 0, 0) && bold(&terminal, 0, 1) && bold(&terminal, 0, 2));
    assert!(bold(&terminal, 1, 0) && bold(&terminal, 1, 1));
    assert!(!bold(&terminal, 0, 3));
    // An empty rectangle is ignored.
    let terminal = fed_sized(10, 3, "abc\x1b[1;3;1;2;1$r");
    assert!(!bold(&terminal, 0, 2));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-173 and VTE 0.80.1's vteseq.cc (DECSACE 2: every cell of the
/// rectangle, an erased one becoming a space).
#[test]
fn deccara_as_a_rectangle_occupies_erased_cells() {
    let terminal = fed_sized(10, 3, "abc\r\nde\x1b[2*x\x1b[1;2;2;2;1$r");
    let bold = |row, col| terminal.cell(row, col).is_some_and(|cell| cell.attr.bold());
    assert!(!bold(0, 0) && bold(0, 1) && !bold(0, 2));
    assert!(!bold(1, 0) && bold(1, 1));
    let terminal = fed_sized(10, 3, "\x1b[2*x\x1b[1;1;1;3;1$r");
    assert_eq!(terminal.text(0), "   ");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-175 and VTE 0.80.1's vteseq.cc (DECRARA: reverse mask, never
/// invisible, nothing without SGR parameters).
#[test]
fn decrara_reverses_attributes_in_a_rectangle() {
    let attr = |terminal: &Terminal, col| terminal.cell(0, col).map(|cell| cell.attr);
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;2;1$t");
    assert!(attr(&terminal, 0).is_some_and(|attr| attr.bold()));
    assert!(attr(&terminal, 2).is_some_and(|attr| !attr.bold()));
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;2;1$t\x1b[1;1;1;3;1$t");
    assert!(attr(&terminal, 0).is_some_and(|attr| !attr.bold()));
    assert!(attr(&terminal, 2).is_some_and(|attr| attr.bold()));
    // A reset is ignored: 3;23 is 3, and 23 alone nothing.
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;3;23$t");
    assert!(attr(&terminal, 0).is_some_and(|attr| attr.italic()));
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;23$t");
    assert!(attr(&terminal, 0).is_some_and(|attr| !attr.italic()));
    // Without SGR parameters, nothing; 0 reverses all but invisible.
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1$t");
    assert_eq!(
        attr(&terminal, 0).map(|attr| attr.bits()),
        attr(&terminal, 1).map(|attr| attr.bits())
    );
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;0$t");
    assert!(
        attr(&terminal, 0)
            .is_some_and(|attr| attr.bold() && attr.blink() && attr.reverse() && !attr.invisible())
    );
    assert_eq!(attr(&terminal, 0).map(|attr| attr.underline()), Some(7));
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;0$t\x1b[1;1;1;1;0$t");
    assert_eq!(
        attr(&terminal, 0).map(|attr| attr.bits()),
        attr(&terminal, 1).map(|attr| attr.bits())
    );
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;8$t");
    assert!(attr(&terminal, 0).is_some_and(|attr| !attr.invisible()));
    // VTE's reverse mask holds underline's lowest bit only: a single
    // underline reversed by 4 becomes style 6, not none.
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;4$r\x1b[1;1;1;1;4$t");
    assert_eq!(attr(&terminal, 0).map(|attr| attr.underline()), Some(6));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (erased cells take the background in force: `clear_to_eol`,
/// `erase_characters`, `clear_below_current` fill to the last column).
#[test]
fn erased_cells_take_the_background_in_force() {
    let back = |terminal: &Terminal, row, col| terminal.cell(row, col).map(|cell| cell.attr.back());
    let terminal = fed_sized(10, 3, "abc\x1b[41m\x1b[2G\x1b[K");
    assert_eq!(back(&terminal, 0, 9), Some(513));
    assert_eq!(back(&terminal, 0, 0), Some(257));
    let terminal = fed_sized(10, 3, "abc\x1b[41m\x1b[2G\x1b[J");
    assert_eq!(back(&terminal, 2, 9), Some(513));
    let terminal = fed_sized(10, 3, "abc\x1b[41m\x1b[2G\x1b[X");
    assert_eq!(back(&terminal, 0, 1), Some(513));
    assert_eq!(back(&terminal, 0, 2), Some(257));
    let terminal = fed_sized(10, 3, "abc\x1b[41m\x1b[2G\x1b[2K");
    assert_eq!(back(&terminal, 0, 9), Some(513));
    // Without a background, EL 0 cuts the row short.
    let terminal = fed_sized(10, 3, "abc\x1b[2G\x1b[K");
    assert_eq!(terminal.row(0).map(Row::len), Some(1));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc (`clear_current_line`, `clear_below_current` and
/// `clear_above_current` check that the ring holds the cursor's row: EL 2
/// below the last row written erases none, ED 0 erases from the cursor
/// on, ED 1 erases only the rows written). An erased row holds
/// a cell for each column; the rows the end of the chunk appends for the
/// cursor hold none.
#[test]
fn erasing_below_the_rows_written_erases_only_rows_written() {
    let length = |terminal: &Terminal, row| terminal.row(row).map(Row::len);
    let terminal = fed_sized(10, 5, "ab\x1b[4;3H\x1b[2K");
    assert_eq!(length(&terminal, 3), Some(0));
    assert_eq!(terminal.text(0), "ab");
    let terminal = fed_sized(10, 5, "ab\x1b[4;3H\x1b[J");
    assert_eq!(texts(&terminal), ["ab", "", "", "", ""]);
    assert_eq!(cursor(&terminal), (3, 2));
    let terminal = fed_sized(10, 5, "ab\x1b[4;3H\x1b[1J");
    assert_eq!(length(&terminal, 0), Some(10));
    assert_eq!(length(&terminal, 1), Some(0));
    assert_eq!(length(&terminal, 3), Some(3));
    assert_eq!(texts(&terminal), ["", "", "", "", ""]);
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (`clear_above_current` makes the row just above the
/// screen, in the history, end with a line feed).
#[test]
fn ed_1_ends_the_row_above_the_screen_with_a_line_feed() {
    let wrapped = "x\r\naaaaaaaaaabbb\r\nc\r\nd";
    let terminal = fed_sized(10, 3, wrapped);
    assert_eq!(terminal.row(-1).map(|row| row.soft_wrapped), Some(true));
    let terminal = fed_sized(10, 3, &format!("{wrapped}\x1b[2;1H\x1b[1J"));
    assert_eq!(terminal.row(-1).map(|row| row.soft_wrapped), Some(false));
    assert_eq!(terminal.text(-1), "aaaaaaaaaa");
    assert_eq!(texts(&terminal), ["", "", "d"]);
}

/// Verifies: REQ-TERMINAL-4. Technique: decision table. Oracle: ECMA-48
/// 8.3.26, 8.3.64, 8.3.121 and 8.3.135, VT525's DECIC, and VTE 0.80.1's
/// vteseq.cc (DCH, ICH, SL, SR and DECIC do nothing with the cursor left
/// of the left margin).
#[test]
fn edits_ignore_a_cursor_left_of_the_margins() {
    let outside = "abcdef\x1b[?69h\x1b[3;8s\x1b[1;1H";
    for edit in ["\x1b[P", "\x1b[@", "\x1b[ @", "\x1b[ A", "\x1b['}"] {
        assert_eq!(
            screen_after(&format!("{outside}{edit}"))[0],
            "abcdef",
            "{edit:?}"
        );
    }
    // Inside them, the same edits change the row up to the right margin.
    let inside = "abcdefghij\x1b[?69h\x1b[3;8s\x1b[1;3H";
    assert_eq!(screen_after(&format!("{inside}\x1b[P"))[0], "abdefgh ij");
    assert_eq!(screen_after(&format!("{inside}\x1b[@"))[0], "ab cdefgij");
}

/// Rows of ten distinct characters each, five of them.
const TEN_COLUMNS: &str = "0123456789\r\nABCDEFGHIJ\r\nabcdefghij\r\nKLMNOPQRST\r\nklmnopqrst";

/// The margins rows 2 to 4 and columns 3 to 8, and DECOM.
const ORIGIN: &str = "\x1b[2;4r\x1b[?69h\x1b[3;8s\x1b[?6h";

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-168 and VTE 0.80.1's vteseq.cc (`collect_rect` in DECOM: from the
/// margins' corner, intersected with them, or stretched to their nearest
/// edge where it lies past them, `intersect_or_extend`).
#[test]
fn rectangles_in_decom_keep_to_the_margins() {
    let filled = texts(&fed_sized(10, 5, &format!("{ORIGIN}\x1b[120;1;1;2;2$x")));
    assert_eq!(filled, ["", "  xx", "  xx", "", ""]);
    let filled = texts(&fed_sized(10, 5, &format!("{ORIGIN}\x1b[120$x")));
    assert_eq!(filled, ["", "  xxxxxx", "  xxxxxx", "  xxxxxx", ""]);
    // Past the margins' right edge: stretched to it.
    let filled = texts(&fed_sized(10, 5, &format!("{ORIGIN}\x1b[120;1;10;1;10$x")));
    assert_eq!(filled, ["", "       x", "", "", ""]);
    // Past their bottom edge too.
    let filled = texts(&fed_sized(10, 5, &format!("{ORIGIN}\x1b[120;5;1;5;1$x")));
    assert_eq!(filled, ["", "", "", "  x", ""]);
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-169 and VTE 0.80.1's vteseq.cc (DECCRA in DECOM: the source and
/// the destination from the margins' corner, the destination kept to the
/// margins and the source cut to its size).
#[test]
fn deccra_in_decom_copies_inside_the_margins() {
    let copied = texts(&fed_sized(
        10,
        5,
        &format!("{TEN_COLUMNS}{ORIGIN}\x1b[1;1;1;2;1;2;3$v"),
    ));
    assert_eq!(copied[2], "abcdCDghij");
    assert_eq!(copied[1], "ABCDEFGHIJ");
    // A destination past the right margin: stretched to the margin, one
    // column wide, so one column of the source is copied.
    let copied = texts(&fed_sized(
        10,
        5,
        &format!("{TEN_COLUMNS}{ORIGIN}\x1b[1;1;1;2;1;1;10$v"),
    ));
    assert_eq!(copied[1], "ABCDEFGCIJ");
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc (`copy_rect`: a source starting on a wide character's right
/// half copies an empty cell for it; one ending on its left half copies
/// an erased cell of its attributes).
#[test]
fn deccra_does_not_copy_a_wide_character_it_cuts() {
    let wide = "a\x1b[1m\u{3042}\x1b[mb";
    let mut terminal = fed_sized(10, 3, &format!("{wide}\x1b[1;3;1;4;1;2;1$v"));
    assert_eq!(shown_text(&mut terminal, 1, 0), Some(String::new()));
    assert_eq!(shown_text(&mut terminal, 1, 1), Some("b".to_owned()));
    let mut terminal = fed_sized(10, 3, &format!("{wide}\x1b[1;1;1;2;1;2;1$v"));
    assert_eq!(shown_text(&mut terminal, 1, 0), Some("a".to_owned()));
    let erased = terminal
        .cell(1, 1)
        .map(|cell| (cell.attr.bold(), cell.attr.fragment()));
    assert_eq!(erased, Some((true, false)));
    assert_eq!(shown_text(&mut terminal, 1, 1), Some(String::new()));
    assert_eq!(terminal.text(0), "a\u{3042}b");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-173 and VTE 0.80.1's vteseq.cc (`rewrite_rect` as a stream: the
/// first row from the left edge, the rows between whole, the last up to
/// the right edge; a row ending before the left edge and erased cells left
/// alone; a wide character the right edge cuts left whole).
#[test]
fn deccara_as_a_stream_visits_only_written_cells() {
    let bold = |terminal: &Terminal, row, col| {
        terminal.cell(row, col).is_some_and(|cell| cell.attr.bold())
    };
    let terminal = fed_sized(10, 3, "abc\r\ndef\r\nghi\x1b[1;2;3;2;1$r");
    assert!(!bold(&terminal, 0, 0) && bold(&terminal, 0, 1) && bold(&terminal, 0, 2));
    assert!(bold(&terminal, 1, 0) && bold(&terminal, 1, 2));
    assert!(bold(&terminal, 2, 0) && bold(&terminal, 2, 1) && !bold(&terminal, 2, 2));
    // The first row ends before the left edge: nothing of it.
    let terminal = fed_sized(10, 3, "abc\r\nd\r\nghi\x1b[2;3;3;3;1$r");
    assert!(!bold(&terminal, 1, 0));
    assert!(bold(&terminal, 2, 0) && bold(&terminal, 2, 2));
    // Erased cells are left alone.
    let mut terminal = fed_sized(10, 3, "a\x1b[2Cb\x1b[1;1;1;4;1$r");
    assert!(bold(&terminal, 0, 0) && !bold(&terminal, 0, 1) && bold(&terminal, 0, 3));
    assert_eq!(shown_text(&mut terminal, 0, 1), Some(String::new()));
    // A wide character cut by the right edge keeps its attributes.
    let terminal = fed_sized(10, 3, "\u{3042}b\x1b[1;1;1;1;1$r");
    assert!(!bold(&terminal, 0, 0) && !bold(&terminal, 0, 1));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// page 5-173 and VTE 0.80.1's vteseq.cc (`rewrite_rect` as a rectangle with
/// attributes only: an erased cell inside the row becomes a space that
/// holds them).
#[test]
fn deccara_as_a_rectangle_makes_erased_cells_spaces() {
    let mut terminal = fed_sized(10, 3, "a\x1b[2Cb\x1b[2*x\x1b[1;1;1;4;1$r");
    assert_eq!(terminal.cell(0, 1).map(|cell| cell.attr.bold()), Some(true));
    assert_eq!(shown_text(&mut terminal, 0, 1), Some(" ".to_owned()));
    assert_eq!(terminal.text(0), "a  b");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (DECRARA's `VteCellAttrReverseMask`: each named attribute
/// reversed, SGR 22 and the colours ignored).
#[test]
fn decrara_reverses_every_named_attribute_but_the_colours() {
    let attr = |terminal: &Terminal| terminal.cell(0, 0).map(|cell| cell.attr);
    let plain = fed_sized(10, 3, "abc");
    let terminal = fed_sized(10, 3, "abc\x1b[1;1;1;1;2;5;7;9;53;31;41;58:5:1$t");
    assert!(attr(&terminal).is_some_and(|attr| attr.dim()
        && attr.blink()
        && attr.reverse()
        && attr.strikethrough()
        && attr.overline()));
    assert_eq!(
        attr(&terminal).map(|attr| attr.colours()),
        attr(&plain).map(|attr| attr.colours())
    );
    // 22 resets bold and dim in SGR; here it is ignored.
    let terminal = fed_sized(10, 3, "\x1b[1mabc\x1b[1;1;1;1;22$t");
    assert!(attr(&terminal).is_some_and(|attr| attr.bold()));
    let terminal = fed_sized(10, 3, "\x1b[1mabc\x1b[1;1;1;1;1;22$t");
    assert!(attr(&terminal).is_some_and(|attr| !attr.bold()));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: DEC STD 070
/// pages 5-172 and 5-175, and VTE 0.80.1's vteseq.cc (DECSERA and DECRARA
/// ignore a rectangle whose left edge passes its right).
#[test]
fn decsera_and_decrara_ignore_an_empty_rectangle() {
    let terminal = fed_sized(10, 3, "abc\x1b[1;3;1;2${");
    assert_eq!(terminal.text(0), "abc");
    let terminal = fed_sized(10, 3, "abc\x1b[1;3;1;2;1$t");
    assert_eq!(
        terminal.cell(0, 2).map(|cell| cell.attr.bold()),
        Some(false)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: VTE 0.80.1's
    /// vteseq.cc (every edit is bounded by the screen): whatever the edits
    /// and their parameters, no row holds more cells than the columns and
    /// the cursor stays on the screen. From two columns, VTE's least
    /// (`VTE_MIN_GRID_WIDTH`, room for one wide character).
    #[test]
    fn edits_keep_to_the_screen(
        edits in prop::collection::vec(
            (0_usize..24, prop::collection::vec(0_u32..70_000, 0..6)),
            0..30,
        ),
        columns in 2_u16..30,
        rows in 1_u16..10,
    ) {
        const FINALS: [&str; 24] = [
            "@", "P", "X", "J", "?J", "K", "?K", "L", "M", "S", "T", "b",
            " @", " A", "$z", "$x", "$v", "${", "'}",
            "'~", "r", "H", "E", "W",
        ];
        let mut terminal = Terminal::new(Size::new(columns, rows).unwrap(), 10);
        for (which, parameters) in edits {
            let final_bytes = FINALS.get(which).copied().unwrap_or("@");
            let (question, final_bytes) = final_bytes
                .strip_prefix('?')
                .map_or(("", final_bytes), |rest| ("?", rest));
            let parameters: Vec<String> = parameters.iter().map(ToString::to_string).collect();
            let parameters = parameters.join(";");
            let input = format!("ab\u{3042}\t\x1b[{question}{parameters}{final_bytes}");
            terminal.feed(input.as_bytes());
            terminal.feed(b"\x1b#8");
            let (row, col) = cursor(&terminal);
            assert!((0..i64::from(rows)).contains(&row), "row {row}");
            assert!((0..=i64::from(columns)).contains(&col), "column {col}");
            for at in 0..i64::from(rows) {
                let length = terminal.row(at).map_or(0, Row::len);
                assert!(length <= usize::from(columns), "row {at} holds {length}");
            }
        }
    }
}
