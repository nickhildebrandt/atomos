// SPDX-License-Identifier: GPL-3.0-or-later

//! The history: the rows that leave the screen, frozen into the ring's
//! streams and read back whole (VTE 0.80.1's `Ring::freeze_row` and
//! `Ring::thaw_row`), through [`Terminal::feed`], [`Terminal::read_row`],
//! [`Terminal::read_text`] and [`Terminal::hyperlink_at`].

use atomos_terminal_emulator::terminal::{Size, Terminal};
use proptest::collection;
use proptest::prelude::{prop_assert_eq, proptest};

/// The text of every row the normal screen holds, the history's first,
/// each read back as [`Terminal::read_text`] reads it.
fn held(terminal: &mut Terminal) -> Vec<String> {
    let screen = terminal.screen();
    let top = screen.insert_delta;
    let (first, next) = (screen.ring.delta(), screen.ring.next());
    let (first, next) = (
        i64::try_from(first).unwrap_or(i64::MAX),
        i64::try_from(next).unwrap_or(i64::MAX),
    );
    (first..next)
        .map(|position| terminal.read_text(position - top))
        .collect()
}

/// The row of the screen's top that the history's row `text` holds,
/// the newest such row.
fn row_of(terminal: &mut Terminal, text: &str) -> Option<i64> {
    let top = terminal.screen().insert_delta;
    let first = i64::try_from(terminal.screen().ring.delta()).unwrap_or(0);
    let texts = held(terminal);
    let index = texts.iter().rposition(|held| held == text)?;
    Some(first + i64::try_from(index).unwrap_or(0) - top)
}

/// Verifies: REQ-TERMINAL-18. Technique: state-transition. Oracle: the text
/// written -- rows far above the screen read back with their text, their
/// attributes, their hyperlinks, their wide characters and clusters, by
/// the history's readers; the screen's readers, `row`, `cell` and `text`,
/// read none of them.
#[test]
fn rows_above_the_screen_read_back_with_text_attributes_and_hyperlinks() {
    let mut terminal = Terminal::new(Size::new(20, 4).unwrap(), 1000);
    terminal.set_allow_hyperlink(true);
    terminal.feed(b"\x1b[1;31mred\x1b[0m \x1b]8;id=a;https://example.org/\x07link\x1b]8;;\x07\r\n");
    terminal.feed("wide \u{4e00} e\u{301}\r\n".as_bytes());
    for number in 0..100 {
        terminal.feed(format!("line {number}\r\n").as_bytes());
    }
    let red = row_of(&mut terminal, "red link");
    assert!(red.is_some_and(|row| row < -90), "{red:?}");
    let red = red.unwrap_or_default();
    assert!(
        terminal.row(red).is_none(),
        "the screen's reader reads no history"
    );
    assert!(terminal.cell(red, 0).is_none());
    assert_eq!(terminal.text(red), "");
    // A row of the history still writable is none to the screen's readers
    // too; the history's readers read it.
    assert!(terminal.row(-3).is_none() && terminal.cell(-3, 0).is_none());
    assert_eq!(terminal.text(-3), "");
    assert_eq!(terminal.read_text(-3), "line 94");
    assert!(terminal.read_row(-3).is_some());
    // The row above the screen is the screen's readers' too.
    assert_eq!(terminal.text(-1), "line 96");
    let cells = terminal.read_row(red).map(|row| row.cells().to_vec());
    let cells = cells.unwrap_or_default();
    assert_eq!(cells.len(), 8);
    assert!(
        cells
            .iter()
            .take(3)
            .all(|cell| cell.attr.bold() && cell.attr.fore() == 513)
    );
    assert!(cells.iter().skip(3).all(|cell| !cell.attr.bold()));
    assert!(
        (4..8).all(|column| {
            terminal.hyperlink_at(red, column).as_deref() == Some("a;https://example.org/")
        }),
        "each cell of the link keeps it in the history"
    );
    assert_eq!(terminal.hyperlink_at(red, 3), None);
    assert_eq!(
        terminal.hyperlink_at(red, 4).as_deref(),
        Some("a;https://example.org/")
    );
    assert_eq!(terminal.hyperlink_at(red, -1), None);
    let wide = red + 1;
    assert_eq!(terminal.read_text(wide), "wide \u{4e00} e\u{301}");
    let fragment = terminal.read_row(wide).and_then(|row| row.get(6).copied());
    assert!(fragment.is_some_and(|cell| cell.attr.fragment()));
    assert_eq!(terminal.read_text(wide + 1), "line 0");
    // The screen shows lines 97 to 99 and the cursor's row.
    assert_eq!(terminal.read_text(-1), "line 96");
    assert!(terminal.read_row(-1000).is_none());
    assert_eq!(terminal.read_text(-1000), "");
    assert_eq!(terminal.hyperlink_at(-1000, 0), None);
    assert_eq!(terminal.read_text(0), "line 97");
    assert_eq!(terminal.text(0), "line 97", "the screen's top, writable");
}

/// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle: VTE 0.80.1's
/// ring.cc (`maybe_discard_one_row`) -- the history keeps the rows its
/// bound allows, the newest, each read back in its order; a reset with the
/// history and ED 3 drop them.
#[test]
fn the_history_keeps_as_many_rows_as_its_bound_and_drops_them_on_a_reset() {
    let mut terminal = Terminal::new(Size::new(20, 4).unwrap(), 50);
    for number in 0..200 {
        terminal.feed(format!("line {number}\r\n").as_bytes());
    }
    let texts = held(&mut terminal);
    assert_eq!(texts.len(), 50);
    assert_eq!(texts.last().map(String::as_str), Some(""));
    for (number, text) in (151..200).zip(&texts) {
        assert_eq!(text, &format!("line {number}"));
    }
    terminal.feed(b"\x1b[3J");
    assert_eq!(held(&mut terminal).len(), 4);
    for number in 0..100 {
        terminal.feed(format!("again {number}\r\n").as_bytes());
    }
    assert_eq!(terminal.read_text(-1), "again 96");
    terminal.feed(b"\x1bc");
    assert!(held(&mut terminal).iter().all(String::is_empty));
    assert!(terminal.read_row(-1).is_none());
}

/// Verifies: REQ-TERMINAL-2, REQ-TERMINAL-18. Technique: boundary. Oracle:
/// the rows the terminal holds -- a row number far past the screen or the
/// history, either way, reads as none and no text, once the screen has
/// scrolled, and nothing overflows.
#[test]
fn rows_past_the_screen_and_the_history_read_as_none() {
    let mut terminal = Terminal::new(Size::new(20, 4).unwrap(), 100);
    for number in 0..50 {
        terminal.feed(format!("line {number}\r\n").as_bytes());
    }
    assert!(terminal.screen().insert_delta > 0);
    for row in [i64::MAX, i64::MIN, 4, -1_000] {
        assert!(terminal.row(row).is_none(), "{row}");
        assert!(terminal.cell(row, 0).is_none(), "{row}");
        assert_eq!(terminal.text(row), "", "{row}");
        assert!(terminal.read_row(row).is_none(), "{row}");
        assert_eq!(terminal.read_text(row), "", "{row}");
        assert!(terminal.hyperlink_at(row, 0).is_none(), "{row}");
    }
}

/// Verifies: REQ-TERMINAL-18. Technique: state-transition. Oracle: VTE
/// 0.80.1's `Terminal::set_size` and `find_row_data` -- a terminal made
/// taller shows rows of its history again, which were frozen, each now
/// writable and read as written, the row above the screen too.
#[test]
fn a_terminal_made_taller_shows_its_history_s_rows_writable() {
    let mut terminal = Terminal::new(Size::new(20, 4).unwrap(), 1000);
    for number in 0..100 {
        terminal.feed(format!("line {number}\r\n").as_bytes());
    }
    // The rows the taller screen takes in, from the one above its top
    // (row 40 of the ring) on, are frozen while the screen is short.
    let frozen = terminal.screen().ring.writable();
    assert!(
        frozen > 40,
        "rows 40 to {} are frozen before the resize",
        frozen - 1
    );
    assert!(terminal.screen().ring.writable_index(40).is_none());
    terminal.resize(Size::new(20, 60).unwrap());
    assert!(terminal.screen().ring.writable() <= 40, "thawed");
    for row in -1..60 {
        assert!(terminal.row(row).is_some(), "row {row} writable");
        let text = terminal.text(row);
        assert_eq!(text, terminal.read_text(row));
    }
    assert_eq!(terminal.text(-1), "line 40");
    let shown: Vec<String> = (0..60).map(|row| terminal.text(row)).collect();
    let expected: Vec<String> = (41..100)
        .map(|number| format!("line {number}"))
        .chain([String::new()])
        .collect();
    assert_eq!(shown, expected);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-18. Technique: property. Oracle: the lines
    /// written -- any lines of printable text, some coloured, fed to a
    /// terminal of a few rows, read back from its history as written, the
    /// rows a line wraps into joined.
    #[test]
    fn any_lines_written_read_back_from_the_history(
        lines in collection::vec(("[ -~\u{e0}-\u{ff}\u{4e00}-\u{4e20}]{0,30}", 0_u8..8), 1..80),
    ) {
        let mut terminal = Terminal::new(Size::new(12, 3).unwrap(), 10_000);
        for (line, colour) in &lines {
            terminal.feed(format!("\x1b[3{colour}m{line}\x1b[0m\r\n").as_bytes());
        }
        let top = terminal.screen().insert_delta;
        let first = i64::try_from(terminal.screen().ring.delta()).unwrap_or(0);
        let mut read = Vec::new();
        let mut joined = String::new();
        for position in first..top + 3 {
            let row = position - top;
            let wraps = terminal.read_row(row).is_some_and(|data| data.soft_wrapped);
            let text = terminal.read_text(row);
            joined.push_str(&text);
            if !wraps {
                read.push(std::mem::take(&mut joined));
            }
        }
        let written: Vec<String> = lines.iter().map(|(line, _)| line.clone()).collect();
        prop_assert_eq!(read.get(..written.len()), Some(&written[..]));
    }
}
