// SPDX-License-Identifier: GPL-3.0-or-later

//! What a terminal holds (`Terminal::held_bytes`): every store a
//! program's output grows, counted; each hyperlink's text held once and
//! given back once no cell names it; the writable rows shrunk back and cut
//! by a smaller screen; and a hyperlink never restored by DECRC, whose
//! index could by then name another (departures 4, 6, 52, 53 and 55 of the
//! port's page). Counted, never timed (CONTRIBUTING §5d rule 45).

mod common;

use atomos_terminal_emulator::row::Row;
use atomos_terminal_emulator::terminal::{HeldBytes, Size, Terminal};

use common::hyperlink_at;

/// The longest text a hyperlink has in the pool: an id of 250 bytes, the
/// `;` and a URI of 2083 (VTE's bounds).
const LONGEST: usize = 250 + 1 + 2083;

/// A terminal of `columns` and `rows` keeping 100 rows of history, its
/// hyperlinks kept.
fn sized_with_hyperlinks(columns: u16, rows: u16) -> Terminal {
    let mut terminal = Terminal::new(Size::new(columns, rows).unwrap(), 100);
    terminal.set_allow_hyperlink(true);
    terminal
}

/// OSC 8 of the hyperlink of id `id` and URI `uri`.
fn open(id: &str, uri: &str) -> String {
    format!("\x1b]8;id={id};{uri}\x1b\\")
}

/// OSC 8 that ends the hyperlink.
const CLOSE: &str = "\x1b]8;;\x1b\\";

/// Bytes that change nothing a collection reads, fed until the pool is
/// collected on VTE's period (65,536 changes, eight a byte).
fn idle(terminal: &mut Terminal) {
    terminal.feed("\x1b[m".repeat(3000).as_bytes());
}

/// Verifies: REQ-TERMINAL-21. Technique: partition. Oracle: specification
/// (codequality-r21-2): each store a program's output grows is counted in
/// its own part of the account -- the title and its stack, the keyboard
/// stacks, a property, the rows, a hyperlink, the replies and the events --
/// and the total is their sum.
#[test]
fn every_store_a_program_s_output_grows_is_counted() {
    let mut terminal = sized_with_hyperlinks(80, 24);
    let fresh = terminal.held_bytes();
    assert!(fresh.fixed > 0 && fresh.input > 0 && fresh.tabstops > 0);
    terminal.feed(b"\x1b]2;a title\x07\x1b[22t\x1b]2;another\x07");
    terminal.feed(b"\x1b[>1u\x1b[>3u");
    terminal.feed(b"\x1b]666;vte.container.name=box\x1b\\");
    terminal.feed(format!("{}text{CLOSE}", open("a", "http://a/")).as_bytes());
    terminal.feed(b"\x1b[6n\x07");
    let held = terminal.held_bytes();
    assert!(held.titles >= fresh.titles + "a title".len() + "another".len());
    assert!(held.keyboard >= fresh.keyboard + 2 * 4);
    assert!(held.properties >= fresh.properties + "box".len());
    assert!(held.rows >= fresh.rows + 4 * 20);
    assert!(held.hyperlinks >= fresh.hyperlinks + "a;http://a/".len());
    assert!(held.replies >= "\x1b[1;5R".len());
    assert!(held.events > fresh.events);
    assert_eq!(
        held.total(),
        held.fixed
            + held.rows
            + held.hyperlinks
            + held.clusters
            + held.titles
            + held.keyboard
            + held.properties
            + held.tabstops
            + held.input
            + held.replies
            + held.events
    );
    let _ = terminal.take_replies();
    let _ = terminal.take_events();
}

/// Verifies: REQ-TERMINAL-21. Technique: boundary. Oracle: specification
/// (codequality-r21-2, departures 4 and 6 of the port's page): a screen
/// of 80 by 24 whose every cell names its own hyperlink of the greatest
/// length holds each text once -- within the texts of the cells the
/// writable rows hold, the current one, and a cell's byte beyond, where
/// before each was held twice and twice as many were live (23.9 MB) -- and
/// gives every byte back once no cell names them. The whole account keeps
/// within the bound the fuzz targets hold it to.
#[test]
fn a_screen_of_distinct_maximal_links_holds_each_text_once() {
    let mut terminal = sized_with_hyperlinks(80, 24);
    let uri = format!("http://{}", "u".repeat(2083 - 7));
    let mut fed = 0;
    for number in 0..80 * 24 {
        let link = format!("{}x", open(&format!("{number:0>250}"), &uri));
        terminal.feed(link.as_bytes());
        fed += link.len();
    }
    terminal.feed(CLOSE.as_bytes());
    fed += CLOSE.len();
    let total = terminal.held_bytes().total();
    let most = HeldBytes::bound(80, 24, fed);
    assert!(total <= most, "{total} bytes held, past {most}");
    assert_eq!(
        hyperlink_at(&mut terminal, 23, 79),
        format!("{:0>250};{uri}", 80 * 24 - 1)
    );
    // The writable part of 24 rows is 32 rows of 80 cells at most.
    let cells = 32 * 80;
    let bound = (cells + 2) * LONGEST + cells + cells * 100;
    let held = terminal.held_bytes().hyperlinks;
    assert!(held <= bound, "{held} bytes of hyperlinks, past {bound}");
    assert!(held >= 80 * 24 * LONGEST, "every cell's text is held");
    terminal.feed(b"\x1b[2J\x1b[3J");
    idle(&mut terminal);
    let after = terminal.held_bytes().hyperlinks;
    assert!(after < LONGEST, "{after} bytes of hyperlinks left");
}

/// Verifies: REQ-TERMINAL-21. Technique: state transition. Oracle:
/// specification (departure 6 of the port's page): a hyperlink no cell
/// names any more is given back at the next collection, its bytes with
/// it.
#[test]
fn a_freed_hyperlink_s_bytes_are_given_back() {
    let mut terminal = sized_with_hyperlinks(80, 24);
    let before = terminal.held_bytes().hyperlinks;
    let uri = format!("http://{}", "u".repeat(2000));
    terminal.feed(format!("{}ab{CLOSE}", open("x", &uri)).as_bytes());
    assert!(terminal.held_bytes().hyperlinks >= before + 2000);
    terminal.feed(b"\r  ");
    idle(&mut terminal);
    assert!(terminal.held_bytes().hyperlinks < before + 2000);
    assert_eq!(terminal.screen().ring.hyperlink_text_bytes(), 0);
}

/// Verifies: REQ-TERMINAL-21. Technique: boundary. Oracle: specification
/// (departures 52 and 53 of the port's page): the rows a tall screen
/// wrote are held no longer once it is short -- the writable part back to
/// its floor of a screenful and two rows, a power of two, at least 32 --
/// and a narrower screen cuts its rows at its edge and gives back the
/// room beyond: the rows within the bound of the new size at once.
#[test]
fn a_smaller_screen_gives_back_the_rows_a_larger_one_wrote() {
    let mut terminal = Terminal::new(Size::new(200, 2000).unwrap(), 10_000);
    let row = "x".repeat(200);
    for _ in 0..2500 {
        terminal.feed(row.as_bytes());
    }
    let tall = terminal.held_bytes().rows;
    assert!(tall >= 2000 * 200 * 20, "{tall} bytes of rows");
    assert!(tall <= HeldBytes::rows_bound(200, 2000));
    let total = terminal.held_bytes().total();
    assert!(total <= HeldBytes::bound(200, 2000, 2500 * 200));
    terminal.resize(Size::new(200, 24).unwrap());
    let short = terminal.held_bytes().rows;
    assert!(short <= HeldBytes::rows_bound(200, 24));
    let floor = 32 * (200 * 20 + 32);
    assert!(
        short <= 2 * floor,
        "{short} bytes of rows, past {}",
        2 * floor
    );
    assert_eq!(terminal.text(23).len(), 200);
    terminal.resize(Size::new(20, 24).unwrap());
    assert_eq!(terminal.text(23), "x".repeat(20));
    let narrow = terminal.held_bytes().rows;
    assert!(narrow <= 2 * 32 * (20 * 20 + 32), "{narrow} bytes of rows");
    assert!(narrow <= HeldBytes::rows_bound(20, 24));
    terminal.resize(Size::new(200, 24).unwrap());
    assert_eq!(terminal.text(23), "x".repeat(20), "cut, not hidden");
}

/// Verifies: REQ-TERMINAL-21. Technique: state transition. Oracle:
/// departure 52 of the port's page (review termheld finding 1): a line
/// being edited over 46 rows of 80, the cursor at its start, keeps every
/// row when the screen shrinks to 10 rows and leaves the cursor above its
/// top -- the rows from the cursor's on stay writable, counted beyond the
/// screenful -- and the next key writes over the text, not into an empty
/// row.
#[test]
fn a_cursor_left_above_a_shorter_screen_keeps_its_rows() {
    let mut terminal = Terminal::new(Size::new(80, 50).unwrap(), 100);
    terminal.feed("x".repeat(80 * 46).as_bytes());
    terminal.feed(b"\x1b[1;1H");
    terminal.resize(Size::new(80, 10).unwrap());
    let row = terminal.cursor().row;
    assert_eq!(row, -36, "the paragraph's last rows shown");
    // Above the screen the history's reader reads the rows; they are the
    // writable part's still.
    assert_eq!(terminal.read_text(row), "x".repeat(80));
    assert_eq!(terminal.read_text(row + 14), "x".repeat(80));
    let cursor_at = u64::try_from(terminal.screen().insert_delta + row).unwrap();
    assert!(
        terminal.screen().ring.writable() <= cursor_at,
        "the rows from the cursor's on stay writable"
    );
    let held = terminal.held_bytes();
    assert_eq!(held.rows_kept_beyond, 36);
    assert!(held.rows <= HeldBytes::rows_bound(80, 10 + 36));
    terminal.feed(b"y");
    assert_eq!(terminal.read_text(row), format!("y{}", "x".repeat(79)));
}

/// Verifies: REQ-TERMINAL-21. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_size` fits the alternate screen only while it is
/// shown; `set_scrollback_lines` cuts its ring to the rows, the newest
/// kept) and departure 52 of the port's page (review termheld interdiff
/// 3 finding 1 (b)): the alternate screen filled with the numbers 0 to 49
/// at 50 rows and left, its cursor at its top, shows its last ten rows,
/// 40 to 49, after a resize to 10 rows while the normal screen is shown,
/// keeps no row beyond a screenful, and writing there thaws nothing: its
/// writable part stays below its floor of 32.
#[test]
fn the_alternate_screen_not_shown_keeps_vte_s_rows_and_only_a_screenful() {
    let mut terminal = Terminal::new(Size::new(80, 50).unwrap(), 100);
    terminal.feed(b"\x1b[?47h");
    let numbers: Vec<String> = (0..50).map(|number| number.to_string()).collect();
    terminal.feed(numbers.join("\r\n").as_bytes());
    terminal.feed(b"\x1b[1;1H\x1b[?47l");
    terminal.resize(Size::new(80, 10).unwrap());
    assert_eq!(terminal.held_bytes().rows_kept_beyond, 0);
    terminal.feed(b"\x1b[?47h");
    assert!(terminal.is_alternate_screen());
    assert_eq!(terminal.text(0), "40", "the ring's newest rows shown");
    assert_eq!(terminal.text(9), "49");
    terminal.feed(b"x");
    assert_eq!(terminal.text(0), "x0");
    assert!(terminal.screen().ring.writable_rows().count() < 32);
}

/// Verifies: REQ-TERMINAL-21. Technique: state transition. Oracle:
/// departure 53 of the port's page (review termheld interdiff 1 finding
/// 2), xterm's resize: a narrower screen brings the cursor and the saved
/// cursor within its edge, so that no row is written past it -- not by
/// EL at a cursor left beyond the edge and scrolled from row to row, nor
/// at one DECRC restores there.
#[test]
fn no_row_is_written_past_a_narrower_screen_s_edge() {
    let mut terminal = Terminal::new(Size::new(80, 24).unwrap(), 100);
    terminal.feed("x".repeat(80).as_bytes());
    terminal.feed(b"\x1b[2;71H\x1b7\x1b[1;80H");
    terminal.resize(Size::new(20, 24).unwrap());
    assert_eq!(terminal.cursor().col, 19);
    terminal.feed("\x1b[K\x1b[S".repeat(30).as_bytes());
    terminal.feed(b"\x1b8\x1b[K");
    assert_eq!(terminal.cursor().col, 19);
    for row in -50..24 {
        let length = terminal.row(row).map_or(0, Row::len);
        assert!(length <= 20, "row {row} holds {length} cells");
    }
    let held = terminal.held_bytes();
    assert_eq!(held.rows_kept_beyond, 0);
    assert!(held.rows <= HeldBytes::rows_bound(20, 24));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle:
/// departure 55 of the port's page (archreview-r192 R192-5 item 7): DECSC
/// saves the rendition but not the hyperlink; DECRC keeps the one being
/// written. Text written after DECRC carries no index the pool has since
/// given another hyperlink, nor one while hyperlinks are off, and a
/// hyperlink open across the two goes on.
#[test]
fn decrc_keeps_the_hyperlink_being_written() {
    // Saved with a, a closed and collected, its index given to b, b closed:
    // VTE's DECRC would write with b's index.
    let mut terminal = sized_with_hyperlinks(80, 24);
    terminal.feed(format!("{}\x1b7{CLOSE}", open("a", "http://a/")).as_bytes());
    idle(&mut terminal);
    terminal.feed(format!("\x1b[2;1H{}y{CLOSE}", open("b", "http://b/")).as_bytes());
    assert_eq!(hyperlink_at(&mut terminal, 1, 0), "b;http://b/");
    terminal.feed(b"\x1b8x");
    assert_eq!(hyperlink_at(&mut terminal, 0, 0), "");
    // Saved with a, hyperlinks turned off before DECRC.
    let mut terminal = sized_with_hyperlinks(80, 24);
    terminal.feed(format!("{}\x1b7", open("a", "http://a/")).as_bytes());
    terminal.set_allow_hyperlink(false);
    terminal.feed(b"\x1b8x");
    assert_eq!(terminal.text(0), "x");
    assert_eq!(
        hyperlink_at(&mut terminal, 0, 0),
        "",
        "written with no hyperlink"
    );
    // Open across DECSC and DECRC, the hyperlink goes on.
    let mut terminal = sized_with_hyperlinks(80, 24);
    terminal.feed(format!("{}\x1b7\x1b8x", open("a", "http://a/")).as_bytes());
    assert_eq!(hyperlink_at(&mut terminal, 0, 0), "a;http://a/");
}
