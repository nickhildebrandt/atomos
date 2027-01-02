// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen as shown (`atomos_terminal_emulator::shown`): a row as a
//! view in another process draws it, read back from the bytes of the one
//! encoding; the damage as a scroll and rows, held to a view that keeps
//! its rows by it; and the encoding held to items written by hand from its
//! definition, and to its refusals.

mod common;

use atomos_terminal_emulator::cell::ShellIntegration;
use atomos_terminal_emulator::colour::Rgb;
use atomos_terminal_emulator::shown::{
    self, Emphasis, Fault, Refusal, Shown, ShownCell, ShownCursor, ShownRow, Underline,
};
use atomos_terminal_emulator::terminal::{CursorStyle, SIZE_MAX, Size, Terminal};
use proptest::prelude::{prop, prop_assert_eq, proptest};

use common::{rgb, standard};

/// VTE's default foreground, a grey.
const FOREGROUND: Rgb = rgb(0xc000, 0xc000, 0xc000);

/// VTE's default background, black.
const BACKGROUND: Rgb = rgb(0, 0, 0);

/// `shown` written by the one encoding and read back: what a view in
/// another process holds of it.
fn carried(shown: &Shown) -> Shown {
    let mut bytes = Vec::new();
    shown::write(shown, &mut bytes);
    let read = shown::read(&bytes);
    let Ok((again, length)) = read else {
        unreachable!("the encoding refused what it wrote: {read:?}");
    };
    assert_eq!(length, bytes.len());
    again
}

/// The row `row` of `terminal` as a view in another process holds it.
fn carried_row(terminal: &mut Terminal, row: u16) -> ShownRow {
    match carried(&Shown::Row(
        terminal.shown_row(i64::from(row)).unwrap_or_default(),
    )) {
        Shown::Row(shown) => shown,
        other => unreachable!("a row read back as {other:?}"),
    }
}

/// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-16. Technique: partition.
/// Oracle: VTE's `determine_colors` and `rgb_from_index` (bold text in the
/// default foreground drawn in the bold colour; `bold-is-bright` off, so
/// SGR 1 leaves a legacy colour as it is; reverse video; a direct colour's
/// components widened by `VTE_RGB_COLOR_GET_COMPONENT`), its default
/// palette (the legacy red 0xc000, 0, 0; the foreground grey 0xc000; the
/// background black), and OSC 8's and SGR 58's forms: a row with a legacy
/// bold colour, bold in the default foreground, a cluster, a wide
/// character, a hyperlink, reverse video and a direct underline colour,
/// read back from the encoding's bytes alone.
#[test]
fn a_row_is_shown_as_a_second_process_draws_it() {
    let mut terminal = Terminal::new(Size::new(20, 3).unwrap(), 10);
    terminal.set_allow_hyperlink(true);
    terminal.feed(b"\x1b]5;0;#102030\x07");
    terminal.feed(b"\x1b[1;31mR\x1b[39mB\x1b[m");
    terminal.feed("e\u{301}\u{4e2d}".as_bytes());
    terminal.feed(b"\x1b]8;;https://example.org/\x1b\\L\x1b]8;;\x1b\\");
    terminal.feed(b"\x1b[7mV\x1b[m\x1b[4:3;58:2::255:128:16mU\x1b[m");
    let row = carried_row(&mut terminal, 0);
    assert_eq!(row.len(), 20);
    assert!(!row.is_empty() && ShownRow::default().is_empty());
    assert!(!row.is_soft_wrapped());
    let cell = |column: usize| {
        row.cell(column)
            .copied()
            .unwrap_or_else(|| unreachable!("a row of 20 cells lacks column {column}"))
    };
    // The legacy red stays the palette's red in bold.
    assert_eq!(row.cell_text(0), "R");
    assert_eq!(cell(0).style().foreground(), rgb(0xc000, 0, 0));
    assert!(cell(0).style().has(Emphasis::Bold));
    // Bold in the default foreground takes the bold colour OSC 5 set.
    assert_eq!(cell(1).style().foreground(), rgb(0x1010, 0x2020, 0x3030));
    assert_eq!(cell(1).style().background(), BACKGROUND);
    // A base and its mark in one cell, written out.
    assert_eq!((row.cell_text(2), cell(2).width()), ("e\u{301}", 1));
    assert!(!cell(2).style().has(Emphasis::Bold));
    // A wide character's head, and the cell it continues into.
    assert_eq!((row.cell_text(3), cell(3).width()), ("\u{4e2d}", 2));
    assert!(cell(4).is_continuation() && row.cell_text(4).is_empty());
    // The hyperlink by its id, its address asked for once.
    let id = cell(5)
        .hyperlink()
        .unwrap_or_else(|| unreachable!("the linked cell names no hyperlink"));
    assert_eq!(row.hyperlinks().collect::<Vec<_>>(), [id]);
    let link = terminal
        .hyperlink(id)
        .unwrap_or_else(|| unreachable!("the id of a cell shown names no hyperlink"));
    assert_eq!(link.uri(), "https://example.org/");
    assert_eq!(
        carried(&Shown::Hyperlink(link.clone())),
        Shown::Hyperlink(link)
    );
    assert_eq!(cell(6).hyperlink(), None);
    // Reverse video swaps the colours as drawn.
    assert_eq!(
        (cell(6).style().foreground(), cell(6).style().background()),
        (BACKGROUND, FOREGROUND)
    );
    // A curly underline in a direct colour of four, five and four bits,
    // each widened as VTE widens it: the bits kept, then half the step
    // they dropped, the byte twice.
    assert_eq!(cell(7).style().underline(), Some(Underline::Curly));
    assert_eq!(cell(7).style().decoration(), rgb(0xf8f8, 0x8484, 0x1818));
    // The underline's colour not set is the foreground.
    assert_eq!(cell(0).style().decoration(), rgb(0xc000, 0, 0));
    // The columns not written: empty, in the default colours.
    assert_eq!((row.cell_text(8), cell(8).width()), ("", 1));
    assert_eq!(cell(19).style().foreground(), FOREGROUND);
    assert_eq!(
        cell(19).style().shell_integration(),
        ShellIntegration::Output
    );
    assert_eq!(row.text(), "RBe\u{301}\u{4e2d}LVU");
    assert!(terminal.shown_row(3).is_none());
}

/// Verifies: REQ-TERMINAL-14. Technique: partition. Oracle: VTE's default
/// palette (the cube's 196 is 0xffff, 0, 0) and SGR 38's direct form: a
/// colour of the 256, a direct colour eight bits a component, and a colour
/// the view unset, drawn in the default foreground or background, and in
/// VTE's grey and black where the view unset those too.
#[test]
fn every_kind_of_colour_is_drawn_and_one_unset_in_the_default() {
    let mut terminal = Terminal::new(Size::new(10, 2).unwrap(), 0);
    terminal.feed(b"\x1b[38;5;196ma\x1b[38;2;1;2;3mb\x1b[31;42mc\x1b[m");
    let colours = |terminal: &mut Terminal, column: usize| {
        let row = terminal.shown_row(0).unwrap_or_default();
        row.cell(column)
            .map(|cell| (cell.style().foreground(), cell.style().background()))
    };
    assert_eq!(
        colours(&mut terminal, 0),
        Some((rgb(0xffff, 0, 0), BACKGROUND))
    );
    assert_eq!(
        colours(&mut terminal, 1),
        Some((rgb(0x0101, 0x0202, 0x0303), BACKGROUND))
    );
    terminal.set_colour(1, None);
    terminal.set_colour(2, None);
    assert_eq!(colours(&mut terminal, 2), Some((FOREGROUND, BACKGROUND)));
    terminal.set_colours(Some(rgb(1, 1, 1)), Some(rgb(2, 2, 2)), &[]);
    for special in [256, 257] {
        terminal.set_colour(special, None);
    }
    assert_eq!(colours(&mut terminal, 5), Some((FOREGROUND, BACKGROUND)));
    // The screen's reverse video swaps the default colours alone: a red
    // foreground stays red, on the default foreground.
    let mut terminal = Terminal::new(Size::new(10, 2).unwrap(), 0);
    terminal.feed(b"\x1b[?5h\x1b[31mR\x1b[m ");
    assert_eq!(
        colours(&mut terminal, 0),
        Some((rgb(0xc000, 0, 0), FOREGROUND))
    );
    assert_eq!(colours(&mut terminal, 1), Some((BACKGROUND, FOREGROUND)));
}

/// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-16. Technique: partition.
/// Oracle: SGR 4's colon forms and OSC 133's marks as VTE keeps them, and
/// the encoding's round trip: each of the five underlines and the
/// command's mark, read back from the bytes as they were written; a
/// column past the row holds no characters.
#[test]
fn every_underline_and_mark_reads_back() {
    let mut terminal = Terminal::new(Size::new(10, 2).unwrap(), 0);
    terminal.feed(b"\x1b[4:1ma\x1b[4:2mb\x1b[4:3mc\x1b[4:4md\x1b[4:5me\x1b[m");
    terminal.feed(b"\x1b]133;B\x07f");
    let row = carried_row(&mut terminal, 0);
    let underlines: Vec<Option<Underline>> = (0..5)
        .map(|column| row.cell(column).and_then(|cell| cell.style().underline()))
        .collect();
    assert_eq!(
        underlines,
        [
            Some(Underline::Single),
            Some(Underline::Double),
            Some(Underline::Curly),
            Some(Underline::Dotted),
            Some(Underline::Dashed),
        ]
    );
    assert_eq!(
        row.cell(5).map(|cell| cell.style().shell_integration()),
        Some(ShellIntegration::Command)
    );
    assert_eq!(row.cell_text(10), "");
}

/// Verifies: REQ-TERMINAL-14. Technique: partition. Oracle: VTE's
/// `determine_colors` and `rgb_from_index` (vte.cc:8658, :6535), and the
/// decoration's default in `draw_cells` (vte.cc:8831): faint text's
/// foreground of the palette at two thirds of each component (xterm's
/// formula), a direct one as it is; faint before reverse video, so the
/// faint colour becomes the background; the underline's colour not set the
/// faint foreground.
#[test]
fn faint_text_is_drawn_at_two_thirds_of_its_palette_colour() {
    let mut terminal = Terminal::new(Size::new(10, 2).unwrap(), 0);
    terminal.feed(b"\x1b[2;4ma\x1b[38;2;30;60;90mb\x1b[7;39mc\x1b[m");
    let row = terminal.shown_row(0).unwrap_or_default();
    let style = |column: usize| {
        row.cell(column).map_or_else(
            || unreachable!("a row of 10 cells lacks column {column}"),
            |cell| *cell.style(),
        )
    };
    let faint = rgb(0x8000, 0x8000, 0x8000);
    assert_eq!(
        (style(0).foreground(), style(0).decoration()),
        (faint, faint)
    );
    assert_eq!(style(1).foreground(), rgb(0x1e1e, 0x3c3c, 0x5a5a));
    assert_eq!(
        (style(2).foreground(), style(2).background()),
        (BACKGROUND, faint)
    );
}

/// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-15. Technique: state
/// transition. Oracle: VTE's `set_allow_hyperlink` (vte.cc:10329): while
/// hyperlinks are not allowed no cell is shown with one, and turning them
/// on or off draws every row anew.
#[test]
fn hyperlinks_not_allowed_are_not_shown() {
    let mut terminal = Terminal::new(Size::new(10, 3).unwrap(), 0);
    terminal.set_allow_hyperlink(true);
    terminal.feed(b"\x1b]8;;https://example.org/\x1b\\a\x1b]8;;\x1b\\");
    let linked = |terminal: &mut Terminal| {
        terminal
            .shown_row(0)
            .and_then(|row| row.cell(0).and_then(ShownCell::hyperlink))
    };
    assert!(linked(&mut terminal).is_some());
    let _ = terminal.take_damage();
    terminal.set_allow_hyperlink(false);
    assert_eq!(linked(&mut terminal), None);
    assert_eq!(terminal.take_damage().count(), 3);
    terminal.set_allow_hyperlink(true);
    assert_eq!(terminal.take_damage().count(), 3);
}

/// Verifies: REQ-TERMINAL-15. Technique: state transition. Oracle: VTE's
/// end of a chunk (vte.cc:4038): the cursor's position, its showing
/// (DECTCEM) and its style are told as the cursor changed, no row drawn
/// anew; the same showing set again tells nothing.
#[test]
fn the_cursor_is_told_apart_from_the_rows() {
    let mut terminal = standard();
    let _ = (terminal.take_damage(), terminal.take_changes());
    for write in ["\x1b[?25l", "\x1b[?25h", "\x1b[3 q", "\x1b[5;5H"] {
        terminal.feed(write.as_bytes());
        assert!(terminal.take_damage().is_empty(), "{write:?}");
        assert!(terminal.take_changes().cursor, "{write:?}");
    }
    terminal.feed(b"\x1b[?25h");
    assert!(!terminal.take_changes().cursor);
    terminal.resize(Size::new(80, 20).unwrap());
    assert!(terminal.take_changes().cursor);
}

/// Verifies: REQ-TERMINAL-16. Technique: partition. Oracle: the faults'
/// definitions: each refusal says its fault in its own words.
#[test]
fn each_fault_says_itself() {
    for (fault, said) in [
        (Fault::Ended, "the input ends before the item is whole"),
        (Fault::Kind(9), "the byte 9 names no kind of item"),
        (Fault::Flags, "a row's flags hold a bit other than its wrap"),
        (Fault::Cells, "a row holds more cells than a row may"),
        (
            Fault::Run,
            "a run holds no cell, or more than the row has left",
        ),
        (
            Fault::Repeated,
            "a run shares its style and hyperlink with the run before it",
        ),
        (Fault::Underline, "an underline past the five there are"),
        (Fault::Emphasis, "an attribute's bit past the six there are"),
        (
            Fault::ShellIntegration,
            "a shell integration's mark past the three there are",
        ),
        (Fault::Width, "a cell wider than a tab may be"),
        (
            Fault::TextLength,
            "a cell's characters longer than a cell holds, or a continuation's",
        ),
        (Fault::Text, "characters that are not UTF-8"),
        (
            Fault::Rows,
            "a scroll past the rows, or a set of rows with a bit past them",
        ),
        (Fault::Hyperlink, "a hyperlink's id 0"),
        (
            Fault::Uri,
            "a hyperlink's URI empty or longer than 2083 bytes",
        ),
        (
            Fault::Span,
            "a cell's columns out of step with the cells that continue it",
        ),
        (
            Fault::Position,
            "a cursor past the most rows or columns a screen has",
        ),
        (
            Fault::CursorFlags,
            "a cursor's flags hold a bit past the three there are",
        ),
        (
            Fault::CursorStyle,
            "a cursor's style past the seven there are",
        ),
    ] {
        assert_eq!(fault.to_string(), said);
        assert_eq!(
            Refusal { fault, at: 3 }.to_string(),
            format!("a shown item is refused at byte 3: {said}")
        );
    }
}

/// Verifies: REQ-TERMINAL-14. Technique: state transition. Oracle:
/// specification -- a hyperlink's id names it while a cell does, and once
/// the pool has collected it, the id names nothing, even when its index is
/// given again: the new hyperlink gets another id.
#[test]
fn a_hyperlinks_id_is_never_given_to_another() {
    let mut terminal = Terminal::new(Size::new(10, 2).unwrap(), 0);
    terminal.set_allow_hyperlink(true);
    terminal.feed(b"\x1b]8;;https://example.org/a\x1b\\a\x1b]8;;\x1b\\");
    let first = terminal
        .shown_row(0)
        .and_then(|row| row.cell(0).and_then(ShownCell::hyperlink));
    let first = first.unwrap_or_else(|| unreachable!("the first link is not shown"));
    // Overwritten, the cell names no hyperlink; a collection frees it.
    terminal.feed(b"\rb");
    // Enough bytes for VTE's period of collection.
    terminal.feed(&b"\x1b[H".repeat(1 << 14));
    terminal.feed(b"\x1b]8;;https://example.org/c\x1b\\c\x1b]8;;\x1b\\");
    let second = terminal
        .shown_row(0)
        .and_then(|row| row.cell(0).and_then(ShownCell::hyperlink));
    let second = second.unwrap_or_else(|| unreachable!("the second link is not shown"));
    assert_ne!(first, second);
    assert_eq!(terminal.hyperlink(first), None);
    assert_eq!(
        terminal.hyperlink(second).map(|link| link.uri().to_owned()),
        Some("https://example.org/c".to_owned())
    );
}

/// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-18. Technique: state
/// transition. Oracle: the text written -- a row of the history is shown
/// through the one `shown_row`, its text as written, and its hyperlink,
/// frozen with no index of its own, gets an id of the pool as a screen's
/// does, which names its URI; above the history's oldest row none is
/// shown.
#[test]
fn a_row_of_the_history_is_shown_with_a_hyperlink_of_its_own() {
    let mut terminal = Terminal::new(Size::new(20, 4).unwrap(), 1000);
    terminal.set_allow_hyperlink(true);
    terminal.feed(b"see \x1b]8;;https://example.org/h\x1b\\here\x1b]8;;\x1b\\\r\n");
    for number in 0..50 {
        terminal.feed(format!("line {number}\r\n").as_bytes());
    }
    let row = (-60..0).find(|&row| terminal.read_text(row) == "see here");
    let row = row.unwrap_or_else(|| unreachable!("the linked row is not in the history"));
    assert!(row < -40, "{row}");
    let shown = terminal.shown_row(row).unwrap_or_default();
    assert_eq!(shown.text(), "see here");
    assert_eq!(shown.cell(3).and_then(ShownCell::hyperlink), None);
    let id = shown.cell(4).and_then(ShownCell::hyperlink);
    let id = id.unwrap_or_else(|| unreachable!("the history's link is not shown"));
    assert_eq!(shown.hyperlinks().collect::<Vec<_>>(), [id]);
    assert!(
        (4..8).all(|column| shown.cell(column).and_then(ShownCell::hyperlink) == Some(id)),
        "each cell of the link names the one id"
    );
    assert_eq!(
        terminal.hyperlink(id).map(|link| link.uri().to_owned()),
        Some("https://example.org/h".to_owned())
    );
    let above = terminal.shown_row(-2);
    assert_eq!(above.as_ref().map(ShownRow::text), Some("line 45"));
    assert!(terminal.shown_row(row - 1).is_none());
}

/// Verifies: REQ-TERMINAL-15. Technique: state transition. Oracle:
/// specification -- a line feed at the bottom of a full screen is a scroll
/// of one and the one new row; a character written in the middle is its
/// row alone (the budget of the view, 06-uitermview1: one row built).
#[test]
fn a_line_feed_at_the_bottom_is_a_scroll_of_one_and_one_row() {
    let mut terminal = standard();
    for line in 0..24 {
        terminal.feed(format!("line {line}\r\n").as_bytes());
    }
    terminal.feed(b"last");
    let _ = terminal.take_damage();
    terminal.feed(b"\r\nnext");
    let damage = terminal.take_damage();
    assert_eq!(damage.scrolled(), 1);
    assert_eq!(damage.rows().collect::<Vec<_>>(), [23]);
    assert_eq!(
        carried(&Shown::Damage(damage.clone())),
        Shown::Damage(damage)
    );
    terminal.feed(b"\x1b[11;5H");
    let _ = terminal.take_damage();
    terminal.feed(b"x");
    let damage = terminal.take_damage();
    assert_eq!(damage.scrolled(), 0);
    assert_eq!(damage.rows().collect::<Vec<_>>(), [10]);
    // Twenty-four line feeds at the bottom, or more, are every row new.
    terminal.feed(b"\x1b[24H");
    let _ = terminal.take_damage();
    terminal.feed(&b"\n".repeat(30));
    let damage = terminal.take_damage();
    assert_eq!((damage.scrolled(), damage.count()), (24, 24));
}

/// A view that keeps the rows it was given: each damage scrolls its rows
/// and replaces those it names by the terminal's.
struct View {
    /// The rows held, from the screen's top.
    rows: Vec<ShownRow>,
}

impl View {
    /// Takes the damage of `terminal` and draws it.
    fn draw(&mut self, terminal: &mut Terminal) {
        let damage = match carried(&Shown::Damage(terminal.take_damage())) {
            Shown::Damage(damage) => damage,
            other => unreachable!("a damage read back as {other:?}"),
        };
        self.rows
            .resize(usize::from(damage.height()), ShownRow::default());
        let scrolled = usize::from(damage.scrolled()).min(self.rows.len());
        self.rows.rotate_left(scrolled);
        for row in damage.rows() {
            if let Some(held) = self.rows.get_mut(usize::from(row)) {
                *held = carried_row(terminal, row);
            }
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-15, REQ-TERMINAL-14. Technique: property.
    /// Oracle: the terminal's own rows -- a view that draws only what each
    /// damage names, after moving its rows by the damage's scroll, holds
    /// every row of the screen as it is shown, whatever the program wrote:
    /// text, line feeds at the bottom and in margins, erasures, insertions
    /// and deletions, colours, faintness and their reversal, the screen's
    /// reverse video saved and restored with the cursor, hyperlinks, the
    /// alternate screen, resets and resizes.
    #[test]
    fn a_view_drawing_only_the_damage_holds_the_screen(
        writes in prop::collection::vec(
            prop::sample::select(vec![
                "a", "wide \u{4e2d}", "e\u{301}", "\r\n", "\n", "\r", "\x1bM", "\x1bD",
                "\x1b[2;5r", "\x1b[r", "\x1b[?69h\x1b[3;6s", "\x1b[?69l", "\x1b[3L", "\x1b[2M",
                "\x1b[K", "\x1b[1K", "\x1b[2J", "\x1b[J", "\x1b[3@", "\x1b[2P", "\x1b[4X",
                "\x1b[5;3H", "\x1b[20;1H", "\x1b[S", "\x1b[2T", "\x1b[41;1;7m", "\x1b[m",
                "\x1b[?5h", "\x1b[?5l", "\x1b]4;1;#123456\x07", "\x1b]5;0;#654321\x07",
                "\x1b]8;;https://example.org/\x1b\\", "\x1b]8;;\x1b\\", "\x1b[?1049h",
                "\x1b[?1049l", "\x1bc", "\x1b[!p", "\x1b#8", "\x1b[3$x", "\x1b[ @", "\x1b[ A",
                "\x1b[1;2;3;4$z", "\x1b[4h", "\x1b[4l", "\x1b[?7l", "\x1b[?7h", "\t", "\x1b[3b",
                "\x1b[?2027h", "\x1b[3;1;4;2;2;1;1$v", "\x1b[1;1;2;2;1$r", "\x1b[8;6;14t",
                "\x1b7", "\x1b8", "\x1b[1;4r", "\x1b[?1048h", "\x1b[?1048l", "\x1b[2m",
                "\x1b[?25l", "\x1b[?25h",
            ]),
            0..60,
        ),
        sizes in prop::collection::vec((2_u16..14, 1_u16..8), 0..3),
    ) {
        let mut terminal = Terminal::new(Size::new(12, 6).unwrap(), 8);
        terminal.set_allow_hyperlink(true);
        let mut view = View { rows: Vec::new() };
        view.draw(&mut terminal);
        let mut sizes = sizes.into_iter();
        for (step, write) in writes.iter().enumerate() {
            terminal.feed(write.as_bytes());
            if step % 17 == 16 && let Some((columns, rows)) = sizes.next() {
                terminal.resize(Size::new(columns, rows).unwrap());
            }
            view.draw(&mut terminal);
            let height = u16::try_from(terminal.rows()).unwrap_or(u16::MAX);
            let screen: Vec<ShownRow> = (0..height)
                .map(|row| terminal.shown_row(i64::from(row)).unwrap_or_default())
                .collect();
            prop_assert_eq!(&view.rows, &screen, "after {:?}", writes.get(..=step));
        }
    }

    /// Verifies: REQ-TERMINAL-16. Technique: property. Oracle: round trip
    /// -- every row a terminal shows is read back from its writing as it
    /// was, every byte taken.
    #[test]
    fn every_row_shown_reads_back_as_written(
        text in "[ -~\u{e9}\u{301}\u{4e2d}\u{1f600}\t]{0,80}",
        attributes in prop::collection::vec(0_u8..110, 0..6),
    ) {
        let mut terminal = Terminal::new(Size::new(30, 4).unwrap(), 0);
        terminal.set_allow_hyperlink(true);
        let sgr: Vec<String> = attributes.iter().map(u8::to_string).collect();
        terminal.feed(format!("\x1b]8;;https://example.org/\x1b\\\x1b[{}m{text}", sgr.join(";")).as_bytes());
        for row in 0..4 {
            let shown = Shown::Row(terminal.shown_row(row).unwrap_or_default());
            prop_assert_eq!(carried(&shown), shown);
        }
    }
}

/// A row of two cells written by hand from the encoding's definition: a
/// bold `a` and an e with an acute accent (U+00E9) of two bytes, the foreground the legacy red, the
/// background black, the underline's colour the foreground's, no
/// hyperlink, one run; the row wraps into the next.
const ROW: [u8; 42] = [
    1, // a row
    1, // wraps into the next
    2, 0, // two cells
    0x00, 0xc0, 0, 0, 0, 0, // the foreground: 0xc000, 0, 0
    0, 0, 0, 0, 0, 0, // the background: black
    0x00, 0xc0, 0, 0, 0, 0, // the decoration: 0xc000, 0, 0
    0, // no underline
    1, // bold
    1, // the prompt
    0, 0, 0, 0, 0, 0, 0, 0, // no hyperlink
    2, 0, // a run of two cells
    1, 1, b'a', // one column, one byte
    1, 2, 0xc3, 0xa9, // one column, two bytes
];

/// A damage written by hand: a scroll of one on a screen of three rows,
/// the first and the last drawn anew.
const DAMAGE: [u8; 13] = [2, 1, 0, 3, 0, 0b101, 0, 0, 0, 0, 0, 0, 0];

/// A hyperlink's address written by hand: the id 2^21 + 1, the URI `a:b`.
const HYPERLINK: [u8; 14] = [3, 1, 0, 0x20, 0, 0, 0, 0, 0, 3, 0, b'a', b':', b'b'];

/// The cursor written by hand: row 3, column 7, shown, a steady block, a
/// background of its own of 0x1000, 0x2000, 0x3000, no foreground.
const CURSOR: [u8; 13] = [
    4, // the cursor
    3, 0, // row 3
    7, 0,     // column 7
    0b011, // shown, a background follows
    2,     // a steady block
    0x00, 0x10, 0x00, 0x20, 0x00, 0x30, // the background
];

/// Verifies: REQ-TERMINAL-16. Technique: syntax. Oracle: the encoding's
/// definition (`atomos_terminal_emulator::shown`'s encoding): items written
/// by hand from it read as the values they say, and are written again as
/// the same bytes.
#[test]
fn items_written_by_hand_read_as_their_definition_says() {
    let read = shown::read(&ROW);
    let Ok((Shown::Row(row), 42)) = read else {
        unreachable!("{read:?}");
    };
    assert!(row.is_soft_wrapped());
    assert_eq!((row.len(), row.text()), (2, "a\u{e9}"));
    assert_eq!((row.cell_text(0), row.cell_text(1)), ("a", "\u{e9}"));
    for cell in row.cells() {
        let style = cell.style();
        assert_eq!(
            (style.foreground(), style.background(), style.decoration()),
            (rgb(0xc000, 0, 0), BACKGROUND, rgb(0xc000, 0, 0))
        );
        assert_eq!(style.underline(), None);
        let set: Vec<Emphasis> = Emphasis::ALL
            .into_iter()
            .filter(|&emphasis| style.has(emphasis))
            .collect();
        assert_eq!(set, [Emphasis::Bold]);
        assert_eq!(style.shell_integration(), ShellIntegration::Prompt);
        assert_eq!((cell.width(), cell.hyperlink()), (1, None));
    }
    let read = shown::read(&DAMAGE);
    let Ok((Shown::Damage(damage), 13)) = read else {
        unreachable!("{read:?}");
    };
    assert_eq!((damage.scrolled(), damage.height()), (1, 3));
    assert_eq!(damage.rows().collect::<Vec<_>>(), [0, 2]);
    let read = shown::read(&HYPERLINK);
    let Ok((Shown::Hyperlink(link), 14)) = read else {
        unreachable!("{read:?}");
    };
    assert_eq!(link.uri(), "a:b");
    let read = shown::read(&CURSOR);
    let Ok((Shown::Cursor(cursor), 13)) = read else {
        unreachable!("{read:?}");
    };
    assert_eq!(
        (
            cursor.row(),
            cursor.column(),
            cursor.is_shown(),
            cursor.style()
        ),
        (3, 7, true, CursorStyle::SteadyBlock)
    );
    assert_eq!(
        (cursor.background(), cursor.foreground()),
        (Some(rgb(0x1000, 0x2000, 0x3000)), None)
    );
    for (bytes, item) in [
        (ROW.as_slice(), Shown::Row(row)),
        (DAMAGE.as_slice(), Shown::Damage(damage)),
        (HYPERLINK.as_slice(), Shown::Hyperlink(link)),
        (CURSOR.as_slice(), Shown::Cursor(cursor)),
    ] {
        let mut written = Vec::new();
        shown::write(&item, &mut written);
        assert_eq!(written, bytes);
        // What follows an item is left to the next.
        let mut longer = bytes.to_vec();
        longer.push(9);
        assert_eq!(shown::read(&longer), Ok((item, bytes.len())));
    }
}

/// `bytes` with the byte at `at` made `value`.
fn with(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    if let Some(byte) = changed.get_mut(at) {
        *byte = value;
    }
    changed
}

/// The refusal of `bytes`, which are refused.
fn refusal(bytes: &[u8]) -> Refusal {
    match shown::read(bytes) {
        Err(refusal) => refusal,
        Ok(item) => unreachable!("{bytes:?} read as {item:?}"),
    }
}

/// The refusal of `fault` at `at`.
const fn refused(fault: Fault, at: usize) -> Refusal {
    Refusal { fault, at }
}

/// Verifies: REQ-TERMINAL-16. Technique: syntax, boundary. Oracle: the
/// encoding's definition: each byte it does not write is refused where it
/// stands, and an item cut short where the input ends.
#[test]
fn each_byte_the_writer_never_writes_is_refused_where_it_stands() {
    assert_eq!(refusal(&[]), refused(Fault::Ended, 0));
    assert_eq!(refusal(&[0]), refused(Fault::Kind(0), 0));
    assert_eq!(refusal(&[5]), refused(Fault::Kind(5), 0));
    for end in 1..ROW.len() {
        let cut = ROW.get(..end).unwrap_or_default();
        assert_eq!(refusal(cut), refused(Fault::Ended, end), "cut at {end}");
    }
    assert_eq!(refusal(&with(&ROW, 1, 2)), refused(Fault::Flags, 1));
    // The most cells a row may have, and no byte of them.
    assert_eq!(refusal(&[1, 0, 0xfe, 0xff]), refused(Fault::Ended, 4));
    assert_eq!(
        refusal(&with(&with(&ROW, 2, 0xff), 3, 0xff)),
        refused(Fault::Cells, 2)
    );
    assert_eq!(refusal(&with(&ROW, 33, 0)), refused(Fault::Run, 33));
    assert_eq!(refusal(&with(&ROW, 33, 3)), refused(Fault::Run, 33));
    assert_eq!(refusal(&with(&ROW, 22, 6)), refused(Fault::Underline, 22));
    assert_eq!(refusal(&with(&ROW, 23, 0x40)), refused(Fault::Emphasis, 23));
    assert_eq!(
        refusal(&with(&ROW, 24, 3)),
        refused(Fault::ShellIntegration, 24)
    );
    assert_eq!(refusal(&with(&ROW, 35, 16)), refused(Fault::Width, 35));
    assert_eq!(refusal(&with(&ROW, 36, 45)), refused(Fault::TextLength, 36));
    // A continuation with characters of its own, after a head of two.
    assert_eq!(
        refusal(&with(&with(&ROW, 35, 2), 38, 0)),
        refused(Fault::TextLength, 39)
    );
    // The cells out of step with their continuations: a continuation at
    // the row's start, a head before its continuation, a head past the
    // row's end, a run ending within a cell.
    assert_eq!(refusal(&with(&ROW, 35, 0)), refused(Fault::Span, 35));
    assert_eq!(refusal(&with(&ROW, 35, 2)), refused(Fault::Span, 38));
    assert_eq!(refusal(&with(&ROW, 38, 2)), refused(Fault::Span, 38));
    let mut cut = ROW.get(..33).unwrap_or_default().to_vec();
    cut.extend([1, 0, 2, 1, b'a']);
    cut.extend(with(&ROW, 23, 0).get(4..33).unwrap_or_default());
    cut.extend([1, 0, 0, 0]);
    assert_eq!(refusal(&cut), refused(Fault::Span, 38));
    // A head of two and its continuation: as the writer writes it.
    let mut wide = ROW.get(..35).unwrap_or_default().to_vec();
    wide.extend([2, 1, b'a', 0, 0]);
    assert!(matches!(shown::read(&wide), Ok((Shown::Row(_), 40))));
    assert_eq!(refusal(&with(&ROW, 40, 0xff)), refused(Fault::Text, 40));
    // Two runs of one cell each, of the same style: one run written twice.
    let mut split = ROW.get(..33).unwrap_or_default().to_vec();
    split.extend([1, 0, 1, 1, b'a']);
    split.extend(ROW.get(4..33).unwrap_or_default());
    split.extend([1, 0, 1, 2, 0xc3, 0xa9]);
    assert_eq!(refusal(&split), refused(Fault::Repeated, 38));
    assert_eq!(refusal(&with(&DAMAGE, 1, 4)), refused(Fault::Rows, 1));
    assert_eq!(refusal(&with(&DAMAGE, 5, 0b1101)), refused(Fault::Rows, 1));
    assert_eq!(
        refusal(DAMAGE.get(..12).unwrap_or_default()),
        refused(Fault::Ended, 12)
    );
    assert_eq!(
        refusal(&with(&with(&HYPERLINK, 1, 0), 3, 0)),
        refused(Fault::Hyperlink, 1)
    );
    assert_eq!(refusal(&with(&HYPERLINK, 9, 0)), refused(Fault::Uri, 9));
    let mut long = vec![3, 1, 0, 0x20, 0, 0, 0, 0, 0, 0x24, 0x08];
    long.extend([b'u'; 0x0824]);
    assert_eq!(refusal(&long), refused(Fault::Uri, 9));
    long = with(&long, 9, 0x23);
    long.pop();
    assert!(matches!(
        shown::read(&long),
        Ok((Shown::Hyperlink(_), 2094))
    ));
    for end in 1..CURSOR.len() {
        let cut = CURSOR.get(..end).unwrap_or_default();
        assert_eq!(refusal(cut), refused(Fault::Ended, end), "cut at {end}");
    }
    let [low, high] = SIZE_MAX.to_le_bytes();
    let [last_low, last_high] = (SIZE_MAX - 1).to_le_bytes();
    assert_eq!(
        refusal(&with(&with(&CURSOR, 1, low), 2, high)),
        refused(Fault::Position, 1)
    );
    assert_eq!(
        refusal(&with(&with(&CURSOR, 3, 0xff), 4, 0xff)),
        refused(Fault::Position, 3)
    );
    let edge = with(
        &with(&with(&with(&CURSOR, 1, last_low), 2, last_high), 3, low),
        4,
        high,
    );
    assert!(matches!(shown::read(&edge), Ok((Shown::Cursor(_), 13))));
    assert_eq!(
        refusal(&with(&CURSOR, 5, 8)),
        refused(Fault::CursorFlags, 5)
    );
    assert_eq!(
        refusal(&with(&CURSOR, 6, 7)),
        refused(Fault::CursorStyle, 6)
    );
    assert_eq!(
        refusal(&[7]).to_string(),
        "a shown item is refused at byte 0: the byte 7 names no kind of item"
    );
}

/// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-16. Technique: boundary,
/// partition. Oracle: VTE's `paint_cursor` and the cursor's part of
/// `determine_colors`, and the encoding's round trip: the cursor where it
/// stands, hidden by DECTCEM, of the style DECSCUSR set, with the
/// background OSC 12 set and the foreground the view set, and at the
/// screen's width while it waits to wrap; read back as it was written.
#[test]
fn the_cursor_is_shown_as_a_view_draws_it() {
    let mut terminal = Terminal::new(Size::new(10, 4).unwrap(), 0);
    let cursor = terminal.shown_cursor();
    assert_eq!(
        (
            cursor.row(),
            cursor.column(),
            cursor.is_shown(),
            cursor.style()
        ),
        (0, 0, true, CursorStyle::TerminalDefault)
    );
    assert_eq!((cursor.background(), cursor.foreground()), (None, None));
    assert_eq!(carried(&Shown::Cursor(cursor)), Shown::Cursor(cursor));
    terminal.feed(b"\x1b[3;8H\x1b[2 q\x1b[?25l\x1b]12;#102030\x07");
    let cursor = terminal.shown_cursor();
    assert_eq!(
        (
            cursor.row(),
            cursor.column(),
            cursor.is_shown(),
            cursor.style()
        ),
        (2, 7, false, CursorStyle::SteadyBlock)
    );
    assert_eq!(
        (cursor.background(), cursor.foreground()),
        (Some(rgb(0x1010, 0x2020, 0x3030)), None)
    );
    let _ = terminal.take_changes();
    terminal.set_colour(262, Some(rgb(1, 2, 3)));
    assert!(terminal.take_changes().cursor);
    terminal.set_colours(None, None, &[]);
    assert!(terminal.take_changes().cursor);
    terminal.set_colour(262, Some(rgb(1, 2, 3)));
    terminal.feed(b"\x1b[1;10Hx");
    let cursor = terminal.shown_cursor();
    assert_eq!((cursor.row(), cursor.column()), (0, 10));
    assert_eq!(cursor.foreground(), Some(rgb(1, 2, 3)));
    assert_eq!(carried(&Shown::Cursor(cursor)), Shown::Cursor(cursor));
    assert_eq!(
        ShownCursor::new(SIZE_MAX - 1, SIZE_MAX, true, CursorStyle::BlinkIbeam)
            .map(|cursor| (cursor.row(), cursor.column())),
        Some((SIZE_MAX - 1, SIZE_MAX))
    );
    assert_eq!(
        ShownCursor::new(SIZE_MAX, 0, true, CursorStyle::BlinkIbeam),
        None
    );
    assert_eq!(
        ShownCursor::new(0, SIZE_MAX + 1, true, CursorStyle::BlinkIbeam),
        None
    );
}

/// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-16. Technique: boundary.
/// Oracle: departure 53 of the port's page and the encoding's
/// definition: a resize that cuts a wide character at the row's end
/// mends it into a space of the one column left, and attributes DECCARA
/// changed on a wide character's right half alone leave the continuation its
/// head's look; each row is read back as it was written.
#[test]
fn a_cut_wide_character_is_shown_in_the_columns_it_has() {
    let mut terminal = Terminal::new(Size::new(4, 2).unwrap(), 0);
    terminal.feed("ab\u{4e2d}".as_bytes());
    terminal.resize(Size::new(3, 2).unwrap());
    let row = carried_row(&mut terminal, 0);
    assert_eq!(row.len(), 3);
    assert_eq!(
        (row.cell_text(2), row.cell(2).map(ShownCell::width)),
        (" ", Some(1))
    );
    let mut terminal = Terminal::new(Size::new(6, 2).unwrap(), 0);
    terminal.feed("a\u{4e2d}b".as_bytes());
    terminal.feed(b"\x1b[1;3;1;3;1$r");
    let row = carried_row(&mut terminal, 0);
    assert_eq!(row.cell(1).map(ShownCell::width), Some(2));
    assert!(row.cell(2).is_some_and(ShownCell::is_continuation));
    assert_eq!(
        row.cell(2).map(|cell| *cell.style()),
        row.cell(1).map(|cell| *cell.style())
    );
    assert!(
        row.cell(1)
            .is_some_and(|cell| !cell.style().has(Emphasis::Bold))
    );
}
