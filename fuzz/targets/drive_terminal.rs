// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-2, REQ-TERMINAL-3, REQ-TERMINAL-4,
//! REQ-TERMINAL-21. Technique:
//! fuzz. Oracle: invariant. The whole terminal emulator
//! (`atomos_terminal_emulator::terminal`, VTE 0.80.1's parser and handlers
//! translated), fed what a program inside the terminal writes: the first
//! two bytes size the screen, from 2 columns and 1 row to 129 and 64, and
//! choose whether hyperlinks are kept and whether the screen keeps a
//! history; the rest is fed in two pieces, split where the third byte
//! says, so that a sequence torn across feeds is read as one. Whatever it
//! is, no handler panics; the cursor stays on the screen or just past its
//! last column; no row holds more cells than the screen has columns; the
//! replies grow by no more than a bound of each byte fed; every reply is
//! 7-bit ASCII, so that no title the program set past ASCII is ever in
//! one (an ASCII title may match a reply by chance, `rgb:` or `VTE(`); a
//! view that draws only what each piece's damage names, after moving its
//! rows by the damage's scroll, holds every row as the terminal shows it,
//! each row and the cursor read back from the one encoding as they were
//! written (REQ-TERMINAL-14 to REQ-TERMINAL-16); and what the terminal
//! holds, all its stores counted by `Terminal::held_bytes`, stays within
//! `HeldBytes::bound` of the screen's size and the bytes fed: a constant
//! for each cell and for each byte, and one more, each named with its
//! derivation beside it (REQ-TERMINAL-21).
//! Its seeds are the sequences of VTE's
//! tests and of the handlers' own: OSC 8 hyperlinks at their bounds, OSC
//! colours set and asked, OSC 666 terminal properties, DECRQSS of each
//! setting, the title stack, the kitty keyboard protocol's stack, DEC's
//! rectangle functions, margins with origin mode, a title that a colour
//! report holds by chance, and distinct hyperlinks of the greatest length
//! on the widest screen the target makes.
//!
//! Checksums: none.

use atomos_terminal_emulator::shown::{self, Shown, ShownRow};
use atomos_terminal_emulator::terminal::{HeldBytes, Size, Terminal};

/// The most bytes of replies one byte fed may bring: a report of a
/// rectangle's or the screen's state is the longest VTE writes for the
/// fewest bytes asked.
const REPLY_BYTES_PER_BYTE: usize = 64;

/// The rows of `terminal`'s screen as shown.
fn screen(terminal: &mut Terminal) -> Vec<ShownRow> {
    let height = u16::try_from(terminal.rows()).unwrap_or(u16::MAX);
    (0..height)
        .map(|row| terminal.shown_row(i64::from(row)).unwrap_or_default())
        .collect()
}

/// Draws `terminal`'s damage on `view`: its rows moved up by the scroll,
/// the rows it names taken anew.
fn draw(terminal: &mut Terminal, view: &mut Vec<ShownRow>) {
    let damage = terminal.take_damage();
    view.resize(usize::from(damage.height()), ShownRow::default());
    let scrolled = usize::from(damage.scrolled()).min(view.len());
    view.rotate_left(scrolled);
    for row in damage.rows() {
        if let Some(held) = view.get_mut(usize::from(row)) {
            *held = terminal.shown_row(i64::from(row)).unwrap_or_default();
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let [size, flags, split, input @ ..] = data else {
        return;
    };
    let columns = 2 + u16::from(size & 0x7f);
    let rows = 1 + u16::from(flags & 0x3f);
    let history = if flags & 0x80 == 0 { 64 } else { 0 };
    let size = Size::new(columns, rows).expect("129 by 64 at most, within every bound");
    let mut terminal = Terminal::new(size, history);
    terminal.set_allow_hyperlink(flags & 0x40 != 0);
    let (first, second) = input.split_at(usize::from(*split).min(input.len()));
    let mut replies = Vec::new();
    let mut view = screen(&mut terminal);
    let _ = terminal.take_damage();
    for piece in [first, second] {
        terminal.feed(piece);
        draw(&mut terminal, &mut view);
        assert_eq!(view, screen(&mut terminal));
        let answered = terminal.take_replies();
        assert!(
            answered.len()
                <= piece.len().saturating_mul(REPLY_BYTES_PER_BYTE) + REPLY_BYTES_PER_BYTE
        );
        replies.extend(answered);
    }
    terminal.feed_end();
    draw(&mut terminal, &mut view);
    let shown_screen = screen(&mut terminal);
    assert_eq!(view, shown_screen);
    for row in shown_screen {
        let mut bytes = Vec::new();
        let row = Shown::Row(row);
        shown::write(&row, &mut bytes);
        assert_eq!(shown::read(&bytes), Ok((row, bytes.len())));
    }
    let shown_cursor = Shown::Cursor(terminal.shown_cursor());
    let mut bytes = Vec::new();
    shown::write(&shown_cursor, &mut bytes);
    assert_eq!(shown::read(&bytes), Ok((shown_cursor, bytes.len())));
    let held = terminal.held_bytes().total();
    let bound = HeldBytes::bound(usize::from(columns), usize::from(rows), input.len());
    assert!(held <= bound, "{held} bytes held, past {bound}");
    let cursor = terminal.cursor();
    assert!((0..=terminal.columns()).contains(&cursor.col));
    assert!((0..terminal.rows()).contains(&cursor.row));
    for row in 0..terminal.rows() {
        if let Some(cells) = terminal.row(row) {
            assert!(i64::try_from(cells.len()).is_ok_and(|length| length <= terminal.columns()));
        }
    }
    // Every reply is numbers and fixed words: a title past ASCII is in
    // none, and an ASCII one may be by chance.
    assert!(replies.is_ascii());
    let title = terminal.window_title().as_bytes();
    if !title.is_ascii() {
        assert!(!replies.windows(title.len()).any(|window| window == title));
    }
    let _ = terminal.take_events();
    let _ = terminal.take_property_changes();
}

fn main() {
    atomos_fuzz::run(exercise);
}
