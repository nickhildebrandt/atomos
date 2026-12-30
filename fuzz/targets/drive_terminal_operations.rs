// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-2, REQ-TERMINAL-3, REQ-TERMINAL-4. Technique:
//! fuzz. Oracle: invariant. The whole terminal emulator
//! (`atomos_terminal_emulator::terminal`, VTE 0.80.1's parser and handlers
//! translated) driven as the terminal's daemon drives it: what a program
//! writes, fed in pieces, between the calls its holder makes -- the screen
//! resized to any size a view asks, from 2 columns and 1 row to 512 and
//! 256, a soft or a full reset, the history's length changed, hyperlinks
//! allowed or not, the cell's size told, the program's output ended -- each
//! chosen by a byte of the input, its arguments the bytes after it. After
//! every call, whatever came before: no handler panics; the cursor's
//! column, as each row's cells, is no further than just past the widest
//! the screen has been, and its row above the screen's bottom and no
//! further above its top than the tallest the screen has been less its
//! rows -- a narrower or a shorter screen leaves them where they were, as
//! the emulator's resize without rewrapping leaves them (the port's
//! departure 5; `Terminal::set_size` keeps the cursor in the ring's rows,
//! `screen_set_size` the rows of the cursor's paragraph, so that a shorter
//! screen may leave the cursor in the history); a full reset puts the
//! cursor home; every row of the screen is read; and the replies grow by
//! no more than a bound of each byte fed so far, every one 7-bit ASCII.
//! `drive_terminal` feeds one screen of one size;
//! this target reaches the handlers in the states a resize or a reset
//! leaves -- the cursor, the margins, the tab stops, the saved cursor and
//! the alternate screen cut to a smaller screen or a cleared one. Its
//! seeds are the handlers' sequences between resizes and resets: margins
//! and origin mode cut by a shrink, a saved cursor past a new edge, the
//! alternate screen through a full reset, hyperlinks forbidden in the
//! middle of one, a history shortened under its rows, tab stops past a
//! widening, a wide character at a shrinking edge, and eight colours asked
//! a byte at a time, whose replies all come with the last; and the case
//! the fuzzer found of a cursor left in the history by a shorter screen.
//!
//! Checksums: none.

use atomos_terminal_emulator::terminal::Terminal;

/// The most bytes of replies one byte fed may bring: a report of a
/// rectangle's or the screen's state is the longest VTE writes for the
/// fewest bytes asked (as `drive_terminal` bounds them).
const REPLY_BYTES_PER_BYTE: usize = 64;

/// What one call of the holder's did.
struct Called<'a> {
    /// What is left of the input after the call's arguments.
    rest: &'a [u8],
    /// How many bytes of a program's output it fed.
    fed: usize,
    /// Whether it reset the terminal whole, as RIS does.
    reset_whole: bool,
}

/// One call of the holder's, chosen by the low three bits of `operation`,
/// its choice by bit 3 and its arguments taken from the front of `rest`.
fn call<'a>(terminal: &mut Terminal, operation: u8, rest: &'a [u8]) -> Called<'a> {
    let argument = |at: usize| rest.get(at).copied().unwrap_or(0);
    let chosen = operation & 0x08 != 0;
    let after = |taken: usize| rest.get(taken..).unwrap_or_default();
    let mut called = Called {
        rest: after(0),
        fed: 0,
        reset_whole: false,
    };
    match operation % 8 {
        0..=3 => {
            // From 1 to 32 bytes, as the operation's high bits say.
            let length = (1 + usize::from(operation >> 3)).min(rest.len());
            let (piece, left) = rest.split_at(length);
            terminal.feed(piece);
            called.rest = left;
            called.fed = piece.len();
        }
        4 => {
            // From 2 to 512 columns and 1 to 256 rows.
            terminal.resize(2 + 2 * u16::from(argument(0)), 1 + u16::from(argument(1)));
            called.rest = after(2);
        }
        5 => {
            terminal.reset(chosen);
            called.reset_whole = chosen;
        }
        6 => {
            terminal.set_scrollback_lines(u64::from(argument(0)) * 64);
            terminal.set_allow_hyperlink(chosen);
            called.rest = after(1);
        }
        _ => {
            terminal.set_cell_size(u16::from(argument(0)), u16::from(argument(1)));
            if chosen {
                terminal.feed_end();
            }
            called.rest = after(2);
        }
    }
    called
}

/// One run.
fn exercise(data: &[u8]) {
    let mut terminal = Terminal::new(80, 24, 100);
    let mut widest = terminal.columns();
    let mut tallest = terminal.rows();
    let (mut fed, mut replied) = (0_usize, 0_usize);
    let mut rest = data;
    while let [operation, after @ ..] = rest {
        let called = call(&mut terminal, *operation, after);
        rest = called.rest;
        widest = widest.max(terminal.columns());
        tallest = tallest.max(terminal.rows());
        // A reply is queued by the call that ends its question, which may
        // have fed one byte of it: the bound is of everything fed so far.
        let replies = terminal.take_replies();
        fed = fed.saturating_add(called.fed);
        replied = replied.saturating_add(replies.len());
        assert!(replied <= fed.saturating_mul(REPLY_BYTES_PER_BYTE) + REPLY_BYTES_PER_BYTE);
        assert!(replies.is_ascii());
        let cursor = terminal.cursor();
        if called.reset_whole {
            assert_eq!((cursor.row, cursor.col), (0, 0));
        }
        assert!((0..=widest).contains(&cursor.col));
        assert!((terminal.rows() - tallest..terminal.rows()).contains(&cursor.row));
        for row in 0..terminal.rows() {
            if let Some(cells) = terminal.row(row) {
                assert!(i64::try_from(cells.len()).is_ok_and(|length| length <= widest));
            }
            let _ = terminal.text(row);
        }
        let _ = terminal.take_events();
        let _ = terminal.take_damage();
        let _ = terminal.take_property_changes();
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}
