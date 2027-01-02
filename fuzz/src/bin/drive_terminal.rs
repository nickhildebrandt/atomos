// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-2, REQ-TERMINAL-3, REQ-TERMINAL-4. Technique:
//! fuzz. Oracle: invariant. The whole terminal emulator
//! (`atomos_terminal_emulator::terminal`, VTE 0.80.1's parser and handlers
//! translated), fed what a program inside the terminal writes: the first
//! two bytes size the screen, from 2 columns and 1 row to 129 and 64, and
//! choose whether hyperlinks are kept and whether mode 2027 joins grapheme
//! clusters; the rest is fed in two pieces, split where the third byte
//! says, so that a sequence torn across feeds is read as one. Whatever it
//! is, no handler panics; the cursor stays on the screen or just past its
//! last column; no row holds more cells than the screen has columns; the
//! replies grow by no more than a bound of each byte fed; every reply is
//! 7-bit ASCII, so that no title the program set past ASCII is ever in
//! one (an ASCII title may match a reply by chance, `rgb:` or `VTE(`).
//! Its seeds are the sequences of VTE's
//! tests and of the handlers' own: OSC 8 hyperlinks at their bounds, OSC
//! colours set and asked, OSC 666 terminal properties, DECRQSS of each
//! setting, the title stack, the kitty keyboard protocol's stack, DEC's
//! rectangle functions, margins with origin mode, and a title that a
//! colour report holds by chance.
//!
//! Checksums: none.

use atomos_terminal_emulator::terminal::Terminal;

/// The most bytes of replies one byte fed may bring: a report of a
/// rectangle's or the screen's state is the longest VTE writes for the
/// fewest bytes asked.
const REPLY_BYTES_PER_BYTE: usize = 64;

/// One run.
fn exercise(data: &[u8]) {
    let [size, flags, split, input @ ..] = data else {
        return;
    };
    let columns = 2 + u16::from(size & 0x7f);
    let rows = 1 + u16::from(flags & 0x3f);
    let mut terminal = Terminal::new(columns, rows, 64);
    terminal.set_allow_hyperlink(flags & 0x40 != 0);
    if flags & 0x80 != 0 {
        terminal.feed(b"\x1b[?2027h");
    }
    let (first, second) = input.split_at(usize::from(*split).min(input.len()));
    let mut replies = Vec::new();
    for piece in [first, second] {
        terminal.feed(piece);
        let answered = terminal.take_replies();
        assert!(
            answered.len()
                <= piece.len().saturating_mul(REPLY_BYTES_PER_BYTE) + REPLY_BYTES_PER_BYTE
        );
        replies.extend(answered);
    }
    terminal.feed_end();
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
    let _ = terminal.take_damage();
    let _ = terminal.take_property_changes();
}

fn main() {
    atomos_fuzz::run(exercise);
}
