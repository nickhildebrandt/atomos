// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-2, REQ-TERMINAL-18. Technique: fuzz. Oracle:
//! invariant. A terminal's history read back from any bytes
//! (`atomos_terminal_emulator::ring::Ring::from_history`): the input cut
//! into the ring's three streams -- its rows' records, their text and
//! their attribute changes, the first two each led by its length in two
//! bytes, little-endian -- and its newest rows read from the history, then
//! thawed to be written, as VTE 0.80.1's `Ring::thaw_row` reads a row.
//! Each ends in a row or none, never a panic; a row is no longer than a
//! row's bound, nor than fifteen cells, a tab's most, for each byte of
//! text; and the rows keep their numbers. Its seeds are histories as a
//! ring freezes its rows: plain text, attributes and a hyperlink, a wide
//! character, a tab and a cluster, and a soft wrap.
//!
//! Checksums: none.

use atomos_terminal_emulator::cluster::Clusters;
use atomos_terminal_emulator::ring::Ring;
use atomos_terminal_emulator::row::ROW_LENGTH_MAX;

/// The newest rows read: each reads a text of at most the input's bytes,
/// so that a run's time stays within a bound of its input.
const ROWS_READ: u64 = 64;

/// The next part of `data`, led by its length in two bytes.
fn part<'a>(data: &mut &'a [u8]) -> &'a [u8] {
    let (length, rest) = data.split_at(data.len().min(2));
    let length = match *length {
        [low, high] => usize::from(u16::from_le_bytes([low, high])),
        _ => 0,
    };
    let (part, rest) = rest.split_at(rest.len().min(length));
    *data = rest;
    part
}

/// One run.
fn exercise(data: &[u8]) {
    let mut rest = data;
    let records = part(&mut rest);
    let text = part(&mut rest);
    let mut ring = Ring::from_history(records, text, rest);
    let mut clusters = Clusters::new();
    let bounded = |length: usize| length <= ROW_LENGTH_MAX.min(15 * text.len());
    let (delta, next) = (ring.delta(), ring.next());
    let oldest = next.saturating_sub(ROWS_READ).max(delta);
    for position in oldest..next {
        if let Some(row) = ring.index(position, &mut clusters) {
            assert!(bounded(row.len()));
        }
        let _ = ring.hyperlink_at(position, 0, &mut clusters);
    }
    assert_eq!(
        ring.index_writable(oldest, &mut clusters).is_some(),
        next > oldest
    );
    assert_eq!((ring.delta(), ring.next()), (delta, next));
    assert_eq!(ring.writable(), oldest);
    assert!(ring.writable_rows().all(|row| bounded(row.len())));
}

fn main() {
    atomos_fuzz::run(exercise);
}
