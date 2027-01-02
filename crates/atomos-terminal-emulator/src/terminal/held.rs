// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What a terminal holds, counted in one account: each store a program's
//! output grows, by its bytes, and what was dropped because a store was
//! full (codequality-r21-2). VTE counts none of it. The terminal's daemon
//! sets its budget on the sum, the history's blocks reported into it
//! (06-termhistory); the fuzz targets hold the sum to [`HeldBytes::bound`]
//! of the screen's columns (a narrower screen cuts the rows at its edge
//! and brings the cursor and the saved cursor within it), its rows with
//! those a resize kept above it for its cursor, and the bytes fed.

use std::sync::Arc;

use super::window::KEYBOARD_STACK_MAX_DEPTH;
use super::{Event, State, Terminal};
use crate::cell::Cell;
use crate::parser::STRING_MAX;
use crate::ring::Ring;
use crate::row::Row;
use crate::termprops::{MAX_PROPERTIES, Value};

/// The most bytes one byte fed may add to the account beside the screen's
/// cells, each store's share of it: a hyperlink, 7 bytes of OSC 8 at
/// least, holds its text (at most 17 bytes more than the sequence, an id
/// made `:n`) and about 130 bytes of slot, serial number, shared count,
/// index and free place, room doubled, so 20 a byte; a cluster, a mark of 2 bytes at
/// least, about 54 bytes of decomposition, index and free place, so 27; a
/// title 10, itself with its room doubled and eight copies pushed; a
/// property's value 3, a URI's text and the URI read; a reply 128, 64
/// bytes a byte (REQ-TERMINAL-3's longest) with its room doubled; an event
/// 12. They sum to 200; a quarter more is room for the figures' rounding.
pub const HELD_BYTES_PER_BYTE_FED: usize = 256;

/// The rows beyond its screenful a screen's writable part is bounded by,
/// four times them with the screenful: its least room is a screenful, with
/// the rows a resize kept above it for its cursor, and two rows more
/// rounded up to a power of two of at least 32 -- at most twice those rows
/// and 32 -- and it doubles when the row just above the screen is made
/// writable again (the paragraph's hard wrap set there), once: the cursor
/// never moves above the screen's top, and the rows from a cursor left
/// there by a resize stay writable. The rows the history gives back to
/// the writable part are those a taller screen takes in and the row above
/// them, within the screenful counted here (`Ring::set_visible_rows`); a
/// row thawed to be read or shown is kept apart and not counted, as the
/// history's streams are not (06-termhistory).
const WRITABLE_ROWS_BEYOND: usize = 16;

/// The bytes a terminal holds whatever it is fed: its fixed part, the
/// string of a control string and the run of characters (four bytes a
/// character), the keyboard stacks of both screens with their room
/// doubled, the tab stops of the widest screen with their room doubled,
/// each screen's hyperlink pool's first slot and its serial number, and a
/// place for the value of each property a registry holds.
fn fixed_bound() -> usize {
    let input = (STRING_MAX + super::RUN_MAX) * size_of::<char>();
    let keyboard = 2 * 2 * KEYBOARD_STACK_MAX_DEPTH * size_of::<u32>();
    let tabstops = 2 * (usize::from(super::COLUMNS_MAX) / 64 + 1) * size_of::<u64>();
    let hyperlinks = 2 * (size_of::<Option<Arc<str>>>() + size_of::<u64>());
    let properties = MAX_PROPERTIES * (size_of::<Option<Value>>() + 1);
    size_of::<Terminal>() + input + keyboard + tabstops + hyperlinks + properties
}

/// What a terminal holds, a store a field, in bytes, and the counts of
/// what was refused because a store was full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeldBytes {
    /// The terminal's fixed part: its fields, the palette's colours and
    /// the modes among them.
    pub fixed: usize,
    /// The writable rows of both screens and their cells.
    pub rows: usize,
    /// The pools of hyperlinks of both screens: each hyperlink's one text,
    /// its slot and its index.
    pub hyperlinks: usize,
    /// The table of clusters, a character and its combining marks each.
    pub clusters: usize,
    /// The window's title and the titles pushed.
    pub titles: usize,
    /// The kitty keyboard protocol's stacks.
    pub keyboard: usize,
    /// The terminal properties' values.
    pub properties: usize,
    /// The tab stops.
    pub tabstops: usize,
    /// The string of a control string being read, and the run of
    /// characters being written.
    pub input: usize,
    /// The replies waiting for the program.
    pub replies: usize,
    /// The events waiting for the view and the daemon.
    pub events: usize,
    /// The combining marks dropped, since the terminal was made, because
    /// the table of clusters was full of clusters the cells name.
    pub marks_refused: u64,
    /// The hyperlinks given no index, since the terminal was made, because
    /// a screen's pool was full.
    pub hyperlinks_refused: u64,
    /// The rows beyond a screenful the last resize kept writable, both
    /// screens' together, because a screen's cursor stood above its top:
    /// rows of the taller screen it stood in, which writing there would
    /// otherwise thaw from the history again; the alternate screen not shown, which a
    /// resize does not fit, keeps none. [`HeldBytes::rows_bound`] counts
    /// them beside the screen's rows.
    pub rows_kept_beyond: u64,
}

impl HeldBytes {
    /// The most bytes the writable rows of both screens of `columns` and
    /// `rows` hold: four times the rows and 64 more each, a row's place
    /// twice and its cells' room twice, a column more. A resize leaves the
    /// rows within it at once, given the screen's rows and
    /// [`HeldBytes::rows_kept_beyond`]: the writable part shrunk back and
    /// the rows cut at the screen's edge, those the history gave back among
    /// them (departures 52 and 53 of the port's page).
    #[must_use]
    pub fn rows_bound(columns: usize, rows: usize) -> usize {
        let row = columns
            .saturating_add(1)
            .saturating_mul(2 * size_of::<Cell>())
            .saturating_add(2 * size_of::<Row>());
        rows.saturating_add(WRITABLE_ROWS_BEYOND)
            .saturating_mul(2 * 4)
            .saturating_mul(row)
    }

    /// The most bytes a terminal of `columns` and `rows` holds after
    /// `fed` bytes of a program's output, whatever they are: its rows
    /// ([`HeldBytes::rows_bound`]), [`HELD_BYTES_PER_BYTE_FED`] for each
    /// byte fed, and the bytes held whatever is fed. The fuzz targets hold
    /// [`HeldBytes::total`] to it.
    #[must_use]
    pub fn bound(columns: usize, rows: usize, fed: usize) -> usize {
        Self::rows_bound(columns, rows)
            .saturating_add(fed.saturating_mul(HELD_BYTES_PER_BYTE_FED))
            .saturating_add(fixed_bound())
    }

    /// The bytes held in all.
    #[must_use]
    pub fn total(&self) -> usize {
        [
            self.fixed,
            self.rows,
            self.hyperlinks,
            self.clusters,
            self.titles,
            self.keyboard,
            self.properties,
            self.tabstops,
            self.input,
            self.replies,
            self.events,
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    }
}

impl Terminal {
    /// What the terminal holds, store by store, and what its stores
    /// refused for being full.
    #[must_use]
    pub fn held_bytes(&self) -> HeldBytes {
        let mut held = self.state.held_bytes();
        held.fixed = size_of::<Self>();
        held.input = self
            .parser
            .held_bytes()
            .saturating_add(self.run.capacity().saturating_mul(size_of::<char>()));
        held
    }
}

impl State {
    /// What the state holds beside itself, store by store.
    fn held_bytes(&self) -> HeldBytes {
        let rings = || self.screens.iter().map(|screen| &screen.ring);
        let titles = self
            .window_title_stack
            .iter()
            .map(String::capacity)
            .fold(self.window_title.capacity(), usize::saturating_add);
        HeldBytes {
            fixed: 0,
            rows: rings()
                .map(Ring::rows_held_bytes)
                .fold(0, usize::saturating_add),
            hyperlinks: rings()
                .map(Ring::hyperlinks_held_bytes)
                .fold(0, usize::saturating_add),
            clusters: self.clusters.held_bytes(),
            titles: self
                .window_title_stack
                .capacity()
                .saturating_mul(size_of::<String>())
                .saturating_add(titles),
            keyboard: self.keyboard_flags.held_bytes(),
            properties: self.properties.held_bytes(),
            tabstops: self.tabstops.held_bytes(),
            input: 0,
            replies: self.replies.capacity(),
            events: self.events.capacity().saturating_mul(size_of::<Event>()),
            marks_refused: self.clusters.refused(),
            hyperlinks_refused: rings()
                .map(Ring::hyperlinks_refused)
                .fold(0, u64::saturating_add),
            rows_kept_beyond: rings().map(Ring::kept_beyond).fold(0, u64::saturating_add),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HeldBytes;

    /// Verifies: REQ-TERMINAL-21. Technique: specification. Oracle:
    /// arithmetic -- the total is the sum of the stores' bytes, the
    /// counts of refusals apart.
    #[test]
    fn the_total_sums_the_stores_alone() {
        let held = HeldBytes {
            fixed: 1,
            rows: 2,
            hyperlinks: 3,
            clusters: 4,
            titles: 5,
            keyboard: 6,
            properties: 7,
            tabstops: 8,
            input: 9,
            replies: 10,
            events: 11,
            marks_refused: 1000,
            hyperlinks_refused: 1000,
            rows_kept_beyond: 1000,
        };
        assert_eq!(held.total(), 66);
        let full = HeldBytes {
            fixed: usize::MAX,
            rows: 1,
            ..HeldBytes::default()
        };
        assert_eq!(full.total(), usize::MAX);
    }
}
