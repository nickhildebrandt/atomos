// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/ring.cc, src/ring.hh), by Behdad Esfahbod, Egmont
// Koblinger and Christian Persch, under the LGPL-3.0-or-later, conveyed
// under the GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/ring.cc`, `src/ring.hh`, `src/vtedefines.hh`; the
//! writable rows translated into Rust without the scrollback's store, a
//! known hyperlink found by a hash map.
//!
//! The rows of a screen, numbered from the start of its history, and the
//! pool of the hyperlinks its cells name.
//!
//! VTE's ring keeps its newest rows writable in memory and freezes the
//! older ones into its scrollback's streams. This is the writable part,
//! translated whole: rows keep their absolute numbers, and a row that
//! leaves the writable part is frozen -- counted in the history, and handed
//! to the scrollback that roadmap row M22.722's second part (termemulator2)
//! builds; until it is there, such a row reads back empty. The writable
//! part always holds a screenful and one row more, as VTE's does, so that
//! every function of the screen works on writable rows.

use std::collections::{BTreeSet, VecDeque};

use atomos_lookup::Lookup;

use crate::row::Row;
use crate::shown::HyperlinkId;

/// The most hyperlinks a screen's pool holds at once (VTE's
/// `VTE_HYPERLINK_COUNT_MAX`).
pub const HYPERLINK_COUNT_MAX: u32 = (1 << 20) - 2;

/// How many rows' worth of changes are counted before the pool of
/// hyperlinks is collected (VTE's 65536).
const HYPERLINK_GC_PERIOD: u64 = 65_536;

/// The fewest rows a ring keeps, VTE's floor.
const MAX_ROWS_FLOOR: u64 = 3;

/// The rows a writable part holds at first: VTE's mask of 31, plus one.
const WRITABLE_START: u64 = 32;

/// A screen's rows (VTE's `vte::base::Ring`).
#[derive(Debug, Clone)]
pub struct Ring {
    /// The most rows the ring holds, history included.
    max: u64,
    /// The number of the oldest row held.
    start: u64,
    /// The number of the oldest writable row.
    writable: u64,
    /// The number of the row after the newest.
    end: u64,
    /// How many rows the writable part holds before it freezes its oldest:
    /// a power of two, VTE's mask plus one.
    capacity: u64,
    /// The writable rows, from `writable` to `end`.
    rows: VecDeque<Row>,
    /// The screen's visible rows, of which the writable part holds one
    /// more.
    visible_rows: u64,
    /// The pool: each hyperlink's `id;uri`, by index; index 0 is no
    /// hyperlink, and an empty text a free index.
    hyperlinks: Vec<String>,
    /// The serial number each index of the pool was last given with, so
    /// that a hyperlink shown keeps an id no other hyperlink gets
    /// ([`crate::shown::HyperlinkId`]); 0 for index 0.
    hyperlink_serials: Vec<u64>,
    /// The serial number last given; 0 before the first.
    hyperlink_serial: u64,
    /// The index of each hyperlink of the pool.
    hyperlink_indices: Lookup<String, u32>,
    /// The highest index in use; 0 when none is.
    hyperlink_highest_used: u32,
    /// The index new cells are written with, never collected.
    hyperlink_current: u32,
    /// The index of the hyperlink under the pointer, never collected.
    hyperlink_hover: u32,
    /// The changes counted towards the next collection.
    hyperlink_gc_counter: u64,
    /// The free indices of the pool, each an empty text, lowest first.
    hyperlink_free: BTreeSet<u32>,
    /// The hyperlinks given an index since the last collection.
    hyperlink_given: u64,
    /// The cells the last collection swept.
    hyperlink_swept: u64,
    /// The collections so far.
    hyperlink_collections: u64,
}

impl Ring {
    /// A ring of at most `max_rows` rows, three at least.
    #[must_use]
    pub fn new(max_rows: u64) -> Self {
        Self {
            max: max_rows.max(MAX_ROWS_FLOOR),
            start: 0,
            writable: 0,
            end: 0,
            capacity: WRITABLE_START,
            rows: VecDeque::new(),
            visible_rows: 0,
            hyperlinks: vec![String::new()],
            hyperlink_serials: vec![0],
            hyperlink_serial: 0,
            hyperlink_indices: Lookup::new(),
            hyperlink_highest_used: 0,
            hyperlink_current: 0,
            hyperlink_hover: 0,
            hyperlink_gc_counter: 0,
            hyperlink_free: BTreeSet::new(),
            hyperlink_given: 0,
            hyperlink_swept: 0,
            hyperlink_collections: 0,
        }
    }

    /// Whether the ring holds the row `position`.
    #[must_use]
    pub const fn contains(&self, position: u64) -> bool {
        position >= self.start && position < self.end
    }

    /// The number of the oldest row held.
    #[must_use]
    pub const fn delta(&self) -> u64 {
        self.start
    }

    /// How many rows the ring holds.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.end - self.start
    }

    /// The number of the row after the newest.
    #[must_use]
    pub const fn next(&self) -> u64 {
        self.end
    }

    /// The number of the oldest writable row.
    #[must_use]
    pub const fn writable(&self) -> u64 {
        self.writable
    }

    /// The most rows the ring holds.
    #[must_use]
    pub const fn max_rows(&self) -> u64 {
        self.max
    }

    /// Where the writable row `position` stands among the writable rows.
    fn slot(&self, position: u64) -> Option<usize> {
        usize::try_from(position.checked_sub(self.writable)?).ok()
    }

    /// The row `position`: a writable row as it is; a frozen row, or one
    /// beyond the ring, as `None` (VTE's `index`).
    #[must_use]
    pub fn index(&self, position: u64) -> Option<&Row> {
        self.rows.get(self.slot(position)?)
    }

    /// The row `position` to change, made writable first (VTE's
    /// `index_writable`); `None` beyond the newest row.
    pub fn index_writable(&mut self, position: u64) -> Option<&mut Row> {
        self.ensure_writable(position);
        let slot = self.slot(position)?;
        self.rows.get_mut(slot)
    }

    /// Whether the row `position` wraps softly into the next.
    #[must_use]
    pub fn is_soft_wrapped(&self, position: u64) -> bool {
        self.index(position).is_some_and(|row| row.soft_wrapped)
    }

    /// Makes the rows from `position` writable: a frozen row thawed is
    /// empty until the scrollback can give it back.
    fn ensure_writable(&mut self, position: u64) {
        while position < self.writable && self.writable > self.start {
            self.ensure_writable_room();
            self.writable -= 1;
            self.rows.push_front(Row::new());
        }
    }

    /// Grows the writable part so that it holds a screenful and one row
    /// more, and room for one more row (VTE's `ensure_writable_room`).
    fn ensure_writable_room(&mut self) {
        let held = self.end - self.writable;
        while self.capacity < self.visible_rows + 2 || held >= self.capacity {
            self.capacity *= 2;
        }
    }

    /// Freezes the oldest writable row if the writable part is full (VTE's
    /// `maybe_freeze_one_row`).
    fn maybe_freeze_one_row(&mut self) {
        if self.capacity >= self.visible_rows + 2 && self.end - self.writable >= self.capacity {
            self.rows.pop_front();
            self.writable += 1;
        } else {
            self.ensure_writable_room();
        }
    }

    /// Drops the oldest row if the ring is full (VTE's
    /// `maybe_discard_one_row`).
    fn maybe_discard_one_row(&mut self) {
        if self.length() >= self.max {
            self.start += 1;
            if self.start > self.writable {
                self.writable = self.start;
                self.rows.pop_front();
            }
        }
    }

    /// Empties the ring, its numbers going on from its end; the number of
    /// its next row (VTE's `reset`).
    pub fn reset(&mut self) -> u64 {
        self.start = self.end;
        self.writable = self.end;
        self.rows.clear();
        self.end
    }

    /// Holds at most `max_rows` rows from now on, the oldest dropped (VTE's
    /// `resize`).
    pub fn resize(&mut self, max_rows: u64) {
        if self.length() > max_rows {
            self.start = self.end - max_rows;
            while self.writable < self.start {
                self.writable += 1;
                self.rows.pop_front();
            }
        }
        self.max = max_rows;
    }

    /// Holds at most `max_length` rows, the newest dropped (VTE's
    /// `shrink`).
    pub fn shrink(&mut self, max_length: u64) {
        if self.length() <= max_length {
            return;
        }
        let end = self.start + max_length;
        self.ensure_writable(end);
        self.end = end;
        // The row `end` is writable now, so its slot is found; without one
        // nothing would be cut.
        self.rows.truncate(self.slot(end).unwrap_or(usize::MAX));
    }

    /// Inserts an empty row at `position`, the rows from it moving down;
    /// the row inserted, unless it was frozen at once (VTE's `insert`).
    pub fn insert(&mut self, position: u64, bidi_flags: u8) -> Option<&mut Row> {
        self.maybe_discard_one_row();
        let position = position.clamp(self.start, self.end);
        self.ensure_writable(position);
        self.ensure_writable_room();
        let slot = self.slot(position)?.min(self.rows.len());
        let mut row = Row::new();
        row.bidi_flags = bidi_flags;
        self.rows.insert(slot, row);
        self.end += 1;
        self.maybe_freeze_one_row();
        let slot = self.slot(position)?;
        self.rows.get_mut(slot)
    }

    /// Appends an empty row; the row appended (VTE's `append`).
    pub fn append(&mut self, bidi_flags: u8) -> Option<&mut Row> {
        self.insert(self.end, bidi_flags)
    }

    /// Removes the row `position`, the rows after it moving up (VTE's
    /// `remove`).
    pub fn remove(&mut self, position: u64) {
        if !self.contains(position) {
            return;
        }
        self.ensure_writable(position);
        // The row held is writable now, so its slot is found; without one
        // nothing would be removed.
        self.rows.remove(self.slot(position).unwrap_or(usize::MAX));
        // VTE's `if (m_end > m_writable) m_end--`: the row removed was
        // writable, so the end always moves.
        self.end = self.end.saturating_sub(1).max(self.writable);
    }

    /// Drops the history before `position` (VTE's `drop_scrollback`).
    pub fn drop_scrollback(&mut self, position: u64) {
        self.ensure_writable(position);
        while self.writable < position && !self.rows.is_empty() {
            self.rows.pop_front();
            self.writable += 1;
        }
        self.start = position;
        self.writable = position;
    }

    /// Sets the number of visible rows, of which the writable part holds
    /// one more (VTE's `set_visible_rows`).
    pub fn set_visible_rows(&mut self, rows: u64) {
        self.visible_rows = rows;
    }

    /// The writable rows, oldest first.
    pub fn writable_rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter()
    }

    /// The hyperlink of index `index`, its `id;uri`; empty for none.
    #[must_use]
    pub(crate) fn hyperlink(&self, index: u32) -> &str {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.hyperlinks.get(index))
            .map_or("", String::as_str)
    }

    /// Counts `increment` changes, and collects the pool once they reach
    /// VTE's period (VTE's `hyperlink_maybe_gc`).
    pub fn hyperlink_maybe_gc(&mut self, increment: u64) {
        self.hyperlink_gc_counter += increment;
        if self.hyperlink_gc_counter >= HYPERLINK_GC_PERIOD {
            self.hyperlink_gc();
        }
    }

    /// How many times the pool has been collected: each collection sweeps
    /// every writable cell.
    #[must_use]
    pub const fn hyperlink_collections(&self) -> u64 {
        self.hyperlink_collections
    }

    /// Frees each hyperlink no writable cell names but the current and the
    /// hovered one (VTE's `hyperlink_gc`), each freed index kept for the
    /// next new hyperlink. VTE overwrites a freed text so that it does not
    /// linger in memory; the daemon that holds the emulator can be read by
    /// no other process (study rustterminal, section 3.4), and the text is
    /// only emptied.
    fn hyperlink_gc(&mut self) {
        self.hyperlink_gc_counter = 0;
        self.hyperlink_given = 0;
        self.hyperlink_collections += 1;
        if self.hyperlink_highest_used == 0 {
            self.hyperlink_swept = 0;
            return;
        }
        let highest = usize::try_from(self.hyperlink_highest_used).unwrap_or(usize::MAX);
        let mut used = vec![false; highest.saturating_add(1)];
        let mut mark = |index: u32| {
            if let Some(slot) = usize::try_from(index)
                .ok()
                .and_then(|index| used.get_mut(index))
            {
                *slot = true;
            }
        };
        mark(self.hyperlink_current);
        mark(self.hyperlink_hover);
        let mut swept = 0_u64;
        for row in &self.rows {
            for cell in row.cells() {
                mark(cell.attr.hyperlink);
                swept += 1;
            }
        }
        self.hyperlink_swept = swept;
        // The pool holds at most HYPERLINK_COUNT_MAX + 1 texts, so each
        // index is a u32; those past the highest used are free already.
        for ((link, index), used) in self.hyperlinks.iter_mut().zip(0_u32..).zip(used).skip(1) {
            if !used && !link.is_empty() {
                self.hyperlink_indices.remove(link.as_str());
                link.clear();
                self.hyperlink_free.insert(index);
            }
        }
        while self.hyperlink_highest_used >= 1
            && self.hyperlink(self.hyperlink_highest_used).is_empty()
        {
            self.hyperlink_highest_used -= 1;
        }
    }

    /// The index of `hyperlink`, found or newly given; 0 for none or an
    /// empty one, or when the pool is full (VTE's
    /// `get_hyperlink_idx_no_update_current`). A map finds a known one,
    /// where VTE searches the pool in order. VTE collects the pool before
    /// each new hyperlink, a sweep of every writable cell; here the pool is
    /// collected once the hyperlinks given since the last collection reach
    /// the cells it swept, so that a sweep costs at most as many cells as
    /// new hyperlinks were read since, each its own bytes (REQ-TERMINAL-2).
    /// A new hyperlink takes the lowest free index, as in VTE.
    fn hyperlink_index_of(&mut self, hyperlink: &str) -> u32 {
        if hyperlink.is_empty() {
            return 0;
        }
        if let Some(&index) = self.hyperlink_indices.get(hyperlink) {
            return index;
        }
        if self.hyperlink_given >= self.hyperlink_swept.max(1) {
            self.hyperlink_gc();
        }
        let index = if let Some(index) = self.hyperlink_free.pop_first() {
            let serial = self.next_hyperlink_serial();
            // A free index is one of the pool's, so its slots are found.
            let slot = usize::try_from(index).unwrap_or(usize::MAX);
            if let Some(link) = self.hyperlinks.get_mut(slot) {
                link.push_str(hyperlink);
            }
            self.hyperlink_serials
                .get_mut(slot..=slot)
                .unwrap_or_default()
                .fill(serial);
            self.hyperlink_highest_used = self.hyperlink_highest_used.max(index);
            index
        } else {
            if self.hyperlink_highest_used >= HYPERLINK_COUNT_MAX {
                return 0;
            }
            self.hyperlink_highest_used += 1;
            self.hyperlinks.push(hyperlink.to_owned());
            let serial = self.next_hyperlink_serial();
            self.hyperlink_serials.push(serial);
            self.hyperlink_highest_used
        };
        self.hyperlink_given += 1;
        self.hyperlink_indices.insert(hyperlink.to_owned(), index);
        index
    }

    /// The index of `hyperlink`, found or newly given, made the current one
    /// that new cells are written with, the previous current one released
    /// (VTE's `get_hyperlink_idx`). VTE collects the pool first, sweeping
    /// every writable cell; here the pool is collected only once the
    /// hyperlinks given since the last collection reach the cells it swept,
    /// or on VTE's period ([`Ring::hyperlink_maybe_gc`]).
    pub(crate) fn hyperlink_index(&mut self, hyperlink: &str) -> u32 {
        self.hyperlink_current = 0;
        self.hyperlink_current = self.hyperlink_index_of(hyperlink);
        self.hyperlink_current
    }

    /// The serial number the hyperlink of index `index` was given with;
    /// `None` for no hyperlink or a free index.
    pub(crate) fn hyperlink_serial(&self, index: u32) -> Option<u64> {
        let slot = usize::try_from(index).ok()?;
        if self.hyperlinks.get(slot).is_none_or(String::is_empty) {
            return None;
        }
        self.hyperlink_serials.get(slot).copied()
    }

    /// The next serial number: from 1 up to the most an id of a shown
    /// hyperlink holds, then from 1 again (after 2^43 hyperlinks given,
    /// each of more than a byte read).
    fn next_hyperlink_serial(&mut self) -> u64 {
        let most = u64::MAX >> HyperlinkId::SERIAL_SHIFT;
        self.hyperlink_serial = if self.hyperlink_serial >= most {
            1
        } else {
            self.hyperlink_serial + 1
        };
        self.hyperlink_serial
    }

    /// Marks the hyperlink of index `index` as hovered, which keeps it.
    pub(crate) fn set_hyperlink_hover(&mut self, index: u32) {
        self.hyperlink_hover = index;
    }
}

#[cfg(test)]
mod tests {
    use super::{HYPERLINK_COUNT_MAX, HYPERLINK_GC_PERIOD, Ring};
    use crate::cell::Cell;
    use crate::row::Row;
    use crate::shown::HyperlinkId;

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's ring.cc.
    #[test]
    fn rows_keep_their_numbers_as_rows_are_appended_inserted_and_removed() {
        let mut ring = Ring::new(100);
        ring.set_visible_rows(3);
        for _ in 0..3 {
            ring.append(0);
        }
        assert_eq!((ring.delta(), ring.next(), ring.length()), (0, 3, 3));
        assert!(
            ring.insert(1, 2)
                .map(|row| row.append(Cell::BASIC))
                .is_some()
        );
        assert_eq!(
            ring.index(1).map(|row| (row.len(), row.bidi_flags)),
            Some((1, 2))
        );
        assert_eq!(ring.next(), 4);
        ring.remove(1);
        assert_eq!(ring.index(1).map(Row::len), Some(0));
        ring.remove(99);
        assert_eq!(ring.next(), 3);
        assert!(ring.contains(2) && !ring.contains(3));
        assert!(ring.index_writable(2).is_some());
        assert!(ring.index_writable(9).is_none());
        assert!(!ring.is_soft_wrapped(0));
        assert_eq!(ring.reset(), 3);
        assert_eq!((ring.delta(), ring.length()), (3, 0));
        assert_eq!(ring.max_rows(), 100);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`maybe_discard_one_row`, `maybe_freeze_one_row`).
    #[test]
    fn a_full_ring_drops_its_oldest_row_and_freezes_beyond_its_writable_part() {
        let mut ring = Ring::new(1000);
        ring.set_visible_rows(10);
        for _ in 0..40 {
            ring.append(0);
        }
        assert_eq!(ring.length(), 40);
        assert_eq!(ring.writable(), 40 - 31);
        assert!(ring.index(0).is_none(), "a frozen row reads back empty");
        assert!(
            ring.index_writable(0).is_some(),
            "a frozen row is thawed empty"
        );
        let mut small = Ring::new(1);
        for _ in 0..5 {
            small.append(0);
        }
        assert_eq!((small.length(), small.delta()), (3, 2));
        small.resize(2);
        assert_eq!((small.length(), small.delta()), (2, 3));
        small.shrink(1);
        assert_eq!((small.length(), small.next()), (1, 4));
        small.shrink(5);
        small.drop_scrollback(4);
        assert_eq!(small.length(), 0);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's ring.cc (`get_hyperlink_idx`, `hyperlink_gc`), collected
    /// as departure 4 of the port page says: once the hyperlinks given
    /// reach the cells last swept, or on VTE's period.
    #[test]
    fn a_hyperlink_keeps_its_index_while_a_cell_names_it_and_is_freed_after() {
        let mut ring = Ring::new(10);
        ring.set_visible_rows(2);
        ring.append(0);
        assert_eq!(ring.hyperlink_index(""), 0);
        let first = ring.hyperlink_index("1;https://example.org/");
        assert_eq!(first, 1);
        assert_eq!(ring.hyperlink(first), "1;https://example.org/");
        let mut cell = Cell::BASIC;
        cell.attr.hyperlink = first;
        assert!(
            ring.index_writable(0)
                .map(|row| row.fill(cell, 2))
                .is_some()
        );
        let second = ring.hyperlink_index("2;https://example.net/");
        assert_eq!(second, 2);
        assert_eq!(ring.hyperlink_index("1;https://example.org/"), first);
        assert!(ring.index_writable(0).map(Row::clear).is_some());
        ring.set_hyperlink_hover(0);
        let third = ring.hyperlink_index("3;https://example.com/");
        assert_eq!(third, 3, "no collection yet: a new index");
        ring.hyperlink_maybe_gc(1);
        ring.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(ring.hyperlink(9), "");
        // The collection freed what no cell names; the current one stays.
        assert_eq!(
            [ring.hyperlink(1), ring.hyperlink(2), ring.hyperlink(3)],
            ["", "", "3;https://example.com/"]
        );
        // A hovered index past the pool keeps nothing: the current one
        // released and named by no cell is freed, and given again.
        ring.set_hyperlink_hover(50);
        assert_eq!(ring.hyperlink_index("4;https://example.edu/"), 1);
        assert_eq!(ring.hyperlink(1), "4;https://example.edu/");
    }

    /// Verifies: REQ-TERMINAL-14. Technique: boundary. Oracle: specification
    /// -- serial numbers go from 1 up to the most a shown hyperlink's id
    /// holds, then from 1 again; no hyperlink and a free index have none.
    #[test]
    fn serial_numbers_go_round_at_the_most_an_id_holds() {
        let most = u64::MAX >> HyperlinkId::SERIAL_SHIFT;
        let mut ring = Ring::new(10);
        assert_eq!(ring.hyperlink_serial(0), None);
        ring.hyperlink_serial = most - 1;
        let first = ring.hyperlink_index("a;https://example.org/");
        assert_eq!(ring.hyperlink_serial(first), Some(most));
        let second = ring.hyperlink_index("b;https://example.org/");
        assert_eq!(ring.hyperlink_serial(second), Some(1));
        assert_eq!(ring.hyperlink_serial(99), None);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: specification
    /// -- each byte's time is bounded: closing a hyperlink sweeps no cell,
    /// and new hyperlinks sweep the cells at most once for as many of them
    /// as there are cells (review of termemulator1, finding 2).
    #[test]
    fn hyperlinks_sweep_the_cells_at_most_once_for_as_many_new_ones_as_cells() {
        let mut empty = Ring::new(3);
        empty.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(
            empty.hyperlink_collections(),
            1,
            "the period collects an empty pool too"
        );
        let mut ring = Ring::new(10);
        ring.set_visible_rows(2);
        ring.append(0);
        let alive = ring.hyperlink_index("alive;https://example.org/");
        let mut cell = Cell::BASIC;
        cell.attr.hyperlink = alive;
        assert!(
            ring.index_writable(0)
                .map(|row| row.fill(cell, 1000))
                .is_some()
        );
        let before = ring.hyperlink_collections();
        for _ in 0..10_000 {
            assert_eq!(ring.hyperlink_index(""), 0);
        }
        assert_eq!(
            ring.hyperlink_collections(),
            before,
            "a closing sweeps nothing"
        );
        for number in 0..5_000 {
            let index = ring.hyperlink_index(&format!("{number};https://example.org/"));
            assert_ne!(index, 0);
            assert_eq!(ring.hyperlink(alive), "alive;https://example.org/");
        }
        let collections = ring.hyperlink_collections() - before;
        assert!(
            (1..=6).contains(&collections),
            "{collections} collections for 5000 new hyperlinks over 1000 cells"
        );
    }

    /// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`maybe_discard_one_row`): a full ring whose oldest rows are
    /// frozen drops its oldest row and leaves the writable rows as they
    /// are.
    #[test]
    fn a_full_ring_with_frozen_rows_drops_only_its_oldest() {
        let mut ring = Ring::new(40);
        ring.set_visible_rows(10);
        for _ in 0..45 {
            ring.append(0);
        }
        assert_eq!((ring.length(), ring.delta(), ring.next()), (40, 5, 45));
        assert_eq!(ring.writable(), 45 - 31);
        assert_eq!(ring.writable_rows().count(), 31);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`get_hyperlink_idx_no_update_current`,
    /// `VTE_HYPERLINK_COUNT_MAX`): with every index of the pool named by a
    /// writable cell, a new hyperlink gets none.
    #[test]
    fn a_full_pool_of_hyperlinks_gives_a_new_one_no_index() {
        let mut ring = Ring::new(100);
        ring.set_visible_rows(1);
        let per_row = 0xfff0_u32;
        let mut named = 1;
        let mut position = 0;
        while named <= HYPERLINK_COUNT_MAX {
            ring.append(0);
            let filled = ring.index_writable(position).map(|row| {
                let mut cell = Cell::BASIC;
                for _ in 0..per_row.min(HYPERLINK_COUNT_MAX + 1 - named) {
                    cell.attr.hyperlink = named;
                    row.append(cell);
                    named += 1;
                }
            });
            assert!(filled.is_some());
            position += 1;
        }
        ring.hyperlinks = (0..=HYPERLINK_COUNT_MAX)
            .map(|index| {
                if index == 0 {
                    String::new()
                } else {
                    index.to_string()
                }
            })
            .collect();
        ring.hyperlink_highest_used = HYPERLINK_COUNT_MAX;
        assert_eq!(ring.hyperlink_index("new;https://example.org/"), 0);
        assert_eq!(
            ring.hyperlink(HYPERLINK_COUNT_MAX),
            HYPERLINK_COUNT_MAX.to_string()
        );
    }
}
