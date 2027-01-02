// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/tabstops.hh), by Christian Persch, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of
// the LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for
// atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/tabstops.hh`, `src/vtedefines.hh`; translated into
//! Rust, a narrowed screen's stops ended at its width and a tab width of 0
//! setting none.
//!
//! The tab stops: a bit for each column of the screen, set where a tab
//! stop is.
//!
//! VTE keeps the bits of the columns beyond the screen's width when the
//! screen narrows, where a search without an end can find them; here a
//! narrowed screen's stops end at its width, which is what VTE's own
//! widening restores (it clears those bits first) and what every search the
//! terminal makes, bounded by its margins, sees alike.

/// The columns between two default tab stops (VTE's `VTE_TAB_WIDTH`).
pub const TAB_WIDTH: u32 = 8;

/// The bits of one block of the set.
const BLOCK_BITS: u32 = u64::BITS;

/// The tab stops of a screen's columns (VTE's `vte::terminal::Tabstops`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tabstops {
    /// How many columns there are.
    size: u32,
    /// The bits, a block of 64 columns each.
    blocks: Vec<u64>,
}

impl Tabstops {
    /// Stops for `size` columns: every `tab_width` from the first if
    /// `set_default`, else none.
    #[must_use]
    pub fn new(size: u32, set_default: bool, tab_width: u32) -> Self {
        let mut tabstops = Self {
            size: 0,
            blocks: Vec::new(),
        };
        tabstops.resize(size, set_default, tab_width);
        tabstops
    }

    /// How many columns there are.
    #[must_use]
    pub const fn size(&self) -> u32 {
        self.size
    }

    /// The bytes the stops' bits take, a bit a column and the room beyond.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.blocks.capacity().saturating_mul(size_of::<u64>())
    }

    /// The block and the bit of `position`.
    const fn place(position: u32) -> (usize, u64) {
        (
            (position / BLOCK_BITS) as usize,
            1 << (position % BLOCK_BITS),
        )
    }

    /// Makes the columns `size`; the columns a widening adds get a stop
    /// every `tab_width` columns, counted from the first column of the
    /// screen, if `set_default`.
    pub fn resize(&mut self, size: u32, set_default: bool, tab_width: u32) {
        let old = self.size;
        self.blocks.resize(size.div_ceil(BLOCK_BITS) as usize, 0);
        // The bits beyond the last column are clear, whichever way the
        // screen changed.
        let (last, _) = Self::place(size);
        if let Some(block) = self.blocks.get_mut(last) {
            *block &= (1 << (size % BLOCK_BITS)) - 1;
        }
        self.size = size;
        if set_default && tab_width > 0 {
            let start = old.div_ceil(tab_width).saturating_mul(tab_width);
            let mut position = start;
            while position < size {
                self.set(position);
                position = position.saturating_add(tab_width);
            }
        }
    }

    /// Clears every stop.
    pub fn clear(&mut self) {
        self.blocks.fill(0);
    }

    /// A stop every `tab_width` columns from the first, and no other.
    pub fn reset(&mut self, tab_width: u32) {
        self.clear();
        if tab_width == 0 {
            return;
        }
        let mut position = 0;
        while position < self.size {
            self.set(position);
            position = position.saturating_add(tab_width);
        }
    }

    /// Sets a stop at `position`; a position beyond the columns is none.
    pub fn set(&mut self, position: u32) {
        let (block, bit) = Self::place(position);
        if position < self.size
            && let Some(block) = self.blocks.get_mut(block)
        {
            *block |= bit;
        }
    }

    /// Clears the stop at `position`.
    pub fn unset(&mut self, position: u32) {
        let (block, bit) = Self::place(position);
        if let Some(block) = self.blocks.get_mut(block) {
            *block &= !bit;
        }
    }

    /// Whether a stop is at `position`.
    #[must_use]
    pub fn get(&self, position: u32) -> bool {
        let (block, bit) = Self::place(position);
        self.blocks.get(block).is_some_and(|block| block & bit != 0)
    }

    /// The first stop after `position`, if any.
    fn next_position(&self, position: u32) -> Option<u32> {
        let (first, bit) = Self::place(position);
        // The bits above `position`'s own in its block, then every block
        // after it.
        let above = !(bit | (bit - 1));
        let blocks = self.blocks.iter().enumerate().skip(first);
        for (index, &block) in blocks {
            let block = if index == first { block & above } else { block };
            if block != 0 {
                let base = u32::try_from(index).ok()?.checked_mul(BLOCK_BITS)?;
                return base.checked_add(block.trailing_zeros());
            }
        }
        None
    }

    /// The last stop before `position`, if any.
    fn previous_position(&self, position: u32) -> Option<u32> {
        let (last, bit) = Self::place(position);
        let below = bit - 1;
        for (index, &block) in self.blocks.iter().enumerate().take(last + 1).rev() {
            let block = if index == last { block & below } else { block };
            if block != 0 {
                let base = u32::try_from(index).ok()?.checked_mul(BLOCK_BITS)?;
                return base.checked_add(BLOCK_BITS - 1 - block.leading_zeros());
            }
        }
        None
    }

    /// The `count`th stop after `position`, kept to `end`: `end` itself
    /// where the stop lies at or beyond it or there is none; with no end,
    /// `None` where there is none (VTE's `get_next`).
    #[must_use]
    pub fn next(&self, position: u32, count: u32, end: Option<u32>) -> Option<u32> {
        let end = end.unwrap_or(u32::MAX);
        let mut position = Some(position);
        for _ in 0..count {
            match position {
                Some(at) if at < self.size && at < end => position = self.next_position(at),
                _ => break,
            }
        }
        match position {
            Some(at) if at < end => Some(at),
            _ => Some(end).filter(|&end| end != u32::MAX),
        }
    }

    /// The `count`th stop before `position`, kept to `end`: `end` itself
    /// where the stop lies at or before it or there is none; with no end,
    /// `None` where there is none (VTE's `get_previous`).
    #[must_use]
    pub fn previous(&self, position: u32, count: u32, end: Option<u32>) -> Option<u32> {
        let beyond = |at: u32| end.is_none_or(|end| at > end);
        let mut position = Some(position);
        for _ in 0..count {
            match position {
                Some(at) if beyond(at) => position = self.previous_position(at),
                _ => break,
            }
        }
        position.filter(|&at| beyond(at)).or(end)
    }
}

impl Default for Tabstops {
    /// The stops of VTE's default 80 columns, every eight.
    fn default() -> Self {
        Self::new(80, true, TAB_WIDTH)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};
    use proptest::{collection, prop_assert};

    use super::{TAB_WIDTH, Tabstops};

    /// Whether the stops from `start` to `end` are every `tab_width` columns.
    fn assert_default(tabstops: &Tabstops, start: u32, end: Option<u32>, tab_width: u32) {
        for position in start..end.unwrap_or(tabstops.size()) {
            assert_eq!(
                tabstops.get(position),
                position % tab_width == 0,
                "{position}"
            );
        }
    }

    /// Whether no stop lies from `start` to `end`.
    fn assert_clear(tabstops: &Tabstops, start: u32, end: Option<u32>) {
        for position in start..end.unwrap_or(tabstops.size()) {
            assert!(!tabstops.get(position), "{position}");
        }
    }

    /// Whether the stops are `stops` and no other.
    fn assert_stops(tabstops: &Tabstops, stops: &[u32]) {
        for position in 0..tabstops.size() {
            assert_eq!(
                tabstops.get(position),
                stops.contains(&position),
                "{position}"
            );
        }
    }

    /// Whether each pair's first's previous stop is its second.
    fn assert_previous(
        tabstops: &Tabstops,
        pairs: &[(u32, Option<u32>)],
        count: u32,
        end: Option<u32>,
    ) {
        for &(position, expected) in pairs {
            assert_eq!(
                tabstops.previous(position, count, end),
                expected,
                "{position}"
            );
        }
    }

    /// Whether each pair's first's next stop is its second.
    fn assert_next(
        tabstops: &Tabstops,
        pairs: &[(u32, Option<u32>)],
        count: u32,
        end: Option<u32>,
    ) {
        for &(position, expected) in pairs {
            assert_eq!(tabstops.next(position, count, end), expected, "{position}");
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE
    /// 0.80.1's tabstops-test (`test_tabstops_default`).
    #[test]
    fn eighty_columns_have_a_stop_every_eight_by_default() {
        let tabstops = Tabstops::default();
        assert_eq!(tabstops.size(), 80);
        assert_default(&tabstops, 0, None, TAB_WIDTH);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// tabstops-test (`test_tabstops_get_set`).
    #[test]
    fn stops_set_are_the_stops_there_are() {
        let mut tabstops = Tabstops::new(256, false, TAB_WIDTH);
        tabstops.set(42);
        tabstops.set(200);
        tabstops.set(256);
        assert_stops(&tabstops, &[42, 200]);
        assert!(!tabstops.get(256));
        tabstops.unset(42);
        tabstops.unset(1000);
        assert_stops(&tabstops, &[200]);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// tabstops-test (`test_tabstops_clear`).
    #[test]
    fn a_cleared_set_has_no_stop() {
        let mut tabstops = Tabstops::new(128, true, TAB_WIDTH);
        tabstops.clear();
        assert_clear(&tabstops, 0, None);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's tabstops-test (`test_tabstops_reset`).
    #[test]
    fn widening_sets_default_stops_only_in_the_columns_added() {
        let tab_width = 7;
        let mut tabstops = Tabstops::new(80, true, tab_width);
        assert_default(&tabstops, 0, None, tab_width);
        tabstops.resize(80, true, TAB_WIDTH);
        tabstops.resize(160, false, tab_width);
        assert_default(&tabstops, 0, Some(80), tab_width);
        assert_clear(&tabstops, 80, None);
        tabstops.resize(80, true, TAB_WIDTH);
        tabstops.clear();
        tabstops.resize(160, true, tab_width);
        assert_clear(&tabstops, 0, Some(80));
        assert_default(&tabstops, 80, None, tab_width);
        tabstops.resize(256, true, TAB_WIDTH);
        tabstops.reset(tab_width);
        assert_default(&tabstops, 0, None, tab_width);
        tabstops.resize(1024, true, tab_width);
        assert_default(&tabstops, 0, None, tab_width);
        tabstops.resize(4096, true, tab_width);
        assert_default(&tabstops, 0, None, tab_width);
        // A tab width of none sets no stop.
        tabstops.reset(0);
        tabstops.resize(4200, true, 0);
        assert_clear(&tabstops, 0, None);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's tabstops-test (`test_tabstops_resize`).
    #[test]
    fn a_widening_without_defaults_adds_no_stop() {
        let mut tabstops = Tabstops::default();
        tabstops.resize(80, true, TAB_WIDTH);
        tabstops.reset(TAB_WIDTH);
        assert_default(&tabstops, 0, None, TAB_WIDTH);
        tabstops.resize(161, false, TAB_WIDTH);
        assert_default(&tabstops, 0, Some(80), TAB_WIDTH);
        assert_clear(&tabstops, 80, None);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
    /// tabstops-test (`test_tabstops_previous`).
    #[test]
    fn the_previous_stop_is_found_across_blocks_and_kept_to_its_end() {
        let mut tabstops = Tabstops::new(512, false, TAB_WIDTH);
        for stop in [0, 31, 32, 63, 64, 255, 256] {
            tabstops.set(stop);
        }
        assert_previous(
            &tabstops,
            &[
                (511, Some(256)),
                (256, Some(255)),
                (255, Some(64)),
                (64, Some(63)),
                (63, Some(32)),
                (32, Some(31)),
                (31, Some(0)),
            ],
            1,
            None,
        );
        assert_previous(
            &tabstops,
            &[
                (511, Some(255)),
                (257, Some(255)),
                (254, Some(63)),
                (64, Some(32)),
                (33, Some(31)),
                (32, Some(0)),
                (31, None),
                (0, None),
            ],
            2,
            None,
        );
        tabstops.clear();
        tabstops.set(127);
        tabstops.set(256);
        assert_previous(
            &tabstops,
            &[(511, Some(256)), (256, Some(127)), (127, None)],
            1,
            None,
        );
        assert_previous(
            &tabstops,
            &[(384, Some(256)), (192, Some(127)), (92, None)],
            1,
            None,
        );
        assert_previous(
            &tabstops,
            &[
                (384, Some(256)),
                (256, Some(192)),
                (192, Some(192)),
                (191, Some(192)),
            ],
            1,
            Some(192),
        );
        let tab_width = 3;
        tabstops.reset(tab_width);
        for position in 1..tabstops.size() {
            assert_eq!(
                tabstops.previous(position, 1, None),
                Some((position - 1) / tab_width * tab_width)
            );
        }
        assert_eq!(tabstops.previous(0, 1, None), None);
        // A position beyond the columns finds the last stop.
        assert_eq!(tabstops.previous(100_000, 1, None), Some(510));
    }

    /// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
    /// tabstops-test (`test_tabstops_next`).
    #[test]
    fn the_next_stop_is_found_across_blocks_and_kept_to_its_end() {
        let mut tabstops = Tabstops::new(512, false, TAB_WIDTH);
        for stop in [0, 31, 32, 63, 64, 255, 256] {
            tabstops.set(stop);
        }
        assert_next(
            &tabstops,
            &[
                (0, Some(31)),
                (31, Some(32)),
                (32, Some(63)),
                (63, Some(64)),
                (64, Some(255)),
                (255, Some(256)),
                (256, None),
            ],
            1,
            None,
        );
        assert_next(
            &tabstops,
            &[
                (0, Some(32)),
                (2, Some(32)),
                (31, Some(63)),
                (48, Some(64)),
                (128, Some(256)),
                (255, None),
            ],
            2,
            None,
        );
        tabstops.clear();
        tabstops.set(127);
        tabstops.set(256);
        assert_next(
            &tabstops,
            &[(0, Some(127)), (127, Some(256)), (256, None)],
            1,
            None,
        );
        assert_next(
            &tabstops,
            &[(1, Some(127)), (192, Some(256)), (384, None)],
            1,
            None,
        );
        assert_next(
            &tabstops,
            &[
                (64, Some(127)),
                (127, Some(192)),
                (192, Some(192)),
                (193, Some(192)),
            ],
            1,
            Some(192),
        );
        let tab_width = 3;
        tabstops.reset(tab_width);
        for position in 0..tabstops.size() - tab_width {
            assert_eq!(
                tabstops.next(position, 1, None),
                Some((position / tab_width + 1) * tab_width)
            );
        }
        assert_eq!(tabstops.next(tabstops.size() - 1, 1, None), None);
        // A position beyond the columns stays where it is; none counted.
        assert_eq!(tabstops.next(600, 1, None), Some(600));
        assert_eq!(tabstops.next(5, 0, None), Some(5));
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle:
    /// specification (the departure this module's documentation names).
    #[test]
    fn a_narrowed_screen_keeps_no_stop_beyond_its_width() {
        let mut tabstops = Tabstops::new(130, true, TAB_WIDTH);
        tabstops.resize(70, true, TAB_WIDTH);
        assert_eq!(tabstops.next(64, 1, None), None);
        tabstops.resize(130, false, TAB_WIDTH);
        assert_clear(&tabstops, 70, None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TERMINAL-2. Technique: property. Oracle: invariant
        /// (no stop lies beyond the columns, and a search finds a stop).
        #[test]
        fn no_stop_lies_beyond_the_columns(
            sizes in collection::vec(0_u32..300, 1..6),
            stops in collection::vec(0_u32..400, 0..20),
            widths in collection::vec(0_u32..12, 1..6),
            position in any::<u16>(),
        ) {
            let mut tabstops = Tabstops::new(80, true, TAB_WIDTH);
            for (index, &size) in sizes.iter().enumerate() {
                let width = widths.get(index % widths.len()).copied().unwrap_or(TAB_WIDTH);
                tabstops.resize(size, index % 2 == 0, width);
                for &stop in &stops {
                    tabstops.set(stop);
                }
            }
            for at in tabstops.size()..tabstops.size() + 200 {
                prop_assert!(!tabstops.get(at));
            }
            let position = u32::from(position);
            if let Some(next) = tabstops.next(position, 1, None) {
                prop_assert!(next >= position && (next == position || tabstops.get(next)));
            }
            if let Some(previous) = tabstops.previous(position, 1, None) {
                prop_assert!(previous < position && tabstops.get(previous));
            }
            let end = tabstops.size() / 2;
            prop_assert!(tabstops.next(position, 1, Some(end)).is_some_and(|next| next <= end));
        }
    }
}
