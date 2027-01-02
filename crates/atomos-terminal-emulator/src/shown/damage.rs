// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What changed on the screen shown since it was last taken: how far its
//! rows scrolled up, and which rows are drawn anew after the scroll.
//!
//! VTE notes damage as rectangles of absolute rows and scrolls by drawing
//! everything again (`invalidate_all` in `scroll_text_up`); here the damage
//! follows the screen's top, the number of its first row in the history:
//! when the top moves down by `n` rows, what the screen showed moved up by
//! `n` rows, the rows noted before move with it, and the `n` rows that came
//! in at the bottom are new. A line feed at the bottom of the screen is
//! then a scroll of one and one new row. A move of the top upwards, a
//! change of the screen shown or of its number of rows, is all rows anew.

use std::mem;

/// The bits of one word of the set of rows.
const WORD_BITS: usize = 64;

/// What changed on the screen shown: how far its rows scrolled up, and the
/// rows, from the screen's top, that are drawn anew after the scroll.
///
/// A view moves the rows it holds up by [`Damage::scrolled`] rows, the
/// rows moved past the top dropped, then draws again each row of
/// [`Damage::rows`]. Both are bounded by the screen's rows,
/// [`Damage::height`]: a scroll of the whole screen or more is a scroll
/// of the whole screen, every row new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Damage {
    /// How many rows the screen's rows moved up, at most `height`.
    scrolled: u16,
    /// The screen's rows.
    height: u16,
    /// The rows drawn anew, one bit a row from the top, the bits past
    /// `height` clear.
    rows: Vec<u64>,
}

impl Damage {
    /// No change, on a screen of `height` rows.
    #[must_use]
    pub(crate) fn none(height: u16) -> Self {
        Self {
            scrolled: 0,
            height,
            rows: vec![0; usize::from(height).div_ceil(WORD_BITS)],
        }
    }

    /// The damage of the parts the encoding reads, its rows' bits as
    /// written: `None` unless the scroll is within the rows and no bit
    /// past the rows is set.
    pub(crate) fn of_parts(scrolled: u16, height: u16, rows: Vec<u64>) -> Option<Self> {
        let damage = Self {
            scrolled,
            height,
            rows,
        };
        let words = usize::from(height).div_ceil(WORD_BITS);
        let within = scrolled <= height
            && damage.rows.len() == words
            && damage
                .rows
                .last()
                .is_none_or(|&last| last & !damage.last_word_mask() == 0);
        within.then_some(damage)
    }

    /// How many rows the screen's rows moved up, at most
    /// [`Damage::height`].
    #[must_use]
    pub const fn scrolled(&self) -> u16 {
        self.scrolled
    }

    /// The screen's rows.
    #[must_use]
    pub const fn height(&self) -> u16 {
        self.height
    }

    /// Whether nothing changed: no scroll and no row.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scrolled == 0 && self.rows.iter().all(|&word| word == 0)
    }

    /// Whether the row `row`, from the screen's top, is drawn anew.
    #[must_use]
    pub fn contains(&self, row: u16) -> bool {
        let row = usize::from(row);
        self.rows
            .get(row / WORD_BITS)
            .is_some_and(|word| word & (1 << (row % WORD_BITS)) != 0)
    }

    /// How many rows are drawn anew.
    #[must_use]
    pub fn count(&self) -> usize {
        self.rows
            .iter()
            .map(|word| usize::try_from(word.count_ones()).unwrap_or(WORD_BITS))
            .sum()
    }

    /// The rows drawn anew, from the screen's top, first to last.
    pub fn rows(&self) -> impl Iterator<Item = u16> + '_ {
        (0..self.height).filter(|&row| self.contains(row))
    }

    /// The words of the set of rows, as the encoding writes them.
    pub(crate) fn words(&self) -> &[u64] {
        &self.rows
    }

    /// The bits of the last word that stand for rows.
    fn last_word_mask(&self) -> u64 {
        match usize::from(self.height) % WORD_BITS {
            0 => u64::MAX,
            used => (1 << used) - 1,
        }
    }

    /// Notes the rows from `first` to `last`, from the screen's top; the
    /// part outside the screen is left out.
    fn add(&mut self, first: i64, last: i64) {
        let first = first.max(0);
        let last = last.min(i64::from(self.height) - 1);
        if first > last {
            return;
        }
        // Within 0 and the rows, so indices of the set.
        let (first, last) = (
            usize::try_from(first).unwrap_or(0),
            usize::try_from(last).unwrap_or(0),
        );
        for (index, mask) in word_masks(first, last) {
            for word in self.rows.get_mut(index..=index).unwrap_or_default() {
                *word |= mask;
            }
        }
    }

    /// Notes every row.
    fn add_all(&mut self) {
        self.rows.fill(u64::MAX);
        let mask = self.last_word_mask();
        // A screen has a row at least, so a word.
        self.rows
            .last_mut()
            .into_iter()
            .for_each(|last| *last &= mask);
    }

    /// The screen's rows moved up by `amount`: the rows noted move with
    /// them, those past the top dropped, and the `amount` rows that came in
    /// at the bottom are new.
    fn scroll(&mut self, amount: u64) {
        let height = u64::from(self.height);
        if amount >= height {
            self.scrolled = self.height;
            self.add_all();
            return;
        }
        // Below the rows, so within u16 and usize.
        let shift = usize::try_from(amount).unwrap_or(0);
        self.scrolled = self
            .scrolled
            .saturating_add(u16::try_from(amount).unwrap_or(u16::MAX))
            .min(self.height);
        let (words, bits) = (shift / WORD_BITS, shift % WORD_BITS);
        let old = mem::take(&mut self.rows);
        self.rows = (0..old.len())
            .map(|at| {
                let low = old.get(at + words).copied().unwrap_or(0);
                let high = old.get(at + words + 1).copied().unwrap_or(0);
                if bits == 0 {
                    low
                } else {
                    (low >> bits) | (high << (WORD_BITS - bits))
                }
            })
            .collect();
        let new_first = i64::from(self.height) - i64::try_from(amount).unwrap_or(0);
        self.add(new_first, i64::from(self.height) - 1);
    }
}

/// The damage as the terminal notes it: rows given by their numbers in
/// the history, kept from the top they were noted at.
#[derive(Debug, Clone)]
pub(crate) struct DamageTracker {
    /// What changed, from `top`.
    damage: Damage,
    /// The number of the screen's top row the damage is kept from.
    top: i64,
    /// The screen shown when the damage was last noted.
    screen: usize,
}

/// Where the screen shown stands: the number of its top row, which screen
/// it is, and its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    /// The number of its top row in the history.
    pub(crate) top: i64,
    /// Which screen, normal or alternate.
    pub(crate) screen: usize,
    /// Its rows.
    pub(crate) height: u16,
}

impl DamageTracker {
    /// No damage, at `place`.
    pub(crate) fn new(place: Place) -> Self {
        Self {
            damage: Damage::none(place.height),
            top: place.top,
            screen: place.screen,
        }
    }

    /// Brings the damage to `place`: a top moved down is a scroll; a top
    /// moved up, another screen or another number of rows, every row.
    fn follow(&mut self, place: Place) {
        if place.height != self.damage.height {
            self.damage = Damage::none(place.height);
            self.damage.add_all();
        } else if place.screen != self.screen || place.top < self.top {
            self.damage.add_all();
        } else if place.top > self.top {
            self.damage.scroll((place.top - self.top).unsigned_abs());
        }
        self.top = place.top;
        self.screen = place.screen;
    }

    /// Notes the rows from `first` to `last`, numbers in the history, of
    /// the screen at `place`.
    pub(crate) fn add(&mut self, place: Place, first: i64, last: i64) {
        if first > last {
            return;
        }
        self.follow(place);
        self.damage.add(
            first.saturating_sub(place.top),
            last.saturating_sub(place.top),
        );
    }

    /// Notes every row of the screen at `place`.
    pub(crate) fn add_all(&mut self, place: Place) {
        self.follow(place);
        self.damage.add_all();
    }

    /// The damage of the screen at `place`, taken.
    pub(crate) fn take(&mut self, place: Place) -> Damage {
        self.follow(place);
        mem::replace(&mut self.damage, Damage::none(place.height))
    }
}

/// The words of a set of rows that hold the rows `first` to `last`, with
/// the bits of those rows in each: a word at a time, so that a range of
/// the most rows costs one step a word of the set rather than one a row
/// (REQ-TERMINAL-2). `first` is at most `last`.
fn word_masks(first: usize, last: usize) -> impl Iterator<Item = (usize, u64)> {
    let (first_word, last_word) = (first / WORD_BITS, last / WORD_BITS);
    (first_word..=last_word).map(move |index| {
        let low = if index == first_word {
            first % WORD_BITS
        } else {
            0
        };
        let high = if index == last_word {
            last % WORD_BITS
        } else {
            WORD_BITS - 1
        };
        (
            index,
            (u64::MAX >> (WORD_BITS - 1 - high)) & (u64::MAX << low),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{Damage, DamageTracker, Place, WORD_BITS, word_masks};

    /// The screen of `height` rows whose top is `top`, the normal one.
    const fn at(top: i64, height: u16) -> Place {
        Place {
            top,
            screen: 0,
            height,
        }
    }

    /// Verifies: REQ-TERMINAL-15. Technique: state transition. Oracle:
    /// specification -- a row noted before a scroll moves up with it, the
    /// rows that came in at the bottom are new, and rows past the screen's
    /// edges are left out.
    #[test]
    fn rows_noted_move_up_with_a_scroll_and_the_rows_come_in_are_new() {
        let mut tracker = DamageTracker::new(at(10, 100));
        tracker.add(at(10, 100), 75, 76);
        tracker.add(at(10, 100), 5, 9);
        tracker.add(at(10, 100), 200, 300);
        tracker.add(at(10, 100), 3, 2);
        // The top moves down by 20: rows 65 and 66 move to 45 and 46, and
        // the rows from 80 came in.
        let damage = tracker.take(at(30, 100));
        assert_eq!(damage.scrolled(), 20);
        let rows: Vec<u16> = damage.rows().collect();
        let mut wanted = vec![45, 46];
        wanted.extend(80..100);
        assert_eq!(rows, wanted);
        assert_eq!(damage.count(), wanted.len());
        assert!(tracker.take(at(30, 100)).is_empty());
        // A row noted, then scrolled past the top, is gone.
        tracker.add(at(30, 100), 31, 31);
        let damage = tracker.take(at(40, 100));
        assert!(!damage.contains(0) && damage.count() == 10);
    }

    /// Verifies: REQ-TERMINAL-15. Technique: boundary. Oracle:
    /// specification -- a scroll of the whole screen or more, a top moved
    /// up, another screen and another number of rows are every row.
    #[test]
    fn a_scroll_past_the_screen_or_a_move_up_is_every_row() {
        for (from, to) in [
            (at(0, 24), at(24, 24)),
            (at(0, 24), at(1000, 24)),
            (at(5, 24), at(4, 24)),
            (
                at(5, 24),
                Place {
                    screen: 1,
                    ..at(5, 24)
                },
            ),
            (at(5, 24), at(5, 30)),
        ] {
            let mut tracker = DamageTracker::new(from);
            let damage = tracker.take(to);
            assert_eq!(damage.count(), usize::from(to.height), "{from:?} to {to:?}");
            assert_eq!(damage.height(), to.height);
        }
        let mut tracker = DamageTracker::new(at(0, 3));
        tracker.add_all(at(0, 3));
        assert_eq!(tracker.take(at(0, 3)).rows().collect::<Vec<_>>(), [0, 1, 2]);
    }

    /// Verifies: REQ-TERMINAL-15. Technique: boundary. Oracle:
    /// specification -- scrolls add up to at most the screen's rows, and a
    /// shift of whole words of the set moves the rows as one of bits does.
    #[test]
    fn scrolls_add_up_to_the_screens_rows() {
        let mut tracker = DamageTracker::new(at(0, 200));
        tracker.add(at(0, 200), 190, 190);
        // Two whole words of the set: row 190 goes to 62, the rows from 72
        // came in.
        let damage = tracker.take(at(128, 200));
        assert_eq!(damage.scrolled(), 128);
        assert!(damage.contains(62) && damage.contains(72));
        assert!(!damage.contains(61) && !damage.contains(63) && !damage.contains(71));
        assert_eq!(damage.count(), 1 + 128);
        let mut tracker = DamageTracker::new(at(0, 10));
        for top in 1..=30 {
            tracker.add(at(top, 10), top, top);
        }
        assert_eq!(tracker.take(at(30, 10)).scrolled(), 10);
    }

    /// Verifies: REQ-TERMINAL-15. Technique: boundary. Oracle:
    /// specification -- the parts of a damage are taken only within the
    /// rows: a scroll past them, a set of another length, or a bit past the
    /// last row is none.
    #[test]
    fn parts_are_a_damage_only_within_the_rows() {
        assert!(Damage::of_parts(3, 3, vec![0b111]).is_some());
        assert!(Damage::of_parts(0, 64, vec![u64::MAX]).is_some());
        assert!(Damage::of_parts(0, 0, Vec::new()).is_some());
        assert!(Damage::of_parts(4, 3, vec![0]).is_none());
        assert!(Damage::of_parts(0, 3, vec![0b1000]).is_none());
        assert!(Damage::of_parts(0, 3, vec![0, 0]).is_none());
        let damage = Damage::none(70);
        assert_eq!(damage.words(), [0, 0]);
        assert!(damage.is_empty() && !damage.contains(70));
    }

    /// Verifies: REQ-TERMINAL-15, REQ-TERMINAL-2. Technique: boundary,
    /// partition. Oracle: the set a row at a time -- a range of rows sets
    /// the bits of those rows alone, within one word, across a word's edge
    /// and across many words, and costs one step a word: the most rows a
    /// screen has are 1024 words, not 65534 rows.
    #[test]
    fn a_range_of_rows_is_set_a_word_at_a_time() {
        for (first, last) in [
            (0, 0),
            (5, 5),
            (0, 63),
            (63, 64),
            (64, 127),
            (60, 130),
            (1, 254),
            (127, 128),
        ] {
            let mut by_words = Damage::none(255);
            by_words.add(first, last);
            let by_rows: Vec<u16> = (first..=last)
                .map(|row| u16::try_from(row).unwrap_or(u16::MAX))
                .collect();
            assert_eq!(
                by_words.rows().collect::<Vec<_>>(),
                by_rows,
                "{first} to {last}"
            );
        }
        let most = usize::from(crate::terminal::SIZE_MAX) - 1;
        let masks: Vec<(usize, u64)> = word_masks(0, most).collect();
        assert_eq!(masks.len(), (most + 1).div_ceil(WORD_BITS));
        assert!(
            masks
                .iter()
                .rev()
                .skip(1)
                .all(|&(_, mask)| mask == u64::MAX)
        );
        let mut damage = Damage::none(crate::terminal::SIZE_MAX);
        damage.add(-3, 70_000);
        assert_eq!(damage.count(), usize::from(crate::terminal::SIZE_MAX));
        damage.add(9, 2);
        assert_eq!(damage.count(), usize::from(crate::terminal::SIZE_MAX));
    }
}
