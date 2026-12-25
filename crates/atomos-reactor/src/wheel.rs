// SPDX-License-Identifier: Apache-2.0

//! A hierarchical timing wheel (Varghese and Lauck, "Hashed and
//! Hierarchical Timing Wheels", SOSP 1987): the deadlines of one thread's
//! connections -- a head's, a body's, an idle connection's and a
//! connection's whole life -- each set and cancelled in
//! constant time, and those due taken in the order they fell due.
//!
//! Time is counted in ticks from the wheel's start (the reactor's tick is a
//! millisecond). The wheel has [`LEVELS`] levels of 64 slots; a slot of
//! level `n` spans 64^n ticks, so the six levels reach 2^36 ticks ahead --
//! over two years of milliseconds -- and a deadline further than that is
//! kept at that reach. An entry lies at the level of the highest bits in
//! which its deadline differs from now, in the slot those bits name: an
//! entry of a lower level is due before every entry of a higher one. As
//! time reaches a higher level's slot, its entries are laid again a level
//! lower or more, nearer their deadline, until level 0 hands them out --
//! each entry moved at most once a level, and each slot found from a
//! bitmask of the occupied ones rather than by looking through it. The
//! entries are kept in one slab, each slot a doubly linked list through it,
//! so that a cancel takes its entry out where it lies, and a cancelled
//! place is taken by the next insert.
//!
//! This is the shape of the Linux kernel's timer wheel and of tokio's
//! (`runtime::time::wheel`), written for this crate: one thread's, no
//! lock, the values its owner's.

/// How many levels the wheel has.
pub(crate) const LEVELS: usize = 6;

/// The slots of a level.
const SLOTS: usize = 64;

/// The bits of a tick that name a slot within a level.
const SLOT_BITS: u32 = 6;

/// How far ahead the wheel reaches, in ticks: 64 to the power of its
/// levels, 2^36.
pub(crate) const REACH: u64 = 1 << 36;

/// The bits of a tick within a slot's number.
const SLOT_MASK: u64 = (1 << SLOT_BITS) - 1;

/// No entry: the end of a slot's list, and of the free list.
const NONE: u32 = u32::MAX;

/// A handle on an entry, by which it is cancelled. A handle of an entry
/// already handed out or cancelled finds nothing, though its place may
/// hold another entry since.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    place: u32,
    generation: u32,
}

/// An entry's place in the slab.
#[derive(Debug)]
struct Node<T> {
    /// Its deadline, in ticks.
    at: u64,
    /// The entry before it in its slot, or [`NONE`]; in the free list,
    /// unused.
    before: u32,
    /// The entry after it in its slot, or in the free list; [`NONE`] at the
    /// end.
    after: u32,
    /// How many entries the place has held: a [`Key`] of an earlier one is
    /// not this one's.
    generation: u32,
    /// Where it lies, while it holds an entry.
    lies: Option<(u8, u8)>,
    /// Its value, while it holds an entry.
    value: Option<T>,
}

/// A timing wheel of values of `T`.
#[derive(Debug)]
pub(crate) struct Wheel<T> {
    /// The tick the wheel has reached.
    now: u64,
    /// The first entry of each slot, or [`NONE`].
    heads: [[u32; SLOTS]; LEVELS],
    /// Which slots of each level hold an entry, a bit each.
    occupied: [u64; LEVELS],
    nodes: Vec<Node<T>>,
    /// The first free place, or [`NONE`].
    free: u32,
    /// How many entries it holds.
    held: usize,
}

impl<T> Default for Wheel<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Wheel<T> {
    /// A wheel at tick nought, holding nothing.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            now: 0,
            heads: [[NONE; SLOTS]; LEVELS],
            occupied: [0; LEVELS],
            nodes: Vec::new(),
            free: NONE,
            held: 0,
        }
    }

    /// `value` kept until tick `at` -- one already reached is due at the
    /// next [`advance`](Self::advance), and one past [`REACH`] ahead is
    /// kept at that reach; the handle it is cancelled by.
    pub(crate) fn insert(&mut self, at: u64, value: T) -> Key {
        let at = at.clamp(self.now, self.now.saturating_add(REACH - 1));
        let place = if self.free == NONE {
            let place = u32::try_from(self.nodes.len()).unwrap_or(NONE);
            self.nodes.push(Node {
                at,
                before: NONE,
                after: NONE,
                generation: 0,
                lies: None,
                value: Some(value),
            });
            place
        } else {
            let place = self.free;
            let node = &mut self.nodes[index(place)];
            self.free = node.after;
            node.at = at;
            node.value = Some(value);
            place
        };
        self.lay(place);
        self.held += 1;
        Key {
            place,
            generation: self.nodes[index(place)].generation,
        }
    }

    /// The entry of `key` taken out, and its value, where it is still held.
    pub(crate) fn cancel(&mut self, key: Key) -> Option<T> {
        // A place that holds a value lies in a slot; one released lies in
        // none, and one of another generation was released since.
        let node = self.nodes.get(index(key.place))?;
        let lies = node.lies.filter(|_| node.generation == key.generation)?;
        self.unlink(key.place, lies);
        self.release(key.place)
    }

    /// The first tick at which the wheel has work: an entry due, or a
    /// higher level's slot to lay again nearer its entries' deadlines --
    /// never later than the earliest deadline it holds. `None` where it
    /// holds nothing.
    #[must_use]
    pub(crate) fn next(&self) -> Option<u64> {
        (0..LEVELS).find_map(|level| self.next_at(level).map(|(_, at)| at))
    }

    /// The wheel moved on to tick `to` -- where it has not reached it
    /// already -- and every entry whose deadline is `to` or earlier
    /// handed to `due` with its deadline, in the order of their deadlines.
    pub(crate) fn advance(&mut self, to: u64, mut due: impl FnMut(u64, T)) {
        while let Some((level, at)) =
            (0..LEVELS).find_map(|level| self.next_at(level).map(|(slot, at)| ((level, slot), at)))
        {
            if at > to {
                break;
            }
            let (level, slot) = level;
            self.now = self.now.max(at);
            let mut place = self.heads[level][slot];
            self.heads[level][slot] = NONE;
            self.occupied[level] &= !(1 << slot);
            while place != NONE {
                let node = &mut self.nodes[index(place)];
                let after = node.after;
                node.lies = None;
                if node.at <= self.now {
                    let at = node.at;
                    self.release(place)
                        .into_iter()
                        .for_each(|value| due(at, value));
                } else {
                    self.lay(place);
                }
                place = after;
            }
        }
        self.now = self.now.max(to);
    }

    /// The occupied slot of `level` reached first from now, and the tick
    /// it is reached at.
    fn next_at(&self, level: usize) -> Option<(usize, u64)> {
        let occupied = self.occupied[level];
        if occupied == 0 {
            return None;
        }
        let shift = SLOT_BITS * small::<u32, _>(level);
        let span = 1_u64 << shift;
        let round = span << SLOT_BITS;
        // The slots from the current one on, then those behind it, which
        // the level reaches in its next round. The top level's current
        // slot is its last: an entry lies there only with a deadline of
        // the next round -- in this round's, it would differ from now
        // below the top level's bits, and lie lower.
        let first = if level == LEVELS - 1 {
            (slot_of(self.now, level) + 1) % SLOTS
        } else {
            slot_of(self.now, level)
        };
        let rotated = occupied.rotate_right(small(first));
        let slot = (first + rotated.trailing_zeros() as usize) % SLOTS;
        let start = self.now & !(round - 1);
        let mut at = start + (slot as u64) * span;
        // Below the top level an entry's slot is always ahead of now's in
        // the same round: its deadline differs from now first at this
        // level, and is later. The top level is a ring: a deadline up to
        // its reach ahead may lie in a slot now has passed, or in now's
        // own, of the next round.
        if level == LEVELS - 1 && at <= self.now {
            at += round;
        }
        Some((slot, at.max(self.now)))
    }

    /// The entry at `place` laid in the slot of its deadline.
    fn lay(&mut self, place: u32) {
        let at = self.nodes[index(place)].at;
        let level = level_for(self.now, at);
        let slot = slot_of(at, level);
        let head = self.heads[level][slot];
        if head != NONE {
            self.nodes[index(head)].before = place;
        }
        let node = &mut self.nodes[index(place)];
        node.before = NONE;
        node.after = head;
        node.lies = Some((small(level), small(slot)));
        self.heads[level][slot] = place;
        self.occupied[level] |= 1 << slot;
    }

    /// The entry at `place`, which `lies` in that level's slot, taken out
    /// of it.
    fn unlink(&mut self, place: u32, (level, slot): (u8, u8)) {
        let node = &mut self.nodes[index(place)];
        let (before, after) = (node.before, node.after);
        node.lies = None;
        let (level, slot) = (usize::from(level), usize::from(slot));
        if before == NONE {
            self.heads[level][slot] = after;
            if after == NONE {
                self.occupied[level] &= !(1 << slot);
            }
        } else {
            self.nodes[index(before)].after = after;
        }
        if after != NONE {
            self.nodes[index(after)].before = before;
        }
    }

    /// The place `place`, out of every slot, freed: its value, and its
    /// next generation. Every place `cancel` and `advance` reach holds a
    /// value -- a slot holds only places `insert` filled -- so the value
    /// is there.
    fn release(&mut self, place: u32) -> Option<T> {
        let node = &mut self.nodes[index(place)];
        node.generation = node.generation.wrapping_add(1);
        node.after = self.free;
        node.lies = None;
        self.free = place;
        self.held -= 1;
        node.value.take()
    }
}

/// The level an entry due at `at` lies at, seen from `now`: that of the
/// highest bits in which the two differ.
/// A deadline whose bits differ above the top level's -- one less than
/// [`REACH`] ahead, across the top level's round -- lies at the top level,
/// in the slot of the next round.
fn level_for(now: u64, at: u64) -> usize {
    let differing = (now ^ at) | ((1 << SLOT_BITS) - 1);
    let significant = differing.ilog2();
    ((significant / SLOT_BITS) as usize).min(LEVELS - 1)
}

/// The slot of level `level` that tick `at` falls in.
fn slot_of(at: u64, level: usize) -> usize {
    small((at >> (SLOT_BITS * small::<u32, _>(level))) & SLOT_MASK)
}

/// A level, a slot or a slot's bits -- each below 64 -- as the integer
/// it is used as.
fn small<T: TryFrom<U> + Default, U>(value: U) -> T {
    T::try_from(value).unwrap_or_default()
}

/// A place as an index of the slab.
const fn index(place: u32) -> usize {
    // A `u32` fits a `usize` on every target atomos builds for (x86-64).
    place as usize
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::{
        Strategy, any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{Key, LEVELS, REACH, SLOT_BITS, Wheel};

    #[test]
    fn an_entry_is_handed_out_at_its_deadline_and_not_before() {
        let mut wheel = Wheel::default();
        wheel.insert(100, "a");
        wheel.insert(5_000, "b");
        assert_eq!(wheel.held, 2);
        let mut due = Vec::new();
        wheel.advance(99, |at, value| due.push((at, value)));
        assert_eq!(due, []);
        wheel.advance(100, |at, value| due.push((at, value)));
        assert_eq!(due, [(100, "a")]);
        assert!(
            wheel
                .next()
                .is_some_and(|next| (100..=5_000).contains(&next))
        );
        wheel.advance(10_000, |at, value| due.push((at, value)));
        assert_eq!(due, [(100, "a"), (5_000, "b")]);
        assert_eq!(wheel.now, 10_000);
        assert_eq!(wheel.held, 0);
        assert_eq!(wheel.next(), None);
    }

    #[test]
    fn a_cancelled_entry_is_never_handed_out_and_its_key_finds_nothing_after() {
        let mut wheel = Wheel::new();
        let first = wheel.insert(10, 1);
        assert_eq!(wheel.cancel(first), Some(1));
        assert_eq!(wheel.cancel(first), None);
        // The place is taken again, under another generation.
        let second = wheel.insert(10, 2);
        assert_eq!(wheel.cancel(first), None);
        let mut due = Vec::new();
        wheel.advance(10, |_, value| due.push(value));
        assert_eq!(due, [2]);
        assert_eq!(wheel.cancel(second), None);
    }

    #[test]
    fn a_deadline_already_reached_is_due_now_and_one_past_the_reach_is_kept_at_it() {
        let mut wheel = Wheel::new();
        wheel.advance(1_000, |_, (): ()| {});
        wheel.insert(3, ());
        assert_eq!(wheel.next(), Some(1_000));
        let mut due = Vec::new();
        wheel.advance(1_000, |at, ()| due.push(at));
        assert_eq!(due, [1_000]);
        wheel.insert(u64::MAX, ());
        wheel.advance(1_000 + REACH - 2, |at, ()| due.push(at));
        assert_eq!(due, [1_000]);
        wheel.advance(1_000 + REACH - 1, |at, ()| due.push(at));
        assert_eq!(due, [1_000, 1_000 + REACH - 1]);
    }

    #[test]
    fn a_deadline_across_the_top_level_s_round_is_handed_out_at_it() {
        // Now just before a round of the top level ends, a deadline nearly
        // the whole reach ahead: it lies in the top level's ring, in a
        // slot now has passed, and is due once, at its deadline.
        let mut wheel = Wheel::new();
        let near_the_end = REACH - 3;
        wheel.advance(near_the_end, |_, (): ()| {});
        let at = near_the_end + REACH - 1;
        wheel.insert(at, ());
        wheel.insert(near_the_end + 5, ());
        let mut due = Vec::new();
        wheel.advance(at - 1, |at, ()| due.push(at));
        assert_eq!(due, [near_the_end + 5]);
        wheel.advance(at, |at, ()| due.push(at));
        assert_eq!(due, [near_the_end + 5, at]);
    }

    #[test]
    fn the_levels_reach_two_to_the_thirty_sixth_tick() {
        assert_eq!(LEVELS, 6);
        assert_eq!(REACH, 1 << 36);
        // A level's slots to the power of the levels.
        assert_eq!(REACH, u64::pow(1 << SLOT_BITS, 6));
    }

    /// One step of a run against the oracle.
    #[derive(Debug, Clone)]
    enum Step {
        /// An entry this many ticks ahead of now.
        Insert(u64),
        /// The entry of this one of the keys handed out so far, if any.
        Cancel(usize),
        /// The wheel moved on by this many ticks.
        Advance(u64),
    }

    /// Steps whose distances reach every level: a tick, a slot, a level's
    /// round, and far beyond.
    fn step() -> impl Strategy<Value = Step> {
        let distance = prop_oneof![
            0_u64..70,
            0_u64..5_000,
            0_u64..300_000,
            0_u64..20_000_000,
            0_u64..(REACH * 2),
        ];
        prop_oneof![
            3 => distance.clone().prop_map(Step::Insert),
            1 => (REACH - 70..REACH).prop_map(Step::Advance),
            1 => any::<usize>().prop_map(Step::Cancel),
            2 => distance.prop_map(Step::Advance),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// The oracle is a sorted map of every entry not yet handed out or
        /// cancelled: each advance hands out exactly those it holds due by
        /// then, in the order of their deadlines, each cancel finds exactly
        /// those it holds, and the next tick of work is never later than
        /// its earliest deadline.
        #[test]
        fn the_wheel_hands_out_what_a_sorted_map_holds_due(steps in prop::collection::vec(step(), 1..120)) {
            let mut wheel = Wheel::new();
            let mut oracle: BTreeMap<(u64, usize), Key> = BTreeMap::new();
            let mut keys: Vec<(Key, u64, usize)> = Vec::new();
            for step in steps {
                match step {
                    Step::Insert(ahead) => {
                        let at = (wheel.now + ahead).min(wheel.now + REACH - 1);
                        let id = keys.len();
                        let key = wheel.insert(wheel.now + ahead, id);
                        oracle.insert((at, id), key);
                        keys.push((key, at, id));
                    }
                    Step::Cancel(which) => {
                        if let Some(&(key, at, id)) = keys.get(which % keys.len().max(1)) {
                            let held = oracle.remove(&(at, id)).is_some();
                            prop_assert_eq!(wheel.cancel(key), held.then_some(id));
                        }
                    }
                    Step::Advance(by) => {
                        let to = wheel.now + by;
                        if let Some(next) = wheel.next() {
                            let earliest = oracle.keys().next().map(|&(at, _)| at);
                            prop_assert!(earliest.is_some_and(|earliest| next <= earliest));
                        }
                        let mut due = Vec::new();
                        wheel.advance(to, |at, id| due.push((at, id)));
                        let expected: Vec<(u64, usize)> =
                            oracle.range(..(to + 1, 0)).map(|(&entry, _)| entry).collect();
                        for entry in &expected {
                            oracle.remove(entry);
                        }
                        let mut sorted = due.clone();
                        sorted.sort_unstable();
                        prop_assert_eq!(&sorted, &expected);
                        prop_assert!(due.windows(2).all(|pair| pair[0].0 <= pair[1].0));
                    }
                }
                prop_assert_eq!(wheel.held, oracle.len());
            }
        }
    }
}
