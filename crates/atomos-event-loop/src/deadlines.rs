// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The one store of deadlines: each kept with its value until it is due or
//! cancelled, the earliest handed out first and, of equal ones, the one
//! inserted first.
//!
//! An indexed heap of four children a node (Johnson, "Priority queues with
//! update and finding minimum spanning trees", IPL 4, 1975; the index as in
//! Cormen et al., *Introduction to Algorithms*, 4th ed., §6.5): the heap
//! holds each entry's deadline, its insertion's number and its place, and
//! each place where in the heap its entry lies, so that an entry is found
//! by its key without a search. An insertion, a cancellation, an entry
//! moved to another deadline (Johnson's update: a connection's deadline
//! set anew at each request, measurement 0568) and the
//! earliest entry taken out each move one entry up or down the heap's
//! height, logarithmic in the entries held; the earliest deadline is read
//! at once. Four children rather than two halve the height, and with it
//! the entries an operation moves and the places told where they lie, for
//! as many comparisons going down: three among the children and one with
//! the entry, on half the levels (measurement 0524). A deadline is kept exactly, to the nanosecond
//! of [`Instant`]: an entry is due when the time asked about reaches it,
//! never before and never a tick later. A store keeps the moments of one
//! clock: an [`Instant`] of the monotonic clock by default, or any other
//! reading that is ordered -- the boot clock's time since the machine
//! booted, as a [`Duration`](std::time::Duration), for the loop's timers
//! that count the time it was suspended.
//!
//! The store reads no clock: whoever holds it says what the time is --
//! [`Deadlines::take_due`] is handed it --, so that a loop on a test's clock
//! moves its timers by that clock alone.

use std::time::Instant;

/// How many children a node of the heap has.
const ARITY: usize = 4;

/// The handle of an entry of [`Deadlines`], by which it is cancelled in the
/// store that made it. A key of an entry already handed out or cancelled
/// finds nothing, though its place may hold another entry since: an entry
/// is told by its insertion's number, which no other entry of the store
/// takes. A key is its store's alone: handed to another store, it may
/// name an entry of that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeadlineKey {
    place: usize,
    insertion: u64,
}

/// A place an entry is held at: in one slab with its value, which measured
/// faster than the positions alone in a slab of their own (measurement
/// 0524).
#[derive(Debug)]
struct Place<T> {
    /// The number of the insertion that holds it, or held it last.
    insertion: u64,
    /// Where in the heap its entry lies, while it holds one.
    position: usize,
    /// Its value, while an entry holds it.
    value: Option<T>,
}

/// A node of the heap: an entry's order, and its place.
#[derive(Debug, Clone, Copy)]
struct Node<D> {
    deadline: D,
    insertion: u64,
    place: usize,
}

impl<D: Ord + Copy> Node<D> {
    /// Whether it is handed out before `other`: the earlier deadline, and of
    /// two equal ones the earlier insertion.
    fn before(&self, other: &Self) -> bool {
        (self.deadline, self.insertion) < (other.deadline, other.insertion)
    }
}

/// Deadlines, each a moment `D` of one clock -- an [`Instant`] unless the
/// store says another --, each kept with a value of `T` until it is due or
/// cancelled.
#[derive(Debug)]
pub struct Deadlines<T, D = Instant> {
    /// The entries held, as a heap of their order: each node handed out no
    /// later than its children.
    heap: Vec<Node<D>>,
    /// The places, held or vacant.
    places: Vec<Place<T>>,
    /// The places no entry holds, the last vacated taken first.
    vacant: Vec<usize>,
    /// The next insertion's number: 64 bits, which no store counts out.
    insertions: u64,
}

impl<T, D> Default for Deadlines<T, D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, D> Deadlines<T, D> {
    /// A store holding nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            heap: Vec::new(),
            places: Vec::new(),
            vacant: Vec::new(),
            insertions: 0,
        }
    }

    /// How many entries are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// Whether no entry is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }
}

impl<T, D: Ord + Copy> Deadlines<T, D> {
    /// `value` kept until `deadline` -- one already reached is due at the
    /// next [`take_due`](Self::take_due) --; the key it is cancelled by.
    pub fn insert(&mut self, deadline: D, value: T) -> DeadlineKey {
        let insertion = self.insertions;
        self.insertions += 1;
        let position = self.heap.len();
        let held = Place {
            insertion,
            position,
            value: Some(value),
        };
        let place = if let Some(place) = self.vacant.pop() {
            self.places[place] = held;
            place
        } else {
            self.places.push(held);
            self.places.len() - 1
        };
        self.heap.push(Node {
            deadline,
            insertion,
            place,
        });
        self.rise(position);
        DeadlineKey { place, insertion }
    }

    /// The entry of `key` taken out, and its value, where it is still held.
    pub fn cancel(&mut self, key: DeadlineKey) -> Option<T> {
        let held = self
            .places
            .get_mut(key.place)
            .filter(|place| place.insertion == key.insertion)?;
        let value = held.value.take()?;
        let position = held.position;
        self.vacant.push(key.place);
        self.remove(position);
        Some(value)
    }

    /// The entry of `key` moved to `deadline`, its value kept, as though it
    /// were cancelled and inserted anew -- of equal deadlines handed out
    /// after those inserted before -- in one move along the heap's height
    /// rather than two; its new key, by which alone it is found from here
    /// on. `None` where `key` finds no entry: nothing is changed.
    pub fn reschedule(&mut self, key: DeadlineKey, deadline: D) -> Option<DeadlineKey> {
        let insertion = self.insertions;
        let held = self
            .places
            .get_mut(key.place)
            .filter(|place| place.insertion == key.insertion && place.value.is_some())?;
        held.insertion = insertion;
        let position = held.position;
        self.insertions += 1;
        let node = Node {
            deadline,
            insertion,
            place: key.place,
        };
        self.heap[position] = node;
        self.settle(position);
        Some(DeadlineKey {
            place: key.place,
            insertion,
        })
    }

    /// The earliest deadline held.
    #[must_use]
    pub fn next_deadline(&self) -> Option<D> {
        self.heap.first().map(|node| node.deadline)
    }

    /// The earliest entry whose deadline is `now` or earlier, taken out,
    /// with its deadline: called until it answers `None`, it hands out every
    /// entry due by `now` in the order of their deadlines and, of equal
    /// ones, of their insertion.
    pub fn take_due(&mut self, now: D) -> Option<(D, T)> {
        let first = *self.heap.first().filter(|node| node.deadline <= now)?;
        self.remove(0);
        self.vacant.push(first.place);
        let value = self.places[first.place].value.take()?;
        Some((first.deadline, value))
    }

    /// The node at `position` taken out of the heap, the last node put in
    /// its stead -- where it was not the last itself -- and moved to where
    /// it belongs.
    fn remove(&mut self, position: usize) {
        if let Some(last) = self.heap.pop()
            && position < self.heap.len()
        {
            self.set(position, last);
            self.settle(position);
        }
    }

    /// The node at `position`, put there in another's stead, moved to
    /// where it belongs: up where it is handed out before its parent, else
    /// down.
    fn settle(&mut self, position: usize) {
        if position > 0 && self.heap[position].before(&self.heap[(position - 1) / ARITY]) {
            self.rise(position);
        } else {
            self.sink(position);
        }
    }

    /// The node at `position` moved up past every parent it is handed out
    /// before.
    fn rise(&mut self, mut position: usize) {
        let node = self.heap[position];
        while position > 0 {
            let parent = (position - 1) / ARITY;
            if !node.before(&self.heap[parent]) {
                break;
            }
            self.set(position, self.heap[parent]);
            position = parent;
        }
        self.set(position, node);
    }

    /// The node at `position` moved down past every child handed out before
    /// it, the earliest of them first.
    fn sink(&mut self, mut position: usize) {
        let node = self.heap[position];
        let held = self.heap.len();
        loop {
            let first = ARITY * position + 1;
            if first >= held {
                break;
            }
            // The earliest child, by index: a connection's deadline set
            // anew at each request sinks from the root to a leaf, and this
            // is the store's most frequent work (measurement 0568).
            let mut earliest = first;
            for other in first + 1..held.min(first + ARITY) {
                if self.heap[other].before(&self.heap[earliest]) {
                    earliest = other;
                }
            }
            if !self.heap[earliest].before(&node) {
                break;
            }
            self.set(position, self.heap[earliest]);
            position = earliest;
        }
        self.set(position, node);
    }

    /// `node` laid at `position`, and its place told where it lies.
    fn set(&mut self, position: usize, node: Node<D>) {
        self.heap[position] = node;
        self.places[node.place].position = position;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    use proptest::prelude::{
        Strategy, any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{DeadlineKey, Deadlines};

    /// Every entry due by `now`, as `take_due` hands them out.
    fn due<T>(deadlines: &mut Deadlines<T>, now: Instant) -> Vec<(Instant, T)> {
        std::iter::from_fn(|| deadlines.take_due(now)).collect()
    }

    /// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// The earliest deadline first and, of equal ones, the one inserted
    /// first; an entry due at its deadline to the nanosecond and not a
    /// nanosecond before; a cancelled entry never, and its key finding
    /// nothing after, nor once its place holds another entry.
    #[test]
    fn the_earliest_comes_out_first_at_its_deadline_and_a_cancelled_one_never() {
        let mut deadlines = Deadlines::default();
        assert!(deadlines.is_empty());
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        deadlines.insert(later, "later");
        let first = deadlines.insert(now, "first");
        deadlines.insert(now, "second");
        let cancelled = deadlines.insert(now, "cancelled");
        deadlines.insert(now, "third");
        assert_eq!(deadlines.len(), 5);
        assert_eq!(deadlines.next_deadline(), Some(now));
        assert_eq!(deadlines.cancel(cancelled), Some("cancelled"));
        assert_eq!(deadlines.cancel(cancelled), None);
        assert_eq!(
            due(&mut deadlines, now),
            [(now, "first"), (now, "second"), (now, "third")]
        );
        // Handed out, its key finds nothing; its place, taken again by
        // another entry, is not found by it either.
        assert_eq!(deadlines.cancel(first), None);
        let again = deadlines.insert(later, "again");
        assert_eq!(deadlines.cancel(first), None);
        assert_eq!(deadlines.cancel(cancelled), None);
        let a_nanosecond_before = later
            .checked_sub(Duration::from_nanos(1))
            .expect("an instant");
        assert_eq!(due(&mut deadlines, a_nanosecond_before), []);
        assert_eq!(deadlines.next_deadline(), Some(later));
        assert_eq!(
            due(&mut deadlines, later),
            [(later, "later"), (later, "again")]
        );
        assert_eq!(deadlines.cancel(again), None);
        assert_eq!(deadlines.next_deadline(), None);
        assert!(deadlines.is_empty());
        // A key of another store's place beyond this one's finds nothing.
        let foreign = Deadlines::new().insert(now, ());
        let mut empty = Deadlines::<()>::new();
        assert_eq!(empty.cancel(foreign), None);
        assert_eq!(
            format!("{foreign:?}"),
            "DeadlineKey { place: 0, insertion: 0 }"
        );
    }

    /// Verifies: decision 0149 §4 (a timer fires once for its deadline).
    /// Technique: boundary, the last entry and an inner one cancelled.
    /// Oracle: specification.
    ///
    /// An entry cancelled from the heap's middle leaves the rest in order,
    /// whether the entry put in its stead rises or sinks.
    #[test]
    fn an_entry_cancelled_anywhere_leaves_the_rest_in_order() {
        let origin = Instant::now();
        let at = |seconds| origin + Duration::from_secs(seconds);
        let mut deadlines = Deadlines::new();
        // The heap as an array: 1; 10, 2, 30, 40; 11, 12, 13, 14 under 10;
        // 3 under 2.
        let keys: Vec<DeadlineKey> = [1, 10, 2, 30, 40, 11, 12, 13, 14, 3]
            .into_iter()
            .map(|seconds| deadlines.insert(at(seconds), seconds))
            .collect();
        // 11 cancelled: the last, 3, put in its place, rises past 10.
        assert_eq!(deadlines.cancel(keys[5]), Some(11));
        // 1 cancelled: the last, 14, put at the root, sinks under the
        // earliest of its children, 2, which is not the first.
        assert_eq!(deadlines.cancel(keys[0]), Some(1));
        // 13 cancelled: the last node itself.
        assert_eq!(deadlines.cancel(keys[7]), Some(13));
        let handed: Vec<u64> = due(&mut deadlines, at(60))
            .into_iter()
            .map(|(_, seconds)| seconds)
            .collect();
        assert_eq!(handed, [2, 3, 10, 12, 14, 30, 40]);
    }

    /// Verifies: REQ-SERVING-9. Technique: boundary, an entry moved later
    /// from the root, earlier from a leaf, to an equal deadline, and by a
    /// key that finds nothing. Oracle: specification.
    ///
    /// A moved entry keeps its value and is handed out at its new deadline,
    /// after the entries of an equal one inserted before the move; only its
    /// new key finds it, and a key that finds nothing moves nothing.
    #[test]
    fn a_moved_entry_comes_out_at_its_new_deadline_as_one_inserted_anew() {
        let origin = Instant::now();
        let at = |seconds| origin + Duration::from_secs(seconds);
        let mut deadlines = Deadlines::new();
        let first = deadlines.insert(at(1), "first");
        let equal = deadlines.insert(at(5), "equal");
        deadlines.insert(at(7), "seven");
        let last = deadlines.insert(at(9), "last");
        // The root moved past the others but the last: it sinks.
        let later = deadlines.reschedule(first, at(8)).expect("moved");
        assert_eq!(deadlines.next_deadline(), Some(at(5)));
        // A leaf moved before the root: it rises, its value kept.
        let earlier = deadlines.reschedule(last, at(2)).expect("moved");
        assert_eq!(deadlines.next_deadline(), Some(at(2)));
        // To the deadline of one inserted before the move: after it.
        let moved = deadlines.reschedule(earlier, at(5)).expect("moved");
        // The old keys find nothing, the new ones what they name.
        assert_eq!(deadlines.cancel(first), None);
        assert_eq!(deadlines.reschedule(last, at(3)), None);
        assert_eq!(deadlines.len(), 4);
        assert_eq!(
            due(&mut deadlines, at(60)),
            [
                (at(5), "equal"),
                (at(5), "last"),
                (at(7), "seven"),
                (at(8), "first")
            ]
        );
        // Handed out, its key moves nothing.
        assert_eq!(deadlines.reschedule(moved, at(1)), None);
        assert_eq!(deadlines.reschedule(later, at(1)), None);
        assert_eq!(deadlines.reschedule(equal, at(1)), None);
        assert!(deadlines.is_empty());
    }

    /// One step of a run against the oracle.
    #[derive(Debug, Clone)]
    enum Step {
        /// An entry this many nanoseconds from now: before it where
        /// negative.
        Insert(i64),
        /// The entry of this one of the keys handed out so far, if any.
        Cancel(usize),
        /// The entry of this one of the keys handed out so far, if any,
        /// moved to this many nanoseconds from now.
        Reschedule(usize, i64),
        /// The time moved on by this many nanoseconds, and every entry due
        /// taken out.
        Advance(u64),
    }

    /// Distances from now that make deadlines equal, near, far and past, in
    /// nanoseconds.
    fn distance() -> impl Strategy<Value = i64> {
        prop_oneof![
            0_i64..4,
            -1_000_i64..1_000,
            0_i64..5_000_000,
            0_i64..3_600_000_000_000,
        ]
    }

    /// Steps whose distances make deadlines equal, near, far and past.
    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            3 => distance().prop_map(Step::Insert),
            1 => any::<usize>().prop_map(Step::Cancel),
            2 => (any::<usize>(), distance())
                .prop_map(|(which, from_now)| Step::Reschedule(which, from_now)),
            2 => prop_oneof![0_u64..4, 0_u64..5_000_000, 0_u64..3_600_000_000_000]
                .prop_map(Step::Advance),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SERVING-9. Technique: property, sequences of
        /// insertions, cancellations, moves and advances drawn. Oracle:
        /// invariant, a sorted set of every entry neither handed out nor
        /// cancelled, a moved one as though cancelled and inserted anew.
        ///
        /// Each advance hands out exactly the entries the set holds due by
        /// then, in the set's order -- deadline, then insertion -- each
        /// cancel and each move finds exactly those it holds, and the
        /// earliest deadline is the set's first, exactly.
        #[test]
        fn the_store_hands_out_what_a_sorted_set_holds_due(
            steps in prop::collection::vec(step(), 1..160)
        ) {
            // Far enough from the clock's start that a deadline before now
            // is an instant.
            let mut now = Instant::now() + Duration::from_secs(3_600);
            let at = |now: Instant, from_now: i64| {
                let distance = Duration::from_nanos(from_now.unsigned_abs());
                if from_now < 0 {
                    now.checked_sub(distance).expect("an instant")
                } else {
                    now + distance
                }
            };
            let mut deadlines = Deadlines::new();
            // Each entry by its deadline, its insertion's number and its
            // value.
            let mut oracle: BTreeSet<(Instant, u64, usize)> = BTreeSet::new();
            let mut keys: Vec<(DeadlineKey, (Instant, u64, usize))> = Vec::new();
            let mut insertions = 0;
            for step in steps {
                match step {
                    Step::Insert(from_now) => {
                        let entry = (at(now, from_now), insertions, keys.len());
                        insertions += 1;
                        let key = deadlines.insert(entry.0, entry.2);
                        oracle.insert(entry);
                        keys.push((key, entry));
                    }
                    Step::Cancel(which) => {
                        if let Some(&(key, entry)) = keys.get(which % keys.len().max(1)) {
                            let held = oracle.remove(&entry);
                            prop_assert_eq!(deadlines.cancel(key), held.then_some(entry.2));
                        }
                    }
                    Step::Reschedule(which, from_now) => {
                        if let Some(&(key, entry)) = keys.get(which % keys.len().max(1)) {
                            let moved = deadlines.reschedule(key, at(now, from_now));
                            prop_assert_eq!(moved.is_some(), oracle.remove(&entry));
                            if let Some(moved) = moved {
                                let anew = (at(now, from_now), insertions, entry.2);
                                insertions += 1;
                                oracle.insert(anew);
                                keys.push((moved, anew));
                            }
                        }
                    }
                    Step::Advance(by) => {
                        now += Duration::from_nanos(by);
                        let handed = due(&mut deadlines, now);
                        let expected: Vec<(Instant, u64, usize)> = oracle
                            .iter()
                            .take_while(|&&(at, _, _)| at <= now)
                            .copied()
                            .collect();
                        for entry in &expected {
                            oracle.remove(entry);
                        }
                        let expected: Vec<(Instant, usize)> =
                            expected.into_iter().map(|(at, _, value)| (at, value)).collect();
                        prop_assert_eq!(handed, expected);
                    }
                }
                prop_assert_eq!(deadlines.len(), oracle.len());
                prop_assert_eq!(
                    deadlines.next_deadline(),
                    oracle.first().map(|&(at, _, _)| at)
                );
                let placed = deadlines
                    .heap
                    .iter()
                    .enumerate()
                    .all(|(position, node)| deadlines.places[node.place].position == position);
                prop_assert!(placed, "every place knows where its entry lies");
            }
        }
    }
}
