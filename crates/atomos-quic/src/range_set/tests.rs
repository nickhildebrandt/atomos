// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/range_set/ (tests.rs and
// btree_range_set.rs), under the MIT licence or the Apache License 2.0; its
// notice is in this crate's ATTRIBUTION.md. Changed for atomos as decision
// 0382 records: the tests both forms share are functions over a trait
// rather than a macro, every test names what it verifies, and the B-tree
// form's tests of removal and replacement went with what atomos never
// called.

//! The tests of the range sets: both forms held to one behaviour of
//! insertion -- ranges merged where they touch, and every insertion over a
//! small domain held to a set of single values -- and the array form's
//! removal, which splits a range where a value is taken out.

use std::ops::Range;

use super::{ArrayRangeSet, RangeSet};

/// The behaviour both forms of the range set share, so that each test holds
/// both to it.
trait Ranges {
    /// The form's name, for a failure's message.
    fn form(&self) -> &'static str;
    fn insert(&mut self, range: Range<u64>) -> bool;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool;
    /// Every value held, in ascending order.
    fn values(&self) -> Vec<u64>;
    fn min(&self) -> Option<u64>;
    fn max(&self) -> Option<u64>;
    fn pop_min(&mut self) -> Option<Range<u64>>;
}

/// The ranges of a B-tree set, read by taking each out of a copy: the form
/// answers no more of itself than the transport asks.
fn ranges_of(set: &RangeSet) -> Vec<Range<u64>> {
    let mut copy = set.clone();
    std::iter::from_fn(|| copy.pop_min()).collect()
}

impl Ranges for RangeSet {
    fn form(&self) -> &'static str {
        "the B-tree form"
    }
    fn insert(&mut self, range: Range<u64>) -> bool {
        RangeSet::insert(self, range)
    }
    fn len(&self) -> usize {
        ranges_of(self).len()
    }
    fn is_empty(&self) -> bool {
        RangeSet::is_empty(self)
    }
    fn values(&self) -> Vec<u64> {
        ranges_of(self).into_iter().flatten().collect()
    }
    fn min(&self) -> Option<u64> {
        RangeSet::min(self)
    }
    fn max(&self) -> Option<u64> {
        ranges_of(self).last().map(|range| range.end - 1)
    }
    fn pop_min(&mut self) -> Option<Range<u64>> {
        RangeSet::pop_min(self)
    }
}

impl Ranges for ArrayRangeSet {
    fn form(&self) -> &'static str {
        "the array form"
    }
    fn insert(&mut self, range: Range<u64>) -> bool {
        ArrayRangeSet::insert(self, range)
    }
    fn len(&self) -> usize {
        ArrayRangeSet::len(self)
    }
    fn is_empty(&self) -> bool {
        ArrayRangeSet::is_empty(self)
    }
    fn values(&self) -> Vec<u64> {
        self.elts().collect()
    }
    fn min(&self) -> Option<u64> {
        self.iter().next().map(|range| range.start)
    }
    fn max(&self) -> Option<u64> {
        ArrayRangeSet::max(self)
    }
    fn pop_min(&mut self) -> Option<Range<u64>> {
        ArrayRangeSet::pop_min(self)
    }
}

/// An empty set of each form.
fn both_forms() -> [Box<dyn Ranges>; 2] {
    [
        Box::new(RangeSet::default()),
        Box::new(ArrayRangeSet::new()),
    ]
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// Two ranges that touch are held as one; in the array form, taking a value
/// out of its middle splits it in two.
#[test]
fn adjacent_ranges_merge_on_insert_and_split_on_removal() {
    for mut set in both_forms() {
        let form = set.form();
        assert!(set.insert(0..2), "{form}");
        assert!(set.insert(2..4), "{form}");
        assert!(!set.insert(1..3), "{form}");
        assert_eq!(set.len(), 1, "{form}");
        assert_eq!(set.values(), [0, 1, 2, 3], "{form}");
    }
    let mut set = ArrayRangeSet::new();
    set.insert(0..4);
    assert!(set.remove(2..3));
    assert_eq!(set.len(), 2);
    assert_eq!(Ranges::values(&set), [0, 1, 3]);
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
///
/// A range that fills the gap between two ranges exactly merges all three.
#[test]
fn a_range_exactly_filling_a_gap_merges_both_neighbours() {
    for mut set in both_forms() {
        let form = set.form();
        assert!(set.insert(0..2), "{form}");
        assert!(set.insert(4..6), "{form}");
        assert_eq!(set.len(), 2, "{form}");
        assert!(set.insert(2..4), "{form}");
        assert_eq!(set.len(), 1, "{form}");
        assert_eq!(set.values(), [0, 1, 2, 3, 4, 5], "{form}");
    }
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
///
/// A range that touches only the range below it merges with that one alone.
#[test]
fn a_range_touching_only_the_lower_neighbour_merges_with_it() {
    for mut set in both_forms() {
        let form = set.form();
        assert!(set.insert(0..2), "{form}");
        assert!(set.insert(4..6), "{form}");
        assert_eq!(set.len(), 2, "{form}");
        assert!(set.insert(2..3), "{form}");
        assert_eq!(set.len(), 2, "{form}");
        assert_eq!(set.values(), [0, 1, 2, 4, 5], "{form}");
    }
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
///
/// A range that touches only the range above it merges with that one alone.
#[test]
fn a_range_touching_only_the_upper_neighbour_merges_with_it() {
    for mut set in both_forms() {
        let form = set.form();
        assert!(set.insert(0..2), "{form}");
        assert!(set.insert(4..6), "{form}");
        assert_eq!(set.len(), 2, "{form}");
        assert!(set.insert(3..4), "{form}");
        assert_eq!(set.len(), 2, "{form}");
        assert_eq!(set.values(), [0, 1, 3, 4, 5], "{form}");
    }
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// A range overlapping the ranges on both sides merges them into one.
#[test]
fn a_range_overlapping_both_neighbours_merges_them_into_one() {
    for mut set in both_forms() {
        let form = set.form();
        assert!(set.insert(0..2), "{form}");
        assert!(set.insert(4..6), "{form}");
        assert_eq!(set.len(), 2, "{form}");
        assert!(set.insert(1..5), "{form}");
        assert_eq!(set.len(), 1, "{form}");
        assert_eq!(set.values(), [0, 1, 2, 3, 4, 5], "{form}");
    }
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// Removing a range that spans the gap between two ranges trims both.
#[test]
fn removing_a_range_spanning_two_ranges_trims_both() {
    let mut set = ArrayRangeSet::new();
    assert!(set.insert(0..2));
    assert!(set.insert(4..6));
    assert!(set.remove(1..5));
    assert_eq!(set.len(), 2);
    assert_eq!(Ranges::values(&set), [0, 5]);
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// A range covering several ranges replaces them with one.
#[test]
fn a_range_covering_several_ranges_replaces_them_with_one() {
    for mut set in both_forms() {
        let form = set.form();
        assert!(set.insert(0..1), "{form}");
        assert!(set.insert(2..3), "{form}");
        assert!(set.insert(4..5), "{form}");
        assert!(set.insert(0..5), "{form}");
        assert_eq!(set.len(), 1, "{form}");
    }
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// Removing a range that covers every range leaves the set empty.
#[test]
fn removing_a_range_covering_every_range_empties_the_set() {
    let mut set = ArrayRangeSet::new();
    assert!(set.insert(0..1));
    assert!(set.insert(2..3));
    assert!(set.insert(4..5));
    assert!(set.remove(0..5));
    assert!(set.is_empty());
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
///
/// Inserting values the set holds already, whole or in part of one range,
/// reports no change.
#[test]
fn inserting_already_covered_values_reports_no_change() {
    for mut set in both_forms() {
        let form = set.form();
        assert!(set.insert(0..2), "{form}");
        assert!(!set.insert(0..2), "{form}");
        assert!(set.insert(2..4), "{form}");
        assert!(!set.insert(2..4), "{form}");
        assert!(!set.insert(0..4), "{form}");
        assert!(!set.insert(1..2), "{form}");
        assert!(!set.insert(1..3), "{form}");
        assert!(!set.insert(1..4), "{form}");
        assert_eq!(set.len(), 1, "{form}");
    }
}

/// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
///
/// An empty range changes nothing, wherever it lies.
#[test]
fn empty_ranges_are_not_inserted() {
    for mut set in both_forms() {
        let form = set.form();
        for empty in [2..2, 4..4, 0..0] {
            assert!(!set.insert(empty), "{form}");
            assert_eq!(set.len(), 0, "{form}");
        }
    }
}

/// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
#[test]
fn the_set_reports_its_smallest_and_largest_value() {
    for mut set in both_forms() {
        let form = set.form();
        set.insert(1..3);
        set.insert(4..5);
        set.insert(6..10);
        assert_eq!(set.min(), Some(1), "{form}");
        assert_eq!(set.max(), Some(9), "{form}");
    }
}

/// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
///
/// Taking the lowest range out returns the ranges in ascending order, one at
/// a time, and nothing once the set is empty.
#[test]
fn the_lowest_range_is_taken_out_first_until_the_set_is_empty() {
    for mut set in both_forms() {
        let form = set.form();
        set.insert(5..7);
        set.insert(1..3);
        assert_eq!(set.pop_min(), Some(1..3), "{form}");
        assert_eq!(set.values(), [5, 6], "{form}");
        assert_eq!(set.pop_min(), Some(5..7), "{form}");
        assert!(set.is_empty(), "{form}");
        assert_eq!(set.pop_min(), None, "{form}");
    }
}

/// The highest value, plus one, of the domain the comparisons with a
/// [`Bitmap`] run over.
const DOMAIN_END: u64 = 50;

/// Verifies: REQ-QUIC-2. Technique: exhaustive. Oracle: reference.
///
/// Every insertion over the domain, into a set of ranges with gaps of
/// every width, leaves the set holding what a set of single values holds.
#[test]
fn every_insertion_matches_a_reference_bitmap_set() {
    for start in 0..=DOMAIN_END {
        for end in 0..=DOMAIN_END {
            for (mut set, mut reference) in initial_sets() {
                assert_eq!(
                    set.insert(start..end),
                    reference.insert(start..end),
                    "{}: insert({start}..{end})",
                    set.form()
                );
                assert_holds_as(&*set, &reference);
            }
        }
    }
}

/// Verifies: REQ-QUIC-2. Technique: exhaustive. Oracle: reference.
///
/// Every removal over the domain, from a set of ranges in the array form
/// with gaps of every width, leaves the set holding what a set of single
/// values holds.
#[test]
fn every_removal_matches_a_reference_bitmap_set() {
    for start in 0..=DOMAIN_END {
        for end in 0..=DOMAIN_END {
            let mut set = ArrayRangeSet::new();
            let mut reference = filled(&mut set);
            assert_eq!(
                set.remove(start..end),
                reference.remove(start..end),
                "remove({start}..{end})"
            );
            assert_holds_as(&set, &reference);
        }
    }
}

/// A set of each form and its reference, both holding the same ranges with
/// gaps between them of widths 0 to 4.
fn initial_sets() -> [(Box<dyn Ranges>, Bitmap); 2] {
    both_forms().map(|mut set| {
        let reference = filled(&mut *set);
        (set, reference)
    })
}

/// Fills the empty `set` with ranges with gaps between them of widths 0 to
/// 4; answers the reference that holds the same.
fn filled(set: &mut dyn Ranges) -> Bitmap {
    let mut reference = Bitmap::new(DOMAIN_END);
    assert_holds_as(set, &reference);
    for range in [
        2..6,
        10..14,
        14..14,
        18..19,
        20..21,
        22..24,
        26..30,
        34..38,
        42..44,
    ] {
        assert_eq!(
            set.insert(range.clone()),
            reference.insert(range),
            "{}",
            set.form()
        );
    }
    assert_holds_as(set, &reference);
    reference
}

/// Asserts that `set` holds what `reference` holds, as values and as runs.
fn assert_holds_as(set: &dyn Ranges, reference: &Bitmap) {
    assert_eq!(set.len(), reference.runs(), "{}", set.form());
    assert_eq!(set.is_empty(), reference.runs() == 0, "{}", set.form());
    assert_eq!(set.values(), reference.values(), "{}", set.form());
}

/// The reference: a set of the values below a bound, one flag each.
struct Bitmap {
    held: Vec<bool>,
}

impl Bitmap {
    fn new(end: u64) -> Self {
        Self {
            held: vec![false; slot(end)],
        }
    }

    /// The number of runs of held values: the ranges a range set holds.
    fn runs(&self) -> usize {
        let mut last = false;
        let mut count = 0;
        for &held in &self.held {
            if !last && held {
                count += 1;
            }
            last = held;
        }
        count
    }

    fn insert(&mut self, range: Range<u64>) -> bool {
        self.set(range, true)
    }

    fn remove(&mut self, range: Range<u64>) -> bool {
        self.set(range, false)
    }

    /// Sets every value of `range` to `held`; whether any changed.
    fn set(&mut self, range: Range<u64>, held: bool) -> bool {
        let mut changed = false;
        for value in range {
            let flag = &mut self.held[slot(value)];
            if *flag != held {
                changed = true;
                *flag = held;
            }
        }
        changed
    }

    fn values(&self) -> Vec<u64> {
        (0..)
            .zip(&self.held)
            .filter_map(|(value, &held)| held.then_some(value))
            .collect()
    }
}

/// The index of a value of the comparisons' small domain.
fn slot(value: u64) -> usize {
    usize::try_from(value).expect("a value of the comparisons' domain fits a usize")
}
