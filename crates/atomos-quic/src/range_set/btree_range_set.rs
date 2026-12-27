// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/range_set/btree_range_set.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! The range set in a B-tree: the form for the byte offsets of a stream,
//! whose gaps a peer may make many of, each found in logarithmic time.

use std::{
    cmp,
    collections::BTreeMap,
    ops::{
        Bound::{Excluded, Included},
        Range,
    },
};

/// A set of `u64` values held as disjoint, merged ranges in a B-tree, each
/// range's start its key and its end its value: quick to insert into and
/// take from, however many ranges it holds.
#[derive(Debug, Clone, Default)]
pub(crate) struct RangeSet(BTreeMap<u64, u64>);

impl RangeSet {
    /// Adds every value of `x`, merging ranges that touch or overlap;
    /// whether the set changed. An empty range changes nothing.
    pub(crate) fn insert(&mut self, mut x: Range<u64>) -> bool {
        if x.is_empty() {
            return false;
        }
        if let Some((start, end)) = self.predecessor(x.start) {
            if end >= x.end {
                // Wholly held.
                return false;
            } else if end >= x.start {
                // The range before overlaps or touches: it is merged.
                self.0.remove(&start);
                x.start = start;
            }
        }
        while let Some((next_start, next_end)) = self.successor(x.start) {
            if next_start > x.end {
                break;
            }
            // A range after overlaps or touches: it is merged.
            self.0.remove(&next_start);
            x.end = cmp::max(next_end, x.end);
        }
        self.0.insert(x.start, x.end);
        true
    }

    /// The range nearest `x` that starts at or before it, if any.
    fn predecessor(&self, x: u64) -> Option<(u64, u64)> {
        self.0
            .range((Included(0), Included(x)))
            .next_back()
            .map(|(&start, &end)| (start, end))
    }

    /// The range nearest `x` that starts after it, if any.
    fn successor(&self, x: u64) -> Option<(u64, u64)> {
        self.0
            .range((Excluded(x), Included(u64::MAX)))
            .next()
            .map(|(&start, &end)| (start, end))
    }

    /// Whether the set holds no value.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The lowest value the set holds, if any.
    pub(crate) fn min(&self) -> Option<u64> {
        self.0.first_key_value().map(|(&start, _)| start)
    }

    /// Takes the lowest range out of the set and returns it, if any.
    pub(crate) fn pop_min(&mut self) -> Option<Range<u64>> {
        self.0.pop_first().map(|(start, end)| start..end)
    }
}
