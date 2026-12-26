// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/range_set/array_range_set.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! The range set in an array: the form for the packet numbers of an
//! acknowledgement, whose ranges are few unless packets are lost or
//! reordered, held inline up to two and on the heap beyond.

use std::ops::Range;

use tinyvec::TinyVec;

/// A set of `u64` values held as sorted, disjoint, merged ranges in an
/// array, two of them inline.
///
/// The inline form spares an acknowledgement's few ranges a heap
/// allocation, which keeps a sent packet's record small, and iterating one
/// contiguous array is quick. It suits the ranges of an acknowledgement,
/// consecutive unless packets are lost or reordered.
#[derive(Debug, Default)]
pub struct ArrayRangeSet(TinyVec<[Range<u64>; ARRAY_RANGE_SET_INLINE_CAPACITY]>);

/// The number of ranges an [`ArrayRangeSet`] holds inline.
///
/// Two keep a sent frame's record below 128 bytes.
const ARRAY_RANGE_SET_INLINE_CAPACITY: usize = 2;

impl ArrayRangeSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// The set's ranges, in ascending order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Range<u64>> + '_ {
        self.0.iter().cloned()
    }

    /// The set's values, in ascending order.
    pub fn elts(&self) -> impl Iterator<Item = u64> + '_ {
        self.iter().flatten()
    }

    /// The number of disjoint ranges the set holds.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Adds the value `x`; whether the set changed. `u64::MAX`, which ends
    /// no half-open range, is never held.
    pub fn insert_one(&mut self, x: u64) -> bool {
        self.insert(x..x.saturating_add(1))
    }

    /// Adds every value of `x`, merging ranges that touch or overlap;
    /// whether the set changed. An empty range changes nothing.
    pub fn insert(&mut self, x: Range<u64>) -> bool {
        let mut result = false;

        if x.is_empty() {
            return false;
        }

        let mut index = 0;
        while index != self.0.len() {
            let range = &mut self.0[index];

            if range.start > x.end {
                // The new range lies wholly before this one and does not
                // touch it: it goes in on its left.
                self.0.insert(index, x);
                return true;
            } else if range.start > x.start {
                // The new range starts before this one and overlaps it:
                // this one grows to the left. A range on its left need not
                // be merged, as the previous turn of the loop would have
                // extended that one instead.
                result = true;
                range.start = x.start;
            }

            // What of the new range lies before this one is handled; what
            // is left starts within or after it.

            if x.end <= range.end {
                // Wholly held.
                return result;
            } else if x.start <= range.end {
                // This range grows to the new range's end, which lies
                // beyond its own.
                range.end = x.end;

                // Merge every following range it now touches or overlaps.
                while index != self.0.len() - 1 {
                    let current = self.0[index].clone();
                    let next = self.0[index + 1].clone();
                    if current.end >= next.start {
                        self.0[index].end = next.end.max(current.end);
                        self.0.remove(index + 1);
                    } else {
                        break;
                    }
                }

                return true;
            }

            index += 1;
        }

        // The new range lies after every other.
        self.0.push(x);
        true
    }

    /// Takes every value of `x` out of the set, splitting a range it lies
    /// within; whether the set changed. An empty range changes nothing.
    pub fn remove(&mut self, x: Range<u64>) -> bool {
        let mut result = false;

        if x.is_empty() {
            return false;
        }

        let mut index = 0;
        while index != self.0.len() && x.start != x.end {
            let range = self.0[index].clone();

            if x.end <= range.start {
                // The removed range lies wholly before this one.
                return result;
            } else if x.start >= range.end {
                // The removed range lies wholly after this one.
                index += 1;
                continue;
            }

            // The removed range overlaps this one.
            result = true;

            let left = range.start..x.start;
            let right = x.end..range.end;
            if left.is_empty() && right.is_empty() {
                self.0.remove(index);
            } else if left.is_empty() {
                self.0[index] = right;
                index += 1;
            } else if right.is_empty() {
                self.0[index] = left;
                index += 1;
            } else {
                self.0[index] = right;
                self.0.insert(index, left);
                index += 2;
            }
        }

        result
    }

    /// Whether the set holds no value.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Takes the lowest range out of the set and returns it, if any.
    pub fn pop_min(&mut self) -> Option<Range<u64>> {
        if self.0.is_empty() {
            None
        } else {
            Some(self.0.remove(0))
        }
    }

    /// The highest value the set holds, if any.
    pub fn max(&self) -> Option<u64> {
        // A range of the set is never empty, so its end is above 0.
        self.iter().next_back().map(|range| range.end - 1)
    }
}
