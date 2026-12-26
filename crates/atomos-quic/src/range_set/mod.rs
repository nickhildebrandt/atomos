// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/range_set/mod.rs), under the MIT licence or
// the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! Sets of `u64` values held as disjoint, merged ranges: the packet numbers
//! an acknowledgement names and the byte offsets of a stream acknowledged
//! or to be sent again. Two forms share one behaviour of insertion: an array
//! for the few ranges an acknowledgement usually has, and a B-tree for the
//! many a stream's gaps can make.

mod array_range_set;
mod btree_range_set;

pub(crate) use array_range_set::ArrayRangeSet;
pub(crate) use btree_range_set::RangeSet;

#[cfg(test)]
mod tests;
