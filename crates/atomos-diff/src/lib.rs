// SPDX-License-Identifier: Apache-2.0

//! The difference of two sequences, once for the workspace: the pairs of
//! places a longest common subsequence matches ([`matched`]), and two
//! texts' difference written in the unified format ([`unified`]).
//!
//! The merge of a fold aligns three sides' rows by the first; a test that
//! holds an output to its golden file shows the two as `diff -u` shows
//! them. Both take one algorithm, Myers' in its linear-space form, from
//! here (decision 0387).
//!
//! It does no input or output: a leaf.

#![forbid(unsafe_code)]

mod matched;
mod unified;

pub use matched::matched;
pub use unified::{Labels, unified};
