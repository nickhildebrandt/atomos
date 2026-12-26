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
//!
//! ```
//! use atomos_diff::{Labels, matched, unified};
//!
//! assert_eq!(matched(&[1, 2, 3, 4], &[1, 3, 4]), [(0, 0), (2, 1), (3, 2)]);
//! let labels = Labels {
//!     old: "golden",
//!     new: "made",
//! };
//! assert_eq!(
//!     unified("1\n2\n3\n4\n5\n6\n7\n", "1\n2\n3\nfour\n5\n6\n7\n", labels, 1),
//!     "--- golden\n+++ made\n@@ -3,3 +3,3 @@\n 3\n-4\n+four\n 5\n"
//! );
//! ```

#![forbid(unsafe_code)]

mod matched;
mod unified;

pub use matched::matched;
pub use unified::{Labels, unified};
