// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Follows `clubcard`: `src/lib.rs`; the description and exports of the query
//! alone.
//!
//! The clubcard's query, as CRLite asks it (decision 0415): whether a
//! certificate is in the set of revoked certificates a filter of Mozilla's
//! encodes.
//!
//! A clubcard is a compact structure for the exact membership problem
//! (Schanck, "Clubcards for the WebPKI", IEEE S&P 2025): given a universe
//! of certificates and its subset of revoked ones, it encodes the function
//! that tells the two apart, as a pair of matrices over the field of two
//! elements -- an approximate filter of a few columns and an exact filter
//! of one, built from ribbon filters -- partitioned into a block per
//! issuer. A key is in the set where its equations are nought against
//! every column of its block (`query`).
//!
//! This crate holds the query alone, adopted file by file from Mozilla's
//! `clubcard` and `clubcard-crlite` under the Mozilla Public License 2.0,
//! which stays on these files: the query asks a filter wherever it lies,
//! through the [`Clubcard`] trait, so that a filter is asked in place, its
//! columns read from the bytes that hold them. The reader of Mozilla's
//! files, which lays a filter out for this query, is `atomos-revocation`'s
//! own, as are the list a machine holds and its verdict: what the
//! Mozilla Public License covers stays in this crate, and what atomos
//! writes stays under its own licence (CONTRIBUTING §11).
//!
//! A reader lays its filter out behind the trait and asks it a key, its
//! columns read where they lie -- in memory, or in a file read by position
//! ([`Place`]) -- a window of words copied out by one read. Here one log
//! and one issuer, whose columns are nought, so that every key of the
//! issuer is in its set but the serial it lists as an exception:
//!
//! ```
//! use std::io;
//!
//! use atomos_clubcard::{Block, Clubcard, Column, Digest, Interval, Key, Status};
//!
//! struct Laid {
//!     column: [u8; 64],
//!     exception: [u8; 1],
//! }
//!
//! impl Clubcard for Laid {
//!     type Exceptions = ();
//!
//!     fn interval(&self, log: &Digest) -> Option<Interval> {
//!         (*log == [1; 32]).then_some(Interval { low: 100, high: 200 })
//!     }
//!
//!     fn block(&self, issuer: &Digest) -> Result<Option<(Block, ())>, io::Error> {
//!         let block = Block {
//!             approximate_width: 64,
//!             approximate_rank: 1,
//!             approximate_offset: 0,
//!             exact_width: 64,
//!             exact_offset: 0,
//!             inverted: false,
//!         };
//!         Ok((*issuer == [2; 32]).then_some((block, ())))
//!     }
//!
//!     fn excepts(&self, (): (), serial: &[u8]) -> Result<bool, io::Error> {
//!         Ok(serial == self.exception)
//!     }
//!
//!     fn approximate(&self, _index: usize) -> Column<'_> {
//!         Column::of(&self.column)
//!     }
//!
//!     fn exact(&self) -> Column<'_> {
//!         Column::of(&self.column)
//!     }
//! }
//!
//! let laid = Laid { column: [0; 64], exception: [7] };
//! let logged = [([1; 32], 150)];
//! let status = |issuer, serial: &[u8], logged: &[(Digest, u64)]| {
//!     laid.status(&Key::new(issuer, [3; 32], serial), logged).unwrap()
//! };
//! assert_eq!(status([2; 32], &[6], &logged), Status::Revoked);
//! assert_eq!(status([2; 32], &[7], &logged), Status::Good);
//! assert_eq!(status([4; 32], &[6], &logged), Status::NotEnrolled);
//! assert_eq!(status([2; 32], &[6], &[([1; 32], 201)]), Status::NotCovered);
//! ```

#![forbid(unsafe_code)]

mod equation;
mod query;

pub use equation::{Column, Place};
pub use query::{Block, Clubcard, Digest, Interval, Key, Status};
