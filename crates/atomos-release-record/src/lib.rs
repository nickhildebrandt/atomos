// SPDX-License-Identifier: Apache-2.0

//! What a release's one build attests and what its signature covers
//! ([decision 0115](../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-24, 2026-12-28 and 2026-12-30, D-20261224-0010,
//! D-20261227-1526-9, D-20261229-1147-8; roadmap M2.14): the build's list
//! of sums ([`sums`]), its in-toto statement ([`provenance`]), `CHECKS.txt`
//! written from the two ([`checks`]), the claims its tested run answered
//! ([`claims`]), and the request and answer the owner carries between the
//! publishing builder and his own computer, where he signs ([`exchange`]).
//!
//! One definition for all that read and write them: the CI's driver,
//! which builds a release, asks for its signature and lays the signed
//! release out, and the release signer, the owner's command, the one
//! program that opens the release key. Every SHA-256 of it, a list's and
//! the statement's, is atomos's one ([`atomos_cryptography::digest`]),
//! through OpenSSL, which both link already: the driver for every digest
//! it takes (decision 0200 as amended on 2026-12-29), the signer for its
//! signature.
//!
//! A list of sums is read in its one form, and nothing else is one:
//!
//! ```
//! use atomos_release_record::sums::{Malformed, Sums};
//!
//! let digest = "0".repeat(64);
//! let list = format!("{digest}  atomos_1.0_amd64.deb\n");
//! let sums = Sums::read(list.as_bytes()).expect("one list");
//! assert_eq!(sums.entries()[0].name, "atomos_1.0_amd64.deb");
//! assert_eq!(
//!     Sums::read(format!("{digest} *atomos_1.0_amd64.deb\n").as_bytes()),
//!     Err(Malformed::Line { line: 1 })
//! );
//! ```

#![forbid(unsafe_code)]

pub mod checks;
pub mod claims;
pub mod exchange;
pub mod provenance;
pub mod sums;
