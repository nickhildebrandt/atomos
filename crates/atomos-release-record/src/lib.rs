// SPDX-License-Identifier: Apache-2.0

//! What a release's one build attests and what its signature covers
//! ([decision 0115](../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-24, D-20261224-0010; roadmap M2.14): the build's
//! list of sums ([`sums`]), its in-toto statement ([`provenance`]),
//! `CHECKS.txt` written from the two ([`checks`]), and the exchange
//! directory through which the lane hands a request to the signer and takes
//! its answer ([`exchange`]).
//!
//! One definition for all that read and write them: the CI's driver,
//! which builds a release and asks for its signature; the release signer,
//! the one program that opens the release key; the transport between the
//! publishing builder and the signer's host; and the reader of a published
//! release (`cargo xtask release verify`, atomos-manual-build). A pure leaf, linking no C
//! library, so that the driver, which links none, and the signer, which
//! links OpenSSL through its signature, share it.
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
pub mod exchange;
pub mod provenance;
pub mod sums;
