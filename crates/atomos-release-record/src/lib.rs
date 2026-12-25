// SPDX-License-Identifier: Apache-2.0

//! What a release of atomos publishes of itself beside its artefacts, each
//! in its one form (decision 0115, [the releases](../../../docs/releases.md)):
//!
//! - [`sums`]: `SHA256SUMS`, the list of sums both builders wrote;
//! - [`statement`]: each builder's statement of how it built,
//!   `provenance.<host>.json`, in-toto with SLSA's provenance;
//! - [`checks`]: `CHECKS.txt`, what the release key's signature attests,
//!   written from the two.
//!
//! A leaf, so that the CI's signer (`atomos-ci`), which writes and checks
//! them, and the program that verifies a published release
//! (`atomos-manual-build`), which reads them, read each through one type
//! and never a second reader.

#![forbid(unsafe_code)]

pub mod checks;
pub mod statement;
pub mod sums;
