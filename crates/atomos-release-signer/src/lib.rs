// SPDX-License-Identifier: Apache-2.0

//! The release signer: the one program that opens the release key
//! ([decision 0115](../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-24 and 2026-12-26; the owner, 2026-12-23 02:29
//! and 06:52, D-20261223-0229, D-20261223-0652-2; roadmap M2.14).
//!
//! It runs on the signer's host, a host that builds nothing and that no
//! agent's account reaches, as a unit of its own
//! (`ci/jobs/atomos-release-sign.service`): a dynamic user, no network, no
//! capability, the key loaded for it alone by `LoadCredential=` ([`key`]).
//! It takes one request from its exchange directory, checks the one
//! build's statement against the commit and the list itself, writes
//! `CHECKS.txt`, and signs the list and `CHECKS.txt` with the composite
//! of Q-410 -- ML-DSA-87 with ECDSA P-384, in process, by
//! `atomos_cryptography::signature` -- each under a namespace of its own
//! ([`namespace`]), or writes why it did not ([`seam`]). It signs nothing
//! else: no request carries bytes to be signed as such, and a request says
//! what it asks, one kind the signer gives
//! ([`atomos_release_record::exchange::Request`]). It does not start at all
//! until the tier verdict's key is configured beside the release key
//! ([`verdict`]).
//!
//! Beside it, without the key, the same program checks an answer as the
//! lane on the publishing builder does before anything is published
//! ([`verify`]), and says the key's public half for the repository.

#![forbid(unsafe_code)]

pub mod key;
pub mod seam;
pub mod verdict;
pub mod verify;

use atomos_cryptography::signature::Namespace;
use atomos_release_record::sums::SUMS;

/// The namespace a file of a release is signed under: the list of sums
/// under [`Namespace::ReleaseSums`], `CHECKS.txt` under
/// [`Namespace::ReleaseChecks`], so that a signature of one is no
/// signature of the other.
#[must_use]
pub fn namespace(name: &str) -> Namespace {
    if name == SUMS {
        Namespace::ReleaseSums
    } else {
        Namespace::ReleaseChecks
    }
}
