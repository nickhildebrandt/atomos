// SPDX-License-Identifier: Apache-2.0

//! The release signer: the owner's command, the one program that opens
//! the release key
//! ([decision 0115](../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-24, 2026-12-28 and 2026-12-30; the owner,
//! 2026-12-23 06:52, 2026-12-27 15:26 and 2026-12-29 11:42,
//! D-20261223-0652-2, D-20261227-1526-9, D-20261229-1147-8; roadmap M2.14).
//!
//! The owner signs each version himself, by this command at his own
//! computer, as his own account: `atomos-release-signer sign <request>
//! <key-file>`. It reads the key from the file he names, his own and open
//! to nobody else ([`key`]); takes the one request he copied from the
//! publishing builder's outbox, checks the one build's statement against
//! the commit and the list itself and the claims its tested run held
//! against the ones a release needs, writes `CHECKS.txt`, and signs the
//! list and `CHECKS.txt` with the composite of Q-410 -- ML-DSA-87 with
//! ECDSA P-384, in process, by `atomos_cryptography::signature` -- each
//! under a namespace of its own ([`namespace`]); and writes the answer
//! beside the request, or says why it did not ([`seam`]). Then it ends:
//! nothing waits for a request, and nothing starts it but him. It signs
//! nothing else: no request carries bytes to be signed as such, and a
//! request says what it asks, one kind the command gives
//! ([`atomos_release_record::exchange::Request`]).
//!
//! Beside it, without the key, the same program checks an answer as the
//! lane on the publishing builder does before the release is laid out for
//! the web space ([`verify`]), and says the key's public half for the
//! repository.

#![forbid(unsafe_code)]

pub mod key;
pub mod seam;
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
