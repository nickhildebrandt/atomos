// SPDX-License-Identifier: Apache-2.0

//! A detached signature checked over a file against Debian's keyring, as a
//! build checks Rust's release manifest against the Rust project's key (§7:
//! every parser boundary; Q-212). The file is fixed and the signature is
//! what varies: it is the signature that is taken apart. Whatever comes, the
//! check ends in a verdict -- never in a panic, and never in a "good" for a
//! file no key in the keyring signed, which the oracle tests hold it to.
//!
//! Checksums: the first two bytes of the signature's SHA-2 digest over the
//! file, held before the public key's arithmetic.

use std::time::{Duration, SystemTime};

use atomos_engine::openpgp::{Keyring, verify_detached};

/// Debian's keyring, as the base image ships it.
const DEBIAN: &[u8] = include_bytes!("../../../crates/atomos-modules/data/debian-archive-keyring.pgp");

/// What Debian signed, detached: trixie-updates' `Release`.
const RELEASE: &[u8] =
    include_bytes!("../../../crates/atomos-engine/tests/fixtures/openpgp/trixie-updates.Release");

/// One run: the signature, over the file, at a moment Debian's keys hold.
fn exercise(data: &[u8]) {
    let mut keyring = Keyring::default();
    if keyring.read(DEBIAN).is_err() {
        return;
    }
    let _ = verify_detached(
        &keyring,
        RELEASE,
        data,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_404_800),
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
