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
const DEBIAN: &[u8] = include_bytes!("../../crates/atomos-modules/data/debian-archive-keyring.pgp");

/// What Debian signed, detached: trixie-updates' `Release`.
const RELEASE: &[u8] =
    include_bytes!("../../crates/atomos-engine/tests/fixtures/openpgp/trixie-updates.Release");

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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("verify_detached: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
