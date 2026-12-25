// SPDX-License-Identifier: Apache-2.0

//! A clear-signed message checked against Debian's keyring, as every build
//! that installs packages checks the archive's `InRelease` (§7: every parser
//! boundary; Q-083). Whatever a mirror or somebody between it and the build
//! sends, the check ends in a verdict -- never in a panic, and never in a
//! "good" for a message no key in the keyring signed, which the oracle tests
//! hold it to.
//!
//! Checksums: the first two bytes of the signature's SHA-2 digest over the
//! cleartext, held before the public key's arithmetic.

use std::time::{Duration, SystemTime};

use atomos_engine::openpgp::{Keyring, verify};

/// Debian's keyring, as the base image ships it.
const DEBIAN: &[u8] = include_bytes!("../../crates/atomos-modules/data/debian-archive-keyring.pgp");

/// One run: the message, at a moment Debian's keys hold.
fn exercise(data: &[u8]) {
    let mut keyring = Keyring::default();
    if keyring.read(DEBIAN).is_err() {
        return;
    }
    let _ = verify(
        &keyring,
        data,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_450_000),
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
        eprintln!("verify_signed: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
