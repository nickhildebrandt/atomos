// SPDX-License-Identifier: Apache-2.0

//! A key file, read and asked which of its keys may sign (§7: every parser
//! boundary; Q-083). The base image ships the keyring a build trusts, and a
//! base image is something a build fetches: whatever is in that file, reading
//! it and checking a message against it ends in a verdict, never in a panic.

use std::time::{Duration, SystemTime};

use atomos_engine::openpgp::{Keyring, verify};

/// A message the test key signed, to ask the keyring about.
const SIGNED: &[u8] =
    include_bytes!("../../crates/atomos-engine/tests/fixtures/openpgp/test-signed.txt");

/// One run: the key file, then the message checked against it -- which is
/// what makes every binding and self-signature in it be checked -- and again
/// with every primary key anchored by its pin (Q-283), which a pinned key's
/// revocation of itself is checked by.
fn exercise(data: &[u8]) {
    let mut keyring = Keyring::default();
    if keyring.read(data).is_ok() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_226_500);
        let _ = verify(&keyring, SIGNED, now);
        for pin in keyring.pins() {
            keyring.anchor(&pin);
        }
        let _ = verify(&keyring, SIGNED, now);
    }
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
        eprintln!("read_keyring: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
