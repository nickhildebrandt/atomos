// SPDX-License-Identifier: Apache-2.0

//! The list of compromised passwords as atomos-password-policy reads it
//! (decision 0270; §7: every parser boundary). Any bytes are read as a list
//! or refused, never a panic -- as they are, and sealed by their SHA-256
//! again, so that their shape is judged; a list read is searched for any
//! password without one; a list built from the input's lines holds exactly
//! those of them it can hold; and that list, a byte of it changed where the
//! input says, is refused by its SHA-256, and sealed again read or refused.
//!
//! Checksums: none.

use atomos_password_policy::blocklist::{self, Blocklist};
use atomos_password_policy::normalisation::{length, normalised};
use atomos_password_policy::policy::{FLOOR, LONGEST, STANDARD_MINIMUM};

/// `bytes` with their SHA-256 taken again where they begin as a list: so
/// that a list's shape is judged, which the seal alone would refuse first.
fn sealed(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let seal = blocklist::MAGIC.len()..blocklist::MAGIC.len() + 32;
    if bytes.len() >= seal.end && bytes.starts_with(blocklist::MAGIC) {
        let digest = atomos_cryptography::digest::sha256(&bytes[seal.end..]);
        bytes[seal].copy_from_slice(&digest);
    }
    bytes
}

/// `bytes` as a list, or refused: never a panic.
fn search(bytes: &[u8]) {
    if let Ok(list) = Blocklist::read(bytes) {
        let _ = list.contains("correct horse battery staple");
        // A fingerprint takes a bit at the least.
        assert!(list.len() <= 8 * bytes.len());
    }
}

/// One run: the bytes as a list, as they are and sealed; and their lines
/// as the passwords of one.
fn exercise(data: &[u8]) {
    search(data);
    search(&sealed(data));
    let text = String::from_utf8_lossy(data);
    // The first byte chooses the fewest characters a list holds.
    let shortest =
        FLOOR + u16::from(data.first().copied().unwrap_or(0)) % (STANDARD_MINIMUM - FLOOR + 1);
    let built = blocklist::build(text.lines(), shortest).expect("a shortest a list holds");
    let list = Blocklist::read(&built).expect("a list built reads");
    for line in text.lines() {
        let kept = normalised(line);
        let normal = kept.expose_secret();
        let takeable = (usize::from(shortest)..=LONGEST).contains(&length(normal))
            && !normal.chars().any(char::is_control);
        assert_eq!(list.contains(normal), takeable, "{line:?}");
    }
    // The first four bytes a change after the magic: three of where, one
    // of what it is turned by. The SHA-256 refuses every one.
    if let [high, middle, low, by, ..] = *data
        && by != 0
    {
        let mut changed = built;
        let at = usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low);
        let place = blocklist::MAGIC.len() + at % (changed.len() - blocklist::MAGIC.len());
        changed[place] ^= by;
        assert_eq!(
            Blocklist::read(&changed),
            Err(blocklist::Unreadable::Changed)
        );
        // Sealed again, its shape judges it.
        search(&sealed(&changed));
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_password_blocklist: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
