// SPDX-License-Identifier: Apache-2.0

//! The list of compromised passwords as atomos-password-policy reads it
//! (decision 0270; §7: every parser boundary). Any bytes are read as a list
//! or refused, never a panic; a list read is searched for any password
//! without one; a list built from the input's lines holds each of them a
//! policy can take; and that list, its bytes changed where the input says,
//! is read or refused -- its buckets and their order judged, which bytes
//! too short for a list never reach.
//!
//! Checksums: none.

use atomos_password_policy::blocklist::{self, Blocklist};
use atomos_password_policy::normalisation::{length, normalised};
use atomos_password_policy::policy::{FLOOR, LONGEST};

/// One run: the bytes as a list, and their lines as the passwords of one.
fn exercise(data: &[u8]) {
    if let Ok(list) = Blocklist::read(data) {
        let _ = list.contains("correct horse battery staple");
        assert!(list.len() <= data.len() / 4);
    }
    let text = String::from_utf8_lossy(data);
    let built = blocklist::build(text.lines());
    let list = Blocklist::read(&built).expect("a list built reads");
    for line in text.lines() {
        let kept = normalised(line);
        let normal = kept.expose_secret();
        let takeable = (usize::from(FLOOR)..=LONGEST).contains(&length(normal))
            && !normal.chars().any(char::is_control);
        assert!(!takeable || list.contains(normal), "{line:?}");
    }
    // Four bytes a change: three of where, one of what it is turned by.
    let mut changed = built;
    for change in data.as_chunks::<4>().0 {
        let at =
            usize::from(change[0]) << 16 | usize::from(change[1]) << 8 | usize::from(change[2]);
        let place = at % changed.len();
        changed[place] ^= change[3];
    }
    if let Ok(list) = Blocklist::read(&changed) {
        let _ = list.contains("correct horse battery staple");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
