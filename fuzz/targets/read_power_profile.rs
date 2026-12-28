// SPDX-License-Identifier: Apache-2.0

//! The file the power service keeps the profile a person chose last in, as
//! `atomos-power` reads it at its start (§7: every parser boundary;
//! decision 0202): a profile's word and one line break, nothing else.
//!
//! What reads is the profile's text byte for byte, as the service writes
//! it, and reads back as itself.
//!
//! Checksums: none.

use atomos_power::profile;

/// One run: the input read as the file's text.
fn exercise(data: &[u8]) {
    let Ok(profile) = profile::read(data) else {
        return;
    };
    let written = profile.remembered();
    assert_eq!(written.as_bytes(), data);
    assert_eq!(profile::read(written.as_bytes()), Ok(profile));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
