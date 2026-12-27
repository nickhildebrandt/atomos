// SPDX-License-Identifier: Apache-2.0

//! What a machine under test says to `cargo xtask hardware` (decision
//! 0263), as the CI's driver reads it: the harness's output, whose last line
//! that is not blank is a claim's record or refused, and the machine's boot
//! and command line, a boot of the kernel's UUID form with the image's root
//! hash where it has one, or refused. Whatever the input, a record read
//! writes back as JSON that reads as itself, and an identity's boot is a
//! UUID of the input.
//!
//! Checksums: none.

use atomos_ci::hardware::{record, remote};

/// One run: the input read as both.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(read) = record::read(&text) {
        let written = atomos_json::to_string(&read).expect("a record writes");
        assert_eq!(
            record::read(&written).ok().as_ref(),
            Some(&read),
            "a record written reads back as itself"
        );
    }
    if let Ok(identity) = remote::read(&text) {
        assert_eq!(identity.boot.len(), 36, "a boot is a UUID");
        assert!(text.contains(&identity.boot), "a boot is the input's");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
