// SPDX-License-Identifier: Apache-2.0

//! A claim's origin (docs/boot/testd.md, "origin"), read by `Origin`'s one
//! reader as `atomos test` reads it out of the claims file, off a machine's
//! console and from the world's radio line (§7: every parser boundary): a
//! machine's daemon may say anything in its brackets, and the reading ends
//! in an origin or in a refusal, never in a panic.
//!
//! Checksums: none.

use atomos_config::expectations::Origin;

/// One run: what is read is the one way an origin is said -- written back,
/// it is the text again, and read again, itself.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(origin) = text.parse::<Origin>() {
        let said = origin.to_string();
        assert_eq!(said, text, "an origin is read only as it is said");
        assert_eq!(said.parse::<Origin>().as_ref(), Ok(&origin));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
