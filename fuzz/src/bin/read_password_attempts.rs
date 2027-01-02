// SPDX-License-Identifier: Apache-2.0

//! The login daemon's file of failed attempts as atomos-password-policy's
//! throttle reads it (decision 0270; §7: every parser boundary). Any text
//! is read as each account's run, and the ledger of tries at the TPM where
//! it holds one, or refused whole, never a panic; what is read is written
//! and read back the same; and the wait of any run is within an hour.
//!
//! Checksums: none.

use atomos_password_policy::throttle::{self, LONGEST_WAIT};

/// One run: the bytes as the file's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(kept) = throttle::read(text) {
        let written = throttle::written(&kept);
        assert_eq!(throttle::read(&written).as_ref(), Some(&kept));
        for (_, run) in &kept.runs {
            assert!(throttle::wait(run.failures) <= LONGEST_WAIT);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
