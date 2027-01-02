// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BOOT-276. Technique: property. Oracle: invariant.
//!
//! The load options the firmware hands atomos's own stub, as
//! `atomos_stub::options::read` reads the profile they name (§7: every
//! parser boundary; whoever wrote the boot entry wrote them): UCS-2 of any
//! length, odd or even, with or without its nought. Whatever they say, the
//! reading ends in a profile or in its refusal, never in a panic; a
//! profile other than the first is named by an `@` and its digits, and the
//! digits are that number.
//!
//! Checksums: none: load options carry none.

use atomos_stub::options;

/// One run: the input read as load options.
fn exercise(data: &[u8]) {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    let text = String::from_utf16_lossy(&units);
    match options::read(data) {
        Ok(0) => {}
        Ok(profile) => {
            let named = text.trim_start_matches(' ');
            assert!(named.starts_with('@'), "{text:?}");
            let digits: String = named[1..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            assert_eq!(
                digits.trim_start_matches('0'),
                profile.to_string(),
                "{text:?}"
            );
        }
        Err(error) => {
            assert!(text.trim_start_matches(' ').starts_with('@'), "{text:?}");
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
