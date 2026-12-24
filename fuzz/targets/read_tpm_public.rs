// SPDX-License-Identifier: Apache-2.0

//! A TPM's public area, `TPM2B_PUBLIC`, as the hardware test harness reads
//! the machine's endorsement and storage root keys for its privacy check
//! (§7: every parser boundary; decision 0263's capture): read to the key's
//! unique part or refused, never a panic; what reads is shorter than the
//! area, by its size's two bytes at least.
//!
//! Checksums: none.

use atomos_hardware_harness::capture::tpm::command::read;

/// One run: read the input as a public area.
fn exercise(data: &[u8]) {
    let Ok(unique) = read(data) else {
        return;
    };
    assert!(unique.len() + 2 <= data.len());
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
