// SPDX-License-Identifier: Apache-2.0

//! The settings file: written by the installer on the target machine, read at
//! every boot and by the tools that check it (§7: every parser boundary).
//!
//! Checksums: none.

/// One run: read the file.
fn exercise(data: &[u8]) {
    if let Ok(written) = std::str::from_utf8(data) {
        let _ = atomos_settings::Settings::read(written);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
