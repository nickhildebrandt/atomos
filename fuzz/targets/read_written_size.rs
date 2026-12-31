// SPDX-License-Identifier: Apache-2.0

//! A size a person writes, read by atomos's one reader of such a size (§7:
//! every parser boundary): the kernel line's `atomos.upper_size=`, which
//! PID 1 reads before anything else runs, and the configuration's, the
//! API's and the command line's once they move onto it (roadmap M22.628).
//! The reading ends in a count of bytes, which reads back the same written
//! in bytes, or in the reason it is none; a bare letter's names both
//! spellings it could mean.
//!
//! Checksums: none.

use atomos_quantity_notation::size;

/// One run: the bytes as a written size.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match size::read(text) {
        Ok(bytes) => assert_eq!(
            size::read(&format!("{bytes}B")),
            Ok(bytes),
            "{text:?} read as {bytes} bytes, which read back otherwise"
        ),
        Err(refused) => {
            if let size::Error::BareLetter {
                count,
                binary,
                decimal,
                ..
            } = &refused
            {
                assert!(
                    refused
                        .to_string()
                        .contains(&format!("{count}{binary} and {count}{decimal}")),
                    "{text:?}: a bare letter's refusal names both spellings"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
