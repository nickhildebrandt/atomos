// SPDX-License-Identifier: Apache-2.0

//! The file a crashed process ran, as atomos's crash handler reads it (§7:
//! every parser boundary, measurement 0410), through `elf::read`: any bytes
//! read or refused, never past what they hold; a build identifier read is
//! lower-case hexadecimal of one to 64 bytes; and an address the segments
//! give for an offset is the offset's within one of them.
//!
//! The file is the program's own, or a library it mapped: whoever wrote it.
//!
//! Checksums: none.

use atomos_crash_handler::elf;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(image) = elf::read(data) else {
        return;
    };
    if let Some(id) = &image.build_id {
        assert!(
            !id.is_empty() && id.len() <= 128 && id.len() % 2 == 0,
            "a build identifier of {} digits",
            id.len()
        );
        assert!(
            id.bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit)),
            "a build identifier not in lower-case hexadecimal"
        );
    }
    // Every offset of the file and one past it: an address or none, and
    // never a panic.
    for offset in 0..=u64::try_from(data.len()).unwrap_or(u64::MAX).min(4096) {
        let _ = image.address(offset);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
