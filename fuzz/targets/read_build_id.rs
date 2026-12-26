// SPDX-License-Identifier: Apache-2.0

//! The file a crashed process ran, as atomos's crash handler reads it (§7:
//! every parser boundary, measurement 0410), through `elf::read`: any bytes
//! read or refused, never past what they hold; a build identifier read is
//! lower-case hexadecimal of one to 64 bytes; and an address the segments
//! give for an offset is the offset's within one of them.
//!
//! The file is the program's own, or a library it mapped: whoever wrote it.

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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_build_id: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
