// SPDX-License-Identifier: Apache-2.0

//! Verifies: M22.24, M22.29. Technique: property. Oracle: invariant.
//!
//! A process's `/proc/<pid>/status`, read for the users it runs as by the
//! one reader of them, `atomos_peer::status` -- for the System Monitor's
//! rows and the Console's colour (§7: every parser boundary). The file's
//! `Name:` line is whoever runs the process's to choose. Whatever the
//! bytes, the reading ends in four users or a refusal, never in a panic,
//! and four users read are the first line that begins `Uid:`, written
//! again as the kernel writes it, byte for byte.

/// One run: the status read, and its users held to the line they came
/// from.
fn exercise(data: &[u8]) {
    let Ok(uids) = atomos_peer::status::read(data) else {
        return;
    };
    let line = data
        .split(|byte| *byte == b'\n')
        .find(|line| line.starts_with(b"Uid:"))
        .expect("users are read from a Uid line");
    let written = format!(
        "Uid:\t{}\t{}\t{}\t{}",
        uids.real, uids.effective, uids.saved, uids.filesystem
    );
    assert_eq!(line, written.as_bytes(), "the line the users came from");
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
        eprintln!("read_proc_status: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
