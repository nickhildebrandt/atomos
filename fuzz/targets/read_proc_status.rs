// SPDX-License-Identifier: Apache-2.0

//! Verifies: M22.24, M22.29, M22.828. Technique: property. Oracle:
//! invariant.
//!
//! A process's `/proc/<pid>/status`, read for the users it runs as and its
//! own memory by the one reader of them, `atomos_peer::status` -- for the
//! System Monitor's rows and the Console's colour (§7: every parser
//! boundary). The file's `Name:` line is whoever runs the process's to
//! choose. Whatever the bytes, the reading ends in four users or a
//! refusal, never in a panic, and four users read are the first line that
//! begins `Uid:`, written again as the kernel writes it, byte for byte; a
//! process's own memory read is whole kibibytes.
//!
//! Checksums: none.

/// One run: the status read, and its users held to the line they came
/// from.
fn exercise(data: &[u8]) {
    if let Ok(Some(private)) = atomos_peer::status::private(data) {
        assert_eq!(private % 1024, 0, "whole kibibytes");
    }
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
