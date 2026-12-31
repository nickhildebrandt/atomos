// SPDX-License-Identifier: Apache-2.0

//! Verifies: M22.24, M22.29. Technique: property. Oracle: invariant.
//!
//! A process's `/proc/<pid>/status`, read for the users it runs as by the
//! one reader of them, `atomos_peer::status` -- for the System Monitor's
//! rows and the Console's colour (§7: every parser boundary). The file's
//! `Name:` line is whoever runs the process's to choose. Whatever the
//! bytes, the reading ends in four users or a refusal, never in a panic,
//! and four users read are the first line that begins `Uid:`, written
//! again as the kernel writes it, byte for byte; so too the four groups of
//! the first `Gid:` line and the supplementary groups of the first
//! `Groups:` line, which atomos's authority decides a check by.
//!
//! Checksums: none.

/// One run: the status read, and its users held to the line they came
/// from.
fn exercise(data: &[u8]) {
    grouped(data);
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

/// The line of `data` that begins `name`, the first.
fn first<'a>(data: &'a [u8], name: &[u8]) -> &'a [u8] {
    data.split(|byte| *byte == b'\n')
        .find(|line| line.starts_with(name))
        .expect("read from such a line")
}

/// The group lines, each held to what was read from it.
fn grouped(data: &[u8]) {
    if let Ok(gids) = atomos_peer::status::gids(data) {
        let written = format!(
            "Gid:\t{}\t{}\t{}\t{}",
            gids.real, gids.effective, gids.saved, gids.filesystem
        );
        assert_eq!(
            first(data, b"Gid:"),
            written.as_bytes(),
            "the line the groups came from"
        );
    }
    if let Ok(groups) = atomos_peer::status::groups(data) {
        let listed: Vec<String> = groups.iter().map(u32::to_string).collect();
        let written = format!("Groups:\t{} ", listed.join(" "));
        assert_eq!(
            first(data, b"Groups:"),
            written.as_bytes(),
            "the line the groups came from"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
