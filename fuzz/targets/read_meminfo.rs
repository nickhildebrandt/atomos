// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-353, M22.29. Technique: property. Oracle: invariant.
//!
//! The kernel's account of the machine's memory, `/proc/meminfo`, read by
//! its one parser, `atomos_syscall_process::meminfo` -- by the CI's driver
//! before it plans a run, by the System Monitor and by the tests (§7:
//! every parser boundary). Whatever the bytes, the reading ends in an
//! account or a refusal, never in a panic; and a size read is a line of
//! the input, its name, a colon, spaces and the size in kibibytes written
//! as the kernel writes it, with ` kB` after it.
//!
//! Checksums: none.

/// One run: the account read, and its total held to the line it came
/// from.
fn exercise(data: &[u8]) {
    let Ok(meminfo) = atomos_syscall_process::meminfo::read(data) else {
        return;
    };
    let Some(total) = meminfo.total() else {
        return;
    };
    assert_eq!(total % 1024, 0, "whole kibibytes");
    let line = data
        .split(|byte| *byte == b'\n')
        .find(|line| line.starts_with(b"MemTotal:"))
        .expect("a total is read from its line");
    let size = format!("{} kB", total / 1024);
    let spaces = line.len() - "MemTotal:".len() - size.len();
    assert_eq!(
        line,
        format!("MemTotal:{}{size}", " ".repeat(spaces)).as_bytes(),
        "the line the total came from"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
