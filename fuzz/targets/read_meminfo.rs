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
        eprintln!("read_meminfo: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
