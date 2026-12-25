// SPDX-License-Identifier: Apache-2.0

//! A process's `smaps_rollup` as the hardware test harness's `idle-memory`
//! claim reads it (§7: every parser boundary; measurement 0389): its
//! proportional set size and the parts of it, and its anonymous memory in
//! transparent huge pages, each in kB; none where it says no `Pss`.
//!
//! What reads is written again in the kernel's form and reads back as
//! itself.

use atomos_hardware_harness::claims::memory::read;

/// One run: read the input as a process's `smaps_rollup`.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(Some(rollup)) = read(text) else {
        return;
    };
    let written = format!(
        "Pss: {} kB\nPss_Anon: {} kB\nPss_File: {} kB\nPss_Shmem: {} kB\nAnonHugePages: {} kB\n",
        rollup.proportional, rollup.anonymous, rollup.file, rollup.shared, rollup.huge
    );
    assert_eq!(read(&written), Ok(Some(rollup)));
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_smaps_rollup: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
