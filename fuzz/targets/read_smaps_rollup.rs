// SPDX-License-Identifier: Apache-2.0

//! A process's `smaps_rollup` as the hardware test harness's `idle-memory`
//! claim reads it (§7: every parser boundary; measurement 0389): its
//! proportional set size and the parts of it, and its anonymous memory in
//! transparent huge pages, each in kB; none where it says no `Pss`.
//!
//! What reads is written again in the kernel's form and reads back as
//! itself.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
