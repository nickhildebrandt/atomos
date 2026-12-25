// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SYSCALL-5, REQ-SYSCALL-6. Technique: fuzz. Oracle:
//! invariant.
//! A control group's `cpu.stat` and `memory.peak` as atomos reads them
//! (`atomos_syscall_process::control_group`): the files of a hierarchy the
//! kernel writes, which a build reads its steps' processor time and memory
//! from. Whatever the text, each reader answers or refuses, and never ends
//! the program; what it answers is what a file written of it again says.
//!
//! Checksums: none.

use atomos_syscall_process::control_group::{cpu_stat, memory_peak};

/// One run: the input as both files.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(time) = cpu_stat::read(&text) {
        let again = format!(
            "user_usec {}\nsystem_usec {}\n",
            time.user.as_micros(),
            time.system.as_micros()
        );
        assert_eq!(cpu_stat::read(&again), Ok(time), "read again as written");
    }
    if let Ok(bytes) = memory_peak::read(&text) {
        assert_eq!(memory_peak::read(&format!("{bytes}\n")), Ok(bytes));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
