// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SYSCALL-5, REQ-SYSCALL-6, REQ-SYSCALL-7, REQ-SYSCALL-115.
//! Technique: fuzz. Oracle: invariant.
//! A control group's `cpu.stat`, `memory.peak`, `memory.stat`,
//! `memory.events` and pressure files as atomos reads them
//! (`atomos_syscall_process::control_group`): files the kernel writes,
//! which a build reads its steps' processor time and memory from, and the
//! CI's runner what a bounded group has left. Whatever the text, each
//! reader answers or refuses, and never ends the program; what it answers
//! is what a file written of it again says.
//!
//! Checksums: none.

use atomos_syscall_process::control_group::{
    cpu_stat, memory_events, memory_peak, memory_stat, pressure,
};

/// One run: the input as each file.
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
    if let Ok(events) = memory_events::read(&text) {
        let again = format!(
            "low {}\nhigh {}\nmax {}\noom {}\noom_kill {}\noom_group_kill {}\n",
            events.low, events.high, events.max, events.oom, events.oom_kill, events.oom_group_kill
        );
        assert_eq!(
            memory_events::read(&again),
            Ok(events),
            "read again as written"
        );
    }
    if let Ok(bytes) = memory_stat::reclaimable(&text) {
        let again = format!("active_file {bytes}\ninactive_file 0\nslab_reclaimable 0\n");
        assert_eq!(
            memory_stat::reclaimable(&again),
            Ok(bytes),
            "read again as written"
        );
    }
    if let Ok(read) = pressure::read(&text) {
        let some = read.some.as_micros();
        let again = read.full.map_or_else(
            || format!("some total={some}\n"),
            |full| format!("some total={some}\nfull total={}\n", full.as_micros()),
        );
        assert_eq!(pressure::read(&again), Ok(read), "read again as written");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
