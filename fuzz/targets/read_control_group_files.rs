// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SYSCALL-5, REQ-SYSCALL-6, REQ-SYSCALL-7. Technique:
//! fuzz. Oracle: invariant.
//! A control group's `cpu.stat`, `memory.peak`, `memory.stat` and
//! `memory.events` as atomos reads them
//! (`atomos_syscall_process::control_group`): the files of a hierarchy the
//! kernel writes, which a build reads its steps' processor time and memory
//! from, and the CI's runner what a bounded group has left. Whatever the
//! text, each reader answers or refuses, and never ends the program; what
//! it answers is what a file written of it again says.
//!
//! Checksums: none.

use atomos_syscall_process::control_group::{cpu_stat, memory_events, memory_peak, memory_stat};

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
    if let (Ok(kernel), Ok(reclaimable)) = (
        memory_stat::kernel_held(&text),
        memory_stat::reclaimable(&text),
    ) {
        // Read again from the two lines it came from, the slab's taken as
        // any amount apart from the kernel's: the reclaimable read.
        let slab = reclaimable;
        let again = format!(
            "kernel {}\nactive_file 0\ninactive_file 0\nslab_reclaimable {slab}\n",
            kernel.saturating_add(slab)
        );
        if kernel.checked_add(slab).is_some() {
            assert_eq!(
                memory_stat::kernel_held(&again),
                Ok(kernel),
                "read again as written"
            );
        }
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
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
