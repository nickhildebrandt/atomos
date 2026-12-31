// SPDX-License-Identifier: Apache-2.0

//! The person's session as a claim sees it: the compositor's processes,
//! found by the program they run, so that a claim that sleeps the machine
//! can say whether the session it slept is the one that woke (decision
//! 0263) -- atomos's compositor, or GNOME's, whose shell is its compositor,
//! so that the claims that compare the two desktops drive and read either
//! (measurement 0337). And what its threads were given of the processors,
//! by the kernel's own count, so that a claim under load can say what the
//! load took from it.

use std::collections::BTreeMap;

use atomos_syscall_process::proc_pid::{self, Scheduled, ThreadFile};

use crate::machine::Machine;

/// The compositor's program, as the desktop's image installs it.
pub const COMPOSITOR: &str = "/usr/lib/atomos/atomos-compositor";

/// GNOME's compositor, its shell, as Debian installs it.
pub const GNOME_SHELL: &str = "/usr/bin/gnome-shell";

/// Every compositor a claim knows, each program with its desktop's name.
pub const COMPOSITORS: [(&str, &str); 2] = [(COMPOSITOR, "atomos"), (GNOME_SHELL, "GNOME")];

/// The processes of `machine` that run a compositor a claim knows, by
/// their ids, ascending. A process that ends while it is looked at is not
/// among them.
#[must_use]
pub fn compositors(machine: &Machine) -> Vec<u32> {
    let mut found: Vec<u32> = COMPOSITORS
        .iter()
        .flat_map(|(program, _)| running(machine, program))
        .collect();
    found.sort_unstable();
    found
}

/// The processes of `machine` that run `program`, by their ids, ascending.
#[must_use]
pub fn running(machine: &Machine, program: &str) -> Vec<u32> {
    let mut found: Vec<u32> = machine
        .names("/proc")
        .iter()
        .filter_map(|name| name.parse::<u32>().ok())
        .filter(|pid| {
            std::fs::read_link(machine.path(&format!("/proc/{pid}/exe")))
                .is_ok_and(|running| running.as_os_str() == program)
        })
        .collect();
    found.sort_unstable();
    found
}

/// Whether a process of `machine` that runs `program` holds the file
/// `path` open, by its descriptors' links.
#[must_use]
pub fn holds(machine: &Machine, program: &str, path: &str) -> bool {
    running(machine, program).into_iter().any(|pid| {
        let descriptors = format!("/proc/{pid}/fd");
        machine.names(&descriptors).into_iter().any(|descriptor| {
            std::fs::read_link(machine.path(&format!("{descriptors}/{descriptor}")))
                .is_ok_and(|target| target.as_os_str() == path)
        })
    })
}

/// Each thread of every process of `machine` that runs `program`, by its
/// id, with its time on a processor and waiting for one as its
/// `schedstat` says them (`proc_pid(5)`); a thread whose line does not
/// read -- it ended as it was read -- is not among them.
#[must_use]
pub fn scheduled(machine: &Machine, program: &str) -> BTreeMap<u32, Scheduled> {
    let root = machine.path("/proc");
    let mut found = BTreeMap::new();
    for pid in running(machine, program) {
        for thread in proc_pid::threads(&root, pid).unwrap_or_default() {
            let times = proc_pid::thread_file(&root, pid, thread, ThreadFile::Schedstat)
                .ok()
                .as_deref()
                .and_then(Scheduled::read);
            if let Some(times) = times {
                found.insert(thread, times);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{COMPOSITOR, GNOME_SHELL, compositors, holds, scheduled};
    use crate::machine::Machine;

    /// Verifies: FL-10, REQ-TEST-907. Technique: partition (a thread that
    /// reads, one whose line is short, one without its file, a process of
    /// another program). Oracle: `proc_pid(5)`'s `schedstat`.
    #[test]
    fn the_compositor_s_threads_say_their_time_on_a_processor_and_waiting_for_one() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for (pid, program) in [("314", COMPOSITOR), ("17", "/usr/bin/bash")] {
            std::fs::create_dir_all(machine.path(&format!("/proc/{pid}/task"))).expect("laid out");
            std::os::unix::fs::symlink(program, machine.path(&format!("/proc/{pid}/exe")))
                .expect("linked");
        }
        for (pid, thread, line) in [
            ("314", "314", Some("5000 700 12\n")),
            ("314", "315", Some("9")),
            ("314", "316", None),
            ("17", "17", Some("1 2 3\n")),
        ] {
            let task = machine.path(&format!("/proc/{pid}/task/{thread}"));
            std::fs::create_dir_all(&task).expect("laid out");
            if let Some(line) = line {
                std::fs::write(task.join("schedstat"), line).expect("written");
            }
        }
        let found = scheduled(&machine, COMPOSITOR);
        assert_eq!(found.keys().copied().collect::<Vec<_>>(), [314]);
        assert_eq!(
            found
                .get(&314)
                .map(|times| (times.ran.as_nanos(), times.waited.as_nanos())),
            Some((5_000, 700))
        );
        assert!(scheduled(&machine, GNOME_SHELL).is_empty());
    }

    #[test]
    fn the_compositor_is_found_by_its_program_and_nothing_else_is() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for (pid, program) in [
            ("2999", COMPOSITOR),
            ("17", "/usr/bin/bash"),
            ("314", COMPOSITOR),
            ("1500", GNOME_SHELL),
        ] {
            std::fs::create_dir_all(machine.path(&format!("/proc/{pid}"))).expect("laid out");
            std::os::unix::fs::symlink(program, machine.path(&format!("/proc/{pid}/exe")))
                .expect("linked");
        }
        // A process whose program cannot be read, and a name no process has.
        std::fs::create_dir_all(machine.path("/proc/40")).expect("laid out");
        std::fs::create_dir_all(machine.path("/proc/self")).expect("laid out");
        assert_eq!(compositors(&machine), [314, 1500, 2999]);
        std::fs::create_dir_all(machine.path("/proc/314/fd")).expect("laid out");
        std::os::unix::fs::symlink("/dev/input/event7", machine.path("/proc/314/fd/12"))
            .expect("linked");
        assert!(holds(&machine, COMPOSITOR, "/dev/input/event7"));
        assert!(!holds(&machine, COMPOSITOR, "/dev/input/event8"));
        assert!(!holds(&machine, "/usr/bin/bash", "/dev/input/event7"));
        assert_eq!(
            compositors(&Machine::under(directory.path().join("none"))),
            Vec::<u32>::new()
        );
    }
}
