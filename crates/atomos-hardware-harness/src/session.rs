// SPDX-License-Identifier: Apache-2.0

//! The person's session as a claim sees it: the compositor's processes,
//! found by the program they run, so that a claim that sleeps the machine
//! can say whether the session it slept is the one that woke (decision
//! 0263) -- atomos's compositor, or GNOME's, whose shell is its compositor,
//! so that the claims that compare the two desktops drive and read either
//! (measurement 0337).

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

/// The environment `machine`'s process `pid` was started with, as the
/// kernel keeps it (`/proc/<pid>/environ`); none where it cannot be read.
#[must_use]
pub fn environment(machine: &Machine, pid: u32) -> Option<Vec<u8>> {
    std::fs::read(machine.path(&format!("/proc/{pid}/environ"))).ok()
}

/// The value of the variable `name` in `environment`, a process's as the
/// kernel keeps it -- its entries `NAME=value`, apart by NUL --: none
/// where it holds none, or one that is no UTF-8. The one reader of a
/// process's variables.
#[must_use]
pub fn variable<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
    environment
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(name.as_bytes())?.strip_prefix(b"="))
        .and_then(|value| std::str::from_utf8(value).ok())
}

#[cfg(test)]
mod tests {
    use super::{COMPOSITOR, GNOME_SHELL, compositors, environment, holds, variable};
    use crate::machine::Machine;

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

    /// Verifies: a process's variable is read from its environment as the
    /// kernel keeps it. Technique: partition (a variable there, one whose
    /// name another's begins with, an empty value, a value that is no
    /// UTF-8, none). Oracle: `proc_pid_environ(5)`.
    #[test]
    fn a_process_s_variable_is_read_from_its_environment() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/31")).expect("laid out");
        std::fs::write(
            machine.path("/proc/31/environ"),
            b"HOMER=x\0HOME=/home/a-person\0EMPTY=\0WRONG=\xff\0",
        )
        .expect("laid out");
        let read = environment(&machine, 31).expect("read");
        assert_eq!(variable(&read, "HOME"), Some("/home/a-person"));
        assert_eq!(variable(&read, "HOMER"), Some("x"));
        assert_eq!(variable(&read, "EMPTY"), Some(""));
        assert_eq!(variable(&read, "WRONG"), None);
        assert_eq!(variable(&read, "HOM"), None);
        assert_eq!(environment(&machine, 32), None);
    }
}
