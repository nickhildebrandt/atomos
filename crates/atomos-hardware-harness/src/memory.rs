// SPDX-License-Identifier: Apache-2.0

//! What a control group's processes hold and spend, read from the kernel's
//! own files (roadmap M0.142, measurement 0396): the proportional set size
//! of each process ([`rollup`]: `/proc/<pid>/smaps_rollup`'s `Pss`, which
//! shares each page among the processes that map it, so that what an app
//! holds alone is what it would free), the processes of a group and of the
//! groups under it (the unified hierarchy's `cgroup.procs`), the processor
//! time a group spent ([`stat`]: `cpu.stat`'s `usage_usec`, which counts
//! every process the group held), the group a process is in (its
//! `/proc/<pid>/cgroup`, read by `atomos_peer::unit::group`, the one reader
//! of that file) and the time the machine's tasks stalled on memory
//! ([`pressure`]: `/proc/pressure/memory`'s `some ... total=`, the kernel's
//! pressure stall information -- reclaim and refaults, which take pages
//! from the processes a measurement reads).
//!
//! Each reader is a pure `read` of a file's text (§5d rule 17), so that its
//! fuzz target and its tests hand it any; the readings of a machine go
//! through [`Machine`], under a root a test lays out.

use crate::machine::Machine;

/// Where the unified hierarchy of control groups is mounted.
pub const CGROUP: &str = "/sys/fs/cgroup";

atomos_error::error! {
    /// Why a file of the kernel's does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It holds no line of what is read, or the line's number does not
        /// read.
        #[error("{file} holds no {line} with its number")]
        Malformed {
            /// The file, as the kernel names it.
            file: &'static str,
            /// The line read.
            line: &'static str,
        },
    }
}

/// The number on the line of `text` that begins with `key`, its first word
/// after the key.
fn keyed(text: &str, key: &'static str, file: &'static str) -> Result<u64, Error> {
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .ok_or(Error::Malformed { file, line: key })
}

/// A process's `smaps_rollup`.
pub mod rollup {
    use super::{Error, keyed};

    /// The proportional set size the file says, in KiB: its `Pss:` line's
    /// number.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where it has no such line.
    pub fn read(text: &str) -> Result<u64, Error> {
        keyed(text, "Pss:", "smaps_rollup")
    }
}

/// A control group's `cpu.stat`.
pub mod stat {
    use super::{Error, keyed};

    /// The processor time the file says its group spent, in microseconds:
    /// its `usage_usec` line's number.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where it has no such line.
    pub fn read(text: &str) -> Result<u64, Error> {
        keyed(text, "usage_usec", "cpu.stat")
    }
}

/// The memory's pressure stall information, `/proc/pressure/memory`.
pub mod pressure {
    use super::Error;

    /// The file.
    pub const FILE: &str = "/proc/pressure/memory";

    /// The time the machine's tasks stalled on memory, in microseconds:
    /// the `total=` of the file's `some` line, which counts any task's
    /// stall (`Documentation/accounting/psi.rst`).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where it has no such line or total.
    pub fn read(text: &str) -> Result<u64, Error> {
        text.lines()
            .find_map(|line| line.strip_prefix("some "))
            .and_then(|line| {
                line.split_whitespace()
                    .find_map(|field| field.strip_prefix("total="))?
                    .parse()
                    .ok()
            })
            .ok_or(Error::Malformed {
                file: FILE,
                line: "some",
            })
    }
}

/// The processes of `machine` in the group `group` and in every group
/// under it, ascending, each once. A group that goes while it is read
/// holds none.
#[must_use]
pub fn processes(machine: &Machine, group: &str) -> Vec<u32> {
    let mut found = Vec::new();
    let mut groups = vec![format!("{CGROUP}{}", group.trim_end_matches('/'))];
    while let Some(directory) = groups.pop() {
        if let Ok(text) = machine.text(&format!("{directory}/cgroup.procs")) {
            found.extend(
                text.lines()
                    .filter_map(|line| line.trim().parse::<u32>().ok()),
            );
        }
        groups.extend(
            machine
                .names(&directory)
                .into_iter()
                .filter(|name| machine.path(&format!("{directory}/{name}")).is_dir())
                .map(|name| format!("{directory}/{name}")),
        );
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// The proportional set size of `machine`'s process `pid`, in KiB; none
/// where it ended or its file does not read.
#[must_use]
pub fn pss_of(machine: &Machine, pid: u32) -> Option<u64> {
    machine
        .text(&format!("/proc/{pid}/smaps_rollup"))
        .ok()
        .and_then(|text| rollup::read(&text).ok())
}

/// The processor time `machine`'s group `group` spent, in microseconds;
/// none where it is not there.
#[must_use]
pub fn spent(machine: &Machine, group: &str) -> Option<u64> {
    machine
        .text(&format!("{CGROUP}{}/cpu.stat", group.trim_end_matches('/')))
        .ok()
        .and_then(|text| stat::read(&text).ok())
}

/// The group `machine`'s process `pid` is in, its path; none where it
/// ended or its file names none.
#[must_use]
pub fn group_of(machine: &Machine, pid: u32) -> Option<String> {
    let text = machine.text(&format!("/proc/{pid}/cgroup")).ok()?;
    atomos_peer::unit::group(&text)
        .ok()
        .map(|group| group.path().to_owned())
}

/// The time `machine`'s tasks stalled on memory, in microseconds; none
/// where the kernel keeps no pressure stall information.
#[must_use]
pub fn stalled_on(machine: &Machine) -> Option<u64> {
    machine
        .text(pressure::FILE)
        .ok()
        .and_then(|text| pressure::read(&text).ok())
}

/// The time the tasks of `machine`'s group `group` stalled on memory, in
/// microseconds: its `memory.pressure`, which reads as the machine's file
/// does (cgroup-v2.rst); none where the group is not there.
#[must_use]
pub fn group_stalled_on(machine: &Machine, group: &str) -> Option<u64> {
    machine
        .text(&format!(
            "{CGROUP}{}/memory.pressure",
            group.trim_end_matches('/')
        ))
        .ok()
        .and_then(|text| pressure::read(&text).ok())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        CGROUP, Error, group_of, group_stalled_on, pressure, processes, pss_of, rollup, spent,
        stalled_on, stat,
    };
    use crate::machine::Machine;

    /// A process's `smaps_rollup` as Linux 6.12 writes it, abridged.
    const ROLLUP: &str = "55a1c8a3e000-7ffd5b7fe000 ---p 00000000 00:00 0                      \
                          [rollup]\nRss:              148212 kB\nPss:               \
                          97131 kB\nPss_Dirty:          40512 kB\nPss_Anon:   38110 kB\n";

    /// Verifies: the readers take the kernel's own lines and refuse a file
    /// without them. Technique: partition (each file's line, a line
    /// missing, a line of another key that begins alike, a number that
    /// does not read). Oracle: specification -- proc(5) for `smaps_rollup`,
    /// cgroup-v2.rst for `cpu.stat`, psi.rst for the pressure file.
    #[test]
    fn each_reader_takes_its_kernel_line_and_refuses_a_file_without_it() {
        assert_eq!(rollup::read(ROLLUP), Ok(97_131));
        assert_eq!(
            rollup::read("Rss: 12 kB\nPss_Anon: 3 kB\n"),
            Err(Error::Malformed {
                file: "smaps_rollup",
                line: "Pss:"
            })
        );
        assert_eq!(
            stat::read("usage_usec 812345\nuser_usec 700000\nsystem_usec 112345\n"),
            Ok(812_345)
        );
        assert_eq!(
            stat::read("user_usec 7\n").map_err(|error| error.to_string()),
            Err("cpu.stat holds no usage_usec with its number".to_owned())
        );
        assert_eq!(
            pressure::read(
                "some avg10=0.00 avg60=0.00 avg300=0.00 total=8812\n\
                 full avg10=0.00 avg60=0.00 avg300=0.00 total=301\n"
            ),
            Ok(8_812)
        );
        for refused in ["full avg10=0.00 total=301\n", "some avg10=0.00 total=x\n"] {
            assert_eq!(
                pressure::read(refused).map_err(|error| error.to_string()),
                Err("/proc/pressure/memory holds no some with its number".to_owned()),
                "{refused}"
            );
        }
    }

    fn lay(machine: &Machine, path: &str, text: &str) {
        let path = machine.path(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
        std::fs::write(path, text).expect("written");
    }

    /// Verifies: a group's processes are its own and its subgroups', each
    /// once, and a machine's files are read by the readers. Technique:
    /// partition (a group, its subgroup, a sibling, a group not there, a
    /// process ended, a process outside the unified hierarchy). Oracle:
    /// specification -- cgroup-v2.rst's `cgroup.procs`, which lists a
    /// group's own members alone.
    #[test]
    fn a_group_s_processes_are_its_own_and_its_subgroups() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let unit = format!("{CGROUP}/app.slice/app-x.service");
        lay(&machine, &format!("{unit}/cgroup.procs"), "41\n7\n");
        lay(&machine, &format!("{unit}/helper/cgroup.procs"), "99\n7\n");
        lay(
            &machine,
            &format!("{CGROUP}/app.slice/app-y.service/cgroup.procs"),
            "5\n",
        );
        lay(&machine, &format!("{unit}/cpu.stat"), "usage_usec 250\n");
        lay(&machine, "/proc/41/smaps_rollup", ROLLUP);
        lay(&machine, "/proc/41/cgroup", "0::/app.slice/app-x.service\n");
        lay(&machine, "/proc/43/cgroup", "1:name=systemd:/\n");
        lay(
            &machine,
            pressure::FILE,
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=12\n",
        );
        assert_eq!(
            processes(&machine, "/app.slice/app-x.service/"),
            [7, 41, 99]
        );
        assert_eq!(processes(&machine, "/app.slice"), [5, 7, 41, 99]);
        assert_eq!(processes(&machine, "/none"), Vec::<u32>::new());
        assert_eq!(pss_of(&machine, 41), Some(97_131));
        assert_eq!(pss_of(&machine, 42), None);
        assert_eq!(spent(&machine, "/app.slice/app-x.service"), Some(250));
        assert_eq!(spent(&machine, "/none"), None);
        assert_eq!(
            group_of(&machine, 41).as_deref(),
            Some("/app.slice/app-x.service")
        );
        assert_eq!(group_of(&machine, 42), None);
        assert_eq!(group_of(&machine, 43), None);
        assert_eq!(stalled_on(&machine), Some(12));
        assert_eq!(
            stalled_on(&Machine::under(directory.path().join("none"))),
            None
        );
        lay(
            &machine,
            &format!("{unit}/memory.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=7\nfull total=3\n",
        );
        assert_eq!(
            group_stalled_on(&machine, "/app.slice/app-x.service/"),
            Some(7)
        );
        assert_eq!(group_stalled_on(&machine, "/app.slice/app-y.service"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: a reader reads back the number written on its line,
        /// wherever the line stands. Technique: property. Oracle: the
        /// round trip of the kernel's line format.
        #[test]
        fn a_number_written_on_its_line_is_read_back(
            value in any::<u64>(),
            before in "(Rss|Pss_Anon|Pss_Dirty|Shared_Clean): [0-9]{1,6} kB\n",
        ) {
            prop_assert_eq!(rollup::read(&format!("{before}Pss: {value} kB\n")), Ok(value));
            prop_assert_eq!(stat::read(&format!("usage_usec {value}\n")), Ok(value));
            prop_assert_eq!(
                pressure::read(&format!("some avg10=1.00 avg60=0.10 avg300=0.01 total={value}\n")),
                Ok(value)
            );
        }
    }
}
