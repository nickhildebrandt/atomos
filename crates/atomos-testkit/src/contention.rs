// SPDX-License-Identifier: Apache-2.0

//! The builds a test runs weighed below the test and its machines, and the
//! load a timed bound met, said when it fails.
//!
//! A run of acceptance tests lays its control groups in one scope of its
//! own (`atomos_ci::control_groups`, `cargo xtask __control-groups`): a group
//! for each test under `tests/` -- the test's process, the machines it
//! boots, the stand-ins they reach -- and one for the programs it runs to
//! their end under `builds/`, at a tenth of the weight. The test's process
//! is in the first from its start; the run names the second in
//! [`VARIABLE`], and every program the harness runs to its end
//! ([`crate::run::Run`]) -- `atomos build` above all -- moves itself there
//! before it runs, so that all it starts is born there: a machine that
//! boots gets the processors it asks for, whatever the builds beside it
//! do. A test run by
//! itself, outside such a run, names no group, and its programs stay with
//! it.
//!
//! When a timed bound fails, what the test met is said with it
//! ([`Contention`]): how much the host's processors, disks and memory were
//! wanted (the kernel's pressure stall information, `/proc/pressure`; a
//! machine's memory, first touched while its kernel starts, is given by
//! the host's, and a host short of free memory reclaims or compacts it
//! first), how much the test's own group -- its machines among it --
//! waited for them, and
//! how many other tests and builds of its run ran beside it: so that a red
//! that comes from contention reads as contention, and one that does not
//! reads as the test's own.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use atomos_syscall_process::control_group::pressure::{self, Share, Stalls};

/// What names the group of this test's builds, where its run laid one.
pub const VARIABLE: &str = "ATOMOS_ACCEPTANCE_BUILDS";

/// Where the kernel says the host's pressure.
const PRESSURE: &str = "/proc/pressure";

/// The group of this test's builds, where its run names one in
/// [`VARIABLE`].
#[must_use]
pub fn group() -> Option<PathBuf> {
    group_named(std::env::var_os(VARIABLE))
}

/// [`group`] as `named` says it: a group where it names one, none where it
/// is unset or empty.
fn group_named(named: Option<OsString>) -> Option<PathBuf> {
    named.filter(|group| !group.is_empty()).map(PathBuf::from)
}

/// What a test met in its run: its own group's pressure, and what ran
/// beside it.
#[derive(Debug, Clone, PartialEq)]
pub struct Beside {
    /// How long the test and its machines waited for a processor.
    pub processors: Option<Stalls>,
    /// How long they waited for the disks.
    pub disks: Option<Stalls>,
    /// How long they waited for memory.
    pub memory: Option<Stalls>,
    /// The run's other tests still running.
    pub tests: usize,
    /// The run's other tests' builds running.
    pub builds: usize,
}

/// The load a timed bound met: the host's, and its run's.
#[derive(Debug, Clone, PartialEq)]
pub struct Contention {
    /// How long the host's tasks waited for a processor.
    pub processors: Option<Stalls>,
    /// How long they waited for the disks.
    pub disks: Option<Stalls>,
    /// How long they waited for memory: reclaimed or compacted for them.
    pub memory: Option<Stalls>,
    /// What the test met in its run: none outside one.
    pub beside: Option<Beside>,
}

impl Contention {
    /// The load now: the host's, and, in a run, this test's group's -- the
    /// group this process is in -- and what ran beside it.
    #[must_use]
    pub fn now() -> Self {
        let own = atomos_syscall_process::accounting::own_group();
        Self::read(Path::new(PRESSURE), own.as_deref(), group().as_deref())
    }

    /// The load as the kernel's pressure files in `pressure` say it, and
    /// in a run the test's group `own` and its builds' group `builds`.
    #[must_use]
    pub fn read(pressure: &Path, own: Option<&Path>, builds: Option<&Path>) -> Self {
        Self {
            processors: pressure_in(&pressure.join("cpu")),
            disks: pressure_in(&pressure.join("io")),
            memory: pressure_in(&pressure.join("memory")),
            beside: own.zip(builds).map(|(own, builds)| Beside {
                processors: pressure_in(&own.join("cpu.pressure")),
                disks: pressure_in(&own.join("io.pressure")),
                memory: pressure_in(&own.join("memory.pressure")),
                tests: others(own),
                builds: others(builds),
            }),
        }
    }
}

impl fmt::Display for Contention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the host's tasks waited for a processor {}, for the disks {}, and for memory {}",
            said(self.processors.as_ref()),
            said(self.disks.as_ref()),
            said(self.memory.as_ref())
        )
        .and_then(|()| match &self.beside {
            Some(beside) => write!(
                f,
                "; the test and its machines waited for a processor {}, for the disks {}, and \
                 for memory {}; beside it in its run, {} other tests ran, and {} of their builds",
                said(beside.processors.as_ref()),
                said(beside.disks.as_ref()),
                said(beside.memory.as_ref()),
                beside.tests,
                beside.builds
            ),
            None => write!(
                f,
                "; the test ran in no run's control groups ({VARIABLE} named none)"
            ),
        })
    }
}

/// A share of the time as a figure in per cent: `12.34` for 12.34 %.
#[must_use]
pub fn percent(share: Share) -> f64 {
    f64::from(share.hundredths()) / 100.0
}

/// A pressure said -- its shares of the last ten and sixty seconds --, or
/// that it could not be read.
fn said(pressure: Option<&Stalls>) -> String {
    pressure.map_or_else(
        || "(unread)".to_owned(),
        |stalls| {
            format!(
                "{} % of the last 10 s, {} % of the last 60 s",
                stalls.avg10, stalls.avg60
            )
        },
    )
}

/// The pressure in `file`, where it can be read, as the one reader of a
/// pressure file reads it: its `some` line.
fn pressure_in(file: &Path) -> Option<Stalls> {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|text| pressure::read(&text).ok())
        .and_then(|pressure| pressure.some)
}

/// How many groups beside `group`, under the same parent, hold a process,
/// as their `cgroup.events` say.
fn others(group: &Path) -> usize {
    let own = group.file_name();
    group
        .parent()
        .and_then(|parent| std::fs::read_dir(parent).ok())
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|other| other.file_name() != own && populated(other))
        .count()
}

/// Whether the group `group` holds a process, as its `cgroup.events` says.
fn populated(group: &Path) -> bool {
    std::fs::read_to_string(group.join("cgroup.events"))
        .is_ok_and(|events| events.lines().any(|line| line == "populated 1"))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::control_group::pressure::{self, Share, Stalls};

    use super::{Beside, Contention, group_named, percent};

    /// A pressure file as the kernel writes one.
    const PRESSED: &str = "some avg10=72.40 avg60=65.00 avg300=20.00 total=123456\n\
                           full avg10=10.00 avg60=9.00 avg300=1.00 total=4567\n";

    #[test]
    fn a_group_is_named_by_its_variable_and_none_by_an_empty_one() {
        assert_eq!(group_named(None), None);
        assert_eq!(group_named(Some(OsString::new())), None);
        assert_eq!(
            group_named(Some(OsString::from("/sys/fs/cgroup/run/builds/a"))),
            Some(PathBuf::from("/sys/fs/cgroup/run/builds/a"))
        );
    }

    /// The `some` line of a pressure file.
    fn some(file: &str) -> Option<Stalls> {
        pressure::read(file).ok().and_then(|pressure| pressure.some)
    }

    /// A run's tree as `atomos_ci::control_groups` lays it, under
    /// `directory`, with this test's group pressed: `tests` other tests
    /// running beside it, `builds` of their builds, and one of each ended.
    /// This test's group and its builds' group are answered.
    fn run(directory: &Path, tests: usize, builds: usize) -> (PathBuf, PathBuf) {
        let scope = directory.join("atomos-acceptance-7-1.scope");
        let group = |kind: &str, name: &str, populated: bool| {
            let group = scope.join(kind).join(name);
            std::fs::create_dir_all(&group).expect("a group");
            std::fs::write(
                group.join("cgroup.events"),
                format!("populated {}\nfrozen 0\n", u8::from(populated)),
            )
            .expect("written");
            group
        };
        let own = group("tests", "this_test", true);
        std::fs::write(own.join("cpu.pressure"), PRESSED).expect("written");
        std::fs::write(
            own.join("io.pressure"),
            "some avg10=0.00 avg60=0.50 avg300=0.00 total=1\n",
        )
        .expect("written");
        std::fs::write(
            own.join("memory.pressure"),
            "some avg10=4.25 avg60=1.00 avg300=0.00 total=1\n",
        )
        .expect("written");
        let own_builds = group("builds", "this_test", true);
        for index in 0..tests {
            group("tests", &format!("test_{index}"), true);
        }
        for index in 0..builds {
            group("builds", &format!("test_{index}"), true);
        }
        group("tests", "ended_test", false);
        group("builds", "ended_test", false);
        (own, own_builds)
    }

    #[test]
    fn the_load_is_the_host_s_pressure_and_what_ran_beside_the_test_in_its_run() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let pressure = directory.path().join("pressure");
        std::fs::create_dir_all(&pressure).expect("made");
        std::fs::write(pressure.join("cpu"), PRESSED).expect("written");
        std::fs::write(
            pressure.join("io"),
            "some avg10=3.00 avg60=2.00 avg300=1.00 total=1\n",
        )
        .expect("written");
        std::fs::write(
            pressure.join("memory"),
            "some avg10=12.50 avg60=6.00 avg300=1.00 total=1\n",
        )
        .expect("written");
        let (own, builds) = run(directory.path(), 20, 17);
        let contention = Contention::read(&pressure, Some(&own), Some(&builds));
        assert_eq!(
            contention.beside,
            Some(Beside {
                processors: some(PRESSED),
                disks: some("some avg10=0.00 avg60=0.50 avg300=0.00 total=1\n"),
                memory: some("some avg10=4.25 avg60=1.00 avg300=0.00 total=1\n"),
                tests: 20,
                builds: 17,
            })
        );
        assert_eq!(
            contention.to_string(),
            "the host's tasks waited for a processor 72.40 % of the last 10 s, 65.00 % of the \
             last 60 s, for the disks 3.00 % of the last 10 s, 2.00 % of the last 60 s, and for \
             memory 12.50 % of the last 10 s, 6.00 % of the last 60 s; the test and its \
             machines waited for a processor 72.40 % of the last 10 s, 65.00 % of the last 60 \
             s, for the disks 0.00 % of the last 10 s, 0.50 % of the last 60 s, and for memory \
             4.25 % of the last 10 s, 1.00 % of the last 60 s; beside it in its run, 20 other \
             tests ran, and 17 of their builds"
        );
    }

    #[test]
    fn a_share_is_a_figure_in_per_cent() {
        let share = |hundredths| Share::of_hundredths(hundredths).expect("a share");
        assert!((percent(share(7240)) - 72.4).abs() < 1e-9);
        assert!(percent(share(0)).abs() < f64::EPSILON);
        assert!((percent(Share::ALL) - 100.0).abs() < 1e-9);
    }

    #[test]
    fn a_host_without_pressure_and_a_test_outside_a_run_say_so() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let contention = Contention::read(directory.path(), None, None);
        assert_eq!(
            contention.to_string(),
            "the host's tasks waited for a processor (unread), for the disks (unread), and for \
             memory (unread); the test ran in no run's control groups \
             (ATOMOS_ACCEPTANCE_BUILDS named none)"
        );
        // Groups named that are not there: nothing beside them, nothing read.
        let gone = directory.path().join("gone");
        let contention = Contention::read(
            directory.path(),
            Some(&gone.join("tests/t")),
            Some(&gone.join("builds/t")),
        );
        assert_eq!(
            contention.beside,
            Some(Beside {
                processors: None,
                disks: None,
                memory: None,
                tests: 0,
                builds: 0,
            })
        );
    }

    #[test]
    fn the_host_s_own_load_is_read_where_its_kernel_says_it() {
        // Debian 13's kernel keeps the pressure stall information.
        let contention = Contention::now();
        assert!(contention.processors.is_some(), "{contention}");
        assert!(contention.disks.is_some(), "{contention}");
        assert!(contention.memory.is_some(), "{contention}");
    }
}
