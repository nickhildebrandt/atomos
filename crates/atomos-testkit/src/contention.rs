// SPDX-License-Identifier: Apache-2.0

//! The builds a test runs weighed below the test and its machines, and the
//! load a timed bound met, said when it fails.
//!
//! A run of acceptance tests lays its control groups in one scope of its
//! own (`atomos_ci::control_groups`, `cargo xtask control-groups`): a group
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
//!
//! And over a test's whole span, passed or failed ([`Sampled`]): the same
//! load read every so often on a thread of its own, each reading said as
//! how long the host's tasks, and the test and its machines, waited since
//! the reading before -- what the kernel's totals grew by, exact however
//! seldom it is read -- so that the test's record says what it met all
//! along (`crate::evidence`), and two runs of it on loaded machines are
//! compared with their load beside them.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What names the group of this test's builds, where its run laid one.
pub const VARIABLE: &str = "ATOMOS_ACCEPTANCE_BUILDS";

/// Where the kernel says the host's pressure.
const PRESSURE: &str = "/proc/pressure";

/// Where the unified hierarchy of control groups is mounted.
const HIERARCHY: &str = "/sys/fs/cgroup";

/// This process's control groups, as the kernel lists them.
const OWN_GROUPS: &str = "/proc/self/cgroup";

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

/// How much something was wanted and waited for, as the kernel's pressure
/// stall information says it: the share of time at least one task waited
/// (`some`), in per cent, over the last ten and sixty seconds, and how long
/// in all since the kernel began counting.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pressure {
    /// Over the last ten seconds.
    pub ten: f64,
    /// Over the last sixty.
    pub sixty: f64,
    /// In all, in microseconds: the kernel's `total`, which only grows, so
    /// that what two readings differ by is exactly how long some task waited
    /// between them.
    pub total: u64,
}

impl Pressure {
    /// The `some` line of a pressure file: `some avg10=1.00 avg60=0.50
    /// avg300=0.10 total=123`. None where it has none, or its averages or
    /// its total are not numbers.
    #[must_use]
    pub fn read(file: &str) -> Option<Self> {
        let line = file.lines().find_map(|line| line.strip_prefix("some "))?;
        let average = |name: &str| {
            line.split_whitespace()
                .find_map(|field| field.strip_prefix(name)?.strip_prefix('='))?
                .parse::<f64>()
                .ok()
        };
        let total = line
            .split_whitespace()
            .find_map(|field| field.strip_prefix("total="))?
            .parse::<u64>()
            .ok()?;
        Some(Self {
            ten: average("avg10")?,
            sixty: average("avg60")?,
            total,
        })
    }
}

impl fmt::Display for Pressure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:.2} % of the last 10 s, {:.2} % of the last 60 s",
            self.ten, self.sixty
        )
    }
}

/// What a test met in its run: its own group's pressure, and what ran
/// beside it.
#[derive(Debug, Clone, PartialEq)]
pub struct Beside {
    /// How long the test and its machines waited for a processor.
    pub processors: Option<Pressure>,
    /// How long they waited for the disks.
    pub disks: Option<Pressure>,
    /// How long they waited for memory.
    pub memory: Option<Pressure>,
    /// The run's other tests still running.
    pub tests: usize,
    /// The run's other tests' builds running.
    pub builds: usize,
}

/// The load a timed bound met: the host's, and its run's.
#[derive(Debug, Clone, PartialEq)]
pub struct Contention {
    /// How long the host's tasks waited for a processor.
    pub processors: Option<Pressure>,
    /// How long they waited for the disks.
    pub disks: Option<Pressure>,
    /// How long they waited for memory: reclaimed or compacted for them.
    pub memory: Option<Pressure>,
    /// What the test met in its run: none outside one.
    pub beside: Option<Beside>,
}

impl Contention {
    /// The load now: the host's, and, in a run, this test's group's -- the
    /// group this process is in -- and what ran beside it.
    #[must_use]
    pub fn now() -> Self {
        let own = std::fs::read_to_string(OWN_GROUPS)
            .ok()
            .and_then(|listed| own_group(Path::new(HIERARCHY), &listed));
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

/// How long some task waited for each of the three between two readings:
/// what the kernel's totals grew by, none where either reading has none or
/// the later is below the earlier -- the group read anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Waited {
    /// For a processor.
    pub processors: Option<Duration>,
    /// For the disks.
    pub disks: Option<Duration>,
    /// For memory.
    pub memory: Option<Duration>,
}

impl Waited {
    /// What the totals of `later` grew by since those of `earlier`.
    fn between(earlier: [Option<&Pressure>; 3], later: [Option<&Pressure>; 3]) -> Self {
        let grew = |index: usize| {
            let (earlier, later) = (earlier[index]?, later[index]?);
            later
                .total
                .checked_sub(earlier.total)
                .map(Duration::from_micros)
        };
        Self {
            processors: grew(0),
            disks: grew(1),
            memory: grew(2),
        }
    }
}

/// The load between two readings: how long the host's tasks waited, and in
/// a run the test and its machines, and what ran beside it at the later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Between {
    /// The host's tasks.
    pub host: Waited,
    /// The test and its machines, where it ran in a run.
    pub own: Option<Waited>,
    /// The run's other tests running, and their builds, where it ran in one.
    pub beside: Option<(usize, usize)>,
}

impl Contention {
    /// The load between `earlier`, a reading before this one, and this.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Between {
        Between {
            host: Waited::between(
                [
                    earlier.processors.as_ref(),
                    earlier.disks.as_ref(),
                    earlier.memory.as_ref(),
                ],
                [
                    self.processors.as_ref(),
                    self.disks.as_ref(),
                    self.memory.as_ref(),
                ],
            ),
            own: earlier
                .beside
                .as_ref()
                .zip(self.beside.as_ref())
                .map(|(before, now)| {
                    Waited::between(
                        [
                            before.processors.as_ref(),
                            before.disks.as_ref(),
                            before.memory.as_ref(),
                        ],
                        [
                            now.processors.as_ref(),
                            now.disks.as_ref(),
                            now.memory.as_ref(),
                        ],
                    )
                }),
            beside: self
                .beside
                .as_ref()
                .map(|beside| (beside.tests, beside.builds)),
        }
    }
}

/// The load read on a thread of its own, every so often while a test runs,
/// and once more as it ends: each reading's [`Between`] since the one before
/// handed on as it is read, so that what a test met is known over its whole
/// span -- and up to its last reading where it hangs and is stopped.
#[derive(Debug)]
pub struct Sampled {
    /// What ends the readings, dropped.
    stop: Option<std::sync::mpsc::Sender<()>>,
    /// The thread that reads.
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Sampled {
    /// The load read by `read` -- [`Contention::now`], or a test's own --
    /// now and then every `every` until [`Self::end`], each reading handed
    /// to `said` with the moment `clock` says it was taken at: the first
    /// reading is the start the next one is said against, and nothing is
    /// said of it alone.
    ///
    /// # Errors
    ///
    /// The thread cannot be started.
    pub fn start<R, C, S>(
        every: Duration,
        mut read: R,
        clock: C,
        mut said: S,
    ) -> Result<Self, std::io::Error>
    where
        R: FnMut() -> Contention + Send + 'static,
        C: Fn() -> std::time::Instant + Send + 'static,
        S: FnMut(std::time::Instant, &Between) + Send + 'static,
    {
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("the load read".to_owned())
            .spawn(move || {
                let mut before = read();
                loop {
                    // A wait with its end: the interval, or the end of the
                    // test, which drops the sender.
                    let last = !matches!(
                        crate::waited::received_by(&stopped, every),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    );
                    let now = read();
                    said(clock(), &now.since(&before));
                    before = now;
                    if last {
                        return;
                    }
                }
            })?;
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// The readings ended: one last one said, and the thread gone -- where
    /// they were not ended before; dropped, they end so too.
    pub fn end(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            // A reading that panicked said nothing more; the test goes on.
            let _ = thread.join();
        }
    }
}

impl Drop for Sampled {
    fn drop(&mut self) {
        self.end();
    }
}

/// A pressure said, or that it could not be read.
fn said(pressure: Option<&Pressure>) -> String {
    pressure.map_or_else(|| "(unread)".to_owned(), Pressure::to_string)
}

/// The pressure in `file`, where it can be read.
fn pressure_in(file: &Path) -> Option<Pressure> {
    Pressure::read(&std::fs::read_to_string(file).ok()?)
}

/// The group of the unified hierarchy mounted at `hierarchy` that a
/// process's `cgroup` file, `listed`, names (`0::/path`).
fn own_group(hierarchy: &Path, listed: &str) -> Option<PathBuf> {
    listed
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|group| hierarchy.join(group.trim_start_matches('/')))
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

    use super::{Beside, Contention, Pressure, group_named, own_group};

    /// A pressure file as the kernel writes one.
    const PRESSED: &str = "some avg10=72.40 avg60=65.00 avg300=20.00 total=123456\n\
                           full avg10=10.00 avg60=9.00 avg300=1.00 total=4567\n";

    #[test]
    fn a_pressure_is_read_from_its_some_line() {
        assert_eq!(
            Pressure::read(PRESSED),
            Some(Pressure {
                ten: 72.4,
                sixty: 65.0,
                total: 123_456,
            })
        );
        assert_eq!(
            Pressure::read(PRESSED).map(|pressure| pressure.to_string()),
            Some("72.40 % of the last 10 s, 65.00 % of the last 60 s".to_owned())
        );
        // No `some` line, an average that is no number, one missing, a
        // total missing or no whole number.
        assert_eq!(Pressure::read("full avg10=1.00 avg60=1.00 total=1\n"), None);
        assert_eq!(Pressure::read("some avg10=many avg60=1.00 total=1\n"), None);
        assert_eq!(Pressure::read("some avg10=1.00 total=1\n"), None);
        assert_eq!(Pressure::read("some avg10=1.00 avg60=1.00\n"), None);
        assert_eq!(
            Pressure::read("some avg10=1.00 avg60=1.00 total=-1\n"),
            None
        );
        assert_eq!(Pressure::read(""), None);
    }

    /// `count` microseconds: what a pressure's total grows by.
    fn micros(count: u64) -> super::Duration {
        super::Duration::from_micros(count)
    }

    #[test]
    fn a_group_is_named_by_its_variable_and_none_by_an_empty_one() {
        assert_eq!(group_named(None), None);
        assert_eq!(group_named(Some(OsString::new())), None);
        assert_eq!(
            group_named(Some(OsString::from("/sys/fs/cgroup/run/builds/a"))),
            Some(PathBuf::from("/sys/fs/cgroup/run/builds/a"))
        );
    }

    #[test]
    fn a_process_s_group_is_the_unified_hierarchy_s_line() {
        let hierarchy = Path::new("/sys/fs/cgroup");
        assert_eq!(
            own_group(
                hierarchy,
                "1:name=systemd:/\n0::/user.slice/a.scope/tests/t\n"
            ),
            Some(hierarchy.join("user.slice/a.scope/tests/t"))
        );
        assert_eq!(own_group(hierarchy, "1:name=systemd:/\n"), None);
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
            "some avg10=0.00 avg60=0.50 avg300=0 total=1\n",
        )
        .expect("written");
        std::fs::write(
            own.join("memory.pressure"),
            "some avg10=4.25 avg60=1.00 avg300=0 total=1\n",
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
            "some avg10=3.00 avg60=2.00 avg300=1 total=1\n",
        )
        .expect("written");
        std::fs::write(
            pressure.join("memory"),
            "some avg10=12.50 avg60=6.00 avg300=1 total=1\n",
        )
        .expect("written");
        let (own, builds) = run(directory.path(), 20, 17);
        let contention = Contention::read(&pressure, Some(&own), Some(&builds));
        assert_eq!(
            contention.beside,
            Some(Beside {
                processors: Pressure::read(PRESSED),
                disks: Some(Pressure {
                    ten: 0.0,
                    sixty: 0.5,
                    total: 1,
                }),
                memory: Some(Pressure {
                    ten: 4.25,
                    sixty: 1.0,
                    total: 1,
                }),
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

    /// Verifies: REQ-CI-6103. Technique: partition. Oracle: specification.
    #[test]
    fn the_load_between_two_readings_is_what_the_kernel_s_totals_grew_by() {
        // Partition of a reading: a total of each side read, one side
        // unread, a total that went down (the group read anew), outside a
        // run and in one.
        let pressure = |total: u64| Pressure {
            ten: 0.0,
            sixty: 0.0,
            total,
        };
        let beside = |processors: Option<u64>, tests: usize| Beside {
            processors: processors.map(pressure),
            disks: Some(pressure(10)),
            memory: None,
            tests,
            builds: 2,
        };
        let earlier = Contention {
            processors: Some(pressure(1_000)),
            disks: Some(pressure(500)),
            memory: None,
            beside: Some(beside(Some(40), 3)),
        };
        let later = Contention {
            processors: Some(pressure(4_500)),
            disks: Some(pressure(400)),
            memory: Some(pressure(9)),
            beside: Some(beside(Some(100), 5)),
        };
        assert_eq!(
            later.since(&earlier),
            super::Between {
                host: super::Waited {
                    processors: Some(micros(3_500)),
                    disks: None,
                    memory: None,
                },
                own: Some(super::Waited {
                    processors: Some(micros(60)),
                    disks: Some(super::Duration::ZERO),
                    memory: None,
                }),
                beside: Some((5, 2)),
            }
        );
        let outside = Contention {
            beside: None,
            ..later.clone()
        };
        assert_eq!(outside.since(&earlier).own, None);
        assert_eq!(outside.since(&earlier).beside, None);
        assert_eq!(later.since(&outside).own, None, "no earlier reading of it");
    }

    /// Verifies: REQ-CI-6103. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_load_is_read_until_its_end_and_once_more_as_it_ends() {
        // Transitions: started (a reading taken, nothing said), each
        // interval (a reading said against the one before), ended (one last
        // reading said, the thread gone); and a sampler dropped unended
        // ends the same way. An interval of nought reads as often as it
        // can, so that the readings come without a clock's bet.
        let read = |counted: std::sync::Arc<std::sync::atomic::AtomicU64>| {
            move || {
                let total = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Contention {
                    processors: Some(Pressure {
                        ten: 0.0,
                        sixty: 0.0,
                        total: total * 10,
                    }),
                    disks: None,
                    memory: None,
                    beside: None,
                }
            }
        };
        let counted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (said, heard) = std::sync::mpsc::channel();
        let mut sampled = super::Sampled::start(
            super::Duration::ZERO,
            read(std::sync::Arc::clone(&counted)),
            std::time::Instant::now,
            move |_, between: &super::Between| {
                let _ = said.send(between.host.processors);
            },
        )
        .expect("started");
        let first = crate::waited::received(&heard, crate::timeout::Timeout::Answer)
            .expect("a reading said at its interval");
        assert_eq!(first, Some(micros(10)));
        sampled.end();
        let readings = counted.load(std::sync::atomic::Ordering::SeqCst);
        let said: Vec<_> = heard.try_iter().collect();
        assert_eq!(
            u64::try_from(said.len()).expect("a count") + 2,
            readings,
            "every reading but the first said, and nothing after the end"
        );
        assert!(said.iter().all(|waited| *waited == Some(micros(10))));

        // An interval that never comes: the end alone says the one reading.
        let counted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (said, heard) = std::sync::mpsc::channel();
        let sampled = super::Sampled::start(
            super::Duration::MAX,
            read(std::sync::Arc::clone(&counted)),
            std::time::Instant::now,
            move |_, between: &super::Between| {
                let _ = said.send(between.host.processors);
            },
        )
        .expect("started");
        drop(sampled);
        assert_eq!(counted.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Some(micros(10))]);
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
