// SPDX-License-Identifier: Apache-2.0

//! What the machine took to come up, said once every claim is answered:
//! the guest's half of the bench's image scenarios (roadmap M0.44,
//! docs/boot/testd.md "What coming up took"), read by `cargo xtask scenario verify`
//! from the console `atomos test` keeps.
//!
//! The daemon of the machine under test -- never the prober's, whose
//! machine is the test's own -- reads two moments, each the kernel's
//! monotonic clock and the processor time the machine had spent by then:
//!
//! - **as the daemon starts**, which its unit orders after
//!   `multi-user.target`: the boot to it, before anything a test asks of
//!   the machine, and whatever else had started beside it by then -- the
//!   bench's gate;
//! - **as every claim is answered**, its readiness: the boot, and what the
//!   claims made the machine do while they were asked and it settled.
//!
//! The processor time is every processor's busy time as the kernel counts it
//! in the first line of `/proc/stat` (proc(5): user, nice, system, irq and
//! softirq -- the time a hypervisor took the processor away, `steal`, and
//! the idle and waiting times are no one's work), less what the daemon's own
//! control group spent, every command it ran for a claim among it
//! (`usage_usec` of its `cpu.stat`, the kernel's cgroup v2 interface).
//!
//! And as every claim is answered, **the memory each unit holds**: the
//! proportional set size of every process of a service's or a scope's
//! control group and of the groups below it, from each process's
//! `smaps_rollup` -- a page shared by several processes counted a share to
//! each, so that the units' sizes add up to what they hold together. The
//! test's own slice is not among them -- the daemon, and what a test stands
//! up beside the image, its radios and access points -- nor is a group whose processes have
//! no mappings: the kernel's threads have none. A group that systemd removed
//! while it was read -- a unit that ended -- holds nothing.
//!
//! It says them just before its first round's summary, in lines of their
//! own beginning [`MARK`]; a reading that failed is said once, with why, in
//! place of all of them: a measurement that is partly there is none. The
//! lines' grammar is docs/boot/testd.md's, which the bench reads them by:
//! the other half is in a crate this one may not depend on (§5).

use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_test_world::TEST_SLICE;

/// What begins every line of the readings, so that the bench finds them
/// among the console's.
pub(crate) const MARK: &str = "TESTD measured";

/// The clock tick of `/proc/stat` (`USER_HZ`): a hundredth of a second on
/// every architecture atomos builds for, whatever the kernel's own `HZ`
/// (proc(5)).
const TICK_NANOSECONDS: u64 = 10_000_000;

/// The error the kernel gives for a file of a control group that was
/// removed while it was open: `ENODEV`.
const REMOVED: i32 = 19;

/// Where the kernel's files are read from: the machine's own, or a test's
/// tree that stands for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Places {
    /// The kernel's process files, `/proc`.
    pub(crate) processes: PathBuf,
    /// The control groups' hierarchy, `/sys/fs/cgroup`.
    pub(crate) groups: PathBuf,
}

impl Places {
    /// The machine's own.
    pub(crate) fn machine() -> Self {
        Self {
            processes: PathBuf::from("/proc"),
            groups: PathBuf::from("/sys/fs/cgroup"),
        }
    }
}

/// A moment of the machine's: the kernel's monotonic clock, and the
/// processor time the machine had spent by then, the daemon's own taken
/// out, each in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Moment {
    /// The kernel's monotonic clock.
    pub(crate) clock: u64,
    /// The processor time spent, the daemon's own taken out.
    pub(crate) processor: u64,
}

/// What coming up took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Readings {
    /// As the daemon started: the machine's boot.
    pub(crate) started: Moment,
    /// As every claim was answered: its readiness.
    pub(crate) ready: Moment,
    /// Each unit's proportional set size, in bytes, by its name, in the
    /// order of the names.
    pub(crate) memory: Vec<(String, u64)>,
}

impl Readings {
    /// The lines the daemon says (docs/boot/testd.md): the two moments, the
    /// count of units, and a line for each.
    pub(crate) fn lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!(
                "{MARK} started {} {}",
                self.started.clock, self.started.processor
            ),
            format!("{MARK} ready {} {}", self.ready.clock, self.ready.processor),
            format!("{MARK} units {}", self.memory.len()),
        ];
        lines.extend(
            self.memory
                .iter()
                .map(|(unit, bytes)| format!("{MARK} memory {unit} {bytes}")),
        );
        lines
    }
}

/// The unit the daemon runs as on a machine under test, the last part of
/// its own control group's path there.
const UNIT: &str = "atomos-testd.service";

/// What the daemon measures, once it has read its start: where the kernel's
/// files are, the moment it started, or why it was not read, and whether it
/// runs as its unit.
#[derive(Debug, Clone)]
pub(crate) struct Measuring {
    /// Where the kernel's files are.
    pub(crate) places: Places,
    /// The moment the daemon started.
    pub(crate) started: Result<Moment, String>,
    /// Whether the daemon runs as its unit -- or cannot tell, which is said
    /// as a reading that failed -- and not off a machine, as its own tests
    /// run it, where what the host took is no image's.
    pub(crate) unit: bool,
}

impl Measuring {
    /// The daemon's start, read now from `places`.
    pub(crate) fn started(places: Places) -> Self {
        let started = moment(&places);
        let unit = match own(&places) {
            Ok(group) => group.ends_with(UNIT),
            Err(_) => true,
        };
        Self {
            places,
            started,
            unit,
        }
    }

    /// The lines said of what coming up took, its readiness read now: the
    /// readings, or one line saying why there are none; none at all off a
    /// machine.
    pub(crate) fn said(&self) -> Vec<String> {
        if !self.unit {
            return Vec::new();
        }
        let read = self.started.clone().and_then(|started| {
            Ok(Readings {
                started,
                ready: moment(&self.places)?,
                memory: memory(&self.places)?,
            })
        });
        match read {
            Ok(readings) => readings.lines(),
            Err(why) => vec![format!("{MARK} nothing\t{why}")],
        }
    }
}

/// The moment now, read from `places`.
///
/// # Errors
///
/// Why a reading failed, naming the file.
pub(crate) fn moment(places: &Places) -> Result<Moment, String> {
    let clock = nanoseconds(clock_gettime(ClockId::Monotonic))?;
    let stat = places.processes.join("stat");
    let busy = busy_of(&text(&stat)?).ok_or_else(|| unread(&stat))?;
    let usage = own(places)?.join("cpu.stat");
    let spent = usage_of(&text(&usage)?).ok_or_else(|| unread(&usage))?;
    Ok(Moment {
        clock,
        processor: busy.saturating_sub(spent),
    })
}

/// The monotonic clock's reading `now` in nanoseconds since the kernel's
/// start.
///
/// # Errors
///
/// Why there is none: the clock could not be read, or says a time before
/// its start or past what a count of nanoseconds holds.
pub(crate) fn nanoseconds(now: Result<Timespec, Errno>) -> Result<u64, String> {
    let now =
        now.map_err(|error| format!("the monotonic clock could not be read: {}", said(&error)))?;
    u64::try_from(now.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .and_then(|nanoseconds| nanoseconds.checked_add(u64::try_from(now.tv_nsec).ok()?))
        .ok_or_else(|| "the monotonic clock says a time no count of nanoseconds holds".to_owned())
}

/// The daemon's own control group under `places`.
fn own(places: &Places) -> Result<PathBuf, String> {
    own_group(&text(&places.processes.join("self/cgroup"))?)
        .map(|group| places.groups.join(group))
        .ok_or_else(|| "the daemon's own control group is not in /proc/self/cgroup".to_owned())
}

/// A file's text, or why it could not be read.
fn text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("{} could not be read: {}", path.display(), said(&error)))
}

/// Why a file's text is not what the kernel writes in it.
fn unread(path: &Path) -> String {
    format!("{} is not as the kernel writes it", path.display())
}

/// Whether `error` says a control group's file is gone: the group removed
/// before it was opened, or while it was.
fn gone(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(REMOVED)
}

/// Every processor's busy time from `/proc/stat`'s text, in nanoseconds:
/// the first line's user, nice, system, irq and softirq ticks -- the
/// guests' times are in user and nice already, and steal, idle and iowait
/// are no one's work.
pub(crate) fn busy_of(stat: &str) -> Option<u64> {
    let line = stat.lines().next()?;
    let mut words = line.split_whitespace();
    if words.next()? != "cpu" {
        return None;
    }
    let ticks: Vec<u64> = words
        .take(7)
        .map(|word| word.parse().ok())
        .collect::<Option<_>>()?;
    let [user, nice, system, _idle, _iowait, irq, softirq] = ticks[..] else {
        return None;
    };
    [user, nice, system, irq, softirq]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)?
        .checked_mul(TICK_NANOSECONDS)
}

/// The processor time a control group spent from its `cpu.stat`'s text, in
/// nanoseconds: its `usage_usec`.
pub(crate) fn usage_of(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|line| line.strip_prefix("usage_usec "))?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(1_000)
}

/// The control group of the process `/proc/<pid>/cgroup`'s text is of, in
/// the unified hierarchy: the path after `0::`, relative.
pub(crate) fn own_group(cgroup: &str) -> Option<PathBuf> {
    let path = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim_start_matches('/');
    (!path.is_empty() && !path.split('/').any(|part| part == "..")).then(|| PathBuf::from(path))
}

/// The proportional set size `smaps_rollup`'s text says, in bytes: its
/// `Pss:` line, in kibibytes as the kernel writes every size there.
pub(crate) fn pss_of(rollup: &str) -> Option<u64> {
    let rest = rollup
        .lines()
        .find_map(|line| line.strip_prefix("Pss:"))?
        .trim();
    let kibibytes = rest.strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kibibytes.checked_mul(1024)
}

/// Each unit's proportional set size under `places`, the test's own slice
/// left out: every directory of the hierarchy named as a service's or a
/// scope's unit is, with every group below it.
fn memory(places: &Places) -> Result<Vec<(String, u64)>, String> {
    let mut units: Vec<(String, u64)> = Vec::new();
    for (unit, group) in units_under(&places.groups) {
        let mut bytes = 0_u64;
        let mut held = false;
        for process in processes_under(&group)? {
            // A process that ended since its group was read holds nothing.
            let Ok(rollup) = std::fs::read_to_string(
                places
                    .processes
                    .join(process.to_string())
                    .join("smaps_rollup"),
            ) else {
                continue;
            };
            // A kernel's thread has no mappings, and its rollup no size.
            if let Some(pss) = pss_of(&rollup) {
                bytes = bytes.saturating_add(pss);
                held = true;
            }
        }
        if held {
            match units.iter_mut().find(|(name, _)| *name == unit) {
                Some((_, sum)) => *sum = sum.saturating_add(bytes),
                None => units.push((unit, bytes)),
            }
        }
    }
    units.sort();
    Ok(units)
}

/// Whether `name` is a unit's whose group holds its processes: a service's
/// or a scope's, `<name>.service` or `<name>.scope`.
fn unit_named(name: &str) -> bool {
    [".service", ".scope"]
        .iter()
        .any(|ending| name.len() > ending.len() && name.ends_with(ending))
}

/// Every service's and scope's group under `groups`, by its unit's name,
/// found by walking every other directory -- a slice's -- never into a
/// unit's own, whose groups below are its own, nor into the test's own
/// slice ([`TEST_SLICE`]): the daemon, and what a test stands up beside the
/// image -- its radios and access points -- which the image never holds.
fn units_under(groups: &Path) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    let mut walked = vec![groups.to_path_buf()];
    while let Some(directory) = walked.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            match entry.file_name().to_str() {
                Some(TEST_SLICE) => {}
                Some(name) if unit_named(name) => found.push((name.to_owned(), path)),
                _ => walked.push(path),
            }
        }
    }
    found
}

/// The processes of `group` and of every group below it, as their
/// `cgroup.procs` list them; a group removed while it was read holds none.
fn processes_under(group: &Path) -> Result<Vec<u32>, String> {
    let mut processes = Vec::new();
    let mut walked = vec![group.to_path_buf()];
    while let Some(directory) = walked.pop() {
        let listed = directory.join("cgroup.procs");
        let listing = match std::fs::read_to_string(&listed) {
            Ok(listing) => listing,
            Err(error) if gone(&error) => continue,
            Err(error) => {
                return Err(format!(
                    "{} could not be read: {}",
                    listed.display(),
                    said(&error)
                ));
            }
        };
        for line in listing.lines() {
            processes.push(line.trim().parse::<u32>().map_err(|_| unread(&listed))?);
        }
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if gone(&error) => continue,
            Err(error) => {
                return Err(format!(
                    "{} could not be read: {}",
                    directory.display(),
                    said(&error)
                ));
            }
        };
        walked.extend(
            entries
                .flatten()
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.path()),
        );
    }
    Ok(processes)
}

#[cfg(test)]
mod tests {
    //! The readings held to the kernel's formats (proc(5), the cgroup v2
    //! interface) on trees that stand for `/proc` and `/sys/fs/cgroup`, and
    //! to docs/boot/testd.md's grammar, which the bench reads them by.

    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use proptest::prelude::*;

    use super::{
        Errno, MARK, Measuring, Moment, Places, Readings, Timespec, busy_of, gone, moment,
        nanoseconds, own_group, pss_of, unit_named, usage_of,
    };

    /// A file under `root` at `path`, its directories made.
    fn written(root: &Path, path: &str, text: &str) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a parent")).expect("made");
        std::fs::write(file, text).expect("written");
    }

    /// A machine's tree: its processors' ticks, the daemon in
    /// `atomos-test.slice/atomos-testd.service` beside the test's radios, a
    /// service of two processes and
    /// a group below it, a service of the same name in another slice, a
    /// person's manager, PID 1's scope, a kernel's thread in a service of
    /// its own, a process gone from its group, a group gone from the
    /// hierarchy, a slice named as no unit, and the hierarchy's own files.
    fn machine(root: &Path) -> Places {
        let places = Places {
            processes: root.join("proc"),
            groups: root.join("cgroup"),
        };
        written(
            &places.processes,
            "stat",
            "cpu  100 20 30 5000 7 3 2 11 4 0\ncpu0 100 20 30 5000 7 3 2 11 4 0\n",
        );
        written(
            &places.processes,
            "self/cgroup",
            "0::/atomos-test.slice/atomos-testd.service\n",
        );
        for (group, processes) in [
            ("atomos-test.slice/atomos-testd.service", "7\n"),
            ("atomos-test.slice/atomos-test-radios.service", "30\n"),
            ("system.slice/nginx.service", "10\n11\n"),
            ("system.slice/nginx.service/worker", "12\n"),
            ("other.slice/nginx.service", "13\n"),
            ("system.slice/kthreadd.service", "2\n"),
            ("system.slice/ended.service", "99\n"),
            ("init.scope", "1\n"),
            ("user.slice/user-1000.slice/user@1000.service", "20\n"),
        ] {
            written(&places.groups, &format!("{group}/cgroup.procs"), processes);
        }
        std::fs::create_dir_all(places.groups.join("system.slice/removed.service"))
            .expect("a group gone but for its directory");
        std::fs::create_dir_all(places.groups.join(".service")).expect("a slice of no unit");
        written(&places.groups, "cgroup.controllers", "cpu memory pids\n");
        written(
            &places.groups,
            "atomos-test.slice/atomos-testd.service/cpu.stat",
            "usage_usec 400000\nuser_usec 300000\nsystem_usec 100000\n",
        );
        for (process, pss) in [
            (1, 64),
            (7, 9000),
            (10, 100),
            (11, 28),
            (12, 2),
            (13, 6),
            (20, 512),
            (30, 4096),
        ] {
            written(
                &places.processes,
                &format!("{process}/smaps_rollup"),
                &format!(
                    "00400000-7ffe0000 ---p 00000000 00:00 0 [rollup]\nRss: {} kB\nPss: {pss} kB\n",
                    pss * 2
                ),
            );
        }
        written(&places.processes, "2/smaps_rollup", "");
        places
    }

    /// Verifies: REQ-CI-802. Technique: partition. Oracle: specification.
    #[test]
    fn coming_up_is_read_as_the_kernel_counts_it_the_test_s_own_left_out() {
        // Oracle: the busy ticks 100 + 20 + 30 + 3 + 2 = 155, a hundredth
        // of a second each, less the daemon's group's 0.4 s; nginx's four
        // processes in two slices, one in a group below its own, 136 KiB;
        // PID 1's scope 64 KiB; a person's manager 512 KiB; the test's slice
        // -- the daemon and the radios' 4 MiB -- the kernel's thread, the
        // process gone and the group gone not among them.
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let measuring = Measuring::started(machine(root.path()));
        let started = measuring.started.clone().expect("read");
        assert_eq!(started.processor, 1_550_000_000 - 400_000_000);
        assert!(started.clock > 0);
        let lines = measuring.said();
        let ready = moment(&measuring.places).expect("read");
        assert_eq!(
            lines[0],
            format!("{MARK} started {} {}", started.clock, started.processor)
        );
        assert!(lines[1].starts_with(&format!("{MARK} ready ")), "{lines:?}");
        assert!(
            lines[1].ends_with(&format!(" {}", ready.processor)),
            "{lines:?}"
        );
        assert_eq!(
            lines[2..],
            [
                format!("{MARK} units 3"),
                format!("{MARK} memory init.scope 65536"),
                format!("{MARK} memory nginx.service 139264"),
                format!("{MARK} memory user@1000.service 524288"),
            ]
        );
        // No reader of answers takes a reading for one: `measured` is no
        // verdict (docs/boot/testd.md).
        for line in &lines {
            assert!(
                atomos_test_world::answer::Answer::read(line).is_none(),
                "{line}"
            );
        }
    }

    /// Verifies: REQ-CI-802. Technique: syntax. Oracle: specification.
    #[test]
    fn the_lines_are_the_specification_s() {
        // Oracle: docs/boot/testd.md's example, which the bench's reader
        // reads too: the same readings written as the page writes them.
        let page: Vec<&str> = include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with(MARK))
            .collect();
        let readings = Readings {
            started: Moment {
                clock: 9_104_882_051,
                processor: 4_180_000_000,
            },
            ready: Moment {
                clock: 14_203_117_530,
                processor: 9_870_000_000,
            },
            memory: vec![
                ("atomos-network.service".to_owned(), 6_815_744),
                ("init.scope".to_owned(), 9_437_184),
                ("user@1000.service".to_owned(), 214_958_080),
            ],
        };
        assert_eq!(readings.lines(), page);
    }

    /// Verifies: REQ-CI-802. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_reading_that_fails_is_said_once_in_place_of_all() {
        // Oracle: the module's rule -- a measurement partly there is none
        // -- one line, `nothing` and the file, whether the start or the
        // readiness failed.
        for (path, text) in [
            ("proc/stat", "intr 1 2\n"),
            ("proc/self/cgroup", "1:name=systemd:/\n"),
            (
                "cgroup/atomos-test.slice/atomos-testd.service/cpu.stat",
                "user_usec 1\n",
            ),
            ("cgroup/system.slice/nginx.service/cgroup.procs", "ten\n"),
        ] {
            let root = tempfile::tempdir().expect("a directory of the test's own");
            let measuring = Measuring::started(machine(root.path()));
            written(root.path(), path, text);
            let lines = measuring.said();
            assert_eq!(lines.len(), 1, "{path}: {lines:?}");
            assert!(
                lines[0].starts_with(&format!("{MARK} nothing\t")),
                "{path}: {lines:?}"
            );
        }
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let lines = Measuring::started(Places {
            processes: root.path().join("proc"),
            groups: root.path().join("cgroup"),
        })
        .said();
        assert!(
            lines[0].contains("proc/stat could not be read"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-802. Technique: partition. Oracle: specification.
    #[test]
    fn a_daemon_run_off_a_machine_says_nothing_of_the_host() {
        // Technique: partition by the daemon's own group: its unit's, and
        // another's -- a test's, on a host. Oracle: the module's rule --
        // what the host took is no image's, so that off a machine nothing
        // is said, not even why.
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let places = machine(root.path());
        written(
            &places.processes,
            "self/cgroup",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-7.scope\n",
        );
        written(
            &places.groups,
            "user.slice/user-1000.slice/user@1000.service/app.slice/run-7.scope/cpu.stat",
            "usage_usec 1\n",
        );
        let measuring = Measuring::started(places);
        assert!(!measuring.unit && measuring.started.is_ok());
        assert_eq!(measuring.said(), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-802. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_slice_that_cannot_be_walked_is_passed_over_and_a_unit_that_cannot_be_read_fails() {
        // Oracle: the module's rules -- a slice that cannot be read holds
        // no unit it can name, and a unit's group that cannot be read is a
        // reading that failed, never a unit of nothing -- as the daemon's
        // tests run, not as root, which reads it.
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let places = machine(root.path());
        let shut = places.groups.join("shut.slice");
        written(&shut, "hidden.service/cgroup.procs", "10\n");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the group it just wrote"
        )]
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).expect("shut");
        let lines = Measuring::started(places.clone()).said();
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own group again"
        )]
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).expect("opened");
        assert!(
            lines.iter().all(|line| !line.contains("hidden")),
            "{lines:?}"
        );
        assert_eq!(lines.len(), 6, "{lines:?}");
        for (below, shut) in [
            ("system.slice/nginx.service/worker/cgroup.procs", 0o000),
            ("system.slice/nginx.service/worker", 0o300),
        ] {
            let path = places.groups.join(below);
            let was = std::fs::metadata(&path).expect("there").permissions();
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test closes a group it wrote"
            )]
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(shut)).expect("shut");
            let lines = Measuring::started(places.clone()).said();
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test opens its own group again"
            )]
            std::fs::set_permissions(&path, was).expect("opened");
            assert_eq!(lines.len(), 1, "{below}: {lines:?}");
            assert!(
                lines[0].starts_with(&format!("{MARK} nothing\t")) && lines[0].contains("worker"),
                "{below}: {lines:?}"
            );
        }
    }

    /// Verifies: REQ-CI-802. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn each_file_is_read_by_its_kernel_format() {
        // Oracle: proc(5)'s /proc/stat, the cgroup v2 cpu.stat and
        // /proc/<pid>/cgroup, smaps_rollup's `Pss:` in kB, systemd's units
        // of a group of their own, and the errors of a group removed.
        assert_eq!(busy_of("cpu  1 0 0 9 9 0 0 9 9 9\n"), Some(10_000_000));
        assert_eq!(busy_of("cpu0 1 0 0 9 9 0 0\n"), None);
        assert_eq!(busy_of("cpu 1 2 3 4 5 6\n"), None);
        assert_eq!(busy_of("cpu 1 2 3 4 5 6 x\n"), None);
        assert_eq!(busy_of(""), None);
        assert_eq!(
            busy_of(&format!("cpu {} 0 0 0 0 0 0\n", u64::MAX)),
            None,
            "a count that overflows is no reading"
        );
        assert_eq!(usage_of("usage_usec 3\n"), Some(3000));
        assert_eq!(usage_of("user_usec 3\n"), None);
        assert_eq!(usage_of("usage_usec -1\n"), None);
        assert_eq!(
            own_group("0::/system.slice/a.service\n"),
            Some("system.slice/a.service".into())
        );
        assert_eq!(own_group("0::/\n"), None);
        assert_eq!(own_group("0::/../etc\n"), None);
        assert_eq!(own_group("1:cpu:/a\n"), None);
        assert_eq!(pss_of("Rss: 8 kB\nPss: 4 kB\n"), Some(4096));
        assert_eq!(pss_of("Pss: 4\n"), None);
        assert_eq!(pss_of("Pss_Anon: 4 kB\n"), None);
        assert_eq!(pss_of(""), None);
        assert!(unit_named("a.service") && unit_named("session-2.scope"));
        assert!(!unit_named(".service") && !unit_named(".scope") && !unit_named("a.slice"));
        assert!(gone(&std::io::Error::from(std::io::ErrorKind::NotFound)));
        assert!(gone(&std::io::Error::from_raw_os_error(super::REMOVED)));
        assert!(!gone(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
    }

    /// Verifies: REQ-CI-802. Technique: boundary. Oracle: specification.
    #[test]
    fn the_clock_is_read_in_nanoseconds_from_the_kernel_s_places() {
        // Technique: boundary, a clock's reading at its start, at the
        // largest it can say, past it, before it, and none. Oracle:
        // clock_gettime(2)'s `struct timespec` and the kernel's places of
        // proc(5) and cgroups(7).
        let at = |tv_sec, tv_nsec| Ok(Timespec { tv_sec, tv_nsec });
        assert_eq!(nanoseconds(at(0, 0)), Ok(0));
        assert_eq!(nanoseconds(at(9, 104_882_051)), Ok(9_104_882_051));
        assert_eq!(nanoseconds(at(18_446_744_073, 709_551_615)), Ok(u64::MAX));
        for refused in [at(18_446_744_073, 709_551_616), at(-1, 0), at(0, -1)] {
            assert_eq!(
                nanoseconds(refused),
                Err("the monotonic clock says a time no count of nanoseconds holds".to_owned())
            );
        }
        assert!(
            nanoseconds(Err(Errno::INVAL))
                .is_err_and(|why| why.starts_with("the monotonic clock could not be read: "))
        );
        assert_eq!(
            Places::machine(),
            Places {
                processes: "/proc".into(),
                groups: "/sys/fs/cgroup".into(),
            }
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-802. Technique: property. Oracle: specification.
        #[test]
        fn the_lines_say_every_reading_once(
            moments in any::<[u64; 4]>(),
            memory in proptest::collection::btree_map("[a-z@0-9-]{1,12}\\.service", any::<u64>(), 0..6),
        ) {
            // Oracle: docs/boot/testd.md's grammar -- the two moments, the
            // count of units, then a line a unit, as many as the count
            // says, each value in decimal.
            let [started_clock, started_processor, ready_clock, ready_processor] = moments;
            let readings = Readings {
                started: Moment { clock: started_clock, processor: started_processor },
                ready: Moment { clock: ready_clock, processor: ready_processor },
                memory: memory.into_iter().collect(),
            };
            let lines = readings.lines();
            prop_assert_eq!(lines.len(), 3 + readings.memory.len());
            prop_assert_eq!(&lines[0], &format!("{MARK} started {started_clock} {started_processor}"));
            prop_assert_eq!(&lines[1], &format!("{MARK} ready {ready_clock} {ready_processor}"));
            prop_assert_eq!(&lines[2], &format!("{MARK} units {}", readings.memory.len()));
            for ((unit, bytes), line) in readings.memory.iter().zip(&lines[3..]) {
                prop_assert_eq!(line, &format!("{MARK} memory {unit} {bytes}"));
            }
        }
    }
}
