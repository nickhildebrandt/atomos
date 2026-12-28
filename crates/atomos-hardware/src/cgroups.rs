// SPDX-License-Identifier: Apache-2.0

//! What a control group waited for and what its bounds did to it, read
//! from its files (the kernel's `Documentation/admin-guide/cgroup-v2.rst`;
//! roadmap M7.93): its pressure ([`pressure()`]), how often its bound of the
//! processor held it back, how often it met the bounds of its memory and
//! what reclaim cost it -- taken by atomos-syscall-process's
//! `control_group`, the one reader of a group's `cpu.stat`, `memory.stat`
//! and `memory.events`, from the text read here --, how often it met its bound of tasks
//! (`pids.events`), what it read and wrote of each device (`io.stat`), and
//! whether it holds a process and is frozen (`cgroup.events`), together as
//! one group's [`Figures`].
//!
//! **Waited for, never polled.** The kernel notifies a change of
//! `cgroup.events`, `memory.events` and `pids.events` to a reader waiting
//! on the file (`POLLPRI`): a [`Notifier`] holds one such file for
//! atomos's event loop, and is read through itself, which ends the
//! notification (kernfs keeps it per open file until it is read again).
//!
//! **A group gone is said once.** A group removed while its files are read
//! leaves them answering `ENOENT`; [`figures`] says it gone, never a group
//! of noughts. A file a group lacks -- a controller the group above does
//! not hand down, the root's lack of `cgroup.events` and of the memory
//! controller's files -- is a figure it does not have (`None`).
//!
//! **Never ZFS's writes.** ZFS writes from its own threads: a group's
//! `io.stat` counts what its processes read and what the kernel writes on
//! their behalf through the block layer, which for ZFS is not the group's
//! (OpenZFS #4275, #1952). A dataset's own counters say it (roadmap M7.95).
//!
//! What reading a group's files costs is measurement 0464's: 117 to 126 us
//! for every figure of a group ([`figures`]), 43 to 48 us for its three
//! pressures, on a build VM of 64 processors.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_syscall_process::control_group::pressure::{Pressure, Resource};
use atomos_syscall_process::control_group::{self, Group, cpu_stat, memory_events, memory_stat};

use crate::kernel_file::{self, Error, Unlike};

/// The most a group's pressure file says.
const PRESSURE_BOUND: usize = 256;

/// The most a group's small flat-keyed file says: `pids.events`,
/// `cgroup.events`, `memory.events` with the keys later kernels add.
const EVENTS_BOUND: usize = 512;

/// The most a group's `cpu.stat` or `memory.stat` says: some 60 lines.
const STAT_BOUND: usize = 16 << 10;

/// The most a group's `io.stat` says: a line per device it used, some 250
/// bytes with io.cost's fields, for up to 4,000 devices -- the root's lists
/// every device of the machine.
const IO_BOUND: usize = 1 << 20;

/// The pressure of `resource` on `group` (its `<resource>.pressure`).
///
/// # Errors
///
/// What reading it met: [`Error::Gone`] where the group is gone, or has no
/// such file (`irq.pressure` without its accounting); [`Error::Malformed`]
/// where the one reader of a pressure file refuses it.
pub fn pressure(group: &Group, resource: Resource) -> Result<Pressure, Error> {
    let path = group.path().join(resource.file());
    let text = kernel_file::read(&path, PRESSURE_BOUND)?;
    crate::pressure::read(&text).map_err(|why| Error::malformed(&path, why))
}

/// Whether a group holds a process, and whether it is frozen
/// (`cgroup.events`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupEvents {
    /// It or a group beneath it holds a process (`populated`).
    pub populated: bool,
    /// It is frozen (`frozen`).
    pub frozen: bool,
}

/// What `text` says as a `cgroup.events`.
///
/// # Errors
///
/// The key that is missing or neither `0` nor `1`, named.
pub fn read_group_events(text: &str) -> Result<GroupEvents, Unlike> {
    let switch = |key: &str| match control_group::counted(text, key) {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(Unlike::from(format!("it says no `{key}` as 0 or 1"))),
    };
    Ok(GroupEvents {
        populated: switch("populated")?,
        frozen: switch("frozen")?,
    })
}

/// How often a group's processes were refused a new task at its bound
/// (`pids.events`'s `max`).
///
/// # Errors
///
/// Its `max` missing or no count.
pub fn read_task_limit_hits(text: &str) -> Result<u64, Unlike> {
    control_group::counted(text, "max").ok_or_else(|| Unlike::from("it says no `max` as one count"))
}

/// What a group's processes read and wrote of one block device, counted
/// since the group was made (a line of `io.stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceIo {
    /// The device's number, major and minor.
    pub device: (u32, u32),
    /// Bytes read (`rbytes`).
    pub read_bytes: u64,
    /// Bytes written (`wbytes`).
    pub written_bytes: u64,
    /// Reads (`rios`).
    pub reads: u64,
    /// Writes (`wios`).
    pub writes: u64,
    /// Bytes discarded (`dbytes`).
    pub discarded_bytes: u64,
    /// Discards (`dios`).
    pub discards: u64,
}

/// What `text` says as an `io.stat`: a line a device, `<major>:<minor>`
/// and its `key=value` pairs, of which the six counts are read and the
/// others (the I/O cost model's, the latency target's) passed over.
///
/// # Errors
///
/// A line whose device or one of the six counts is not the kernel's form,
/// named.
pub fn read_io(text: &str) -> Result<Vec<DeviceIo>, Unlike> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| -> Result<DeviceIo, Unlike> {
            let mut words = line.split(' ');
            let device = words
                .next()
                .and_then(|device| device.split_once(':'))
                .and_then(|(major, minor)| {
                    Some((kernel_file::count(major)?, kernel_file::count(minor)?))
                })
                .ok_or_else(|| format!("`{}` names no device", line.escape_debug()))?;
            let mut counts = [None::<u64>; 6];
            for word in words {
                let (key, value) = word.split_once('=').unwrap_or((word, ""));
                let at = match key {
                    "rbytes" => 0,
                    "wbytes" => 1,
                    "rios" => 2,
                    "wios" => 3,
                    "dbytes" => 4,
                    "dios" => 5,
                    _ => continue,
                };
                counts[at] = Some(
                    kernel_file::count(value)
                        .ok_or_else(|| format!("`{}` is no count", word.escape_debug()))?,
                );
            }
            let [
                Some(read_bytes),
                Some(written_bytes),
                Some(reads),
                Some(writes),
                Some(discarded_bytes),
                Some(discards),
            ] = counts
            else {
                return Err(
                    format!("`{}` lacks one of its six counts", line.escape_debug()).into(),
                );
            };
            Ok(DeviceIo {
                device,
                read_bytes,
                written_bytes,
                reads,
                writes,
                discarded_bytes,
                discards,
            })
        })
        .collect()
}

/// One group's figures of waiting and of its bounds, each where the group
/// has it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Figures {
    /// Its processor pressure.
    pub processor: Option<Pressure>,
    /// Its memory pressure.
    pub memory: Option<Pressure>,
    /// Its I/O pressure.
    pub io: Option<Pressure>,
    /// How often its bound of the processor held it back: none without the
    /// processor controller.
    pub throttling: Option<cpu_stat::Throttling>,
    /// How often it met the bounds of its memory.
    pub memory_events: Option<memory_events::MemoryEvents>,
    /// What reclaim cost it.
    pub reclaim: Option<memory_stat::Reclaim>,
    /// How often it was refused a task at its bound.
    pub task_limit_hits: Option<u64>,
    /// What it read and wrote of each device: empty without the I/O
    /// controller, or where it used none.
    pub devices: Vec<DeviceIo>,
    /// Whether it holds a process and is frozen: none for the root.
    pub events: Option<GroupEvents>,
}

/// `read`'s answer as a figure the group may lack: none where the file is
/// absent.
fn had<T>(read: Result<T, Error>) -> Result<Option<T>, Error> {
    match read {
        Ok(figure) => Ok(Some(figure)),
        Err(error) if error.is_gone() => Ok(None),
        Err(error) => Err(error),
    }
}

/// The file `name` of `group`, read within `bound` and taken by `read`.
fn file<T>(
    path: &Path,
    bound: usize,
    read: impl FnOnce(&str) -> Result<T, Unlike>,
) -> Result<T, Error> {
    read(&kernel_file::read(path, bound)?).map_err(|why| Error::malformed(path, why))
}

/// Every figure of `group` ([`Figures`]).
///
/// # Errors
///
/// [`Error::Gone`] where the group is gone once its files are read; what
/// reading a file met otherwise, and [`Error::Malformed`] where one is not
/// the kernel's form.
pub fn figures(group: &Group) -> Result<Figures, Error> {
    let figures = Figures {
        processor: had(pressure(group, Resource::Processor))?,
        memory: had(pressure(group, Resource::Memory))?,
        io: had(pressure(group, Resource::Disk))?,
        throttling: had(file(&group.path().join("cpu.stat"), STAT_BOUND, |text| {
            cpu_stat::throttling(text).map_err(|refused| Unlike::from(said(&refused)))
        }))?
        .flatten(),
        memory_events: had(file(&group.memory_events_file(), EVENTS_BOUND, |text| {
            memory_events::read(text).map_err(|refused| Unlike::from(said(&refused)))
        }))?,
        reclaim: had(file(&group.memory_stat_file(), STAT_BOUND, |text| {
            memory_stat::reclaim(text).map_err(|refused| Unlike::from(said(&refused)))
        }))?,
        task_limit_hits: had(file(
            &group.path().join("pids.events"),
            EVENTS_BOUND,
            read_task_limit_hits,
        ))?,
        devices: had(file(&group.path().join("io.stat"), IO_BOUND, read_io))?.unwrap_or_default(),
        events: had(file(
            &group.path().join("cgroup.events"),
            EVENTS_BOUND,
            read_group_events,
        ))?,
    };
    if group.path().is_dir() {
        Ok(figures)
    } else {
        Err(Error::Gone {
            path: group.path().to_path_buf(),
        })
    }
}

/// A file of a group's whose change the kernel notifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Notifying {
    /// `cgroup.events`: it emptied or filled, froze or thawed.
    GroupEvents,
    /// `memory.events`: it met a bound of its memory.
    MemoryEvents,
    /// `pids.events`: it was refused a task at its bound.
    TaskLimitEvents,
}

impl Notifying {
    /// The file of `group`'s: `memory.events` named by its owner
    /// ([`Group::memory_events_file`]).
    #[must_use]
    pub fn of(self, group: &Group) -> PathBuf {
        match self {
            Self::GroupEvents => group.path().join("cgroup.events"),
            Self::MemoryEvents => group.memory_events_file(),
            Self::TaskLimitEvents => group.path().join("pids.events"),
        }
    }
}

/// A group's notifying file, held open: the kernel says `POLLPRI` of it
/// when it changed since it was last read through it.
#[derive(Debug)]
pub struct Notifier {
    /// The file.
    file: File,
    /// Its path.
    path: PathBuf,
}

impl Notifier {
    /// `group`'s file `notifying`, opened and read once, which its first
    /// notification is counted from; its text with it.
    ///
    /// # Errors
    ///
    /// What opening or reading it met: [`Error::Gone`] where the group is
    /// gone or lacks the file.
    pub fn open(group: &Group, notifying: Notifying) -> Result<(Self, String), Error> {
        let path = notifying.of(group);
        let file = File::open(&path).map_err(|source| Error::of(&path, source))?;
        let notifier = Self { file, path };
        let text = notifier.read()?;
        Ok((notifier, text))
    }

    /// Its text now, read through it from its start, which ends the
    /// notification it is ready for.
    ///
    /// # Errors
    ///
    /// What reading it met; [`Error::TooLarge`] past what the kernel
    /// writes there, [`Error::Malformed`] where it is no UTF-8.
    pub fn read(&self) -> Result<String, Error> {
        let mut bytes = vec![0; EVENTS_BOUND + 1];
        let mut read = 0;
        loop {
            let more = self
                .file
                .read_at(&mut bytes[read..], u64::try_from(read).unwrap_or(u64::MAX))
                .map_err(|source| Error::of(&self.path, source))?;
            if more == 0 {
                break;
            }
            read += more;
            if read > EVENTS_BOUND {
                return Err(Error::TooLarge {
                    path: self.path.clone(),
                    bound: EVENTS_BOUND,
                });
            }
        }
        bytes.truncate(read);
        String::from_utf8(bytes).map_err(|_| Error::malformed(&self.path, "it is no UTF-8"))
    }

    /// The file it holds.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The notifier as a source of atomos's event loop, ready when the
    /// kernel says the file changed (`EPOLLPRI`): its holder keeps another
    /// handle of the same notifier and reads it in the callback, which
    /// ends the notification -- a notifier left unread stays ready. A
    /// group removed stays ready for good (kernfs answers `EPOLLERR` and
    /// `EPOLLPRI` once its file is gone): where [`Notifier::read`] says
    /// [`Error::Gone`], the callback removes the source
    /// (`PostAction::Remove`), or the loop wakes for it without end. The
    /// callback fails with `E`.
    #[must_use]
    pub fn into_source<E>(
        notifier: std::rc::Rc<Self>,
    ) -> atomos_event_loop::Generic<std::rc::Rc<Self>, E> {
        atomos_event_loop::Generic::priority(notifier)
    }
}

impl AsFd for Notifier {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

#[cfg(test)]
mod tests {
    //! The readers held to cgroup-v2.rst's forms on texts and stand-in
    //! groups laid as the kernel lays them: a group with every controller,
    //! one with none, the root, a group gone.

    use std::rc::Rc;

    use atomos_syscall_process::control_group::Group;
    use atomos_syscall_process::control_group::pressure::Resource;
    use proptest::prelude::*;

    use super::{
        DeviceIo, GroupEvents, Notifier, Notifying, figures, pressure, read_group_events, read_io,
        read_task_limit_hits,
    };
    use crate::kernel_file::Error;

    /// A pressure file of a group at rest.
    const CALM: &str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
                        full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";

    /// `group` laid with every file a group with every controller has.
    fn lay_whole(group: &Group) {
        std::fs::create_dir_all(group.path()).expect("made");
        let lay =
            |file: &str, text: &str| std::fs::write(group.path().join(file), text).expect("laid");
        lay("cpu.pressure", CALM);
        lay(
            "memory.pressure",
            "some avg10=12.50 avg60=3.00 avg300=0.60 total=900000\n\
             full avg10=8.00 avg60=2.00 avg300=0.40 total=500000\n",
        );
        lay("io.pressure", CALM);
        lay(
            "cpu.stat",
            "usage_usec 9\nuser_usec 5\nsystem_usec 4\nnr_periods 40\nnr_throttled 9\n\
             throttled_usec 120000\n",
        );
        lay(
            "memory.events",
            "low 0\nhigh 12\nmax 3\noom 1\noom_kill 1\noom_group_kill 0\n",
        );
        lay(
            "memory.stat",
            "anon 1\npgscan_kswapd 10\npgscan_direct 20\nworkingset_refault_anon 3\n\
             workingset_refault_file 4\n",
        );
        lay("pids.events", "max 7\n");
        lay(
            "io.stat",
            "259:0 rbytes=4096 wbytes=8192 rios=1 wios=2 dbytes=0 dios=0\n",
        );
        lay("cgroup.events", "populated 1\nfrozen 0\n");
    }

    /// Verifies: REQ-OBSERVE-386, REQ-OBSERVE-384. Technique: partition.
    /// Oracle: specification (cgroup-v2.rst: each file of a group with
    /// every controller).
    #[test]
    fn a_group_s_figures_are_read_from_each_of_its_files() {
        let at = tempfile::tempdir().expect("a directory");
        let group = Group::at(at.path().join("system.slice/build.service"));
        lay_whole(&group);
        let figures = figures(&group).expect("read");
        assert_eq!(
            figures
                .memory
                .and_then(|memory| memory.some)
                .map(|some| some.avg10.hundredths()),
            Some(1250)
        );
        assert_eq!(
            figures
                .processor
                .and_then(|processor| processor.full)
                .map(|full| full.total.as_micros()),
            Some(0)
        );
        assert!(figures.io.is_some());
        assert_eq!(
            figures
                .throttling
                .map(|throttling| (throttling.periods, throttling.throttled)),
            Some((40, 9))
        );
        assert_eq!(
            figures
                .memory_events
                .map(|events| (events.high, events.oom_kill)),
            Some((12, 1))
        );
        assert_eq!(
            figures.reclaim.map(|reclaim| reclaim.scanned_waiting),
            Some(20)
        );
        assert_eq!(figures.task_limit_hits, Some(7));
        assert_eq!(
            figures.devices,
            [DeviceIo {
                device: (259, 0),
                read_bytes: 4096,
                written_bytes: 8192,
                reads: 1,
                writes: 2,
                discarded_bytes: 0,
                discards: 0,
            }]
        );
        assert_eq!(
            figures.events,
            Some(GroupEvents {
                populated: true,
                frozen: false,
            })
        );
        assert_eq!(
            pressure(&group, Resource::Memory)
                .map(|memory| memory.full.map(|full| full.avg60.hundredths()))
                .ok(),
            Some(Some(200))
        );
    }

    /// Verifies: REQ-OBSERVE-386. Technique: partition. Oracle:
    /// specification (a group without the controllers lacks their files;
    /// the root lacks `cgroup.events`: figures it does not have).
    #[test]
    fn a_figure_a_group_lacks_is_none_and_a_group_gone_is_said_gone() {
        let at = tempfile::tempdir().expect("a directory");
        let bare = Group::at(at.path().join("bare"));
        std::fs::create_dir_all(bare.path()).expect("made");
        std::fs::write(
            bare.path().join("cpu.stat"),
            "usage_usec 1\nuser_usec 1\nsystem_usec 0\n",
        )
        .expect("laid");
        let figures = figures(&bare).expect("read");
        assert_eq!(figures, super::Figures::default());
        let gone = Group::at(at.path().join("gone"));
        let said = super::figures(&gone).expect_err("gone");
        assert!(said.is_gone(), "{said:?}");
    }

    /// Verifies: REQ-OBSERVE-386, REQ-OBSERVE-383. Technique:
    /// fault-injection. Oracle: specification (a file not of the kernel's
    /// form is refused with its path, whichever reader reads it).
    #[test]
    fn a_group_s_file_not_of_the_kernel_s_form_is_refused_with_its_path() {
        for (file, text) in [
            ("memory.pressure", "some avg10=1\n"),
            ("cpu.stat", "nr_periods 1\n"),
            ("memory.events", "low 0\n"),
            ("memory.stat", "anon 1\n"),
            ("pids.events", "max x\n"),
            ("io.stat", "8:0 rbytes=1\n"),
            ("cgroup.events", "populated 2\nfrozen 0\n"),
        ] {
            let at = tempfile::tempdir().expect("a directory");
            let group = Group::at(at.path().join("g"));
            lay_whole(&group);
            std::fs::write(group.path().join(file), text).expect("laid");
            let refused = figures(&group).expect_err("refused");
            assert!(
                matches!(&refused, Error::Malformed { path, .. } if path == &group.path().join(file)),
                "{file}: {refused:?}"
            );
        }
        // A file that cannot be read otherwise is said as it was met.
        let at = tempfile::tempdir().expect("a directory");
        let group = Group::at(at.path().join("g"));
        lay_whole(&group);
        std::fs::remove_file(group.path().join("memory.stat")).expect("removed");
        std::fs::create_dir(group.path().join("memory.stat")).expect("made");
        assert!(matches!(figures(&group), Err(Error::File { .. })));
    }

    /// Verifies: REQ-OBSERVE-386, REQ-OBSERVE-383. Technique: partition,
    /// syntax. Oracle: specification (cgroup-v2.rst, "io.stat",
    /// "pids.events", "cgroup.events").
    #[test]
    fn the_small_files_are_read_in_the_kernel_s_form_and_refused_otherwise() {
        let costed = "8:16 rbytes=1 wbytes=2 rios=3 wios=4 dbytes=5 dios=6 cost.vrate=100.00 cost.usage=9\n\
                      253:0 rbytes=0 wbytes=0 rios=0 wios=0 dbytes=0 dios=0\n";
        let devices = read_io(costed).expect("read");
        assert_eq!(
            devices
                .iter()
                .map(|device| device.device)
                .collect::<Vec<_>>(),
            [(8, 16), (253, 0)]
        );
        assert_eq!(devices[0].discards, 6);
        assert_eq!(read_io(""), Ok(Vec::new()));
        for (unread, why) in [
            ("sda rbytes=1\n", "`sda rbytes=1` names no device"),
            ("8:x rbytes=1\n", "`8:x rbytes=1` names no device"),
            ("8:0 rbytes=one\n", "`rbytes=one` is no count"),
            ("8:0 rbytes=+1\n", "`rbytes=+1` is no count"),
            ("+8:0 rbytes=1\n", "`+8:0 rbytes=1` names no device"),
            (
                "8:0 rbytes=1 wbytes=2\n",
                "`8:0 rbytes=1 wbytes=2` lacks one of its six counts",
            ),
        ] {
            assert_eq!(read_io(unread), Err(why.into()), "{unread:?}");
        }
        assert_eq!(read_task_limit_hits("max 0\n"), Ok(0));
        assert_eq!(
            read_task_limit_hits("max.imposed 1\n"),
            Err("it says no `max` as one count".into())
        );
        assert_eq!(
            read_group_events("populated 0\nfrozen 1\n"),
            Ok(GroupEvents {
                populated: false,
                frozen: true,
            })
        );
        assert_eq!(
            read_group_events("populated 1\n"),
            Err("it says no `frozen` as 0 or 1".into())
        );
    }

    /// Verifies: REQ-OBSERVE-386. Technique: partition, boundary. Oracle:
    /// specification (a notifying file read through its own handle from
    /// its start, whole within its bound; a group without it gone).
    #[test]
    fn a_notifier_reads_its_file_through_itself_from_its_start() {
        let at = tempfile::tempdir().expect("a directory");
        let group = Group::at(at.path().join("g"));
        lay_whole(&group);
        let (notifier, first) = Notifier::open(&group, Notifying::GroupEvents).expect("opened");
        assert_eq!(first, "populated 1\nfrozen 0\n");
        assert_eq!(notifier.path(), group.path().join("cgroup.events"));
        std::fs::write(
            group.path().join("cgroup.events"),
            "populated 0\nfrozen 0\n",
        )
        .expect("laid");
        assert_eq!(
            notifier.read().expect("read again"),
            "populated 0\nfrozen 0\n"
        );
        std::fs::write(group.path().join("cgroup.events"), "x".repeat(513)).expect("laid");
        assert!(matches!(
            notifier.read(),
            Err(Error::TooLarge { bound: 512, .. })
        ));
        std::fs::write(group.path().join("cgroup.events"), b"\xff").expect("laid");
        assert!(matches!(notifier.read(), Err(Error::Malformed { .. })));
        let source = Notifier::into_source::<std::io::Error>(Rc::new(notifier));
        assert!(
            std::os::fd::AsFd::as_fd(source.get_ref().as_ref())
                .try_clone_to_owned()
                .is_ok()
        );
        assert_eq!(
            [
                Notifying::GroupEvents,
                Notifying::MemoryEvents,
                Notifying::TaskLimitEvents
            ]
            .map(|notifying| notifying.of(&group)),
            ["cgroup.events", "memory.events", "pids.events"].map(|file| group.path().join(file))
        );
        let bare = Group::at(at.path().join("bare"));
        std::fs::create_dir_all(bare.path()).expect("made");
        assert!(
            Notifier::open(&bare, Notifying::MemoryEvents)
                .expect_err("absent")
                .is_gone()
        );
        // A file that opens and does not read -- a directory in its place
        // -- is said with what the kernel answered.
        std::fs::create_dir(bare.path().join("pids.events")).expect("made");
        assert!(matches!(
            Notifier::open(&bare, Notifying::TaskLimitEvents),
            Err(Error::File { .. })
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-386, REQ-OBSERVE-383. Technique: property.
        /// Oracle: specification (any device line the kernel could write is
        /// read as written).
        #[test]
        fn any_io_stat_the_kernel_could_write_is_read_as_written(
            device in any::<(u32, u32)>(),
            counts in any::<[u64; 6]>(),
        ) {
            let text = format!(
                "{}:{} rbytes={} wbytes={} rios={} wios={} dbytes={} dios={}\n",
                device.0, device.1, counts[0], counts[1], counts[2], counts[3], counts[4], counts[5]
            );
            prop_assert_eq!(read_io(&text), Ok(vec![DeviceIo {
                device,
                read_bytes: counts[0],
                written_bytes: counts[1],
                reads: counts[2],
                writes: counts[3],
                discarded_bytes: counts[4],
                discards: counts[5],
            }]));
        }
    }
}
