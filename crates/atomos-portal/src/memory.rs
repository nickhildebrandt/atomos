// SPDX-License-Identifier: Apache-2.0

//! The Memory Monitor portal, `org.freedesktop.portal.MemoryMonitor`
//! version 1: the signal `LowMemoryWarning`, said to every program on the
//! session's bus when the machine runs short of memory, so that it lets
//! its caches go before the kernel ends a process.
//!
//! **Why it is served.** Under `GIO_USE_PORTALS=1` (decision 0298) GLib
//! takes this portal for its `GMemoryMonitor` wherever the portal's name
//! has an owner, and then hears nothing else: measured on Debian 13's GLib
//! 2.84.4 (the block envportals, 2026-12-30), a portal that does not serve
//! the interface leaves a program warned never.
//!
//! **From the kernel's pressure stall information** (the kernel's
//! `Documentation/accounting/psi.rst`): the machine's
//! `/proc/pressure/memory`, three triggers armed on it by the one trigger
//! of atomos's, `atomos_hardware::pressure::Trigger` (the coordinator's
//! ruling of 2026-12-30), each its own descriptor, which the kernel makes
//! exceptional to read (`EPOLLPRI`) once in each window in which the stall
//! passed its threshold -- the program reads no averages and polls
//! nothing.
//! **A machine at rest tells nothing.** The kernel makes a trigger
//! privileged by its file's opener ([`Opener`]): the system's service
//! manager, which opens the file for the portal, holds `CAP_SYS_RESOURCE`,
//! and its triggers wake for their stall alone -- none at rest, measured
//! on a build VM on 2026-12-30 --, so every wake-up of them is judged and
//! the first warns at once. A file opened by one without the capability
//! makes a trigger that Linux 6.12 wakes soon after its arming with no
//! stall -- once and twice measured on 2026-12-28, at most four times as
//! counted from the kernel's source (the trigger's own documentation) --,
//! whose first four wake-ups are therefore not judged
//! ([`Trigger::judged`]) -- without it, every program of a session would
//! be told memory is short, up to critical, with none short. The levels
//! are GLib's
//! `GMemoryMonitorWarningLevel`, and their stalls, **unverified**, those
//! low-memory-monitor is remembered to write for them -- 70 ms of some
//! tasks' stall in a second for *low*, 100 ms for *medium*, 100 ms of every
//! task's for *critical* -- (its source was not read: none on the build
//! machines, no web in the block's lane), held over two seconds: since
//! Linux 6.5 a process without `CAP_SYS_RESOURCE` may write a trigger only
//! of a window that is a whole number of two seconds, which the
//! privileged trigger keeps, so that the levels are the same whoever opened
//! the file.
//!
//! **Handed by the unit's service manager.** The portal's unit shows it
//! no `/proc` but its own processes (`ProcSubset=pid`, the services'
//! baseline), and lifts nothing of it: systemd opens `/proc/pressure/memory`
//! for it before it starts, once a level, and hands each descriptor by its
//! name ([`Level::word`]; `OpenFile=/proc/pressure/memory:<name>`, three
//! lines -- the kernel takes one trigger an open file), which the program
//! takes at its start ([`handed`]) and arms ([`triggered`]) -- the
//! coordinator's ruling of 2026-12-30, decision 0227 as amended. Each line
//! is `graceful`: on a kernel with no pressure stall information the unit
//! still starts, and the portal says each level it cannot warn of.
//!
//! **The machine's pressure, not the person's group's.** GLib's
//! `GMemoryMonitor` tells a program to let caches go so as to leave room
//! for others: the machine short of memory, whoever waits. A control
//! group's `memory.pressure` says only that the group's own tasks waited,
//! and was measured not to tell it (on build VMs, Linux 6.12, the block
//! envportals' second fix round, 2026-12-30): a person's idle
//! programs whose memory another group's took went from 420 to 153 MB
//! with no microsecond of their stall and no wake-up, and one reading its
//! working set meanwhile stalled 0.48 s in 25 s and woke its trigger
//! once. A group's trigger tells a program that its own group thrashes,
//! which it knows; the machine's tells it that memory is short for any.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_error::said;
use atomos_hardware::kernel_file::Error;
use atomos_hardware::pressure::{Opener, Threshold, Trigger, Watched, Window};
use atomos_journal::Priority;
use atomos_journal::message::portal::PORTAL_MEMORY_UNWATCHED;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::io::Inheritance;

/// The interface.
pub const INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.MemoryMonitor",
);

/// The version served.
pub const VERSION: u32 = 1;

/// How short memory is: the levels `LowMemoryWarning` says, GLib's
/// `GMemoryMonitorWarningLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// 50: programs may let what they can rebuild go.
    Low = 50,
    /// 100: they had better.
    Medium = 100,
    /// 255: the kernel is about to end a process.
    Critical = 255,
}

impl Level {
    /// Every level, from the least.
    pub const ALL: [Self; 3] = [Self::Low, Self::Medium, Self::Critical];

    /// The name the unit's service manager hands its descriptor of the
    /// machine's `/proc/pressure/memory` by (`OpenFile=`'s name,
    /// `LISTEN_FDNAMES`).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Low => "memory-pressure-low",
            Self::Medium => "memory-pressure-medium",
            Self::Critical => "memory-pressure-critical",
        }
    }

    /// Its number on the bus, a byte.
    #[must_use]
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// Which tasks' stall it watches: some tasks' for *low* and *medium*,
    /// every task's at once for *critical*.
    #[must_use]
    pub const fn watched(self) -> Watched {
        match self {
            Self::Low | Self::Medium => Watched::MemorySome,
            Self::Critical => Watched::MemoryFull,
        }
    }

    /// The stall within its two-second window it fires at: twice what
    /// low-memory-monitor writes for a second, the window the kernel allows
    /// a process without privilege.
    #[must_use]
    pub const fn stall(self) -> Duration {
        match self {
            Self::Low => Duration::from_millis(140),
            Self::Medium | Self::Critical => Duration::from_millis(200),
        }
    }
}

/// `PROC_SUPER_MAGIC`, the magic number of procfs (linux/magic.h), the
/// file system every descriptor of `/proc/pressure/memory` is of.
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// The descriptors of the machine's memory pressure file among those the
/// unit's service manager handed the program (`taken`), each by the level
/// its name says. What is not taken is said and closed: a descriptor that
/// names no level, a second of one level, one not of procfs, which no
/// trigger is to be written into; and each level not had is said once,
/// with why -- none handed by its name, or what was handed not taken at
/// all.
pub fn handed(
    taken: Result<Vec<(String, OwnedFd)>, Inheritance>,
    journal: &mut dyn atomos_journal::Journal,
) -> Vec<(Level, File)> {
    let listening = match taken {
        Ok(listening) => listening,
        Err(error) => {
            for level in Level::ALL {
                unwatched(
                    journal,
                    level,
                    format_args!("what the unit handed could not be taken: {}", said(&error)),
                );
            }
            return Vec::new();
        }
    };
    let mut had: Vec<(Level, File)> = Vec::new();
    let mut named = Vec::new();
    for (name, descriptor) in listening {
        let Some(level) = Level::ALL.into_iter().find(|level| level.word() == name) else {
            journal.say(
                Priority::Warning,
                &PORTAL_MEMORY_UNWATCHED,
                format_args!(
                    "the unit handed a descriptor named {name}, which names no level: it is closed"
                ),
            );
            continue;
        };
        if named.contains(&level) {
            journal.say(
                Priority::Warning,
                &PORTAL_MEMORY_UNWATCHED,
                format_args!("the unit handed a second descriptor named {name}: it is closed"),
            );
            continue;
        }
        named.push(level);
        match atomos_syscall::fs::fstatfs(&descriptor) {
            Ok(status) if status.f_type == PROC_SUPER_MAGIC => {
                had.push((level, File::from(descriptor)));
            }
            Ok(status) => unwatched(
                journal,
                level,
                format_args!(
                    "the descriptor handed as {name} is not of /proc but of the file system {:#x}: it is closed",
                    status.f_type
                ),
            ),
            Err(error) => unwatched(
                journal,
                level,
                format_args!(
                    "the file system of the descriptor handed as {name} could not be read: {}",
                    said(&error)
                ),
            ),
        }
    }
    for level in Level::ALL {
        if !named.contains(&level) {
            unwatched(
                journal,
                level,
                format_args!(
                    "the unit handed no descriptor of /proc/pressure/memory named {}",
                    level.word()
                ),
            );
        }
    }
    had
}

/// A trigger of `level` armed on `file`, the machine's memory pressure
/// file handed for it by `opener`: the descriptor the kernel makes
/// exceptional to read when it fires, whose first wake-ups are not judged
/// where `opener` was unprivileged, and are where it was privileged, as
/// the system's service manager is ([`Opener`]).
///
/// # Errors
///
/// What arming it met ([`Trigger::arm_handed`]): a refusal of a window the
/// kernel does not allow the process, a file not opened to be written.
pub fn triggered(file: File, opener: Opener, level: Level) -> Result<Trigger, Error> {
    // Each level's stall lies within its window, so none is refused here;
    // were one not, it would be said as the kernel says a refused trigger.
    let refused = Error::of(
        std::path::Path::new("/proc/pressure/memory"),
        std::io::Error::from(std::io::ErrorKind::InvalidInput),
    );
    let threshold = Threshold::new(level.stall(), Window::Two).ok_or(refused)?;
    Trigger::arm_handed(file, opener, level.watched(), threshold)
}

/// That no warning of `level` is given, and `why`, said once at the start.
pub(crate) fn unwatched(
    journal: &mut dyn atomos_journal::Journal,
    level: Level,
    why: impl std::fmt::Display,
) {
    journal.say(
        Priority::Warning,
        &PORTAL_MEMORY_UNWATCHED,
        format_args!("no warning of level {} is given: {why}", level.number()),
    );
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::os::fd::OwnedFd;

    use atomos_hardware::pressure::{Opener, Watched, Window};
    use atomos_journal::message::portal::PORTAL_MEMORY_UNWATCHED;
    use atomos_journal::{Recorded, Recording};
    use atomos_syscall::io::Inheritance;

    use super::{Level, handed, triggered};

    /// A stand-in of the machine's pressure file, and it opened to be read
    /// and written, as `OpenFile=` hands it.
    fn opened() -> (tempfile::NamedTempFile, File) {
        let laid = tempfile::NamedTempFile::new().expect("a file");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(laid.path())
            .expect("opened");
        (laid, file)
    }

    /// A descriptor of the machine's own pressure file, opened to be read:
    /// of procfs, as the unit hands it; no trigger is written into it.
    fn machine() -> OwnedFd {
        OwnedFd::from(File::open("/proc/pressure/memory").expect("opened"))
    }

    /// What `journal` said of the memory pressure, in order.
    fn said(journal: &Recording) -> Vec<String> {
        journal
            .of(&PORTAL_MEMORY_UNWATCHED)
            .into_iter()
            .map(|said: &Recorded| said.text.clone())
            .collect()
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- each level, each
    /// opener. Oracle: specification -- GLib's `GMemoryMonitorWarningLevel`
    /// (50, 100, 255), psi.rst's trigger `<some|full> <stall us> <window
    /// us>`, the window two seconds, and kernel/sched/psi.c of Linux
    /// 6.12.122: a privileged opener's trigger judged from its first
    /// wake-up, an unprivileged one's after four.
    #[test]
    fn each_level_is_glib_s_number_and_a_trigger_of_a_two_second_window() {
        assert_eq!(Level::ALL.map(Level::number), [50, 100, 255]);
        let written = Level::ALL.map(|level| {
            let (laid, file) = opened();
            let trigger = triggered(file, Opener::Privileged, level).expect("armed");
            assert_eq!(trigger.threshold().window(), Window::Two);
            assert!(trigger.judged(), "{level:?}");
            std::fs::read(laid.path()).expect("read")
        });
        assert_eq!(
            written,
            [
                b"some 140000 2000000\0".to_vec(),
                b"some 200000 2000000\0".to_vec(),
                b"full 200000 2000000\0".to_vec(),
            ]
        );
        assert_eq!(Level::Critical.watched(), Watched::MemoryFull);
        let (_laid, file) = opened();
        let trigger = triggered(file, Opener::Unprivileged, Level::Low).expect("armed");
        assert_eq!(
            (0..5).map(|_| trigger.judged()).collect::<Vec<_>>(),
            [false, false, false, false, true]
        );
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- each level's name, a
    /// name of none, a level handed twice, a level not handed. Oracle:
    /// specification -- decision 0227 as amended: the unit hands
    /// `/proc/pressure/memory` once a level, by
    /// `OpenFile=/proc/pressure/memory:<name>`; decision 0256: what the
    /// portal does not follow is said.
    #[test]
    fn each_level_takes_the_descriptor_handed_by_its_name_and_what_is_not_taken_is_said() {
        assert_eq!(
            Level::ALL.map(Level::word),
            [
                "memory-pressure-low",
                "memory-pressure-medium",
                "memory-pressure-critical",
            ]
        );
        let mut journal = Recording::default();
        let taken = handed(
            Ok(vec![
                ("memory-pressure-critical".to_owned(), machine()),
                ("unknown".to_owned(), machine()),
                ("memory-pressure-low".to_owned(), machine()),
                ("memory-pressure-low".to_owned(), machine()),
            ]),
            &mut journal,
        );
        assert_eq!(
            taken.iter().map(|(level, _)| *level).collect::<Vec<_>>(),
            [Level::Critical, Level::Low]
        );
        assert_eq!(
            said(&journal),
            [
                "the unit handed a descriptor named unknown, which names no level: it is closed",
                "the unit handed a second descriptor named memory-pressure-low: it is closed",
                "no warning of level 100 is given: the unit handed no descriptor of \
                 /proc/pressure/memory named memory-pressure-medium",
            ]
        );
        let mut whole = Recording::default();
        let all = handed(
            Ok(Vec::from(
                Level::ALL.map(|level| (level.word().to_owned(), machine())),
            )),
            &mut whole,
        );
        assert_eq!(all.len(), 3);
        assert_eq!(said(&whole), Vec::<String>::new());
    }

    /// Verifies: REQ-ENV-39. Technique: error guessing -- what the process
    /// was handed taken already; a descriptor of another file system.
    /// Oracle: specification -- decision 0256: what the portal cannot
    /// follow is said, and nothing is armed where it was not the machine's
    /// pressure file (linux/magic.h's `PROC_SUPER_MAGIC`).
    #[test]
    fn what_could_not_be_taken_or_is_not_of_proc_is_said_and_no_level_is_had() {
        let mut journal = Recording::default();
        assert_eq!(handed(Err(Inheritance::Taken), &mut journal).len(), 0);
        assert_eq!(
            said(&journal),
            [50, 100, 255].map(|number| format!(
                "no warning of level {number} is given: what the unit handed could not be \
                 taken: the process took what it was handed already"
            ))
        );
        let (_laid, file) = opened();
        let mut journal = Recording::default();
        let taken = handed(
            Ok(vec![(
                "memory-pressure-medium".to_owned(),
                OwnedFd::from(file),
            )]),
            &mut journal,
        );
        assert_eq!(taken.len(), 0);
        let said = said(&journal);
        assert_eq!(said.len(), 3, "{said:?}");
        assert!(
            said[0].starts_with(
                "no warning of level 100 is given: the descriptor handed as \
                 memory-pressure-medium is not of /proc but of the file system 0x"
            ),
            "{said:?}"
        );
    }

    /// Verifies: REQ-ENV-39. Technique: error guessing. Oracle:
    /// specification -- a descriptor not opened to be written takes no
    /// trigger, and the refusal names the machine's file.
    #[test]
    fn a_file_handed_to_be_read_alone_is_no_trigger() {
        let (laid, _) = opened();
        let read_alone = File::open(laid.path()).expect("opened");
        let refused = triggered(read_alone, Opener::Privileged, Level::Low).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("/proc/pressure/memory"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
