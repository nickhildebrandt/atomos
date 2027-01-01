// SPDX-License-Identifier: Apache-2.0

//! How many of a run's worlds boot beside each other (rule 3.3 of
//! docs/planning/decided.md, roadmap M0.491): as many as the host has room
//! for, by its processors and -- where no broker admits the run's machines
//! -- its memory, measured as the first of them is about to start, never a
//! number fixed beforehand.
//!
//! - **What a world needs** ([`Need`]) is what its machines are given: each
//!   one's memory with what its QEMU and its TPM hold of their own beside
//!   it, as the broker reserves it ([`atomos_qemu::reservation::needed`]),
//!   and each one's processors.
//! - **The processors the host has to spare** ([`Room`]): of those this
//!   process may run on -- its affinity and its control group's quota, as
//!   the standard library counts them -- the share no other program kept
//!   busy while the main world ran, from the processors' time the kernel
//!   counts ([`Spent`], [`atomos_syscall_process::processor_ticks`] and
//!   [`atomos_syscall_process::processor_time`]) as the image's
//!   test began and as its worlds of tests of steps are about to start: the
//!   time they were idle, and the time this run spent itself -- its main
//!   world's machines, which have stopped by then, among it. A host whose
//!   processors other programs keep busy has none to spare, however many it
//!   has: on a build VM other lanes kept busy, eight worlds started on its
//!   64 processors each booted at a quarter of its speed, and none came up
//!   before the prober stopped waiting for it (measurement 0435).
//! - **The memory is the broker's**, where the run names one
//!   ([`atomos_qemu::reservation::brokered`]): each world's boot reserves
//!   its machines' in one request before the first of them starts, and
//!   waits there until they fit beside everything else the run admitted
//!   (roadmap M0.493), so the worlds are not counted by it here. Where none
//!   is named -- a person's `atomos test`, a test run by itself -- nothing
//!   reserves it, and the host's room is what it has available
//!   ([`atomos_hardware::free::memory`]: `MemAvailable`, or what
//!   this process's control group may still take, whichever is less).
//! - **As many at once as all of it holds** ([`at_once`]), one at the least
//!   -- a host too small for two still takes every world, one after the
//!   other -- and never more than there are worlds.
//!
//! The room is measured once, before the first world starts: the worlds'
//! own machines take it as they start, so a later reading would count them
//! twice. What another program starts meanwhile is that program's to leave
//! room for, or the broker's to hold back.

use std::num::{NonZeroU32, NonZeroUsize};
use std::path::Path;

use atomos_error::{Context as _, Error};
use atomos_quantity_notation::{Memory, Notation, Rounding};
use atomos_syscall_process::processor_ticks::{self, Ticks};
use atomos_syscall_process::processor_time;

/// Where the kernel says what time the processors spent.
const STAT: &str = "proc/stat";

/// Where the kernel says what time this process spent, with the children
/// it reaped.
const OWN: &str = "proc/self/stat";

/// What one world asks of the host: the memory and the processors of the
/// machines it boots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Need {
    /// In bytes.
    memory: u64,
    processors: u64,
}

impl Need {
    /// What a world of `machines` needs, each machine by the mebibytes it
    /// is reserved at ([`atomos_qemu::reservation::needed`]) and its
    /// processors.
    pub(super) fn of(machines: impl IntoIterator<Item = (u64, NonZeroU32)>) -> Self {
        machines
            .into_iter()
            .fold(Self::default(), |need, (mebibytes, processors)| Self {
                memory: need
                    .memory
                    .saturating_add(mebibytes.saturating_mul(1 << 20)),
                processors: need.processors.saturating_add(u64::from(processors.get())),
            })
    }
}

/// What the host has room for: the memory it could give the worlds, in
/// bytes -- none counted where a broker admits it -- and the processors it
/// has to spare for them, of all it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Room {
    /// None where the run's broker admits the machines' memory.
    memory: Option<u64>,
    processors: u64,
    of: u64,
}

impl Room {
    /// The room of the host this process runs on, now, its processors'
    /// time counted from `since` ([`Spent::now`]) -- its memory counted
    /// only where no broker admits it, `brokered`.
    ///
    /// # Errors
    ///
    /// As [`Room::at`].
    pub(super) fn of_this_host(since: Spent, brokered: bool) -> Result<Self, Error> {
        let processors = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let root = Path::new("/");
        Self::at(root, (since, Spent::at(root)?), processors, brokered)
    }

    /// The room of the machine whose root is `root`, of which this process
    /// may run on `processors`, its processors' time `earlier` and `later`
    /// ([`Room::of`]), and its memory what it has available
    /// ([`atomos_hardware::free::memory`]) -- none counted where it
    /// is `brokered`.
    ///
    /// # Errors
    ///
    /// Where the kernel says nothing of the memory it has available, and
    /// it is not `brokered`.
    pub(super) fn at(
        root: &Path,
        spent: (Spent, Spent),
        processors: usize,
        brokered: bool,
    ) -> Result<Self, Error> {
        let memory = if brokered {
            None
        } else {
            Some(atomos_hardware::free::memory(root).ok().ok_or_else(|| {
                Error::message(format!(
                    "the kernel says nothing of the memory it has available: {} holds no \
                     MemAvailable, or cannot be read",
                    root.join("proc/meminfo").display()
                ))
            })?)
        };
        Ok(Self::of(memory, spent, processors))
    }

    /// The room of `memory` bytes -- none counted where it is none -- on a
    /// host whose processors' time was `earlier` and is `later`, of which
    /// this process may run on `processors`: those of them the share of
    /// the time between that no other program kept busy holds -- the time
    /// they were idle and the time this run spent itself, together never
    /// more than all of it -- rounded down; all of them where no time
    /// passed.
    pub(super) fn of(
        memory: Option<u64>,
        (earlier, later): (Spent, Spent),
        processors: usize,
    ) -> Self {
        let of = u64::try_from(processors).unwrap_or(u64::MAX);
        let all = u128::from(later.host.all.saturating_sub(earlier.host.all));
        let busy = u128::from(later.host.busy.saturating_sub(earlier.host.busy)).min(all);
        let own = u128::from(later.own.saturating_sub(earlier.own)).min(busy);
        let spare = (u128::from(of) * (all - busy + own))
            .checked_div(all)
            .map_or(of, |spare| u64::try_from(spare).unwrap_or(of));
        Self {
            memory,
            processors: spare,
            of,
        }
    }
}

/// The processors' time at a moment, in clock ticks: the host's, busy and
/// in all, and what this process spent itself, with the children it reaped
/// -- what [`Room::of_this_host`] counts the processors it has to spare
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Spent {
    pub(super) host: Ticks,
    pub(super) own: u64,
}

impl Default for Spent {
    fn default() -> Self {
        Self {
            host: Ticks {
                busy: 0,
                all: 0,
                processors: 0,
            },
            own: 0,
        }
    }
}

impl Spent {
    /// The processors' time as the kernel counts it now.
    ///
    /// # Errors
    ///
    /// As [`Spent::at`].
    pub(super) fn now() -> Result<Self, Error> {
        Self::at(Path::new("/"))
    }

    /// The processors' time as the kernel of the machine whose root is
    /// `root` counts it now.
    ///
    /// # Errors
    ///
    /// Where `/proc/stat` or `/proc/self/stat` cannot be read, or does not
    /// say it as the kernel writes it.
    fn at(root: &Path) -> Result<Self, Error> {
        let read = |file: &str| {
            let path = root.join(file);
            std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))
        };
        Self::of((&read(STAT)?, &read(OWN)?))
    }

    /// The processors' time `/proc/stat` says, `stat`, with what this
    /// process's `/proc/self/stat` says, `own`.
    ///
    /// # Errors
    ///
    /// Where either does not say it as the kernel writes it.
    pub(super) fn of((stat, own): (&str, &str)) -> Result<Self, Error> {
        let host = processor_ticks::read(stat).ok_or_else(|| {
            Error::message(format!(
                "/{STAT} does not begin with the processors' time, as the kernel writes it"
            ))
        })?;
        let own = processor_time::process(own)
            .and_then(|process| process.own.checked_add(process.children))
            .ok_or_else(|| {
                Error::message(format!(
                    "/{OWN} does not say the process's time, as the kernel writes it"
                ))
            })?;
        Ok(Self { host, own })
    }
}

/// How many of `worlds` worlds, each needing `need`, the host's `room`
/// holds at once: as many as its memory holds, where it is counted, and its
/// processors hold, one at the least, and never more than there are.
pub(super) fn at_once(room: Room, need: Need, worlds: usize) -> NonZeroUsize {
    let held = |room: u64, need: u64| room.checked_div(need).unwrap_or(u64::MAX);
    let memory = room
        .memory
        .map_or(u64::MAX, |memory| held(memory, need.memory));
    let both = memory.min(held(room.processors, need.processors));
    let held = usize::try_from(both).unwrap_or(usize::MAX).min(worlds);
    NonZeroUsize::new(held).unwrap_or(NonZeroUsize::MIN)
}

/// What the run says of its sizing: how many worlds, beside each other at
/// the most, by the host's `room` and a world's `need`.
pub(super) fn said(room: Room, need: Need, (at_once, worlds): (NonZeroUsize, usize)) -> String {
    let plural = |count: u64| if count == 1 { "" } else { "s" };
    let processors = format!(
        "{} of its {} processor{} to spare for them",
        room.processors,
        room.of,
        plural(room.of),
    );
    let host = room.memory.map_or_else(
        || format!("the host has {processors}"),
        |memory| {
            format!(
                "the host has {} available and {processors}",
                Memory(memory).written_rounded(Rounding::Down, &Notation::ENGLISH)
            )
        },
    );
    format!(
        "{worlds} world{} of tests of steps, {at_once} at once at the most: {host}, and each \
         needs {} and {} processor{}{}",
        plural(u64::try_from(worlds).unwrap_or(u64::MAX)),
        Memory(need.memory).written_rounded(Rounding::Up, &Notation::ENGLISH),
        need.processors,
        plural(need.processors),
        if room.memory.is_none() {
            ", its memory reserved at the run's broker as it boots"
        } else {
            ""
        },
    )
}

/// A machine a boot of the image starts ([`super::Boot::machines`]).
pub(super) struct Starting<'a> {
    /// Its name, as the run says it.
    pub(super) name: &'a str,
    /// The memory it is given.
    pub(super) memory: std::num::NonZeroU64,
    /// The display it shows on.
    pub(super) display: atomos_qemu::machine::Display,
    /// Its processors.
    pub(super) processors: std::num::NonZeroU32,
}

impl Starting<'_> {
    /// What it is reserved at, in mebibytes: all it is given and what its
    /// QEMU holds of its own beside it (`atomos_qemu::reservation::needed`).
    pub(super) fn reserved(&self) -> u64 {
        atomos_qemu::reservation::needed(self.memory, self.display)
    }
}

impl super::Boot<'_> {
    /// The memory of every machine a boot of the image starts, in
    /// mebibytes: the project's other machines beside it, the image and,
    /// where one stands beside it, the prober -- each the whole memory it
    /// is given and what its QEMU holds of its own beside it
    /// (`atomos_qemu::reservation::needed`).
    pub(super) fn planned(&self) -> u64 {
        self.machines()
            .iter()
            .map(Starting::reserved)
            .fold(0, u64::saturating_add)
    }

    /// Every machine a boot of the image starts, by name, with the memory
    /// it is given, the display it shows on and its processors: the
    /// project's other machines beside it, the image and, where one stands
    /// beside it, the prober -- the one list the plan counts too
    /// ([`super::started`]).
    pub(super) fn machines(&self) -> Vec<Starting<'_>> {
        let image = (
            self.display,
            self.memory.unwrap_or(self.carried.memory),
            self.carried.processors,
        );
        super::started(image, self.prober.is_some(), self.neighbours)
            .into_iter()
            .map(|(name, memory, processors, display)| Starting {
                name,
                memory,
                display,
                processors,
            })
            .collect()
    }

    /// The memory of every machine a boot of the image starts
    /// ([`super::Boot::planned`]), reserved in one request at the broker of its run
    /// that `environment` names, where it names one
    /// (`atomos_qemu::reservation`): granted before the first of them
    /// starts, so that a test holding the memory of some of its machines
    /// never waits for the rest, which the test beside it may hold while it
    /// waits in turn: hold and wait.
    pub(super) fn reserved(
        &self,
        environment: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<atomos_qemu::reservation::Reservation, Error> {
        atomos_qemu::reservation::Reservation::named_by(
            (self.planned(), atomos_qemu::reservation::Beside::Apart),
            environment,
        )
        .with_context(|| {
            let named: Vec<String> = self
                .machines()
                .iter()
                .map(|machine| format!("{} {} MiB", machine.name, machine.memory))
                .collect();
            format!(
                "reserving the memory of the machines it boots ({}, each with its QEMU's own)",
                named.join(", ")
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroUsize};

    use atomos_syscall_process::processor_ticks::Ticks;

    use super::{Need, Room, Spent, at_once, said};

    const GIB: u64 = 1 << 30;

    /// A world of the image, reserved at `image` mebibytes with `processors`
    /// processors, and the prober, at 1600 and one.
    fn world(image: u64, processors: u32) -> Need {
        let processors = NonZeroU32::new(processors).expect("more than nought");
        Need::of([(image, processors), (1600, NonZeroU32::MIN)])
    }

    /// The processors' time of `busy` and `all` ticks, this run having
    /// spent `own`.
    const fn at((busy, all, own): (u64, u64, u64)) -> Spent {
        Spent {
            host: Ticks {
                busy,
                all,
                processors: 1,
            },
            own,
        }
    }

    /// A room of `memory` bytes and `processors` processors to spare, of
    /// as many.
    const fn room(memory: u64, processors: u64) -> Room {
        Room {
            memory: Some(memory),
            processors,
            of: processors,
        }
    }

    /// Requirement rule 3.3 (roadmap M0.491): a world needs the memory each
    /// machine it boots is reserved at, and their processors. Technique:
    /// equivalence partitions -- no machine, one, two -- and the boundary of
    /// a count too large to add. Oracle: the machines' own figures, added by
    /// hand.
    #[test]
    fn a_world_needs_its_machines_memory_as_they_are_reserved_and_their_processors() {
        assert_eq!(Need::of([]), Need::default());
        assert_eq!(
            world(2112, 2),
            Need {
                memory: (2112 + 1600) << 20,
                processors: 3,
            }
        );
        let large = Need::of([(u64::MAX, NonZeroU32::MAX), (u64::MAX, NonZeroU32::MAX)]);
        assert_eq!(large.memory, u64::MAX, "no count overflows");
        assert_eq!(large.processors, 2 * u64::from(u32::MAX));
    }

    /// Verifies: REQ-TEST-876 (rule 3.3, roadmap M0.493): the host's room is
    /// the memory it has available where no broker admits the run's machines,
    /// none counted where one does, and the processors this process may run
    /// on. Technique: decision table -- brokered or not -- over a machine's
    /// root whose `/proc/meminfo` says what it has available, and one that
    /// says nothing of it. Oracle: `proc_meminfo(5)`, by hand.
    #[test]
    fn the_room_is_the_memory_available_unless_a_broker_admits_it() {
        let temporary = tempfile::tempdir().expect("a root of its own");
        let root = temporary.path();
        std::fs::create_dir_all(root.join("proc")).expect("its /proc");
        let idle = (at((0, 0, 0)), at((0, 100, 0)));
        let meminfo = root.join("proc/meminfo");
        std::fs::write(
            &meminfo,
            "MemTotal: 263914192 kB\nMemAvailable: 1048576 kB\n",
        )
        .expect("written");
        assert_eq!(
            Room::at(root, idle, 16, false).expect("a room"),
            room(GIB, 16)
        );
        assert_eq!(
            Room::at(root, idle, 16, true).expect("a room"),
            Room {
                memory: None,
                ..room(0, 16)
            }
        );
        std::fs::write(&meminfo, "MemTotal: 263914192 kB\n").expect("written");
        let unsaid =
            Room::at(root, idle, 16, false).map_err(|error| atomos_error::said(error.as_ref()));
        assert_eq!(
            unsaid,
            Err(format!(
                "the kernel says nothing of the memory it has available: {} holds no \
                 MemAvailable, or cannot be read",
                meminfo.display()
            ))
        );
        assert!(
            Room::at(root, idle, 16, true).is_ok(),
            "the broker's memory is not read"
        );
    }

    /// Verifies: REQ-TEST-876 (rule 3.3): the processors the host has to
    /// spare are those of its own the share of the time between two
    /// readings that no other program kept busy holds -- idle, or spent by
    /// this run -- rounded down. Technique: decision table over the time
    /// between -- all idle, all busy by others, all busy by this run, shared,
    /// none at all -- with the boundary of a share that just holds one more
    /// and one that just does not, this run's own counted more than the busy
    /// time, and counts that went back. Oracle: the division, by hand, and
    /// the two readings of a build VM's `/proc/stat` two seconds apart on
    /// 2026-12-26, eight of 12,823 ticks idle.
    #[test]
    fn the_processors_to_spare_are_the_share_no_other_program_kept_busy() {
        let spare = |earlier, later, processors: usize| {
            let room = Room::of(Some(GIB), (at(earlier), at(later)), processors);
            assert_eq!(room.of, u64::try_from(processors).expect("a count"));
            room.processors
        };
        assert_eq!(spare((10, 20, 0), (10, 120, 0), 64), 64, "all idle");
        assert_eq!(
            spare((10, 20, 0), (110, 120, 0), 64),
            0,
            "all busy by others"
        );
        assert_eq!(
            spare((10, 20, 5), (110, 120, 105), 64),
            64,
            "all busy by this run"
        );
        assert_eq!(spare((0, 0, 0), (75, 100, 0), 64), 16, "a quarter idle");
        assert_eq!(
            spare((0, 0, 0), (75, 100, 25), 64),
            32,
            "a quarter idle, a quarter its own"
        );
        assert_eq!(spare((0, 0, 0), (6, 10, 0), 5), 2, "two fifths of five");
        assert_eq!(
            spare((0, 0, 0), (61, 100, 0), 5),
            1,
            "a share just short of two"
        );
        assert_eq!(
            spare((0, 0, 0), (50, 100, 80), 64),
            64,
            "its own never more than the busy"
        );
        assert_eq!(spare((0, 0, 0), (0, 0, 0), 64), 64, "no time passed");
        assert_eq!(
            spare((10, 20, 9), (5, 10, 3), 64),
            64,
            "counts that went back"
        );
        assert_eq!(
            spare((0, 10, 0), (50, 10, 0), 64),
            64,
            "busy counted on while all went back"
        );
        // build21's processors, other lanes keeping them busy: none spare.
        let before = 14_590_110 + 100_603_076 + 20_256_751 + 407_054;
        let after = 14_590_295 + 100_613_495 + 20_258_961 + 407_055;
        let idle = (125_343_485 + 1_008_571, 125_343_493 + 1_008_571);
        assert_eq!(
            spare((before, before + idle.0, 0), (after, after + idle.1, 0), 64),
            0
        );
        assert_eq!(
            spare((0, 0, 0), (u64::MAX / 2, u64::MAX, 0), usize::MAX),
            u64::MAX / 2 + 1,
            "no count overflows"
        );
    }

    /// Requirement rule 3.3 (roadmap M0.491): the processors' time is the
    /// host's from `/proc/stat` and the run's own, with the children it
    /// reaped, from `/proc/self/stat`, by the one reader of each
    /// ([`atomos_syscall_process::processor_ticks`],
    /// [`atomos_syscall_process::processor_time`]), and either misread is said,
    /// naming its file. Technique: partition -- both as the kernel writes
    /// them, each malformed, a process's own and its children's past a
    /// count. Oracle: `proc_stat(5)` and `proc_pid_stat(5)`, added by hand.
    #[test]
    fn the_processors_time_is_the_host_s_and_the_run_s_own() {
        let stat = "cpu  1 2 3 4 5 6 7 8 9 10\ncpu0 1 2 3 4 5 6 7 8 9 10\n";
        let own = "7 (atomos) S 1 2 3 4 5 6 7 8 9 10 40 12 300 7 20 0\n";
        assert_eq!(
            Spent::of((stat, own)).expect("read"),
            at((
                1 + 2 + 3 + 6 + 7 + 8,
                1 + 2 + 3 + 4 + 5 + 6 + 7 + 8,
                40 + 12 + 300 + 7
            ))
        );
        let said = |texts| Spent::of(texts).map_err(|error| atomos_error::said(error.as_ref()));
        assert_eq!(
            said(("intr 1\n", own)),
            Err(
                "/proc/stat does not begin with the processors' time, as the kernel writes it"
                    .to_owned()
            )
        );
        let unread = Err(
            "/proc/self/stat does not say the process's time, as the kernel writes it".to_owned(),
        );
        assert_eq!(said((stat, "7 (atomos) S 1 2\n")), unread);
        let most = u64::MAX;
        assert_eq!(
            said((
                stat,
                &format!("7 (atomos) S 1 2 3 4 5 6 7 8 9 10 {most} 0 1 0 20 0\n")
            )),
            unread,
            "its own and its children's past a count"
        );
    }

    /// Requirement rule 3.3 (roadmap M0.491): the room of the host the run
    /// is on is read from its kernel's account of its memory and of its
    /// processors' time, of the processors this process may run on.
    /// Technique: the one path, brokered and not, against the host's own
    /// files. Oracle: `/proc/meminfo`'s total, which no room exceeds, and
    /// the standard library's count of the processors, which none spared
    /// exceeds.
    #[test]
    fn the_room_of_this_host_is_read_from_its_kernel() {
        let since = Spent::now().expect("the processors' time");
        let room = Room::of_this_host(since, false).expect("a room");
        let processors = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        assert_eq!(room.of, u64::try_from(processors).expect("a count"));
        assert!(room.processors <= room.of, "{room:?}");
        let meminfo = std::fs::read_to_string("/proc/meminfo").expect("/proc/meminfo");
        let total: u64 = meminfo
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))
            .and_then(|rest| rest.trim().strip_suffix(" kB"))
            .and_then(|kibibytes| kibibytes.parse().ok())
            .expect("MemTotal in kB");
        let memory = room.memory.expect("counted without a broker");
        assert!(memory <= total * 1024, "{room:?} of {total} kB");
        let brokered = Room::of_this_host(since, true).expect("a room");
        assert_eq!(brokered.memory, None, "the broker's");
    }

    /// Verifies: REQ-TEST-876 (rule 3.3): as many worlds at once as the
    /// host's memory, where it is counted, and its processors hold, one at
    /// the least and never more than there are -- no number fixed
    /// beforehand. Technique: decision table over what binds -- the memory,
    /// the processors, the count of worlds, nothing at all, the memory left
    /// to the broker -- with the boundary of a world that just fits and one
    /// that just does not. Oracle: the division, by hand.
    #[test]
    fn as_many_worlds_run_at_once_as_the_memory_and_the_processors_both_hold() {
        let need = world(2112, 2);
        let fits = |count: u64| count * need.memory;
        let at = |room: Room, worlds: usize| at_once(room, need, worlds).get();
        // The memory binds: three worlds, and a byte short of four.
        let three = room(fits(4) - 1, 64);
        assert_eq!(at(three, 8), 3);
        assert_eq!(
            at(
                Room {
                    memory: Some(fits(4)),
                    ..three
                },
                8
            ),
            4
        );
        // The broker admits the memory: the processors alone bind.
        assert_eq!(
            at(
                Room {
                    memory: None,
                    ..three
                },
                8
            ),
            8
        );
        assert_eq!(
            at(
                Room {
                    memory: None,
                    ..room(0, 9)
                },
                8
            ),
            3
        );
        // The processors bind: sixteen hold five worlds of three.
        let roomy = room(fits(100), 16);
        assert_eq!(at(roomy, 8), 5);
        assert_eq!(
            at(
                Room {
                    processors: 15,
                    ..roomy
                },
                8
            ),
            5
        );
        assert_eq!(
            at(
                Room {
                    processors: 14,
                    ..roomy
                },
                8
            ),
            4
        );
        // The worlds there are bind.
        assert_eq!(at(room(fits(100), 64), 8), 8);
        assert_eq!(at(room(fits(100), 64), 1), 1);
        // A host with room for none still takes them, one at a time.
        let none = room(0, 0);
        assert_eq!(at(none, 8), 1);
        assert_eq!(at(none, 0), 1);
        // A world that needs nothing is bound by the worlds alone.
        assert_eq!(at_once(none, Need::default(), 3).get(), 3);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TEST-876 (rule 3.3): whatever the host and the
        /// worlds, the worlds at once are at least one and at most all of
        /// them; where more than one, they fit the room together -- its
        /// memory where it is counted; and one more would not, unless every
        /// world runs already. Technique: random rooms, worlds and counts of
        /// them, a world's memory up to 64 GiB, the memory counted or the
        /// broker's. Oracle: the room multiplied back by the count, against
        /// the memory and the processors it has.
        #[test]
        fn the_worlds_at_once_fit_the_room_and_one_more_would_not(
            memory in proptest::option::of(0..u64::MAX / 2),
            processors in 0_u64..4096,
            image in 1_u64..65536,
            cores in 1_u32..64,
            worlds in 0_usize..64,
        ) {
            let room = Room { memory, processors, of: processors };
            let need = world(image, cores);
            let count = at_once(room, need, worlds).get();
            proptest::prop_assert!(count >= 1 && count <= worlds.max(1));
            let all = |count: usize| {
                let count = u64::try_from(count).expect("a count");
                memory.is_none_or(|memory| count * need.memory <= memory)
                    && count * need.processors <= processors
            };
            if count > 1 {
                proptest::prop_assert!(all(count));
            }
            if count < worlds {
                proptest::prop_assert!(!all(count + 1));
            }
        }
    }

    /// Verifies: REQ-TEST-876 (rule 3.3): the run says how it sized its
    /// worlds, by what -- and where the broker admits their memory, that it
    /// does. Technique: the one form, singular and plural, counted and
    /// brokered. Oracle: the sentence.
    #[test]
    fn the_sizing_is_said_with_the_room_and_the_need_it_came_from() {
        let busy = Room {
            processors: 40,
            ..room(220 * GIB, 64)
        };
        let eight = NonZeroUsize::new(8).expect("eight");
        assert_eq!(
            said(busy, world(2496, 2), (eight, 8)),
            "8 worlds of tests of steps, 8 at once at the most: the host has 220\u{a0}GiB available \
             and 40 of its 64 processors to spare for them, and each needs 4\u{a0}GiB and 3 \
             processors"
        );
        assert_eq!(
            said(
                Room {
                    memory: None,
                    ..busy
                },
                world(2496, 2),
                (eight, 8)
            ),
            "8 worlds of tests of steps, 8 at once at the most: the host has 40 of its 64 \
             processors to spare for them, and each needs 4\u{a0}GiB and 3 processors, its memory \
             reserved at the run's broker as it boots"
        );
        assert_eq!(
            said(room(GIB, 1), Need::of([]), (NonZeroUsize::MIN, 1)),
            "1 world of tests of steps, 1 at once at the most: the host has 1\u{a0}GiB available and \
             1 of its 1 processor to spare for them, and each needs 0\u{a0}B and 0 processors"
        );
    }
}
