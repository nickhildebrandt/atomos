// SPDX-License-Identifier: Apache-2.0

//! How many of a run's worlds boot beside each other (rule 3.3 of
//! docs/planning/decided.md, roadmap M0.146): as many as the host has room
//! for, by its memory and its processors, measured as the first of them is
//! about to start -- never a number fixed beforehand.
//!
//! - **What a world needs** ([`Need`]) is what its machines are given: each
//!   guest's memory, which its kernel touches whole as it starts -- the
//!   image's kernel clears every page it frees, each of them once as it
//!   boots (`init_on_free`, decision 0102) -- with what QEMU holds beside
//!   it ([`BESIDE_EACH_GUEST`]); and each guest's processors.
//! - **The host's room** ([`Room`]) is the memory its kernel says it could
//!   give without swapping (`MemAvailable`,
//!   [`atomos_hardware::memory::available`]) less what is kept for the
//!   rest of the host ([`KEPT_FOR_THE_HOST`]), and the processors it has to
//!   spare: of those this process may run on -- its affinity and its
//!   control group's quota, as the standard library counts them -- the
//!   share no other program kept busy while the main world ran, from the
//!   processors' time the kernel counts ([`Spent`],
//!   [`atomos_hardware::cputime`]) as the image's test began and as its
//!   worlds of tests of steps are about to start: the time they were idle,
//!   and the time this run spent itself -- its main world's machines, which
//!   have stopped by then, among it. A host whose
//!   processors other programs keep busy has none to spare, however many it
//!   has: on a build VM other lanes kept busy, eight worlds started on its
//!   64 processors each booted at a quarter of its speed, and none came up
//!   before the prober stopped waiting for it (measurement 0435).
//! - **What the run was granted** ([`granted`]): where a CI admitted the
//!   test that runs `atomos test` into memory it counts as that test's --
//!   the acceptance stage admits each of its tests by the most it held
//!   before (measurement 0075) -- the memory is the less of the host's and
//!   the grant, so that the worlds never take memory the CI admitted other
//!   tests into (roadmap M0.491).
//! - **As many at once as both hold** ([`at_once`]), one at the least -- a
//!   host too small for two still takes every world, one after the other --
//!   and never more than there are worlds.
//!
//! The room is measured once, before the first world starts: the worlds'
//! own machines take it as they start, so a later reading would count them
//! twice. What another program starts meanwhile is that program's to leave
//! room for.

use std::ffi::OsString;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use anyhow::{Context as _, Error, anyhow};
use atomos_hardware::cputime::Ticks;
use atomos_hardware::memory::KEPT_FOR_THE_HOST;

/// Where the kernel says what memory it has, and could give.
const MEMINFO: &str = "/proc/meminfo";

/// Where the kernel says what time the processors spent.
const STAT: &str = "/proc/stat";

/// Where the kernel says what time this process spent, with the children
/// it reaped.
const OWN: &str = "/proc/self/stat";

/// What names the memory a CI granted the run, in mebibytes: what its
/// acceptance stage admitted the test that runs `atomos test` by
/// (`ci/legacy.sh`, `ONE_ACCEPTANCE_TEST`).
pub(super) const GRANTED: &str = "ATOMOS_TEST_GRANTED_MEMORY";

/// What QEMU holds beside a guest's memory -- its own code and heap, the
/// firmware's flash, its devices' buffers -- with the guest's TPM: QEMU
/// held 45 to 56 MiB above its guest's memory, the TPM emulator 8 MiB
/// (the gateway's and the prober's machines, measurement 0435); twice that,
/// for what those machines have none of, a display's video memory.
pub(super) const BESIDE_EACH_GUEST: u64 = 128 << 20;

/// What one world asks of the host: the memory and the processors of the
/// machines it boots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Need {
    /// In bytes.
    memory: u64,
    processors: u64,
}

impl Need {
    /// What a world of `machines` needs, each machine by its memory, in
    /// mebibytes, and its processors.
    pub(super) fn of(machines: impl IntoIterator<Item = (NonZeroU64, NonZeroU32)>) -> Self {
        machines
            .into_iter()
            .fold(Self::default(), |need, (memory, processors)| Self {
                memory: need
                    .memory
                    .saturating_add(memory.get().saturating_mul(1 << 20))
                    .saturating_add(BESIDE_EACH_GUEST),
                processors: need.processors.saturating_add(u64::from(processors.get())),
            })
    }
}

/// What the host has room for: the memory it could give the worlds, in
/// bytes -- no more than the run was granted, where it was -- and the
/// processors it has to spare for them, of all it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Room {
    memory: u64,
    processors: u64,
    of: u64,
    /// The memory the run was granted, in bytes, where a CI granted it.
    granted: Option<u64>,
}

impl Room {
    /// The room of the host this process runs on, now, its processors'
    /// time counted from `since` ([`Spent::now`]), within the memory the
    /// run was `granted`, where it was ([`granted`]).
    ///
    /// # Errors
    ///
    /// Where the kernel's account of its memory or of the processors' time
    /// cannot be read, or says nothing of what it could give.
    pub(super) fn of_this_host(since: Spent, granted: Option<u64>) -> Result<Self, Error> {
        let meminfo =
            std::fs::read_to_string(MEMINFO).with_context(|| format!("reading {MEMINFO}"))?;
        let processors = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Ok(Self::of(&meminfo, (since, Spent::now()?), processors)?.within(granted))
    }

    /// The room no more than `granted` bytes of memory hold, where the run
    /// was granted any: the less of the host's and the grant.
    pub(super) fn within(self, granted: Option<u64>) -> Self {
        Self {
            memory: granted.map_or(self.memory, |granted| self.memory.min(granted)),
            granted,
            ..self
        }
    }

    /// The room of a host whose `/proc/meminfo` says `meminfo`, whose
    /// processors' time was `earlier` and is `later`, of which this process
    /// may run on `processors`: those of them the share of the time between
    /// that no other program kept busy holds -- the time they were idle and
    /// the time this run spent itself, together never more than all of it
    /// -- rounded down; all of them where no time passed.
    ///
    /// # Errors
    ///
    /// Where `meminfo` says nothing of what the host could give.
    pub(super) fn of(
        meminfo: &str,
        (earlier, later): (Spent, Spent),
        processors: usize,
    ) -> Result<Self, Error> {
        let available = atomos_hardware::memory::available(meminfo)
            .ok_or_else(|| anyhow!("{MEMINFO} says no MemAvailable, as the kernel writes it"))?;
        let of = u64::try_from(processors).unwrap_or(u64::MAX);
        let idle = u128::from(later.host.idle.saturating_sub(earlier.host.idle));
        let busy = u128::from(later.host.busy.saturating_sub(earlier.host.busy));
        let own = u128::from(later.own.saturating_sub(earlier.own)).min(busy);
        let spare = (u128::from(of) * (idle + own))
            .checked_div(idle + busy)
            .map_or(of, |spare| u64::try_from(spare).unwrap_or(of));
        Ok(Self {
            memory: available.saturating_sub(KEPT_FOR_THE_HOST),
            processors: spare,
            of,
            granted: None,
        })
    }
}

/// The processors' time at a moment, in clock ticks: the host's, busy and
/// idle, and what this process spent itself, with the children it reaped --
/// what [`Room::of_this_host`] counts the processors it has to spare from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Spent {
    pub(super) host: Ticks,
    pub(super) own: u64,
}

impl Spent {
    /// The processors' time as the kernel counts it now.
    ///
    /// # Errors
    ///
    /// Where `/proc/stat` or `/proc/self/stat` cannot be read, or does not
    /// say it as the kernel writes it.
    pub(super) fn now() -> Result<Self, Error> {
        let read =
            |file: &str| std::fs::read_to_string(file).with_context(|| format!("reading {file}"));
        Self::of((&read(STAT)?, &read(OWN)?))
    }

    /// The processors' time `/proc/stat` says, `stat`, with what this
    /// process's `/proc/self/stat` says, `own`.
    ///
    /// # Errors
    ///
    /// Where either does not say it as the kernel writes it.
    pub(super) fn of((stat, own): (&str, &str)) -> Result<Self, Error> {
        let host = atomos_hardware::cputime::read(stat).ok_or_else(|| {
            anyhow!("{STAT} does not begin with the processors' time, as the kernel writes it")
        })?;
        let own = atomos_hardware::cputime::spent(own).ok_or_else(|| {
            anyhow!("{OWN} does not say the process's time, as the kernel writes it")
        })?;
        Ok(Self { host, own })
    }
}

/// The memory a CI granted the run, in bytes, as it says in [`GRANTED`]:
/// none where it says nothing, as where nothing admitted the run -- a
/// person's `atomos test`, a test run by itself. The one place the run
/// learns of a grant: the broker of a host's memory both admissions are to
/// share (brief 05-admissionowners) replaces what this reads, and nothing
/// else.
///
/// # Errors
///
/// Where it says something other than a whole number of mebibytes.
pub(super) fn granted() -> Result<Option<u64>, Error> {
    granted_as(std::env::var_os(GRANTED))
}

/// [`granted`] as `said` says it: none where unset or empty.
fn granted_as(said: Option<OsString>) -> Result<Option<u64>, Error> {
    let Some(said) = said.filter(|said| !said.is_empty()) else {
        return Ok(None);
    };
    said.to_str()
        .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_digit()))
        .and_then(|digits| digits.parse::<u64>().ok())
        .map(|mebibytes| Some(mebibytes.saturating_mul(1 << 20)))
        .ok_or_else(|| {
            anyhow!(
                "{GRANTED} says `{}`: it is mebibytes, a whole number",
                said.display()
            )
        })
}

/// How many of `worlds` worlds, each needing `need`, the host's `room`
/// holds at once: as many as its memory holds and its processors hold,
/// one at the least, and never more than there are.
pub(super) fn at_once(room: Room, need: Need, worlds: usize) -> NonZeroUsize {
    let held = |room: u64, need: u64| room.checked_div(need).unwrap_or(u64::MAX);
    let both = held(room.memory, need.memory).min(held(room.processors, need.processors));
    let held = usize::try_from(both).unwrap_or(usize::MAX).min(worlds);
    NonZeroUsize::new(held).unwrap_or(NonZeroUsize::MIN)
}

/// What the run says of its sizing: how many worlds, beside each other at
/// the most, by the host's `room` and a world's `need`.
pub(super) fn said(room: Room, need: Need, (at_once, worlds): (NonZeroUsize, usize)) -> String {
    format!(
        "{worlds} world{} of tests of steps, {at_once} at once at the most: the host has {}{} \
         and {} of its {} processor{} to spare for them, and each needs {} and {} processor{}",
        if worlds == 1 { "" } else { "s" },
        atomos_output::size(room.memory),
        room.granted.map_or_else(String::new, |granted| format!(
            " (the run was granted {})",
            atomos_output::size(granted)
        )),
        room.processors,
        room.of,
        if room.of == 1 { "" } else { "s" },
        atomos_output::size(need.memory),
        need.processors,
        if need.processors == 1 { "" } else { "s" },
    )
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

    use atomos_hardware::cputime::Ticks;
    use atomos_hardware::memory::KEPT_FOR_THE_HOST;

    use super::{BESIDE_EACH_GUEST, GRANTED, Need, Room, Spent, at_once, granted_as, said};

    const GIB: u64 = 1 << 30;

    /// A world of the image, of `image` mebibytes and `processors`
    /// processors, and the prober, of 1536 mebibytes and one.
    fn world(image: u64, processors: u32) -> Need {
        let mebibytes = |count| NonZeroU64::new(count).expect("more than nought");
        let processors = NonZeroU32::new(processors).expect("more than nought");
        Need::of([
            (mebibytes(image), processors),
            (mebibytes(1536), NonZeroU32::MIN),
        ])
    }

    /// The room of a host with `available` bytes free to give, of which
    /// this process may run on `processors`, all of them idle.
    fn host(available: u64, processors: usize) -> Room {
        Room::of(
            &format!(
                "MemTotal:       263914192 kB\nMemAvailable:   {} kB\n",
                available / 1024
            ),
            (Spent::default(), idle(100)),
            processors,
        )
        .expect("a room")
    }

    /// The processors' time of a host idle for `ticks`, this run having
    /// spent none.
    const fn idle(ticks: u64) -> Spent {
        Spent {
            host: Ticks {
                busy: 0,
                idle: ticks,
            },
            own: 0,
        }
    }

    /// A room of `memory` bytes and `processors` processors to spare, of
    /// as many.
    const fn room(memory: u64, processors: u64) -> Room {
        Room {
            memory,
            processors,
            of: processors,
            granted: None,
        }
    }

    /// Requirement rule 3.3 (roadmap M0.146): a world needs the memory of
    /// each machine it boots and what QEMU holds beside each, and their
    /// processors. Technique: equivalence partitions -- no machine, one,
    /// two -- and the boundary of a count too large to add. Oracle: the
    /// machines' own figures, added by hand.
    #[test]
    fn a_world_needs_its_machines_memory_with_qemu_s_beside_each_and_their_processors() {
        assert_eq!(Need::of([]), Need::default());
        assert_eq!(
            world(2048, 2),
            Need {
                memory: ((2048 + 1536) << 20) + 2 * BESIDE_EACH_GUEST,
                processors: 3,
            }
        );
        let most = NonZeroU64::new(u64::MAX).expect("more than nought");
        let large = Need::of([(most, NonZeroU32::MAX), (most, NonZeroU32::MAX)]);
        assert_eq!(large.memory, u64::MAX, "no count overflows");
        assert_eq!(large.processors, 2 * u64::from(u32::MAX));
    }

    /// Requirement rule 3.3 (roadmap M0.146): the host's room is the memory
    /// its kernel could give less what the rest of the host keeps, and the
    /// processors this process may run on. Technique: boundary values of
    /// the memory around what is kept; and the file saying nothing of it.
    /// Oracle: `proc_meminfo(5)` and the figure kept, by hand.
    #[test]
    fn the_room_is_what_the_kernel_could_give_less_what_the_host_keeps() {
        assert_eq!(host(64 * GIB, 16), room(64 * GIB - KEPT_FOR_THE_HOST, 16));
        assert_eq!(host(KEPT_FOR_THE_HOST, 16).memory, 0);
        assert_eq!(
            host(KEPT_FOR_THE_HOST - 1024, 16).memory,
            0,
            "never below nought"
        );
        assert_eq!(host(KEPT_FOR_THE_HOST + 1024, 1).memory, 1024);
        let unsaid = Room::of(
            "MemTotal:       263914192 kB\n",
            (Spent::default(), Spent::default()),
            16,
        )
        .map_err(|error| atomos_error::said(error.as_ref()));
        assert_eq!(
            unsaid,
            Err("/proc/meminfo says no MemAvailable, as the kernel writes it".to_owned())
        );
    }

    /// Requirement rule 3.3 (roadmap M0.146): the processors the host has
    /// to spare are those of its own the share of the time between two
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
        let meminfo = "MemAvailable:   1048576 kB\n";
        let at = |(busy, idle, own)| Spent {
            host: Ticks { busy, idle },
            own,
        };
        let spare = |earlier: (u64, u64, u64), later: (u64, u64, u64), processors: usize| {
            let room = Room::of(meminfo, (at(earlier), at(later)), processors).expect("a room");
            assert_eq!(room.of, u64::try_from(processors).expect("a count"));
            room.processors
        };
        assert_eq!(spare((10, 10, 0), (10, 110, 0), 64), 64, "all idle");
        assert_eq!(
            spare((10, 10, 0), (110, 10, 0), 64),
            0,
            "all busy by others"
        );
        assert_eq!(
            spare((10, 10, 5), (110, 10, 105), 64),
            64,
            "all busy by this run"
        );
        assert_eq!(spare((0, 0, 0), (75, 25, 0), 64), 16, "a quarter idle");
        assert_eq!(
            spare((0, 0, 0), (75, 25, 25), 64),
            32,
            "a quarter idle, a quarter its own"
        );
        assert_eq!(spare((0, 0, 0), (6, 4, 0), 5), 2, "two fifths of five");
        assert_eq!(
            spare((0, 0, 0), (61, 39, 0), 5),
            1,
            "a share just short of two"
        );
        assert_eq!(
            spare((0, 0, 0), (50, 50, 80), 64),
            64,
            "its own never more than the busy"
        );
        assert_eq!(spare((0, 0, 0), (0, 0, 0), 64), 64, "no time passed");
        assert_eq!(
            spare((10, 10, 9), (5, 5, 3), 64),
            64,
            "counts that went back"
        );
        // build21's processors, other lanes keeping them busy: none spare.
        let before = (
            14_590_110 + 100_603_076 + 20_256_751 + 407_054,
            125_343_485 + 1_008_571,
            0,
        );
        let after = (
            14_590_295 + 100_613_495 + 20_258_961 + 407_055,
            125_343_493 + 1_008_571,
            0,
        );
        assert_eq!(spare(before, after, 64), 0);
        assert_eq!(
            spare((0, 0, 0), (u64::MAX, u64::MAX, 0), usize::MAX),
            u64::MAX / 2
        );
    }

    /// Requirement rule 3.3 (roadmap M0.146): the processors' time is the
    /// host's from `/proc/stat` and the run's own from `/proc/self/stat`,
    /// and either misread is said, naming its file. Technique: partition --
    /// both as the kernel writes them, each malformed. Oracle:
    /// `proc_stat(5)` and `proc_pid_stat(5)`, added by hand.
    #[test]
    fn the_processors_time_is_the_host_s_and_the_run_s_own() {
        let stat = "cpu  1 2 3 4 5 6 7 8 9 10\n";
        let own = "7 (atomos) S 1 2 3 4 5 6 7 8 9 10 40 12 300 7 20 0\n";
        assert_eq!(
            Spent::of((stat, own)).expect("read"),
            Spent {
                host: Ticks {
                    busy: 1 + 2 + 3 + 6 + 7 + 8,
                    idle: 4 + 5,
                },
                own: 40 + 12 + 300 + 7,
            }
        );
        let said = |texts| Spent::of(texts).map_err(|error| atomos_error::said(error.as_ref()));
        assert_eq!(
            said(("intr 1\n", own)),
            Err(
                "/proc/stat does not begin with the processors' time, as the kernel writes it"
                    .to_owned()
            )
        );
        assert_eq!(
            said((stat, "7 (atomos) S 1 2\n")),
            Err(
                "/proc/self/stat does not say the process's time, as the kernel writes it"
                    .to_owned()
            )
        );
    }

    /// Requirement rule 3.3 (roadmap M0.146): the room of the host the run
    /// is on is read from its kernel's account of its memory and of its
    /// processors' time, of the processors this process may run on.
    /// Technique: the one path, against the host's own files. Oracle:
    /// `/proc/meminfo`'s total, which no room exceeds, the standard
    /// library's count of the processors, which none spared exceeds, and a
    /// grant of a mebibyte, which the room is held within (roadmap M0.491).
    #[test]
    fn the_room_of_this_host_is_read_from_its_kernel() {
        let since = Spent::now().expect("the processors' time");
        let room = Room::of_this_host(since, None).expect("a room");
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
        assert!(room.memory <= total * 1024, "{room:?} of {total} kB");
        // And within a grant: never more than the run was granted.
        let granted = Room::of_this_host(since, Some(1 << 20)).expect("a room");
        assert!(granted.memory <= 1 << 20, "{granted:?}");
        assert_eq!(granted.granted, Some(1 << 20));
    }

    /// Requirement roadmap M0.491: where a CI granted the run memory, the
    /// worlds' room is the less of the host's and the grant, and the
    /// sizing says the grant; a grant is a whole number of mebibytes, and
    /// nothing said is no grant. Technique: decision table -- no grant, a
    /// grant below the host's, one above -- and partitions of what the
    /// variable says: unset, empty, a number, the largest, and what is no
    /// number. Oracle: the less of the two, by hand; and the stage's own
    /// `need` in `ci/legacy.sh`, in mebibytes.
    #[test]
    fn the_worlds_take_no_more_memory_than_the_run_was_granted() {
        let host = room(64 * GIB, 16);
        assert_eq!(host.within(None), host);
        let granted = host.within(Some(18 * GIB));
        assert_eq!(
            (granted.memory, granted.granted),
            (18 * GIB, Some(18 * GIB))
        );
        assert_eq!(host.within(Some(100 * GIB)).memory, 64 * GIB);
        assert_eq!(at_once(granted, world(16384, 2), 8).get(), 1);
        assert_eq!(at_once(host, world(16384, 2), 8).get(), 3);
        assert!(
            said(granted, world(16384, 2), (NonZeroUsize::MIN, 8))
                .contains("the host has 18.0 GiB (the run was granted 18.0 GiB) and 16 of"),
            "the grant said"
        );
        let read = |said: Option<&str>| {
            granted_as(said.map(std::ffi::OsString::from))
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        assert_eq!(read(None), Ok(None));
        assert_eq!(read(Some("")), Ok(None));
        assert_eq!(read(Some("18432")), Ok(Some(18 * GIB)));
        assert_eq!(read(Some("0")), Ok(Some(0)));
        assert_eq!(
            read(Some("18446744073709551615")),
            Ok(Some(u64::MAX)),
            "no count overflows"
        );
        for unsaid in ["18 GiB", "-1", "+5", " 5", "1e3", "18446744073709551616"] {
            assert_eq!(
                read(Some(unsaid)),
                Err(format!(
                    "{GRANTED} says `{unsaid}`: it is mebibytes, a whole number"
                )),
                "{unsaid:?}"
            );
        }
    }

    /// Requirement rule 3.3 (roadmap M0.146): as many worlds at once as the
    /// host's memory and its processors both hold, one at the least and
    /// never more than there are -- no number fixed beforehand. Technique:
    /// decision table over what binds -- the memory, the processors, the
    /// count of worlds, nothing at all -- with the boundary of a world that
    /// just fits and one that just does not. Oracle: the division, by hand.
    #[test]
    fn as_many_worlds_run_at_once_as_the_memory_and_the_processors_both_hold() {
        let need = world(2048, 2);
        let fits = |count: u64| count * need.memory;
        let at = |room: Room, worlds: usize| at_once(room, need, worlds).get();
        // The memory binds: three worlds, and a byte short of four.
        let three = room(fits(4) - 1, 64);
        assert_eq!(at(three, 8), 3);
        assert_eq!(
            at(
                Room {
                    memory: fits(4),
                    ..three
                },
                8
            ),
            4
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
        /// Requirement rule 3.3 (roadmap M0.146): whatever the host and the
        /// worlds, the worlds at once are at least one and at most all of
        /// them; where more than one, they fit the room together; and one
        /// more would not, unless every world runs already. Technique:
        /// random rooms, worlds and counts of them, a world's memory up to
        /// 64 GiB. Oracle: the room multiplied back by the count, against
        /// the memory and the processors it has.
        #[test]
        fn the_worlds_at_once_fit_the_room_and_one_more_would_not(
            memory in 0..u64::MAX / 2,
            processors in 0_u64..4096,
            image in 1_u64..65536,
            cores in 1_u32..64,
            worlds in 0_usize..64,
        ) {
            let room = room(memory, processors);
            let need = world(image, cores);
            let count = at_once(room, need, worlds).get();
            proptest::prop_assert!(count >= 1 && count <= worlds.max(1));
            let all = |count: usize| {
                let count = u64::try_from(count).expect("a count");
                count * need.memory <= memory && count * need.processors <= processors
            };
            if count > 1 {
                proptest::prop_assert!(all(count));
            }
            if count < worlds {
                proptest::prop_assert!(!all(count + 1));
            }
        }
    }

    /// Requirement rule 3.3: the run says how it sized its worlds, by what.
    /// Technique: the one form, singular and plural. Oracle: the sentence.
    #[test]
    fn the_sizing_is_said_with_the_room_and_the_need_it_came_from() {
        let busy = Room {
            processors: 40,
            ..room(220 * GIB, 64)
        };
        assert_eq!(
            said(
                busy,
                world(2304, 2),
                (NonZeroUsize::new(8).expect("eight"), 8)
            ),
            "8 worlds of tests of steps, 8 at once at the most: the host has 220.0 GiB and 40 of \
             its 64 processors to spare for them, and each needs 4.0 GiB and 3 processors"
        );
        assert_eq!(
            said(room(GIB, 1), Need::of([]), (NonZeroUsize::MIN, 1)),
            "1 world of tests of steps, 1 at once at the most: the host has 1.0 GiB and 1 of its \
             1 processor to spare for them, and each needs 0 B and 0 processors"
        );
    }
}
