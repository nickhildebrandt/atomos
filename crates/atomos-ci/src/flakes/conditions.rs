// SPDX-License-Identifier: Apache-2.0

//! The conditions a round of the flakes stage runs its test programs under,
//! a row each, and the draws that order a round and starve a program.
//!
//! A test that depends on the threads it runs beside, the zone the clock is
//! read in, the mask its files are made under, a port another test's socket
//! let go, or the processor a loaded machine gives it now and then is no
//! test of the code alone. The flake hunt of 2026-12-21 (measurement 0154)
//! found each kind by conditions a gate never varies; a round varies them as
//! it did, one row of [`ROWS`] a round, in turn:
//!
//! - the thread count: libtest's own, the processor count; one, which runs
//!   the tests one after another in their order, nothing of another test's
//!   before each but what the process did first; four a processor, which
//!   overcommits;
//! - the zone: UTC, and zones fourteen hours ahead and twelve behind, at a
//!   quarter- and a half-hour, and one whose summer time moves by half an
//!   hour;
//! - the mask of permissions: `022` and `002`;
//! - the network: the machine's, or one of the program's own -- a user and
//!   a network namespace, its loopback up, its ephemeral ports 1,024 -- in
//!   which a port a socket let go is soon another's;
//! - the processor (archreview-r48's X48-P3, the coordinator's of
//!   2026-12-24): starved, a quota of [`STARVED_QUOTA`] of one processor on
//!   the program's own control group (`cpu.max`) in windows drawn from the
//!   run's seed, so that a bound of the clock a test holds where it should
//!   count its own time (§5d rule 35) fails on purpose, in a window the
//!   seed says again, and never only where a loaded machine happened to
//!   stall it;
//! - the temporary directory's file system (strand D of the study
//!   qualityconcept, roadmap M0.100): tmpfs in every row but two, and XFS
//!   and ext4 in a row each -- a directory of the run's own on a place of
//!   that kind ([`Place`]), its kind asserted before a program is given
//!   it, never the host's `TMPDIR`: two tests that held only on tmpfs
//!   passed every gate and failed every round of stage 3, which runs on
//!   XFS (archreview-r93's R93-3);
//! - the descriptors a program may open: a soft limit (`RLIMIT_NOFILE`) of
//!   [`FEW_DESCRIPTORS`], its hard limit unchanged, as systemd gives a
//!   service by default -- a gate's unit gives 524,288, and two tests of
//!   the bus that took their share from the soft limit failed only on the
//!   release machine, which gave 1,024 (archreview-r94's R94-5);
//! - the buses of a test's own: each connection's `Hello` answered after
//!   a delay drawn from the program's seed, up to
//!   [`BUS_DELAY`] (`atomos_testkit::bus`, [`BUS_DELAYS`]), so that a
//!   service's name and a client's first call meet the bus in another
//!   order than the one the test was written in (strand D: seven faults
//!   of a D-Bus call's order);
//! - the temporary directory's depth (archreview of socketroom,
//!   2026-12-31): one at least [`super::places::DEEP`] bytes deep below
//!   the run's, where a test that binds a socket or reads a path back below
//!   a directory of the system's temporary directory fails wherever it
//!   lies -- the release host's deep `TMPDIR` reddened seven such tests at
//!   once (archreview-r128 R128-2) --, which the lint stage's C-SOCKETS-1
//!   finds only within one function, and never through a helper.
//!
//! Every draw -- a round's order, a program's windows -- is made from the
//! run's seed by [`Draw`], the workspace's one seeded stream begun at the
//! seed's hash: the same seed draws the same, so that a run given the seed
//! a failure's run said (`ATOMOS_FLAKES_SEED`, [`super`]) draws its rounds
//! again.

use std::time::Duration;

use atomos_checksum::fnv;
use atomos_syscall_process::control_group::Ceiling;
use atomos_syscall_process::random::Seeded;

/// A round's thread count, as libtest is asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Threads {
    /// libtest's own: the processor count, nothing asked.
    Own,
    /// This many.
    Fixed(usize),
    /// This many a processor.
    PerProcessor(usize),
}

impl Threads {
    /// The `--test-threads` a program is given on a machine of
    /// `processors`, none for libtest's own.
    #[must_use]
    pub fn asked(self, processors: usize) -> Option<usize> {
        match self {
            Self::Own => None,
            Self::Fixed(count) => Some(count),
            Self::PerProcessor(count) => Some(count.saturating_mul(processors.max(1))),
        }
    }
}

/// A row of the conditions.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field for each condition a row sets or leaves as the first row has it, each \
              apart from the others: a row of the table"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Condition {
    /// What it is called, as a failure says its round's conditions.
    pub said: &'static str,
    /// The thread count.
    pub threads: Threads,
    /// The zone, as `TZ` names it.
    pub zone: &'static str,
    /// The mask of permissions.
    pub umask: u32,
    /// Whether the program has a network of its own.
    pub network: bool,
    /// Whether the program is starved in drawn windows.
    pub starved: bool,
    /// The file system its temporary directory is on.
    pub place: Place,
    /// Its soft limit of open files, where the row lowers it.
    pub descriptors: Option<u64>,
    /// Whether its buses of its own answer each connection's `Hello` after
    /// a drawn delay.
    pub bus_delays: bool,
    /// Whether the program's temporary directory lies deep
    /// ([`super::places::DEEP`] bytes and more).
    pub deep: bool,
}

/// The file system a program's temporary directory is on: a place of that
/// kind, where the run makes a directory of its own ([`Place::directory`]).
///
/// Each place is a file system of its own, laid by `ci/host-setup.sh`
/// (`ci/tools.tsv`'s setting `flakes-file-systems`), mode 1777 as `/tmp`
/// is: XFS and ext4 each on a file through a loop device, which a process
/// that is not root may not mount -- the kernel mounts a block device's
/// file system only for the initial user namespace's `CAP_SYS_ADMIN`, and
/// XFS and ext4 are no `FS_USERNS_MOUNT` file system -- so a gate's slot
/// meets them where the machine laid them; tmpfs beside them, and not
/// `/dev/shm`: a path below `/dev` is where the kernel names its disks,
/// which the installer's tests' disk files must not be, and a test that
/// asks for another file system than its temporary directory's takes
/// `/dev/shm` (CONTRIBUTING §5d rule 31). Each path is short: a test's shallow
/// directory below the run's (`atomos_testkit::shallow`) leaves room for a
/// socket's name of 32 bytes in an address of 107 only where the temporary
/// directory is at most 37 bytes long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// tmpfs.
    Memory,
    /// XFS, the release machine's.
    Xfs,
    /// ext4, Debian's own.
    Ext4,
}

impl Place {
    /// Every place, in the order of the rows that first take each.
    pub const ALL: [Self; 3] = [Self::Memory, Self::Xfs, Self::Ext4];

    /// Where it is.
    #[must_use]
    pub fn directory(self) -> &'static str {
        match self {
            Self::Memory => "/srv/flakes-tmpfs",
            Self::Xfs => "/srv/flakes-xfs",
            Self::Ext4 => "/srv/flakes-ext4",
        }
    }

    /// Its file system's name, as `mount(8)` and a failure say it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Memory => "tmpfs",
            Self::Xfs => "xfs",
            Self::Ext4 => "ext4",
        }
    }

    /// Its file system's magic number, as `statfs(2)` says it: `TMPFS_MAGIC`,
    /// `XFS_SUPER_MAGIC`, `EXT4_SUPER_MAGIC` (`linux/magic.h`).
    #[must_use]
    pub fn magic(self) -> i64 {
        match self {
            Self::Memory => 0x0102_1994,
            Self::Xfs => 0x5846_5342,
            Self::Ext4 => 0xef53,
        }
    }
}

/// The most bytes a run's temporary directory's path may take: a test's
/// shallow directory below it, `atomos-<topic>-XXXXXX` with a topic of up
/// to 22 bytes, and a socket's name of 32 below that, are 70 bytes of the
/// 107 of an address (`atomos_testkit::shallow`).
pub const TEMPORARY_LENGTH: usize = 37;

/// The soft limit of open files of the row that lowers it: systemd's
/// default for a service (`DefaultLimitNOFILE=1024:524288`), which the
/// release machine's unit gave its tests.
pub const FEW_DESCRIPTORS: u64 = 1_024;

/// The longest a test's bus waits before it answers a connection's
/// `Hello`, in milliseconds, under the row that delays it: far below a
/// test's wait for an answer (`atomos_testkit::timeout::Timeout::Answer`),
/// so that a test that waits for its answers passes however the delays
/// fall, and one that assumes an order of connections does not.
pub const BUS_DELAY: u64 = 50;

/// The variable that names the seed a program's buses of its own draw
/// their delays from (`atomos_testkit::bus`).
pub const BUS_DELAYS: &str = "ATOMOS_TESTKIT_BUS_DELAYS";

/// The rows, by number from one, as `ATOMOS_FLAKES_ROWS` names them.
pub const ROWS: [Condition; 12] = [
    Condition {
        said: "threads as processors, UTC, umask 022",
        threads: Threads::Own,
        zone: "UTC",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "one thread, Pacific/Kiritimati (UTC+14), umask 002",
        threads: Threads::Fixed(1),
        zone: "Pacific/Kiritimati",
        umask: 0o002,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "four threads a processor, Etc/GMT+12 (UTC-12), umask 022",
        threads: Threads::PerProcessor(4),
        zone: "Etc/GMT+12",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "threads as processors, Asia/Kathmandu (UTC+5:45), umask 002",
        threads: Threads::Own,
        zone: "Asia/Kathmandu",
        umask: 0o002,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "one thread, America/St_Johns (UTC-3:30), umask 022",
        threads: Threads::Fixed(1),
        zone: "America/St_Johns",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "threads as processors, Australia/Lord_Howe (UTC+10:30, summer +11), umask 002, \
               a network of its own with 1,024 ephemeral ports",
        threads: Threads::Own,
        zone: "Australia/Lord_Howe",
        umask: 0o002,
        network: true,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "threads as processors, UTC, umask 022, starved: 1 % of a processor in drawn \
               windows of 0.2 to 2 s",
        threads: Threads::Own,
        zone: "UTC",
        umask: 0o022,
        network: false,
        starved: true,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "threads as processors, UTC, umask 022, the temporary directory on XFS",
        threads: Threads::Own,
        zone: "UTC",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Xfs,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "threads as processors, UTC, umask 022, the temporary directory on ext4",
        threads: Threads::Own,
        zone: "UTC",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Ext4,
        descriptors: None,
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "threads as processors, UTC, umask 022, a soft limit of 1,024 open files",
        threads: Threads::Own,
        zone: "UTC",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: Some(FEW_DESCRIPTORS),
        bus_delays: false,
        deep: false,
    },
    Condition {
        said: "threads as processors, UTC, umask 022, the buses of its own answering each \
               Hello after a drawn delay of up to 50 ms",
        threads: Threads::Own,
        zone: "UTC",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: true,
        deep: false,
    },
    Condition {
        said: "threads as processors, UTC, umask 022, a temporary directory 150 bytes deep",
        threads: Threads::Own,
        zone: "UTC",
        umask: 0o022,
        network: false,
        starved: false,
        place: Place::Memory,
        descriptors: None,
        bus_delays: false,
        deep: true,
    },
];

/// The ephemeral ports of a network of a program's own: 1,024, a 28th of
/// the machine's -- 64, as the hunt's for one program, were spent by the
/// tests that open and close hundreds of connections (measurement 0154).
pub const OWN_PORTS: atomos_task_grammar::programs::Ports = atomos_task_grammar::programs::Ports {
    low: 40_000,
    high: 41_023,
};

/// The quota of a starved window, as `cpu.max` writes it: 1,000
/// microseconds of every 100,000, a hundredth of one processor -- a
/// program given that for two seconds runs about 20 ms of them, as one
/// stalled behind a machine's load does (measurement 0133: the desktop's
/// window tests lost their races with the machine asked four times what
/// it has).
pub const STARVED_QUOTA: Ceiling = Ceiling {
    quota: Some(1_000),
    period: 100_000,
};

/// `cpu.max` between the windows: no quota.
pub const UNSTARVED: Ceiling = Ceiling {
    quota: None,
    period: 100_000,
};

/// The shortest and the longest a starved window lasts.
pub const WINDOW: (Duration, Duration) = (Duration::from_millis(200), Duration::from_secs(2));

/// The shortest and the longest a program runs free before a window, and
/// between two: never starved from its first instant, so that what it does
/// as it starts and what it does under load are both met.
pub const FREE: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(3));

atomos_error::error! {
    /// A word of `ATOMOS_FLAKES_ROWS` that names no row.
    #[error("ATOMOS_FLAKES_ROWS names {word:?}, no row: the rows are 1 to {}", ROWS.len())]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NoRow {
        /// The word.
        pub word: String,
    }
}

/// The rows `named` names, by number from one and a comma between, or
/// every row where it names none.
///
/// # Errors
///
/// [`NoRow`], the word that names no row: not a number, or outside one to
/// the count of [`ROWS`].
pub fn rows(named: Option<&str>) -> Result<Vec<usize>, NoRow> {
    let Some(named) = named.filter(|named| !named.trim().is_empty()) else {
        return Ok((1..=ROWS.len()).collect());
    };
    named
        .split(',')
        .map(|word| {
            word.trim()
                .parse::<usize>()
                .ok()
                .filter(|row| (1..=ROWS.len()).contains(row))
                .ok_or_else(|| NoRow {
                    word: word.trim().to_owned(),
                })
        })
        .collect()
}

/// The row round `round` (from one) of a run over `rows` takes: the next
/// in turn.
#[must_use]
pub fn row_of(rows: &[usize], round: u32) -> usize {
    let at = usize::try_from(round.saturating_sub(1)).unwrap_or(usize::MAX) % rows.len().max(1);
    rows.get(at).copied().unwrap_or(1)
}

/// What round `round` of rows `rows` draws by, beside the run's seed: its
/// row and how many times that row has come round, `<row>.<visit>` -- not
/// the round's number, so that a run of that row alone
/// (`ATOMOS_FLAKES_ROWS`) draws its first round as the whole table drew the
/// row's first visit.
#[must_use]
pub fn visit(rows: &[usize], round: u32) -> String {
    let each = u32::try_from(rows.len().max(1)).unwrap_or(u32::MAX);
    format!(
        "{}.{}",
        row_of(rows, round),
        round.saturating_sub(1) / each + 1
    )
}

/// A generator of draws from a seed's text: the workspace's one seeded
/// stream ([`Seeded`], §5d rule 28) begun at the FNV-1a hash of the text
/// ([`fnv::hash`]) -- no draw of the machine's, so that a seed draws the
/// same on every machine and in every release of the driver that keeps
/// this function.
#[derive(Debug, Clone)]
pub struct Draw(Seeded);

impl Draw {
    /// The draws of `seed`.
    #[must_use]
    pub fn of(seed: &str) -> Self {
        Self(Seeded::new(fnv::hash(seed.as_bytes(), fnv::START)))
    }

    /// A draw below `bound`, none above it; zero for a bound of zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        match bound.checked_sub(1) {
            Some(most) => self.0.up_to(most),
            None => 0,
        }
    }

    /// A duration between the two of `range`, both included to the
    /// millisecond.
    pub fn within(&mut self, (shortest, longest): (Duration, Duration)) -> Duration {
        let low = u64::try_from(shortest.as_millis()).unwrap_or(u64::MAX);
        let high = u64::try_from(longest.as_millis()).unwrap_or(u64::MAX);
        let span = high.saturating_sub(low).saturating_add(1);
        Duration::from_millis(low.saturating_add(self.below(span)))
    }

    /// `items` in an order drawn, each of their orders as likely as any
    /// other ([`Seeded::shuffle`]).
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        self.0.shuffle(items);
    }
}

/// A starved program's windows: when each begins and ends after the
/// program starts, drawn from `seed` until `until`.
#[must_use]
pub fn windows(seed: &str, until: Duration) -> Vec<(Duration, Duration)> {
    let mut draw = Draw::of(seed);
    let mut windows = Vec::new();
    let mut at = Duration::ZERO;
    loop {
        at += draw.within(FREE);
        if at >= until {
            return windows;
        }
        let end = at + draw.within(WINDOW);
        windows.push((at, end));
        at = end;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        BUS_DELAY, BUS_DELAYS, Condition, Draw, FEW_DESCRIPTORS, FREE, NoRow, Place, ROWS,
        TEMPORARY_LENGTH, Threads, WINDOW, row_of, rows, visit, windows,
    };

    /// Verifies: REQ-CI-564. Technique: partition and boundary over the
    /// rows named. Oracle: specification -- every row where none is named,
    /// the rows named in their order, a word outside the table refused.
    #[test]
    fn the_rows_named_are_run_and_a_row_outside_the_table_is_refused() {
        let every: Vec<usize> = (1..=12).collect();
        assert_eq!(rows(None), Ok(every.clone()));
        assert_eq!(rows(Some(" ")), Ok(every));
        assert_eq!(rows(Some("6")), Ok(vec![6]));
        assert_eq!(rows(Some("7, 2")), Ok(vec![7, 2]));
        assert_eq!(
            rows(Some("0")),
            Err(NoRow {
                word: "0".to_owned()
            })
        );
        assert_eq!(
            rows(Some("1,13")),
            Err(NoRow {
                word: "13".to_owned()
            })
        );
        assert_eq!(
            rows(Some("one")),
            Err(NoRow {
                word: "one".to_owned()
            })
        );
        assert_eq!(row_of(&[6], 3), 6);
        assert_eq!(row_of(&[2, 7], 1), 2);
        assert_eq!(row_of(&[2, 7], 2), 7);
        assert_eq!(row_of(&[2, 7], 3), 2);
        assert_eq!(row_of(&[], 1), 1);
        // A round is drawn by its row's visit: the whole table's seventh
        // round is the seventh row's first visit, as a run of that row
        // alone has it in its first round; its nineteenth, the second.
        let all: Vec<usize> = (1..=12).collect();
        assert_eq!(visit(&all, 7), "7.1");
        assert_eq!(visit(&[7], 1), "7.1");
        assert_eq!(visit(&all, 19), visit(&[7], 2));
        assert_eq!(visit(&[2, 7], 3), "2.2");
    }

    /// Verifies: REQ-CI-655, REQ-CI-657. Technique: specification review of the table.
    /// Oracle: measurement 0154's rows and the starved row, each condition
    /// once where it varies.
    #[test]
    fn each_row_varies_what_the_hunt_found_and_the_seventh_starves() {
        assert_eq!(ROWS.len(), 12);
        assert_eq!(ROWS.iter().filter(|row| row.network).count(), 1);
        assert!(ROWS[5].network);
        assert_eq!(ROWS.iter().filter(|row| row.starved).count(), 1);
        assert!(ROWS[6].starved);
        assert_eq!(ROWS[1].threads.asked(64), Some(1));
        assert_eq!(ROWS[2].threads.asked(64), Some(256));
        assert_eq!(ROWS[2].threads.asked(0), Some(4));
        assert_eq!(ROWS[0].threads.asked(64), None);
        assert_eq!(Threads::Fixed(3).asked(8), Some(3));
        let zones: Vec<&str> = ROWS.iter().map(|row| row.zone).collect();
        assert_eq!(
            zones,
            [
                "UTC",
                "Pacific/Kiritimati",
                "Etc/GMT+12",
                "Asia/Kathmandu",
                "America/St_Johns",
                "Australia/Lord_Howe",
                "UTC",
                "UTC",
                "UTC",
                "UTC",
                "UTC",
                "UTC"
            ]
        );
        assert!(ROWS.iter().any(|row| row.umask == 0o002));
        assert!(ROWS.iter().any(|row| row.umask == 0o022));
    }

    /// Verifies: REQ-CI-655. Technique: specification review of the table,
    /// a row a condition. Oracle: strand D of the study qualityconcept --
    /// each condition the escaped faults showed in one row of its own, the
    /// others' as the first row has them, so that a red names it alone:
    /// XFS (R93-3) and ext4 a row each, every other row on tmpfs; a soft
    /// limit of 1,024 open files (R94-5) in one; the buses' delays in one;
    /// a temporary directory 150 bytes deep (R128-2) in one; and each
    /// row's words say what sets it apart.
    #[test]
    fn each_new_condition_is_a_row_of_its_own_and_says_itself() {
        let first = ROWS[0];
        let apart = |row: &Condition| {
            (row.threads, row.zone, row.umask, row.network, row.starved)
                == (
                    first.threads,
                    first.zone,
                    first.umask,
                    first.network,
                    first.starved,
                )
        };
        let of = |place: Place| ROWS.iter().filter(|row| row.place == place).count();
        assert_eq!(
            (of(Place::Memory), of(Place::Xfs), of(Place::Ext4)),
            (10, 1, 1)
        );
        assert!(ROWS[7].place == Place::Xfs && apart(&ROWS[7]) && ROWS[7].said.ends_with("on XFS"));
        assert!(
            ROWS[8].place == Place::Ext4 && apart(&ROWS[8]) && ROWS[8].said.ends_with("on ext4")
        );
        assert_eq!(
            ROWS.iter()
                .filter_map(|row| row.descriptors)
                .collect::<Vec<_>>(),
            [FEW_DESCRIPTORS]
        );
        assert!(
            ROWS[9].descriptors.is_some()
                && apart(&ROWS[9])
                && ROWS[9].said.ends_with("a soft limit of 1,024 open files")
        );
        assert_eq!(ROWS.iter().filter(|row| row.bus_delays).count(), 1);
        assert!(
            ROWS[10].bus_delays
                && apart(&ROWS[10])
                && ROWS[10].said.contains(&format!("up to {BUS_DELAY} ms"))
        );
        assert_eq!(ROWS.iter().filter(|row| row.deep).count(), 1);
        assert!(
            ROWS[11].deep
                && ROWS[11].place == Place::Memory
                && apart(&ROWS[11])
                && ROWS[11]
                    .said
                    .ends_with("a temporary directory 150 bytes deep")
        );
        // Each row's words are its own.
        let words: std::collections::BTreeSet<&str> = ROWS.iter().map(|row| row.said).collect();
        assert_eq!(words.len(), ROWS.len());
        // The buses' delays are the test kit's, by its variable and its
        // longest.
        assert_eq!(BUS_DELAYS, atomos_testkit::bus::DELAYS);
        assert_eq!(
            u128::from(BUS_DELAY),
            atomos_testkit::bus::LONGEST.as_millis()
        );
    }

    /// Verifies: REQ-CI-655. Technique: specification review of the places.
    /// Oracle: `linux/magic.h`'s numbers, and every place's path short
    /// enough that a directory of the run's own below it, sixteen digits
    /// and a letter, keeps a test's sockets within an address.
    #[test]
    fn each_place_is_its_file_system_s_and_short_enough_for_a_socket() {
        let said: Vec<(&str, i64)> = Place::ALL
            .iter()
            .map(|place| (place.word(), place.magic()))
            .collect();
        assert_eq!(
            said,
            [
                ("tmpfs", 0x0102_1994),
                ("xfs", 0x5846_5342),
                ("ext4", 0xef53)
            ]
        );
        for place in Place::ALL {
            assert!(
                place.directory().len() + "/f".len() + 16 <= TEMPORARY_LENGTH,
                "{}",
                place.directory()
            );
        }
    }

    /// Verifies: REQ-CI-655. Technique: known-answer test of the
    /// generator. Oracle: the draws and the order the driver's own FNV-1a
    /// and `SplitMix64` made of these seeds before `Seeded` drew them (develop
    /// 921fb0daf4, worked apart), so that a seed draws what it drew; the
    /// same seed the same, another seed another, and a shuffle keeps every
    /// item.
    #[test]
    fn a_seed_draws_the_same_every_time_and_another_seed_another() {
        let mut draw = Draw::of("c7294a499c/20261224T150000Z");
        assert_eq!(
            [
                draw.below(1000),
                draw.below(1000),
                draw.below(1000),
                draw.below(1000)
            ],
            [693, 101, 311, 403]
        );
        let mut order: Vec<u32> = (0..8).collect();
        Draw::of("order").shuffle(&mut order);
        assert_eq!(order, [3, 7, 2, 0, 6, 4, 1, 5]);
        let words = |seed: &str| {
            let mut draw = Draw::of(seed);
            (0..4).map(|_| draw.below(u64::MAX)).collect::<Vec<_>>()
        };
        assert_eq!(
            words("c7294a499c/20261224T150000Z"),
            words("c7294a499c/20261224T150000Z")
        );
        assert_ne!(words("a"), words("b"));
        // The seed is FNV-1a's of the text, draft-eastlake-fnv's answer for
        // "foobar", and the first word SplitMix64's of it, `Seeded`'s: a
        // seed a run said draws what it drew before the hash was the leaf's
        // and the stream the workspace's one.
        assert_eq!(
            atomos_checksum::fnv::hash(b"foobar", atomos_checksum::fnv::START),
            0x8594_4171_f739_67e8
        );
        let mut foobar = Draw::of("foobar");
        assert_eq!(foobar.0.draw(), 0x5df2_9541_3403_de4f);
        let mut items: Vec<u32> = (0..50).collect();
        Draw::of("order").shuffle(&mut items);
        let mut again: Vec<u32> = (0..50).collect();
        Draw::of("order").shuffle(&mut again);
        assert_eq!(items, again);
        assert_ne!(items, (0..50).collect::<Vec<_>>());
        items.sort_unstable();
        assert_eq!(items, (0..50).collect::<Vec<_>>());
        assert_eq!(Draw::of("x").below(0), 0);
        assert_eq!(Draw::of("x").below(1), 0);
    }

    /// Verifies: REQ-CI-657. Technique: boundary over
    /// the windows' lengths. Oracle: specification -- each window within
    /// its bounds, after a free time within its own, none past the end,
    /// and the same seed the same windows.
    #[test]
    fn a_program_s_windows_are_drawn_within_their_bounds_from_its_seed() {
        let until = Duration::from_secs(60);
        let drawn = windows("seed/7/atomos-a test/one", until);
        assert_ne!(drawn, []);
        assert_eq!(drawn, windows("seed/7/atomos-a test/one", until));
        assert_ne!(drawn, windows("seed/8/atomos-a test/one", until));
        let mut free_since = Duration::ZERO;
        for (begins, ends) in &drawn {
            assert!(*begins >= free_since + FREE.0 && *begins <= free_since + FREE.1);
            let length = ends.saturating_sub(*begins);
            assert!(length >= WINDOW.0 && length <= WINDOW.1);
            assert!(*begins < until);
            free_since = *ends;
        }
        assert_eq!(windows("seed", Duration::from_millis(400)), []);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-655, REQ-CI-657. Technique: property. Oracle: a draw below
        /// a bound is below it, and a duration within a range within it.
        #[test]
        fn every_draw_is_within_its_bound(seed in ".{0,40}", bound in 1u64..10_000, low in 0u64..5_000, span in 0u64..5_000) {
            let mut draw = Draw::of(&seed);
            prop_assert!(draw.below(bound) < bound);
            let range = (Duration::from_millis(low), Duration::from_millis(low + span));
            let within = draw.within(range);
            prop_assert!(within >= range.0 && within <= range.1);
        }
    }
}
