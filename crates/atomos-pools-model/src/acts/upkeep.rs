// SPDX-License-Identifier: Apache-2.0

//! What a pool's upkeep decides and says (Q-287, Q-296): the room each
//! dataset of the state pool keeps, the trim of the disks ZFS can write to
//! and the health of a pool's devices -- read from the pool's state, the
//! one reading of it ([`atomos_zfs_model::state`]) -- and how full its
//! datasets may get ([`atomos_zfs_model::state::Room`]).

use atomos_journal::Priority;
use atomos_journal::message::pools::{
    POOL_DISK_NOT_WRITABLE, POOL_FULL, POOL_HEALTHY, POOL_NOT_TRIMMED, POOL_ROOM_READ,
    POOL_ROOM_UNREAD, POOL_TRIMMED, POOL_UNHEALTHY,
};
use atomos_zfs_model::state::{self, Device, Health, PoolState};

use super::Told;

/// The room a dataset keeps, as its unit says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// So many bytes.
    Bytes(u64),
    /// The journal's: what journald fills of a filesystem the pool bounds
    /// and the room of its writes above it, as the unit's [`Journal`] says.
    Journal,
}

impl Room {
    /// The room `word` says: `journal`, or a number of bytes.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        match word {
            "journal" => Some(Self::Journal),
            _ => word.parse().ok().map(Self::Bytes),
        }
    }

    /// Its bytes, on a pool of `size` bytes, the journal's as `journal`
    /// says.
    #[must_use]
    pub fn bytes(self, size: u64, journal: Journal) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Journal => journal.reservation(size),
        }
    }
}

/// The room the journal's dataset keeps, as its unit says it -- the
/// configuration's rule, `journal_reservation` in atomos-config, each of
/// its bounds handed in its words (decisions 0094, 0100): what journald
/// fills at most, a tenth of a filesystem the pool's size bounds and at
/// most `most` (journald.conf(5), `SystemMaxUse=`), and above it the room
/// of its writes, the pool's `share`th part between `least` and
/// `room_most`, never less than a rotation of every journal at once
/// charges, `rotation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Journal {
    /// The most journald fills, in bytes.
    pub most: u64,
    /// The share of the pool the room of its writes is: one part in so
    /// many, never 0.
    pub share: u64,
    /// The least room of its writes, in bytes.
    pub least: u64,
    /// The most room of its writes for its share, in bytes, never below
    /// `least`.
    pub room_most: u64,
    /// What a rotation of every journal at once charges, in bytes: the
    /// room is never less.
    pub rotation: u64,
}

impl Journal {
    /// The journal's room the words `[most, share, least, room_most,
    /// rotation]` say: none where one is no number, the share is 0, or
    /// the least is above the most.
    #[must_use]
    pub fn of(words: [&str; 5]) -> Option<Self> {
        let [most, share, least, room_most, rotation] = words.map(|word| word.parse::<u64>().ok());
        let journal = Self {
            most: most?,
            share: share?,
            least: least?,
            room_most: room_most?,
            rotation: rotation?,
        };
        (journal.share > 0 && journal.least <= journal.room_most).then_some(journal)
    }

    /// The room the journal's dataset keeps on a pool of `size` bytes.
    #[must_use]
    pub fn reservation(self, size: u64) -> u64 {
        let filled = (size / 10).min(self.most);
        let room = (size / self.share)
            .clamp(self.least, self.room_most)
            .max(self.rotation);
        filled + room
    }
}

/// What a reservation of `bytes` refused to the dataset `dataset` of the
/// pool `pool` says, with ZFS's reason `why`: the pool's room it lacks
/// where ZFS refused it for that (`roomless`), and the refusal alone where
/// it refused it for anything else -- a pool imported read-only among them.
#[must_use]
pub fn unreserved(pool: &str, dataset: &str, bytes: u64, (roomless, why): (bool, &str)) -> String {
    if roomless {
        format!(
            "{dataset} keeps no room of its own: the pool {pool} has not {bytes} bytes left for \
             it ({why})"
        )
    } else {
        format!(
            "{dataset} keeps no room of its own: its reservation of {bytes} bytes is refused ({why})"
        )
    }
}

/// What the trim of the pool `pool` says: of the leaves ZFS can write to,
/// those `trimmed` and those `unsupported` -- which take no discard, and
/// fail nothing --, and those `left` that it cannot write to, each said at
/// the warning level and left to the health check, which fails for them.
/// A pool none of whose disks takes a discard is said as that alone; one
/// with no disk ZFS can write to fails.
#[must_use]
pub fn trimmed(
    pool: &str,
    (trimmed, unsupported): (&[String], &[String]),
    left: &[Device],
) -> Told {
    let mut told = Told::default();
    if trimmed.is_empty() && unsupported.is_empty() {
        told.fail(
            &POOL_NOT_TRIMMED,
            format!("no disk of the pool {pool} can be written to: nothing is trimmed"),
        );
    } else if trimmed.is_empty() && left.is_empty() {
        told.say(
            Priority::Info,
            &POOL_TRIMMED,
            format!("no disk of the pool {pool} takes a discard"),
        );
        return told;
    }
    for one in unsupported {
        told.say(
            Priority::Info,
            &POOL_TRIMMED,
            format!("{one} of the pool {pool} takes no discard: nothing to trim"),
        );
    }
    for one in left {
        told.say(
            Priority::Warning,
            &POOL_DISK_NOT_WRITABLE,
            format!(
                "{} of the pool {pool} is {} and cannot be written to: left to the health check",
                name(one),
                one.health.word()
            ),
        );
    }
    if !trimmed.is_empty() {
        let line = if unsupported.is_empty() && left.is_empty() {
            format!("the pool {pool}'s disks are trimmed")
        } else {
            format!("the pool {pool}'s disks {} are trimmed", trimmed.join(", "))
        };
        told.say(Priority::Info, &POOL_TRIMMED, line);
    }
    told
}

/// What the check of the pool `pool`'s health says, `state` its state and
/// `status` why it is as it is where ZFS says something is wrong, as
/// `zpool status -x` counts it -- its status's name and the message ID of
/// ZFS's knowledge base that explains it: healthy, at the info level;
/// otherwise its health, each device that is not online or met an error,
/// the data it lost and ZFS's status, each at the error level, and the
/// check failed.
#[must_use]
pub fn checked(pool: &str, state: &PoolState, status: Option<(&str, Option<&str>)>) -> Told {
    let mut told = Told::default();
    if state.healthy() && status.is_none() {
        told.say(
            Priority::Info,
            &POOL_HEALTHY,
            format!("the pool {pool} is healthy"),
        );
        return told;
    }
    told.fail(
        &POOL_UNHEALTHY,
        format!("the pool {pool} is {}", state.health().word()),
    );
    for device in state.troubled() {
        told.fail(&POOL_UNHEALTHY, troubled(device));
    }
    if state.permanent_errors > 0 {
        told.fail(
            &POOL_UNHEALTHY,
            format!(
                "the pool {pool} lost data in {} places it could not repair",
                state.permanent_errors
            ),
        );
    }
    if let Some((word, message)) = status {
        told.fail(
            &POOL_UNHEALTHY,
            match message {
                Some(message) => format!("ZFS says {word}, explained as {message}"),
                None => format!("ZFS says {word}"),
            },
        );
    }
    told
}

/// A device's name: its path, or its type where it has none.
fn name(device: &Device) -> &str {
    device.path.as_deref().unwrap_or(&device.kind)
}

/// What is said of a device that is not online or met an error.
fn troubled(device: &Device) -> String {
    let name = name(device);
    let errors = device.errors;
    let health = if device.health == Health::Online {
        String::new()
    } else {
        format!("{}, ", device.health.word())
    };
    format!(
        "{name} is {health}with {} read, {} write and {} checksum errors",
        errors.read, errors.write, errors.checksum
    )
}

/// What the watch over the pool `pool`'s room says, `room` its root
/// dataset's, as full as [`state::Room::percent`] says: at the warning
/// level, and the watch failed, from `full` per cent on; a room of
/// nothing, which ZFS never says of a pool imported, at the error level.
#[must_use]
pub fn watched(pool: &str, room: state::Room, full: u64) -> Told {
    let mut told = Told::default();
    let Some(percent) = room.percent() else {
        told.fail(
            &POOL_ROOM_UNREAD,
            format!(
                "the room of the pool {pool} is said as {} bytes used and {} available",
                room.used, room.available
            ),
        );
        return told;
    };
    let line = format!("the pool {pool} is {percent} % full");
    if percent >= full {
        told.say(Priority::Warning, &POOL_FULL, line);
        told.failing();
    } else {
        told.say(Priority::Info, &POOL_ROOM_READ, line);
    }
    told
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::pools::{POOL_FULL, POOL_ROOM_READ, POOL_UNHEALTHY};
    use atomos_zfs_model::state::{Device, Errors, Health, PoolState, Room as Space, Scan};

    use super::{Journal, Room, checked, trimmed, unreserved, watched};

    /// A pool `data` whose one disk is `health` with `errors`, and that
    /// lost data in `lost` places.
    fn pool(health: Health, errors: Errors, lost: u64) -> PoolState {
        let disk = Device {
            kind: "disk".to_owned(),
            path: Some("/dev/vda1".to_owned()),
            health,
            errors,
            children: Vec::new(),
        };
        PoolState {
            name: "data".to_owned(),
            guid: 7,
            root: Device {
                kind: "root".to_owned(),
                path: None,
                health,
                errors: Errors::default(),
                children: vec![disk],
            },
            scan: Scan::None,
            permanent_errors: lost,
        }
    }

    /// What `told` said, line by line, each with its level.
    fn said(told: &super::Told) -> Vec<(Priority, &str)> {
        told.lines()
            .iter()
            .map(|(priority, _, line)| (*priority, line.as_str()))
            .collect()
    }

    /// Verifies: REQ-ZFS-11. Technique: equivalence partitioning and
    /// boundary value analysis of the journal's room at each of its
    /// bounds. Oracle: specification (Q-287, decisions 0094, 0100).
    #[test]
    fn a_room_is_read_and_the_journal_s_held_to_its_bounds() {
        assert_eq!(Room::of("journal"), Some(Room::Journal));
        assert_eq!(Room::of("4096"), Some(Room::Bytes(4096)));
        assert_eq!(Room::of("-1"), None);
        assert_eq!(Room::of("tenth"), None);
        let journal = Journal::of(["100", "10", "5", "20", "0"]).expect("a journal's room");
        assert_eq!(
            journal,
            Journal {
                most: 100,
                share: 10,
                least: 5,
                room_most: 20,
                rotation: 0
            }
        );
        assert_eq!(Room::Bytes(4096).bytes(10, journal), 4096);
        // A tenth and the least room; a tenth and a share; the most of
        // both.
        assert_eq!(Room::Journal.bytes(40, journal), 4 + 5);
        assert_eq!(Room::Journal.bytes(150, journal), 15 + 15);
        assert_eq!(Room::Journal.bytes(999, journal), 99 + 20);
        assert_eq!(Room::Journal.bytes(1000, journal), 100 + 20);
        assert_eq!(Room::Journal.bytes(5000, journal), 100 + 20);
        // A rotation above the room's most: the rotation's.
        let rotated = Journal {
            rotation: 33,
            ..journal
        };
        assert_eq!(Room::Journal.bytes(5000, rotated), 100 + 33);
        assert_eq!(Room::Journal.bytes(0, rotated), 33);
        for refused in [
            ["100", "0", "5", "20", "0"],
            ["100", "10", "21", "20", "0"],
            ["many", "10", "5", "20", "0"],
            ["100", "10", "5", "20", "-1"],
        ] {
            assert_eq!(Journal::of(refused), None, "{refused:?}");
        }
        assert_eq!(
            unreserved("state", "state/j", 9, (true, "no room (EZFS_PROPSPACE)")),
            "state/j keeps no room of its own: the pool state has not 9 bytes left for it (no \
             room (EZFS_PROPSPACE))"
        );
        // Refused for anything but the pool's room, it is never said as
        // that.
        assert_eq!(
            unreserved(
                "state",
                "state/j",
                9,
                (false, "pool is read-only (EZFS_POOLREADONLY)")
            ),
            "state/j keeps no room of its own: its reservation of 9 bytes is refused (pool is \
             read-only (EZFS_POOLREADONLY))"
        );
    }

    /// Verifies: REQ-ZFS-11. Technique: equivalence partitioning of a
    /// pool's health, its devices' errors, its lost data and ZFS's status.
    /// Oracle: specification (Q-296).
    #[test]
    fn a_pool_is_said_healthy_or_each_trouble_is_said_at_the_error_level() {
        let healthy = checked("data", &pool(Health::Online, Errors::default(), 0), None);
        assert!(!healthy.failed());
        assert_eq!(
            said(&healthy),
            [(Priority::Info, "the pool data is healthy")]
        );
        let errors = Errors {
            read: 1,
            write: 2,
            checksum: 3,
        };
        let troubled = checked(
            "data",
            &pool(Health::Online, errors, 4),
            Some(("ZPOOL_STATUS_FAILING_DEV", Some("ZFS-8000-9P"))),
        );
        assert!(troubled.failed());
        let said: Vec<&str> = troubled
            .lines()
            .iter()
            .map(|(_, _, line)| line.as_str())
            .collect();
        assert_eq!(
            said,
            [
                "the pool data is ONLINE",
                "/dev/vda1 is with 1 read, 2 write and 3 checksum errors",
                "the pool data lost data in 4 places it could not repair",
                "ZFS says ZPOOL_STATUS_FAILING_DEV, explained as ZFS-8000-9P",
            ]
        );
        assert!(
            troubled
                .lines()
                .iter()
                .all(|(priority, message, _)| *priority == Priority::Error
                    && **message == POOL_UNHEALTHY)
        );
        let faulted = checked(
            "data",
            &pool(Health::Faulted, Errors::default(), 0),
            Some(("ZPOOL_STATUS_CORRUPT_POOL", None)),
        );
        let said: Vec<&str> = faulted
            .lines()
            .iter()
            .map(|(_, _, line)| line.as_str())
            .collect();
        assert_eq!(
            said,
            [
                "the pool data is FAULTED",
                "/dev/vda1 is FAULTED, with 0 read, 0 write and 0 checksum errors",
                "ZFS says ZPOOL_STATUS_CORRUPT_POOL",
            ]
        );
        let lost = checked("data", &pool(Health::Online, Errors::default(), 1), None);
        assert!(lost.failed());
        assert_eq!(
            self::said(&lost),
            [
                (Priority::Error, "the pool data is ONLINE"),
                (
                    Priority::Error,
                    "the pool data lost data in 1 places it could not repair"
                ),
            ]
        );
    }

    /// Verifies: REQ-ZFS-8. Technique: equivalence partitioning of what
    /// each leaf's trim did. Oracle: specification (the trim of
    /// 2026-12-22: the disks ZFS can write to named, a disk without
    /// discard said and no failure, the rest left to the health check).
    #[test]
    fn a_trim_says_each_disk_it_could_not_trim_and_fails_only_with_none_to_write_to() {
        let disks =
            |names: &[&str]| -> Vec<String> { names.iter().map(|one| (*one).to_owned()).collect() };
        let whole = trimmed("data", (&disks(&["/dev/vdb1", "/dev/vdc1"]), &[]), &[]);
        assert!(!whole.failed());
        assert_eq!(
            said(&whole),
            [(Priority::Info, "the pool data's disks are trimmed")]
        );
        let none = trimmed("data", (&[], &disks(&["/dev/vdb1", "/dev/vdc1"])), &[]);
        assert!(!none.failed());
        assert_eq!(
            said(&none),
            [(Priority::Info, "no disk of the pool data takes a discard")]
        );
        let absent = Device {
            kind: "disk".to_owned(),
            path: None,
            health: Health::Unavailable,
            errors: Errors::default(),
            children: Vec::new(),
        };
        let mixed = trimmed(
            "data",
            (&disks(&["/dev/vdb1"]), &disks(&["/dev/vdd1"])),
            std::slice::from_ref(&absent),
        );
        assert!(!mixed.failed());
        assert_eq!(
            said(&mixed),
            [
                (
                    Priority::Info,
                    "/dev/vdd1 of the pool data takes no discard: nothing to trim"
                ),
                (
                    Priority::Warning,
                    "disk of the pool data is UNAVAIL and cannot be written to: left to the health check"
                ),
                (
                    Priority::Info,
                    "the pool data's disks /dev/vdb1 are trimmed"
                ),
            ]
        );
        let unsupported_beside_absent = trimmed(
            "data",
            (&[], &disks(&["/dev/vdb1"])),
            std::slice::from_ref(&absent),
        );
        assert!(!unsupported_beside_absent.failed());
        assert_eq!(unsupported_beside_absent.lines().len(), 2);
        let nothing = trimmed("data", (&[], &[]), &[absent]);
        assert!(nothing.failed());
        assert_eq!(
            said(&nothing)[0],
            (
                Priority::Error,
                "no disk of the pool data can be written to: nothing is trimmed"
            )
        );
    }

    /// Verifies: REQ-ZFS-11. Technique: boundary value analysis of `full`,
    /// and a room of nothing. Oracle: specification (Q-296; the root
    /// dataset's `used` and `available`).
    #[test]
    fn a_pool_as_full_as_its_limit_is_warned_of() {
        let room = |used| Space {
            used,
            available: 100 - used,
        };
        let below = watched("data", room(89), 90);
        assert!(!below.failed());
        assert_eq!(
            below.lines(),
            vec![(
                Priority::Info,
                &POOL_ROOM_READ,
                "the pool data is 89 % full".to_owned()
            )]
        );
        let at = watched("data", room(90), 90);
        assert!(at.failed());
        assert_eq!(
            at.lines(),
            vec![(
                Priority::Warning,
                &POOL_FULL,
                "the pool data is 90 % full".to_owned()
            )]
        );
        let nothing = watched(
            "data",
            Space {
                used: 0,
                available: 0,
            },
            90,
        );
        assert!(nothing.failed());
        assert_eq!(
            said(&nothing),
            [(
                Priority::Error,
                "the room of the pool data is said as 0 bytes used and 0 available"
            )]
        );
    }
}
