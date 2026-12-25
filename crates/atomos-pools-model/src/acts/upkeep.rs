// SPDX-License-Identifier: Apache-2.0

//! What a pool's upkeep decides and says (Q-287, Q-296): the room each
//! dataset of the state pool keeps, the trim of the disks ZFS can write to
//! and the health of a pool's devices -- read from the pool's state, the
//! one reading of it ([`atomos_zfs_model::state`]) -- and how full its
//! datasets may get ([`atomos_zfs_model::state::Room`]).

use atomos_journal::Priority;
use atomos_zfs_model::state::{self, Device, Health, PoolState};

use super::Told;

/// The room a dataset keeps, as its unit says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// So many bytes.
    Bytes(u64),
    /// A tenth of the pool, at most what the unit says: what journald
    /// takes for a journal it is told nothing about.
    Tenth,
}

impl Room {
    /// The room `word` says: `tenth`, or a number of bytes.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        match word {
            "tenth" => Some(Self::Tenth),
            _ => word.parse().ok().map(Self::Bytes),
        }
    }

    /// Its bytes, on a pool of `size` bytes, a tenth at most `most`.
    #[must_use]
    pub fn bytes(self, size: u64, most: u64) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Tenth => (size / 10).min(most),
        }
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
        told.fail(format!(
            "no disk of the pool {pool} can be written to: nothing is trimmed"
        ));
    } else if trimmed.is_empty() && left.is_empty() {
        told.say(
            Priority::Info,
            format!("no disk of the pool {pool} takes a discard"),
        );
        return told;
    }
    for one in unsupported {
        told.say(
            Priority::Info,
            format!("{one} of the pool {pool} takes no discard: nothing to trim"),
        );
    }
    for one in left {
        told.say(
            Priority::Warning,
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
        told.say(Priority::Info, line);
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
        told.say(Priority::Info, format!("the pool {pool} is healthy"));
        return told;
    }
    told.fail(format!("the pool {pool} is {}", state.health().word()));
    for device in state.troubled() {
        told.fail(troubled(device));
    }
    if state.permanent_errors > 0 {
        told.fail(format!(
            "the pool {pool} lost data in {} places it could not repair",
            state.permanent_errors
        ));
    }
    if let Some((word, message)) = status {
        told.fail(match message {
            Some(message) => format!("ZFS says {word}, explained as {message}"),
            None => format!("ZFS says {word}"),
        });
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
        told.fail(format!(
            "the room of the pool {pool} is said as {} bytes used and {} available",
            room.used, room.available
        ));
        return told;
    };
    let line = format!("the pool {pool} is {percent} % full");
    if percent >= full {
        told.say(Priority::Warning, line);
        told.failing();
    } else {
        told.say(Priority::Info, line);
    }
    told
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_zfs_model::state::{Device, Errors, Health, PoolState, Room as Space, Scan};

    use super::{Room, checked, trimmed, unreserved, watched};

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
            .map(|(priority, line)| (*priority, line.as_str()))
            .collect()
    }

    /// Verifies: REQ-ZFS-11. Technique: equivalence partitioning and
    /// boundary value analysis of a tenth. Oracle: specification (Q-287).
    #[test]
    fn a_room_is_read_and_a_tenth_held_to_its_most() {
        assert_eq!(Room::of("tenth"), Some(Room::Tenth));
        assert_eq!(Room::of("4096"), Some(Room::Bytes(4096)));
        assert_eq!(Room::of("-1"), None);
        assert_eq!(Room::Bytes(4096).bytes(10, 1), 4096);
        assert_eq!(Room::Tenth.bytes(1000, 100), 100);
        assert_eq!(Room::Tenth.bytes(1000, 99), 99);
        assert_eq!(Room::Tenth.bytes(999, 100), 99);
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
            healthy.lines(),
            vec![(Priority::Info, "the pool data is healthy".to_owned())]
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
            .map(|(_, line)| line.as_str())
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
                .all(|(priority, _)| *priority == Priority::Error)
        );
        let faulted = checked(
            "data",
            &pool(Health::Faulted, Errors::default(), 0),
            Some(("ZPOOL_STATUS_CORRUPT_POOL", None)),
        );
        let said: Vec<&str> = faulted
            .lines()
            .iter()
            .map(|(_, line)| line.as_str())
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
            vec![(Priority::Info, "the pool data is 89 % full".to_owned())]
        );
        let at = watched("data", room(90), 90);
        assert!(at.failed());
        assert_eq!(
            at.lines(),
            vec![(Priority::Warning, "the pool data is 90 % full".to_owned())]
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
