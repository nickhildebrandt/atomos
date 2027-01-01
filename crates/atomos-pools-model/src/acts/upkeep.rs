// SPDX-License-Identifier: Apache-2.0

//! What a pool's upkeep decides and says (Q-287, Q-296): the room each
//! dataset of the state pool keeps, the trim of the disks ZFS can write to
//! and the health of a pool's devices -- read from the pool's state, the
//! one reading of it ([`atomos_zfs_model::state`]) -- and how full its
//! datasets may get beside its headroom ([`atomos_zfs_model::state::Room`],
//! Q-509).

use atomos_journal::Priority;
use atomos_journal::message::pools::{
    POOL_AS_GIVEN, POOL_DISK_NOT_WRITABLE, POOL_FULL, POOL_HEALTHY, POOL_NOT_TRIMMED,
    POOL_ROOM_READ, POOL_ROOM_SHORT, POOL_ROOM_UNREAD, POOL_TRIMMED, POOL_UNHEALTHY,
};
use atomos_zfs_model::state::{self, Device, Health, PoolState};

use super::Told;

/// The room a dataset keeps, as its unit says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// So many bytes.
    Bytes(u64),
    /// The journal's: what journald fills of a filesystem the pool bounds
    /// and the room of its writes above it, for as many journals as the
    /// unit says ([`atomos_journal::room::reservation`]).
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

    /// Its bytes, on a pool of `size` bytes, the journal's for `journals`
    /// journals -- the one reckoning the configuration's claims call too
    /// ([`atomos_journal::room::reservation`]).
    #[must_use]
    pub fn bytes(self, size: u64, journals: u64) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Journal => atomos_journal::room::reservation(size, journals),
        }
    }
}

/// What the check of the room the datasets of the pool `pool` keep says
/// (Q-287): each dataset of `room` -- given its bytes on a pool of `size`
/// bytes for `journals` journals ([`Room::bytes`]) -- and its
/// `reservation` as ZFS read it back, `found` in the same order, none where
/// it could not be read. A dataset that keeps less than it is given, or
/// whose reservation could not be read, is said at the error level, and
/// the check fails; otherwise every one is said kept, at the info level.
#[must_use]
pub fn kept(
    pool: &str,
    (size, journals): (u64, u64),
    room: &[(String, Room)],
    found: &[Option<u64>],
) -> Told {
    let mut told = Told::default();
    let mut held = Vec::new();
    for ((dataset, given), found) in room.iter().zip(found) {
        let bytes = given.bytes(size, journals);
        match found {
            Some(kept) if *kept >= bytes => held.push(format!("{dataset} {kept} of {bytes}")),
            Some(kept) => told.fail(
                &POOL_ROOM_SHORT,
                format!(
                    "{dataset} of the pool {pool} keeps {kept} bytes of its own, less than the \
                     {bytes} it is given"
                ),
            ),
            None => told.fail(
                &POOL_ROOM_SHORT,
                format!(
                    "the reservation of {dataset} of the pool {pool} cannot be read: it is given \
                     {bytes} bytes"
                ),
            ),
        }
    }
    if room.len() != found.len() {
        told.fail(
            &POOL_ROOM_SHORT,
            format!(
                "{} datasets of the pool {pool} are given room, and {} were read",
                room.len(),
                found.len()
            ),
        );
    }
    if !told.failed() {
        told.say(
            Priority::Info,
            &POOL_AS_GIVEN,
            format!(
                "the datasets of the pool {pool} keep the room they are given: {}",
                held.join(", ")
            ),
        );
    }
    told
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

/// What is said of `dataset` of the pool `pool` whose quota of `bytes` ZFS
/// refused for `why`: it is bounded by the pool's room alone.
#[must_use]
pub fn unbounded(pool: &str, dataset: &str, bytes: u64, why: &str) -> String {
    format!(
        "{dataset} is held to no room of its own: its quota of {bytes} bytes on the pool {pool} \
         is refused ({why}), and it may fill what the pool has left"
    )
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
/// dataset's and `headroom` the bytes its headroom keeps (Q-509): how full
/// its datasets are of what is left beside the headroom
/// ([`state::Room::beside`], [`state::Room::percent`]) -- at the warning
/// level, and the watch failed, from `full` per cent on, naming what gives
/// room at once: the headroom's reservation let go, which deleting files
/// does not where a snapshot holds them; a room of nothing, which ZFS never
/// says of a pool imported, at the error level.
#[must_use]
pub fn watched(pool: &str, (room, headroom): (state::Room, u64), full: u64) -> Told {
    let mut told = Told::default();
    let Some(percent) = room.beside(headroom).percent() else {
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
    if percent < full {
        told.say(Priority::Info, &POOL_ROOM_READ, line);
        return told;
    }
    let first = format!(
        "deleting a file frees nothing a snapshot holds: destroy the oldest snapshots its \
         backup already sent (`zfs list -t snapshot -s createtxg -o name,used -r {pool}` \
         lists them, the oldest first), or give it more disks"
    );
    let freed = if headroom == 0 {
        format!("{first}; it keeps no headroom")
    } else {
        let kept = crate::headroom::dataset(pool);
        format!(
            "{first}; only last, as a weakening of its own: `zfs set refreservation=none \
             {kept}` gives its datasets the {headroom} bytes its headroom keeps, and `zfs set \
             refreservation={headroom} {kept}` gives them back to it once there is room"
        )
    };
    told.say(Priority::Warning, &POOL_FULL, format!("{line}: {freed}"));
    told.failing();
    told
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::pools::{POOL_FULL, POOL_ROOM_READ, POOL_UNHEALTHY};
    use atomos_zfs_model::state::{Device, Errors, Health, PoolState, Room as Space, Scan};

    use super::{Room, checked, kept, trimmed, unbounded, unreserved, watched};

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

    /// Verifies: REQ-ZFS-11 and archreview r35 (the journal's room the
    /// one reckoning, for the journals the unit names). Technique:
    /// equivalence partitioning of a room's words, and a decision table of
    /// a pool's size and its journals. Oracle: specification (Q-287,
    /// decisions 0094, 0100).
    #[test]
    fn a_room_is_read_and_the_journal_s_is_the_one_reckoning() {
        assert_eq!(Room::of("journal"), Some(Room::Journal));
        assert_eq!(Room::of("4096"), Some(Room::Bytes(4096)));
        assert_eq!(Room::of("-1"), None);
        assert_eq!(Room::of("tenth"), None);
        // The journal's the one reckoning's, for as many journals as the
        // unit says; any other as written.
        assert_eq!(Room::Bytes(4096).bytes(10, 3), 4096);
        for (size, journals) in [(0, 3), (2 << 30, 3), (2 << 30, 4), (80 << 30, 64)] {
            assert_eq!(
                Room::Journal.bytes(size, journals),
                atomos_journal::room::reservation(size, journals)
            );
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
        // The record's quota refused: what it may then fill.
        assert_eq!(
            unbounded("state", "state/atomos-record", 9, "pool is read-only"),
            "state/atomos-record is held to no room of its own: its quota of 9 bytes on the pool \
             state is refused (pool is read-only), and it may fill what the pool has left"
        );
    }

    /// Verifies: Q-287 and archreview r21/r35 (the room each dataset keeps
    /// read back through ZFS's library, judged by the one reckoning).
    /// Technique: boundary values -- a reservation at what is given and a
    /// byte below it, none read, fewer read than given. Oracle:
    /// specification.
    #[test]
    fn a_dataset_that_keeps_less_room_than_it_is_given_fails_the_check() {
        let size = 2 << 30;
        let journal = atomos_journal::room::reservation(size, 4);
        let room = [
            ("data/atomos-journal".to_owned(), Room::Journal),
            ("data/atomos-keyring".to_owned(), Room::Bytes(64)),
        ];
        let held = kept("data", (size, 4), &room, &[Some(journal), Some(64)]);
        assert!(!held.failed());
        assert_eq!(
            said(&held),
            [(
                Priority::Info,
                format!(
                    "the datasets of the pool data keep the room they are given: \
                     data/atomos-journal {journal} of {journal}, data/atomos-keyring 64 of 64"
                )
                .as_str()
            )]
        );
        let short = kept("data", (size, 4), &room, &[Some(journal - 1), None]);
        assert!(short.failed());
        assert_eq!(
            said(&short),
            [
                (
                    Priority::Error,
                    format!(
                        "data/atomos-journal of the pool data keeps {} bytes of its own, less \
                         than the {journal} it is given",
                        journal - 1
                    )
                    .as_str()
                ),
                (
                    Priority::Error,
                    "the reservation of data/atomos-keyring of the pool data cannot be read: it \
                     is given 64 bytes"
                ),
            ]
        );
        // Fewer read than given: the check never passes on what it did not
        // read.
        let unread = kept("data", (size, 4), &room, &[Some(journal)]);
        assert!(unread.failed());
        // Three journals keep less than four: the count the unit names is
        // the one judged.
        let fewer = atomos_journal::room::reservation(size, 3);
        assert!(fewer < journal);
        assert!(kept("data", (size, 4), &room[..1], &[Some(fewer)]).failed());
        assert!(!kept("data", (size, 3), &room[..1], &[Some(fewer)]).failed());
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

    /// Verifies: REQ-ZFS-11, Q-509. Technique: boundary value analysis of
    /// `full`, with a headroom and without, and a room of nothing. Oracle:
    /// specification (Q-296; the root dataset's `used` and `available`,
    /// of which the headroom's is never the datasets', Q-509; zfs-tuning
    /// §5.1: the warning names the one command that lets it go).
    #[test]
    fn a_pool_as_full_as_its_limit_is_warned_of() {
        let room = |used| Space {
            used,
            available: 100 - used,
        };
        let below = watched("data", (room(89), 0), 90);
        assert!(!below.failed());
        assert_eq!(
            below.lines(),
            vec![(
                Priority::Info,
                &POOL_ROOM_READ,
                "the pool data is 89 % full".to_owned()
            )]
        );
        let at = watched("data", (room(90), 0), 90);
        assert!(at.failed());
        assert_eq!(
            at.lines(),
            vec![(
                Priority::Warning,
                &POOL_FULL,
                "the pool data is 90 % full: deleting a file frees nothing a snapshot holds: \
                 destroy the oldest snapshots its backup already sent (`zfs list -t snapshot -s \
                 createtxg -o name,used -r data` lists them, the oldest first), or give it more \
                 disks; it keeps no headroom"
                    .to_owned()
            )]
        );
        // A tenth kept: 90 bytes for the datasets, of which 80 are 88 %
        // and 81 are 90 %.
        let kept = |used: u64| Space {
            used: 10 + used,
            available: 90 - used,
        };
        assert!(!watched("data", (kept(80), 10), 90).failed());
        let held = watched("data", (kept(81), 10), 90);
        assert!(held.failed());
        assert_eq!(
            said(&held),
            [(
                Priority::Warning,
                "the pool data is 90 % full: deleting a file frees nothing a snapshot holds: \
                 destroy the oldest snapshots its backup already sent (`zfs list -t snapshot -s \
                 createtxg -o name,used -r data` lists them, the oldest first), or give it more \
                 disks; only last, as a weakening of its own: `zfs set refreservation=none \
                 data/atomos-headroom` gives its datasets the 10 bytes its headroom keeps, and \
                 `zfs set refreservation=10 data/atomos-headroom` gives them back to it once \
                 there is room"
            )]
        );
        // The snapshots and the disks first, the headroom's release last,
        // with what gives it back (archreview of poolhardening, finding 3).
        let lines = said(&held);
        let text = lines[0].1;
        let at = |part: &str| text.find(part).unwrap_or_else(|| panic!("{part}: {text}"));
        assert!(at("destroy the oldest snapshots") < at("refreservation=none"));
        assert!(at("refreservation=none") < at("refreservation=10 "));
        let nothing = watched(
            "data",
            (
                Space {
                    used: 0,
                    available: 0,
                },
                0,
            ),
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
