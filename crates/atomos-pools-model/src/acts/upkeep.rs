// SPDX-License-Identifier: Apache-2.0

//! What a pool's upkeep decides and says (Q-287, Q-296): the room each
//! dataset of the state pool keeps, the trim of the disks ZFS can write to
//! and the health of a pool's devices -- read from the pool's state, the
//! one reading of it ([`atomos_zfs_model::state`]) -- and how full its
//! datasets may get beside its headroom and their reservations
//! ([`atomos_zfs_model::state::Filled`], Q-509).

use atomos_journal::Priority;
use atomos_journal::message::pools::{
    POOL_DISK_NOT_WRITABLE, POOL_FULL, POOL_HEALTHY, POOL_NOT_TRIMMED, POOL_PROMISED,
    POOL_ROOM_READ, POOL_ROOM_UNREAD,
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
            Some(kept) => crate::journal::room_short(
                &mut told,
                format!(
                    "{dataset} of the pool {pool} keeps {kept} bytes of its own, less than the \
                     {bytes} it is given"
                ),
            ),
            None => crate::journal::room_short(
                &mut told,
                format!(
                    "the reservation of {dataset} of the pool {pool} cannot be read: it is given \
                     {bytes} bytes"
                ),
            ),
        }
    }
    if room.len() != found.len() {
        crate::journal::room_short(
            &mut told,
            format!(
                "{} datasets of the pool {pool} are given room, and {} were read",
                room.len(),
                found.len()
            ),
        );
    }
    if !told.failed() {
        crate::journal::as_given(
            &mut told,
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
        crate::journal::trimmed(
            &mut told,
            format!("no disk of the pool {pool} takes a discard"),
        );
        return told;
    }
    for one in unsupported {
        crate::journal::trimmed(
            &mut told,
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
        crate::journal::trimmed(&mut told, line);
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
    crate::journal::unhealthy(
        &mut told,
        format!("the pool {pool} is {}", state.health().word()),
    );
    for device in state.troubled() {
        crate::journal::unhealthy(&mut told, troubled(device));
    }
    if state.permanent_errors > 0 {
        crate::journal::unhealthy(
            &mut told,
            format!(
                "the pool {pool} lost data in {} places it could not repair",
                state.permanent_errors
            ),
        );
    }
    if let Some((word, message)) = status {
        crate::journal::unhealthy(
            &mut told,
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

/// What the watch over the pool `pool`'s room says (Q-296), `filled` how
/// full it is beside its headroom ([`state::Filled`]; Q-509) and
/// `headroom` the bytes the headroom keeps, from `full` per cent on:
///
/// - the reservations of its own datasets keeping `full` per cent of its
///   room or more unwritten ([`state::Filled::promised_percent`]): a pool
///   too small for what it keeps (row 3021f61746), said as that at the
///   warning level and the watch failed -- what they keep, what is left,
///   and more disk, which no file deleted and no snapshot destroyed gives;
/// - otherwise what its datasets hold `full` per cent or more of what they
///   hold and what is left ([`state::Filled::percent`]): full, at the
///   warning level and the watch failed, naming what gives room at once --
///   the oldest snapshots where snapshots keep any of it, which deleting
///   files does not free, files deleted where none do, and more disks --
///   and last the headroom's reservation let go;
/// - otherwise how full it is, at the info level.
///
/// A room of nothing beside the headroom, which ZFS never says of a pool
/// imported, at the error level.
#[must_use]
pub fn watched(pool: &str, (filled, headroom): (state::Filled, u64), full: u64) -> Told {
    let mut told = Told::default();
    let Some(promised) = filled.promised_percent() else {
        told.fail(
            &POOL_ROOM_UNREAD,
            format!(
                "ZFS says the pool {pool} has 0 bytes beside its headroom, held, reserved or left"
            ),
        );
        return told;
    };
    if promised >= full {
        return promised_too_much(pool, filled, promised);
    }
    // Nothing held and nothing left is a room its reservations keep
    // whole: as full as a pool is.
    let percent = filled.percent().unwrap_or(100);
    let line = format!("the pool {pool} is {percent} % full");
    if percent < full {
        told.say(Priority::Info, &POOL_ROOM_READ, line);
        return told;
    }
    let first = if filled.snapshots > 0 {
        format!(
            "its snapshots keep {} bytes of it, which deleting a file does not free: destroy \
             the oldest snapshots its backup already sent (`zfs list -t snapshot -s createtxg \
             -o name,used -r {pool}` lists them, the oldest first), or give it more disks",
            filled.snapshots
        )
    } else {
        "no snapshot keeps any of it: delete what it no longer needs, or give it more disks"
            .to_owned()
    };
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

/// What the watch says of the pool `pool` whose reservations keep
/// `promised` per cent of its room unwritten, `filled` how full it is: what
/// they keep and what is left, and more disk, at the warning level, the
/// watch failed.
fn promised_too_much(pool: &str, filled: state::Filled, promised: u64) -> Told {
    let mut told = Told::default();
    told.say(
        Priority::Warning,
        &POOL_PROMISED,
        format!(
            "the pool {pool} keeps {} bytes reserved for its datasets, {promised} % of its room \
             beside its headroom, and has {} bytes left: give it more disk",
            filled.promised, filled.left
        ),
    );
    told.failing();
    told
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::pools::{
        POOL_FULL, POOL_PROMISED, POOL_ROOM_READ, POOL_UNHEALTHY,
    };
    use atomos_zfs_model::state::{Device, Errors, Filled, Health, PoolState, Scan};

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

    /// How full a pool is of `written` bytes held, `snapshots` of them
    /// kept by snapshots alone, `promised` kept unwritten by reservations
    /// and `left` left.
    fn filled(written: u64, snapshots: u64, promised: u64, left: u64) -> Filled {
        Filled {
            written,
            snapshots,
            promised,
            left,
        }
    }

    /// Verifies: REQ-ZFS-11, Q-509 and M19.83 (row 3021f61746: no
    /// snapshot advised where none keeps the room). Technique: boundary
    /// value analysis of `full`, with a headroom and without, snapshots
    /// keeping some of it and none, and a room of nothing. Oracle:
    /// specification (Q-296; what is held against what is held and left,
    /// of which the headroom's is never the datasets', Q-509; zfs-tuning
    /// §5.1: the warning names the one command that lets it go).
    #[test]
    fn a_pool_as_full_as_its_limit_is_warned_of() {
        let below = watched("data", (filled(89, 0, 50, 11), 0), 90);
        assert!(!below.failed());
        assert_eq!(
            below.lines(),
            vec![(
                Priority::Info,
                &POOL_ROOM_READ,
                "the pool data is 89 % full".to_owned()
            )]
        );
        let at = watched("data", (filled(90, 3, 50, 10), 0), 90);
        assert!(at.failed());
        assert_eq!(
            at.lines(),
            vec![(
                Priority::Warning,
                &POOL_FULL,
                "the pool data is 90 % full: its snapshots keep 3 bytes of it, which deleting a \
                 file does not free: destroy the oldest snapshots its backup already sent (`zfs \
                 list -t snapshot -s createtxg -o name,used -r data` lists them, the oldest \
                 first), or give it more disks; it keeps no headroom"
                    .to_owned()
            )]
        );
        // No snapshot keeps any of it: none is named.
        let unsnapped = watched("data", (filled(100, 0, 0, 0), 0), 90);
        assert!(unsnapped.failed());
        assert_eq!(
            said(&unsnapped),
            [(
                Priority::Warning,
                "the pool data is 100 % full: no snapshot keeps any of it: delete what it no \
                 longer needs, or give it more disks; it keeps no headroom"
            )]
        );
        // A headroom of 10 bytes beside it.
        let held = watched("data", (filled(81, 40, 0, 9), 10), 90);
        assert!(held.failed());
        assert_eq!(
            said(&held),
            [(
                Priority::Warning,
                "the pool data is 90 % full: its snapshots keep 40 bytes of it, which deleting a \
                 file does not free: destroy the oldest snapshots its backup already sent (`zfs \
                 list -t snapshot -s createtxg -o name,used -r data` lists them, the oldest \
                 first), or give it more disks; only last, as a weakening of its own: `zfs set \
                 refreservation=none data/atomos-headroom` gives its datasets the 10 bytes its \
                 headroom keeps, and `zfs set refreservation=10 data/atomos-headroom` gives them \
                 back to it once there is room"
            )]
        );
        // The snapshots and the disks first, the headroom's release last,
        // with what gives it back (archreview of poolhardening, finding 3).
        let lines = said(&held);
        let text = lines[0].1;
        let at = |part: &str| text.find(part).unwrap_or_else(|| panic!("{part}: {text}"));
        assert!(at("destroy the oldest snapshots") < at("refreservation=none"));
        assert!(at("refreservation=none") < at("refreservation=10 "));
        let nothing = watched("data", (filled(0, 0, 0, 0), 0), 90);
        assert!(nothing.failed());
        assert_eq!(
            said(&nothing),
            [(
                Priority::Error,
                "ZFS says the pool data has 0 bytes beside its headroom, held, reserved or left"
            )]
        );
    }

    /// Verifies: M19.83 (row 3021f61746: a pool made 62 s before
    /// said 92 % full, and advised to destroy snapshots it did not have).
    /// Technique: boundary value analysis of what the reservations keep
    /// unwritten, at `full` per cent of the room and a per cent below, the
    /// row's pool among them; and of a room they keep whole. Oracle:
    /// specification (M19.83: what the pool keeps and what it has left,
    /// and to give it more disk, never snapshots).
    #[test]
    fn a_pool_its_reservations_keep_is_said_promised_never_full() {
        // The row's pool: 3 MiB written, 715 MiB kept, 59 MiB left.
        const MIB: u64 = 1 << 20;
        let row = watched(
            "state",
            (filled(3 * MIB, 0, 715 * MIB, 59 * MIB), 90_596_966),
            90,
        );
        assert!(row.failed());
        assert_eq!(
            row.lines(),
            vec![(
                Priority::Warning,
                &POOL_PROMISED,
                format!(
                    "the pool state keeps {} bytes reserved for its datasets, 92 % of its room \
                     beside its headroom, and has {} bytes left: give it more disk",
                    715 * MIB,
                    59 * MIB
                )
            )]
        );
        assert!(!said(&row)[0].1.contains("snapshot"));
        // A per cent below, the same pool is as full as what it holds.
        let below = watched("state", (filled(1, 0, 89, 10), 0), 90);
        assert!(!below.failed());
        assert_eq!(
            said(&below),
            [(Priority::Info, "the pool state is 9 % full")]
        );
        // Kept whole: nothing held, nothing left -- promised at any bound
        // a per cent can reach, and as full as a pool is past it.
        let whole = watched("state", (filled(0, 0, 7, 0), 0), 100);
        assert_eq!(
            said(&whole),
            [(
                Priority::Warning,
                "the pool state keeps 7 bytes reserved for its datasets, 100 % of its room \
                 beside its headroom, and has 0 bytes left: give it more disk"
            )]
        );
        let past = watched("state", (filled(0, 0, 7, 0), 0), 101);
        assert!(!past.failed());
        assert_eq!(
            said(&past),
            [(Priority::Info, "the pool state is 100 % full")]
        );
    }

    /// Verifies: M19.83's breaker "reservations counted as used again".
    /// Technique: fault injection -- the row's pool read as ZFS lists it,
    /// its datasets each with its `reservation` and what it wrote, through
    /// the one reckoning ([`Filled::of`], [`Held::unwritten`]); and the same
    /// rows with each `reservation` read as written, which is what the
    /// root's `used` counts. Oracle: the row (3021f61746: "92 % full", told
    /// to destroy snapshots it did not have) -- said of the rows read as
    /// used, never of the rows as listed, which say what the reservations
    /// keep.
    #[test]
    fn reservations_counted_as_held_again_say_the_row_s_pool_full() {
        use atomos_zfs_model::state::{Held, Room as Space};

        const MIB: u64 = 1 << 20;
        const HEADROOM: u64 = 90_596_966;
        // The row's pool: the journal's tenth, the device vault, the
        // clock's and the timers' records and two places of the router,
        // 718 MiB reserved, 3 MiB of it written; 59 MiB left.
        let kept = [
            ("state/atomos-journal", 286 * MIB, 2 * MIB),
            ("state/atomos-keyring", 64 * MIB, MIB),
            ("state/atomos-timesync", 64 * MIB, 0),
            ("state/atomos-timers", 64 * MIB, 0),
            ("state/atomos-leases", 120 * MIB, 0),
            ("state/atomos-feeds", 120 * MIB, 0),
        ];
        let row = |name: &str, used: u64, reservation: u64| Held {
            name: name.to_owned(),
            used,
            snapshots: 0,
            refreserved: 0,
            reservation,
        };
        let charged: u64 = kept.iter().map(|(_, reserved, _)| *reserved).sum();
        let room = Space {
            used: HEADROOM + charged,
            available: 59 * MIB,
        };
        let listed = |as_used: bool| {
            let mut held = vec![
                row("state", HEADROOM + charged, 0),
                Held {
                    refreserved: HEADROOM,
                    ..row("state/atomos-headroom", HEADROOM, 0)
                },
            ];
            held.extend(kept.iter().map(|(name, reserved, wrote)| {
                if as_used {
                    row(name, *reserved, 0)
                } else {
                    row(name, *wrote, *reserved)
                }
            }));
            Filled::of(room, ("state/atomos-headroom", HEADROOM), &held)
        };
        let told = watched("state", (listed(false), HEADROOM), 90);
        assert_eq!(told.lines()[0].1, &POOL_PROMISED, "{:?}", told.lines());
        assert!(
            told.lines()[0].2.contains(", 92 % of its room"),
            "{:?}",
            told.lines()
        );
        let broken = watched("state", (listed(true), HEADROOM), 90);
        let (priority, message, text) = &broken.lines()[0];
        assert_eq!((*priority, *message), (Priority::Warning, &POOL_FULL));
        assert!(text.starts_with("the pool state is 92 % full: "), "{text}");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M19.83 (row 3021f61746). Technique: property
        /// over any room held, kept by reservations and left, and any
        /// bound. Oracle: invariant (the watch fails exactly where what
        /// the reservations keep, or what is held of what is held and
        /// left, reaches the bound; the reservations' unwritten part never
        /// makes a pool full, and a pool no snapshot keeps any of is never
        /// told to destroy one).
        #[test]
        fn the_watch_fails_where_what_is_held_or_what_is_kept_reaches_its_bound(
            written in 0_u64..1 << 42,
            snapshots in 0_u64..1 << 42,
            promised in 0_u64..1 << 42,
            left in 0_u64..1 << 42,
            full in 1_u64..=100,
        ) {
            let filled = filled(written, snapshots.min(written), promised, left);
            let told = watched("data", (filled, 0), full);
            let kept = filled.promised_percent();
            let held = filled.percent();
            let whole = written + promised + left;
            if whole == 0 {
                proptest::prop_assert!(told.failed());
                return Ok(());
            }
            let kept = kept.unwrap_or(0);
            proptest::prop_assert_eq!(
                told.failed(),
                kept >= full || held.unwrap_or(100) >= full
            );
            let lines = said(&told);
            proptest::prop_assert_eq!(lines.len(), 1);
            proptest::prop_assert_eq!(told.lines()[0].1 == &POOL_PROMISED, kept >= full);
            if filled.snapshots == 0 {
                proptest::prop_assert!(!lines[0].1.contains("destroy"));
            }
            // Below the bound of what the reservations keep, the pool is
            // full, or said how full, exactly as what is held reaches it.
            if kept < full {
                let full_said = held.unwrap_or(100) >= full;
                proptest::prop_assert_eq!(told.lines()[0].1 == &POOL_FULL, full_said);
                proptest::prop_assert_eq!(told.lines()[0].1 == &POOL_ROOM_READ, !full_said);
            }
        }
    }
}
