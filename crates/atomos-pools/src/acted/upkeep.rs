// SPDX-License-Identifier: Apache-2.0

//! A pool looked after (Q-287, Q-296): the room its datasets keep set, its
//! scrub and the trim of the disks ZFS can write to run in the kernel and
//! waited for, its devices' health read from its state -- the one reading
//! of it -- and its room from its root dataset, each said as
//! [`atomos_pools_model::acts::upkeep`] decides.

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::pools::{POOL_ROOM_NOT_RESERVED, POOL_SCRUBBED};
use atomos_pools_model::acts::Told;
use atomos_pools_model::acts::upkeep::{self, Journal, Room};
use atomos_zfs::Zfs;

/// The room each dataset of `room` keeps on the pool `pool` set as its
/// `reservation`, the journal's as `journal` says: one refused for room
/// asked once more after the frees the pool defers are free
/// ([`Zfs::settled`]), one the pool still has no room for said, and the
/// unit failed, the rest set all the same.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn reserved(
    zfs: &Zfs,
    (pool, journal): (&str, Journal),
    room: &[(String, Room)],
    told: &mut Told,
) -> Result<(), String> {
    let size = zfs.pool(pool).map_err(|why| said(&why))?.size();
    let size = sized(pool, size)?;
    for (one, kept) in room {
        let bytes = kept.bytes(size, journal);
        let set = zfs.settled(pool, || {
            zfs.dataset(one)
                .and_then(|dataset| dataset.set("reservation", &bytes.to_string()))
        });
        if let Err(why) = set {
            told.fail(
                &POOL_ROOM_NOT_RESERVED,
                upkeep::unreserved(pool, one, bytes, (why.is_roomless(), &said(&why))),
            );
        }
    }
    Ok(())
}

/// The pool `pool` scrubbed, and the scrub waited for.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn scrubbed(zfs: &Zfs, pool: &str, told: &mut Told) -> Result<(), String> {
    zfs.pool(pool)
        .and_then(|scrubbed| scrubbed.scrub())
        .map_err(|why| said(&why))?;
    told.say(
        Priority::Info,
        &POOL_SCRUBBED,
        format!("the pool {pool} is scrubbed"),
    );
    Ok(())
}

/// The disks of the pool `pool` ZFS can write to trimmed, and each trim
/// waited for; a disk that takes no discard, and one ZFS cannot write to,
/// said.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn trimmed(zfs: &Zfs, pool: &str, told: &mut Told) -> Result<(), String> {
    let done = zfs
        .pool(pool)
        .and_then(|trimmed| trimmed.trim())
        .map_err(|why| said(&why))?;
    told.heard_from(upkeep::trimmed(
        pool,
        (&done.trimmed, &done.unsupported),
        &done.left,
    ));
    Ok(())
}

/// The health of the pool `pool` and of its devices checked.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn checked(zfs: &Zfs, pool: &str, told: &mut Told) -> Result<(), String> {
    let looked = zfs.pool(pool).map_err(|why| said(&why))?;
    let state = looked.state().map_err(|why| said(&why))?;
    let status = looked.status();
    let wrong = (!status.is_healthy()).then(|| {
        (
            status.word().unwrap_or("an unknown status"),
            status.message(),
        )
    });
    told.heard_from(upkeep::checked(pool, &state, wrong));
    Ok(())
}

/// How full the datasets of the pool `pool` are, read of its root
/// dataset, checked against `full` per cent.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn watched(zfs: &Zfs, (pool, full): (&str, u64), told: &mut Told) -> Result<(), String> {
    let room = zfs.dataset(pool).map_err(|why| said(&why))?.room();
    let room = roomed(pool, room)?;
    told.heard_from(upkeep::watched(pool, room, full));
    Ok(())
}

/// The size of the pool `pool`, as reading it answered (`size`), or why no
/// room is kept: none where libzfs answers a size of 0, as it does for a
/// pool it cannot read the configuration of.
fn sized(pool: &str, size: Option<u64>) -> Result<u64, String> {
    size.ok_or_else(|| format!("the size of the pool {pool} cannot be read: no room is kept"))
}

/// The room of the pool `pool`, as reading its root dataset answered
/// (`room`), or why it is not watched.
fn roomed(
    pool: &str,
    room: Option<atomos_zfs_model::state::Room>,
) -> Result<atomos_zfs_model::state::Room, String> {
    room.ok_or_else(|| format!("the room of the pool {pool} cannot be read"))
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::state::Room;

    use super::{roomed, sized};

    /// Verifies: REQ-ZFS-11. Technique: equivalence partitioning of what
    /// reading a pool's size and its root's room answers: read, and not.
    /// Oracle: specification (no size is no room kept; no room read is no
    /// watch, each failing the act by its reason).
    #[test]
    fn a_size_or_a_room_not_read_fails_the_act_by_its_reason() {
        assert_eq!(sized("data", Some(1 << 30)), Ok(1 << 30));
        assert_eq!(
            sized("data", None),
            Err("the size of the pool data cannot be read: no room is kept".to_owned())
        );
        let room = Room {
            used: 1,
            available: 2,
        };
        assert_eq!(roomed("data", Some(room)), Ok(room));
        assert_eq!(
            roomed("data", None),
            Err("the room of the pool data cannot be read".to_owned())
        );
    }
}
