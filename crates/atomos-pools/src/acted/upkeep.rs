// SPDX-License-Identifier: Apache-2.0

//! A pool looked after (Q-287, Q-296): the room its datasets keep set, its
//! scrub and the trim of the disks ZFS can write to run in the kernel and
//! waited for, its devices' health read from its state -- the one reading
//! of it -- and its room from its root dataset, each said as
//! [`atomos_pools_model::acts::upkeep`] decides.

use atomos_error::said;
use atomos_journal::Priority;
use atomos_pools_model::acts::Told;
use atomos_pools_model::acts::upkeep::{self, Room};
use atomos_zfs::Zfs;

/// The room each dataset of `room` keeps on the pool `pool` set as its
/// `reservation`, a tenth of the pool at most `most`: one the pool has no
/// room for said, and the unit failed, the rest set all the same.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn reserved(
    zfs: &Zfs,
    (pool, most): (&str, u64),
    room: &[(String, Room)],
    told: &mut Told,
) -> Result<(), String> {
    let size = zfs
        .pool(pool)
        .map_err(|why| said(&why))?
        .size()
        .ok_or_else(|| format!("the size of the pool {pool} cannot be read: no room is kept"))?;
    for (one, kept) in room {
        let bytes = kept.bytes(size, most);
        let set = zfs
            .dataset(one)
            .and_then(|dataset| dataset.set("reservation", &bytes.to_string()));
        if let Err(why) = set {
            told.fail(format!(
                "{} ({})",
                upkeep::unreserved(pool, one, bytes),
                said(&why)
            ));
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
    told.say(Priority::Info, format!("the pool {pool} is scrubbed"));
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
    let room = zfs
        .dataset(pool)
        .map_err(|why| said(&why))?
        .room()
        .ok_or_else(|| format!("the room of the pool {pool} cannot be read"))?;
    told.heard_from(upkeep::watched(pool, room, full));
    Ok(())
}
