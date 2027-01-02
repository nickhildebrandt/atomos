// SPDX-License-Identifier: Apache-2.0

//! A pool looked after (Q-287, Q-296): the room its datasets keep set, its
//! scrub and the trim of the disks ZFS can write to run in the kernel and
//! waited for, its devices' health read from its state -- the one reading
//! of it -- and its room from its root dataset, each said as
//! [`atomos_pools_model::acts::upkeep`] decides.

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::pools::{POOL_SCRUBBED, POOL_SHARE_GIVEN};
use atomos_pools_model::Machine;
use atomos_pools_model::acts::upkeep::{self, Room};
use atomos_pools_model::acts::{Told, properties};
use atomos_pools_model::datasets::Named;
use atomos_pools_model::headroom::{self, Share};
use atomos_zfs::Zfs;
use atomos_zfs::dataset::Property;

/// The room each dataset of `room` keeps on the pool `pool` set as its
/// `reservation`, the journal's for `journals` journals -- and the one
/// `bounded` names, the diagnostic record's where the image raises detail
/// (decision 0352), also held to that room as its `quota`: one refused for
/// room asked once more after the frees the pool defers are free
/// ([`Zfs::settled`]), one the pool still has no room for said, and the
/// unit failed, the rest set all the same.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn reserved(
    zfs: &Zfs,
    (pool, journals): (&str, u64),
    (room, bounded): (&[(String, Room)], Option<&str>),
    told: &mut Told,
) -> Result<(), String> {
    let size = zfs.pool(pool).map_err(|why| said(&why))?.size();
    let size = sized(pool, size)?;
    for (one, kept) in room {
        let bytes = kept.bytes(size, journals);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/repairs.tsv): A-7, each dataset's reservation set again at every upkeep"
        )]
        let set = zfs.settled(pool, || {
            zfs.dataset(one)
                .and_then(|dataset| dataset.set("reservation", &bytes.to_string()))
        });
        if let Err(why) = set {
            crate::journal::room_not_reserved(
                told,
                upkeep::unreserved(pool, one, bytes, (why.is_roomless(), &said(&why))),
            );
        }
        if bounded == Some(one.as_str()) {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/repairs.tsv): A-7, the bounded dataset's quota set again with its \
                          reservation at every upkeep"
            )]
            let quota = zfs
                .dataset(one)
                .and_then(|dataset| dataset.set("quota", &bytes.to_string()));
            if let Err(why) = quota {
                crate::journal::room_not_reserved(
                    told,
                    upkeep::unbounded(pool, one, bytes, &said(&why)),
                );
            }
        }
    }
    Ok(())
}

/// The room each dataset of `room` keeps on the pool `pool` read back --
/// its `reservation` -- and judged against what [`reserved`] sets, the
/// journal's for `journals` journals ([`upkeep::kept`]): a claim's check.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn kept(
    zfs: &Zfs,
    (pool, journals): (&str, u64),
    room: &[(String, Room)],
    told: &mut Told,
) -> Result<(), String> {
    let size = zfs.pool(pool).map_err(|why| said(&why))?.size();
    let size = sized(pool, size)?;
    let found: Vec<Option<u64>> = room
        .iter()
        .map(|(one, _)| {
            zfs.dataset(one)
                .ok()
                .and_then(|dataset| dataset.property(Property::Reservation))
                .and_then(|bytes| bytes.parse().ok())
        })
        .collect();
    told.heard_from(upkeep::kept(pool, (size, journals), room, &found));
    Ok(())
}

/// The properties atomos gives the pool `pool` read back and judged
/// ([`properties::judged`]): its failure mode against `failmode`, each of
/// `root` of its root dataset, and its headroom against the share of
/// `share` the machine reads of its members' disks
/// ([`headroom::share`]): a claim's check.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn properties(
    zfs: &Zfs,
    machine: &Machine,
    (pool, failmode, share): (&str, &str, Share),
    (root, datasets): (&[(String, String)], &[Named]),
    told: &mut Told,
) -> Result<(), String> {
    let looked = zfs.pool(pool).map_err(|why| said(&why))?;
    let state = looked.state().map_err(|why| said(&why))?;
    let (members, absent) = state.leaves();
    let percent = headroom::share(machine, (&members, absent.len()), share);
    let dataset = zfs.dataset(pool).map_err(|why| said(&why))?;
    let (present, profiles) = opened(zfs, datasets);
    let read = properties::Read {
        failmode: looked.failmode().map(str::to_owned),
        root: asked(&dataset, root),
        headroom: reservation_of(zfs, &headroom::dataset(pool))?,
        room: dataset.room(),
        datasets: profiles,
    };
    told.heard_from(properties::judged(
        pool,
        (failmode, root, &present),
        percent,
        &read,
    ));
    Ok(())
}

/// The values the dataset `of` has of each of `properties`, in their
/// order; none where one cannot be read.
fn asked(
    of: &atomos_zfs::dataset::Dataset<'_>,
    properties: &[(String, String)],
) -> Vec<Option<String>> {
    properties
        .iter()
        .map(|(name, _)| Property::named(name).and_then(|named| of.property(named)))
        .collect()
}

/// Each of `datasets` that opens, each opened anew, and its properties'
/// values: one lost or not made is passed over, as its own claims
/// (`storage:dataset`, `storage:mounted`) say it is gone and its profile
/// is given it again by the import that finds it (roadmap M19.20).
fn opened(zfs: &Zfs, datasets: &[Named]) -> (Vec<Named>, Vec<Vec<Option<String>>>) {
    datasets
        .iter()
        .filter_map(|one| {
            let opened = zfs.dataset(&one.name).ok()?;
            Some((one.clone(), asked(&opened, &one.properties)))
        })
        .unzip()
}

/// The act `profile (<dataset> <property>=<value>...)...`: each of
/// `datasets`' properties read back through ZFS's library and judged
/// (`atomos_pools_model::acts::properties::profiled`), nothing of its
/// pool's -- a dataset that cannot be opened passed over, as [`opened`]
/// says.
pub(super) fn profile(zfs: &Zfs, datasets: &[Named], told: &mut Told) {
    let (present, read) = opened(zfs, datasets);
    told.heard_from(properties::profiled(&present, &read));
}

/// Each dataset of `datasets` -- one for each machine a backup hub
/// receives -- bounded by a quota: its even share of the room the pool
/// `pool`'s datasets have beside its headroom
/// ([`atomos_zfs_model::state::Room::beside`],
/// [`atomos_zfs_model::state::Room::shared`]; Q-454, Q-509), each said.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn shared(
    zfs: &Zfs,
    pool: &str,
    datasets: &[String],
    told: &mut Told,
) -> Result<(), String> {
    let room = zfs.dataset(pool).map_err(|why| said(&why))?.room();
    let room = roomed(&format!("the pool {pool}"), room)?;
    let kept = reservation_of(zfs, &headroom::dataset(pool))?.unwrap_or(0);
    let parts = u64::try_from(datasets.len()).unwrap_or(u64::MAX);
    let quota = room.beside(kept).shared(parts);
    for one in datasets {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/repairs.tsv): A-4, each received machine's quota set again at every \
                      start of the backup's delegations"
        )]
        zfs.dataset(one)
            .and_then(|dataset| dataset.set("quota", &quota.to_string()))
            .map_err(|why| said(&why))?;
        told.say(
            Priority::Info,
            &POOL_SHARE_GIVEN,
            format!(
                "{one} is received below a quota of {quota} bytes, its share of the pool {pool}"
            ),
        );
    }
    Ok(())
}

/// The `refreservation` of the headroom `headroom`, in bytes; none where it
/// is not there.
///
/// # Errors
///
/// Why ZFS could not be asked, or the reservation of one that is there
/// could not be read.
fn reservation_of(zfs: &Zfs, headroom: &str) -> Result<Option<u64>, String> {
    if !zfs.exists(headroom).map_err(|why| said(&why))? {
        return Ok(None);
    }
    zfs.dataset(headroom)
        .map_err(|why| said(&why))?
        .property(Property::Refreservation)
        .and_then(|kept| kept.parse().ok())
        .map(Some)
        .ok_or_else(|| format!("the reservation of {headroom} cannot be read"))
}

/// The pool `pool` scrubbed, and the scrub waited for.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn scrubbed(zfs: &Zfs, pool: &str, told: &mut Told) -> Result<(), String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "act self-healing: ZFS heals a block from its second copy, the scrub reading every block"
    )]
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
/// dataset beside what its headroom keeps -- nothing where it has none --,
/// checked against `full` per cent.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn watched(zfs: &Zfs, (pool, full): (&str, u64), told: &mut Told) -> Result<(), String> {
    let room = zfs.dataset(pool).map_err(|why| said(&why))?.room();
    let room = roomed(&format!("the pool {pool}"), room)?;
    // Its reservation, not its use: an empty dataset uses a few blocks of
    // its own once its reservation is let go, which it keeps for nobody.
    let kept = reservation_of(zfs, &headroom::dataset(pool))
        .map_err(|why| format!("{why}: the pool is not watched"))?
        .unwrap_or(0);
    told.heard_from(upkeep::watched(pool, (room, kept), full));
    Ok(())
}

/// The size of the pool `pool`, as reading it answered (`size`), or why no
/// room is kept: none where libzfs answers a size of 0, as it does for a
/// pool it cannot read the configuration of.
fn sized(pool: &str, size: Option<u64>) -> Result<u64, String> {
    size.ok_or_else(|| format!("the size of the pool {pool} cannot be read: no room is kept"))
}

/// The room of `what` -- a pool, as its root dataset says it, or a dataset
/// -- as reading it answered (`room`), or why the pool is not watched.
fn roomed(
    what: &str,
    room: Option<atomos_zfs_model::state::Room>,
) -> Result<atomos_zfs_model::state::Room, String> {
    room.ok_or_else(|| format!("the room of {what} cannot be read"))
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
        assert_eq!(roomed("the pool data", Some(room)), Ok(room));
        assert_eq!(
            roomed("the pool data", None),
            Err("the room of the pool data cannot be read".to_owned())
        );
    }
}
