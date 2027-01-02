// SPDX-License-Identifier: Apache-2.0

//! A pool looked after (Q-287, Q-296): the room its datasets keep set, its
//! scrub and the trim of the disks ZFS can write to run in the kernel and
//! waited for, its devices' health read from its state -- the one reading
//! of it -- and its room from its root dataset, each said as
//! [`atomos_pools_model::acts::upkeep`] decides.

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::pools::POOL_SCRUBBED;
use atomos_pools_model::Machine;
use atomos_pools_model::acts::upkeep::{self, Room};
use atomos_pools_model::acts::{Told, properties};
use atomos_pools_model::headroom::{self, Share};
use atomos_pools_model::room;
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
/// ([`headroom::share`]), of all the pool's room where a bound answers
/// less of it ([`room::unbounded`]): a claim's check.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn properties(
    zfs: &Zfs,
    machine: &Machine,
    (pool, failmode, share): (&str, &str, Share),
    root: &[(String, String)],
    told: &mut Told,
) -> Result<(), String> {
    let looked = zfs.pool(pool).map_err(|why| said(&why))?;
    let state = looked.state().map_err(|why| said(&why))?;
    let (members, absent) = state.leaves();
    let percent = headroom::share(machine, (&members, absent.len()), share);
    let dataset = zfs.dataset(pool).map_err(|why| said(&why))?;
    let read = properties::Read {
        failmode: looked.failmode().map(str::to_owned),
        root: root
            .iter()
            .map(|(name, _)| Property::named(name).and_then(|named| dataset.property(named)))
            .collect(),
        headroom: reservation_of(zfs, &headroom::dataset(pool))?,
        // All the pool's room, where a bound answers less of it.
        room: dataset
            .room()
            .map(|space| room::unbounded(space, read_of(&dataset))),
    };
    told.heard_from(properties::judged(pool, (failmode, root), percent, &read));
    Ok(())
}

/// What the bound of the pool whose root is `root` was read of
/// ([`room::READ`]); none where it holds none, or it cannot be read, as
/// for a pool that is not backed up.
pub(super) fn read_of(root: &atomos_zfs::dataset::Dataset<'_>) -> Option<room::Read> {
    recorded_of(root).read()
}

/// What the root `root` of a backed-up pool records of its bound
/// ([`room::READ`], [`room::Recorded`]): nothing where it cannot be read.
pub(super) fn recorded_of(root: &atomos_zfs::dataset::Dataset<'_>) -> room::Recorded {
    room::Recorded::of(root.user_property(room::READ).ok().flatten().as_deref())
}

/// Each dataset of `datasets` -- one for each machine a backup hub
/// receives -- bounded by a quota: its even share of the room the pool
/// `pool`'s datasets have beside its headroom
/// ([`atomos_pools_model::room::beside`],
/// [`atomos_pools_model::room::shared`]; Q-454, Q-509), each said.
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
    let space = zfs.dataset(pool).map_err(|why| said(&why))?.room();
    let space = roomed(&format!("the pool {pool}"), space)?;
    let kept = reservation_of(zfs, &headroom::dataset(pool))?.unwrap_or(0);
    let parts = u64::try_from(datasets.len()).unwrap_or(u64::MAX);
    let quota = room::shared(room::beside(space, kept), parts);
    for one in datasets {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/repairs.tsv): A-4, each received machine's quota set again at every \
                      start of the backup's delegations"
        )]
        zfs.dataset(one)
            .and_then(|dataset| dataset.set("quota", &quota.to_string()))
            .map_err(|why| said(&why))?;
        told.heard_from(room::given(pool, one, quota));
    }
    Ok(())
}

/// The datasets of the backed-up pool `pool` bounded together by a quota
/// of its root, of all its room less what its backup's snapshots keep
/// beside them ([`room::bound`]), as a start finds it ([`room::found`]).
/// Where it stands -- the quota the one recorded ([`room::READ`]), the
/// pool's size what it was as the room was read -- it is kept as it is: so
/// a pool at its bound keeps it across a start. Where the quota is not the
/// one recorded, a person's act, nothing is set: said, with the command
/// that bounds it again. Where it is not applied yet
/// -- no record, one pending, a bound left short, a size changed -- it is
/// applied, in the order [`room::APPLYING`] gives: the record marked
/// pending, the root's quota let go, so that ZFS answers all of the pool's
/// room -- it answers a root's room as its quota wherever that is less
/// (`dsl_dir_space_available()`), and a pool grown since has more --, the
/// room read, the quota set, and what it was read of recorded; where the
/// room cannot be read, the root cannot be opened again or the bound's
/// quota is refused, the quota it had set again ([`room::quota_of`],
/// [`room::put_back`]), and where a setting fails, the record left pending,
/// for the next start to apply, the unit failed. A person's quota and a
/// bound left short are said and fail nothing: a failed unit would keep
/// every update on trial from being marked good (the coordinator,
/// 2027-01-02 04:32); the claim and the room watch fail for them. Asked at
/// every start before the local filesystems are reached, so before any
/// service writes to the pool; where the pool has no room for the bound,
/// its datasets bounded at what they hold, and said.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
#[expect(
    clippy::disallowed_methods,
    reason = "applied configuration: the pool's bound applied where it is not yet -- the backup \
              configured, a bound left short, the pool's size changed -- and recorded on its \
              root; a quota not the one recorded is a person's, said and never set, and a \
              start whose bound stands sets nothing (the coordinator's ruling of 2027-01-01 \
              23:27)"
)]
pub(super) fn bound(zfs: &Zfs, pool: &str, told: &mut Told) -> Result<(), String> {
    let size = sized(pool, zfs.pool(pool).map_err(|why| said(&why))?.size())?;
    let (quota, recorded, _) = bound_of(zfs, pool).map_err(|why| said(&why))?;
    match room::found(quota, recorded, size) {
        room::Found::Stands => {
            told.heard_from(room::standing(pool, quota));
            return Ok(());
        }
        room::Found::Departed { recorded } => {
            told.heard_from(room::departed(pool, quota, recorded));
            return Ok(());
        }
        room::Found::NotApplied => {}
    }
    let mut root = zfs.dataset(pool).map_err(|why| said(&why))?;
    let (mut decided, mut put, mut kept, mut back) = (None, Ok(()), Ok(()), Ok(()));
    // Where the root cannot be opened again once its quota is let go, the
    // handle before sets the one it had back ([`room::quota_of`] of no
    // bound decided) and the act fails with why, after it.
    let mut reopened = Ok(());
    // What is set, and what is said of it, the model decides
    // ([`room::decided`], [`room::quota_of`], [`room::bounded`]): the quota
    // it had put back where the room could not be read.
    for write in room::APPLYING {
        match write {
            room::Write::Mark => root
                .set(room::READ, room::PENDING)
                .map_err(|why| said(&why))?,
            room::Write::LetGo => {
                root.set("quota", "none").map_err(|why| said(&why))?;
                // Opened again: a dataset's properties are read as it is
                // opened.
                match zfs.dataset(pool) {
                    Ok(again) => {
                        root = again;
                        decided = room::decided(root.room(), size);
                    }
                    Err(why) => reopened = Err(said(&why)),
                }
            }
            room::Write::Set => {
                put = room::quota_of(decided, quota).map_or(Ok(()), |bytes| {
                    root.set("quota", &bytes.to_string())
                        .map_err(|why| said(&why))
                });
                // The bound's quota refused: the one it had set again, so
                // that the root is not left unbounded for the start.
                back = room::put_back(decided, &put, quota).map_or(Ok(()), |bytes| {
                    root.set("quota", &bytes.to_string())
                        .map_err(|why| said(&why))
                });
            }
            room::Write::Record => {
                kept = match (&put, decided) {
                    (Ok(()), Some((_, read))) => {
                        root.set(room::READ, &read.text()).map_err(|why| said(&why))
                    }
                    _ => Ok(()),
                };
            }
            // No part of a bound applied ([`room::RELEASING`]'s).
            room::Write::Strike => {}
        }
    }
    told.heard_from(room::bounded(pool, decided, quota, (put, kept, back)));
    reopened
}

/// The bound of the backed-up pool `pool` read back and judged
/// ([`room::judged`]): its root's quota, what the bound was read of, the
/// pool's size, and its root's room with that quota in force -- read once
/// more where ZFS answers less than the quota, after the pool synced past
/// the frees it deferred, as a pool just emptied holds the room it frees
/// for two transaction groups ([`Zfs::settled`]): a claim's check.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn bounded(zfs: &Zfs, pool: &str, told: &mut Told) -> Result<(), String> {
    let size = sized(pool, zfs.pool(pool).map_err(|why| said(&why))?.size())?;
    let read = || bound_of(zfs, pool);
    let beside = |(quota, was, space): Bounded| match space {
        Some(space) if quota > 0 && room::whole(space) < quota => Err(atomos_zfs::Error::Room {
            doing: format!("reading the room of the pool {pool} beside its bound"),
            said: format!("{} bytes of {quota}", room::whole(space)),
        }),
        _ => Ok((quota, was, space)),
    };
    let (quota, was, space) = match zfs.settled(pool, || read().and_then(beside)) {
        Ok(read) => read,
        // Less than its bound once the frees are free too: judged so.
        Err(atomos_zfs::Error::Room { .. }) => read().map_err(|why| said(&why))?,
        Err(why) => return Err(said(&why)),
    };
    let space = roomed(&format!("the pool {pool}"), space)?;
    told.heard_from(room::judged(pool, quota, was.read(), (size, space)));
    Ok(())
}

/// What the bound of a pool is read as ([`bound_of`]): its root's quota,
/// what it records of its bound and its root's room.
type Bounded = (u64, room::Recorded, Option<atomos_zfs_model::state::Room>);

/// The quota of the pool `pool`'s root, nought for none; what its bound was
/// read of, none where the root holds no reading ([`room::READ`]); and its
/// root's room, none where it cannot be read as numbers.
///
/// # Errors
///
/// Why ZFS could not be asked.
fn bound_of(zfs: &Zfs, pool: &str) -> Result<Bounded, atomos_zfs::Error> {
    let root = zfs.dataset(pool)?;
    let quota = root
        .property(Property::Quota)
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or(0);
    let read = root.user_property(room::READ)?;
    Ok((quota, room::Recorded::of(read.as_deref()), root.room()))
}

/// The part `part` a backup hub receives of one machine judged against the
/// room of the hub's pool `pool` ([`room::within`]): its quota, and the
/// pool's root's room -- a claim's check.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn within(zfs: &Zfs, (pool, part): (&str, &str), told: &mut Told) -> Result<(), String> {
    let space = zfs.dataset(pool).map_err(|why| said(&why))?.room();
    let space = roomed(&format!("the pool {pool}"), space)?;
    let quota = zfs
        .dataset(part)
        .map_err(|why| said(&why))?
        .property(Property::Quota)
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or(0);
    told.heard_from(room::within(pool, part, quota, space));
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
/// checked against `full` per cent. Of a pool its backup bounds -- `written`
/// names its datasets and what writes each, and its root holds the bound
/// ([`room::READ`], a quota) --, how full they are of the bound, the one
/// that holds the most named ([`room::nearing`]).
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn watched(
    zfs: &Zfs,
    (pool, full): (&str, u64),
    written: &[(String, Option<String>)],
    told: &mut Told,
) -> Result<(), String> {
    let root = zfs.dataset(pool).map_err(|why| said(&why))?;
    let pooled = roomed(&format!("the pool {pool}"), root.room())?;
    // Its reservation, not its use: an empty dataset uses a few blocks of
    // its own once its reservation is let go, which it keeps for nobody.
    let kept = reservation_of(zfs, &headroom::dataset(pool))
        .map_err(|why| format!("{why}: the pool is not watched"))?
        .unwrap_or(0);
    let quota = root
        .property(Property::Quota)
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or(0);
    if written.is_empty() || quota == 0 || read_of(&root).is_none() {
        told.heard_from(upkeep::watched(pool, (pooled, kept), full));
        return Ok(());
    }
    let mut read = Vec::new();
    for (dataset, writer) in written {
        let one = zfs.dataset(dataset).map_err(|why| said(&why))?;
        let held = roomed(&format!("the dataset {dataset}"), one.room())?;
        read.push(room::Fullest {
            dataset: dataset.clone(),
            writer: writer.clone(),
            used: held.used,
        });
    }
    let fullest = room::fullest(read);
    told.heard_from(room::nearing(
        pool,
        (quota, pooled, kept),
        full,
        fullest.as_ref(),
    ));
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
