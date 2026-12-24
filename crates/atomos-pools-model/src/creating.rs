// SPDX-License-Identifier: Apache-2.0

//! The pool's creation at the machine's first start (Q-370), as its act
//! asks for it: what is to become of the pool -- nothing where its GUID is
//! kept, kept where a start cut short made it, created on its members
//! otherwise -- the layout it is created with, and its GUID kept once it is.

use std::io::Seek as _;
use std::time::Instant;

use atomos_zfs_model::vdev::{Top, Tree};

use crate::{
    Decided, Machine, Noticed, Pool, Unanswered, Unread, decided, hostid, list, listed_for, record,
    takeable,
};

/// How the members `devices`, in their order, are laid out: mirrored, in
/// mirrors of two -- an odd one out the pool's spare, which takes the place
/// of a disk that fails -- so that every block is on two disks and every
/// mirror is as wide as the next, which `zpool create` holds a pool to
/// without `-f`; or not, each disk on its own.
#[must_use]
pub fn layout(devices: &[String], mirrored: bool) -> Tree {
    if !mirrored || devices.len() < 2 {
        return Tree {
            top: devices.iter().cloned().map(Top::Partition).collect(),
            spares: Vec::new(),
        };
    }
    let (pairs, spare) = devices.as_chunks::<2>();
    Tree {
        top: pairs
            .iter()
            .map(|pair| Top::Mirror(pair.to_vec()))
            .collect(),
        spares: spare.to_vec(),
    }
}

/// What became of the pool the creating unit asks for, at the machine's
/// first start or any start after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Creation {
    /// The machine created the pool already, and keeps its GUID: the
    /// import takes that pool from the members' devices, `/dev/<name>`, and
    /// no other ([`importable`](crate::importable)).
    Recorded(u64, Vec<String>),
    /// No GUID was kept, and a member carries the pool, of its name and
    /// last had by this machine's host ID -- created here, the GUID not
    /// kept before the start ended -- whose GUID is kept now.
    Made(u64),
    /// Every member is there and empty: the pool is to be created on them,
    /// laid out as [`layout`] lays it out, and its GUID then kept
    /// ([`kept`]).
    Create(Tree),
    /// The unit was asked to stop while a member was waited for: nothing
    /// is written, and the next start creates the pool.
    Stopped,
}

/// What is to become of `pool` on `machine` (Q-370): nothing, where its
/// GUID is kept -- a pool whose GUID is kept is never created again,
/// whether or not its disks are there -- and otherwise what [`decided`]
/// decides, its members waited for as `waited` says -- until its moment,
/// or until its question says the unit is to stop ([`decided`]) -- what it
/// passed or took from a disk anybody can put in put in `noticed`. A pool made already is
/// kept as this machine's at once.
///
/// # Errors
///
/// [`Unanswered`], for the journal's error level: the pool is not to be
/// created as it is, its disks could not be read, its GUID could not be read
/// or kept, the machine has no host ID, or the list of its members is not
/// there or not read.
pub fn creation(
    pool: &Pool,
    machine: &Machine,
    waited: (Instant, &mut dyn FnMut() -> bool),
    noticed: &mut Noticed,
) -> Result<Creation, Unanswered> {
    if let Some(guid) = record::recorded(&machine.record, &pool.name)? {
        return takeable(machine, (&pool.name, pool.external), guid)
            .map(|devices| Creation::Recorded(guid, devices));
    }
    let hostid = hostid(machine)?;
    let listed = listed_for(pool, &list(machine)?)?;
    match decided(machine, (pool, hostid, &listed), waited, noticed) {
        Ok(Decided::Made(guid)) => {
            kept(machine, &pool.name, guid)?;
            Ok(Creation::Made(guid))
        }
        Ok(Decided::Create(tree)) => Ok(Creation::Create(tree)),
        Ok(Decided::Stopped) => Ok(Creation::Stopped),
        Ok(Decided::Refused(why)) => Err(Unanswered::Refused(why)),
        Err(source) => Err(Unanswered::Unread {
            pool: pool.name.clone(),
            source,
        }),
    }
}

/// The GUID `guid` kept on `machine`'s ESP as the pool `pool`'s, which it
/// created it with, before the pool is imported.
///
/// # Errors
///
/// [`Unanswered::Unrecorded`]: the GUIDs kept could not be read, another is
/// kept for the pool already, or this one could not be written.
pub fn kept(machine: &Machine, pool: &str, guid: u64) -> Result<(), Unanswered> {
    record::record(&machine.record, pool, guid).map_err(Unanswered::from)
}

/// The markers taken off each member of `tree` on `machine`
/// (the labels' unmarking), once the pool `zpool_create()` made on
/// them committed and before its GUID is kept ([`kept`]): a member of a
/// pool made carries none, so that no marker vouches for its labels should
/// they fail one day. Each member's size read from its device.
///
/// # Errors
///
/// [`Unread`] for a member that could not be read or written.
pub fn unmarked(machine: &Machine, tree: &Tree) -> Result<(), Unread> {
    for path in tree.devices() {
        let device = machine.dev.join(path.trim_start_matches("/dev/"));
        let bytes = std::fs::File::open(&device)
            .and_then(|mut file| file.seek(std::io::SeekFrom::End(0)))
            .map_err(crate::at(&device))?;
        let places = crate::label_places(bytes).unwrap_or_default();
        crate::labels::written(&device, &[crate::labels::unmarking(places)])?;
    }
    Ok(())
}
