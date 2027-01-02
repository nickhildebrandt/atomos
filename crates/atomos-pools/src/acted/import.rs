// SPDX-License-Identifier: Apache-2.0

//! A pool imported, before the local filesystems are mounted, by the GUID
//! the machine created it with and from its members alone
//! ([`atomos_pools_model::importable`], [`atomos_pools_model::acts::import`]): its
//! disks waited for as the kernel makes or removes each node of theirs in
//! `/dev`, told by inotify, never by looking again and again; never forced
//! -- one another host holds is refused, as `zpool import` without `-f`
//! refuses it --, nothing of it mounted,
//! and no cache file, which a root in memory would not keep. Then the root
//! dataset's properties set again, and each dataset without a key of its
//! own given to the pool as its record says ([`super::datasets`]): made
//! where the record never had it or a start cut short its creation, and
//! said where the pool lost it -- never made again, empty (the owner's
//! D-20261225-0413-3); its headroom among them where its record plans one
//! ([`atomos_pools_model::headroom`]), made with its `refreservation`, the
//! share of the room its datasets have then.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of the device nodes, its mask named until 04-poolsinsetup takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::os::fd::OwnedFd;
use std::time::Instant;

use atomos_error::said;
use atomos_pools_model::Machine;
use atomos_pools_model::acts::Told;
use atomos_pools_model::acts::import::{Next, Watch, claimed, foreign, unwell};
use atomos_pools_model::datasets::{Named, PROPERTY, Record, Stage};
use atomos_pools_model::headroom::{self, Share};
use atomos_pools_model::room;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_zfs::Zfs;
use atomos_zfs::dataset::Property;
use atomos_zfs_model::made::Made;
use atomos_zfs_model::state::PoolState;

/// The pool's properties as it is imported: no cache file.
const IMPORTED: &[(&str, &str)] = &[("cachefile", "none")];

/// Where the kernel makes a node for each disk and partition it finds
/// (devtmpfs), before it announces the device and before udev names it.
const DEVICES: &str = "/dev";

/// What an import gives its pool: its root dataset's properties, each a
/// name and its value; its plain datasets and those of them made apart;
/// and the things planned with them.
type Imported<'a> = (
    &'a [(String, String)],
    (&'a [Named], &'a [String]),
    &'a [String],
);

/// The pool `pool` imported, `external` whether its members may be on a
/// disk anybody can take out, its root dataset given `root`'s properties
/// and each of `plain` given to it as its record says -- those of `apart`
/// made apart ([`Made::Apart`]), each of `things` planned with its dataset
/// -- and its headroom, of `share`, where the record plans it or had it; a
/// bound its backup set let go where `backed_up` is not.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn imported(
    zfs: &Zfs,
    machine: &Machine,
    (pool, external, share, backed_up): (&str, bool, Share, bool),
    (root, (plain, apart), things): Imported<'_>,
    told: &mut Told,
) -> Result<(), String> {
    let (guid, _) =
        atomos_pools_model::importable(machine, (pool, external)).map_err(|why| said(&why))?;
    match zfs.imported(pool).map_err(|why| said(&why))? {
        Some(imported) => {
            let state = imported.state().map_err(|why| said(&why))?;
            if let Some(why) = foreign(pool, guid, &state) {
                return Err(why);
            }
        }
        None => taken(zfs, machine, (pool, external), guid, told)?,
    }
    if told.failed() {
        return Ok(());
    }
    let state = zfs.state_of(pool).map_err(|why| said(&why))?;
    if let Some(why) = unwell(pool, &state) {
        crate::journal::not_imported(told, why);
    }
    let dataset = zfs.dataset(pool).map_err(|why| said(&why))?;
    for (name, value) in root {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/repairs.tsv): A-3, the root dataset's properties set again at every import"
        )]
        dataset.set(name, value).map_err(|why| said(&why))?;
    }
    released(&dataset, (pool, backed_up), told)?;
    // The headroom given as every dataset is, where the record names it:
    // made where it plans it, said where it was made and is gone. Its
    // share of the room the datasets have as it is made.
    let headroom = headroom::dataset(pool);
    let mut named = plain.to_vec();
    let planned = recorded(&dataset, pool, &headroom);
    let made = if planned.is_some() {
        // Programs' room, not people's files: made as ZFS makes one.
        named.push(Named {
            name: headroom.clone(),
            people_s: false,
        });
        let (members, absent) = state.leaves();
        let percent = headroom::share(machine, (&members, absent.len()), share);
        let space = dataset.room().ok_or_else(|| {
            format!("the room of the pool {pool} cannot be read: its headroom is not made")
        })?;
        let read = super::upkeep::read_of(&dataset);
        Some((headroom.as_str(), headroom::made((space, read), percent)))
    } else {
        None
    };
    super::datasets::given(zfs, (pool, None, made), (&named, apart, things), told);
    if let (Some(Stage::Planned), Some((_, Made::Refreservation(bytes)))) = (planned, made) {
        reserved(zfs, &headroom, bytes)?;
    }
    Ok(())
}

/// The bound the backup set on the root `root` of the pool `pool` let go
/// where the pool is backed up no more (`backed_up` false), as
/// [`room::released`] decides, in the order [`room::RELEASING`] gives: the
/// record marked pending ([`room::PENDING`]), its quota let go, and the
/// record struck ([`room::STRUCK`]), so that a start cut between them lets
/// it go again, or applies it where the pool is backed up again; said.
/// Nothing for a pool backed up, whose bound its own unit keeps, nor for a
/// root that records nothing or holds a quota not the one recorded, a
/// person's.
///
/// # Errors
///
/// What is said at the journal's error level: a setting ZFS refused.
#[expect(
    clippy::disallowed_methods,
    reason = "applied configuration: the backup's bound let go once, as the configuration \
              backs the pool up no more, recorded by the reading struck on its root"
)]
fn released(
    root: &atomos_zfs::dataset::Dataset<'_>,
    (pool, backed_up): (&str, bool),
    told: &mut Told,
) -> Result<(), String> {
    let quota = root
        .property(Property::Quota)
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or(0);
    let recorded = super::upkeep::recorded_of(root);
    let Some(said_so) = room::released(pool, backed_up, quota, recorded) else {
        return Ok(());
    };
    for write in room::RELEASING {
        match write {
            room::Write::Mark => root.set(room::READ, room::PENDING),
            room::Write::LetGo => root.set("quota", "none"),
            room::Write::Strike => root.set(room::READ, room::STRUCK),
            // No part of a bound let go ([`room::APPLYING`]'s).
            room::Write::Set | room::Write::Record => Ok(()),
        }
        .map_err(|why| said(&why))?;
    }
    told.heard_from(said_so);
    Ok(())
}

/// The stage at which the record of the pool `pool`'s datasets, its root
/// `root`'s, names its headroom `headroom`: none where it names none,
/// carries no record, or one that does not read, which the datasets'
/// giving says.
fn recorded(root: &atomos_zfs::dataset::Dataset<'_>, pool: &str, headroom: &str) -> Option<Stage> {
    root.user_property(PROPERTY)
        .ok()
        .flatten()
        .and_then(|text| Record::read(pool, &text).ok())
        .and_then(|record| record.stage(headroom))
}

/// The headroom `headroom`, planned before this import, given the
/// reservation of `bytes` it is made with where it is there without one:
/// OpenZFS makes a dataset in one transaction and sets what it is made
/// with in the next (`zfs_ioc_create`), so a start cut between the two
/// leaves it without, and its record takes it as made. Set at the import
/// that finishes its making alone -- one recorded as made is never set
/// again, a reservation a person let go kept let go.
fn reserved(zfs: &Zfs, headroom: &str, bytes: u64) -> Result<(), String> {
    if !zfs.exists(headroom).map_err(|why| said(&why))? {
        return Ok(());
    }
    let dataset = zfs.dataset(headroom).map_err(|why| said(&why))?;
    if dataset.property(Property::Refreservation).as_deref() == Some("0") {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the headroom whose making a start cut short between its two \
                      transactions, finished with the reservation it is made with"
        )]
        dataset
            .set("refreservation", &bytes.to_string())
            .map_err(|why| said(&why))?;
    }
    Ok(())
}

/// The pool `pool` of the GUID `guid` found on its members and imported,
/// its disks waited for as [`Watch`] decides; refused, each reason said in
/// `told`, where it is not seen in time.
fn taken(
    zfs: &Zfs,
    machine: &Machine,
    (pool, external): (&str, bool),
    guid: u64,
    told: &mut Told,
) -> Result<(), String> {
    // Watching before the first look: a disk that comes while it looks is
    // told at the next wait.
    let disks = Disks::open().map_err(|why| {
        format!(
            "the disks that come and go in {DEVICES} are not watched ({})",
            said(&why)
        )
    })?;
    let hostid = atomos_pools_model::hostid(machine).map_err(|why| said(&why))?;
    let mut watch = Watch::new(pool, guid, Instant::now());
    loop {
        let (_, devices) =
            atomos_pools_model::importable(machine, (pool, external)).map_err(|why| said(&why))?;
        let devices: Vec<&str> = devices.iter().map(String::as_str).collect();
        // A search that fails saw nothing, and is asked again within the
        // patience: the model keeps its reason for the refusal.
        let found = if devices.is_empty() {
            Vec::new()
        } else {
            watch.searched(zfs.search(&devices, 0))
        };
        let states: Vec<PoolState> = found.iter().map(|one| one.state.clone()).collect();
        match watch.next(&states, Instant::now()) {
            Next::Import(place) => {
                return match zfs.import(&found[place], IMPORTED, hostid) {
                    Ok(()) => Ok(()),
                    Err(atomos_zfs::Error::Claimed { claim, .. }) => {
                        crate::journal::not_imported(told, claimed(pool, guid, claim));
                        told.failing();
                        Ok(())
                    }
                    Err(why) => Err(format!(
                        "the pool {pool} is not imported: nothing kept on it is mounted ({})",
                        said(&why)
                    )),
                };
            }
            Next::Wait(until) => disks.wait(until).map_err(|why| {
                format!(
                    "the watch over the disks in {DEVICES} failed ({})",
                    said(&why)
                )
            })?,
            Next::Refused(why) => {
                for line in why {
                    crate::journal::not_imported(told, line);
                    told.failing();
                }
                return Ok(());
            }
        }
    }
}

/// The nodes of the devices that come and go in [`DEVICES`], told by
/// inotify: no socket, which a unit of root's never opens (§12b).
struct Disks {
    /// The inotify descriptor, which does not wait.
    told: OwnedFd,
}

impl Disks {
    /// Watching [`DEVICES`] for a node made or removed.
    fn open() -> Result<Self, Errno> {
        #[expect(
            clippy::disallowed_methods,
            reason = "a watch of its own of the device nodes, granted until 04-poolsinsetup takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let told = inotify::init(CreateFlags::NONBLOCK)?;
        inotify::add_watch(&told, DEVICES, WatchFlags::CREATE | WatchFlags::DELETE)?;
        Ok(Self { told })
    }

    /// Until a node is made or removed, or `until`; every event waiting then
    /// read and passed over -- what it says is read from the disks
    /// themselves, and a queue that ran over (`IN_Q_OVERFLOW`) is one more
    /// reason to look. The program installs no signal handler, so that no
    /// call is interrupted (`EINTR`).
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 40-poolmembergen deletes it, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn wait(&self, until: Instant) -> Result<(), std::io::Error> {
        let left = until.saturating_duration_since(Instant::now());
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut asked = [PollFd::new(&self.told, PollFlags::IN)];
        atomos_syscall::event::poll(&mut asked, Some(&timeout))?;
        inotify::drained(&self.told, drop)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;

    use super::Disks;

    /// Verifies: REQ-ZFS-10. Technique: error guessing, a descriptor the
    /// kernel says is readable whose read fails other than for want of an
    /// event -- a directory's, which `poll` answers readable and `read`
    /// refuses with `EISDIR`. Oracle: the kernel itself.
    #[test]
    fn a_watch_whose_read_fails_fails_by_the_kernel_s_reason() {
        let directory = std::fs::File::open(env!("CARGO_MANIFEST_DIR")).expect("a directory");
        let disks = Disks {
            told: directory.into(),
        };
        let until = Instant::now() + Duration::from_secs(5);
        let refused = disks.wait(until).expect_err("refused");
        assert_eq!(
            refused.raw_os_error(),
            Some(Errno::ISDIR.raw_os_error()),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
