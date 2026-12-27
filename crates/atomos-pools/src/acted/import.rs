// SPDX-License-Identifier: Apache-2.0

//! A pool imported, before the local filesystems are mounted, by the GUID
//! the machine created it with and from its members alone
//! ([`atomos_pools_model::importable`], [`atomos_pools_model::acts::import`]): its
//! disks waited for as the kernel makes or removes each node of theirs in
//! `/dev`, told by inotify, never by looking again and again; never forced
//! -- one another host holds is refused, as `zpool import` without `-f`
//! refuses it --, nothing of it mounted,
//! and no cache file, which a root in memory would not keep. Then what a
//! creation a crash cut short may have left undone, and what a
//! configuration added since: the root dataset's properties set again, and
//! each dataset without a key of its own made where it is not there. Last,
//! where the boot's first import finds the pool created by this kernel --
//! its initial load time zero --, the mark of a pool created at this start
//! laid in the unit's own directory under `/run`
//! ([`atomos_pools_model::created_mark`]); every later import of the boot
//! takes it away first, before anything else it does
//! ([`atomos_pools_model::first_import`]).

use std::os::fd::OwnedFd;
use std::time::Instant;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_pools_model::Machine;
use atomos_pools_model::acts::Told;
use atomos_pools_model::acts::import::{Next, Watch, claimed, foreign, unwell};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_zfs::Zfs;
use atomos_zfs_model::state::PoolState;

/// The pool's properties as it is imported: no cache file.
const IMPORTED: &[(&str, &str)] = &[("cachefile", "none")];

/// Where the kernel makes a node for each disk and partition it finds
/// (devtmpfs), before it announces the device and before udev names it.
const DEVICES: &str = "/dev";

/// What is read of inotify's events at a time: each a header of 16 bytes
/// and a name, which a node's never makes long.
const EVENTS: usize = 4096;

/// The pool `pool` imported, `external` whether its members may be on a
/// disk anybody can take out, its root dataset given `root`'s properties
/// and each of `plain` made where it is not there.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn imported(
    zfs: &Zfs,
    machine: &Machine,
    (pool, external): (&str, bool),
    (root, plain): (&[(String, String)], &[String]),
    told: &mut Told,
) -> Result<(), String> {
    // Whether this is the boot's first import, said first: a later one
    // takes the mark of a pool created at this start away before anything
    // else, whatever becomes of it.
    let first = atomos_pools_model::first_import(machine, pool).unwrap_or_else(|why| {
        told.say(
            Priority::Error,
            format!(
                "whether the pool {pool} was created at this start is not known ({}): what is \
                 made at that start alone -- the device vault -- is not made",
                said(&why)
            ),
        );
        false
    });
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
        told.say(Priority::Error, why);
    }
    let dataset = zfs.dataset(pool).map_err(|why| said(&why))?;
    // Each set where it says otherwise: an import run again within the
    // boot, its datasets mounted, would be refused setting a property that
    // mounts to what it is already.
    for (name, value) in root {
        dataset
            .set_where_otherwise(name, value)
            .map_err(|why| said(&why))?;
    }
    for one in plain {
        if !zfs.exists(one).map_err(|why| said(&why))? {
            zfs.make(one, None).map_err(|why| {
                format!(
                    "{one} is not made: nothing is mounted from it ({})",
                    said(&why)
                )
            })?;
        }
    }
    if first {
        marked(zfs, machine, pool, told);
    }
    Ok(())
}

/// The mark that the pool `pool` was created at this start laid by the
/// boot's first import, by what ZFS says of it -- whether this kernel
/// loaded it from its disks -- read here, in the machine's user namespace,
/// where ZFS answers ([`atomos_pools_model::created_marked`]); before the
/// unit is started.
/// Where it cannot be, said at the error level, and nothing is marked:
/// what is made at the start that creates its pool alone is not made, and
/// the import stands.
fn marked(zfs: &Zfs, machine: &Machine, pool: &str, told: &mut Told) {
    let marked = zfs
        .pool(pool)
        .and_then(|looked| looked.loaded())
        .map_err(|why| said(&why))
        .and_then(|loaded| {
            atomos_pools_model::created_marked(machine, pool, loaded).map_err(|why| said(&why))
        });
    match marked {
        Ok(true) => told.say(
            Priority::Info,
            format!(
                "the pool {pool} was created at this start: what is made at that start alone \
                 -- the device vault -- is made"
            ),
        ),
        Ok(false) => {}
        Err(why) => told.say(
            Priority::Error,
            format!(
                "whether the pool {pool} was created at this start is not known ({why}): what \
                 is made at that start alone -- the device vault -- is not made"
            ),
        ),
    }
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
                        told.fail(claimed(pool, guid, claim));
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
                    told.fail(line);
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
        let told = inotify::init(CreateFlags::NONBLOCK)?;
        inotify::add_watch(&told, DEVICES, WatchFlags::CREATE | WatchFlags::DELETE)?;
        Ok(Self { told })
    }

    /// Until a node is made or removed, or `until`; every event waiting then
    /// read and passed over -- what it says is read from the disks
    /// themselves, and a queue that ran over (`IN_Q_OVERFLOW`) is one more
    /// reason to look. The program installs no signal handler, so that no
    /// call is interrupted (`EINTR`).
    fn wait(&self, until: Instant) -> Result<(), Errno> {
        let left = until.saturating_duration_since(Instant::now());
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut asked = [PollFd::new(&self.told, PollFlags::IN)];
        atomos_syscall::event::poll(&mut asked, Some(&timeout))?;
        let mut events = [0_u8; EVENTS];
        // Read until nothing is left, which the descriptor answers `EAGAIN`:
        // the one end of the loop where nothing failed.
        loop {
            if let Err(error) = atomos_syscall::io::read(&self.told, &mut events) {
                return (error != Errno::AGAIN).then_some(error).map_or(Ok(()), Err);
            }
        }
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
        assert_eq!(disks.wait(until), Err(Errno::ISDIR));
    }
}
