// SPDX-License-Identifier: Apache-2.0

//! The pool's creation at the machine's first start (Q-370), as its act
//! asks for it: what is to become of the pool -- nothing where its GUID is
//! kept, kept where a start cut short made it, created on its members
//! otherwise -- the layout it is created with, and its GUID kept once it is.

use std::io::Seek as _;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_hardware::redundancy::Layout;
use atomos_pool_members::tables::sectors_of;
use atomos_pool_members::{Unread, member};
use atomos_zfs_model::vdev::{Top, Tree};

use crate::{
    Decided, Machine, Noticed, Pool, Unanswered, decided, hostid, list, listed_for, record,
    takeable,
};

/// What a creation asks of its unit once a round while it waits for
/// members: handed their numbers, whether the unit is to stop.
pub type Waiting<'a> = &'a mut dyn FnMut(&[u32]) -> bool;

/// What a creation says at the notice level while it waits for the
/// members `missing` of the pool `pool`, on no disk the machine has yet:
/// which they are, and the disk to put in, marked as the first of them --
/// the line a person looking at a start that takes its time reads, before
/// the refusal [`PATIENCE`](crate::PATIENCE) later.
#[must_use]
pub fn waits_for(pool: &str, missing: &[u32]) -> String {
    let numbers: Vec<String> = missing.iter().map(u32::to_string).collect();
    let (each, is) = if missing.len() == 1 {
        ("member", "is")
    } else {
        ("members", "are")
    };
    format!(
        "the pool {pool} waits for its {each} {}, which {is} on no disk this machine has yet: put \
         in the disk marked {}",
        numbers.join(", "),
        missing
            .first()
            .map_or_else(String::new, |first| member(pool, *first))
    )
}

/// The members `devices`, in their order, laid out as `laid` says: each a
/// top-level vdev of its own for a stripe, else every member in the one
/// mirror or RAIDZ that survives what the pool is asked to -- none left
/// over and none a spare.
#[must_use]
pub fn layout(devices: &[String], laid: Layout) -> Tree {
    let top = match laid {
        Layout::Stripe { .. } => devices.iter().cloned().map(Top::Partition).collect(),
        Layout::Mirror { .. } => vec![Top::Mirror(devices.to_vec())],
        Layout::Parity { parity, .. } => vec![Top::Raidz {
            parity,
            members: devices.to_vec(),
        }],
    };
    Tree { top }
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
    /// kept before the start ended -- whose GUID its act keeps ([`kept`])
    /// once it has finished what that start left undone
    /// ([`crate::datasets::finished`]): a start cut before the GUID is
    /// kept is found so again by the next.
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
/// or until its call, handed the members waited for, says the unit is to
/// stop ([`decided`]) -- what it
/// passed or took from a disk anybody can put in put in `noticed`. A pool
/// made already is this machine's, its GUID kept by the act once its
/// creation is finished ([`Creation::Made`]).
///
/// # Errors
///
/// [`Unanswered`], for the journal's error level: the pool is not to be
/// created as it is, its disks could not be read, its GUID could not be
/// read, the machine has no host ID, or the list of its members is not
/// there or not read.
pub fn creation(
    pool: &Pool,
    machine: &Machine,
    waited: (Instant, Waiting<'_>),
    noticed: &mut Noticed,
) -> Result<Creation, Unanswered> {
    if let Some(guid) = record::recorded(&record::read_place(&machine.places.esp)?, &pool.name)? {
        return takeable(machine, (&pool.name, pool.external), guid)
            .map(|devices| Creation::Recorded(guid, devices));
    }
    let hostid = hostid(machine)?;
    let listed = listed_for(pool, &list(machine)?)?;
    match decided(machine, (pool, hostid, &listed), waited, noticed) {
        Ok(Decided::Made(guid)) => Ok(Creation::Made(guid)),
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
    Ok(record::record(
        &record::place(&machine.places.esp)?,
        pool,
        guid,
    )?)
}

/// The block shift a pool laid out as `tree` on `machine` is created with
/// (`ashift`): the largest physical block of its members' disks, as sysfs
/// says each, as a power of two, [`LEAST_ASHIFT`] at the least and
/// [`MOST_ASHIFT`] at the most -- so that no write of the pool is a part of
/// a disk's block, which the disk would read and write again whole, and a
/// pool's block size, fixed once it is made, fits every disk it is made on,
/// as far as OpenZFS makes a pool's blocks large: a disk that says a larger
/// block is written in parts of it, as OpenZFS's own choice writes it.
///
/// # Errors
///
/// [`Unread`] for a member sysfs does not show, and for a disk whose
/// physical block sysfs does not say, or says as no sector size the kernel
/// writes.
pub fn ashift(machine: &Machine, tree: &Tree) -> Result<u64, Unread> {
    let mut shift = LEAST_ASHIFT;
    for path in tree.devices() {
        let said = disk_of(machine, path)?.join("queue/physical_block_size");
        // The hardware's one reader takes a power of two of 512 bytes or
        // more alone, the only blocks the kernel says.
        let bytes = sectors_of(&said)?;
        shift = shift.max(u64::from(bytes.trailing_zeros()));
    }
    Ok(shift.min(MOST_ASHIFT))
}

/// The pool property [`autotrim`] answers, which the creating act sets
/// itself, as it sets the block shift ([`ashift`]).
pub const AUTOTRIM: &str = "autotrim";

/// Whether a pool laid out as `tree` on `machine` trims what it frees as
/// it frees it (`autotrim`, zpoolprops(7)): where every member's disk is
/// an `NVMe` namespace or a disk another machine provides, whose host
/// takes back what a thin disk no longer holds -- and not on a SATA or
/// SAS disk of flash, many of which stall on many small discards, nor on
/// a rotating disk, which has nothing to trim, nor where a member's class
/// is not read: there the weekly trim of every pool of flash frees it in
/// one pass (research zfs-tuning §5.1 and §7.2; the disks' one class
/// reading, [`atomos_hardware::disk::class`]).
#[must_use]
pub fn autotrim(machine: &Machine, tree: &Tree) -> bool {
    // Known of every member, or not at all.
    tree.devices().into_iter().all(|path| {
        disk_of(machine, path).is_ok_and(|disk| {
            matches!(
                atomos_hardware::disk::class(&disk).known(),
                Some(atomos_hardware::disk::Class::Nvme | atomos_hardware::disk::Class::Virtual)
            )
        })
    })
}

/// Where sysfs keeps the disk the device `path` (as `/dev` names it,
/// `/dev/vdb1`) is on, on `machine`: a partition's disk is the directory
/// sysfs keeps it in, and a whole disk is its own.
///
/// # Errors
///
/// [`Unread`] for a device sysfs does not show.
pub(crate) fn disk_of(machine: &Machine, path: &str) -> Result<std::path::PathBuf, Unread> {
    let here = machine.places.block.join(path.trim_start_matches("/dev/"));
    let real = std::fs::canonicalize(&here).map_err(atomos_pool_members::at(&here))?;
    Ok(if real.join("partition").exists() {
        real.parent()
            .map_or_else(|| real.clone(), Path::to_path_buf)
    } else {
        real
    })
}

/// The least block shift a pool is created with (decision 0054): blocks of
/// 4 KiB, which every disk of today has or emulates -- a pool made with
/// smaller ones on such a disk writes each twice, and a pool's block size is
/// fixed once it is made.
pub const LEAST_ASHIFT: u64 = 12;

/// The largest block shift a pool is created with: OpenZFS's `ASHIFT_MAX`
/// (`include/sys/vdev_impl.h`), blocks of 64 KiB -- a larger one
/// `zpool_create()` refuses, so a disk that says a larger physical block
/// would leave the machine with no pool at all.
pub const MOST_ASHIFT: u64 = 16;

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
        let device = machine.places.dev.join(path.trim_start_matches("/dev/"));
        let bytes = std::fs::File::open(&device)
            .and_then(|mut file| file.seek(std::io::SeekFrom::End(0)))
            .map_err(atomos_pool_members::at(&device))?;
        let places = crate::label_places(bytes).unwrap_or_default();
        crate::labels::written(
            &device,
            crate::labels::Holding::Markers,
            &[crate::labels::unmarking(places)],
        )?;
    }
    Ok(())
}

/// Each member of `tree` on `machine` looked at once more right before the
/// pool is created on it (decision 0054: nothing is written over without a
/// look; `zpool_create()` looks at nothing a device holds): opened for this
/// program alone, as `zpool create` opens a disk it looks at -- refused
/// where it is mounted or held -- and found as the marking left it, its
/// own marker and noughts at each of its four places, and no format's
/// signature anywhere the signatures look. Whole disks and partitions
/// alike, every member of a mirror or a RAIDZ.
///
/// # Errors
///
/// [`Unread`]: a member that could not be read, is held, or holds anything
/// written on it since it was marked.
pub fn readied(machine: &Machine, tree: &Tree) -> Result<(), Unread> {
    for path in tree.devices() {
        let device = machine.places.dev.join(path.trim_start_matches("/dev/"));
        let mut file = crate::labels::alone(&device, atomos_syscall::fs::OFlags::RDONLY)?;
        crate::labels::looked(&mut file, &device, crate::labels::Holding::Readied)?;
    }
    Ok(())
}

/// What the create act says of the pool `name` that [`readied`] refused:
/// it is not created, and why.
pub fn unreadied(name: &str) -> impl FnOnce(Unread) -> String + '_ {
    move |why| {
        format!(
            "the pool {name} is not created: a member is not as it was marked ({})",
            atomos_error::said(&why)
        )
    }
}

/// Why a pool just created is not made the machine's.
#[derive(Debug, thiserror::Error)]
pub enum Uncommitted {
    /// A member's markers could not be cleared.
    #[error("a member's markers are not cleared")]
    Marked(#[source] Unread),
    /// Its GUID could not be read of the pool.
    #[error("its GUID is not read: {why}")]
    GuidUnread {
        /// Why, as reading the pool's state said.
        why: String,
    },
    /// Its GUID could not be kept on the ESP.
    #[error("the ESP did not take it")]
    Unkept(#[source] Unanswered),
}

/// The pool `name`, just created on `machine` as `tree`, made the
/// machine's: its members' markers cleared -- the pool is committed, so
/// none may vouch for its labels -- and then its GUID, read of the pool
/// (`guid`, asked only once they are), kept.
///
/// # Errors
///
/// [`Uncommitted`]: a member not unmarked, the GUID not read, or not kept.
pub fn committed<E: std::error::Error>(
    machine: &Machine,
    name: &str,
    tree: &Tree,
    guid: impl FnOnce() -> Result<u64, E>,
) -> Result<(), Uncommitted> {
    unmarked(machine, tree).map_err(Uncommitted::Marked)?;
    let read = guid();
    let guid = read.map_err(|why| Uncommitted::GuidUnread {
        why: atomos_error::said(&why),
    })?;
    kept(machine, name, guid).map_err(Uncommitted::Unkept)
}

/// What is said of the pool `name`, created and not made the machine's
/// (`uncommitted`), as its export answered (`let_go`): let go, which the
/// next start keeps, or not even that.
#[must_use]
pub fn uncommitted<E: std::error::Error>(
    name: &str,
    uncommitted: &Uncommitted,
    let_go: Result<(), E>,
) -> String {
    let why = atomos_error::said(uncommitted);
    match let_go {
        Ok(()) => format!(
            "the pool {name} is created, and let go: its GUID is not kept, which the next start \
             keeps ({why})"
        ),
        Err(refused) => format!(
            "the pool {name} is created, and its GUID is not kept, which the next start keeps \
             ({why}); it could not be let go ({})",
            atomos_error::said(&refused)
        ),
    }
}

/// A pool's refusals as busy, each waited out before it is asked again:
/// the first said at the debug level -- zed holds a pool a moment after
/// its events -- and one that lasts left to the act's error.
#[derive(Debug)]
pub struct AskedAgain<'t> {
    /// Where the first refusal is said.
    told: &'t mut crate::acts::Told,
    /// Whether one was said.
    said: bool,
}

impl<'t> AskedAgain<'t> {
    /// None waited out yet, the first to be said in `told`.
    #[must_use]
    pub fn in_(told: &'t mut crate::acts::Told) -> Self {
        Self { told, said: false }
    }

    /// The refusal `why` waited out for `step` by `nap`, said first where
    /// it is the first.
    pub fn waited(&mut self, step: Duration, why: &dyn std::error::Error, nap: fn(Duration)) {
        if !std::mem::replace(&mut self.said, true) {
            let why = atomos_error::said(why);
            let line = format!("{why}; asked again after {step:?}");
            self.told.say(
                atomos_journal::Priority::Info,
                &atomos_journal::message::pools::POOL_ASKED_AGAIN,
                line,
            );
        }
        nap(step);
    }

    /// [`waited`](Self::waited) as the nap a call that waits out its
    /// refusals as busy is handed: each one waited out by `nap`.
    pub fn napping<E: std::error::Error>(
        &mut self,
        nap: fn(Duration),
    ) -> impl FnMut(Duration, &E) + '_ {
        move |step, why| self.waited(step, why, nap)
    }
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::vdev::{Top, Tree};

    use super::{AskedAgain, MOST_ASHIFT, Uncommitted, ashift, autotrim, committed, uncommitted};
    use crate::tests::{Faked, MIB};

    /// Verifies: REQ-ZFS-10. Technique: decision table of a pool just
    /// created made the machine's: a member that cannot be unmarked, the
    /// GUID not read, kept, and refused for another kept already -- the
    /// GUID asked only once the members are unmarked -- and of what is said
    /// where it is not, let go or not. Oracle: specification (Q-370: a pool
    /// whose GUID is not kept is let go, and the next start keeps it).
    #[test]
    fn a_pool_created_is_the_machine_s_only_once_unmarked_and_kept_and_let_go_otherwise() {
        let faked = Faked::new();
        let machine = faked.machine();
        let tree = |member: &str| Tree {
            top: vec![Top::Partition(format!("/dev/{member}"))],
        };
        let never =
            || -> Result<u64, std::io::Error> { panic!("read before its members are unmarked") };
        let marked = committed(&machine, "data", &tree("vdz1"), never);
        assert!(matches!(marked, Err(Uncommitted::Marked(_))));
        faked.disk("vdb", &[]);
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        let unread = committed(&machine, "data", &tree("vdb1"), || {
            Err(std::io::Error::other("gone"))
        });
        assert!(matches!(&unread, Err(Uncommitted::GuidUnread { why }) if why == "gone"));
        assert!(matches!(
            committed(&machine, "data", &tree("vdb1"), || Ok::<_, std::io::Error>(
                7
            )),
            Ok(())
        ));
        let other = committed(&machine, "data", &tree("vdb1"), || {
            Ok::<_, std::io::Error>(8)
        });
        assert!(matches!(other, Err(Uncommitted::Unkept(_))));
        let why = Uncommitted::GuidUnread {
            why: "gone".to_owned(),
        };
        assert_eq!(
            uncommitted("data", &why, Ok::<(), std::io::Error>(())),
            "the pool data is created, and let go: its GUID is not kept, which the next start \
             keeps (its GUID is not read: gone)"
        );
        assert_eq!(
            uncommitted("data", &why, Err(std::io::Error::other("busy"))),
            "the pool data is created, and its GUID is not kept, which the next start keeps \
             (its GUID is not read: gone); it could not be let go (busy)"
        );
    }

    /// Verifies: REQ-ZFS-2. Technique: equivalence partitioning and
    /// boundary values of the members' physical blocks -- below 4 KiB, of
    /// 4 KiB, of 8 KiB, of 16 KiB, and those the hardware's one reader
    /// refuses as no sector size the kernel writes: none, one that is no
    /// power of two, one beyond every power of two -- a whole disk beside a
    /// partition, a disk whose block sysfs does not say, and a member sysfs
    /// does not show. Oracle:
    /// specification (the coordinator's ruling of 2026-12-24 on finding 5
    /// of zfsjoincover's review).
    #[test]
    fn a_pool_s_block_shift_is_its_largest_physical_block_and_never_below_its_least() {
        let faked = Faked::new();
        for disk in ["vdb", "vdc"] {
            faked.disk(disk, &[]);
            faked.partition(disk, (&format!("{disk}1"), 1), 80 * MIB, &[]);
        }
        let tree = Tree {
            top: vec![Top::Mirror(vec![
                "/dev/vdb1".to_owned(),
                "/dev/vdc1".to_owned(),
            ])],
        };
        let physical = |disk: &str, bytes: &str| {
            std::fs::write(
                faked
                    .machine()
                    .places
                    .block
                    .join(disk)
                    .join("queue/physical_block_size"),
                bytes,
            )
            .expect("written");
        };
        // Disks of 512-byte blocks, and of 4 KiB: the least.
        assert_eq!(ashift(&faked.machine(), &tree).expect("read"), 12);
        physical("vdc", "4096\n");
        assert_eq!(ashift(&faked.machine(), &tree).expect("read"), 12);
        physical("vdc", "8192\n");
        assert_eq!(ashift(&faked.machine(), &tree).expect("read"), 13);
        physical("vdb", "16384\n");
        assert_eq!(ashift(&faked.machine(), &tree).expect("read"), 14);
        // A disk of its own, beside a partition.
        faked.disk("vdd", &[]);
        let beside = Tree {
            top: vec![Top::Mirror(vec![
                "/dev/vdd".to_owned(),
                "/dev/vdc1".to_owned(),
            ])],
        };
        physical("vdd", "16384\n");
        assert_eq!(ashift(&faked.machine(), &beside).expect("read"), 14);
        // The largest OpenZFS makes, and no larger for a disk that says
        // more: 64 KiB, then 128 KiB and 1 MiB, each held to 16.
        physical("vdd", "65536\n");
        assert_eq!(ashift(&faked.machine(), &beside).expect("read"), 16);
        physical("vdd", "131072\n");
        assert_eq!(
            ashift(&faked.machine(), &beside).expect("read"),
            MOST_ASHIFT
        );
        physical("vdd", "1048576\n");
        assert_eq!(ashift(&faked.machine(), &beside).expect("read"), 16);
        for size in ["0".to_owned(), "12288".to_owned(), u64::MAX.to_string()] {
            physical("vdb", &format!("{size}\n"));
            let none = ashift(&faked.machine(), &tree).expect_err("none");
            assert!(
                none.path.ends_with("sys/vdb/queue/physical_block_size")
                    && atomos_error::said(&none.source)
                        .contains(&format!("\"{size}\" is no sector size the kernel writes")),
                "{none:?}"
            );
        }
        physical("vdb", "a lot\n");
        let unsaid = ashift(&faked.machine(), &tree).expect_err("unsaid");
        assert!(
            unsaid.path.ends_with("sys/vdb/queue/physical_block_size"),
            "{unsaid:?}"
        );
        let gone = Tree {
            top: vec![Top::Partition("/dev/vdz1".to_owned())],
        };
        let unseen = ashift(&faked.machine(), &gone).expect_err("unseen");
        assert!(unseen.path.ends_with("sys/vdz1"), "{unseen:?}");
    }

    /// Verifies: roadmap M19.20 (`autotrim` by the members' kind).
    /// Technique: decision table over the members' classes -- a rotating
    /// disk, flash on SATA, a paravirtual disk, one of each beside it, and
    /// a member sysfs does not show. Oracle: specification (research
    /// zfs-tuning §5.1: on for `NVMe` and virtual disks alone, off
    /// elsewhere, the weekly trim freeing the rest).
    #[test]
    fn a_pool_trims_as_it_frees_only_where_every_member_is_a_virtual_or_nvme_disk() {
        let faked = Faked::new();
        for disk in ["vdb", "vdc"] {
            faked.disk(disk, &[]);
            faked.partition(disk, (&format!("{disk}1"), 1), 80 * MIB, &[]);
        }
        let machine = faked.machine();
        let rotational = |disk: &str, switch: &str| {
            std::fs::write(
                machine.places.block.join(disk).join("queue/rotational"),
                switch,
            )
            .expect("written");
        };
        // A disk on virtio's bus: its `subsystem` names the bus.
        let on_virtio = |disk: &str| {
            let bus = faked.machine().places.block.join("bus/virtio");
            std::fs::create_dir_all(&bus).expect("the bus");
            std::os::unix::fs::symlink(&bus, machine.places.block.join(disk).join("subsystem"))
                .expect("linked");
        };
        let both = Tree {
            top: vec![Top::Mirror(vec![
                "/dev/vdb1".to_owned(),
                "/dev/vdc1".to_owned(),
            ])],
        };
        let one = Tree {
            top: vec![Top::Partition("/dev/vdb1".to_owned())],
        };
        rotational("vdb", "1\n");
        rotational("vdc", "0\n");
        assert!(!autotrim(&machine, &one), "a rotating disk");
        rotational("vdb", "0\n");
        assert!(!autotrim(&machine, &both), "flash on SATA");
        on_virtio("vdb");
        assert!(autotrim(&machine, &one), "a paravirtual disk");
        assert!(
            !autotrim(&machine, &both),
            "a paravirtual disk beside flash on SATA"
        );
        on_virtio("vdc");
        assert!(autotrim(&machine, &both), "two paravirtual disks");
        let gone = Tree {
            top: vec![Top::Partition("/dev/vdz1".to_owned())],
        };
        assert!(!autotrim(&machine, &gone), "a member sysfs does not show");
    }

    /// Verifies: REQ-ZFS-10. Technique: state transition of a pool's
    /// refusals as busy waited out: the first said at the debug level with
    /// the wait after it, the next only waited, each wait handed to the
    /// nap. Oracle: specification (the coordinator's ruling of 2026-12-25:
    /// the first refusal a debug line, one that lasted the act's error).
    #[test]
    fn a_refusal_as_busy_is_said_at_the_debug_level_once_and_each_waited_out() {
        thread_local! {
            static NAPS: std::cell::RefCell<Vec<std::time::Duration>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }
        fn nap(step: std::time::Duration) {
            NAPS.with(|naps| naps.borrow_mut().push(step));
        }
        let mut told = crate::acts::Told::default();
        let busy = std::io::Error::other("letting go of the pool data: pool is busy");
        {
            let mut asked = AskedAgain::in_(&mut told);
            asked.waited(std::time::Duration::from_millis(10), &busy, nap);
            let mut napping = asked.napping(nap);
            napping(std::time::Duration::from_millis(20), &busy);
        }
        assert_eq!(
            told.lines(),
            [(
                atomos_journal::Priority::Info,
                &atomos_journal::message::pools::POOL_ASKED_AGAIN,
                "letting go of the pool data: pool is busy; asked again after 10ms".to_owned()
            )]
        );
        assert!(!told.failed());
        let naps = NAPS.with(|naps| naps.borrow().clone());
        assert_eq!(
            naps,
            [
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(20)
            ]
        );
    }
}
