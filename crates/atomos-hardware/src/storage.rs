// SPDX-License-Identifier: Apache-2.0

//! What the machine's block devices make work wait for, and the room a
//! file system has left by its blocks and by its files (roadmap M7.93):
//! each device's completed operations and the time they waited, how long
//! it was busy and what is in flight now (`/sys/block/<device>/stat` and
//! `inflight`, the kernel's `Documentation/block/stat.rst`) -- a device's
//! latency is the time its operations waited over how many there were
//! between two readings, its busy share the time it was busy over the time
//! between them, each time a count of milliseconds the kernel keeps in 32
//! bits and that wraps ([`Milliseconds`]) --; and a file system's room, its inodes beside its
//! blocks ([`room`], statvfs(3)): a file system with blocks to spare and
//! no inode left refuses every new file all the same.
//!
//! What ZFS's pools wait for -- room above their reserve, the write
//! throttle, their transaction groups -- is roadmap M7.95's, read from
//! ZFS's own counters: a pool's devices show here as each disk's.

use std::path::Path;
use std::time::Duration;

use crate::kernel_file::{self, Error, Unlike};

/// The most a device's `stat` says: 17 fields of at most 20 digits.
const STAT_BOUND: usize = 512;

/// The most a device's `inflight` says.
const INFLIGHT_BOUND: usize = 64;

/// A time a block device's `stat` counts, in milliseconds, as the kernel
/// writes it: an `unsigned int` (block/genhd.c, `part_stat_show`), which
/// wraps past 4,294,967,295 -- 49.7 days of one operation in flight, a
/// busy disk's queue in days. Compared by [`Milliseconds::since`], never by
/// subtraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Milliseconds(pub u32);

impl Milliseconds {
    /// The time counted between `earlier` and this reading, one wrap
    /// between them at most.
    #[must_use]
    pub fn since(self, earlier: Self) -> Duration {
        Duration::from_millis(u64::from(self.0.wrapping_sub(earlier.0)))
    }
}

/// One kind of operation a block device completed, counted since it
/// appeared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Operations {
    /// Operations completed.
    pub completed: u64,
    /// Operations merged into one beside them before they were issued.
    pub merged: u64,
    /// Sectors of 512 bytes moved.
    pub sectors: u64,
    /// How long they waited, from their issue to their end, together.
    pub waited: Milliseconds,
}

/// A block device's flushes: completed, and how long they waited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flushes {
    /// Flushes completed.
    pub completed: u64,
    /// How long they waited, together.
    pub waited: Milliseconds,
}

/// What a block device's `stat` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockStat {
    /// Its reads.
    pub reads: Operations,
    /// Its writes.
    pub writes: Operations,
    /// Its discards: none before Linux 4.18.
    pub discards: Option<Operations>,
    /// Its flushes: none before Linux 5.5.
    pub flushes: Option<Flushes>,
    /// Operations issued and not yet completed, now.
    pub in_flight: u64,
    /// How long it had an operation in flight: busy.
    pub busy: Milliseconds,
    /// How long its operations were in flight, each counted: the queue's
    /// length over time.
    pub queued: Milliseconds,
}

/// What `text` says as a block device's `stat`: 11, 15 or 17 counts,
/// set off by spaces, each time in milliseconds of 32 bits.
///
/// # Errors
///
/// Another number of counts, one that is no count, or a time past 32
/// bits.
pub fn read_block_stat(text: &str) -> Result<BlockStat, Unlike> {
    let counts = text
        .split_whitespace()
        .map(|count| {
            kernel_file::count::<u64>(count)
                .ok_or_else(|| format!("`{}` is no count", count.escape_debug()))
        })
        .collect::<Result<Vec<u64>, String>>()?;
    if ![11, 15, 17].contains(&counts.len()) {
        return Err(format!("it holds {} counts, not 11, 15 or 17", counts.len()).into());
    }
    let time = |at: usize| {
        u32::try_from(counts[at])
            .map(Milliseconds)
            .map_err(|_| format!("`{}` is no time of 32 bits", counts[at]))
    };
    let operations = |at: usize| -> Result<Operations, String> {
        Ok(Operations {
            completed: counts[at],
            merged: counts[at + 1],
            sectors: counts[at + 2],
            waited: time(at + 3)?,
        })
    };
    Ok(BlockStat {
        reads: operations(0)?,
        writes: operations(4)?,
        discards: (counts.len() >= 15).then(|| operations(11)).transpose()?,
        flushes: (counts.len() == 17)
            .then(|| -> Result<Flushes, String> {
                Ok(Flushes {
                    completed: counts[15],
                    waited: time(16)?,
                })
            })
            .transpose()?,
        in_flight: counts[8],
        busy: time(9)?,
        queued: time(10)?,
    })
}

/// A block device's operations in flight now, by kind (`inflight`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InFlight {
    /// Reads issued and not yet completed.
    pub reads: u64,
    /// Writes issued and not yet completed.
    pub writes: u64,
}

/// What `text` says as a block device's `inflight`: two counts.
///
/// # Errors
///
/// Another number of counts, or one that is no count.
pub fn read_in_flight(text: &str) -> Result<InFlight, Unlike> {
    let counts = text
        .split_whitespace()
        .map(|count| {
            kernel_file::count::<u64>(count)
                .ok_or_else(|| format!("`{}` is no count", count.escape_debug()))
        })
        .collect::<Result<Vec<u64>, String>>()?;
    let [reads, writes] = counts.as_slice() else {
        return Err(format!("it holds {} counts, not two", counts.len()).into());
    };
    Ok(InFlight {
        reads: *reads,
        writes: *writes,
    })
}

/// A block device and what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its name (`nvme0n1`).
    pub name: String,
    /// Its `stat`.
    pub stat: BlockStat,
    /// Its `inflight`.
    pub in_flight: InFlight,
}

/// Every block device of the machine (under `root`, `sys/block`), in the
/// order of their names; one gone during the reading is passed over.
///
/// # Errors
///
/// What listing them or reading a device's files met; [`Error::Malformed`]
/// where one is not the kernel's form.
pub fn devices(root: &Path) -> Result<Vec<Device>, Error> {
    let at = root.join("sys/block");
    let entries = std::fs::read_dir(&at).map_err(|source| Error::of(&at, source))?;
    let mut devices = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::of(&at, source))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        match device(&entry.path(), name) {
            Ok(device) => devices.push(device),
            Err(error) if error.is_gone() => {}
            Err(error) => return Err(error),
        }
    }
    devices.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(devices)
}

/// The device `name`, its files in `directory`.
fn device(directory: &Path, name: String) -> Result<Device, Error> {
    let file = |file: &str, bound: usize| -> Result<(std::path::PathBuf, String), Error> {
        let path = directory.join(file);
        let text = kernel_file::read(&path, bound)?;
        Ok((path, text))
    };
    let (path, text) = file("stat", STAT_BOUND)?;
    let stat = read_block_stat(&text).map_err(|why| Error::malformed(&path, why))?;
    let (path, text) = file("inflight", INFLIGHT_BOUND)?;
    let in_flight = read_in_flight(&text).map_err(|why| Error::malformed(&path, why))?;
    Ok(Device {
        name,
        stat,
        in_flight,
    })
}

/// A file system's room, by its blocks and by its files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// Its size, in bytes.
    pub size: u64,
    /// Bytes free.
    pub free: u64,
    /// Bytes free to an unprivileged writer: less the reserve root keeps.
    pub available: u64,
    /// The files it holds at most: inodes, where its kind counts them;
    /// nought where it does not (btrfs, ZFS's datasets count them as they
    /// go).
    pub files: u64,
    /// How many more files it holds.
    pub files_free: u64,
}

/// The room on the file system `path` is on (statvfs(3)). A file system
/// that answers slowly -- a network's, one stalled -- holds its caller up:
/// it is asked in a worker of its own, never on a loop that must answer.
///
/// # Errors
///
/// What the kernel answered, by its kind ([`Error::of`]).
pub fn room(path: &Path) -> Result<Room, Error> {
    let status = atomos_syscall::fs::statvfs(path).map_err(|errno| {
        Error::of(
            path,
            std::io::Error::from_raw_os_error(errno.raw_os_error()),
        )
    })?;
    let bytes = |fragments: u64| fragments.saturating_mul(status.f_frsize);
    Ok(Room {
        size: bytes(status.f_blocks),
        free: bytes(status.f_bfree),
        available: bytes(status.f_bavail),
        files: status.f_files,
        files_free: status.f_ffree,
    })
}

#[cfg(test)]
mod tests {
    //! The readers held to stat.rst's forms on texts and stand-in trees,
    //! and the room to the file system a test's directory is on.

    use proptest::prelude::*;

    use super::{
        BlockStat, Flushes, InFlight, Milliseconds, Operations, devices, read_block_stat,
        read_in_flight, room,
    };
    use crate::kernel_file::Error;

    /// An `NVMe` disk's `stat` on Linux 6.12, its counts padded as the kernel
    /// pads them.
    const NVME: &str = "  120345     2001  9831234    50210   88012     9100  7712300   301234        3    95012   351444      412        0  1200000      140     6010     2210\n";

    /// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle:
    /// specification (stat.rst: the 17 fields in their order, times in
    /// milliseconds; 15 without flushes, 11 without discards).
    #[test]
    fn a_device_s_stat_says_each_kind_of_operation_and_its_waits() {
        let stat = read_block_stat(NVME).expect("read");
        assert_eq!(
            stat.reads,
            Operations {
                completed: 120_345,
                merged: 2001,
                sectors: 9_831_234,
                waited: Milliseconds(50_210),
            }
        );
        assert_eq!(
            (stat.writes.completed, stat.writes.waited.0),
            (88_012, 301_234)
        );
        assert_eq!(
            (stat.in_flight, stat.busy.0, stat.queued.0),
            (3, 95_012, 351_444)
        );
        assert_eq!(
            stat.discards
                .map(|discards| (discards.completed, discards.sectors)),
            Some((412, 1_200_000))
        );
        assert_eq!(
            stat.flushes
                .map(|flushes| (flushes.completed, flushes.waited.0)),
            Some((6010, 2210))
        );
        let fifteen: Vec<&str> = NVME.split_whitespace().take(15).collect();
        let older = read_block_stat(&fifteen.join(" ")).expect("read");
        assert_eq!(
            (older.discards.is_some(), older.flushes),
            (true, None::<Flushes>)
        );
        let eleven = read_block_stat(&fifteen[..11].join(" ")).expect("read");
        assert_eq!((eleven.discards, eleven.flushes), (None, None));
        for (unread, why) in [
            ("1 2 3", "it holds 3 counts, not 11, 15 or 17"),
            (
                "1 2 3 4 5 6 7 8 9 10 11 12",
                "it holds 12 counts, not 11, 15 or 17",
            ),
            ("1 2 x", "`x` is no count"),
            ("1 2 +3 4 5 6 7 8 9 10 11", "`+3` is no count"),
            (
                "1 2 3 4294967296 5 6 7 8 9 10 11",
                "`4294967296` is no time of 32 bits",
            ),
            (
                "1 2 3 4 5 6 7 8 9 10 11 12 13 14 4294967297",
                "`4294967297` is no time of 32 bits",
            ),
            (
                "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 4294967298",
                "`4294967298` is no time of 32 bits",
            ),
        ] {
            assert_eq!(read_block_stat(unread), Err(why.into()), "{unread:?}");
        }
        assert_eq!(BlockStat::default().in_flight, 0);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: boundary. Oracle:
    /// specification (block/genhd.c: a time an `unsigned int` of
    /// milliseconds, which wraps; the time between two readings across
    /// one wrap is what was counted).
    #[test]
    fn a_device_s_time_between_two_readings_is_counted_across_its_wrap() {
        assert_eq!(
            Milliseconds(95_012).since(Milliseconds(12)).as_millis(),
            95_000
        );
        assert_eq!(
            Milliseconds(4)
                .since(Milliseconds(u32::MAX - 5))
                .as_millis(),
            10
        );
        assert_eq!(Milliseconds(7).since(Milliseconds(7)).as_millis(), 0);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle:
    /// specification (block/genhd.c: `inflight` holds reads and writes).
    #[test]
    fn a_device_s_in_flight_operations_are_its_reads_and_writes() {
        assert_eq!(
            read_in_flight("       2        5\n"),
            Ok(InFlight {
                reads: 2,
                writes: 5
            })
        );
        assert_eq!(
            read_in_flight("1\n"),
            Err("it holds 1 counts, not two".into())
        );
        assert_eq!(read_in_flight("1 -2\n"), Err("`-2` is no count".into()));
        assert_eq!(read_in_flight("+1 2\n"), Err("`+1` is no count".into()));
    }

    /// A device laid under `root` with its two files.
    fn lay(root: &std::path::Path, name: &str, stat: &str, inflight: &str) {
        let at = root.join("sys/block").join(name);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("stat"), stat).expect("laid");
        std::fs::write(at.join("inflight"), inflight).expect("laid");
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification (every entry of `sys/block`; one gone passed
    /// over; one not of the form refused with its file).
    #[test]
    fn every_device_is_read_in_the_order_of_its_name() {
        let root = tempfile::tempdir().expect("a directory");
        assert!(devices(root.path()).is_err_and(|error| error.is_gone()));
        lay(root.path(), "vda", NVME, "0 3\n");
        lay(root.path(), "nvme0n1", NVME, "1 2\n");
        std::fs::create_dir_all(root.path().join("sys/block/loop0")).expect("made");
        // A name that is no UTF-8 is no device the kernel names: passed over.
        std::fs::create_dir(
            root.path()
                .join("sys/block")
                .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff")),
        )
        .expect("made");
        let read = devices(root.path()).expect("read");
        assert_eq!(
            read.iter()
                .map(|device| (device.name.as_str(), device.in_flight.writes))
                .collect::<Vec<_>>(),
            [("nvme0n1", 2), ("vda", 3)]
        );
        std::fs::write(root.path().join("sys/block/vda/inflight"), "x\n").expect("laid");
        assert!(
            matches!(devices(root.path()), Err(Error::Malformed { path, .. }) if path.ends_with("vda/inflight"))
        );
        std::fs::write(root.path().join("sys/block/vda/stat"), "1\n").expect("laid");
        assert!(
            matches!(devices(root.path()), Err(Error::Malformed { path, .. }) if path.ends_with("vda/stat"))
        );
        std::fs::remove_file(root.path().join("sys/block/vda/stat")).expect("removed");
        std::fs::create_dir(root.path().join("sys/block/vda/stat")).expect("made");
        assert!(matches!(devices(root.path()), Err(Error::File { .. })));
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: invariant (statvfs(3): what is free is at most the size,
    /// what is available at most what is free; a path gone is said gone).
    #[test]
    fn a_file_system_s_room_is_its_blocks_and_its_files() {
        let at = tempfile::tempdir().expect("a directory");
        let room = room(at.path()).expect("asked");
        assert!(room.size > 0);
        assert!(
            room.free <= room.size && room.available <= room.free,
            "{room:?}"
        );
        assert!(room.files_free <= room.files, "{room:?}");
        assert!(
            super::room(&at.path().join("gone"))
                .expect_err("gone")
                .is_gone()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-383. Technique: property. Oracle:
        /// specification (any 17 counts the kernel could write -- its
        /// times of 32 bits -- are read in their places).
        #[test]
        fn any_stat_the_kernel_could_write_is_read_in_its_places(
            mut counts in any::<[u64; 17]>(),
            times in any::<[u32; 6]>(),
        ) {
            for (at, time) in [3, 7, 9, 10, 14, 16].into_iter().zip(times) {
                counts[at] = u64::from(time);
            }
            let text = counts.map(|count| format!("{count:>8}")).join(" ") + "\n";
            let stat = read_block_stat(&text).expect("the kernel's form");
            prop_assert_eq!((stat.reads.completed, stat.writes.sectors, stat.in_flight), (counts[0], counts[6], counts[8]));
            prop_assert_eq!(
                [stat.reads.waited, stat.writes.waited, stat.busy, stat.queued],
                [times[0], times[1], times[2], times[3]].map(Milliseconds)
            );
            prop_assert_eq!(stat.discards.map(|discards| discards.waited), Some(Milliseconds(times[4])));
            prop_assert_eq!(stat.flushes, Some(Flushes { completed: counts[15], waited: Milliseconds(times[5]) }));
        }
    }
}
