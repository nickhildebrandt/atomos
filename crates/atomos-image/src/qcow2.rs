// SPDX-License-Identifier: Apache-2.0

//! A qcow2 disk image, which is the file a hypervisor is given.
//!
//! The last of the three encoders a [VM target](../../../docs/planning/the-vm-target.md)
//! needs, after [`crate::fat`] and [`crate::gpt`]: a partition table, a
//! filesystem in a partition, and a file that says *this is a disk with those on
//! it*.
//!
//! ## Why qcow2 rather than a raw disk
//!
//! Because most of a disk is nothing. An ESP is at least 256 MiB — FAT32's own
//! floor is 65 525 clusters — and holds a kernel and a boot loader; a data
//! partition that a first boot will make a filesystem on holds nothing at all. A
//! raw image is that size on disk and that size to copy; a qcow2 holds only the
//! clusters that have something in them, and everything else reads as zeroes
//! because the format says an unallocated cluster does.
//!
//! **That is the one thing in this file that changes what a build produces
//! rather than only how it is written**: a cluster of zeroes is not allocated at
//! all, so a disk is a file the size of what is on it -- the UKI and the
//! filesystem's own tables -- rather than the size of its partitions.
//!
//! ## What a qcow2 is, in the order it is written
//!
//! | Cluster | What |
//! | --- | --- |
//! | 0 | The **header**: the virtual size, where the tables are, and which features the file uses |
//! | next | The **refcount table**, which points at the refcount blocks |
//! | next | The **refcount blocks**: how many references each cluster of *this file* has, which is one for every cluster this writer allocates |
//! | next | The **L1 table**: one entry per 512 MiB of the virtual disk |
//! | then | An **L2 table** per L1 entry that has anything under it |
//! | then | The **data clusters**, in the order the disk holds them |
//!
//! The layout is the one `qemu-img create` itself writes, in the same order, and
//! that is deliberate: a file laid out the way the reference implementation lays
//! it out is one whose oddities are the format's rather than ours.
//!
//! ## Two traps, both silent
//!
//! **Everything is big-endian.** The format is, throughout, and every other
//! structure in this crate is little-endian — so a field written the way the
//! neighbouring code writes one is a file `qemu-img` calls corrupt.
//!
//! **The copied flag.** Bit 63 of an L1 or L2 entry says "the cluster this points
//! at has exactly one reference". A file whose refcounts say one and whose entries
//! do not set it is one `qemu-img check` reports as an error on every cluster,
//! and no hypervisor complains until something writes to it.

use std::io::Write;

/// How large a cluster is: 64 KiB, which is what `qemu-img` chooses and what the
/// tables below are sized against.
const CLUSTER: u64 = 65_536;

/// The same number, as the header writes it.
const CLUSTER_BITS: u32 = 16;

/// A sector, for callers that think in them.
const SECTOR: u64 = 512;

/// How many entries an L2 table holds: a cluster of eight-byte entries.
const L2_ENTRIES: u64 = CLUSTER / 8;

/// The largest disk a qcow2 file of these clusters can describe so that QEMU
/// opens it: its L1 table may take 32 MiB, eight bytes an entry, and every
/// entry covers a cluster's worth of L2 entries, each a cluster.
pub const LARGEST: u64 = (32 << 20) / 8 * L2_ENTRIES * CLUSTER;

/// How many clusters one refcount block accounts for: sixteen-bit refcounts, so
/// a cluster of them covers four times as many clusters as an L2 table does.
const REFCOUNTS_PER_BLOCK: u64 = CLUSTER * 8 / 16;

/// How many refcount-table entries fit in a cluster.
const REFCOUNT_TABLE_ENTRIES: u64 = CLUSTER / 8;

/// `QFI\xfb`, which is what a reader looks for.
const MAGIC: &[u8; 4] = b"QFI\xfb";

/// Version 3, the one that has refcount widths and feature bits.
const VERSION: u32 = 3;

/// Sixteen-bit refcounts: `refcount_order` is the power of two, so four.
const REFCOUNT_ORDER: u32 = 4;

/// How long the header is, including the compression byte and its padding.
/// `qemu-img` writes 112 for a version 3 file and so does this.
const HEADER_LENGTH: u32 = 112;

/// Bit 63 of an L1 or L2 entry: the cluster it points at has one reference.
const COPIED: u64 = 1 << 63;

/// A piece of the disk that has something in it.
///
/// Byte offsets rather than sectors, because what a caller has is a filesystem
/// and a table and it knows where each one goes.
#[derive(Debug, Clone, Copy)]
pub struct Extent<'a> {
    /// Where it starts on the virtual disk, in bytes.
    pub at: u64,
    /// What is there.
    pub bytes: &'a [u8],
}

/// A disk: how large it is, and what is on it.
#[derive(Debug, Clone)]
pub struct Disk<'a> {
    /// The virtual size, in 512-byte sectors. What a guest sees.
    pub sectors: u64,
    /// What is on it, in order and not overlapping.
    pub extents: &'a [Extent<'a>],
}

/// What was written, for the build log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packed {
    /// How large the file is.
    pub bytes: u64,
    /// How many of the disk's clusters had anything in them, and are therefore
    /// in the file at all.
    pub clusters: u64,
}

/// Why a disk could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A disk of no size.
    #[error("a disk of no sectors is not a disk")]
    Empty,

    /// A disk larger than a qcow2 file can describe to the programs that
    /// read one.
    #[error(
        "a disk of {sectors} sectors is larger than {} bytes, the most a qcow2 disk can be \
         and still be opened: QEMU refuses one whose table of tables is past 32 MiB",
        LARGEST
    )]
    TooLarge {
        /// How many sectors were asked for.
        sectors: u64,
    },

    /// Something that does not fit on the disk it is on.
    #[error(
        "an extent at byte {at} is {length} bytes long, and the disk holds {bytes}. A disk \
         image that says it contains something past its own end is one a guest reads as \
         truncated"
    )]
    OutOfRange {
        /// Where it starts.
        at: u64,
        /// How long it is.
        length: usize,
        /// How large the disk is, in bytes.
        bytes: u64,
    },

    /// Two things in the same place.
    #[error(
        "the extent at byte {at} starts inside the one before it, which ends at {ends}. Two \
         extents on one byte is a disk whose contents depend on the order they were written in"
    )]
    Overlap {
        /// Where the second one starts.
        at: u64,
        /// Where the first one ends.
        ends: u64,
    },

    /// Extents given out of order, which is the same fault as an overlap and
    /// worth a different message.
    #[error(
        "the extent at byte {at} comes after one that starts at {previous}. They are written \
         in the order they are given, so the order has to be the disk's"
    )]
    OutOfOrder {
        /// Where this one starts.
        at: u64,
        /// Where the previous one did.
        previous: u64,
    },

    /// The output could not be written.
    #[error("writing the disk image")]
    Io(#[from] std::io::Error),
}

/// Write the disk.
///
/// # Errors
///
/// [`Error`] for a disk that could not be described — an extent past its end, two
/// on one byte, extents out of order — or whatever the writer said.
pub fn write(disk: &Disk<'_>, out: &mut impl Write) -> Result<Packed, Error> {
    if disk.sectors == 0 {
        return Err(Error::Empty);
    }
    let bytes = disk
        .sectors
        .checked_mul(SECTOR)
        .filter(|bytes| *bytes <= LARGEST)
        .ok_or(Error::TooLarge {
            sectors: disk.sectors,
        })?;
    checked(disk, bytes)?;

    // Which clusters of the virtual disk have anything in them. A cluster of
    // zeroes is left out: the format says an unallocated cluster reads as zeroes,
    // and that is what makes this file smaller than the disk it describes.
    let used = clusters_with_something_in_them(disk, bytes);

    // Which L1 entries have an L2 table under them, in order.
    let mut l2_needed: Vec<u64> = used.iter().map(|cluster| cluster / L2_ENTRIES).collect();
    l2_needed.dedup();

    let virtual_clusters = bytes.div_ceil(CLUSTER);
    let l1_entries = virtual_clusters.div_ceil(L2_ENTRIES).max(1);
    let l1_clusters = (l1_entries * 8).div_ceil(CLUSTER);

    let layout = Layout::of(
        l1_clusters,
        u64::try_from(l2_needed.len()).unwrap_or(0),
        u64::try_from(used.len()).unwrap_or(0),
    );

    out.write_all(&header(bytes, l1_entries, &layout))?;
    out.write_all(&refcount_table(&layout))?;
    out.write_all(&refcount_blocks(&layout))?;
    out.write_all(&l1_table(l1_entries, l1_clusters, &l2_needed, &layout))?;
    out.write_all(&l2_tables(&used, &l2_needed, &layout))?;

    // The data, cluster by cluster, out of the extents: straight from the one
    // that holds all of it, which is nearly every cluster of a UKI, and through
    // one reused buffer otherwise. A cluster is 64 KiB and a disk is not
    // something to hold twice.
    let mut cluster = vec![0u8; usize::try_from(CLUSTER).unwrap_or(0)];
    for index in &used {
        if let Some(whole) = within_one(disk, *index) {
            out.write_all(whole)?;
        } else {
            fill(&mut cluster, disk, *index);
            out.write_all(&cluster)?;
        }
    }

    Ok(Packed {
        bytes: layout.total() * CLUSTER,
        clusters: u64::try_from(used.len()).unwrap_or(0),
    })
}

/// Where everything is, in clusters from the start of the file.
///
/// The order is `qemu-img`'s own: header, refcount table, refcount blocks, L1
/// table, L2 tables, data.
struct Layout {
    /// How many clusters the refcount table takes.
    refcount_table: u64,
    /// How many refcount blocks there are.
    refcount_blocks: u64,
    /// How many clusters the L1 table takes.
    l1: u64,
    /// How many L2 tables there are, one cluster each.
    l2: u64,
    /// How many data clusters there are.
    data: u64,
}

impl Layout {
    /// Work out the sizes, which depend on each other in one place: a refcount
    /// block accounts for the file's own clusters, **including the refcount
    /// blocks themselves**. So the answer is computed twice rather than guessed
    /// once — and twice is enough, which is the sort of claim that deserves the
    /// reason rather than the word: one more block accounts for another 32 768
    /// clusters and costs one, so a second round cannot need a third.
    fn of(l1: u64, l2: u64, data: u64) -> Self {
        let fixed = 1 + l1 + l2 + data;
        let guessed = (fixed + 2).div_ceil(REFCOUNTS_PER_BLOCK).max(1);
        let guessed_table = guessed.div_ceil(REFCOUNT_TABLE_ENTRIES).max(1);

        let blocks = (fixed + guessed + guessed_table)
            .div_ceil(REFCOUNTS_PER_BLOCK)
            .max(1);
        let table = blocks.div_ceil(REFCOUNT_TABLE_ENTRIES).max(1);
        debug_assert!(
            (fixed + blocks + table).div_ceil(REFCOUNTS_PER_BLOCK) <= blocks,
            "the second round settles it"
        );

        Self {
            refcount_table: table,
            refcount_blocks: blocks,
            l1,
            l2,
            data,
        }
    }

    /// Where the refcount table starts: straight after the header's cluster,
    /// which is where `qemu-img` puts it too.
    const REFCOUNT_TABLE_AT: u64 = 1;

    /// Where the first refcount block is.
    fn refcount_blocks_at(&self) -> u64 {
        Self::REFCOUNT_TABLE_AT + self.refcount_table
    }

    /// Where the L1 table is.
    fn l1_at(&self) -> u64 {
        self.refcount_blocks_at() + self.refcount_blocks
    }

    /// Where the first L2 table is.
    fn l2_at(&self) -> u64 {
        self.l1_at() + self.l1
    }

    /// Where the first data cluster is.
    fn data_at(&self) -> u64 {
        self.l2_at() + self.l2
    }

    /// How many clusters the file holds.
    fn total(&self) -> u64 {
        self.data_at() + self.data
    }
}

/// Every reason a disk could not be described.
fn checked(disk: &Disk<'_>, bytes: u64) -> Result<(), Error> {
    let mut previous: Option<(u64, u64)> = None;
    for extent in disk.extents {
        let length = u64::try_from(extent.bytes.len()).unwrap_or(u64::MAX);
        if extent.at + length > bytes {
            return Err(Error::OutOfRange {
                at: extent.at,
                length: extent.bytes.len(),
                bytes,
            });
        }
        if let Some((started, ends)) = previous {
            if extent.at < started {
                return Err(Error::OutOfOrder {
                    at: extent.at,
                    previous: started,
                });
            }
            if extent.at < ends {
                return Err(Error::Overlap {
                    at: extent.at,
                    ends,
                });
            }
        }
        previous = Some((extent.at, extent.at + length));
    }
    Ok(())
}

/// Which clusters of the virtual disk hold a byte that is not zero.
fn clusters_with_something_in_them(disk: &Disk<'_>, bytes: u64) -> Vec<u64> {
    let mut used: Vec<u64> = Vec::new();
    let last = bytes.div_ceil(CLUSTER);

    for extent in disk.extents {
        let length = u64::try_from(extent.bytes.len()).unwrap_or(0);
        if length == 0 {
            continue;
        }
        let first = extent.at / CLUSTER;
        let ends = (extent.at + length - 1) / CLUSTER;
        for index in first..=ends.min(last.saturating_sub(1)) {
            if used.last() == Some(&index) {
                continue;
            }
            // Zeroes are not written: an unallocated cluster reads as zeroes, so
            // a cluster that holds nothing but them is a cluster the file does
            // not need. This is what keeps an ESP's free space and an empty
            // data partition out of the file.
            if holds_anything(disk, index) {
                used.push(index);
            }
        }
    }
    used.sort_unstable();
    used.dedup();
    used
}

/// Whether a cluster of the virtual disk holds a byte that is not zero.
fn holds_anything(disk: &Disk<'_>, index: u64) -> bool {
    let start = index * CLUSTER;
    let end = start + CLUSTER;
    disk.extents.iter().any(|extent| {
        let length = u64::try_from(extent.bytes.len()).unwrap_or(0);
        let from = extent.at.max(start);
        let to = (extent.at + length).min(end);
        if from >= to {
            return false;
        }
        let at = usize::try_from(from - extent.at).unwrap_or(0);
        let until = usize::try_from(to - extent.at).unwrap_or(0);
        extent.bytes[at..until].iter().any(|byte| *byte != 0)
    })
}

/// A cluster of the virtual disk that lies wholly inside one extent, as that
/// extent's bytes.
fn within_one<'a>(disk: &Disk<'a>, index: u64) -> Option<&'a [u8]> {
    let start = index * CLUSTER;
    disk.extents.iter().find_map(|extent| {
        let from = usize::try_from(start.checked_sub(extent.at)?).ok()?;
        extent
            .bytes
            .get(from..from + usize::try_from(CLUSTER).ok()?)
    })
}

/// One cluster of the virtual disk, as bytes.
fn fill(cluster: &mut [u8], disk: &Disk<'_>, index: u64) {
    cluster.fill(0);
    let start = index * CLUSTER;
    let end = start + CLUSTER;

    for extent in disk.extents {
        let length = u64::try_from(extent.bytes.len()).unwrap_or(0);
        let from = extent.at.max(start);
        let to = (extent.at + length).min(end);
        if from >= to {
            continue;
        }
        let at = usize::try_from(from - extent.at).unwrap_or(0);
        let until = usize::try_from(to - extent.at).unwrap_or(0);
        let into = usize::try_from(from - start).unwrap_or(0);
        let piece = &extent.bytes[at..until];
        cluster[into..into + piece.len()].copy_from_slice(piece);
    }
}

/// The header, and the cluster it sits in.
fn header(bytes: u64, l1_entries: u64, layout: &Layout) -> Vec<u8> {
    let mut cluster = vec![0u8; usize::try_from(CLUSTER).unwrap_or(0)];
    let put32 = |cluster: &mut Vec<u8>, at: usize, value: u32| {
        cluster[at..at + 4].copy_from_slice(&value.to_be_bytes());
    };
    let put64 = |cluster: &mut Vec<u8>, at: usize, value: u64| {
        cluster[at..at + 8].copy_from_slice(&value.to_be_bytes());
    };

    cluster[0..4].copy_from_slice(MAGIC);
    put32(&mut cluster, 4, VERSION);
    // 8..24: no backing file. A disk that is a difference against another file is
    // not something this project produces: an image is whole or it is not an
    // image (§13).
    put32(&mut cluster, 20, CLUSTER_BITS);
    put64(&mut cluster, 24, bytes);
    // 32: not encrypted. qcow2's own encryption is the format's, and what this
    // project encrypts it encrypts with LUKS on the machine.
    put32(
        &mut cluster,
        36,
        u32::try_from(l1_entries).unwrap_or(u32::MAX),
    );
    put64(&mut cluster, 40, layout.l1_at() * CLUSTER);
    put64(&mut cluster, 48, Layout::REFCOUNT_TABLE_AT * CLUSTER);
    put32(
        &mut cluster,
        56,
        u32::try_from(layout.refcount_table).unwrap_or(u32::MAX),
    );
    // 60..72: no snapshots. 72..96: no feature bits of any kind — nothing here
    // uses an extension, and a bit set is a reader that refuses the file.
    put32(&mut cluster, 96, REFCOUNT_ORDER);
    put32(&mut cluster, 100, HEADER_LENGTH);
    // 104 is the compression type, zero for zlib, and nothing here is compressed
    // anyway. Everything after the header is a zero extension type, which is
    // what "no more extensions" means.
    cluster
}

/// The refcount table: one entry per refcount block.
fn refcount_table(layout: &Layout) -> Vec<u8> {
    let mut clusters = vec![0u8; usize::try_from(layout.refcount_table * CLUSTER).unwrap_or(0)];
    for index in 0..layout.refcount_blocks {
        let at = usize::try_from(index * 8).unwrap_or(0);
        let block = (layout.refcount_blocks_at() + index) * CLUSTER;
        clusters[at..at + 8].copy_from_slice(&block.to_be_bytes());
    }
    clusters
}

/// The refcount blocks: one reference to every cluster this file has.
///
/// Every cluster is allocated exactly once and nothing shares one, because
/// nothing here is a snapshot or a difference against another file. So the blocks
/// are a run of ones as long as the file is, and zeroes after it.
fn refcount_blocks(layout: &Layout) -> Vec<u8> {
    let mut clusters = vec![0u8; usize::try_from(layout.refcount_blocks * CLUSTER).unwrap_or(0)];
    for index in 0..layout.total() {
        let at = usize::try_from(index * 2).unwrap_or(0);
        clusters[at..at + 2].copy_from_slice(&1u16.to_be_bytes());
    }
    clusters
}

/// The L1 table: where the L2 table for each 512 MiB of the disk is.
fn l1_table(l1_entries: u64, l1_clusters: u64, l2_needed: &[u64], layout: &Layout) -> Vec<u8> {
    let mut clusters = vec![0u8; usize::try_from(l1_clusters * CLUSTER).unwrap_or(0)];
    debug_assert!(
        l2_needed.last().is_none_or(|entry| *entry < l1_entries),
        "every table is inside the disk, because every cluster is"
    );
    for (position, entry) in l2_needed.iter().enumerate() {
        let at = usize::try_from(entry * 8).unwrap_or(0);
        let l2 = (layout.l2_at() + u64::try_from(position).unwrap_or(0)) * CLUSTER;
        clusters[at..at + 8].copy_from_slice(&(l2 | COPIED).to_be_bytes());
    }
    clusters
}

/// The L2 tables: where the data cluster for each cluster of the disk is.
///
/// Walked once rather than searched per cluster: `used` is sorted, so the
/// clusters belonging to one table are consecutive in it, and the data clusters
/// are written in the same order.
fn l2_tables(used: &[u64], l2_needed: &[u64], layout: &Layout) -> Vec<u8> {
    let count = u64::try_from(l2_needed.len()).unwrap_or(0);
    let mut clusters = vec![0u8; usize::try_from(count * CLUSTER).unwrap_or(0)];
    let mut position = 0usize;

    for (which, table) in l2_needed.iter().enumerate() {
        while let Some(cluster) = used.get(position) {
            if cluster / L2_ENTRIES != *table {
                break;
            }
            let inside = cluster % L2_ENTRIES;
            let at = usize::try_from(u64::try_from(which).unwrap_or(0) * CLUSTER + inside * 8)
                .unwrap_or(0);
            let data = (layout.data_at() + u64::try_from(position).unwrap_or(0)) * CLUSTER;
            clusters[at..at + 8].copy_from_slice(&(data | COPIED).to_be_bytes());
            position += 1;
        }
    }
    clusters
}
