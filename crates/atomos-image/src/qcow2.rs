// SPDX-License-Identifier: Apache-2.0

//! A qcow2 disk image: the file `atomos test` starts a machine from, and
//! never a delivery.
//!
//! A virtual machine is delivered as one sparse raw image for every
//! hypervisor ([`crate::raw`], Q-427, decision 0141 as amended). qcow2 is
//! the test harness's own format, for what a raw file cannot do: an
//! [overlay](#an-overlay-which-no-build-ships) over a disk image that leaves
//! the image beneath it unwritten, and -- in the same encoder, with no backing
//! file -- the disk a test lays out around a virtual machine's UKI
//! ([`crate::disk::write`]), which QEMU starts from beside the overlays and
//! whose writes a run discards.
//!
//! ## Why it holds only what is on the disk
//!
//! Most of a disk is nothing. An ESP is at least 256 MiB — FAT32's own
//! floor is 65 525 clusters — and holds a kernel and a boot loader; a data
//! partition that a first boot will make a filesystem on holds nothing at all.
//! A qcow2 holds only the clusters that have something in them, and everything
//! else reads as zeroes because the format says an unallocated cluster does:
//! a cluster of zeroes is not allocated at all, so a test's disk is a file the
//! size of what is on it -- the UKI and the filesystem's own tables -- rather
//! than the size of its partitions.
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
//! ## An overlay, which no build ships
//!
//! A disk a test lays out is whole ([`write()`]). The one file here that is a
//! difference against another is the disk `atomos test` starts a disk image
//! from ([`overlay`]): the image beneath it as its backing file, which QEMU
//! opens read-only, and in the overlay the stretch it covers -- the ESP,
//! written again around the test's UKI -- whole. A cluster of that stretch
//! that holds nothing is an entry that reads as zeroes (bit 0 of an L2 entry,
//! version 3's own), never one left unallocated, which would read the
//! backing file's bytes beneath it; outside it every cluster is left to the
//! backing file. The header names the backing file's format in the
//! extension QEMU reads it from, so that nothing is probed.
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
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::sparse::Disk;

/// How large a cluster is: 64 KiB, which is what `qemu-img` chooses and what the
/// tables below are sized against.
const CLUSTER: u64 = 65_536;

/// The same number, as the header writes it.
const CLUSTER_BITS: u32 = 16;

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

/// Bit 0 of an L2 entry of a version 3 file: the cluster reads as zeroes,
/// whatever a backing file holds beneath it.
const ZEROES: u64 = 1;

/// The header extension that names the backing file's format.
const BACKING_FORMAT: u32 = 0xE279_2ACA;

/// The longest name of a backing file QEMU reads.
const BACKING_NAME_LONGEST: usize = 1023;

/// What an overlay is a difference against, and what of the disk it holds
/// itself ([`overlay`]).
#[derive(Debug, Clone)]
pub struct Backing<'a> {
    /// The backing file, by an absolute path: QEMU reads a relative one from
    /// the overlay's directory, which is not where a test's image is.
    pub file: &'a Path,
    /// QEMU's name for its format: `qcow2`, `raw`, `vpc`, `vmdk`.
    pub format: &'a str,
    /// The bytes of the disk the overlay holds whole, from the first to past
    /// the last, on clusters' bounds: the backing file is never read there.
    /// An empty stretch holds nothing of its own: every byte is read from
    /// the backing file, and what a machine writes goes to the overlay --
    /// a vendor's cloud image beneath the disk a machine starts from.
    pub covered: Range<u64>,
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
    /// A disk that could not be described.
    #[error(transparent)]
    Disk(#[from] crate::sparse::Error),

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

    /// An overlay whose covered stretch is not whole clusters of the disk.
    #[error(
        "an overlay covering bytes {start} to {end} of a disk of {bytes}: what it holds itself \
         is whole clusters of {CLUSTER} bytes within the disk, as a cluster is read from the \
         overlay or from the file beneath it and never from both"
    )]
    Uncovered {
        /// Where the stretch starts.
        start: u64,
        /// Where it ends.
        end: u64,
        /// How large the disk is.
        bytes: u64,
    },

    /// A backing file QEMU would not find by the name written.
    #[error(
        "{path} cannot be the file beneath an overlay: QEMU reads it by an absolute path of at \
         most {BACKING_NAME_LONGEST} bytes"
    )]
    BackingNamed {
        /// The path given.
        path: PathBuf,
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
    written(disk, None, out)
}

/// Write the disk as an overlay of `backing`: what it holds in the stretch
/// `backing.covered`, zeroes and all, and everything else read from the
/// backing file beneath it. The disk's extents lie in that stretch.
///
/// # Errors
///
/// As [`write()`]; [`Error::Uncovered`] for a stretch that is not whole
/// clusters of the disk or an extent outside it, and
/// [`Error::BackingNamed`] for a backing file QEMU would not find by its
/// name.
pub fn overlay(
    disk: &Disk<'_>,
    backing: &Backing<'_>,
    out: &mut impl Write,
) -> Result<Packed, Error> {
    written(disk, Some(backing), out)
}

/// [`write`], and [`overlay`] where there is a backing file.
fn written(
    disk: &Disk<'_>,
    backing: Option<&Backing<'_>>,
    out: &mut impl Write,
) -> Result<Packed, Error> {
    let bytes = disk.checked()?;
    if bytes > LARGEST {
        return Err(Error::TooLarge {
            sectors: disk.sectors,
        });
    }

    // Which clusters of the virtual disk have anything in them. A cluster of
    // zeroes is left out: the format says an unallocated cluster reads as zeroes,
    // and that is what makes this file smaller than the disk it describes.
    let used = disk.chunks_with_something_in_them(CLUSTER);
    // Beneath an overlay, an unallocated cluster reads the backing file: one
    // of the covered stretch that holds nothing says it reads as zeroes.
    let (reading_zeroes, beneath) = match backing {
        Some(backing) => (
            zeroed(backing, &used, bytes)?,
            Some((named(backing.file)?, backing.format)),
        ),
        None => (Vec::new(), None),
    };

    // Which L1 entries have an L2 table under them, in order.
    let mut l2_needed: Vec<u64> = used
        .iter()
        .chain(&reading_zeroes)
        .map(|cluster| cluster / L2_ENTRIES)
        .collect();
    l2_needed.sort_unstable();
    l2_needed.dedup();

    let virtual_clusters = bytes.div_ceil(CLUSTER);
    let l1_entries = virtual_clusters.div_ceil(L2_ENTRIES).max(1);
    let l1_clusters = (l1_entries * 8).div_ceil(CLUSTER);

    let layout = Layout::of(
        l1_clusters,
        u64::try_from(l2_needed.len()).unwrap_or(0),
        u64::try_from(used.len()).unwrap_or(0),
    );

    out.write_all(&header(bytes, l1_entries, &layout, beneath))?;
    out.write_all(&refcount_table(&layout))?;
    out.write_all(&refcount_blocks(&layout))?;
    out.write_all(&l1_table(l1_entries, l1_clusters, &l2_needed, &layout))?;
    out.write_all(&l2_tables((&used, &reading_zeroes), &l2_needed, &layout))?;

    // The data, cluster by cluster, out of the extents: straight from the one
    // that holds all of it, which is nearly every cluster of a UKI, and through
    // one reused buffer otherwise. A cluster is 64 KiB and a disk is not
    // something to hold twice.
    let mut cluster = vec![0u8; usize::try_from(CLUSTER).unwrap_or(0)];
    for index in &used {
        if let Some(whole) = disk.within_one(index * CLUSTER, CLUSTER) {
            out.write_all(whole)?;
        } else {
            disk.fill(index * CLUSTER, &mut cluster);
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

/// The header, and the cluster it sits in: for an overlay, the backing
/// file's format in its extension and the file's name after them.
fn header(bytes: u64, l1_entries: u64, layout: &Layout, backing: Option<(&[u8], &str)>) -> Vec<u8> {
    let mut cluster = vec![0u8; usize::try_from(CLUSTER).unwrap_or(0)];
    let put32 = |cluster: &mut Vec<u8>, at: usize, value: u32| {
        cluster[at..at + 4].copy_from_slice(&value.to_be_bytes());
    };
    let put64 = |cluster: &mut Vec<u8>, at: usize, value: u64| {
        cluster[at..at + 8].copy_from_slice(&value.to_be_bytes());
    };

    cluster[0..4].copy_from_slice(MAGIC);
    put32(&mut cluster, 4, VERSION);
    // 8..20: the backing file, where and how long its name is -- nothing for
    // an image a build writes, which is whole (§13).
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
    // 60..72: no snapshots. 72..96: no feature bits of any kind -- an
    // overlay's zeroed entries are version 3's own -- and a bit set is a
    // reader that refuses the file.
    put32(&mut cluster, 96, REFCOUNT_ORDER);
    put32(&mut cluster, 100, HEADER_LENGTH);
    // 104 is the compression type, zero for zlib, and nothing here is compressed
    // anyway. Then the extensions, ended by one of type zero, which is what
    // "no more extensions" means: the backing file's format, its length and
    // itself padded to eight bytes, and after the end its name.
    if let Some((name, format)) = backing {
        let extension = HEADER_LENGTH as usize;
        put32(&mut cluster, extension, BACKING_FORMAT);
        put32(
            &mut cluster,
            extension + 4,
            u32::try_from(format.len()).unwrap_or(u32::MAX),
        );
        cluster[extension + 8..extension + 8 + format.len()].copy_from_slice(format.as_bytes());
        let at = extension + 8 + format.len().next_multiple_of(8) + 8;
        cluster[at..at + name.len()].copy_from_slice(name);
        put64(&mut cluster, 8, at as u64);
        put32(
            &mut cluster,
            16,
            u32::try_from(name.len()).unwrap_or(u32::MAX),
        );
    }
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
/// nothing here is a snapshot -- an overlay's clusters are its own, and
/// what it reads of the file beneath is that file's. So the blocks are a
/// run of ones as long as the file is, and zeroes after it.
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

/// The L2 tables: where the data cluster for each cluster of the disk is,
/// and which clusters of an overlay's covered stretch read as zeroes.
///
/// `used` is sorted, and its clusters are written in its order; each entry
/// is put in the table its cluster is under, found by a search of the
/// tables needed, which the clusters themselves made.
fn l2_tables((used, zeroed): (&[u64], &[u64]), l2_needed: &[u64], layout: &Layout) -> Vec<u8> {
    let count = u64::try_from(l2_needed.len()).unwrap_or(0);
    let mut clusters = vec![0u8; usize::try_from(count * CLUSTER).unwrap_or(0)];
    let mut put = |cluster: u64, entry: u64| {
        let which = l2_needed
            .binary_search(&(cluster / L2_ENTRIES))
            .unwrap_or_default();
        let at =
            usize::try_from(u64::try_from(which).unwrap_or(0) * CLUSTER + cluster % L2_ENTRIES * 8)
                .unwrap_or(0);
        clusters[at..at + 8].copy_from_slice(&entry.to_be_bytes());
    };
    for (position, cluster) in used.iter().enumerate() {
        let data = (layout.data_at() + u64::try_from(position).unwrap_or(0)) * CLUSTER;
        put(*cluster, data | COPIED);
    }
    for cluster in zeroed {
        put(*cluster, ZEROES);
    }
    clusters
}

/// The clusters of the stretch `backing` covers that hold nothing, in
/// order: each read as zeroes rather than from the file beneath. Every
/// cluster that holds something lies in the stretch, which lies on
/// clusters' bounds -- or ends with the disk -- within it; an empty
/// stretch has none, and so nothing holds anything.
fn zeroed(backing: &Backing<'_>, used: &[u64], bytes: u64) -> Result<Vec<u64>, Error> {
    let Range { start, end } = backing.covered;
    let uncovered = || Error::Uncovered { start, end, bytes };
    if start > end || end > bytes || start % CLUSTER != 0 || (end % CLUSTER != 0 && end != bytes) {
        return Err(uncovered());
    }
    let covered = start / CLUSTER..end.div_ceil(CLUSTER);
    if used.iter().any(|cluster| !covered.contains(cluster)) {
        return Err(uncovered());
    }
    Ok(covered
        .filter(|cluster| used.binary_search(cluster).is_err())
        .collect())
}

/// The name a backing file is written under: its absolute path, as bytes.
fn named(file: &Path) -> Result<&[u8], Error> {
    use std::os::unix::ffi::OsStrExt as _;
    let name = file.as_os_str().as_bytes();
    if !file.is_absolute() || name.len() > BACKING_NAME_LONGEST {
        return Err(Error::BackingNamed {
            path: file.to_owned(),
        });
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    //! The arithmetic of a file larger than any a test writes: a refcount
    //! block counts 32 768 clusters -- sixteen bits each in 64 KiB -- and the
    //! refcount table holds 8 192 blocks, eight bytes each. Written here as
    //! the format says them, not as this file's constants do.

    use super::{CLUSTER, Layout, refcount_table};

    #[test]
    fn the_refcounts_count_every_cluster_their_own_included_and_no_more() {
        // Every count of data clusters up to a few blocks' worth, so that
        // every edge a block or a table cluster has is crossed, and a few
        // far beyond.
        for data in (0..=200_000).chain([300_000_000, 1 << 34]) {
            let l2 = data / 8_192 + 1;
            let layout = Layout::of(1, l2, data);
            let total = layout.total();
            assert_eq!(
                total,
                1 + layout.refcount_table + layout.refcount_blocks + 1 + l2 + data,
                "{data}"
            );
            assert!(
                layout.refcount_blocks * 32_768 >= total,
                "{data}: uncounted"
            );
            assert!(
                (layout.refcount_blocks - 1) * 32_768 < total,
                "{data}: a block more than needed"
            );
            assert!(
                layout.refcount_table * 8_192 >= layout.refcount_blocks,
                "{data}"
            );
            assert!(
                (layout.refcount_table - 1) * 8_192 < layout.refcount_blocks,
                "{data}: a table cluster more than needed"
            );
        }
    }

    #[test]
    fn the_refcount_table_points_at_each_block_in_turn() {
        let layout = Layout::of(1, 40, 100_000);
        assert_eq!(layout.refcount_blocks, 4);
        let table = refcount_table(&layout);
        for index in 0..4u64 {
            let at = usize::try_from(index * 8).expect("small");
            let entry = u64::from_be_bytes(table[at..at + 8].try_into().expect("eight bytes"));
            assert_eq!(entry, (2 + index) * CLUSTER, "block {index}");
        }
        assert!(table[32..].iter().all(|byte| *byte == 0));
    }
}
