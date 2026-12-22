// SPDX-License-Identifier: Apache-2.0

//! A stream-optimised VMDK: what VMware, VirtualBox and the clouds that import
//! a VMware disk take (Q-085).
//!
//! The format VMware calls `streamOptimized` (*Virtual Disk Format 5.0*): a
//! header, the disk's own description as text, then every grain of 64 KiB
//! that holds anything, each compressed with deflate and behind a marker that
//! says where it goes -- and at the end the tables that say where each grain
//! is, written once everything they point at has been. One pass, front to
//! back, which is what makes it the format an upload is made in. A grain of
//! zeroes is not in the file, as a cluster of zeroes is not in a qcow2.
//!
//! The header is little-endian, unlike qcow2's and VHD's. Nothing in it changes
//! from one write to the next: the disk's content identifier is derived by the
//! caller, as the disk's own identifiers are (§13).

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::sparse::{Disk, SECTOR};

/// A grain: 128 sectors, 64 KiB, which is what every writer of the format
/// uses.
const GRAIN_SECTORS: u64 = 128;

/// The same, in bytes.
const GRAIN: u64 = GRAIN_SECTORS * SECTOR;

/// How many grains one grain table points at.
const PER_TABLE: u64 = 512;

/// `KDMV`, little-endian: what a reader looks for.
const MAGIC: u32 = 0x564d_444b;

/// Newlines are checked, grains are compressed, and markers say where things
/// are: the flags of a stream-optimised disk.
const FLAGS: u32 = 1 | (1 << 16) | (1 << 17);

/// Where the description is, and how much room it has: sector 1, twenty
/// sectors, as `qemu-img` lays it out.
const DESCRIPTION_AT: u64 = 1;
const DESCRIPTION_SECTORS: u64 = 20;

/// Where the first grain is: after one grain's worth of header and
/// description.
const OVERHEAD: u64 = GRAIN_SECTORS;

/// The grain directory is at the end, which the header says with all ones.
const AT_THE_END: u64 = u64::MAX;

/// What a marker says follows it.
const TABLE: u32 = 1;
const DIRECTORY: u32 = 2;
const FOOTER: u32 = 3;

/// How many grains are compressed together, across every core, before they
/// are written: 32 MiB of disk.
const BATCH: usize = 512;

/// Why a disk could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A disk that could not be described.
    #[error(transparent)]
    Disk(#[from] crate::sparse::Error),

    /// A disk larger than the format's tables can point into.
    #[error("a disk of {bytes} bytes is past what a stream-optimised VMDK of 32-bit tables holds")]
    TooLarge {
        /// How large it is.
        bytes: u64,
    },

    /// A name the description cannot call the file by ([`names`]).
    #[error(
        "{name:?} is no name a VMDK's description holds: it has a quote or a control character"
    )]
    Unnamable {
        /// The name.
        name: String,
    },

    /// The output could not be written.
    #[error("writing the disk image")]
    Io(#[from] std::io::Error),
}

/// Whether a VMDK's description can call its file `name`: a quoted string on
/// a line of its own, which holds no quote and no control character.
#[must_use]
pub fn names(name: &str) -> bool {
    !name
        .chars()
        .any(|character| character == '"' || character.is_control())
}

/// Write the disk; answers the file's length.
///
/// `name` is what the description calls the file, and `id` the content
/// identifier it gives the disk.
///
/// # Errors
///
/// [`Error`] for a disk that could not be described, a name the description
/// cannot hold, or what the writer said.
pub fn write(disk: &Disk<'_>, name: &str, id: u32, out: &mut impl Write) -> Result<u64, Error> {
    if !names(name) {
        return Err(Error::Unnamable {
            name: name.to_owned(),
        });
    }
    let bytes = disk.checked()?;
    let mut out = Counted { out, written: 0 };

    out.write_all(&header(disk.sectors, 0))?;
    let mut description = description(disk.sectors, name, id).into_bytes();
    description.resize(
        usize::try_from(DESCRIPTION_SECTORS * SECTOR).unwrap_or(0),
        0,
    );
    out.write_all(&description)?;
    pad(&mut out, OVERHEAD * SECTOR)?;

    // Every grain that holds anything, compressed a batch at a time on every
    // core and written in order; where each landed is kept for its table.
    // Only those: a table entry for every grain of the disk would be four
    // bytes per 64 KiB of it, used or not -- 64 GiB of memory for the largest
    // disk a configuration may declare.
    let grains = disk.chunks_with_something_in_them(GRAIN);
    let mut landed: Vec<(u64, u32)> = Vec::with_capacity(grains.len());
    for batch in grains.chunks(BATCH) {
        for (grain, compressed) in batch.iter().zip(compressed(disk, batch)?) {
            landed.push((*grain, sector_of(out.written, bytes)?));
            out.write_all(&(grain * GRAIN_SECTORS).to_le_bytes())?;
            out.write_all(
                &u32::try_from(compressed.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            )?;
            out.write_all(&compressed)?;
            let until = out.written.next_multiple_of(SECTOR);
            pad(&mut out, until)?;
        }
    }

    // The grain tables that point at anything, then the directory that points
    // at them; a table nothing is in is a directory entry of nought. The
    // grains came in order, so each table's are one run of them.
    let table_sectors = PER_TABLE * 4 / SECTOR;
    let mut written: Vec<(u64, u32)> = Vec::new();
    for run in landed.chunk_by(|one, other| one.0 / PER_TABLE == other.0 / PER_TABLE) {
        let mut table = vec![0u8; usize::try_from(PER_TABLE * 4).unwrap_or(0)];
        for (grain, sector) in run {
            let at = usize::try_from(grain % PER_TABLE * 4).unwrap_or(0);
            table[at..at + 4].copy_from_slice(&sector.to_le_bytes());
        }
        out.write_all(&marker(table_sectors, TABLE))?;
        written.push((run[0].0 / PER_TABLE, sector_of(out.written, bytes)?));
        out.write_all(&table)?;
    }
    let tables = disk.sectors.div_ceil(GRAIN_SECTORS).div_ceil(PER_TABLE);
    let directory_sectors = (tables * 4).div_ceil(SECTOR);
    out.write_all(&marker(directory_sectors, DIRECTORY))?;
    let directory_at = out.written / SECTOR;
    let mut next = written.iter().peekable();
    for index in 0..tables {
        let entry = next
            .next_if(|(table, _)| *table == index)
            .map_or(0, |(_, sector)| *sector);
        out.write_all(&entry.to_le_bytes())?;
    }
    let until = out.written.next_multiple_of(SECTOR);
    pad(&mut out, until)?;

    // The header again, now saying where the directory is, and the end.
    out.write_all(&marker(1, FOOTER))?;
    out.write_all(&header(disk.sectors, directory_at))?;
    out.write_all(&[0u8; 512])?;
    Ok(out.written)
}

/// These grains of the disk, each compressed on its own, on every core.
fn compressed(disk: &Disk<'_>, grains: &[u64]) -> Result<Vec<Vec<u8>>, std::io::Error> {
    let workers = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let share = grains.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| {
        let running: Vec<_> = grains
            .chunks(share)
            .map(|some| {
                scope.spawn(move || {
                    let mut buffer = vec![0u8; usize::try_from(GRAIN).unwrap_or(0)];
                    some.iter()
                        .map(|grain| {
                            let start = grain * GRAIN;
                            let whole = disk.within_one(start, GRAIN).unwrap_or_else(|| {
                                disk.fill(start, &mut buffer);
                                &buffer
                            });
                            // The fastest level: most of a disk is a UKI that
                            // is compressed already, and what is not -- a
                            // filesystem's tables -- is mostly zeroes, which
                            // any level takes out.
                            let mut encoder = ZlibEncoder::new(
                                Vec::with_capacity(whole.len() / 2),
                                Compression::fast(),
                            );
                            encoder.write_all(whole)?;
                            encoder.finish()
                        })
                        .collect::<std::io::Result<Vec<_>>>()
                })
            })
            .collect();
        let mut all = Vec::with_capacity(grains.len());
        for worker in running {
            all.extend(
                worker
                    .join()
                    .map_err(|_| std::io::Error::other("a compressing thread failed"))??,
            );
        }
        Ok(all)
    })
}

/// The sector a position in the file is, as a table entry holds it.
fn sector_of(position: u64, bytes: u64) -> Result<u32, Error> {
    u32::try_from(position / SECTOR).map_err(|_| Error::TooLarge { bytes })
}

/// Zeroes until the file is this long.
fn pad(out: &mut Counted<'_, impl Write>, until: u64) -> Result<(), std::io::Error> {
    let missing = usize::try_from(until.saturating_sub(out.written)).unwrap_or(0);
    out.write_all(&vec![0u8; missing])
}

/// A marker: a sector saying what follows and how many sectors of it.
fn marker(sectors: u64, kind: u32) -> [u8; 512] {
    let mut marker = [0u8; 512];
    marker[0..8].copy_from_slice(&sectors.to_le_bytes());
    marker[12..16].copy_from_slice(&kind.to_le_bytes());
    marker
}

/// The header, at the front saying the directory is at the end, and at the
/// end saying where.
fn header(sectors: u64, directory: u64) -> [u8; 512] {
    let mut header = [0u8; 512];
    header[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    header[4..8].copy_from_slice(&3u32.to_le_bytes());
    header[8..12].copy_from_slice(&FLAGS.to_le_bytes());
    header[12..20].copy_from_slice(&sectors.to_le_bytes());
    header[20..28].copy_from_slice(&GRAIN_SECTORS.to_le_bytes());
    header[28..36].copy_from_slice(&DESCRIPTION_AT.to_le_bytes());
    header[36..44].copy_from_slice(&DESCRIPTION_SECTORS.to_le_bytes());
    header[44..48].copy_from_slice(&u32::try_from(PER_TABLE).unwrap_or(0).to_le_bytes());
    // 48..56: no redundant directory, which a stream has no room to go back
    // and write.
    let directory = if directory == 0 {
        AT_THE_END
    } else {
        directory
    };
    header[56..64].copy_from_slice(&directory.to_le_bytes());
    header[64..72].copy_from_slice(&OVERHEAD.to_le_bytes());
    // 72: shut down cleanly. Then the four characters a transfer that mangles
    // line endings would change, and deflate.
    header[73..77].copy_from_slice(b"\n \r\n");
    header[77..79].copy_from_slice(&1u16.to_le_bytes());
    header
}

/// The disk's description: what it is, and what a BIOS would make of it.
fn description(sectors: u64, name: &str, id: u32) -> String {
    let cylinders = (sectors / (16 * 63)).min(65_535);
    format!(
        "# Disk DescriptorFile\n\
         version=1\n\
         CID={id:08x}\n\
         parentCID=ffffffff\n\
         createType=\"streamOptimized\"\n\
         \n\
         # Extent description\n\
         RW {sectors} SPARSE \"{name}\"\n\
         \n\
         # The Disk Data Base\n\
         #DDB\n\
         \n\
         ddb.virtualHWVersion = \"4\"\n\
         ddb.geometry.cylinders = \"{cylinders}\"\n\
         ddb.geometry.heads = \"16\"\n\
         ddb.geometry.sectors = \"63\"\n\
         ddb.adapterType = \"ide\"\n"
    )
}

/// A writer that knows how much it has written.
struct Counted<'a, W: Write> {
    out: &'a mut W,
    written: u64,
}

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.out.write(bytes)?;
        self.written += u64::try_from(written).unwrap_or(0);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    #[test]
    fn what_is_written_is_counted_and_flushed_through() {
        let mut out = std::io::BufWriter::new(Vec::new());
        let mut counted = super::Counted {
            out: &mut out,
            written: 0,
        };
        counted.write_all(b"grain").unwrap();
        assert_eq!(counted.written, 5);
        assert!(counted.out.get_ref().is_empty(), "still buffered");
        counted.flush().unwrap();
        assert_eq!(out.get_ref(), b"grain");
    }

    #[test]
    fn a_name_the_description_cannot_quote_is_refused_before_a_byte() {
        for name in ["runner.vmdk", "vm disk.vmdk", "caf\u{e9}.vmdk"] {
            assert!(super::names(name), "{name}");
        }
        let disk = crate::sparse::Disk {
            sectors: 8,
            extents: &[],
        };
        for name in ["run\"ner.vmdk", "run\nner.vmdk", "run\u{7f}.vmdk"] {
            assert!(!super::names(name), "{name:?}");
            let mut out = Vec::new();
            let refused = super::write(&disk, name, 1, &mut out).expect_err("refused");
            let said = atomos_error::said(&refused);
            assert!(
                said.contains("no name a VMDK's description holds"),
                "{said}"
            );
            assert!(out.is_empty(), "nothing written");
        }
    }
}
