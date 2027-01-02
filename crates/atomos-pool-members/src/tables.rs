// SPDX-License-Identifier: Apache-2.0

//! The partition tables of the machine's disks, as sysfs shows them and
//! the disks hold them: each partition's GPT entry -- its type, its GUID,
//! its name -- read off its disk (Q-370).
//!
//! Where a table's entries lie is read by PID 1's own reader of a GPT's
//! header (`atomos_init::esp::entries`), which finds the ESP with it; the
//! entries themselves are read here. `atomos_image::gpt::read`, the image's
//! reader, is not the one: it holds a table to what atomos and every common
//! tool write -- 128 entries of 128 bytes, both checksums -- and refuses any
//! other, where a member is to be found, and a disk taken for another
//! system's, on whatever table the machine shows; and it would link the
//! image's encoders, libzstd among them, into the programs on the target
//! that find their disks by it. One reader of a GPT's entries for both is
//! the GPT's own crate's to hold, `atomos-boot-disk` (roadmap M3.80), which
//! the block 04-initleaves builds: it takes this module's walks of an entry
//! array, [`entry`] and `used`, and `table_in`'s read of the array, into
//! its one reader.

use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use crate::{Places, Unread, at, number_in};

/// One entry of a GPT: its type, and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its type GUID, in the order a GPT stores it.
    pub kind: [u8; 16],
    /// Its own GUID, the partition's, in the same order.
    pub partition: [u8; 16],
    /// Its name, as far as it is UTF-16 that reads.
    pub name: String,
}

/// The `number`th entry, counted from one, among `entries` of `size` bytes
/// each: nothing where there is none, or it is unused.
#[must_use]
pub fn entry(entries: &[u8], size: u32, number: u32) -> Option<Entry> {
    let size = usize::try_from(size).ok().filter(|size| *size >= 128)?;
    let index = usize::try_from(number.checked_sub(1)?).ok()?;
    let entry = entries.chunks_exact(size).nth(index)?;
    let kind: [u8; 16] = entry.get(..16)?.try_into().ok()?;
    if kind == [0; 16] {
        return None;
    }
    let partition: [u8; 16] = entry.get(16..32)?.try_into().ok()?;
    let units: Vec<u16> = entry[56..128]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    Some(Entry {
        kind,
        partition,
        name: String::from_utf16(&units).ok()?,
    })
}

/// A partition the machine shows, with its GPT entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// As `/dev` names it: `vdb1`.
    pub name: String,
    /// Where sysfs keeps it.
    pub here: PathBuf,
    /// The disk it is of, as `/dev` names it.
    pub disk: String,
    /// Its entry in the disk's table.
    pub entry: Entry,
}

/// Every partition the machine shows now, in the order of their names, with
/// its entry: a partition whose disk has no table is none of these.
///
/// # Errors
///
/// [`Unread`] for the first disk whose logical block sysfs does not say, or
/// whose device cannot be opened or read where its table is.
pub fn shown(places: &Places) -> Result<Vec<Shown>, Unread> {
    let mut unread = Vec::new();
    let out = shown_apart(places, &mut unread, &mut Vec::new());
    unread
        .into_iter()
        .next()
        .map_or(Ok(out), |(_, error)| Err(error))
}

/// The table of a disk as it was read, once: the GUID of every entry it
/// uses -- each, whatever its name, and whether or not the kernel shows a
/// partition of it.
pub(crate) struct Laid {
    /// The disk, as `/dev` names it.
    pub(crate) disk: String,
    /// The GUID of each entry it uses, as the table stores it, in the
    /// table's order.
    pub(crate) partitions: Vec<[u8; 16]>,
}

/// Every partition the machine shows now, as [`shown`] has them, each
/// disk's table read once, and that read into `laid`; but none of a disk
/// whose table cannot be read: that disk goes into `unread`, by name, with
/// why, and the others are read on.
pub(crate) fn shown_apart(
    places: &Places,
    unread: &mut Vec<(String, Unread)>,
    laid: &mut Vec<Laid>,
) -> Vec<Shown> {
    let mut out = Vec::new();
    let Ok(listing) = std::fs::read_dir(&places.block) else {
        return out;
    };
    let mut names: Vec<String> = listing
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    // Each disk's table as read: its entries and the length of each, or
    // none.
    let mut read: Vec<(String, Option<Entries>)> = Vec::new();
    for name in names {
        let here = places.block.join(&name);
        // A partition, and the disk it is of: the directory sysfs keeps it
        // in.
        let disk = std::fs::canonicalize(&here)
            .ok()
            .and_then(|real| Some(real.parent()?.file_name()?.to_string_lossy().into_owned()));
        let number =
            number_in(&here.join("partition")).and_then(|number| u32::try_from(number).ok());
        let (Some(number), Some(disk)) = (number, disk) else {
            continue;
        };
        if unread.iter().any(|(gone, _)| *gone == disk) {
            continue;
        }
        if !read.iter().any(|(known, _)| *known == disk) {
            let table = sectors_of(&places.block.join(&disk).join("queue/logical_block_size"))
                .and_then(|block| table_of(&places.dev.join(&disk), block));
            match table {
                Ok(table) => {
                    if let Some((entries, size)) = &table {
                        laid.push(Laid {
                            disk: disk.clone(),
                            partitions: used(entries, *size),
                        });
                    }
                    read.push((disk.clone(), table));
                }
                Err(error) => {
                    unread.push((disk, error));
                    continue;
                }
            }
        }
        let entry = read
            .iter()
            .find(|(known, _)| *known == disk)
            .and_then(|(_, table)| table.as_ref())
            .and_then(|(entries, size)| entry(entries, *size, number));
        if let Some(entry) = entry {
            out.push(Shown {
                name,
                here,
                disk,
                entry,
            });
        }
    }
    out
}

/// The GUID of every entry `entries`, of `size` bytes each, uses: one whose
/// type is not all noughts (UEFI 2.10, 5.3.3), its GUID the 16 bytes after
/// the type.
fn used(entries: &[u8], size: u32) -> Vec<[u8; 16]> {
    entries
        .chunks_exact(usize::try_from(size).unwrap_or(usize::MAX).max(32))
        .filter(|entry| entry.get(..16).is_some_and(|kind| kind != [0; 16]))
        .filter_map(|entry| <[u8; 16]>::try_from(entry.get(16..32)?).ok())
        .collect()
}

/// The GUID of every entry the GPT read through `file` uses -- the disk
/// sysfs keeps at `here`, whose logical block it says -- in the table's
/// order: nothing for a disk without a table.
///
/// # Errors
///
/// The block size unread, or the disk not read where its table is said to
/// be.
pub(crate) fn used_in(
    file: &mut std::fs::File,
    here: &Path,
) -> Result<Option<Vec<[u8; 16]>>, Unread> {
    let block = sectors_of(&here.join("queue/logical_block_size"))?;
    Ok(table_in(file, block, here)?.map(|(entries, size)| used(&entries, size)))
}

/// A block of a disk, in bytes, as sysfs says it at `path` and the machine's
/// hardware reader reads it ([`atomos_hardware::sysfs::sector_size`]) -- its
/// logical one, what its table is laid out in, or its physical one -- and
/// never assumed where it does not say it.
///
/// # Errors
///
/// [`Unread`] for a file that cannot be read, or says no sector size.
pub fn sectors_of(path: &Path) -> Result<u64, Unread> {
    let text = std::fs::read_to_string(path).map_err(at(path))?;
    atomos_hardware::sysfs::sector_size(&text)
        .map(u64::from)
        .ok_or_else(|| {
            at(path)(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{:?} is no sector size the kernel writes", text.trim()),
            ))
        })
}

/// A GPT's entry array, and the length of each entry.
type Entries = (Vec<u8>, u32);

/// The entry array of the GPT on the disk at `disk`, of blocks of `block`
/// bytes, and the length of each entry: nothing for a disk without one.
fn table_of(disk: &Path, block: u64) -> Result<Option<Entries>, Unread> {
    let mut file = std::fs::File::open(disk).map_err(at(disk))?;
    table_in(&mut file, block, disk)
}

/// The entry array of the GPT read through `file`, of blocks of `block`
/// bytes, and the length of each entry: nothing for a disk without one;
/// an error said of `disk`.
fn table_in(file: &mut std::fs::File, block: u64, disk: &Path) -> Result<Option<Entries>, Unread> {
    let mut header =
        vec![0u8; usize::try_from(block).map_err(|error| at(disk)(std::io::Error::other(error)))?];
    file.seek(SeekFrom::Start(block)).map_err(at(disk))?;
    if !filled(file, &mut header, disk)? {
        return Ok(None);
    }
    let Some(place) = atomos_init_interface::partition::entries(&header, block) else {
        return Ok(None);
    };
    let mut entries = vec![0u8; usize::try_from(place.length()).unwrap_or(0)];
    file.seek(SeekFrom::Start(place.at)).map_err(at(disk))?;
    if !filled(file, &mut entries, disk)? {
        return Ok(None);
    }
    Ok(Some((entries, place.size)))
}

/// Whether `bytes` were filled from `file`, of the disk `disk`: not where
/// the disk ends before them -- a disk too small for a table holds none --
/// and an error, never taken for no table, where the disk does not read.
fn filled(file: &mut std::fs::File, bytes: &mut [u8], disk: &Path) -> Result<bool, Unread> {
    match file.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(at(disk)(error)),
    }
}

/// Whether the disk sysfs keeps at `here` has a partition: a directory in
/// its own that says which.
#[must_use]
pub fn partitioned(here: &Path) -> bool {
    std::fs::read_dir(here).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|entry| entry.path().join("partition").exists())
    })
}
