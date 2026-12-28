// SPDX-License-Identifier: Apache-2.0

//! The partition tables of the machine's disks, as sysfs shows them and
//! the disks hold them: each partition's GPT entry -- its type, its GUID,
//! its name -- read off its disk (Q-370).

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
/// [`Unread`] for a disk whose logical block sysfs does not say, or whose
/// device cannot be opened or read where its table is.
pub fn shown(places: &Places) -> Result<Vec<Shown>, Unread> {
    let mut out = Vec::new();
    let Ok(listing) = std::fs::read_dir(&places.block) else {
        return Ok(out);
    };
    let mut names: Vec<String> = listing
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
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
        let block = sectors_of(&places.block.join(&disk).join("queue/logical_block_size"))?;
        if let Some(entry) = entry_of(&places.dev.join(&disk), block, number)? {
            out.push(Shown {
                name,
                here,
                disk,
                entry,
            });
        }
    }
    Ok(out)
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

/// The `number`th entry of the GPT on the disk at `disk`, of blocks of
/// `block` bytes: nothing for a disk without one.
fn entry_of(disk: &Path, block: u64, number: u32) -> Result<Option<Entry>, Unread> {
    let mut file = std::fs::File::open(disk).map_err(at(disk))?;
    let mut header =
        vec![0u8; usize::try_from(block).map_err(|error| at(disk)(std::io::Error::other(error)))?];
    file.seek(SeekFrom::Start(block)).map_err(at(disk))?;
    if file.read_exact(&mut header).is_err() {
        return Ok(None);
    }
    let Some(place) = atomos_init_interface::partition::entries(&header, block) else {
        return Ok(None);
    };
    let mut entries = vec![0u8; usize::try_from(place.length()).unwrap_or(0)];
    file.seek(SeekFrom::Start(place.at)).map_err(at(disk))?;
    if file.read_exact(&mut entries).is_err() {
        return Ok(None);
    }
    Ok(entry(&entries, place.size, number))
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
