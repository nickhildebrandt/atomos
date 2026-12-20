// SPDX-License-Identifier: GPL-3.0-or-later

//! ZIP archives: listed from their central directory and read by atomos's
//! own ZIP reader (`atomos_archive::zip`, decision 0135), which holds every
//! entry's local header to its directory record and no two entries' bytes
//! over each other. A name is decoded as the archive says: UTF-8 where its
//! flag or Info-ZIP's Unicode path field says so, IBM code page 437
//! otherwise, as APPNOTE.TXT's appendix D has it; upstream handed
//! libarchive's raw bytes on, and a name an old Windows tool wrote showed
//! as mojibake (GNOME issues 16 and 48). A time is the extended
//! timestamp's where there is one, and MS-DOS's local time otherwise.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::Path;

use atomos_archive::zip::{self as format, Kind, Method};

use super::{Archive, Data, damaged};
use crate::codec;
use crate::control::{Control, Limits};
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::format::Compression;
use crate::path::EntryPath;
use crate::time::{Civil, Modified};

/// The reader's error, as the engine says a damaged archive.
pub(crate) fn unreadable(path: &Path) -> impl Fn(format::Error) -> Error + '_ {
    move |error| match error {
        format::Error::Read(source) => damaged(path, source),
        format::Error::Entries { limit } => Error::TooManyEntries { limit },
        other => damaged(path, io::Error::new(io::ErrorKind::InvalidData, other)),
    }
}

/// The ZIP archive of `reader`, its central directory read and every entry
/// checked, held to the bounds of `limits`.
pub(crate) fn opened(
    path: &Path,
    reader: &mut (impl Read + Seek),
    limits: &Limits,
) -> Result<format::Archive, Error> {
    format::read(reader, &super::bounds(limits)).map_err(unreadable(path))
}

/// The entries of the ZIP archive read from `reader`, and those whose
/// names were refused.
pub(super) fn list(
    path: &Path,
    reader: impl Read + Seek,
    limits: &Limits,
    control: &Control,
) -> Result<(Vec<Entry>, Vec<Refused>), Error> {
    let mut reader = BufReader::new(reader);
    let archive = opened(path, &mut reader, limits)?;
    let mut entries = Vec::with_capacity(archive.entries.len());
    let mut refused = Vec::new();
    for (position, file) in archive.entries.iter().enumerate() {
        control.checked()?;
        let mut name = file.name.as_bytes().to_vec();
        // An archive made on DOS, OS/2 or Windows may part its names with
        // a backslash, against APPNOTE 4.4.17.1; Info-ZIP's unzip reads it
        // as `/` there, and only there: a Unix name may hold one of its own.
        if file.system.parts_with_backslashes() {
            for byte in &mut name {
                if *byte == b'\\' {
                    *byte = b'/';
                }
            }
        }
        let modified = file.mtime.map(Modified::Unix).or_else(|| {
            file.civil().map(|time| {
                Modified::Local(Civil {
                    year: time.year,
                    month: time.month,
                    day: time.day,
                    hour: time.hour,
                    minute: time.minute,
                    second: time.second,
                })
            })
        });
        let encrypted = file.encryption.is_some();
        let folder = file.kind == Kind::Directory;
        let kind = match file.kind {
            Kind::Directory => EntryKind::Folder,
            Kind::Symlink => link_target(path, &mut reader, file, limits)?,
            Kind::File => EntryKind::File,
        };
        match EntryPath::read(&name, limits) {
            Ok(entry_path) => entries.push(Entry {
                path: entry_path,
                size: (!folder).then_some(file.size),
                packed: (!folder).then_some(file.compressed),
                modified,
                mode: file.unix_mode().map(|mode| mode & 0o7777),
                encrypted,
                position,
                kind,
            }),
            Err(refusal) => refused.push(Refused {
                name: String::from_utf8_lossy(&name).into_owned(),
                refusal,
                position,
            }),
        }
    }
    Ok((entries, refused))
}

/// What the symbolic link `file` is: its target, which is its data; a
/// special file where the target is encrypted, empty or too long.
fn link_target(
    path: &Path,
    reader: &mut (impl Read + Seek),
    file: &format::Entry,
    limits: &Limits,
) -> Result<EntryKind, Error> {
    let bound = u64::try_from(limits.link_bytes).unwrap_or(u64::MAX);
    if file.encryption.is_some() || file.size == 0 || file.size > bound {
        return Ok(EntryKind::Special);
    }
    let mut target = Vec::new();
    data(path, reader, file)?
        .take(bound)
        .read_to_end(&mut target)
        .map_err(|source| damaged(path, source))?;
    Ok(EntryKind::SymbolicLink(target))
}

/// Hands `visitor` each entry of `positions` with its data.
pub(super) fn visit<T>(
    archive: &Archive,
    file: File,
    chosen: &BTreeMap<usize, T>,
    visitor: &mut dyn FnMut(&Entry, &T, &mut Data<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut reader = BufReader::new(file);
    // No bound on the entries: listing held the archive to it already.
    let unbounded = Limits {
        entries: usize::MAX,
        ..Limits::default()
    };
    let read = opened(&archive.path, &mut reader, &unbounded)?;
    for (entry, value) in chosen
        .iter()
        .filter_map(|(position, value)| archive.listing.at(*position).map(|entry| (entry, value)))
    {
        let file = stored(archive, &read, entry.position)?;
        let mut data = data(&archive.path, &mut reader, file)?;
        visitor(entry, value, &mut data)?;
    }
    Ok(())
}

/// The entry at `position` of `read`, the ZIP archive `archive` read
/// again: one that no longer holds it was changed since it was listed.
pub(crate) fn stored<'a>(
    archive: &Archive,
    read: &'a format::Archive,
    position: usize,
) -> Result<&'a format::Entry, Error> {
    read.entries
        .get(position)
        .ok_or_else(|| super::changed(&archive.path))
}

/// The data of `file`, decompressed and checked against its size and its
/// CRC-32. A bzip2 or Zstandard entry is decoded here, by Debian's libbz2
/// and libzstd as every such stream of the program is (decision 0114);
/// stored and deflated ones by the ZIP reader, through Debian's zlib.
fn data<'a, R: Read + Seek>(
    path: &Path,
    reader: &'a mut R,
    file: &format::Entry,
) -> Result<Box<dyn Read + 'a>, Error> {
    let unreadable = unreadable(path);
    let compression = match (file.encryption, file.method) {
        (None, Method::Bzip2) => Compression::Bzip2,
        (None, Method::Zstd) => Compression::Zstd,
        _ => return Ok(Box::new(file.data(reader).map_err(unreadable)?)),
    };
    let raw = file.raw(reader).map_err(unreadable)?;
    Ok(Box::new(file.checked(codec::decoder(compression, raw))))
}
