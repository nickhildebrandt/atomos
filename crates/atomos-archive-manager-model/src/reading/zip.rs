// SPDX-License-Identifier: GPL-3.0-or-later

//! ZIP archives: listed from their central directory and read by the `zip`
//! crate. A name is decoded as the archive says: UTF-8 where its flag or
//! Info-ZIP's Unicode path field says so, IBM code page 437 otherwise, as
//! APPNOTE.TXT's appendix D has it; upstream handed libarchive's raw bytes
//! on, and a name an old Windows tool wrote showed as mojibake (GNOME
//! issues 16 and 48). A time is the extended timestamp's where there is one,
//! and MS-DOS's local time otherwise.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::Path;

use ::zip::extra_fields::ExtraField;
use ::zip::result::ZipResult;
use ::zip::{CompressionMethod, System, ZipArchive};
use flate2::Crc;

use super::{Archive, Data, damaged};
use crate::codec;
use crate::control::{Control, Limits};
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::format::Compression;
use crate::path::EntryPath;
use crate::time::{Civil, Modified};

/// The ZIP archive of `reader`, its central directory read.
fn opened<R: Read + Seek>(path: &Path, reader: R) -> Result<ZipArchive<R>, Error> {
    ZipArchive::new(reader).map_err(|error| damaged(path, error.into()))
}

/// The entries of the ZIP archive read from `reader`, and those whose
/// names were refused.
pub(super) fn list(
    path: &Path,
    reader: impl Read + Seek,
    limits: &Limits,
    control: &Control,
) -> Result<(Vec<Entry>, Vec<Refused>), Error> {
    let unreadable = |error: ::zip::result::ZipError| damaged(path, error.into());
    let mut archive = opened(path, BufReader::new(reader))?;
    if archive.len() > limits.entries {
        return Err(Error::TooManyEntries {
            limit: limits.entries,
        });
    }
    let mut entries = Vec::with_capacity(archive.len());
    let mut refused = Vec::new();
    for position in 0..archive.len() {
        control.checked()?;
        let file = archive.by_index_raw(position).map_err(unreadable)?;
        let mut name = file.name().map_err(unreadable)?.as_bytes().to_vec();
        // An archive made on DOS, OS/2 or Windows may part its names with
        // a backslash, against APPNOTE 4.4.17.1; Info-ZIP's unzip reads it
        // as `/` there, and only there: a Unix name may hold one of its own.
        if matches!(
            file.system(),
            System::Dos | System::Os2 | System::WindowsNTFS | System::VFAT
        ) {
            for byte in &mut name {
                if *byte == b'\\' {
                    *byte = b'/';
                }
            }
        }
        let modified = file
            .extra_data_fields()
            .find_map(|field| match field {
                ExtraField::ExtendedTimestamp(stamp) => stamp.mod_time(),
                _ => None,
            })
            .map(|seconds| Modified::Unix(i64::from(seconds)))
            .or_else(|| {
                file.last_modified().map(|time| {
                    Modified::Local(Civil {
                        year: time.year(),
                        month: time.month(),
                        day: time.day(),
                        hour: time.hour(),
                        minute: time.minute(),
                        second: time.second(),
                    })
                })
            });
        let encrypted = file.encrypted();
        let folder = file.is_dir();
        let link = file.is_symlink();
        let size = file.size();
        let packed = file.compressed_size();
        let mode = file.unix_mode().map(|mode| mode & 0o7777);
        drop(file);
        let kind = if folder {
            EntryKind::Folder
        } else if link {
            link_target(path, &mut archive, position, encrypted, size, limits)?
        } else {
            EntryKind::File
        };
        match EntryPath::read(&name, limits) {
            Ok(entry_path) => entries.push(Entry {
                path: entry_path,
                size: (!folder).then_some(size),
                packed: (!folder).then_some(packed),
                modified,
                mode,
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

/// What the symbolic link at `position` is: its target, which is its data;
/// a special file where the target is encrypted, empty or too long.
fn link_target<R: Read + Seek>(
    path: &Path,
    archive: &mut ZipArchive<R>,
    position: usize,
    encrypted: bool,
    size: u64,
    limits: &Limits,
) -> Result<EntryKind, Error> {
    let bound = u64::try_from(limits.link_bytes).unwrap_or(u64::MAX);
    if encrypted || size == 0 || size > bound {
        return Ok(EntryKind::Special);
    }
    let mut target = Vec::new();
    data(archive, position)
        .map_err(io::Error::from)
        .and_then(|link| link.take(bound).read_to_end(&mut target))
        .map(|_| EntryKind::SymbolicLink(target))
        .map_err(|source| damaged(path, source))
}

/// Hands `visitor` each entry of `positions` with its data.
pub(super) fn visit<T>(
    archive: &Archive,
    file: File,
    chosen: &BTreeMap<usize, T>,
    visitor: &mut dyn FnMut(&Entry, &T, &mut Data<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let unreadable = |error: ::zip::result::ZipError| damaged(&archive.path, error.into());
    let mut reader = opened(&archive.path, BufReader::new(file))?;
    for (entry, value) in chosen
        .iter()
        .filter_map(|(position, value)| archive.listing.at(*position).map(|entry| (entry, value)))
    {
        let mut data = data(&mut reader, entry.position).map_err(unreadable)?;
        visitor(entry, value, &mut data)?;
    }
    Ok(())
}

/// The data of the entry at `position`, decompressed and checked against
/// its CRC-32. A bzip2 entry is decoded here, by Debian's libbz2 as every
/// bzip2 stream of the program is (decision 0114), the others by the `zip`
/// crate.
fn data<'a, R: Read + Seek>(
    reader: &'a mut ZipArchive<R>,
    position: usize,
) -> ZipResult<Box<dyn Read + 'a>> {
    if reader.by_index_raw(position)?.compression() != CompressionMethod::BZIP2 {
        return Ok(Box::new(reader.by_index(position)?));
    }
    let raw = reader.by_index_raw(position)?;
    let expected = raw.crc32();
    Ok(Box::new(Checked {
        inner: codec::decoder(Compression::Bzip2, raw),
        sum: Crc::new(),
        expected,
    }))
}

/// A reader that holds what it read to a CRC-32 at its end.
struct Checked<'a> {
    /// The data.
    inner: Box<dyn Read + 'a>,
    /// The sum of what was read so far.
    sum: Crc,
    /// The sum the archive says.
    expected: u32,
}

impl Read for Checked<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.sum.update(&buffer[..count]);
        if count == 0 && !buffer.is_empty() && self.sum.sum() != self.expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the entry's data does not match its CRC-32",
            ));
        }
        Ok(count)
    }
}
