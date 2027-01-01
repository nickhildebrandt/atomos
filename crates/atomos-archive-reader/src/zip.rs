// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-archive-libarchive.c`; ported to Rust, read by atomos's own
//! ZIP reader rather than libarchive, a name decoded as the archive says.
//!
//! ZIP archives: listed from their central directory and read by atomos's
//! own ZIP reader (`atomos_archive_read::zip`, decision 0135), which holds
//! every entry's local header to its directory record and no two entries'
//! bytes over each other. A name is decoded as the archive says: UTF-8 where its
//! flag or Info-ZIP's Unicode path field says so, IBM code page 437
//! otherwise, as APPNOTE.TXT's appendix D has it; upstream handed
//! libarchive's raw bytes on, and a name an old Windows tool wrote showed
//! as mojibake (GNOME issues 16 and 48). A time is the extended
//! timestamp's where there is one, and MS-DOS's local time otherwise.

use std::io::{BufReader, Seek};

use atomos_archive::zip::{Kind, Method};
use atomos_archive_manager_model::format::Compression;
use atomos_archive_manager_model::protocol::{
    Answer, Failure, MAXIMUM_NAME, Member, MemberKind, Mode, Named, Record,
};
use atomos_archive_manager_model::time::{Civil, Modified};
use atomos_archive_read::zip as format;
use atomos_syscall_process::bounded;

use crate::channel::Channel;
use crate::decoding;
use crate::serve::{Read, Source, Step};

/// The reader's error, as a step: the engine gone, too many entries, or a
/// damaged archive.
fn failed(error: format::Error) -> Step {
    match error {
        format::Error::Read(source) => Step::of_io(source),
        format::Error::Entries { limit } => Step::Failed(Failure::TooManyEntries {
            limit: u64::try_from(limit).unwrap_or(u64::MAX),
        }),
        other => Step::Failed(Failure::damaged(&atomos_error::said(&other))),
    }
}

/// The ZIP archive of `source` listed on `channel`, at most `entries` of
/// its entries: the count of its places.
pub(crate) fn list(
    mut source: BufReader<Source<'_, '_>>,
    entries: u64,
    channel: &Channel<'_>,
) -> Result<u64, Step> {
    let archive = format::read(&mut source, &crate::tar::bounds(entries)).map_err(failed)?;
    for (position, file) in (0_u64..).zip(&archive.entries) {
        channel.answer(&Answer::Member(member(&mut source, position, file)?))?;
    }
    Ok(u64::try_from(archive.entries.len()).unwrap_or(u64::MAX))
}

/// The member of `file`, at `position`.
fn member(
    source: &mut BufReader<Source<'_, '_>>,
    position: u64,
    file: &format::Entry,
) -> Result<Member, Step> {
    let mut name = file.name.as_bytes().to_vec();
    // An archive made on DOS, OS/2 or Windows may part its names with a
    // backslash, against APPNOTE 4.4.17.1; Info-ZIP's unzip reads it as `/`
    // there, and only there: a Unix name may hold one of its own.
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
    let folder = file.kind == Kind::Directory;
    let (kind, link) = match file.kind {
        Kind::Directory => (MemberKind::Folder, Named::default()),
        Kind::File => (MemberKind::File, Named::default()),
        Kind::Symlink => link_target(source, file)?,
    };
    Ok(Member {
        position,
        kind,
        name: Named::of(&name),
        link,
        size: (!folder).then_some(file.size),
        packed: (!folder).then_some(file.compressed),
        modified,
        mode: file.unix_mode(),
        encrypted: file.encryption.is_some(),
    })
}

/// What the symbolic link `file` is: its target, which is its data, read
/// whole through the one bounded read (`atomos_syscall_process::bounded`);
/// a special file where the target is encrypted, empty or longer than a
/// message carries.
fn link_target(
    source: &mut BufReader<Source<'_, '_>>,
    file: &format::Entry,
) -> Result<(MemberKind, Named), Step> {
    let bound = u64::try_from(MAXIMUM_NAME).unwrap_or(u64::MAX);
    if file.encryption.is_some() || file.size == 0 || file.size > bound {
        return Ok((MemberKind::Special, Named::default()));
    }
    let target = bounded::read(data(source, file)?, bound)
        .map_err(std::io::Error::from)
        .map_err(Step::of_io)?;
    Ok((MemberKind::SymbolicLink, Named::of(&target)))
}

/// The entries `read` chose of the ZIP archive of `source`, its central
/// directory read again -- and each entry's local header held to it -- at
/// every read, so that an archive written over in place since it was
/// listed is found so, whatever its time and size still say.
pub(crate) fn read(source: Source<'_, '_>, read: &mut Read<'_>) -> Result<(), Step> {
    let mut source = BufReader::new(source);
    let archive = format::read(&mut source, &crate::tar::bounds(u64::MAX)).map_err(failed)?;
    for &position in read.chosen {
        let file = usize::try_from(position)
            .ok()
            .and_then(|at| archive.entries.get(at))
            .ok_or(Step::Failed(Failure::Changed))?;
        if read.mode == Mode::Stored {
            read.channel
                .answer(&Answer::Stored(record(position, file)))?;
            continue;
        }
        if file.encryption.is_some() {
            return Err(Step::Failed(Failure::Encrypted));
        }
        read.entry(position, &mut data(&mut source, file)?)?;
    }
    Ok(())
}

/// The record of `file`, at `position`, for a copy as it is stored.
fn record(position: u64, file: &format::Entry) -> Record {
    Record {
        position,
        stored: file.stored(),
    }
}

/// The data of `file`, decompressed and checked against its size and its
/// CRC-32. A bzip2 or Zstandard entry is decoded here, by the one bounded
/// decoder held to the size, Debian's libbz2 and libzstd as every such
/// stream is (decision 0114); stored and deflated ones by the ZIP reader,
/// through the same decoder.
fn data<'a, R: std::io::Read + Seek>(
    source: &'a mut R,
    file: &format::Entry,
) -> Result<Box<dyn std::io::Read + 'a>, Step> {
    let compression = match (file.encryption, file.method) {
        (None, Method::Bzip2) => Compression::Bzip2,
        (None, Method::Zstd) => Compression::Zstd,
        _ => return Ok(Box::new(file.data(source).map_err(failed)?)),
    };
    let raw = file.raw(source).map_err(failed)?;
    Ok(Box::new(file.checked(decoding::decoder(
        compression,
        raw,
        file.size,
    ))))
}
