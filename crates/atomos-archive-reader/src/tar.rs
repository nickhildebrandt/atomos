// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-archive-libarchive.c`; ported to Rust, read by atomos's own
//! tar reader rather than libarchive.
//!
//! tar archives, plain or compressed: listed and read by atomos's own tar
//! reader (`atomos_archive_read::tar`, decision 0135), which reads pax's and
//! GNU's long names and sparse files, through the decoder of their
//! compression.

use std::io::BufReader;

use atomos_archive::tar::Kind;
use atomos_archive_manager_model::format::Compression;
use atomos_archive_manager_model::protocol::{Answer, Failure, Member, MemberKind, Named};
use atomos_archive_manager_model::time::Modified;
use atomos_archive_read::tar::{Error, Member as TarMember, Reader};

use crate::channel::{Channel, Decoded};
use crate::decoding;
use crate::serve::{Read, Source, Step};

/// The bounds the reader is held to: `entries` of them at most. A name is
/// not bounded here, as the engine refuses a name too long as that
/// entry's alone; nor are sizes, their total, or a compression's ratio:
/// the engine refuses, before a byte is written, what the destination
/// cannot hold, and stops a stream that says more than its header did.
pub(crate) fn bounds(entries: u64) -> atomos_archive_read::limits::Limits {
    atomos_archive_read::limits::Limits {
        entries: usize::try_from(entries).unwrap_or(usize::MAX),
        name_bytes: usize::MAX,
        entry_bytes: u64::MAX,
        expanded_bytes: u64::MAX,
        ratio: u64::MAX,
        ..atomos_archive_read::limits::Limits::default()
    }
}

/// The reader's error, as a step: the engine gone, too many entries, or a
/// damaged archive.
fn failed(error: Error) -> Step {
    match error {
        Error::Read(source) => Step::of_io(source),
        Error::Entries { limit } => Step::Failed(Failure::TooManyEntries {
            limit: u64::try_from(limit).unwrap_or(u64::MAX),
        }),
        other => Step::Failed(Failure::damaged(&atomos_error::said(&other))),
    }
}

/// What a member of a tar archive is, said with its link; nothing for a
/// global pax header, which only says something of the members after it.
fn kind(member: &TarMember) -> Option<(MemberKind, Named)> {
    Some(match member.kind {
        Kind::Regular | Kind::Contiguous => (MemberKind::File, Named::default()),
        Kind::Directory => (MemberKind::Folder, Named::default()),
        Kind::Symlink => (MemberKind::SymbolicLink, Named::of(&member.link)),
        Kind::HardLink => (MemberKind::HardLink, Named::of(&member.link)),
        Kind::GlobalHeader => return None,
        Kind::CharacterDevice | Kind::BlockDevice | Kind::Fifo | Kind::Other(_) => {
            (MemberKind::Special, Named::default())
        }
    })
}

/// The tar archive of `source`, compressed as said, listed on `channel`:
/// a member answered for each of at most `entries` places; the count of
/// its places.
pub(crate) fn list(
    source: Source<'_, '_>,
    compression: Compression,
    entries: u64,
    channel: &Channel<'_>,
) -> Result<u64, Step> {
    let decoded = Decoded {
        inner: decoding::decoder(compression, BufReader::new(source), decoding::STREAMED),
        channel,
    };
    let mut archive = Reader::bounded(decoded, bounds(entries));
    let mut position = 0;
    while let Some(member) = archive.next_member().map_err(failed)? {
        let at = position;
        position += 1;
        let Some((kind, link)) = kind(&member) else {
            continue;
        };
        channel.answer(&Answer::Member(Member {
            position: at,
            kind,
            name: Named::of(&member.name),
            link,
            size: (kind != MemberKind::Folder).then_some(member.size),
            packed: None,
            modified: Some(Modified::Unix(member.mtime)),
            mode: Some(member.mode),
            encrypted: false,
        }))?;
    }
    Ok(position)
}

/// The entries `read` chose of the tar archive of `source`, read from its
/// start: one that ends before them changed since it was listed.
pub(crate) fn read(
    source: Source<'_, '_>,
    compression: Compression,
    read: &mut Read<'_>,
) -> Result<(), Step> {
    let decoded = Decoded {
        inner: decoding::decoder(compression, BufReader::new(source), decoding::STREAMED),
        channel: read.channel,
    };
    let mut archive = Reader::bounded(decoded, bounds(u64::MAX));
    let mut position = 0;
    let mut wanted = read.chosen.iter().copied().peekable();
    while let Some(&next) = wanted.peek() {
        if archive.next_member().map_err(failed)?.is_none() {
            return Err(Step::Failed(Failure::Changed));
        }
        let at = position;
        position += 1;
        if at == next {
            wanted.next();
            read.entry(at, &mut archive.data())?;
        }
    }
    Ok(())
}
