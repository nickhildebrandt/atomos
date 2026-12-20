// SPDX-License-Identifier: GPL-3.0-or-later

//! tar archives, plain or compressed: listed and read by atomos's own tar
//! reader (`atomos_archive::tar`, decision 0135), which reads pax's and
//! GNU's long names and sparse files, through the decoder of their
//! compression.

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::path::Path;

use atomos_archive::tar::{Kind, Member, Reader};

use super::{Archive, Data, damaged};
use crate::codec;
use crate::control::{Control, Limits};
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::format::Compression;
use crate::path::EntryPath;
use crate::time::Modified;

/// What an entry of a tar archive is; nothing for a global pax header,
/// which only says something of the members after it.
fn kind(member: &Member, limits: &Limits) -> Option<EntryKind> {
    Some(match member.kind {
        Kind::Regular | Kind::Contiguous => EntryKind::File,
        Kind::Directory => EntryKind::Folder,
        Kind::Symlink => {
            if !member.link.is_empty() && member.link.len() <= limits.link_bytes {
                EntryKind::SymbolicLink(member.link.clone())
            } else {
                EntryKind::Special
            }
        }
        Kind::HardLink => match EntryPath::read(&member.link, limits) {
            Ok(target) => EntryKind::HardLink(target),
            Err(_) => EntryKind::Special,
        },
        Kind::GlobalHeader => return None,
        Kind::CharacterDevice | Kind::BlockDevice | Kind::Fifo | Kind::Other(_) => {
            EntryKind::Special
        }
    })
}

/// The reader's error, as the engine says a damaged archive.
fn unreadable(path: &Path) -> impl Fn(atomos_archive::tar::Error) -> Error + '_ {
    move |error| match error {
        atomos_archive::tar::Error::Read(source) => damaged(path, source),
        atomos_archive::tar::Error::Entries { limit } => Error::TooManyEntries { limit },
        other => damaged(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidData, other),
        ),
    }
}

/// The entries of the tar archive read from `reader`, and those whose
/// names were refused.
pub(super) fn list(
    path: &Path,
    reader: impl Read,
    compression: Compression,
    limits: &Limits,
    control: &Control,
) -> Result<(Vec<Entry>, Vec<Refused>), Error> {
    let unreadable = unreadable(path);
    let mut archive = Reader::bounded(
        codec::decoder(compression, BufReader::new(reader)),
        super::bounds(limits),
    );
    let mut entries = Vec::new();
    let mut refused = Vec::new();
    let mut position = 0;
    while let Some(member) = archive.next_member().map_err(&unreadable)? {
        control.checked()?;
        let at = position;
        position += 1;
        let Some(kind) = kind(&member, limits) else {
            continue;
        };
        match EntryPath::read(&member.name, limits) {
            Ok(entry_path) => {
                let folder = kind == EntryKind::Folder;
                entries.push(Entry {
                    path: entry_path,
                    size: (!folder).then_some(member.size),
                    packed: None,
                    modified: Some(Modified::Unix(member.mtime)),
                    mode: Some(member.mode),
                    encrypted: false,
                    position: at,
                    kind,
                });
            }
            Err(refusal) => refused.push(Refused {
                name: String::from_utf8_lossy(&member.name).into_owned(),
                refusal,
                position: at,
            }),
        }
    }
    Ok((entries, refused))
}

/// Hands `visitor` each entry of `positions` with its data, reading the
/// archive from its start; one that ends before them was changed since it
/// was listed.
pub(super) fn visit<T>(
    archive: &Archive,
    reader: impl Read,
    chosen: &BTreeMap<usize, T>,
    control: &Control,
    visitor: &mut dyn FnMut(&Entry, &T, &mut Data<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let unreadable = unreadable(&archive.path);
    let decoded = codec::decoder(archive.format.compression, BufReader::new(reader));
    // No bound on the entries: listing held the archive to it already.
    let mut reader = Reader::bounded(
        decoded,
        atomos_archive::limits::Limits {
            entries: usize::MAX,
            ..super::bounds(&Limits::default())
        },
    );
    // The entries chosen, by their places, which the archive's stream
    // reaches in order: it is read no further than the last of them.
    let mut wanted = chosen
        .iter()
        .filter_map(|(position, value)| archive.listing.at(*position).map(|entry| (entry, value)))
        .peekable();
    let mut position = 0;
    while wanted.peek().is_some() {
        control.checked()?;
        if reader.next_member().map_err(&unreadable)?.is_none() {
            // It ends before an entry it was listed with.
            return Err(super::changed(&archive.path));
        }
        let at = position;
        position += 1;
        let Some((entry, value)) = wanted.next_if(|(entry, _)| entry.position == at) else {
            continue;
        };
        visitor(entry, value, &mut reader.data())?;
    }
    Ok(())
}
