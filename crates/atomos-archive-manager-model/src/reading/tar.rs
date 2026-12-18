// SPDX-License-Identifier: GPL-3.0-or-later

//! tar archives, plain or compressed: listed and read by the `tar` crate,
//! which reads pax's and GNU's long names and sparse files, through the
//! decoder of their compression.

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::path::Path;

use super::{Archive, Data, damaged};
use crate::codec;
use crate::control::{Control, Limits};
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::format::Compression;
use crate::path::EntryPath;
use crate::time::Modified;

/// What an entry of a tar archive is; nothing for the headers that only
/// say something of the next entry or of the archive.
fn kind(entry: &::tar::Entry<'_, impl Read>, limits: &Limits) -> Option<EntryKind> {
    use ::tar::EntryType;
    Some(match entry.header().entry_type() {
        EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => EntryKind::File,
        EntryType::Directory => EntryKind::Folder,
        EntryType::Symlink => match entry.link_name_bytes() {
            Some(target) if !target.is_empty() && target.len() <= limits.link_bytes => {
                EntryKind::SymbolicLink(target.into_owned())
            }
            _ => EntryKind::Special,
        },
        EntryType::Link => match entry
            .link_name_bytes()
            .map(|target| EntryPath::read(&target, limits))
        {
            Some(Ok(target)) => EntryKind::HardLink(target),
            _ => EntryKind::Special,
        },
        EntryType::XGlobalHeader
        | EntryType::XHeader
        | EntryType::GNULongName
        | EntryType::GNULongLink => return None,
        _ => EntryKind::Special,
    })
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
    let unreadable = |source| damaged(path, source);
    let mut archive = ::tar::Archive::new(codec::decoder(compression, BufReader::new(reader)));
    let mut entries = Vec::new();
    let mut refused = Vec::new();
    let read = archive.entries().map_err(unreadable)?;
    for (position, item) in read.enumerate() {
        control.checked()?;
        let item = item.map_err(unreadable)?;
        let Some(kind) = kind(&item, limits) else {
            continue;
        };
        if entries.len() + refused.len() >= limits.entries {
            return Err(Error::TooManyEntries {
                limit: limits.entries,
            });
        }
        let name = item.path_bytes();
        match EntryPath::read(&name, limits) {
            Ok(entry_path) => {
                let header = item.header();
                let folder = kind == EntryKind::Folder;
                entries.push(Entry {
                    path: entry_path,
                    size: (!folder).then(|| item.size()),
                    packed: None,
                    modified: header
                        .mtime()
                        .ok()
                        .and_then(|seconds| i64::try_from(seconds).ok())
                        .map(Modified::Unix),
                    mode: header.mode().ok(),
                    encrypted: false,
                    position,
                    kind,
                });
            }
            Err(refusal) => refused.push(Refused {
                name: String::from_utf8_lossy(&name).into_owned(),
                refusal,
                position,
            }),
        }
    }
    Ok((entries, refused))
}

/// Hands `visitor` each entry of `positions` with its data, reading the
/// archive from its start.
pub(super) fn visit<T>(
    archive: &Archive,
    reader: impl Read,
    chosen: &BTreeMap<usize, T>,
    control: &Control,
    visitor: &mut dyn FnMut(&Entry, &T, &mut Data<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let unreadable = |source| damaged(&archive.path, source);
    let decoded = codec::decoder(archive.format.compression, BufReader::new(reader));
    let mut reader = ::tar::Archive::new(decoded);
    let read = reader.entries().map_err(unreadable)?;
    // The entries chosen, by their places, which the archive's stream
    // reaches in order: it is read no further than the last of them.
    let mut wanted = chosen
        .iter()
        .filter_map(|(position, value)| archive.listing.at(*position).map(|entry| (entry, value)))
        .peekable();
    for (position, item) in read.enumerate() {
        control.checked()?;
        let mut item = item.map_err(unreadable)?;
        let Some((entry, value)) = wanted.next_if(|(entry, _)| entry.position == position) else {
            continue;
        };
        visitor(entry, value, &mut item)?;
        if wanted.peek().is_none() {
            break;
        }
    }
    Ok(())
}
