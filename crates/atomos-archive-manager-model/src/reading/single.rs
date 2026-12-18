// SPDX-License-Identifier: GPL-3.0-or-later

//! One compressed file, which holds one entry named as the file without its
//! extension (upstream's `src/fr-command-cfile.c`). Its size is not listed:
//! only decompressing it says it, and gzip's trailer counts it modulo 4 GiB.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use super::{Archive, Data};
use crate::codec;
use crate::control::Limits;
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::format;
use crate::path::EntryPath;
use crate::time::Modified;

/// The one entry of the compressed file at `path`, modified when the file
/// was.
pub(super) fn list(
    path: &Path,
    modified: Option<i64>,
    limits: &Limits,
) -> Result<(Vec<Entry>, Vec<Refused>), Error> {
    let name = path
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    let entry_path = EntryPath::read(format::stem(&name).as_bytes(), limits).map_err(|_| {
        Error::Unsupported {
            path: path.to_owned(),
        }
    })?;
    Ok((
        vec![Entry {
            path: entry_path,
            kind: EntryKind::File,
            size: None,
            packed: None,
            modified: modified.map(Modified::Unix),
            mode: None,
            encrypted: false,
            position: 0,
        }],
        Vec::new(),
    ))
}

/// Hands `visitor` the one entry with its data, decompressed.
pub(super) fn visit<T>(
    archive: &Archive,
    file: File,
    chosen: &BTreeMap<usize, T>,
    visitor: &mut dyn FnMut(&Entry, &T, &mut Data<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut decoded = codec::decoder(archive.format.compression, BufReader::new(file));
    for (entry, value) in chosen
        .iter()
        .filter_map(|(position, value)| archive.listing.at(*position).map(|entry| (entry, value)))
    {
        visitor(entry, value, &mut decoded)?;
    }
    Ok(())
}
