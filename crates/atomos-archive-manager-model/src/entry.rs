// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-file-data.c`, `src/fr-file-data.h`; ported to Rust, its
//! name a safe path and an entry whose name was refused listed as refused.
//!
//! One entry of an archive as its listing holds it (upstream's `FrFileData`,
//! `src/fr-file-data.h`), and an entry whose name was refused.

use crate::path::{EntryPath, Refusal};
use crate::time::Modified;

/// What an entry is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link to the target written, as bytes.
    SymbolicLink(Vec<u8>),
    /// A hard link to another entry of the archive.
    HardLink(EntryPath),
    /// A device, a pipe or another special file, which is listed and never
    /// made.
    Special,
}

/// One entry of an archive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// Its name.
    pub path: EntryPath,
    /// What it is.
    pub kind: EntryKind,
    /// Its size; nothing where the archive does not say it.
    pub size: Option<u64>,
    /// Its size in the archive, where the format compresses each entry.
    pub packed: Option<u64>,
    /// When it was modified, where the archive says it.
    pub modified: Option<Modified>,
    /// Its permission bits, where the archive keeps them.
    pub mode: Option<u32>,
    /// Whether it is encrypted.
    pub encrypted: bool,
    /// Its place in the archive, from 0: what an operation names it by.
    pub position: usize,
}

impl Entry {
    /// Whether it is a folder.
    #[must_use]
    pub fn is_folder(&self) -> bool {
        self.kind == EntryKind::Folder
    }
}

/// An entry whose name the engine refused, which is listed as refused and
/// never extracted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Refused {
    /// Its name as the archive wrote it, as a person reads it.
    pub name: String,
    /// Why it was refused.
    pub refusal: Refusal,
    /// Its place in the archive.
    pub position: usize,
}
