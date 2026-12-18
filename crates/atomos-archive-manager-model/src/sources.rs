// SPDX-License-Identifier: GPL-3.0-or-later

//! The files and folders a person adds to an archive, gathered before
//! anything is written (upstream's `src/dlg-add.c` options and
//! `fr_archive_add_files`'s walk of `src/gio-utils.c`).
//!
//! A folder is walked whole, in the order of its names so that the same
//! folder makes the same archive. A symbolic link is stored as one, never
//! followed -- upstream's add dialog offered "Follow symbolic links", the
//! port does not -- and a file is read with `O_NOFOLLOW`, whatever replaced
//! it since it was gathered. A device, a pipe or a socket is never read -- reading
//! a pipe would wait for ever -- and is left out.

use std::fs::{self, Metadata};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::control::{Control, Limits};
use crate::error::Error;
use crate::path::EntryPath;

/// What an addition is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AdditionKind {
    /// A regular file of the size said.
    File {
        /// Its size, which it must still have when it is read.
        size: u64,
    },
    /// A folder.
    Folder,
    /// A symbolic link to the target said.
    Link(Vec<u8>),
}

/// One file, folder or link to add, and the name it gets in the archive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Addition {
    /// Where it is.
    pub source: PathBuf,
    /// Its name in the archive.
    pub path: EntryPath,
    /// What it is.
    pub kind: AdditionKind,
    /// Its permission bits.
    pub mode: u32,
    /// When it was modified, in seconds since the epoch.
    pub modified: i64,
    /// Its device and inode, by which the archive itself is told apart.
    pub identity: (u64, u64),
}

/// Everything `paths` hold, each named under `into` in the archive.
///
/// # Errors
///
/// [`Error::Source`] where one cannot be read, [`Error::TooManyEntries`]
/// beyond the limit, [`Error::InvalidName`] for a name the archive cannot
/// hold, and [`Error::Cancelled`] where `control` was cancelled.
pub fn gathered(
    paths: &[PathBuf],
    into: &EntryPath,
    limits: &Limits,
    control: &Control,
) -> Result<Vec<Addition>, Error> {
    let mut found = Vec::new();
    for path in paths {
        let name = path.file_name().map_or_default(OsStrExt::as_bytes);
        let entry_path = named(into, name)?;
        walk(path, &entry_path, limits, control, &mut found)?;
    }
    Ok(found)
}

/// The path of `name` in `folder` of the archive.
fn named(folder: &EntryPath, name: &[u8]) -> Result<EntryPath, Error> {
    folder.child(name).map_err(|refusal| Error::InvalidName {
        name: String::from_utf8_lossy(name).into_owned(),
        refusal,
    })
}

/// Adds `path` and, for a folder, what it holds.
fn walk(
    path: &Path,
    entry_path: &EntryPath,
    limits: &Limits,
    control: &Control,
    found: &mut Vec<Addition>,
) -> Result<(), Error> {
    control.checked()?;
    if found.len() >= limits.entries {
        return Err(Error::TooManyEntries {
            limit: limits.entries,
        });
    }
    if entry_path.depth() > limits.depth || entry_path.as_bytes().len() > limits.name_bytes {
        return Err(Error::InvalidName {
            name: entry_path.to_string(),
            refusal: crate::path::Refusal::TooLong,
        });
    }
    let unreadable = |source| Error::Source {
        path: path.to_owned(),
        source,
    };
    let metadata = fs::symlink_metadata(path).map_err(unreadable)?;
    let identity = (metadata.dev(), metadata.ino());
    let kind = if metadata.is_dir() {
        AdditionKind::Folder
    } else if metadata.is_file() {
        AdditionKind::File {
            size: metadata.len(),
        }
    } else if metadata.file_type().is_symlink() {
        let target = fs::read_link(path).map_err(unreadable)?;
        AdditionKind::Link(target.as_os_str().as_bytes().to_vec())
    } else {
        return Ok(());
    };
    found.push(addition(
        path,
        entry_path.clone(),
        kind.clone(),
        &metadata,
        identity,
    ));
    if kind != AdditionKind::Folder {
        return Ok(());
    }
    let mut children: Vec<(Vec<u8>, PathBuf)> = fs::read_dir(path)
        .map_err(unreadable)?
        .map(|child| child.map(|child| (child.file_name().as_bytes().to_vec(), child.path())))
        .collect::<Result<_, _>>()
        .map_err(unreadable)?;
    children.sort();
    for (name, child) in children {
        let child_path = named(entry_path, &name)?;
        walk(&child, &child_path, limits, control, found)?;
    }
    Ok(())
}

/// The addition of `path`, as its metadata says.
fn addition(
    path: &Path,
    entry_path: EntryPath,
    kind: AdditionKind,
    metadata: &Metadata,
    identity: (u64, u64),
) -> Addition {
    Addition {
        source: path.to_owned(),
        path: entry_path,
        kind,
        mode: metadata.permissions().mode() & 0o7777,
        modified: metadata.mtime(),
        identity,
    }
}
