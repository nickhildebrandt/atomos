// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/fileid.rs`; its crate paths renamed to
//! atomos's crates, and its names, errors, documentation and derive order by
//! atomos's rules.

use std::{
    ffi::{CStr, OsStr},
    fs::{self, File, Metadata},
    io,
    os::unix::prelude::*,
};

use atomos_aosh_widestring::{wcs2zstring, wstr};

/// Struct for representing a file's inode. We use this to detect and avoid symlink loops, among
/// other things.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Hash)]
pub struct DevInode {
    /// The device the file is on (`st_dev`).
    pub device: u64,
    /// The file's inode number on that device (`st_ino`).
    pub inode: u64,
}

/// While an inode / dev pair is sufficient to distinguish co-existing files, Linux
/// seems to aggressively reuse inodes, so it cannot determine if a file has been deleted
/// (ABA problem). Therefore we include richer information to detect file changes.
#[derive(Debug, Clone, PartialEq, PartialOrd, Hash)]
pub struct FileId {
    /// The file's device and inode.
    pub dev_inode: DevInode,
    /// The file's size in bytes.
    pub size: u64,
    /// The seconds of the file's last status change (`st_ctime`).
    pub change_seconds: i64,
    /// The nanoseconds of the file's last status change (`st_ctime_nsec`).
    pub change_nanoseconds: i64,
    /// The seconds of the file's last modification (`st_mtime`).
    pub mod_seconds: i64,
    /// The nanoseconds of the file's last modification (`st_mtime_nsec`).
    pub mod_nanoseconds: i64,
}

impl FileId {
    /// The identity of the file whose metadata `metadata` is: what a caller compares with a later
    /// identity of the same path to learn whether the file changed in between.
    #[must_use]
    pub fn from_metadata(metadata: &Metadata) -> Self {
        FileId {
            dev_inode: DevInode {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            size: metadata.size(),
            change_seconds: metadata.ctime(),
            change_nanoseconds: metadata.ctime_nsec(),
            mod_seconds: metadata.mtime(),
            mod_nanoseconds: metadata.mtime_nsec(),
        }
    }
}

/// Get a [`FileId`] corresponding to an open `file`.
///
/// # Errors
///
/// The error of `fstat`, as [`File::metadata`] returns it.
pub fn file_id_for_file(file: &File) -> Result<FileId, io::Error> {
    file.metadata()
        .map(|metadata| FileId::from_metadata(&metadata))
}

/// Get a [`FileId`] corresponding to a `path`, following symbolic links.
///
/// # Errors
///
/// The error of `stat`, as [`fs::metadata`] returns it.
pub fn file_id_for_path(path: &wstr) -> Result<FileId, io::Error> {
    file_id_for_path_narrow(&wcs2zstring(path))
}

/// Get a [`FileId`] corresponding to a `path` given as the C string the system takes, following
/// symbolic links: for a caller that holds the path in that form already.
///
/// # Errors
///
/// The error of `stat`, as [`fs::metadata`] returns it.
pub fn file_id_for_path_narrow(path: &CStr) -> Result<FileId, io::Error> {
    let path = OsStr::from_bytes(path.to_bytes());
    fs::metadata(path).map(|metadata| FileId::from_metadata(&metadata))
}
