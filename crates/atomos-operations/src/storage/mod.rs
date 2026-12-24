// SPDX-License-Identifier: Apache-2.0

//! What the work does to files, as one interface: the files a job was
//! handed, by their descriptors ([`Anchored`]), in the job's confined
//! helper; and a model of a file system's durability in the crash tests,
//! which run every step of the work against it and cut it at each
//! (`CrashMonkey`'s bounded black-box crash testing, OSDI 2018).
//!
//! Every path is absolute, and names what the app named: a source, the
//! destination, or something beneath one. Nothing is followed: an item's
//! kind is what `lstat(2)` says of its last name, a file is opened with
//! `O_NOFOLLOW`, and a symbolic link is copied as a link.

mod anchored;

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use crate::journal::Identity;

pub use anchored::Anchored;

/// What an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link.
    Link,
    /// A device, a pipe or a socket: nothing a copy takes.
    Other,
}

/// What `lstat(2)` says of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Entry {
    /// What it is.
    pub kind: Kind,
    /// Its permission bits, without the set-user-ID, set-group-ID and
    /// sticky bits, which a copy does not keep.
    pub permissions: u32,
    /// Its size, in bytes.
    pub size: u64,
    /// The device it is on.
    pub device: u64,
    /// Its inode.
    pub inode: u64,
    /// Its last access: seconds since the epoch, and nanoseconds.
    pub accessed: (i64, u32),
    /// Its last modification: seconds since the epoch, and nanoseconds.
    pub modified: (i64, u32),
}

/// How a name is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rename {
    /// A folder, only where the new name is free (`RENAME_NOREPLACE`, or
    /// the one fallback of a file system without it): a taken name fails
    /// with [`io::ErrorKind::AlreadyExists`]. A file is refused it,
    /// [`io::ErrorKind::InvalidInput`]: it takes its name by
    /// [`Storage::make_file`] and [`Rename::Over`].
    Free,
    /// The two names swap what they hold, at once (`RENAME_EXCHANGE`).
    Exchange,
    /// Over what holds the new name, as `rename(2)` gives a name: for a
    /// file taking the place of the empty one a run made under its name
    /// ([`Storage::make_file`]), which no flag of the call is needed for.
    Over,
}

/// How a file's data was copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Copied {
    /// All of it.
    Whole,
    /// Up to where the caller said to stop.
    Stopped,
}

/// What the work does to files.
pub trait Storage: Send + Sync {
    /// What the item at `path` is, its last name not followed.
    ///
    /// # Errors
    ///
    /// What the system said; [`io::ErrorKind::NotFound`] where nothing is.
    fn entry(&self, path: &Path) -> Result<Entry, io::Error>;

    /// The identity of the item at `path`, by which a resumption knows it
    /// unchanged.
    ///
    /// # Errors
    ///
    /// What the system said.
    fn identity(&self, path: &Path) -> Result<Identity, io::Error>;

    /// The names in the folder at `path`, in no order.
    ///
    /// # Errors
    ///
    /// What the system said.
    fn names(&self, path: &Path) -> Result<Vec<OsString>, io::Error>;

    /// What the symbolic link at `path` holds.
    ///
    /// # Errors
    ///
    /// What the system said.
    fn link_target(&self, path: &Path) -> Result<PathBuf, io::Error>;

    /// A folder made at `path`, for its owner alone until its permissions
    /// are kept.
    ///
    /// # Errors
    ///
    /// What the system said; [`io::ErrorKind::AlreadyExists`] where the
    /// name is taken.
    fn make_folder(&self, path: &Path) -> Result<(), io::Error>;

    /// A symbolic link to `target` made at `path`.
    ///
    /// # Errors
    ///
    /// What the system said; [`io::ErrorKind::AlreadyExists`] where the
    /// name is taken.
    fn make_link(&self, target: &Path, path: &Path) -> Result<(), io::Error>;

    /// An empty file made at `path`, its owner's alone, where the name is
    /// free (`O_CREAT | O_EXCL`, which every file system holds to): what
    /// it is, its device and inode among it.
    ///
    /// # Errors
    ///
    /// What the system said; [`io::ErrorKind::AlreadyExists`] where the
    /// name is taken.
    fn make_file(&self, path: &Path) -> Result<Entry, io::Error>;

    /// The file at `from` copied to `to`, from byte `offset` on: at 0 into
    /// a new file made in place of anything at `to`, beyond it into the
    /// file there, cut to `offset` first. `copied` is told how many bytes
    /// are copied after each part, and stops the copy by answering false.
    ///
    /// # Errors
    ///
    /// What the system said, of either file.
    fn copy_file(
        &self,
        from: &Path,
        to: &Path,
        offset: u64,
        copied: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Copied, io::Error>;

    /// The permissions and times of `entry` given to the item at `path`:
    /// its times alone where it is a symbolic link.
    ///
    /// # Errors
    ///
    /// What the system said.
    fn keep(&self, path: &Path, entry: &Entry) -> Result<(), io::Error>;

    /// `from` given the name `to`, as `how` says.
    ///
    /// # Errors
    ///
    /// What the system said.
    fn rename(&self, from: &Path, to: &Path, how: Rename) -> Result<(), io::Error>;

    /// The item at `path` removed with everything in it; nothing there is
    /// as good as removed.
    ///
    /// # Errors
    ///
    /// What the system said.
    fn remove(&self, path: &Path) -> Result<(), io::Error>;

    /// Every file and name written to the file system `path` is on, on
    /// its disk (`syncfs(2)`).
    ///
    /// # Errors
    ///
    /// What the system said: a write that failed since the last sync among
    /// it.
    fn sync(&self, path: &Path) -> Result<(), io::Error>;

    /// Whether one [`Storage::sync`] of the file system `path` is on puts
    /// every file written there on its disk: not on FUSE, whose server
    /// may take a sync of the whole as nothing, so that each file is
    /// synced by itself ([`Storage::sync_file`]).
    ///
    /// # Errors
    ///
    /// What the system said.
    fn syncs_whole(&self, path: &Path) -> Result<bool, io::Error>;

    /// The file at `path`, its data and its size, on its disk
    /// (`fsync(2)`).
    ///
    /// # Errors
    ///
    /// What the system said.
    fn sync_file(&self, path: &Path) -> Result<(), io::Error>;

    /// `bytes` appended to the file at `path`, on the disk once this
    /// returns.
    ///
    /// # Errors
    ///
    /// What the system said.
    fn append(&self, path: &Path, bytes: &[u8]) -> Result<(), io::Error>;
}
