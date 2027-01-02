// SPDX-License-Identifier: Apache-2.0

//! A snapshot read as the check reads it, mounted where nothing else is: a
//! directory's entries opened beside it, never through a link and never
//! past the file system it began on; each file read where it holds data
//! alone -- from each start of data `SEEK_DATA` finds to the hole
//! `SEEK_HOLE` finds after it (lseek(2)) -- so that a hole, which holds
//! nothing and whose blocks no MAC covers, costs nothing, however large a
//! file says it is: what a check takes is the time of the data it holds
//! (attack-r5-1). Every byte of data is read through ZFS with the
//! dataset's key loaded, which checks each block's MAC as it decrypts it:
//! a block a hub changed fails its read. What a file holds beside its
//! data is read too: each entry's extended attributes -- an ACL among
//! them -- and each link's target, which ZFS keeps in the entry's system
//! attributes or, grown large, in a spill block of their own (`xattr=sa`,
//! OpenZFS's default), or as hidden files (`xattr=dir`): blocks a MAC
//! covers like any other.
//!
//! How far a read is, it counts as it goes ([`Count`]), for the check to
//! say while it waits.

use std::collections::BTreeSet;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use atomos_error::said;
use atomos_syscall::fs::{self, AtFlags, Dir, DirPosition, FileType, Mode, OFlags, SeekFrom};
use atomos_syscall_process::Errno;

/// How much of a file is read at once.
const CHUNK: usize = 1 << 20;

/// How far a read is: the files it read and the bytes of data -- and
/// whether its reader was told to stop.
#[derive(Debug, Default)]
pub(crate) struct Count {
    /// The files read whole.
    files: AtomicU64,
    /// The bytes of data read.
    bytes: AtomicU64,
    /// Whether the read is to stop where it is.
    stopped: AtomicBool,
}

impl Count {
    /// The files read whole so far.
    pub(crate) fn files(&self) -> u64 {
        // Ordering: Relaxed -- enough for reading a progress statistic, said every minute: no data
        // is read through it.
        self.files.load(Ordering::Relaxed)
    }

    /// The bytes of data read so far.
    pub(crate) fn bytes(&self) -> u64 {
        // Ordering: Relaxed -- enough for reading a progress statistic, said every minute: no data
        // is read through it.
        self.bytes.load(Ordering::Relaxed)
    }

    /// The read told to stop where it is, at its next entry or chunk: what
    /// it has not read is never judged whole.
    pub(crate) fn stop(&self) {
        // Ordering: Relaxed -- enough for a stop flag that is only polled and publishes no data:
        // the read that sees it stops, reading nothing the stopping thread wrote.
        self.stopped.store(true, Ordering::Relaxed);
    }

    /// Whether the read was told to stop.
    pub(crate) fn is_stopped(&self) -> bool {
        // Ordering: Relaxed -- enough for polling the stop flag of `stop`: it publishes no data,
        // and the read that sees it only stops.
        self.stopped.load(Ordering::Relaxed)
    }
}

/// How many names of a path a place says at most ([`Place`]).
const NAMED: usize = 3;

/// How many bytes of each name a place says at most ([`Place`]).
const SHOWN: usize = 32;

/// Where below a snapshot's root a read is, said in a bounded form: its
/// path whole where it is at most [`NAMED`] names deep, otherwise its last
/// [`NAMED`] names and how deep it is, each name cut to its first [`SHOWN`]
/// bytes and `...` after it where it is longer -- never into the journal,
/// nor into the reason the pool keeps, a whole path or name, whose length
/// the tree's writer chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// The path below the root, `.` and each name after a `/`, or its last
    /// [`NAMED`] names.
    pub(crate) names: String,
    /// How many names below the root it is.
    pub(crate) depth: usize,
}

impl Place {
    /// The place of `path`, `.` and each name after a `/`.
    fn of(path: &[u8]) -> Self {
        // Its names after the first, `.`.
        let depth = path.split(|byte| *byte == b'/').count() - 1;
        let mut names: Vec<&[u8]> = path.rsplit(|byte| *byte == b'/').take(NAMED + 1).collect();
        if depth > NAMED {
            names.truncate(NAMED);
        }
        let names: Vec<String> = names
            .iter()
            .rev()
            .map(|name| {
                let shown = String::from_utf8_lossy(&name[..name.len().min(SHOWN)]);
                if name.len() > SHOWN {
                    format!("{shown}...")
                } else {
                    shown.into_owned()
                }
            })
            .collect();
        Self {
            names: names.join("/"),
            depth,
        }
    }
}

impl std::fmt::Display for Place {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:?}", self.names)?;
        if self.depth > NAMED {
            write!(
                formatter,
                " (the last {NAMED} of {} names below the root)",
                self.depth
            )
        } else {
            Ok(())
        }
    }
}

atomos_error::error! {
    /// Why a read did not end: where, and what failed there.
    #[error("reading {at}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Unread {
        /// Where, below the snapshot's root.
        pub(crate) at: Place,
        /// What failed.
        pub(crate) why: String,
    }
}

/// `errno`, failed at `path`.
fn unread(path: &[u8], errno: impl std::fmt::Display) -> Unread {
    Unread {
        at: Place::of(path),
        why: errno.to_string(),
    }
}

/// What failed at `path`, as the error a call there returns says it: one
/// mapping for every call of a walk, so that one failure of any of them
/// proves it.
fn unread_at<E: std::error::Error>(path: &[u8]) -> impl Fn(E) -> Unread + '_ {
    move |error| unread(path, said(&error))
}

/// What the extended attribute `attribute` of the entry at `path` failed
/// with.
fn attribute_unread<'a>(path: &'a [u8], attribute: &'a [u8]) -> impl Fn(Errno) -> Unread + 'a {
    move |errno| {
        let attribute = String::from_utf8_lossy(attribute);
        unread(
            path,
            format_args!("its extended attribute {attribute:?}: {errno}"),
        )
    }
}

/// What one dataset's walk may hold, in bytes, beside what it reads with
/// -- one buffer of [`CHUNK`] and one directory's batch of entries: its
/// path, and of each directory above the one it reads where that one's
/// reading goes on and its path's length (`deepest`); and the files of
/// several names it read, [`LINKED`] bytes each (`linked`). Each counted
/// by what it holds before it grows; the vectors behind the path and the
/// directories hold at most twice that, as they grow by doubling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bound {
    /// The most the path and the directories above may hold.
    deepest: usize,
    /// The most the files of several names read may hold.
    linked: usize,
}

impl Bound {
    /// A dataset's: a path of a mebibyte is 256 times the longest one
    /// Linux takes in one call (`PATH_MAX`), so a tree that any program
    /// naming its files by path made or reads stays far inside it -- it
    /// takes 3 855 names of 255 bytes, 58 254 of one; and two and a half
    /// million files of several names (2 581 110), more than a store of
    /// hard-linked copies (`OSTree`'s, a backup tool's) holds on a machine.
    const DATASET: Self = Self {
        deepest: 1 << 20,
        linked: 64 << 20,
    };
}

/// What a file of several names read is counted at: its inode number of
/// eight bytes in the walk's ordered set, at the most it can cost. The
/// set's nodes hold at most 11 numbers and never fewer than 5 once
/// split, a node of numbers alone 104 bytes (112 of the allocator's), one
/// that leads to the nodes below 96 more, and at most one such for every
/// 6 nodes: (112 + 96 / 6) / 5, 25.6 bytes a number. Measured
/// (rustc 1.101, glibc 2.41, restorewalkbound's cut 10): 20.95 bytes in
/// the order of the numbers, rising or falling, 16.4 in a random one, at
/// most 23.9 from the 64th number on; and it never holds two copies of
/// itself, as a hash table holds its old table beside the one it grows
/// into.
const LINKED: usize = 26;

/// What a walk ended with: the most it held, in bytes, as [`Bound`] counts
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    /// Of its path and the directories above, at the most.
    deepest: usize,
    /// Of the files of several names read, at its end.
    linked: usize,
}

/// Which bound a walk would have passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Passed {
    /// Its path and the directories above.
    Deeper,
    /// The files of several names.
    Linked,
}

atomos_error::error! {
    /// Why a walk ended unread: what it would have held past its bound -- a
    /// dataset never judged whole unread.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Beyond {
        /// Where, below the snapshot's root.
        pub(crate) at: Place,
        /// Which bound.
        pub(crate) passed: Passed,
        /// The bound, in bytes.
        pub(crate) most: usize,
    }
}

impl std::fmt::Display for Beyond {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "reading {}: {}", self.at, self.said())
    }
}

impl Beyond {
    /// Why, in words.
    fn said(&self) -> String {
        match self.passed {
            Passed::Deeper => format!(
                "deeper than the check reads: its path and the directories above it would \
                 hold more than {} bytes",
                self.most
            ),
            Passed::Linked => format!(
                "more files of several names than the check reads: it would remember more \
                 than {} of them",
                self.most / LINKED
            ),
        }
    }
}

atomos_error::error! {
    /// Why the walk of a tree ended before its last entry.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Ended {
        /// A read failed.
        #[error(transparent)]
        Unread(#[from] Unread),
        /// The tree holds more than the walk may hold to read it.
        #[error(transparent)]
        Beyond(#[from] Beyond),
        /// The read was told to stop ([`Count::stop`]), and did, at `at` below
        /// the snapshot's root: neither whole nor refused.
        #[error("reading {at}: the read was stopped before it ended")]
        Stopped {
            /// Where, below the snapshot's root.
            at: Place,
        },
    }
}

/// Why the read of a file ended before its last byte ([`file()`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cut {
    /// It was told to stop ([`Count::stop`]).
    Stopped,
    /// A seek or a read failed, as said.
    Failed(String),
}

impl Cut {
    /// A seek or a read failed with `error`.
    fn failed<E: std::error::Error>(error: E) -> Self {
        Self::Failed(said(&error))
    }

    /// What the walk ended with, the file at `path` below the root.
    fn at(self, path: &[u8]) -> Ended {
        match self {
            Self::Stopped => Ended::Stopped {
                at: Place::of(path),
            },
            Self::Failed(why) => unread(path, why).into(),
        }
    }
}

/// What the walk ended with where the read of the file at `path` was cut.
fn cut_at(path: &[u8]) -> impl Fn(Cut) -> Ended + '_ {
    move |cut| cut.at(path)
}

/// A directory above the one the walk reads: where its reading goes on,
/// and how long the walk's one path is at it.
struct Level {
    /// The position after the entry the walk went down by.
    next: DirPosition,
    /// The length of the walk's path at this directory: `.` for the root.
    length: usize,
}

/// What a walk holds: one path, grown by a name on the way down and cut
/// back on the way up, the directories above the one it reads, and the
/// files of several names it read -- each grown only as far as its bound
/// lets.
struct Walk {
    /// What it may hold.
    bound: Bound,
    /// The path of the entry it reads: `.`, and each name after a `/`.
    path: Vec<u8>,
    /// The directories above the one it reads, the nearest last.
    above: Vec<Level>,
    /// The inode numbers of the files of several names it read.
    read_once: BTreeSet<u64>,
    /// What its path and the directories above held at the most, as
    /// [`Bound`] counts it.
    deepest: usize,
}

impl Walk {
    /// A walk at the root, `.`.
    fn new(bound: Bound) -> Self {
        Self {
            bound,
            path: vec![b'.'],
            above: Vec::new(),
            read_once: BTreeSet::new(),
            deepest: 1,
        }
    }

    /// What its path and the directories above would hold with `more`
    /// bytes of path and `levels` directories more.
    fn deep(&self, more: usize, levels: usize) -> usize {
        self.path.len() + more + (self.above.len() + levels) * size_of::<Level>()
    }

    /// `name` put after the path.
    fn named(&mut self, name: &[u8]) -> Result<(), Beyond> {
        let held = self.deep(1 + name.len(), 0);
        if held > self.bound.deepest {
            return Err(self.beyond(Passed::Deeper, name));
        }
        self.path.push(b'/');
        self.path.extend_from_slice(name);
        self.deepest = self.deepest.max(held);
        Ok(())
    }

    /// The directory whose path is `length` long kept above, its reading to
    /// go on at `next`.
    fn down(&mut self, next: DirPosition, length: usize) -> Result<(), Beyond> {
        let held = self.deep(0, 1);
        if held > self.bound.deepest {
            return Err(self.beyond(Passed::Deeper, b""));
        }
        self.above.push(Level { next, length });
        self.deepest = self.deepest.max(held);
        Ok(())
    }

    /// Whether the file `inode` of several names is read for the first
    /// time: then remembered.
    fn first(&mut self, inode: u64) -> Result<bool, Beyond> {
        if self.read_once.contains(&inode) {
            return Ok(false);
        }
        if (self.read_once.len() + 1) * LINKED > self.bound.linked {
            return Err(self.beyond(Passed::Linked, b""));
        }
        self.read_once.insert(inode);
        Ok(true)
    }

    /// The bound `passed` at the path, `name` after it where the path
    /// could not take it.
    fn beyond(&self, passed: Passed, name: &[u8]) -> Beyond {
        let mut at = self.path.clone();
        if !name.is_empty() {
            at.push(b'/');
            at.extend_from_slice(name);
        }
        Beyond {
            at: Place::of(&at),
            passed,
            most: match passed {
                Passed::Deeper => self.bound.deepest,
                Passed::Linked => self.bound.linked,
            },
        }
    }

    /// What it held at the most.
    fn held(&self) -> Held {
        Held {
            deepest: self.deepest,
            linked: self.read_once.len() * LINKED,
        }
    }
}

/// Every file below `root`, an open directory, read where it holds data,
/// counted in `count`, within a dataset's [`Bound`] ([`walked`]).
///
/// # Errors
///
/// The first read that failed, and where -- with the key loaded, a block
/// whose MAC fails is an input/output error --, or the bound the tree
/// would pass.
pub(crate) fn tree(root: OwnedFd, count: &Count) -> Result<(), Ended> {
    walked(root, count, Bound::DATASET).map(drop)
}

/// Every file below `root`, an open directory, read where it holds data,
/// counted in `count`: each directory's entries opened beside it, never
/// through a link, never on another file system than the root's; what is
/// neither a file nor a directory -- a link, a device, a pipe -- never
/// opened; a file of several names read once. Of every entry, the root
/// too, its extended attributes read, and of a link its target
/// ([`beside`]). A read told to stop ([`Count::stop`]) ends at its next
/// entry or chunk ([`Ended::Stopped`]).
///
/// What it holds open is the directory it reads and the file, whatever the
/// depth: it goes back up by `..`, which in a snapshot -- read-only, its
/// directories renamed by nobody -- is the directory it came from, and
/// reads on there from the position it went down at
/// ([`Dir::from_position`]). So a tree however deep takes two descriptors,
/// and however wide it holds no names it has not read yet: what it keeps
/// is one path, cut back to each directory's as it goes, the position and
/// the path's length of each directory above, and the files of several
/// names it read -- held to `bound`, past which the tree is not read.
///
/// # Errors
///
/// As [`tree`].
fn walked(root: OwnedFd, count: &Count, bound: Bound) -> Result<Held, Ended> {
    let mut walk = Walk::new(bound);
    let device = fs::fstat(&root).map_err(unread_at(&walk.path))?.st_dev;
    let mut buffer = vec![0_u8; CHUNK];
    beside(root.as_fd(), c".", (&walk.path, FileType::Directory), count)?;
    let mut reading = Dir::from_owned(root);
    let mut here = walk.path.len();
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    loop {
        walk.path.truncate(here);
        if count.is_stopped() {
            return Err(Ended::Stopped {
                at: Place::of(&walk.path),
            });
        }
        let Some(entry) = reading.next().transpose().map_err(unread_at(&walk.path))? else {
            let Some(up) = walk.above.pop() else {
                break;
            };
            here = up.length;
            walk.path.truncate(here);
            let opened = fs::openat(&reading, c"..", directory, Mode::empty())
                .map_err(unread_at(&walk.path))?;
            reading = Dir::from_position(opened, up.next).map_err(unread_at(&walk.path))?;
            continue;
        };
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        walk.named(name.to_bytes())?;
        let status =
            fs::statat(&reading, name, AtFlags::SYMLINK_NOFOLLOW).map_err(unread_at(&walk.path))?;
        if status.st_dev != device {
            continue;
        }
        let kind = FileType::from_raw_mode(status.st_mode);
        beside(reading.as_fd(), name, (&walk.path, kind), count)?;
        match kind {
            FileType::Directory => {
                let opened = fs::openat(&reading, name, directory, Mode::empty())
                    .map_err(unread_at(&walk.path))?;
                walk.down(entry.position_after(), here)?;
                here = walk.path.len();
                reading = Dir::from_owned(opened);
            }
            FileType::RegularFile => {
                // A file of several names is one file: read at its first.
                if status.st_nlink > 1 && !walk.first(status.st_ino)? {
                    continue;
                }
                let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK;
                let opened = fs::openat(&reading, name, flags, Mode::empty())
                    .map_err(unread_at(&walk.path))?;
                file(&std::fs::File::from(opened), &mut buffer, count)
                    .map_err(cut_at(&walk.path))?;
                // Ordering: Relaxed -- enough for a progress counter that is a statistic: only its
                // own value is read, and it publishes no data.
                count.files.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    Ok(walk.held())
}

/// `file` read where it holds data, through `buffer`, each byte counted
/// in `count`: from each start of data to the hole after it.
///
/// # Errors
///
/// What failed, a seek or a read ([`Cut::Failed`]), or that the read was
/// told to stop ([`Cut::Stopped`]).
fn file(file: &std::fs::File, buffer: &mut [u8], count: &Count) -> Result<(), Cut> {
    let mut at = 0;
    loop {
        let start = match fs::seek(file.as_fd(), SeekFrom::Data(at)) {
            // Past the last data: nothing more is held.
            Err(Errno::NXIO) => return Ok(()),
            sought => sought.map_err(Cut::failed)?,
        };
        let end = fs::seek(file.as_fd(), SeekFrom::Hole(start)).map_err(Cut::failed)?;
        let mut offset = start;
        while offset < end {
            if count.is_stopped() {
                return Err(Cut::Stopped);
            }
            let wanted =
                usize::try_from(end - offset).map_or(buffer.len(), |left| left.min(buffer.len()));
            let read = file
                .read_at(&mut buffer[..wanted], offset)
                .map_err(Cut::failed)?;
            if read == 0 {
                return Ok(());
            }
            let read = read as u64;
            offset += read;
            // Ordering: Relaxed -- enough for a progress counter that is a statistic: only its own
            // value is read, and it publishes no data.
            count.bytes.fetch_add(read, Ordering::Relaxed);
        }
        at = end;
    }
}

/// What the entry `name` of the directory `here` holds beside its data --
/// at `path` below the root, of the type `kind` -- read, each byte counted
/// in `count`: its extended attributes, each read whole, and where it is a
/// link, its target. An attribute is named and read through the
/// directory's own descriptor (`/proc/self/fd/<here>/<name>`), never
/// following the entry where it is a link; a file system that keeps no
/// attributes has none to read.
///
/// # Errors
///
/// What failed, and where: with the key loaded, an attribute or a target
/// whose block's MAC fails is an input/output error.
fn beside(
    here: BorrowedFd<'_>,
    name: &std::ffi::CStr,
    (path, kind): (&[u8], FileType),
    count: &Count,
) -> Result<(), Unread> {
    let mut through = format!("/proc/self/fd/{}/", here.as_raw_fd()).into_bytes();
    through.extend_from_slice(name.to_bytes());
    let through = through.as_slice();
    let names = match fs::llistxattr(through) {
        Err(Errno::OPNOTSUPP) => Vec::new(),
        listed => listed.map_err(unread_at(path))?,
    };
    for attribute in names {
        match fs::lgetxattr(through, attribute.as_slice()) {
            // Taken away since it was listed: a snapshot changes not, so
            // only by nobody; nothing to read.
            Err(Errno::NODATA) => {}
            value => {
                let value = value.map_err(attribute_unread(path, &attribute))?;
                // Ordering: Relaxed -- enough for a progress counter that is a statistic: only its
                // own value is read, and it publishes no data.
                count.bytes.fetch_add(value.len() as u64, Ordering::Relaxed);
            }
        }
    }
    if kind == FileType::Symlink {
        let target = fs::readlinkat(here, name).map_err(unread_at(path))?;
        // Ordering: Relaxed -- enough for a progress counter that is a statistic: only its own
        // value is read, and it publishes no data.
        count.bytes.fetch_add(
            target.as_os_str().as_bytes().len() as u64,
            Ordering::Relaxed,
        );
    }
    Ok(())
}

/// The first bytes of the moment marker below `root`, the snapshot's root
/// -- at most `most` -- read as a file of the snapshot's own: its
/// directory and the file each opened beside the one before, never
/// through a link; empty where there is none, or what stands there is no
/// directory and file.
///
/// # Errors
///
/// What failed but the marker's absence.
pub(crate) fn marker(
    root: &OwnedFd,
    (directory, name): (&str, &str),
    most: usize,
) -> Result<Vec<u8>, Unread> {
    let none = |errno: Errno| matches!(errno, Errno::NOENT | Errno::LOOP | Errno::NOTDIR);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let opened = match fs::openat(root, directory, flags, Mode::empty()) {
        Err(errno) if none(errno) => return Ok(Vec::new()),
        opened => opened.map_err(unread_at(directory.as_bytes()))?,
    };
    let path = format!("{directory}/{name}");
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK;
    let file = match fs::openat(&opened, name, flags, Mode::empty()) {
        Err(errno) if none(errno) => return Ok(Vec::new()),
        file => std::fs::File::from(file.map_err(unread_at(path.as_bytes()))?),
    };
    let status = fs::fstat(&file).map_err(unread_at(path.as_bytes()))?;
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
        return Ok(Vec::new());
    }
    let mut read = vec![0_u8; most];
    let mut have = 0;
    while have < most {
        let got = file
            .read_at(&mut read[have..], have as u64)
            .map_err(unread_at(path.as_bytes()))?;
        if got == 0 {
            break;
        }
        have += got;
    }
    read.truncate(have);
    Ok(read)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::os::unix::fs::{FileExt as _, symlink};

    use atomos_syscall::fs::{AtFlags, Mode, OFlags};
    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use self::made::{chain, unchained, written};
    use super::{
        Beyond, Bound, Count, Cut, Ended, LINKED, NAMED, Passed, Place, SHOWN, Unread,
        attribute_unread, cut_at, marker, tree, unread_at, walked,
    };

    /// Trees a test makes and takes away again, deeper than one path the
    /// kernel takes: each level made and removed from the one beside it.
    pub(crate) mod made {
        use std::io::Write as _;
        use std::os::fd::OwnedFd;

        use atomos_syscall::fs::{AtFlags, FileType, Mode, OFlags};

        /// A chain of `depth` directories named `name` made below `top`, each
        /// from the one above -- a path of them all would pass what the kernel
        /// takes as one path --, and `beside` made a file beside every tenth
        /// level where it is given: the chain's bottom, and the files beside.
        pub(crate) fn chain(
            top: OwnedFd,
            name: &str,
            depth: usize,
            beside: Option<&str>,
        ) -> (OwnedFd, u64) {
            let mut level = top;
            let mut files = 0;
            for at in 0..depth {
                if let Some(beside) = beside
                    && at % 10 == 0
                {
                    atomos_syscall::fs::mknodat(
                        &level,
                        beside,
                        FileType::RegularFile,
                        Mode::RUSR | Mode::WUSR,
                        0,
                    )
                    .expect("a file beside");
                    files += 1;
                }
                atomos_syscall::fs::mkdirat(&level, name, Mode::from_raw_mode(0o700))
                    .expect("made");
                level = atomos_syscall::fs::openat(
                    &level,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY,
                    Mode::empty(),
                )
                .expect("opened");
            }
            (level, files)
        }

        /// The chain [`chain`] made, `bottom` its lowest directory emptied
        /// first, taken away from its bottom up, one level at a time as the
        /// walk goes: no removal that recurses as deep as the chain is.
        pub(crate) fn unchained(bottom: OwnedFd, name: &str, depth: usize, beside: Option<&str>) {
            let mut level = bottom;
            for at in (0..depth).rev() {
                level = atomos_syscall::fs::openat(
                    &level,
                    "..",
                    OFlags::RDONLY | OFlags::DIRECTORY,
                    Mode::empty(),
                )
                .expect("one up");
                atomos_syscall::fs::unlinkat(&level, name, AtFlags::REMOVEDIR).expect("removed");
                if let Some(beside) = beside
                    && at % 10 == 0
                {
                    atomos_syscall::fs::unlinkat(&level, beside, AtFlags::empty())
                        .expect("removed");
                }
            }
        }

        /// A file named `name` holding `data` made in `directory`.
        pub(crate) fn written(directory: &OwnedFd, name: &str, data: &[u8]) {
            let file = atomos_syscall::fs::openat(
                directory,
                name,
                OFlags::WRONLY | OFlags::CREATE,
                Mode::RUSR | Mode::WUSR,
            )
            .expect("made");
            std::fs::File::from(file).write_all(data).expect("written");
        }
    }

    fn opened(path: &std::path::Path) -> OwnedFd {
        OwnedFd::from(std::fs::File::open(path).expect("opened"))
    }

    /// How a test opens a directory it makes a tree in.
    fn directory_flags() -> OFlags {
        OFlags::RDONLY | OFlags::DIRECTORY
    }

    /// The read failure `ended` is, where it is one.
    fn unread(ended: Result<(), Ended>) -> Unread {
        match ended {
            Err(Ended::Unread(unread)) => unread,
            other => panic!("no read failed: {other:?}"),
        }
    }

    /// Partition: each mapping of a call of the walk that fails, given a
    /// failure no file system here can be made to give -- a call's, an
    /// attribute's with the attribute's name, a read of a file cut as the
    /// walk's end there (restorewalkbound). Oracle: the place, and the
    /// error's own words.
    #[test]
    fn a_failure_a_walk_meets_is_said_at_its_place_in_the_error_s_words() {
        let (at, why) = (Place::of(b"./a/b"), Errno::IO.to_string());
        let unread = Unread {
            at: at.clone(),
            why: why.clone(),
        };
        assert_eq!(unread_at(b"./a/b")(Errno::IO), unread);
        let attribute = attribute_unread(b"./a/b", b"user.note")(Errno::IO);
        assert_eq!(attribute.at, at);
        assert_eq!(
            attribute.why,
            format!("its extended attribute \"user.note\": {why}")
        );
        assert_eq!(
            cut_at(b"./a/b")(Cut::failed(Errno::IO)),
            Ended::Unread(unread)
        );
        assert_eq!(cut_at(b"./a/b")(Cut::Stopped), Ended::Stopped { at });
    }

    /// Property of the read's cost: a file that says it is a pebibyte and
    /// holds two blocks costs two blocks, read in the time of its data
    /// (attack-r5-1's proof turned round). Oracle: lseek(2)'s holes --
    /// what is read is what was written, every written byte once.
    #[test]
    fn a_sparse_file_costs_the_data_it_holds_and_never_its_holes() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut file = std::fs::File::create(directory.path().join("sparse")).expect("made");
        let block = vec![7_u8; 4096];
        file.write_all(&block).expect("written");
        file.seek(SeekFrom::Start((1 << 50) - 4096)).expect("moved");
        file.write_all(&block).expect("written");
        assert_eq!(file.metadata().expect("its size").len(), 1 << 50);
        std::fs::write(directory.path().join("dense"), b"dense").expect("written");
        std::fs::write(directory.path().join("empty"), b"").expect("written");
        let count = Count::default();
        // What was read is the oracle, never how long it took: a pebibyte
        // of holes read would count it, as it would never end.
        tree(opened(directory.path()), &count).expect("read");
        assert_eq!(count.files(), 3);
        // A file system may hold a little more as data than was written,
        // never the pebibyte between.
        assert!(count.bytes() >= 2 * 4096 + 5, "{}", count.bytes());
        assert!(count.bytes() <= 2 * 1024 * 1024, "{}", count.bytes());
    }

    /// Partition: one file of many names -- the cost a hold could
    /// multiply without using a byte more -- and a tree deeper than a
    /// walk holding a descriptor of each directory could keep open with
    /// others reading beside it. Oracle: the file's data counted once, the
    /// deepest file read, and the walk back up by `..` reaching each
    /// directory's next entry.
    #[test]
    fn a_file_of_many_names_is_read_once_and_a_deep_tree_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("one"), vec![3_u8; 4096]).expect("written");
        for n in 0..100 {
            atomos_testkit::links::hard(
                directory.path().join("one"),
                directory.path().join(format!("name-{n}")),
            )
            .expect("linked");
        }
        let deep = directory.path().join("deep");
        std::fs::create_dir(&deep).expect("made");
        // Made one level at a time from the level above: a path of them
        // all would pass what the kernel takes as one path.
        let mut level = opened(&deep);
        for _ in 0..1_500 {
            atomos_syscall::fs::mkdirat(
                &level,
                "d",
                atomos_syscall::fs::Mode::from_raw_mode(0o700),
            )
            .expect("made");
            atomos_syscall::fs::mknodat(
                &level,
                "beside",
                atomos_syscall::fs::FileType::RegularFile,
                atomos_syscall::fs::Mode::RUSR | atomos_syscall::fs::Mode::WUSR,
                0,
            )
            .expect("a file beside");
            level = atomos_syscall::fs::openat(
                &level,
                "d",
                atomos_syscall::fs::OFlags::RDONLY | atomos_syscall::fs::OFlags::DIRECTORY,
                atomos_syscall::fs::Mode::empty(),
            )
            .expect("opened");
        }
        let last = atomos_syscall::fs::openat(
            &level,
            "last",
            atomos_syscall::fs::OFlags::WRONLY | atomos_syscall::fs::OFlags::CREATE,
            atomos_syscall::fs::Mode::RUSR | atomos_syscall::fs::Mode::WUSR,
        )
        .expect("the deepest file");
        std::fs::File::from(last)
            .write_all(b"deepest")
            .expect("written");
        let count = Count::default();
        tree(opened(directory.path()), &count).expect("read");
        // `one` once; 1 500 empty files beside, and the deepest.
        assert_eq!(count.files(), 1 + 1_500 + 1);
        assert_eq!(count.bytes(), 4096 + 7);
    }

    /// archreview-r169 R169-2: each level of the walk held its whole path,
    /// so what a walk held grew with the square of the depth. Boundary: a
    /// chain 1 000 deep of 200-byte names, a file at its bottom and one
    /// beside each tenth level, then, after the walk came back up from it,
    /// a directory it may not read beside the chain's top. Oracle: every
    /// file counted, what the walk held -- its path at the bottom and the
    /// thousand directories above -- and the refusal named by its own path:
    /// a path not cut back to the level it came up to would name it below
    /// the chain.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_deep_chain_of_long_names_is_read_whole_and_a_refusal_after_it_named_by_its_path() {
        let directory = tempfile::tempdir().expect("a directory");
        for side in ["p", "q"] {
            std::fs::create_dir(directory.path().join(side.repeat(200))).expect("made");
        }
        // The walk reads a directory's entries in the order the file system
        // lists them: the chain below the first, the refusal below the
        // second, so that the walk comes back up before it meets it.
        let mut listed: Vec<String> = std::fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let after = listed.pop().expect("the second");
        let first = listed.pop().expect("the first");
        let closed = directory.path().join(&after).join("closed");
        std::fs::create_dir(&closed).expect("made");
        let (name, beside) = ("n".repeat(200), "b".repeat(200));
        let top = opened(&directory.path().join(&first));
        let (bottom, beside_files) = chain(top, &name, 1_000, Some(&beside));
        written(&bottom, "bottom", b"bottom");
        let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        std::fs::set_permissions(&closed, permissions).expect("closed");
        let count = Count::default();
        let outcome = walked(opened(directory.path()), &count, Bound::DATASET);
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&closed, open).expect("opened again");
        assert_eq!(count.files(), beside_files + 1);
        if atomos_syscall::process::geteuid().is_root() {
            // Root searches every directory: nothing fails to read. At the
            // bottom the path is `.`, the first, the chain and `bottom`,
            // and above it the root, the first and the chain's directories.
            let held = outcome.expect("read whole");
            let path = 1 + 201 + 1_000 * 201 + 7;
            assert_eq!(held.deepest, path + 1_001 * 16);
        } else {
            // The second's name of 200 bytes said by its first ones.
            let failed = unread(outcome.map(drop));
            assert_eq!(failed.at.names, format!("./{}.../closed", &after[..SHOWN]));
        }
        atomos_syscall::fs::unlinkat(&bottom, "bottom", AtFlags::empty()).expect("removed");
        unchained(bottom, &name, 1_000, Some(&beside));
    }

    /// The bound of a dataset's walk (restorewalkbound). Boundary: a chain
    /// of 255-byte names as deep as the bound takes -- the file at its
    /// bottom too --, then one level deeper. Oracle: the bound's own count
    /// -- each level 256 bytes of path and 16 of the directory above --:
    /// the first read whole, its bottom's file read and what it held under
    /// the bound by less than a level; the second refused by its place, the
    /// last names and the depth, never read whole. Escape: ESC-110.
    #[test]
    fn a_chain_as_deep_as_the_bound_is_read_whole_and_one_deeper_refused_by_its_place() {
        let directory = tempfile::tempdir().expect("a directory");
        let name = "d".repeat(255);
        let level = 256 + size_of::<super::Level>();
        // `.`, then each level, then `/bottom`.
        let deepest = (Bound::DATASET.deepest - 1 - 7) / level;
        assert_eq!(deepest, 3_855);
        let (bottom, _) = chain(opened(directory.path()), &name, deepest, None);
        written(&bottom, "bottom", b"bottom");
        let count = Count::default();
        let held = walked(opened(directory.path()), &count, Bound::DATASET).expect("read whole");
        assert_eq!(count.files(), 1);
        assert_eq!(count.bytes(), 6);
        assert_eq!(held.deepest, 1 + deepest * level + 7);
        assert!(held.deepest <= Bound::DATASET.deepest);
        assert!(Bound::DATASET.deepest - held.deepest < level);
        // One level more, below the file: its directory passes the bound.
        atomos_syscall::fs::mkdirat(&bottom, name.as_str(), Mode::from_raw_mode(0o700))
            .expect("made");
        let count = Count::default();
        let ended = walked(opened(directory.path()), &count, Bound::DATASET);
        let shown = format!("{}...", "d".repeat(SHOWN));
        assert_eq!(
            ended,
            Err(Ended::Beyond(Beyond {
                at: Place {
                    names: [shown.as_str(); NAMED].join("/"),
                    depth: deepest + 1,
                },
                passed: Passed::Deeper,
                most: Bound::DATASET.deepest,
            }))
        );
        let said = ended.expect_err("refused").to_string();
        assert_eq!(
            said,
            format!(
                "reading \"{}\" (the last 3 of 3856 names below the root): deeper than the \
                 check reads: its path and the directories above it would hold more than \
                 1048576 bytes",
                [shown.as_str(); NAMED].join("/")
            )
        );
        atomos_syscall::fs::unlinkat(&bottom, name.as_str(), AtFlags::REMOVEDIR).expect("removed");
        atomos_syscall::fs::unlinkat(&bottom, "bottom", AtFlags::empty()).expect("removed");
        unchained(bottom, &name, deepest, None);
    }

    /// Boundary of the bound's two steps: a directory named within it
    /// whose going into -- 16 bytes more, for the directory above -- passes
    /// it. Oracle: the bound's count, `./a` 3 bytes of path with none
    /// above, 19 with the root above: at a bound of 18 the walk is refused
    /// at the directory itself, never read as whole, and never as stopped.
    #[test]
    fn a_directory_named_within_the_bound_whose_going_into_passes_it_is_refused_there() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(directory.path().join("a")).expect("made");
        let bound = Bound {
            deepest: 3 + 15,
            linked: LINKED,
        };
        let ended = walked(opened(directory.path()), &Count::default(), bound).map(drop);
        assert_eq!(
            ended,
            Err(Ended::Beyond(Beyond {
                at: Place {
                    names: "./a".to_owned(),
                    depth: 1,
                },
                passed: Passed::Deeper,
                most: 18,
            }))
        );
        let inside = Bound {
            deepest: 3 + 16,
            linked: LINKED,
        };
        let held = walked(opened(directory.path()), &Count::default(), inside).expect("read");
        assert_eq!(held.deepest, 19);
    }

    /// The bound's other part: the files of several names a walk
    /// remembers. Boundary: as many such files as a bound of four takes,
    /// then one more; and a file of many names, remembered once. Oracle:
    /// the bound's count, [`LINKED`] bytes a file -- the walk read whole
    /// holding four, then refused at the fifth by its place.
    #[test]
    fn as_many_files_of_several_names_as_the_bound_takes_are_read_and_one_more_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let bound = Bound {
            deepest: Bound::DATASET.deepest,
            linked: 4 * LINKED,
        };
        for file in 0..4 {
            let path = directory.path().join(format!("file-{file}"));
            std::fs::write(&path, b"x").expect("written");
            for other in 0..3 {
                atomos_testkit::links::hard(
                    &path,
                    directory.path().join(format!("{file}-{other}")),
                )
                .expect("linked");
            }
        }
        let count = Count::default();
        let held = walked(opened(directory.path()), &count, bound).expect("read whole");
        assert_eq!(count.files(), 4);
        assert_eq!(held.linked, 4 * LINKED);
        std::fs::create_dir(directory.path().join("below")).expect("made");
        let fifth = directory.path().join("below/fifth");
        std::fs::write(&fifth, b"x").expect("written");
        atomos_testkit::links::hard(&fifth, directory.path().join("below/again")).expect("linked");
        let ended = walked(opened(directory.path()), &Count::default(), bound);
        let Err(Ended::Beyond(beyond)) = &ended else {
            panic!("not refused: {ended:?}");
        };
        assert_eq!(beyond.passed, Passed::Linked);
        // The walk meets the five files in the order the file system lists
        // them: the fifth it meets is refused, at one of its names.
        let names: Vec<String> = (0..4)
            .flat_map(|file| {
                std::iter::once(format!("./file-{file}"))
                    .chain((0..3).map(move |other| format!("./{file}-{other}")))
            })
            .chain(["./below/fifth".to_owned(), "./below/again".to_owned()])
            .collect();
        assert!(names.contains(&beyond.at.names), "{beyond:?}");
        assert!(ended.expect_err("refused").to_string().ends_with(
            ": more files of several names than the check reads: it would \
                            remember more than 4 of them"
        ),);
    }

    /// A tree's chains of directories, each name a letter repeated: of
    /// each chain, its names' lengths and letters, and whether the file at
    /// its bottom has a second name.
    fn chains() -> impl Strategy<Value = Vec<(Vec<(usize, u8)>, bool)>> {
        prop::collection::vec(
            (
                prop::collection::vec((1_usize..=255, 0_u8..3), 0..12),
                any::<bool>(),
            ),
            1..8,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Property of the bound's count, for trees of random depth, width
        /// and names' lengths: what a walk holds at the most is, exactly,
        /// what the deepest step of it names -- its path, and 16 bytes for
        /// each directory above -- whatever the order the file system
        /// lists them in; and [`LINKED`] bytes for each file of several
        /// names. Oracle: the tree as made, each entry's path and depth
        /// summed by hand. Escape: ESC-110.
        #[test]
        fn a_walk_holds_its_deepest_path_and_the_directories_above_it(made in chains()) {
            let directory = tempfile::tempdir().expect("a directory");
            let root = opened(directory.path());
            let mut held = 1;
            let mut files = std::collections::BTreeSet::new();
            let mut linked = std::collections::BTreeSet::new();
            for (chain, again) in &made {
                // Made level by level from the one above, as the walk reads
                // it: a path below the test's directory may pass what the
                // kernel takes as one.
                let mut level = atomos_syscall::fs::openat(&root, ".", directory_flags(), Mode::empty())
                    .expect("opened");
                let mut path = String::from(".");
                for (depth, (long, letter)) in chain.iter().enumerate() {
                    let name = char::from(b'a' + letter).to_string().repeat(*long);
                    match atomos_syscall::fs::mkdirat(&level, name.as_str(), Mode::from_raw_mode(0o700)) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(errno) => panic!("{path}/{name}: {}", atomos_error::said(&errno)),
                    }
                    level = atomos_syscall::fs::openat(&level, name.as_str(), directory_flags(), Mode::empty())
                        .expect("opened");
                    path = format!("{path}/{name}");
                    // Named in the directory above, with `depth` above it;
                    // gone into, with one more.
                    held = held.max(path.len() + 16 * (depth + 1));
                }
                held = held.max(path.len() + 2 + 16 * chain.len());
                written(&level, "f", b"f");
                files.insert(format!("{path}/f"));
                if *again {
                    let through = format!("/proc/self/fd/{}", level.as_raw_fd());
                    if !std::path::Path::new(&format!("{through}/g")).exists() {
                        atomos_testkit::links::hard(format!("{through}/f"), format!("{through}/g"))
                            .expect("linked");
                    }
                    linked.insert(format!("{path}/f"));
                }
            }
            let count = Count::default();
            let walk = walked(opened(directory.path()), &count, Bound::DATASET).expect("read");
            prop_assert_eq!(walk.deepest, held);
            prop_assert_eq!(walk.linked, linked.len() * LINKED);
            prop_assert_eq!(count.files(), files.len() as u64);
        }
    }

    /// Partition of a place's form: the root, a path as deep as a place
    /// says whole, one name deeper, a name that is no UTF-8, and names as
    /// long as a place says and one byte longer. Oracle: [`Place`]'s
    /// documentation -- whole up to [`NAMED`] names, then the last
    /// [`NAMED`] and the depth; each name up to [`SHOWN`] bytes, `...`
    /// after them.
    #[test]
    fn a_place_says_a_short_path_whole_and_of_a_deep_one_its_last_names_and_depth() {
        assert_eq!(Place::of(b".").to_string(), "\".\"");
        assert_eq!(Place::of(b"./a/b/c").to_string(), "\"./a/b/c\"");
        assert_eq!(
            Place::of(b"./a/b/c/d").to_string(),
            "\"b/c/d\" (the last 3 of 4 names below the root)"
        );
        assert_eq!(Place::of(b"./a/\xff").to_string(), "\"./a/\u{fffd}\"");
        // A name as long as a place says whole, and one byte longer.
        let whole = "w".repeat(SHOWN);
        let longer = "l".repeat(SHOWN + 1);
        assert_eq!(
            Place::of(format!("./{whole}/{longer}").as_bytes()).to_string(),
            format!("\"./{whole}/{}...\"", "l".repeat(SHOWN))
        );
    }

    /// Partition: a file below directories, a link to a file and to a
    /// directory, a named pipe. Oracle: what the tree holds -- each file
    /// read once, nothing through a link, a pipe never opened (which
    /// would wait for a writer).
    #[test]
    fn every_file_below_is_read_once_and_nothing_through_a_link() {
        let directory = tempfile::tempdir().expect("a directory");
        let deep = directory.path().join("a/b/c");
        std::fs::create_dir_all(&deep).expect("made");
        std::fs::write(deep.join("file"), vec![1_u8; 10_000]).expect("written");
        std::fs::write(directory.path().join("top"), b"top").expect("written");
        symlink(deep.join("file"), directory.path().join("to-file")).expect("linked");
        symlink(directory.path().join("a"), directory.path().join("to-a")).expect("linked");
        let outside = tempfile::tempdir().expect("another");
        std::fs::write(outside.path().join("secret"), vec![2_u8; 50_000]).expect("written");
        symlink(outside.path(), directory.path().join("out")).expect("linked");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            directory.path().join("pipe"),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::RUSR | atomos_syscall::fs::Mode::WUSR,
            0,
        )
        .expect("a pipe");
        let count = Count::default();
        tree(opened(directory.path()), &count).expect("read");
        assert_eq!(count.files(), 2);
        // The files' data, and each link's target read as the link holds
        // it -- never what it leads to.
        let targets: usize = [deep.join("file"), directory.path().join("a")]
            .iter()
            .map(|target| target.as_os_str().len())
            .sum::<usize>()
            + outside.path().as_os_str().len();
        assert_eq!(count.bytes(), 10_003 + targets as u64);
    }

    /// Partition: what a file holds beside its data -- an extended
    /// attribute of a file, of a directory and of the root, larger than
    /// ZFS keeps in a file's own system attributes, so that it lies in a
    /// spill block of its own there -- and a link whose target is long.
    /// Oracle: every attribute's value and the target counted as read,
    /// byte for byte, beside the data: what a hub altered in a spill block
    /// would fail this read.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn what_a_file_holds_beside_its_data_is_read_too() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("file");
        std::fs::write(&file, b"data").expect("written");
        let below = directory.path().join("below");
        std::fs::create_dir(&below).expect("made");
        atomos_syscall::fs::setxattr(&file, "user.large", &[5_u8; 3000]).expect("an attribute");
        atomos_syscall::fs::setxattr(&below, "user.small", &[6_u8; 100]).expect("an attribute");
        atomos_syscall::fs::setxattr(directory.path(), "user.root", &[7_u8; 10])
            .expect("an attribute");
        let target = format!("{}/{}", "t".repeat(200), "u".repeat(100));
        symlink(&target, directory.path().join("long")).expect("linked");
        let count = Count::default();
        tree(opened(directory.path()), &count).expect("read");
        assert_eq!(count.files(), 1);
        assert_eq!(count.bytes(), 4 + 3000 + 100 + 10 + target.len() as u64);
    }

    /// Partition: a read told to stop before it began, and one told while
    /// it reads a file. Oracle: neither ends whole; each ends stopped, by
    /// its kind and never by what it says ([`Ended::Stopped`]), at its
    /// place; a file's read that failed stays a failure, whatever it says.
    #[test]
    fn a_read_told_to_stop_never_ends_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("file"), vec![1_u8; 4096]).expect("written");
        let count = Count::default();
        count.stop();
        let ended = tree(opened(directory.path()), &count);
        assert_eq!(
            ended,
            Err(Ended::Stopped {
                at: Place {
                    names: ".".to_owned(),
                    depth: 0,
                },
            })
        );
        assert_eq!(count.files(), 0);
        let mut buffer = vec![0_u8; 16];
        let stopping = Count::default();
        stopping.stop();
        let file = std::fs::File::open(directory.path().join("file")).expect("opened");
        let cut = super::file(&file, &mut buffer, &stopping);
        assert_eq!(cut, Err(Cut::Stopped));
        assert_eq!(stopping.bytes(), 0);
        assert_eq!(
            cut.map_err(|cut| cut.at(b"./file")),
            Err(Ended::Stopped {
                at: Place {
                    names: "./file".to_owned(),
                    depth: 1,
                },
            })
        );
        let said = "the read was stopped before it ended";
        assert_eq!(
            Cut::Failed(said.to_owned()).at(b"./file"),
            Ended::Unread(Unread {
                at: Place {
                    names: "./file".to_owned(),
                    depth: 1,
                },
                why: said.to_owned(),
            })
        );
    }

    /// Partition: a file whose read fails, said with its place. Oracle:
    /// the walk's own refusal -- a directory that cannot be opened -- as
    /// the kernel answers an account that may not search it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_read_that_fails_names_where() {
        let directory = tempfile::tempdir().expect("a directory");
        let closed = directory.path().join("closed");
        std::fs::create_dir(&closed).expect("made");
        std::fs::write(closed.join("inside"), b"x").expect("written");
        let root = opened(directory.path());
        let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        std::fs::set_permissions(&closed, permissions).expect("closed");
        let outcome = tree(root, &Count::default());
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&closed, open).expect("opened again");
        if atomos_syscall::process::geteuid().is_root() {
            // Root searches every directory: nothing fails to read.
            assert_eq!(outcome, Ok(()));
        } else {
            let failed = unread(outcome);
            assert_eq!(failed.at.names, "./closed");
            assert_eq!(
                failed.to_string(),
                format!("reading \"./closed\": {}", failed.why)
            );
        }
    }

    /// Partition: a directory that cannot be opened read after a regular
    /// file beside it (norms-r51-2). Oracle: the walk's path cut back to
    /// its directory's before each name -- the file beside is never
    /// descended, so no cut on the way up stands for it --: the refusal
    /// names `./b` exactly, never under the file read before it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_refusal_after_a_file_beside_it_is_named_by_its_own_place() {
        let directory = tempfile::tempdir().expect("a directory");
        // A file made before it, and more beside it until the file system
        // lists one before it: one that lists in the order things were made
        // (btrfs, a small directory on XFS) lists the first, one that lists
        // by a hash of the names one of them, one that lists the newest
        // first one made after it.
        std::fs::write(directory.path().join("a"), b"x").expect("written");
        let closed = directory.path().join("b");
        std::fs::create_dir(&closed).expect("made");
        let listed = |path: &std::path::Path| -> Vec<String> {
            std::fs::read_dir(path)
                .expect("listed")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect()
        };
        let mut made = 0;
        while listed(directory.path())
            .first()
            .is_none_or(|first| first == "b")
        {
            assert!(made < 1_000, "no file is listed before b");
            std::fs::write(directory.path().join(format!("a{made}")), b"x").expect("written");
            made += 1;
        }
        let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        std::fs::set_permissions(&closed, permissions).expect("closed");
        let outcome = tree(opened(directory.path()), &Count::default());
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&closed, open).expect("opened again");
        if atomos_syscall::process::geteuid().is_root() {
            // Root searches every directory: nothing fails to read.
            assert_eq!(outcome, Ok(()));
        } else {
            assert_eq!(unread(outcome).at.names, "./b");
        }
    }

    /// Partition: one flat level of many long names, no directory among
    /// them (norms-r51-2). Oracle: the bound's own count -- `.`, a `/` and
    /// one name of 200 bytes, no directory above --: what the walk held at
    /// the most is one name of that level, never all of them.
    #[test]
    fn a_flat_level_of_many_names_holds_one_of_them() {
        let directory = tempfile::tempdir().expect("a directory");
        for made in 0..100 {
            let name = format!("{made:03}{}", "f".repeat(197));
            std::fs::write(directory.path().join(name), b"x").expect("written");
        }
        let count = Count::default();
        let held = walked(opened(directory.path()), &count, Bound::DATASET).expect("read whole");
        assert_eq!(count.files(), 100);
        assert_eq!(held.deepest, 1 + 1 + 200);
    }

    /// Partition: a marker there, longer than is read, none, a link in
    /// its directory's place and in its own, and a directory in its
    /// place. Oracle: the marker's place, `.atomos-backup/moment`.
    #[test]
    fn a_marker_is_read_beside_its_directory_never_through_a_link() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = opened(directory.path());
        let place = (".atomos-backup", "moment");
        assert_eq!(marker(&root, place, 512), Ok(Vec::new()));
        let held = directory.path().join(".atomos-backup");
        std::fs::create_dir(&held).expect("made");
        assert_eq!(marker(&root, place, 512), Ok(Vec::new()));
        std::fs::write(held.join("moment"), b"atomos-backup a b@c\n").expect("written");
        assert_eq!(
            marker(&root, place, 512),
            Ok(b"atomos-backup a b@c\n".to_vec())
        );
        assert_eq!(marker(&root, place, 6), Ok(b"atomos".to_vec()));
        std::fs::remove_file(held.join("moment")).expect("removed");
        std::fs::create_dir(held.join("moment")).expect("a directory there");
        assert_eq!(marker(&root, place, 512), Ok(Vec::new()));
        std::fs::remove_dir(held.join("moment")).expect("removed");
        let elsewhere = tempfile::tempdir().expect("another");
        std::fs::write(elsewhere.path().join("moment"), b"forged\n").expect("written");
        symlink(elsewhere.path().join("moment"), held.join("moment")).expect("linked");
        assert_eq!(marker(&root, place, 512), Ok(Vec::new()));
        std::fs::remove_file(held.join("moment")).expect("removed");
        std::fs::remove_dir(&held).expect("removed");
        symlink(elsewhere.path(), &held).expect("linked");
        assert_eq!(marker(&root, place, 512), Ok(Vec::new()));
    }

    /// Partition: a marker's directory the reader may not search. Oracle:
    /// the kernel's refusal, said with its place.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_marker_that_cannot_be_read_names_where() {
        if atomos_syscall::process::geteuid().is_root() {
            return;
        }
        let directory = tempfile::tempdir().expect("a directory");
        let held = directory.path().join(".atomos-backup");
        std::fs::create_dir(&held).expect("made");
        std::fs::write(held.join("moment"), b"x").expect("written");
        let root = opened(directory.path());
        let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        std::fs::set_permissions(&held, permissions).expect("closed");
        let outcome = marker(&root, (".atomos-backup", "moment"), 512);
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&held, open).expect("opened again");
        assert!(
            matches!(&outcome, Err(Unread { at, .. }) if at.names == ".atomos-backup"),
            "{outcome:?}"
        );
        let file = std::fs::File::open(held.join("moment")).expect("opened");
        assert_eq!(file.read_at(&mut [0; 1], 0).expect("read"), 1);
    }
}
