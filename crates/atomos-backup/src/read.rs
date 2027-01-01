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
use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use atomos_error::said;
use atomos_syscall::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, SeekFrom};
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

/// Why a read told to stop ended.
pub(crate) const STOPPED: &str = "the read was stopped before it ended";

atomos_error::error! {
    /// Why a read did not end: where, and what failed there.
    #[error("reading {at:?}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Unread {
        /// The path below the snapshot's root, as the read found it.
        pub(crate) at: String,
        /// What failed.
        pub(crate) why: String,
    }
}

/// `errno`, failed at `at`.
fn unread(at: &str, errno: impl std::fmt::Display) -> Unread {
    Unread {
        at: at.to_owned(),
        why: errno.to_string(),
    }
}

/// A directory being read: the names of its entries not read yet, and how
/// long the walk's one path is at it -- its path below the root, never a
/// copy of its own, so that what the walk holds grows with the depth and
/// not with its square.
struct Level {
    /// Its entries' names not read yet, the next last.
    names: Vec<CString>,
    /// The length of the walk's path at this directory: `.` for the root.
    length: usize,
}

impl Level {
    /// The entries of `directory`, at `path`, read whole -- the
    /// directory's descriptor is kept by the walk alone, one at a time.
    fn of(directory: &OwnedFd, path: &str) -> Result<Self, Unread> {
        let mut names = Vec::new();
        for entry in Dir::read_from(directory).map_err(|errno| unread(path, errno))? {
            let entry =
                entry.map_err(|unreadable| unread(path, atomos_error::said(&unreadable)))?;
            let name = entry.file_name();
            if !matches!(name.to_bytes(), b"." | b"..") {
                names.push(name.to_owned());
            }
        }
        names.reverse();
        Ok(Self {
            names,
            length: path.len(),
        })
    }
}

/// Every file below `root`, an open directory, read where it holds data,
/// counted in `count`: each directory's entries opened beside it, never
/// through a link, never on another file system than the root's; what is
/// neither a file nor a directory -- a link, a device, a pipe -- never
/// opened; a file of several names read once. Of every entry, the root
/// too, its extended attributes read, and of a link its target
/// ([`beside`]). A read told to stop ([`Count::stop`]) ends at its next
/// entry or chunk, failed ([`STOPPED`]).
///
/// What it holds open is the directory it reads and the file, whatever the
/// depth: it goes back up by `..`, which in a snapshot -- read-only, its
/// directories renamed by nobody -- is the directory it came from. So a
/// tree however deep takes two descriptors, and what it keeps is the names
/// not read yet and one path, cut back to each directory's as it goes --
/// never a buffer of each directory's, nor a path of each.
///
/// # Errors
///
/// The first read that failed, and where: with the key loaded, a block
/// whose MAC fails is an input/output error.
pub(crate) fn tree(root: OwnedFd, count: &Count) -> Result<(), Unread> {
    let device = fs::fstat(&root).map_err(|errno| unread(".", errno))?.st_dev;
    let mut buffer = vec![0_u8; CHUNK];
    let mut read_once = BTreeSet::new();
    beside(&root, c".", (".", FileType::Directory), count)?;
    let mut path = String::from(".");
    let mut levels = vec![Level::of(&root, &path)?];
    let mut here = root;
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    while let Some(level) = levels.last_mut() {
        path.truncate(level.length);
        if count.is_stopped() {
            return Err(unread(&path, STOPPED));
        }
        let Some(name) = level.names.pop() else {
            levels.pop();
            if let Some(up) = levels.last() {
                path.truncate(up.length);
                here = fs::openat(&here, c"..", directory, Mode::empty())
                    .map_err(|errno| unread(&path, errno))?;
            }
            continue;
        };
        path.push('/');
        path.push_str(&name.to_string_lossy());
        let status = fs::statat(&here, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| unread(&path, errno))?;
        if status.st_dev != device {
            continue;
        }
        let kind = FileType::from_raw_mode(status.st_mode);
        beside(&here, name.as_c_str(), (&path, kind), count)?;
        match kind {
            FileType::Directory => {
                let opened = fs::openat(&here, name.as_c_str(), directory, Mode::empty())
                    .map_err(|errno| unread(&path, errno))?;
                let below = Level::of(&opened, &path)?;
                here = opened;
                levels.push(below);
            }
            FileType::RegularFile => {
                // A file of several names is one file: read at its first.
                if status.st_nlink > 1 && !read_once.insert(status.st_ino) {
                    continue;
                }
                let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK;
                let opened = fs::openat(&here, name.as_c_str(), flags, Mode::empty())
                    .map_err(|errno| unread(&path, errno))?;
                file(&std::fs::File::from(opened), &mut buffer, count)
                    .map_err(|why| unread(&path, why))?;
                // Ordering: Relaxed -- enough for a progress counter that is a statistic: only its
                // own value is read, and it publishes no data.
                count.files.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    Ok(())
}

/// `file` read where it holds data, through `buffer`, each byte counted
/// in `count`: from each start of data to the hole after it.
///
/// # Errors
///
/// What failed: a seek, or a read.
fn file(file: &std::fs::File, buffer: &mut [u8], count: &Count) -> Result<(), String> {
    let mut at = 0;
    loop {
        let start = match fs::seek(file.as_fd(), SeekFrom::Data(at)) {
            Ok(start) => start,
            // Past the last data: nothing more is held.
            Err(Errno::NXIO) => return Ok(()),
            Err(errno) => return Err(errno.to_string()),
        };
        let end = fs::seek(file.as_fd(), SeekFrom::Hole(start)).map_err(|errno| said(&errno))?;
        let mut offset = start;
        while offset < end {
            if count.is_stopped() {
                return Err(STOPPED.to_owned());
            }
            let wanted =
                usize::try_from(end - offset).map_or(buffer.len(), |left| left.min(buffer.len()));
            let read = file
                .read_at(&mut buffer[..wanted], offset)
                .map_err(|error| said(&error))?;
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
    here: &OwnedFd,
    name: &std::ffi::CStr,
    (path, kind): (&str, FileType),
    count: &Count,
) -> Result<(), Unread> {
    let mut through = format!("/proc/self/fd/{}/", here.as_raw_fd()).into_bytes();
    through.extend_from_slice(name.to_bytes());
    let through = through.as_slice();
    let names = match fs::llistxattr(through) {
        Ok(names) => names,
        Err(Errno::OPNOTSUPP) => Vec::new(),
        Err(errno) => return Err(unread(path, errno)),
    };
    for attribute in names {
        match fs::lgetxattr(through, attribute.as_slice()) {
            Ok(value) => {
                // Ordering: Relaxed -- enough for a progress counter that is a statistic: only its
                // own value is read, and it publishes no data.
                count.bytes.fetch_add(value.len() as u64, Ordering::Relaxed);
            }
            // Taken away since it was listed: a snapshot changes not, so
            // only by nobody; nothing to read.
            Err(Errno::NODATA) => {}
            Err(errno) => {
                return Err(unread(
                    &format!("{path} ({})", String::from_utf8_lossy(&attribute)),
                    errno,
                ));
            }
        }
    }
    if kind == FileType::Symlink {
        let target = fs::readlinkat(here, name).map_err(|errno| unread(path, errno))?;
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
        Ok(opened) => opened,
        Err(errno) if none(errno) => return Ok(Vec::new()),
        Err(errno) => return Err(unread(directory, errno)),
    };
    let path = format!("{directory}/{name}");
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK;
    let file = match fs::openat(&opened, name, flags, Mode::empty()) {
        Ok(file) => std::fs::File::from(file),
        Err(errno) if none(errno) => return Ok(Vec::new()),
        Err(errno) => return Err(unread(&path, errno)),
    };
    let status = fs::fstat(&file).map_err(|errno| unread(&path, errno))?;
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
        return Ok(Vec::new());
    }
    let mut read = vec![0_u8; most];
    let mut have = 0;
    while have < most {
        let got = file
            .read_at(&mut read[have..], have as u64)
            .map_err(|error| unread(&path, error))?;
        if got == 0 {
            break;
        }
        have += got;
    }
    read.truncate(have);
    Ok(read)
}

#[cfg(test)]
mod tests {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{FileExt as _, symlink};

    use super::{Count, STOPPED, Unread, marker, tree};

    fn opened(path: &std::path::Path) -> OwnedFd {
        OwnedFd::from(std::fs::File::open(path).expect("opened"))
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
    /// file counted, and the refusal named by its own path -- a path not
    /// cut back to the level it came up to would name it below the chain.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_deep_chain_of_long_names_is_read_whole_and_a_refusal_after_it_named_by_its_path() {
        use atomos_syscall::fs::{AtFlags, FileType, Mode, OFlags};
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
        let name = "n".repeat(200);
        let beside = "b".repeat(200);
        let directory_flags = OFlags::RDONLY | OFlags::DIRECTORY;
        let mut level = opened(&directory.path().join(&first));
        let mut files = 0;
        for depth in 0..1_000 {
            if depth % 10 == 0 {
                atomos_syscall::fs::mknodat(
                    &level,
                    beside.as_str(),
                    FileType::RegularFile,
                    Mode::RUSR | Mode::WUSR,
                    0,
                )
                .expect("a file beside");
                files += 1;
            }
            atomos_syscall::fs::mkdirat(&level, name.as_str(), Mode::from_raw_mode(0o700))
                .expect("made");
            level =
                atomos_syscall::fs::openat(&level, name.as_str(), directory_flags, Mode::empty())
                    .expect("opened");
        }
        let bottom = atomos_syscall::fs::openat(
            &level,
            "bottom",
            OFlags::WRONLY | OFlags::CREATE,
            Mode::RUSR | Mode::WUSR,
        )
        .expect("the bottom's file");
        std::fs::File::from(bottom)
            .write_all(b"bottom")
            .expect("written");
        files += 1;
        let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        std::fs::set_permissions(&closed, permissions).expect("closed");
        let count = Count::default();
        let outcome = tree(opened(directory.path()), &count);
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&closed, open).expect("opened again");
        assert_eq!(count.files(), files);
        if atomos_syscall::process::geteuid().is_root() {
            // Root searches every directory: nothing fails to read.
            assert_eq!(outcome, Ok(()));
        } else {
            let failed = outcome.expect_err("refused");
            assert_eq!(failed.at, format!("./{after}/closed"));
        }
        // The chain taken away from its bottom up, one level at a time, as
        // the walk goes: no removal that recurses as deep as it is.
        atomos_syscall::fs::unlinkat(&level, "bottom", AtFlags::empty()).expect("removed");
        for depth in (0..1_000).rev() {
            level = atomos_syscall::fs::openat(&level, "..", directory_flags, Mode::empty())
                .expect("one up");
            atomos_syscall::fs::unlinkat(&level, name.as_str(), AtFlags::REMOVEDIR)
                .expect("removed");
            if depth % 10 == 0 {
                atomos_syscall::fs::unlinkat(&level, beside.as_str(), AtFlags::empty())
                    .expect("removed");
            }
        }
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
    /// it reads. Oracle: neither ends whole; each ends failed, saying it
    /// was stopped.
    #[test]
    fn a_read_told_to_stop_never_ends_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("file"), vec![1_u8; 4096]).expect("written");
        let count = Count::default();
        count.stop();
        let stopped = tree(opened(directory.path()), &count).expect_err("stopped");
        assert_eq!(stopped.why, STOPPED);
        assert_eq!(count.files(), 0);
        let mut buffer = vec![0_u8; 16];
        let stopping = Count::default();
        stopping.stop();
        let file = std::fs::File::open(directory.path().join("file")).expect("opened");
        assert_eq!(
            super::file(&file, &mut buffer, &stopping),
            Err(STOPPED.to_owned())
        );
        assert_eq!(stopping.bytes(), 0);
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
            let failed = outcome.expect_err("refused");
            assert_eq!(failed.at, "./closed");
            assert_eq!(
                failed.to_string(),
                format!("reading \"./closed\": {}", failed.why)
            );
        }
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
            matches!(&outcome, Err(Unread { at, .. }) if at == ".atomos-backup"),
            "{outcome:?}"
        );
        let file = std::fs::File::open(held.join("moment")).expect("opened");
        assert_eq!(file.read_at(&mut [0; 1], 0).expect("read"), 1);
    }
}
