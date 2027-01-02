// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/dir_iter.rs`; every other platform's code
//! cut, the standard `matches!` in place of the `assert_matches` crate, an
//! entry's name and inode read through its methods, and an entry's status
//! asked by atomos-syscall's `statat`; a directory opened by atomos-syscall's
//! `open`, and one below another held by its descriptor and opened in it
//! (`HeldDirectory`, security review S2's S2-05); its names, errors,
//! documentation and tests by atomos's rules.

use std::{
    cell::Cell,
    io,
    os::fd::{BorrowedFd, OwnedFd},
    ptr::NonNull,
};

use atomos_aosh_widestring::{WString, bytes2wcstring, wcs2zstring, wstr};
use atomos_syscall::fs::{AtFlags, Mode, OFlags, open, openat, statat};
use atomos_syscall_process::Errno;
use libc::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK};

use super::directory_stream;
use crate::wutil::DevInode;

/// How a directory is opened to be read, as glibc's `opendir` opens one: for reading, a
/// directory or nothing, and without waiting where the name is a FIFO's.
const READ_DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NONBLOCK);

/// Types of files that may be in a directory.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DirEntryType {
    /// A FIFO, a named pipe.
    Fifo = 1,
    /// A character device.
    CharacterDevice,
    /// A directory.
    Dir,
    /// A block device.
    BlockDevice,
    /// A regular file.
    Regular,
    /// A symbolic link.
    Link,
    /// A socket.
    Sock,
    /// A whiteout, BSD's mark of a file a union mount hides; Linux reports
    /// none to a reader of a directory.
    Whiteout,
}

/// An entry returned by [`DirIter`].
#[derive(Debug)]
pub struct DirEntry {
    // File name of this entry.
    name: WString,

    // inode of this entry.
    inode: libc::ino_t,

    // Device, inode pair for this entry, or none if not yet computed.
    dev_inode: Cell<Option<DevInode>>,

    // The type of the entry. This is initially none; it may be populated eagerly via readdir()
    // on some filesystems, or later via stat(). If stat() fails, the error is silently ignored
    // and the type is left as none(). Note this is an unavoidable race.
    entry_type: Cell<Option<DirEntryType>>,

    // whether this could be a link, false if we know definitively it isn't.
    possible_link: Option<bool>,

    // fd of the DIR*, used for fstatat().
    dirfd: DirFd,
}

impl DirEntry {
    /// The entry's file name, as the directory gave it.
    #[must_use]
    pub fn name(&self) -> &wstr {
        &self.name
    }

    /// The entry's inode, as the directory gave it.
    #[must_use]
    pub fn inode(&self) -> libc::ino_t {
        self.inode
    }

    /// Return the type of this entry, falling back to `stat()` if necessary.
    /// If `stat()` fails because the file has disappeared, this will return none.
    /// If `stat()` fails because of a broken symlink, this will return [`DirEntryType::Link`].
    pub fn check_type(&self) -> Option<DirEntryType> {
        // Call stat if needed to populate our type, swallowing errors.
        if self.entry_type.get().is_none() {
            self.do_stat();
        }
        self.entry_type.get()
    }

    /// Return whether this is a directory. This may call `stat()`.
    pub fn is_dir(&self) -> bool {
        self.check_type() == Some(DirEntryType::Dir)
    }

    /// Return false if we know this can't be a link via `d_type`, true if it could be.
    pub fn is_possible_link(&self) -> Option<bool> {
        self.possible_link
    }
    /// Return the device, inode pair for this entry, invoking `stat()` if necessary.
    pub fn dev_inode(&self) -> Option<DevInode> {
        if self.dev_inode.get().is_none() {
            self.do_stat();
        }
        self.dev_inode.get()
    }

    /// Return the type of this entry if it is already available, otherwise none.
    #[cfg(test)]
    fn fast_type(&self) -> Option<DirEntryType> {
        self.entry_type.get()
    }

    /// Return whether this is a directory, if that's already known. None means we don't know
    /// yet (e.g. this is a symlink, whose target type can only be learned by following it,
    /// i.e. calling `stat()`).
    #[cfg(test)]
    fn is_dir_fast(&self) -> Option<bool> {
        self.entry_type.get().map(|t| t == DirEntryType::Dir)
    }

    // Reset our fields.
    fn reset(&mut self) {
        self.name.clear();
        self.inode = 0;
        self.entry_type.set(None);
        self.dev_inode.set(None);
    }

    // Populate our stat buffer, and type. Errors are silently ignored.
    fn do_stat(&self) {
        // We want to set both our type and our stat buffer.
        // If we follow symlinks and stat() errors with a bad symlink, set the type to link, but do not
        // populate the stat buffer.
        let Some(fd) = self.dirfd.fd() else { return };
        let narrow = wcs2zstring(&self.name);
        match statat(fd, narrow.as_c_str(), AtFlags::empty()) {
            Ok(s) => {
                let dev_inode = DevInode {
                    device: s.st_dev,
                    inode: s.st_ino,
                };
                self.dev_inode.set(Some(dev_inode));
                self.entry_type.set(stat_mode_to_entry_type(s.st_mode));
            }
            Err(error) => self.entry_type.set(type_of_failed_stat(error)),
        }
    }
}

/// The type of an entry whose `stat` failed with `error`: a link where links loop (`ELOOP`), and
/// unknown otherwise -- the errors one expects (`EACCES`, `EIO`, `ENOENT`, `ENOTDIR`,
/// `ENAMETOOLONG`, `ENODEV`) and any other alike. This used to print an error for the others,
/// but given that we have seen both `ENODEV` and `ENOTCONN`, and that the error isn't actionable
/// and shows up while typing, it does not.
fn type_of_failed_stat(error: Errno) -> Option<DirEntryType> {
    (error == Errno::LOOP).then_some(DirEntryType::Link)
}

fn dirent_type_to_entry_type(dt: u8) -> Option<DirEntryType> {
    match dt {
        libc::DT_FIFO => Some(DirEntryType::Fifo),
        libc::DT_CHR => Some(DirEntryType::CharacterDevice),
        libc::DT_DIR => Some(DirEntryType::Dir),
        libc::DT_BLK => Some(DirEntryType::BlockDevice),
        libc::DT_REG => Some(DirEntryType::Regular),
        libc::DT_LNK => Some(DirEntryType::Link),
        libc::DT_SOCK => Some(DirEntryType::Sock),
        // todo!("whiteout")
        _ => None,
    }
}

fn stat_mode_to_entry_type(m: u32) -> Option<DirEntryType> {
    match m & S_IFMT {
        S_IFIFO => Some(DirEntryType::Fifo),
        S_IFCHR => Some(DirEntryType::CharacterDevice),
        S_IFDIR => Some(DirEntryType::Dir),
        S_IFBLK => Some(DirEntryType::BlockDevice),
        S_IFREG => Some(DirEntryType::Regular),
        S_IFLNK => Some(DirEntryType::Link),
        S_IFSOCK => Some(DirEntryType::Sock),
        _ => {
            // todo!("whiteout")
            None
        }
    }
}

/// The descriptor `dirfd` answered, or none where it answered none (with `error`, which is never
/// `EINVAL`: the stream is a live one).
fn descriptor_of_stream(fd: libc::c_int, error: Errno) -> Option<libc::c_int> {
    if fd < 0 {
        assert_ne!(error, Errno::INVAL);
        return None;
    }
    Some(fd)
}

/// What a `readdir` that gave no entry left in `errno`, `error`: the end of the directory where
/// it is unchanged from none, else the error it read with.
fn read_failure(error: nix::errno::Errno) -> Option<io::Error> {
    (error != nix::errno::Errno::from_raw(0)).then(|| io::Error::from(error))
}

/// A directory stream the C library made of a directory's descriptor, closed when dropped.
#[derive(Debug)]
struct DirFd(NonNull<libc::DIR>);

impl DirFd {
    /// Return the underlying file descriptor.
    #[inline]
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        // SAFETY: `self.dir()` is the live stream `fdopendir` gave, closed only by `drop`.
        // (Waits on 00-shellcalls2's `DirEntry::inode`, M3, for atomos-syscall's reader.)
        let fd = descriptor_of_stream(unsafe { libc::dirfd(self.dir()) }, Errno::last())?;
        // SAFETY: the stream's own descriptor, open for as long as the stream, which the borrow
        // of `self` outlives no longer than.
        Some(unsafe { BorrowedFd::borrow_raw(fd) })
    }

    /// Return the underlying DIR*.
    #[inline]
    fn dir(&self) -> *mut libc::DIR {
        self.0.as_ptr()
    }
}

/// Autoclose wrapper for DIR*.
impl Drop for DirFd {
    fn drop(&mut self) {
        // SAFETY: the live stream `fdopendir` gave, closed here once, its last use.
        unsafe {
            _ = libc::closedir(self.dir());
        }
    }
}

/// Class for iterating over a directory, wrapping `readdir()`.
/// This allows enumerating the contents of a directory, exposing the file type if the filesystem
/// itself exposes that from `readdir()`. `stat()` is incurred only if necessary: if the entry is a
/// symlink, or if the caller asks for the stat buffer.
/// Symlinks are followed.
#[derive(Debug)]
pub struct DirIter {
    /// Whether this iterator considers the "." and ".." filesystem entries.
    withdot: bool,

    /// The storage for our entry. This allows us to iterate without allocating.
    entry: DirEntry,
}

impl DirIter {
    /// Open a directory at a given path, closed when the process executes a program.
    ///
    /// # Errors
    ///
    /// The error of opening the directory for reading: it is not there, is no directory, or may
    /// not be read.
    pub fn new(path: &wstr) -> Result<Self, io::Error> {
        Self::new_impl(path, false)
    }

    /// Open a directory at a given path, as [`DirIter::new`] does, with its
    /// "." and ".." entries among those it gives.
    ///
    /// # Errors
    ///
    /// The error of opening the directory for reading, as [`DirIter::new`]'s.
    pub fn new_with_dots(path: &wstr) -> Result<Self, io::Error> {
        Self::new_impl(path, true)
    }

    fn new_impl(path: &wstr, withdot: bool) -> Result<Self, io::Error> {
        let narrow = wcs2zstring(path);
        let directory = open(narrow.as_c_str(), READ_DIRECTORY, Mode::empty())?;
        Self::of_descriptor(directory, withdot)
    }

    /// A reader of `directory`, a directory opened for reading, which the reader takes over: its
    /// "." and ".." entries among those it gives where `withdot` says.
    fn of_descriptor(directory: OwnedFd, withdot: bool) -> Result<Self, io::Error> {
        let dir = directory_stream(directory)?;
        let entry = DirEntry {
            name: WString::new(),
            inode: 0,
            dev_inode: Cell::new(None),
            entry_type: Cell::new(None),
            dirfd: DirFd(dir),
            possible_link: None,
        };
        Ok(DirIter { withdot, entry })
    }

    /// Return the underlying directory stream.
    fn dir(&self) -> *mut libc::DIR {
        self.entry.dirfd.dir()
    }

    /// Return the underlying file descriptor.
    pub fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.entry.dirfd.fd()
    }

    /// Rewind the directory to the beginning. This cannot fail.
    pub fn rewind(&mut self) {
        // SAFETY: the live stream `opendir` gave; the call writes the stream alone.
        unsafe { libc::rewinddir(self.dir()) };
    }

    /// Read the next entry in the directory.
    /// This returns an error if `readdir()` errors, or none if there are no more entries; else an
    /// entry. This is slightly more efficient than the Iterator version, as it avoids allocating.
    #[expect(
        clippy::should_implement_trait,
        reason = "the entry is lent from the iterator's own storage, which Iterator::next cannot \
                  return"
    )]
    pub fn next(&mut self) -> Option<Result<&DirEntry, io::Error>> {
        let no_errno = nix::errno::Errno::from_raw(0);
        nix::errno::Errno::set(no_errno);
        // SAFETY: the live stream `opendir` gave, read by this thread alone (`&mut self`).
        let raw_entry = unsafe { libc::readdir(self.dir()) };
        // SAFETY: readdir's entry is null at the end or on an error, else valid until the next
        // readdir or closedir of the stream, which `&mut self` holds off while it is borrowed.
        let raw_entry = unsafe { raw_entry.as_ref() };
        let Some(raw_entry) = raw_entry else {
            // readdir distinguishes between EOF and error via errno.
            return read_failure(nix::errno::Errno::last()).map(Err);
        };

        // raw_entry.d_name is c_char; pretend it's u8.
        const {
            assert!(size_of::<libc::c_char>() == size_of::<u8>());
        }

        // Do not rely on `libc::dirent::d_name.len()` as dirent names may exceed
        // the nominal buffer size; instead use the terminating nul byte.
        // libc issue 2669 (<https://github.com/rust-lang/libc/issues/2669>)
        // fish-shell issue 11221
        // SAFETY: the kernel ends every entry's name with a NUL inside the entry, valid as long as
        // the entry (above).
        let d_name =
            unsafe { std::ffi::CStr::from_ptr(raw_entry.d_name.as_ptr().cast()) }.to_bytes();

        // Skip . and ..,
        // unless we've been told not to.
        if !self.withdot && (d_name == b"." || d_name == b"..") {
            return self.next();
        }

        self.entry.reset();
        self.entry.name = bytes2wcstring(d_name);
        self.entry.inode = raw_entry.d_ino;

        let entry_type = dirent_type_to_entry_type(raw_entry.d_type);

        // Do not store symlinks as we will need to resolve them.
        if entry_type != Some(DirEntryType::Link) {
            self.entry.entry_type.set(entry_type);
        }
        // This entry could be a link if it is a link or unknown.
        self.entry.possible_link = entry_type.map(|t| t == DirEntryType::Link);

        Some(Ok(&self.entry))
    }
}

/// Whether a directory opened by its name in another is opened where that name is a symbolic
/// link.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Links {
    /// The link is followed, as a name written in a pattern is.
    Followed,
    /// The link is refused (`O_NOFOLLOW`): a walk that does not go into linked directories.
    Refused,
}

/// A directory held by its descriptor alone (`O_PATH`), never read through it: what is opened
/// in it later is opened in this directory, whatever its name names by then. A walk that looked
/// at a name and went into the directory it found stays in that directory, even where the name
/// is swapped for a link meanwhile (security review S2's S2-05).
#[derive(Debug)]
pub struct HeldDirectory(OwnedFd);

impl HeldDirectory {
    /// The directory `name` in the directory `parent` is open on, held: the name looked up in
    /// `parent` itself, and, where `links` refuses them, no symbolic link followed at its end.
    ///
    /// # Errors
    ///
    /// What `openat(2)` answered: `ENOTDIR` where `name` is no directory, or a symbolic link
    /// `links` refuses (`O_PATH | O_NOFOLLOW` opens the link itself, which is no directory);
    /// `ENOENT` where the name is gone.
    pub fn beneath(parent: BorrowedFd<'_>, name: &wstr, links: Links) -> Result<Self, io::Error> {
        let mut flags = OFlags::PATH | OFlags::DIRECTORY;
        if links == Links::Refused {
            flags |= OFlags::NOFOLLOW;
        }
        let narrow = wcs2zstring(name);
        Ok(Self(openat(
            parent,
            narrow.as_c_str(),
            flags,
            Mode::empty(),
        )?))
    }

    /// The directory held, read as [`DirIter::new`] reads one, with its "." and ".." entries
    /// where `withdot` says: opened again from the descriptor held, so that it is this directory
    /// whatever its name names now.
    ///
    /// # Errors
    ///
    /// The error of opening it for reading: `EACCES` where it may not be read.
    pub fn read(&self, withdot: bool) -> Result<DirIter, io::Error> {
        let directory = openat(&self.0, c".", READ_DIRECTORY, Mode::empty())?;
        DirIter::of_descriptor(directory, withdot)
    }

    /// The descriptor the directory is held by, to open a name in it.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.0.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::fs::DirBuilderExt as _;
    use std::path::PathBuf;

    use atomos_aosh_widestring::L;
    use atomos_syscall::fs::{CWD, FileType, Mode, mknodat};
    use atomos_syscall_process::{
        Errno,
        replacement::{Existing, Name, moved},
    };

    use super::{
        DirEntryType, DirIter, HeldDirectory, Links, descriptor_of_stream,
        dirent_type_to_entry_type, read_failure, stat_mode_to_entry_type, type_of_failed_stat,
    };
    use crate::prelude::*;

    /// Verifies: REQ-SHELL-492. Technique: exhaustive (each type a directory entry or a `stat`
    /// names, one neither knows, and each failure of a `stat`). Oracle: specification
    /// (POSIX.1-2024 XBD `<sys/stat.h>` and glibc's `<dirent.h>` types; a link for `ELOOP`).
    #[test]
    fn each_type_the_system_names_is_the_entry_s_type() {
        let types = [
            (libc::DT_FIFO, libc::S_IFIFO, Some(DirEntryType::Fifo)),
            (
                libc::DT_CHR,
                libc::S_IFCHR,
                Some(DirEntryType::CharacterDevice),
            ),
            (libc::DT_DIR, libc::S_IFDIR, Some(DirEntryType::Dir)),
            (libc::DT_BLK, libc::S_IFBLK, Some(DirEntryType::BlockDevice)),
            (libc::DT_REG, libc::S_IFREG, Some(DirEntryType::Regular)),
            (libc::DT_LNK, libc::S_IFLNK, Some(DirEntryType::Link)),
            (libc::DT_SOCK, libc::S_IFSOCK, Some(DirEntryType::Sock)),
            (libc::DT_UNKNOWN, 0, None),
        ];
        for (entry_type, mode, expected) in types {
            assert_eq!(
                dirent_type_to_entry_type(entry_type),
                expected,
                "{entry_type}"
            );
            assert_eq!(stat_mode_to_entry_type(mode | 0o644), expected, "{mode:o}");
        }
        assert_eq!(type_of_failed_stat(Errno::LOOP), Some(DirEntryType::Link));
        for unknown in [Errno::ACCESS, Errno::NOENT, Errno::NODEV, Errno::NOTCONN] {
            assert_eq!(
                type_of_failed_stat(unknown),
                None,
                "{}",
                unknown.raw_os_error()
            );
        }
    }

    /// Verifies: REQ-SHELL-492. Technique: partition (a directory opened; a descriptor `dirfd`
    /// answered and none; a read that ended and one that failed). Oracle: specification
    /// (POSIX.1-2024 XSH `dirfd`: the stream's own open descriptor; XSH `readdir`: the end where
    /// `errno` is unchanged, else the error).
    #[test]
    fn a_directory_read_lends_its_own_descriptor_and_tells_its_end_from_a_failure() {
        let directory = DirIter::new(L!("/")).expect("the root is read");
        let descriptor = directory.fd().expect("the stream's descriptor");
        assert!(atomos_syscall::io::fcntl_getfd(descriptor).is_ok());
        assert_eq!(descriptor_of_stream(3, Errno::INVAL), Some(3));
        assert_eq!(descriptor_of_stream(-1, Errno::BADF), None);
        assert!(read_failure(nix::errno::Errno::from_raw(0)).is_none());
        let failed = read_failure(nix::errno::Errno::EIO).expect("a failure");
        assert_eq!(failed.raw_os_error(), Some(libc::EIO));
    }

    /// Verifies: REQ-SHELL-492. Technique: error guessing (a path that names nothing). Oracle:
    /// specification (POSIX.1-2024 XSH `opendir`: an error, no stream).
    #[test]
    fn a_directory_that_does_not_exist_is_refused() {
        // Regression test: DirIter does not crash given a bad path.
        let dir = DirIter::new(L!("/a/bogus/path/which/does/notexist"));
        assert!(dir.is_err());
    }

    /// Verifies: REQ-SHELL-492. Technique: partition (a directory read without its dot
    /// entries). Oracle: specification (`.` and `..` left out).
    #[test]
    fn the_dot_entries_are_left_out_by_default() {
        // DirIter does not return . or .. by default.
        let mut dir = DirIter::new(L!(".")).expect("Should be able to open CWD");
        while let Some(entry) = dir.next() {
            let entry = entry.unwrap();
            assert_ne!(entry.name, ".");
            assert_ne!(entry.name, "..");
        }
    }

    /// Verifies: REQ-SHELL-492. Technique: partition (a directory read with its dot entries).
    /// Oracle: specification (`.` and `..` among the entries).
    #[test]
    fn the_dot_entries_are_given_when_asked_for() {
        // DirIter returns . or .. if you ask nicely.
        let mut dir = DirIter::new_with_dots(L!(".")).expect("Should be able to open CWD");
        let mut seen_dot = false;
        let mut seen_dotdot = false;
        while let Some(entry) = dir.next() {
            let entry = entry.unwrap();
            if entry.name == "." {
                seen_dot = true;
            } else if entry.name == ".." {
                seen_dotdot = true;
            }
        }
        assert!(seen_dot);
        assert!(seen_dotdot);
    }

    /// Verifies: REQ-SHELL-492. Technique: partition (a directory, a regular file, a named pipe,
    /// a link to each of the first two, one that leads nowhere and one that loops). Oracle:
    /// specification (each entry's type, a link's that of what it leads to).
    #[test]
    fn each_kind_of_entry_reads_as_its_type_with_links_followed() {
        const DIRNAME: &str = "dir";
        const REGNAME: &str = "reg";
        const REGLINKNAME: &str = "reglink"; // link to regular file
        const DIRLINKNAME: &str = "dirlink"; // link to directory
        const BADLINKNAME: &str = "badlink"; // link to nowhere
        const SELFLINKNAME: &str = "selflink"; // link to self
        const FIFONAME: &str = "fifo";

        let error = DirIter::new(L!("/definitely/not/a/valid/directory/for/sure"))
            .expect_err("Expected error");
        let error = Errno::from_io_error(&error).expect("Should have an errno value");
        assert!(matches!(error, Errno::NOENT | Errno::ACCESS));

        let temp_dir = crate::tests::prelude::scratch_directory();
        let basepath = WString::from(temp_dir.path().to_str().unwrap());

        let makepath = |s: &str| -> PathBuf { temp_dir.path().join(s) };

        #[rustfmt::skip]
        let names = [
            DIRNAME, REGNAME, REGLINKNAME, DIRLINKNAME,
            BADLINKNAME, SELFLINKNAME, FIFONAME,
        ];

        let is_link_name = |name: &wstr| -> bool {
            name == REGLINKNAME
                || name == DIRLINKNAME
                || name == BADLINKNAME
                || name == SELFLINKNAME
        };

        // Make our different file types
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(makepath(DIRNAME))
            .expect("the directory is made");
        File::create(makepath(REGNAME)).unwrap();
        {
            use std::os::unix::fs::symlink;

            symlink(makepath(REGNAME), makepath(REGLINKNAME)).unwrap();
            symlink(makepath(DIRNAME), makepath(DIRLINKNAME)).unwrap();
            symlink("/this/is/an/invalid/path", makepath(BADLINKNAME)).unwrap();
            symlink(makepath(SELFLINKNAME), makepath(SELFLINKNAME)).unwrap();
        }
        mknodat(
            CWD,
            makepath(FIFONAME),
            FileType::Fifo,
            Mode::from_bits_truncate(0o600),
            0,
        )
        .expect("the named pipe is made");

        let mut iter1 = DirIter::new(&basepath).expect("Should be able to open directory");
        let mut seen = 0;
        while let Some(entry) = iter1.next() {
            let entry = entry.expect("Should not have gotten error");
            seen += 1;
            assert!(entry.name != "." && entry.name != "..");
            assert!(names.iter().any(|&n| entry.name == n));

            let expected = [
                (DIRNAME, Some(DirEntryType::Dir)),
                (DIRLINKNAME, Some(DirEntryType::Dir)),
                (REGNAME, Some(DirEntryType::Regular)),
                (REGLINKNAME, Some(DirEntryType::Regular)),
                (BADLINKNAME, None),
                (SELFLINKNAME, Some(DirEntryType::Link)),
                (FIFONAME, Some(DirEntryType::Fifo)),
            ]
            .into_iter()
            .find(|(name, _)| entry.name == *name)
            .map(|(_, expected)| expected)
            .expect("Unexpected file type");

            // Links should never have a fast type if we are resolving them, since we cannot resolve a
            // symlink from readdir.
            if is_link_name(&entry.name) {
                assert!(entry.fast_type().is_none());
            }
            // If we have a fast type, it should be correct.
            assert!(entry.fast_type().is_none() || entry.fast_type() == expected);
            assert_eq!(
                entry.check_type(),
                expected,
                "Wrong type for {}. Expected {:?}, got {:?}",
                entry.name,
                expected,
                entry.check_type()
            );
        }
        assert_eq!(seen, names.len());
    }

    /// Verifies: REQ-SHELL-492. Technique: state transition (a link's type unknown, then looked
    /// up once and kept). Oracle: specification (the type read without a further look-up where
    /// the directory says it).
    #[test]
    fn a_link_s_type_is_unknown_until_it_is_resolved_once() {
        // is_dir_fast() must not require a stat(): for a symlink it should report None
        // (unknown) until something else (e.g. is_dir()) has resolved and cached the type.
        // This is the property completion code relies on to avoid following symlinks that
        // point at something slow (e.g. a stalled network mount) unless it actually has to.
        let temp_dir = crate::tests::prelude::scratch_directory();
        let basepath = WString::from(temp_dir.path().to_str().unwrap());
        let makepath = |s: &str| -> PathBuf { temp_dir.path().join(s) };

        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(makepath("dir"))
            .expect("the directory is made");
        File::create(makepath("reg")).unwrap();
        {
            use std::os::unix::fs::symlink;
            symlink(makepath("dir"), makepath("dirlink")).unwrap();
            symlink(makepath("reg"), makepath("reglink")).unwrap();
        }

        let mut iter = DirIter::new(&basepath).expect("Should be able to open directory");
        let mut seen = Vec::new();
        while let Some(entry) = iter.next() {
            let entry = entry.expect("Should not have gotten error");
            let name = entry.name.to_string();
            if name == "dir" || name == "reg" {
                assert_eq!(entry.is_dir_fast(), Some(name == "dir"));
            } else {
                // Unknown before we've resolved the symlink...
                assert_eq!(entry.is_dir_fast(), None, "{name}");
                // ...and correctly known, without a further stat(), once we have.
                let expected = name == "dirlink";
                assert_eq!(entry.is_dir(), expected);
                assert_eq!(entry.is_dir_fast(), Some(expected));
            }
            seen.push(name);
        }
        seen.sort();
        assert_eq!(seen, ["dir", "dirlink", "reg", "reglink"]);
    }

    /// The names `held` reads, sorted.
    fn names_read(held: &HeldDirectory) -> Vec<String> {
        let mut reader = held.read(false).expect("the held directory is read");
        let mut names = Vec::new();
        while let Some(entry) = reader.next() {
            names.push(entry.expect("an entry").name().to_string());
        }
        names.sort();
        names
    }

    /// Verifies: REQ-SHELL-503 (S2-05). Technique: state transition (a directory read as a
    /// directory, then swapped for a link before it is opened; a directory held, then moved and
    /// its name given to a link). Oracle: specification (POSIX.1-2024 XSH `openat`:
    /// `O_NOFOLLOW` and `O_DIRECTORY` refuse a link with `ENOTDIR` under Linux's `O_PATH`; a
    /// descriptor names the directory it was opened on, whatever its name names later).
    #[test]
    fn a_directory_swapped_for_a_link_is_not_opened_and_one_held_stays_itself() {
        let root = crate::tests::prelude::scratch_directory();
        let aside = crate::tests::prelude::scratch_directory();
        std::fs::create_dir(root.path().join("d")).unwrap();
        File::create(root.path().join("d/inside")).unwrap();
        std::fs::create_dir(aside.path().join("outside")).unwrap();
        File::create(aside.path().join("outside/secret")).unwrap();
        let swap = || {
            let (from, to) = (root.path().join("d"), aside.path().join("moved"));
            moved(Name::path(&from), Name::path(&to), Existing::Refused).unwrap();
            std::os::unix::fs::symlink(aside.path().join("outside"), root.path().join("d"))
                .unwrap();
        };
        let mut reader = DirIter::new(&WString::from(root.path().to_str().unwrap())).unwrap();
        let entry = reader.next().expect("one entry").expect("read");
        assert_eq!((entry.name(), entry.is_dir()), (L!("d"), true));
        let parent = reader.fd().expect("the directory's descriptor");

        // Held before the swap: the directory itself is read after it.
        let held = HeldDirectory::beneath(parent, L!("d"), Links::Refused).expect("held");
        swap();
        assert_eq!(names_read(&held), ["inside"]);

        // Looked at before the swap, opened after it: refused, where a link is followed.
        let refused = HeldDirectory::beneath(parent, L!("d"), Links::Refused)
            .expect_err("the link is refused");
        assert_eq!(Errno::from_io_error(&refused), Some(Errno::NOTDIR));
        let followed = HeldDirectory::beneath(parent, L!("d"), Links::Followed).expect("followed");
        assert_eq!(names_read(&followed), ["secret"]);
        let gone =
            HeldDirectory::beneath(parent, L!("gone"), Links::Refused).expect_err("no such name");
        assert_eq!(Errno::from_io_error(&gone), Some(Errno::NOENT));
    }

    /// Verifies: REQ-SHELL-492. Technique: error guessing (a regular file's descriptor made a
    /// directory stream). Oracle: specification (POSIX.1-2024 XSH `fdopendir`: `ENOTDIR`).
    #[test]
    fn a_descriptor_of_no_directory_is_no_directory_stream() {
        let file = crate::tests::prelude::ScratchFile::new();
        let descriptor = std::os::fd::OwnedFd::from(
            File::open(file.path()).expect("the file opened for reading"),
        );
        let refused = DirIter::of_descriptor(descriptor, false).expect_err("no directory");
        assert_eq!(Errno::from_io_error(&refused), Some(Errno::NOTDIR));
    }
}
