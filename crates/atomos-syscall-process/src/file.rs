// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/fs/openat2.rs`; the calls take the kernel's flags as
//! integers, for the replacement and the CI's driver.
//!
//! The calls a file's replacement makes in a directory: a file opened or
//! made, a directory made, a name linked or taken away, a file system told
//! or synced (decision 0200, its amendment of 2026-12-24); and a file's
//! times set by its name, which the CI's driver's sweep arms a build's
//! fingerprints by without opening them (measurement 0413). The replacement
//! makes them here ([`crate::replacement`]), and so does atomos-syscall's
//! `fs`, which hands them on through its own types: each call is made here,
//! and only here.
//!
//! Each names a directory by an [`At`] -- an open descriptor, borrowed for
//! the call, or the working directory -- and takes the kernel's own flags
//! and mode, as the manual page names them. A file opened beneath a
//! directory through no symbolic link is [`openat2`]'s, which
//! atomos-syscall's `fs::openat2` makes with its typed flag sets, and which
//! the CI's driver makes to read and write each file it mends beneath the
//! repository's root ([`OpenHow::READ_BENEATH`], [`OpenHow::WRITE_BENEATH`],
//! decision 0200). A file to be judged by its descriptor before it is read
//! -- a credential, a key -- is [`openat`]'s with [`READ_UNFOLLOWED`]: no
//! link at the path's end, no wait; and [`regular`] opens it so and holds
//! it to being a regular file: how a vault's, a seal's, a wrap's and a
//! key's file is opened to be read.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};

use crate::{Errno, raw};

/// Where a path that does not start at the root is looked up.
#[derive(Debug, Clone, Copy)]
pub enum At<'a> {
    /// The process's working directory (`AT_FDCWD`).
    WorkingDirectory,
    /// An open directory, borrowed for the call.
    Directory(BorrowedFd<'a>),
}

impl At<'_> {
    /// The number the call is handed: the descriptor, valid while it is
    /// borrowed, or `AT_FDCWD`.
    fn raw(self) -> RawFd {
        match self {
            Self::WorkingDirectory => libc::AT_FDCWD,
            Self::Directory(directory) => directory.as_raw_fd(),
        }
    }
}

/// The flags [`openat`] opens a file there already with to read it once it
/// has been judged by its descriptor -- a credential, a key -- with no look
/// at its name before: for reading alone; never through a symbolic link at
/// the path's end (`O_NOFOLLOW`: the kernel answers `ELOOP`, so a link put
/// there at any time before the open is refused by the open itself); never
/// waiting (`O_NONBLOCK`: a named pipe without a writer opens at once, to be
/// refused by what its descriptor says it is); never the process's
/// controlling terminal (`O_NOCTTY`); and closed when the process executes
/// a program (`O_CLOEXEC`).
pub const READ_UNFOLLOWED: u32 =
    (libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .cast_unsigned();

atomos_error::error! {
    /// What [`regular`] found in the place of a file to be read as a key or a
    /// vault: anything but a regular file, refused before a byte of it is read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Irregular {
        /// A symbolic link at the path's end, never followed.
        #[error("it is a symbolic link, not a regular file")]
        Link,
        /// A directory.
        #[error("it is a directory, not a regular file")]
        Directory,
        /// A named pipe, never waited on.
        #[error("it is a named pipe, not a regular file")]
        NamedPipe,
        /// A socket.
        #[error("it is a socket, not a regular file")]
        Socket,
        /// A device, one a driver serves or one none does.
        #[error("it is a device, not a regular file")]
        Device,
    }
}

impl Irregular {
    /// What `error`, one of [`regular`]'s, says was found, where it says a
    /// thing that is no regular file.
    #[must_use]
    pub fn of(error: &std::io::Error) -> Option<Self> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Self>())
            .copied()
    }
}

/// The regular file at `path`, opened to be read as [`READ_UNFOLLOWED`]
/// opens a file judged by its descriptor -- a vault's, a key's, a seal's --
/// and held to what its descriptor says it is. Through no symbolic link at
/// its name, and without waiting: a named pipe in its place is refused at
/// once, never waited on until somebody writes it, which would hang the
/// program that reads it.
///
/// # Errors
///
/// What the kernel answered -- [`std::io::ErrorKind::NotFound`] where
/// nothing is there --; [`Irregular`], an error of kind
/// [`std::io::ErrorKind::InvalidInput`], where a symbolic link, a
/// directory, a named pipe, a socket or a device is there.
pub fn regular(path: &std::path::Path) -> Result<std::fs::File, std::io::Error> {
    use std::os::unix::ffi::OsStrExt as _;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let file = match openat(At::WorkingDirectory, &name, READ_UNFOLLOWED, 0) {
        Ok(opened) => std::fs::File::from(opened),
        // Answers a kind of entry at the path's end gives, and others too:
        // the entry itself, its link not followed, says which.
        Err(errno @ (Errno::LOOP | Errno::NXIO)) => return Err(refused(errno, entry(path))),
        Err(errno) => return Err(errno.into()),
    };
    held_regular(file)
}

/// `file`, opened without waiting as [`READ_UNFOLLOWED`] opens one, held to
/// what its descriptor says it is: the one judgement of [`regular`] and of
/// a kept place's file read as a key is (`kept::Directory::regular`).
///
/// # Errors
///
/// [`Irregular`], an error of kind [`std::io::ErrorKind::InvalidInput`],
/// where it is a directory, a named pipe or a device; what the kernel
/// answered where its status could not be read.
pub(crate) fn held_regular(file: std::fs::File) -> Result<std::fs::File, std::io::Error> {
    use std::os::unix::fs::FileTypeExt as _;
    let kind = file.metadata()?.file_type();
    if kind.is_file() {
        Ok(file)
    } else if kind.is_dir() {
        Err(irregular(Irregular::Directory))
    } else if kind.is_fifo() {
        Err(irregular(Irregular::NamedPipe))
    } else {
        // A socket and a link are refused by the open: a device is what
        // remains.
        Err(irregular(Irregular::Device))
    }
}

/// [`Irregular`]'s error: of kind [`std::io::ErrorKind::InvalidInput`].
fn irregular(what: Irregular) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, what)
}

/// What the entry at a path's end is, its link not followed, as far as a
/// refused open of it asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// A symbolic link.
    Link,
    /// A socket.
    Socket,
    /// A character or block device.
    Device,
    /// Anything else.
    Other,
}

/// The entry at `path`'s end, its link not followed (`lstat(2)`); none
/// where it cannot be asked -- gone since, or a loop of links above it.
fn entry(path: &std::path::Path) -> Option<Entry> {
    use std::os::unix::fs::FileTypeExt as _;
    let kind = std::fs::symlink_metadata(path).ok()?.file_type();
    Some(if kind.is_symlink() {
        Entry::Link
    } else if kind.is_socket() {
        Entry::Socket
    } else if kind.is_char_device() || kind.is_block_device() {
        Entry::Device
    } else {
        Entry::Other
    })
}

/// What an open refused with `errno` says, the entry at the path's end
/// being `entry`: the entry's kind where the refusal is the one that kind
/// gives -- `ELOOP` at a symbolic link never followed, `ENXIO` at a socket
/// or at a device no driver serves --, and the kernel's answer as it is
/// where it is not: a loop of links in a directory above, say, is no link
/// at the path's end.
fn refused(errno: Errno, entry: Option<Entry>) -> std::io::Error {
    match (errno, entry) {
        (Errno::LOOP, Some(Entry::Link)) => irregular(Irregular::Link),
        (Errno::NXIO, Some(Entry::Socket)) => irregular(Irregular::Socket),
        (Errno::NXIO, Some(Entry::Device)) => irregular(Irregular::Device),
        _ => errno.into(),
    }
}

/// `openat(2)`: the file at `path` opened, or made, as `flags` say, with
/// `mode` less the umask where it is made.
///
/// # Errors
///
/// What the kernel answered.
pub fn openat(directory: At<'_>, path: &CStr, flags: u32, mode: u32) -> Result<OwnedFd, Errno> {
    raw::file::openat(directory.raw(), path, flags, mode)
}

/// `mkdirat(2)`: a directory made, with `mode` less the umask.
///
/// # Errors
///
/// What the kernel answered.
pub fn mkdirat(directory: At<'_>, path: &CStr, mode: u32) -> Result<(), Errno> {
    raw::file::mkdirat(directory.raw(), path, mode)
}

/// `mknodat(2)`: a file made of the kind and with the permission bits
/// `mode` says, the latter less the umask -- a named pipe (`S_IFIFO`), a
/// device of the number `device`.
///
/// # Errors
///
/// What the kernel answered.
pub fn mknodat(directory: At<'_>, path: &CStr, mode: u32, device: u64) -> Result<(), Errno> {
    raw::file::mknodat(directory.raw(), path, mode, device)
}

/// How [`openat2`] opens, the kernel's `struct open_how`: its `O_*` flags,
/// the mode a file it makes is given, and its `RESOLVE_*` flags, each as
/// the C library's bits, in the widths the C library gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenHow {
    /// `O_*`: how the file is opened.
    pub flags: u32,
    /// The permission bits of a file `O_CREAT` makes.
    pub mode: u32,
    /// `RESOLVE_*`: how the path is walked.
    pub resolve: u64,
}

/// How a path is walked beneath a directory alone and through no symbolic
/// link: no name of the path, the file's own included, may be a link or a
/// link of `/proc`, and none may lead above the directory.
const BENEATH: u64 =
    libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

impl OpenHow {
    /// A file there already, for reading, reached beneath the directory
    /// alone and through no symbolic link (`RESOLVE_BENEATH`,
    /// `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`); never a controlling
    /// terminal, and closed when the process executes a program, as every
    /// file [`openat2`] opens.
    pub const READ_BENEATH: Self = Self {
        flags: (libc::O_RDONLY | libc::O_NOCTTY).cast_unsigned(),
        mode: 0,
        resolve: BENEATH,
    };

    /// A file there already, for reading, reached as
    /// [`OpenHow::READ_BENEATH`] reaches it, and opened at once whatever it
    /// is (`O_NONBLOCK`): a FIFO no one writes to is no wait, so that a
    /// reader of a directory other accounts write to -- the CI's claims --
    /// is never held by what they put there.
    pub const READ_BENEATH_AT_ONCE: Self = Self {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK)
            .cast_unsigned(),
        mode: 0,
        resolve: BENEATH,
    };

    /// A file there already, cut to nothing for writing, reached as
    /// [`OpenHow::READ_BENEATH`] reaches it.
    pub const WRITE_BENEATH: Self = Self {
        flags: (libc::O_WRONLY | libc::O_TRUNC | libc::O_NOCTTY).cast_unsigned(),
        mode: 0,
        resolve: BENEATH,
    };

    /// A pipe's or a FIFO's reading end, opened anew by its path -- a
    /// FIFO's name, or `/proc/self/fd/<n>` of a pipe the process holds,
    /// which gives a description of its own -- for reading without
    /// waiting: a read of an empty pipe answers `EAGAIN` (pipe(7)), as GNU
    /// make's jobserver clients read its tokens. Closed when the process
    /// executes a program.
    pub const READ_WITHOUT_WAITING: Self = Self {
        flags: (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
            .cast_unsigned(),
        mode: 0,
        resolve: 0,
    };

    /// A pipe's or a FIFO's writing end, opened anew by its path as
    /// [`OpenHow::READ_WITHOUT_WAITING`] opens the reading one, for writing
    /// without waiting: an open of a FIFO nobody reads answers `ENXIO`
    /// rather than waiting for a reader (fifo(7)), a write to a full pipe
    /// `EAGAIN`, and one to a pipe nobody reads `EPIPE`. Closed when the
    /// process executes a program.
    pub const WRITE_WITHOUT_WAITING: Self = Self {
        flags: (libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
            .cast_unsigned(),
        mode: 0,
        resolve: 0,
    };
}

/// `openat2(2)`: `path` opened in `directory` as `how` says, and closed
/// when the process executes a program (`O_CLOEXEC`), whatever `how` says:
/// no caller can ask for a descriptor a program the process starts
/// inherits.
///
/// # Errors
///
/// What the kernel answered: `ELOOP` for a symbolic link on a path walked
/// with `RESOLVE_NO_SYMLINKS`, `EXDEV` for one that leads above the
/// directory with `RESOLVE_BENEATH`.
pub fn openat2(directory: At<'_>, path: &CStr, how: OpenHow) -> Result<OwnedFd, Errno> {
    raw::file::openat2(
        directory.raw(),
        path,
        &[
            u64::from(how.flags | libc::O_CLOEXEC.cast_unsigned()),
            u64::from(how.mode),
            how.resolve,
        ],
    )
}

/// `AT_SYMLINK_NOFOLLOW`: of a symbolic link, [`utimensat`] sets the
/// link's own times, never its target's.
pub const AT_SYMLINK_NOFOLLOW: u32 = libc::AT_SYMLINK_NOFOLLOW.cast_unsigned();

/// `utimensat(2)`: the last access and the last modification of the file
/// at `path` set, `times` in that order, each the seconds since 1970 and
/// the nanoseconds past them as the kernel's `timespec` holds them
/// (`UTIME_NOW` and `UTIME_OMIT` in the nanoseconds, as the manual page
/// says), with the `AT_*` flags `flags`. The file is named, never opened:
/// a reader the opening of a file tells to read it -- a scanner of files
/// as they are opened or closed -- is given no occasion.
///
/// # Errors
///
/// What the kernel answered.
pub fn utimensat(
    directory: At<'_>,
    path: &CStr,
    times: [(i64, i64); 2],
    flags: u32,
) -> Result<(), Errno> {
    let timespec = |(tv_sec, tv_nsec): (i64, i64)| libc::timespec { tv_sec, tv_nsec };
    raw::file::utimensat(
        directory.raw(),
        path,
        &[timespec(times[0]), timespec(times[1])],
        flags,
    )
}

/// `linkat(2)`: a second name of the file at `from`, as `flags` say.
///
/// # Errors
///
/// What the kernel answered: [`Errno::EXIST`] where `to` is taken.
pub fn linkat(
    from_directory: At<'_>,
    from: &CStr,
    to_directory: At<'_>,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    raw::file::linkat(from_directory.raw(), from, to_directory.raw(), to, flags)
}

/// `unlinkat(2)`: a name taken away, a directory's where `flags` hold
/// `AT_REMOVEDIR`.
///
/// # Errors
///
/// What the kernel answered.
pub fn unlinkat(directory: At<'_>, path: &CStr, flags: u32) -> Result<(), Errno> {
    raw::file::unlinkat(directory.raw(), path, flags)
}

/// `renameat2(2)`: a name moved, as `flags` say -- the replacement's and
/// the move's alone ([`crate::replacement`]).
pub(crate) fn renameat2(
    from_directory: At<'_>,
    from: &CStr,
    to_directory: At<'_>,
    to: &CStr,
    flags: u32,
) -> Result<(), Errno> {
    raw::file::renameat2(from_directory.raw(), from, to_directory.raw(), to, flags)
}

/// `fstatfs(2)`: the file system an open file is on.
///
/// # Errors
///
/// What the kernel answered.
pub fn fstatfs(file: BorrowedFd<'_>) -> Result<libc::statfs, Errno> {
    raw::file::fstatfs(file)
}

/// `fcntl(F_GET_SEALS)`: the seals a memory file carries, `F_SEAL_*`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a file that takes none.
pub fn get_seals(file: BorrowedFd<'_>) -> Result<u32, Errno> {
    raw::file::get_seals(file)
}

/// `syncfs(2)`: everything written to the file system an open file is on
/// -- every file's data and every folder's names -- on its disk: one call
/// for many files, where an `fsync(2)` each would wait for the disk once a
/// file.
///
/// # Errors
///
/// What the kernel answered: [`Errno::IO`] where writing failed.
pub fn syncfs(file: BorrowedFd<'_>) -> Result<(), Errno> {
    raw::file::syncfs(file)
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    use super::{
        AT_SYMLINK_NOFOLLOW, At, OpenHow, READ_UNFOLLOWED, fstatfs, linkat, mkdirat, openat,
        openat2, renameat2, syncfs, unlinkat, utimensat,
    };
    use crate::Errno;

    /// The variable a test of this module started again in a process of its
    /// own is told so by.
    const ALONE: &str = "ATOMOS_SYSCALL_PROCESS_FILE_TEST_ALONE";

    /// The C string of `path`.
    fn c(path: &std::path::Path) -> CString {
        CString::new(path.as_os_str().as_bytes()).expect("no NUL")
    }

    /// Verifies: REQ-FILE-1's calls. Technique: state transition -- a
    /// directory and a file made, a second name linked, moved, taken away,
    /// in an open directory and by the working directory's absolute path.
    /// Oracle: the file system read back by std, and the kernel's refusal
    /// of a name that is taken.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "linkat's own test: a second name made and a taken one refused"
    )]
    fn each_call_reaches_the_name_it_is_handed() {
        let scratch = tempfile::tempdir().expect("a directory");
        let directory = std::fs::File::open(scratch.path()).expect("opened");
        let at = At::Directory(directory.as_fd());
        mkdirat(at, c"inner", 0o700).expect("made");
        assert!(scratch.path().join("inner").is_dir());
        assert_eq!(mkdirat(at, c"inner", 0o700), Err(Errno::EXIST));
        let made = openat(
            At::WorkingDirectory,
            &c(&scratch.path().join("file")),
            (libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC).cast_unsigned(),
            0o600,
        )
        .expect("made");
        drop(made);
        linkat(at, c"file", at, c"second", 0).expect("linked");
        assert_eq!(linkat(at, c"file", at, c"second", 0), Err(Errno::EXIST));
        renameat2(at, c"second", at, c"third", libc::RENAME_NOREPLACE).expect("moved");
        assert_eq!(
            renameat2(at, c"third", at, c"file", libc::RENAME_NOREPLACE),
            Err(Errno::EXIST)
        );
        unlinkat(at, c"third", 0).expect("taken away");
        unlinkat(at, c"inner", libc::AT_REMOVEDIR.cast_unsigned()).expect("taken away");
        let mut names: Vec<_> = std::fs::read_dir(scratch.path())
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["file"]);
        assert_eq!(unlinkat(at, c"third", 0), Err(Errno::NOENT));
        syncfs(directory.as_fd()).expect("synced");
        assert!(fstatfs(directory.as_fd()).expect("told").f_bsize > 0);
    }

    /// Verifies: REQ-VAULT-249, REQ-VAULT-343. Technique: fault-injection --
    /// in the place of a file, each kind of thing the world can put there:
    /// a symbolic link, a directory, a named pipe nobody writes, a socket
    /// and a device; and nothing, and a name with a NUL. Oracle:
    /// specification (`open(2)`, `fifo(7)`): a regular file opens and reads,
    /// each other kind is refused by its name at once -- the pipe without
    /// waiting for a writer --, nothing is the kernel's `NotFound`.
    #[test]
    fn a_regular_file_opens_and_anything_else_in_its_place_is_refused_by_its_kind() {
        use std::os::unix::net::UnixListener;

        use super::Irregular;

        let scratch = atomos_testkit::shallow::directory("regular").expect("a directory");
        let at = |name: &str| scratch.path().join(name);
        std::fs::write(at("file"), b"kept").expect("written");
        let mut read = String::new();
        super::regular(&at("file"))
            .expect("a regular file")
            .read_to_string(&mut read)
            .expect("read");
        assert_eq!(read, "kept");
        std::os::unix::fs::symlink(at("file"), at("link")).expect("linked");
        std::fs::create_dir(at("directory")).expect("made");
        atomos_testkit::told::pipe(&at("pipe"));
        let _socket = UnixListener::bind(at("socket")).expect("bound");
        for (path, kind, said) in [
            (at("link"), Irregular::Link, "a symbolic link"),
            (at("directory"), Irregular::Directory, "a directory"),
            (at("pipe"), Irregular::NamedPipe, "a named pipe"),
            (at("socket"), Irregular::Socket, "a socket"),
            (
                std::path::PathBuf::from("/dev/null"),
                Irregular::Device,
                "a device",
            ),
        ] {
            let refused = super::regular(&path).expect_err("refused");
            assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput, "{said}");
            assert_eq!(
                refused.to_string(),
                format!("it is {said}, not a regular file"),
                "{}",
                path.display()
            );
            assert_eq!(Irregular::of(&refused), Some(kind), "{said}");
        }
        assert_eq!(Irregular::of(&std::io::Error::other("anything else")), None);
        assert_eq!(
            super::regular(&at("absent")).expect_err("nothing").kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            super::regular(std::path::Path::new("a\0name"))
                .expect_err("no name")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    /// Verifies: REQ-VAULT-249, REQ-VAULT-343. Technique: fault-injection --
    /// a loop of symbolic links in a directory above the file, and each
    /// answer of a refused open beside each kind of entry at the path's
    /// end, a device no driver serves among them (which no test's process
    /// may make). Oracle: specification (`open(2)`: `ELOOP` at a link
    /// `O_NOFOLLOW` does not follow and at too many links on the way;
    /// `ENXIO` at a socket and at a device no driver serves): a refusal is
    /// named by the entry's kind only where that kind gives it, and is the
    /// kernel's own answer otherwise -- never a link or a socket that is
    /// none.
    #[test]
    fn a_refused_open_is_named_by_the_entry_at_the_path_s_end_alone() {
        use super::{Entry, Irregular, entry, refused};
        use crate::Errno;

        let scratch = atomos_testkit::shallow::directory("refused").expect("a directory");
        let at = |name: &str| scratch.path().join(name);
        std::os::unix::fs::symlink(at("b"), at("a")).expect("linked");
        std::os::unix::fs::symlink(at("a"), at("b")).expect("linked");
        let looped = super::regular(&at("a").join("vault")).expect_err("a loop above");
        assert_eq!(Irregular::of(&looped), None);
        assert_eq!(
            looped.to_string(),
            "Too many levels of symbolic links (os error 40)"
        );
        std::fs::write(at("file"), b"kept").expect("written");
        let _socket = std::os::unix::net::UnixListener::bind(at("socket")).expect("bound");
        assert_eq!(
            [
                entry(&at("a")),
                entry(&at("socket")),
                entry(std::path::Path::new("/dev/null")),
                entry(&at("file")),
                entry(&at("a").join("vault")),
            ],
            [
                Some(Entry::Link),
                Some(Entry::Socket),
                Some(Entry::Device),
                Some(Entry::Other),
                None
            ]
        );
        let named = |errno: Errno, entry: Option<Entry>| {
            let said = refused(errno, entry);
            (Irregular::of(&said), said.to_string())
        };
        let kernel = |errno: Errno| (None, std::io::Error::from(errno).to_string());
        let irregular = |what: Irregular| (Some(what), what.to_string());
        assert_eq!(
            named(Errno::LOOP, Some(Entry::Link)),
            irregular(Irregular::Link)
        );
        assert_eq!(
            named(Errno::NXIO, Some(Entry::Socket)),
            irregular(Irregular::Socket)
        );
        assert_eq!(
            named(Errno::NXIO, Some(Entry::Device)),
            irregular(Irregular::Device)
        );
        for entry in [
            None,
            Some(Entry::Other),
            Some(Entry::Socket),
            Some(Entry::Device),
        ] {
            assert_eq!(named(Errno::LOOP, entry), kernel(Errno::LOOP), "{entry:?}");
        }
        for entry in [None, Some(Entry::Other), Some(Entry::Link)] {
            assert_eq!(named(Errno::NXIO, entry), kernel(Errno::NXIO), "{entry:?}");
        }
    }

    #[test]
    fn openat2_s_how_is_the_kernel_s_open_how() {
        use std::mem::{offset_of, size_of};

        use linux_raw_sys::general::open_how;
        assert_eq!(size_of::<open_how>(), size_of::<[u64; 3]>());
        assert_eq!(
            [
                offset_of!(open_how, flags),
                offset_of!(open_how, mode),
                offset_of!(open_how, resolve)
            ],
            [0, 8, 16]
        );
    }

    /// The flags [`OpenHow::READ_BENEATH`],
    /// [`OpenHow::READ_BENEATH_AT_ONCE`] and [`OpenHow::WRITE_BENEATH`]
    /// name, as the kernel's headers define them.
    #[test]
    fn reading_and_writing_beneath_is_the_kernel_s_flags_by_name() {
        use linux_raw_sys::general as kernel;
        let beneath = u64::from(
            kernel::RESOLVE_BENEATH | kernel::RESOLVE_NO_SYMLINKS | kernel::RESOLVE_NO_MAGICLINKS,
        );
        assert_eq!(
            OpenHow::READ_BENEATH,
            OpenHow {
                flags: kernel::O_RDONLY | kernel::O_NOCTTY,
                mode: 0,
                resolve: beneath,
            }
        );
        assert_eq!(
            OpenHow::READ_BENEATH_AT_ONCE,
            OpenHow {
                flags: kernel::O_RDONLY | kernel::O_CLOEXEC | kernel::O_NOCTTY | kernel::O_NONBLOCK,
                mode: 0,
                resolve: beneath,
            }
        );
        assert_eq!(
            OpenHow::WRITE_BENEATH,
            OpenHow {
                flags: kernel::O_WRONLY | kernel::O_TRUNC | kernel::O_NOCTTY,
                mode: 0,
                resolve: beneath,
            }
        );
        assert_eq!(
            OpenHow::READ_WITHOUT_WAITING,
            OpenHow {
                flags: kernel::O_RDONLY | kernel::O_NONBLOCK | kernel::O_CLOEXEC | kernel::O_NOCTTY,
                mode: 0,
                resolve: 0,
            }
        );
        assert_eq!(
            OpenHow::WRITE_WITHOUT_WAITING,
            OpenHow {
                flags: kernel::O_WRONLY | kernel::O_NONBLOCK | kernel::O_CLOEXEC | kernel::O_NOCTTY,
                mode: 0,
                resolve: 0,
            }
        );
    }

    /// Technique: state transition of a pipe's ends opened anew -- empty, a
    /// byte written, read, empty again. Oracle: pipe(7) and proc(5) --
    /// `/proc/self/fd/<n>` of a pipe opens a description of its own, which
    /// `O_NONBLOCK` makes answer `EAGAIN` while the pipe is empty.
    ///
    /// Verifies: SC-1, SC-5
    #[test]
    fn a_pipe_s_end_opened_anew_reads_without_waiting() {
        use std::os::fd::AsRawFd as _;
        let (reading, mut writing) = std::io::pipe().expect("a pipe");
        let path = CString::new(format!("/proc/self/fd/{}", reading.as_raw_fd())).expect("no NUL");
        let mut anew = std::fs::File::from(
            openat2(At::WorkingDirectory, &path, OpenHow::READ_WITHOUT_WAITING)
                .expect("opened anew"),
        );
        let mut byte = [0_u8; 1];
        let empty = anew.read(&mut byte).expect_err("an empty pipe");
        assert_eq!(Errno::from_io_error(&empty), Some(Errno::AGAIN));
        writing.write_all(b"+").expect("written");
        assert_eq!(anew.read(&mut byte).expect("read"), 1);
        assert_eq!(&byte, b"+");
        let empty = anew.read(&mut byte).expect_err("empty again");
        assert_eq!(Errno::from_io_error(&empty), Some(Errno::AGAIN));
        let writing_path =
            CString::new(format!("/proc/self/fd/{}", writing.as_raw_fd())).expect("no NUL");
        let mut written = std::fs::File::from(
            openat2(
                At::WorkingDirectory,
                &writing_path,
                OpenHow::WRITE_WITHOUT_WAITING,
            )
            .expect("opened anew"),
        );
        written.write_all(b"-").expect("written");
        assert_eq!(anew.read(&mut byte).expect("read"), 1);
        assert_eq!(&byte, b"-");
    }

    /// Technique: state transition of a pipe's writing end opened anew once
    /// nobody reads. Oracle: pipe(7) and proc(5) -- its writing end opens
    /// at once even where nobody reads (the kernel's `ENXIO` is a named
    /// FIFO's alone), and a write to it then answers `EPIPE` at once rather
    /// than waiting.
    ///
    /// Nobody reads once the last reading end is let go, which a close is
    /// not where another process holds a copy (CONTRIBUTING.md §5d rule
    /// 42): a program another test of this binary starts holds a copy of
    /// every descriptor from its fork until it executes (rule 36). A probe
    /// of 2026-12-31 on a build VM saw the write taken 68 and 104 times in
    /// 20,000 rounds beside a thread starting programs. So the test runs in
    /// a process of its own -- this binary started again for it alone, on
    /// one thread ([`atomos_testkit::address_space::alone`]) -- where no
    /// program is started at all.
    ///
    /// Verifies: SC-1, SC-5
    #[test]
    fn a_pipe_nobody_reads_refuses_a_write_to_its_end_opened_anew_at_once() {
        use std::os::fd::AsRawFd as _;
        if std::env::var_os(ALONE).is_none() {
            let ran = atomos_testkit::address_space::alone(
                "file::tests::a_pipe_nobody_reads_refuses_a_write_to_its_end_opened_anew_at_once",
                ALONE,
                "1",
                atomos_testkit::timeout::Timeout::Start,
            );
            assert!(
                matches!(&ran, Ok(output) if output.status.success()),
                "{ran:?}"
            );
            return;
        }
        let (reading, writing) = std::io::pipe().expect("a pipe");
        let path = CString::new(format!("/proc/self/fd/{}", reading.as_raw_fd())).expect("no NUL");
        let anew = openat2(At::WorkingDirectory, &path, OpenHow::READ_WITHOUT_WAITING)
            .expect("opened anew");
        let writing_path =
            CString::new(format!("/proc/self/fd/{}", writing.as_raw_fd())).expect("no NUL");
        drop((anew, reading));
        let mut unread = std::fs::File::from(
            openat2(
                At::WorkingDirectory,
                &writing_path,
                OpenHow::WRITE_WITHOUT_WAITING,
            )
            .expect("opened anew"),
        );
        let refused = unread.write(b"+").expect_err("nobody reads");
        assert_eq!(Errno::from_io_error(&refused), Some(Errno::PIPE));
    }

    /// The flags [`READ_UNFOLLOWED`] names, as the kernel's headers define
    /// them.
    #[test]
    fn reading_unfollowed_is_the_kernel_s_flags_by_name() {
        use linux_raw_sys::general as kernel;
        assert_eq!(
            READ_UNFOLLOWED,
            kernel::O_RDONLY
                | kernel::O_NOFOLLOW
                | kernel::O_NONBLOCK
                | kernel::O_NOCTTY
                | kernel::O_CLOEXEC
        );
    }

    /// Technique: equivalence partitioning over what stands at the path's
    /// end: a regular file, a link to one, a link through a linked
    /// directory to one. Oracle: open(2) -- `O_NOFOLLOW` refuses a link at
    /// the end with `ELOOP` and follows one above it; the file opened reads
    /// as it was written.
    #[test]
    fn reading_unfollowed_refuses_a_link_at_the_end_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::write(root.join("file"), "read").expect("written");
        std::os::unix::fs::symlink(root.join("file"), root.join("link")).expect("linked");
        std::os::unix::fs::symlink(root, root.join("above")).expect("linked");
        let open = |path: &str| {
            openat(
                At::WorkingDirectory,
                &c(&root.join(path)),
                READ_UNFOLLOWED,
                0,
            )
        };
        let mut read = String::new();
        std::fs::File::from(open("file").expect("opened"))
            .read_to_string(&mut read)
            .expect("read");
        assert_eq!(read, "read");
        assert_eq!(open("link").map(drop), Err(Errno::LOOP));
        assert!(
            open("above/file").is_ok(),
            "a link above the end is followed"
        );
        assert_eq!(open("above/link").map(drop), Err(Errno::LOOP));
    }

    /// Technique: equivalence partitioning over where the file stands to
    /// the directory: beneath it, at a path through a linked directory,
    /// itself a link, above it, not there; and the working directory.
    /// Oracle: openat2(2) -- the file opened for reading and writing, and
    /// every other one refused as the kernel refuses it, nothing written:
    /// a path the kernel read otherwise than written, its NUL missing or
    /// another before it, would open another file or none.
    ///
    /// Verifies: SC-1
    #[test]
    fn a_file_is_opened_beneath_the_directory_through_no_link() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("root");
        std::fs::create_dir_all(root.join("inner")).expect("made");
        std::fs::write(root.join("inner/file"), "read").expect("written");
        std::fs::write(directory.path().join("outside"), "kept").expect("written");
        std::os::unix::fs::symlink(directory.path(), root.join("linked")).expect("linked");
        std::os::unix::fs::symlink("../outside", root.join("file-link")).expect("linked");
        let opened = std::fs::File::open(&root).expect("the root");
        let open = |path: &str, how: OpenHow| {
            openat2(
                At::Directory(opened.as_fd()),
                &CString::new(path).expect("no NUL"),
                how,
            )
        };
        let mut file =
            std::fs::File::from(open("inner/file", OpenHow::READ_BENEATH).expect("beneath"));
        let mut read = String::new();
        file.read_to_string(&mut read).expect("read");
        assert_eq!(read, "read");
        let mut file =
            std::fs::File::from(open("inner/file", OpenHow::WRITE_BENEATH).expect("beneath"));
        file.write_all(b"written").expect("written");
        assert_eq!(
            std::fs::read_to_string(root.join("inner/file")).expect("read"),
            "written"
        );
        for how in [OpenHow::READ_BENEATH, OpenHow::WRITE_BENEATH] {
            for (path, refused) in [
                ("linked/outside", Errno::LOOP),
                ("file-link", Errno::LOOP),
                ("../outside", Errno::XDEV),
                ("inner/none", Errno::NOENT),
            ] {
                assert_eq!(open(path, how).map(drop), Err(refused), "{path}");
            }
        }
        assert_eq!(
            std::fs::read_to_string(directory.path().join("outside")).expect("read"),
            "kept"
        );
        // The working directory where none is named: a path from it.
        let absolute = CString::new(root.join("inner/file").display().to_string()).expect("no NUL");
        let how = OpenHow {
            resolve: 0,
            ..OpenHow::READ_BENEATH
        };
        assert!(openat2(At::WorkingDirectory, &absolute, how).is_ok());
    }

    /// Verifies: SC-1, SC-4. Technique: partition -- a symbolic link's own
    /// times, and its target's, which is not there. Oracle: the link's
    /// status read back by std, to the nanosecond, and the kernel's
    /// refusal of the missing target.
    #[test]
    fn a_file_s_times_are_set_by_its_name() {
        use std::os::unix::fs::MetadataExt as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(directory.path().join("missing"), &link).expect("linked");
        let times = [(1_000_000_000, 5), (1_234_567_890, 123_456_789)];
        utimensat(At::WorkingDirectory, &c(&link), times, AT_SYMLINK_NOFOLLOW).expect("set");
        let status = std::fs::symlink_metadata(&link).expect("there");
        assert_eq!(
            [
                (status.atime(), status.atime_nsec()),
                (status.mtime(), status.mtime_nsec())
            ],
            times
        );
        assert_eq!(
            utimensat(At::WorkingDirectory, &c(&link), times, 0),
            Err(Errno::NOENT)
        );
    }

    /// Technique: partition (flags that ask nothing of `O_CLOEXEC`); oracle:
    /// proc(5)'s `fdinfo` -- the open file's flags, `O_CLOEXEC` among them
    /// -- and the function's contract that every file it opens is closed when
    /// the process executes a program.
    #[test]
    fn a_file_opened_is_closed_on_exec_whatever_it_was_asked() {
        let how = OpenHow {
            flags: libc::O_RDONLY.cast_unsigned(),
            mode: 0,
            resolve: 0,
        };
        let file = openat2(At::WorkingDirectory, c"/dev/null", how).expect("opened");
        let information = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(&file)
        ))
        .expect("its information");
        let flags = information
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok())
            .expect("its flags");
        assert_ne!(flags & libc::O_CLOEXEC.cast_unsigned(), 0, "{flags:o}");
    }
}
