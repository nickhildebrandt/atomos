// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/fs/abs.rs`, `src/fs/at.rs`, `src/fs/fcntl.rs`,
//! `src/fs/fd.rs`, `src/fs/makedev.rs`, `src/fs/openat2.rs`; `CWD` and the
//! sealed `Directory` are atomos's own.
//!
//! Files by their names and by their descriptors: opened, made, linked,
//! removed, asked about, their permission bits and owner changed, their
//! extended attributes, a directory's entries, their handles
//! ([`FileHandle`]), inotify(7) and fanotify(7); a memory file holding
//! given bytes, sealed against every change, made by one function
//! ([`memfd_sealed`]); a place a unit was handed, judged by the object
//! mounted there ([`handed`]); a directory a user keeps to themself, made
//! so or read, never written again ([`alone`]); and a file opened beneath a
//! directory name by name, following no link, where a unit's filter refuses
//! `openat2(2)` ([`open_beneath`]). A file's content replaced whole, a name
//! moved, two names exchanged and a program's temporary directory are
//! atomos-syscall-process's
//! ([`atomos_syscall_process::replacement`],
//! [`atomos_syscall_process::temporary`]), and so are the locks held on
//! them ([`atomos_syscall_process::locked`]); the calls this module shares
//! with the replacement -- `openat`, `mkdirat`, `linkat`, `unlinkat`,
//! `fstatfs`, `syncfs` -- and `utimensat`, which the CI's driver sets a
//! file's times by, it makes through [`atomos_syscall_process::file`],
//! where each is made once.
//!
//! A `*at` call takes the directory a relative name is looked up in: an
//! open descriptor, or [`CWD`], the working directory. `CWD` is no
//! descriptor and cannot be handed to anything but these calls.

mod alone;
mod beneath;
mod descriptor;
mod directory;
pub mod fanotify;
mod flags;
mod handed;
mod handle;
pub mod inotify;
mod permissions;
mod sealed;
mod status;
mod xattr;

use std::ffi::OsString;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::PathBuf;

use atomos_syscall_process::Errno;
use atomos_syscall_process::file::{self, At};

use crate::path::Argument;
use crate::raw;
use crate::time::Timespec;

pub use alone::{ALONE, Laid, NotAlone, alone};
pub use beneath::open_beneath;
pub use descriptor::{
    Copying, Extent, TerminalFd, copy_file_range, copy_whole, fadvise, fallocate, fcntl_getfl,
    fcntl_setfl, ioctl_blksszget, ioctl_fbioput_con2fbmap, ioctl_ficlone, ioctl_ficlonerange,
    ioctl_fiemap, ioctl_fionread, ioctl_getflags, ioctl_setflags, ioctl_tiocnotty,
    ioctl_vt_activate, ioctl_vt_openqry, memfd_create, seek, syncfs,
};
pub use directory::{Dir, DirEntry, DirPosition};
pub use flags::{
    Access, Advice, AtFlags, FallocateFlags, FileType, InodeFlags, MemfdFlags, Mode, OFlags,
    ResolveFlags, SealFlags, SeekFrom, StatxAttributes, StatxFlags,
};
pub use handed::{Unfit, handed};
pub use handle::FileHandle;
pub use permissions::{fchmodat2, fchownat};
pub use sealed::{SEALS, Unsealed, memfd_sealed};
pub use status::{
    Stat, StatFs, StatVfs, Statx, fstat, fstatfs, fstatvfs, stat, statat, statfs, statvfs, statx,
};
pub use xattr::{
    fgetxattr, flistxattr, fremovexattr, fsetxattr, getxattr, lgetxattr, listxattr, llistxattr,
    lremovexattr, lsetxattr, removexattr, setxattr,
};

/// The working directory, as the directory of a `*at` call (`AT_FDCWD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CurrentDirectory;

/// The working directory, as the directory of a `*at` call.
pub const CWD: CurrentDirectory = CurrentDirectory;

/// The directory a `*at` call looks a relative name up in: a borrowed
/// descriptor, or [`CWD`].
///
/// Sealed: only these are directories, so that the number a call is handed
/// is always an open descriptor or `AT_FDCWD`. A descriptor is taken by
/// reference, never owned: one handed over owned would be closed before the
/// call it names a directory for.
pub trait Directory: private::Sealed {
    /// The number the call is handed, valid while what it was taken from
    /// is.
    #[doc(hidden)]
    fn raw_directory(self) -> RawFd;

    /// The directory as atomos-syscall-process's calls take it, borrowed
    /// for as long as what it was taken from is.
    #[doc(hidden)]
    fn at<'a>(self) -> At<'a>
    where
        Self: 'a;
}

mod private {
    /// What only this crate implements.
    pub trait Sealed {}
}

impl<T: AsFd + ?Sized> private::Sealed for &T {}

impl<T: AsFd + ?Sized> Directory for &T {
    fn raw_directory(self) -> RawFd {
        self.as_fd().as_raw_fd()
    }

    fn at<'a>(self) -> At<'a>
    where
        Self: 'a,
    {
        At::Directory(self.as_fd())
    }
}

impl private::Sealed for BorrowedFd<'_> {}

impl Directory for BorrowedFd<'_> {
    fn raw_directory(self) -> RawFd {
        self.as_raw_fd()
    }

    fn at<'a>(self) -> At<'a>
    where
        Self: 'a,
    {
        At::Directory(self)
    }
}

impl private::Sealed for CurrentDirectory {}

impl Directory for CurrentDirectory {
    fn raw_directory(self) -> RawFd {
        libc::AT_FDCWD
    }

    fn at<'a>(self) -> At<'a>
    where
        Self: 'a,
    {
        At::WorkingDirectory
    }
}

/// A file's last access and last modification, as
/// [`utimensat`] sets them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamps {
    /// The last access.
    pub last_access: Timespec,
    /// The last modification.
    pub last_modification: Timespec,
}

impl Timestamps {
    /// `UTIME_NOW`: the moment of the call, which whoever may write the
    /// file may set -- a moment named, only its owner.
    pub const NOW: Timespec = Timespec {
        tv_sec: 0,
        tv_nsec: libc::UTIME_NOW,
    };
    /// `UTIME_OMIT`: left as it is.
    pub const OMIT: Timespec = Timespec {
        tv_sec: 0,
        tv_nsec: libc::UTIME_OMIT,
    };
}

/// `fcntl(F_ADD_SEALS)`: seals added to a memory file. Defined here, at the
/// path its callers name, rather than beside the other calls through a
/// descriptor: the owner table refuses it by that path (`ci/owners.tsv`), and
/// Clippy resolves no re-export inside the crate that makes it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] where it is sealed against
/// sealing.
pub fn fcntl_add_seals(file: impl AsFd, seals: SealFlags) -> Result<(), Errno> {
    raw::fs::fcntl(file.as_fd(), libc::F_ADD_SEALS, seals.bits().cast_signed()).map(drop)
}

/// `fcntl(F_GET_SEALS)`: the seals a file has -- atomos-syscall-process's
/// call, beside the mapping it judges (SC-20 there), handed on.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a file that takes none.
pub fn fcntl_get_seals(file: impl AsFd) -> Result<SealFlags, Errno> {
    atomos_syscall_process::file::get_seals(file.as_fd()).map(SealFlags::from_bits_retain)
}

/// `open(2)`: a file opened by its name, closed when the process executes a program, whatever `flags` say
/// (`O_CLOEXEC`).
///
/// # Errors
///
/// What the kernel answered.
pub fn open(path: impl Argument, flags: OFlags, mode: Mode) -> Result<OwnedFd, Errno> {
    openat(CWD, path, flags, mode)
}

/// `openat(2)`: a file opened by its name in `directory`, closed when the process executes a program, whatever `flags` say
/// (`O_CLOEXEC`): no caller can ask for a descriptor a program the process
/// starts inherits, which a map of `spawn::pidfd_spawn` hands it alone.
///
/// # Errors
///
/// What the kernel answered.
pub fn openat(
    directory: impl Directory,
    path: impl Argument,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    path.with_c_str(|path| {
        file::openat(
            directory.at(),
            path,
            flags.bits() | libc::O_CLOEXEC.cast_unsigned(),
            mode.bits(),
        )
    })
}

/// `openat2(2)`: [`openat`], walking the path as `resolve` says -- the
/// call `atomos-syscall-process` makes, beneath this crate, where the CI's
/// driver makes it too (decision 0200).
///
/// # Errors
///
/// What the kernel answered.
pub fn openat2(
    directory: impl Directory,
    path: impl Argument,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    let how = file::OpenHow {
        flags: flags.bits(),
        mode: mode.bits(),
        resolve: resolve.bits(),
    };
    path.with_c_str(|path| file::openat2(directory.at(), path, how))
}

/// `mkdirat(2)`: a directory made.
///
/// # Errors
///
/// What the kernel answered.
pub fn mkdirat(directory: impl Directory, path: impl Argument, mode: Mode) -> Result<(), Errno> {
    path.with_c_str(|path| file::mkdirat(directory.at(), path, mode.bits()))
}

/// `mknodat(2)`: a file of `kind` made -- a named pipe, a device.
///
/// # Errors
///
/// What the kernel answered.
pub fn mknodat(
    directory: impl Directory,
    path: impl Argument,
    kind: FileType,
    mode: Mode,
    device: u64,
) -> Result<(), Errno> {
    path.with_c_str(|path| {
        file::mknodat(
            directory.at(),
            path,
            kind.as_raw_mode() | mode.bits(),
            device,
        )
    })
}

/// `symlinkat(2)`: a symbolic link to `target` made at `path`.
///
/// # Errors
///
/// What the kernel answered.
pub fn symlinkat(
    target: impl Argument,
    directory: impl Directory,
    path: impl Argument,
) -> Result<(), Errno> {
    target.with_c_str(|target| {
        path.with_c_str(|path| raw::fs::symlinkat(target, directory.raw_directory(), path))
    })
}

/// `readlinkat(2)`: the target of the symbolic link at `path`, whole and
/// as it was written, never followed.
///
/// The target is read into a buffer one byte longer than `PATH_MAX`, the
/// longest path the kernel takes: a target that fills it may have been cut
/// short, which readlinkat(2) does without a word, and is refused rather
/// than handed on in part.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] where `path` is no symbolic
/// link, [`Errno::NOENT`] where nothing has that name; and
/// [`Errno::NAMETOOLONG`] where the target is longer than `PATH_MAX`.
pub fn readlinkat(directory: impl Directory, path: impl Argument) -> Result<PathBuf, Errno> {
    let directory = directory.raw_directory();
    path.with_c_str(|path| link_target(|target| raw::fs::readlinkat(directory, path, target)))
}

/// `PATH_MAX`, the longest path the kernel takes, with its NUL: a path of
/// as many bytes or more is refused with [`Errno::NAMETOOLONG`].
pub const PATH_MAX: usize = 4096;

/// A link's target as `read` writes it into a buffer of `PATH_MAX` bytes
/// and one more: refused with [`Errno::NAMETOOLONG`] where it fills the
/// buffer, and may have been cut.
fn link_target(read: impl FnOnce(&mut [u8]) -> Result<usize, Errno>) -> Result<PathBuf, Errno> {
    let mut target = vec![0_u8; PATH_MAX + 1];
    let length = read(&mut target)?;
    if length == target.len() {
        return Err(Errno::NAMETOOLONG);
    }
    target.truncate(length);
    Ok(PathBuf::from(OsString::from_vec(target)))
}

/// `linkat(2)`: a second name for a file.
///
/// # Errors
///
/// What the kernel answered.
#[expect(
    clippy::disallowed_methods,
    reason = "the descriptors' linkat over atomos-syscall-process's: a hard link laid as data, the Archive Manager's (§5d rule 52)"
)]
pub fn linkat(
    from_directory: impl Directory,
    from: impl Argument,
    to_directory: impl Directory,
    to: impl Argument,
    flags: AtFlags,
) -> Result<(), Errno> {
    from.with_c_str(|from| {
        to.with_c_str(|to| {
            file::linkat(
                from_directory.at(),
                from,
                to_directory.at(),
                to,
                flags.bits(),
            )
        })
    })
}

/// `unlinkat(2)`: a name removed -- a directory's with
/// [`AtFlags::REMOVEDIR`].
///
/// # Errors
///
/// What the kernel answered.
pub fn unlinkat(
    directory: impl Directory,
    path: impl Argument,
    flags: AtFlags,
) -> Result<(), Errno> {
    path.with_c_str(|path| file::unlinkat(directory.at(), path, flags.bits()))
}

/// `faccessat(2)`: whether this process may do `access` to a name.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ACCESS`] where it may not.
pub fn accessat(
    directory: impl Directory,
    path: impl Argument,
    access: Access,
    flags: AtFlags,
) -> Result<(), Errno> {
    path.with_c_str(|path| {
        raw::fs::faccessat(directory.raw_directory(), path, access.bits(), flags.bits())
    })
}

/// `utimensat(2)`: a file's last access and modification set.
///
/// # Errors
///
/// What the kernel answered.
pub fn utimensat(
    directory: impl Directory,
    path: impl Argument,
    times: &Timestamps,
    flags: AtFlags,
) -> Result<(), Errno> {
    let times =
        [times.last_access, times.last_modification].map(|time| (time.tv_sec, time.tv_nsec));
    path.with_c_str(|path| file::utimensat(directory.at(), path, times, flags.bits()))
}

/// The major number of a device number, as `major(3)` takes it.
#[must_use]
pub const fn major(device: u64) -> u32 {
    libc::major(device)
}

/// The minor number of a device number, as `minor(3)` takes it.
#[must_use]
pub const fn minor(device: u64) -> u32 {
    libc::minor(device)
}

/// The device number of `major` and `minor`, as `makedev(3)` makes it.
#[must_use]
pub const fn device_number(major: u32, minor: u32) -> u64 {
    libc::makedev(major, minor)
}

/// A memory file of `length` bytes, all nought, sealed as PipeWire seals
/// what it shares -- against growing, shrinking and further seals -- for
/// the tests of `mapping`: seals are added by hand only where
/// `ci/owners.tsv` names the file (archreview-r113 R113-8), this one for
/// the seals' own tests.
#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the seals' own tests: sealed by hand as PipeWire's daemon seals what it shares"
)]
pub(crate) fn sealed_as_pipewire_seals(length: u64) -> OwnedFd {
    let memory = memfd_create(c"shared", MemfdFlags::ALLOW_SEALING).expect("a memory file");
    fallocate(&memory, FallocateFlags::empty(), 0, length).expect("its room");
    fcntl_add_seals(
        &memory,
        SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )
    .expect("sealed");
    memory
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::fs::MetadataExt as _;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::file::At;

    use super::{AtFlags, CWD, Directory as _, FileType, Mode, OFlags, ResolveFlags, Timestamps};
    use crate::time::Timespec;

    #[test]
    fn the_working_directory_is_at_fdcwd_and_a_descriptor_is_its_number() {
        assert_eq!(CWD.raw_directory(), libc::AT_FDCWD);
        let directory = tempfile::tempdir().expect("a directory");
        let opened =
            super::open(directory.path(), OFlags::DIRECTORY, Mode::empty()).expect("opened");
        assert_eq!((&opened).raw_directory(), opened.as_raw_fd());
        assert_eq!(opened.as_fd().raw_directory(), opened.as_raw_fd());
        // As atomos-syscall-process's calls take them, the same.
        assert!(matches!(CWD.at(), At::WorkingDirectory));
        for at in [(&opened).at(), opened.as_fd().at()] {
            assert!(
                matches!(at, At::Directory(fd) if fd.as_raw_fd() == opened.as_raw_fd()),
                "{at:?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "linkat's own test: a second name made and a taken one refused"
    )]
    fn a_file_is_made_opened_linked_and_removed_by_its_names() {
        let directory = tempfile::tempdir().expect("a directory");
        // `open` by its whole path: under this lift C-OWNERS-1 reads
        // `super::open` as any `open` of the crate's, `Userfaultfd::open`
        // among them, which ci/owners.tsv grants this file not.
        let folder = crate::fs::open(
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("the directory opened");
        let made = super::openat(
            &folder,
            "made",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )
        .expect("made");
        drop(made);
        let metadata = std::fs::metadata(directory.path().join("made")).expect("there");
        assert_eq!(metadata.mode() & 0o777, 0o600);
        // Made once: a second exclusive make is refused.
        assert_eq!(
            super::openat(
                &folder,
                "made",
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                Mode::RUSR,
            )
            .map(drop),
            Err(Errno::EXIST)
        );
        super::linkat(&folder, "made", &folder, "linked", AtFlags::empty()).expect("linked");
        assert_eq!(
            std::fs::metadata(directory.path().join("linked"))
                .expect("there")
                .nlink(),
            2
        );
        // A second name that is taken is refused.
        assert_eq!(
            super::linkat(&folder, "linked", &folder, "made", AtFlags::empty()),
            Err(Errno::EXIST)
        );
        super::unlinkat(&folder, "linked", AtFlags::empty()).expect("removed");
        assert!(!directory.path().join("linked").exists());
        super::mkdirat(&folder, "inner", Mode::from_raw_mode(0o700)).expect("a directory made");
        assert_eq!(
            super::unlinkat(&folder, "inner", AtFlags::empty()),
            Err(Errno::ISDIR)
        );
        super::unlinkat(&folder, "inner", AtFlags::REMOVEDIR).expect("the directory removed");
        assert_eq!(
            crate::fs::open(
                directory.path().join("nothing"),
                OFlags::RDONLY,
                Mode::empty()
            )
            .map(drop),
            Err(Errno::NOENT)
        );
    }

    #[test]
    fn a_time_left_is_kept_and_now_is_the_moment_of_the_call() {
        // The kernel's own numbers (include/uapi/linux/stat.h).
        assert_eq!(Timestamps::NOW.tv_nsec, (1 << 30) - 1);
        assert_eq!(Timestamps::OMIT.tv_nsec, (1 << 30) - 2);
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        std::fs::write(&path, b"x").expect("written");
        let long_ago = Timespec {
            tv_sec: 1_000_000_000,
            tv_nsec: 0,
        };
        let set = |last_access, last_modification| {
            let times = Timestamps {
                last_access,
                last_modification,
            };
            super::utimensat(CWD, &path, &times, AtFlags::empty())
        };
        set(long_ago, long_ago).expect("set");
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        set(Timestamps::OMIT, Timestamps::NOW).expect("set");
        let status = super::stat(&path).expect("asked");
        assert_eq!(status.st_atime, 1_000_000_000);
        assert!(u64::try_from(status.st_mtime).expect("after 1970") >= before);
    }

    #[test]
    fn a_named_pipe_and_a_symbolic_link_are_made_as_asked() {
        let directory = tempfile::tempdir().expect("a directory");
        let pipe = directory.path().join("pipe");
        super::mknodat(CWD, &pipe, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("made");
        let status = super::stat(&pipe).expect("there");
        assert_eq!(FileType::from_raw_mode(status.st_mode), FileType::Fifo);
        assert_eq!(status.st_mode & 0o777, 0o600);
        let link = directory.path().join("link");
        super::symlinkat("pipe", CWD, &link).expect("linked");
        assert_eq!(
            std::fs::read_link(&link).expect("a link"),
            std::path::Path::new("pipe")
        );
        // A link as the last name is refused where none is followed.
        assert_eq!(
            super::open(
                &link,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty()
            )
            .map(drop),
            Err(Errno::LOOP)
        );
        assert_eq!(super::symlinkat("pipe", CWD, &link), Err(Errno::EXIST));
        assert_eq!(
            super::mknodat(CWD, &pipe, FileType::Fifo, Mode::empty(), 0),
            Err(Errno::EXIST)
        );
        assert_eq!(super::mkdirat(CWD, &pipe, Mode::empty()), Err(Errno::EXIST));
    }

    #[test]
    fn a_link_s_target_is_read_in_the_directory_it_is_named_in() {
        let directory = tempfile::tempdir().expect("a directory");
        let folder = super::open(
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("the directory opened");
        super::symlinkat("../elsewhere/target", &folder, "link").expect("linked");
        assert_eq!(
            super::readlinkat(&folder, "link"),
            Ok(std::path::PathBuf::from("../elsewhere/target"))
        );
        // Read where it is, though the working directory is another.
        assert_eq!(
            super::readlinkat(CWD, directory.path().join("link")),
            Ok(std::path::PathBuf::from("../elsewhere/target"))
        );
        std::fs::write(directory.path().join("file"), b"x").expect("written");
        assert_eq!(super::readlinkat(&folder, "file"), Err(Errno::INVAL));
        assert_eq!(super::readlinkat(&folder, "nothing"), Err(Errno::NOENT));
    }

    /// Technique: partition (a link to a file, a link to a link), ported
    /// from rustix 1.1.7's `tests/fs/readlinkat.rs` `test_readlinkat`.
    /// Oracle: specification -- readlink(2) reads the target of the link
    /// it names and follows none, so a link to a link reads as the name of
    /// the link it points at.
    #[test]
    fn a_link_to_a_link_reads_as_the_link_it_names() {
        let directory = tempfile::tempdir().expect("a directory");
        let folder = super::open(
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("the directory opened");
        std::fs::write(directory.path().join("file"), b"").expect("written");
        super::symlinkat("file", &folder, "link").expect("linked");
        super::symlinkat("link", &folder, "another").expect("linked");
        assert_eq!(
            super::readlinkat(&folder, "link"),
            Ok(std::path::PathBuf::from("file"))
        );
        assert_eq!(
            super::readlinkat(&folder, "another"),
            Ok(std::path::PathBuf::from("link"))
        );
    }

    #[test]
    fn a_target_of_the_longest_path_is_read_whole() {
        // The kernel's limit is the case, `PATH_MAX`; a file system may
        // hold less (XFS a target of 1024 bytes, refusing a longer one as
        // ENAMETOOLONG). tmpfs holds a page, every Linux system has it at
        // /dev/shm, and the check below holds that it is tmpfs.
        let directory = tempfile::tempdir_in("/dev/shm").expect("a directory in memory");
        assert_eq!(
            super::statfs(directory.path()).map(|status| status.f_type),
            Ok(libc::TMPFS_MAGIC),
            "/dev/shm is tmpfs"
        );
        let folder = super::open(
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("the directory opened");
        // The longest target a link takes: `PATH_MAX` with its NUL.
        let longest = "a/".repeat(super::PATH_MAX / 2 - 1) + "a";
        assert_eq!(longest.len(), super::PATH_MAX - 1);
        super::symlinkat(longest.as_str(), &folder, "long").expect("linked");
        assert_eq!(
            super::readlinkat(&folder, "long"),
            Ok(std::path::PathBuf::from(&longest))
        );
        let longer = longest + "a";
        assert_eq!(
            super::symlinkat(longer.as_str(), &folder, "longer"),
            Err(Errno::NAMETOOLONG)
        );
    }

    #[test]
    fn a_target_that_fills_the_buffer_is_refused_as_cut() {
        assert_eq!(usize::try_from(libc::PATH_MAX), Ok(super::PATH_MAX));
        assert_eq!(
            super::link_target(|target| {
                target.fill(b'a');
                Ok(target.len())
            }),
            Err(Errno::NAMETOOLONG)
        );
        assert_eq!(
            super::link_target(|target| Ok(target.len() - 1))
                .map(|target| target.as_os_str().len()),
            Ok(super::PATH_MAX)
        );
        assert_eq!(
            super::link_target(|_| Err(Errno::ACCESS)),
            Err(Errno::ACCESS)
        );
    }

    #[test]
    fn openat2_walks_a_path_as_it_is_told() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(directory.path().join("inner")).expect("made");
        std::os::unix::fs::symlink("/", directory.path().join("out")).expect("linked");
        let root = super::open(
            directory.path(),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("opened");
        super::openat2(
            &root,
            "inner",
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::BENEATH,
        )
        .expect("beneath");
        // A link out of the directory is refused beneath it.
        assert_eq!(
            super::openat2(
                &root,
                "out",
                OFlags::PATH,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
            )
            .map(drop),
            Err(Errno::XDEV)
        );
        assert_eq!(
            super::openat2(
                &root,
                "out",
                OFlags::PATH,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .map(drop),
            Err(Errno::LOOP)
        );
        // Each directory a call takes: a borrowed descriptor, and the
        // working directory, from which an absolute path is walked.
        super::openat2(
            root.as_fd(),
            "inner",
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::BENEATH,
        )
        .expect("beneath a borrowed descriptor");
        super::openat2(
            super::CWD,
            directory.path().join("inner").as_path(),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::empty(),
        )
        .expect("from the working directory");
        // In its root, "/" is the directory itself.
        let inside = super::openat2(
            &root,
            "out",
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::IN_ROOT,
        )
        .expect("the root again");
        assert_eq!(
            super::fstat(&inside).expect("asked").st_ino,
            super::fstat(&root).expect("asked").st_ino
        );
    }

    #[test]
    fn access_is_asked_with_the_effective_ids() {
        let directory = tempfile::tempdir().expect("a directory");
        super::accessat(
            CWD,
            directory.path(),
            super::Access::WRITE_OK,
            AtFlags::EACCESS,
        )
        .expect("its own directory is writable");
        assert_eq!(
            super::accessat(
                CWD,
                directory.path().join("nothing"),
                super::Access::WRITE_OK,
                AtFlags::EACCESS
            ),
            Err(Errno::NOENT)
        );
    }

    #[test]
    fn a_file_s_times_are_set_to_the_nanosecond() {
        // A named pipe: the kernel notes an access in its time only when a
        // read takes bytes out of it, and made by mknodat it is never closed
        // after writing, the event a reader of written files reads on. A
        // regular file's times are moved by such a reader (measurement 0096).
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("pipe");
        super::mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("made");
        let times = Timestamps {
            last_access: Timespec {
                tv_sec: 1_000_000_000,
                tv_nsec: 5,
            },
            last_modification: Timespec {
                tv_sec: 1_234_567_890,
                tv_nsec: 123_456_789,
            },
        };
        super::utimensat(CWD, &path, &times, AtFlags::SYMLINK_NOFOLLOW).expect("set");
        // A reader that opens it and finds nothing leaves both times as set.
        let reader =
            super::open(&path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty()).expect("opened");
        assert_eq!(crate::io::read(&reader, &mut [0; 1]), Ok(0));
        let status = super::stat(&path).expect("asked");
        assert_eq!((status.st_atime, status.st_atime_nsec), (1_000_000_000, 5));
        assert_eq!(
            (status.st_mtime, status.st_mtime_nsec),
            (1_234_567_890, 123_456_789)
        );
        // Not followed, a link's own times are set and its target's kept.
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("linked");
        let later = Timestamps {
            last_access: times.last_access,
            last_modification: Timespec {
                tv_sec: 1_500_000_000,
                tv_nsec: 7,
            },
        };
        super::utimensat(CWD, &link, &later, AtFlags::SYMLINK_NOFOLLOW).expect("set");
        let own = super::statat(CWD, &link, AtFlags::SYMLINK_NOFOLLOW).expect("asked");
        assert_eq!((own.st_mtime, own.st_mtime_nsec), (1_500_000_000, 7));
        let target = super::stat(&path).expect("asked");
        assert_eq!(
            (target.st_mtime, target.st_mtime_nsec),
            (1_234_567_890, 123_456_789)
        );
        assert_eq!(
            super::utimensat(
                CWD,
                directory.path().join("nothing"),
                &times,
                AtFlags::empty()
            ),
            Err(Errno::NOENT)
        );
    }

    #[test]
    fn a_device_number_splits_as_the_c_library_splits_it() {
        let device = libc::makedev(259, 1_048_575);
        assert_eq!(
            (super::major(device), super::minor(device)),
            (259, 1_048_575)
        );
        assert_eq!((super::major(0x0803), super::minor(0x0803)), (8, 3));
    }

    /// Oracle: glibc's `makedev`, written out -- the minor's low byte, the
    /// major's low twelve bits above it, the minor's other bits above those,
    /// the major's other bits on top -- and the C library's own split back.
    #[test]
    fn a_device_number_is_made_as_the_c_library_makes_it() {
        assert_eq!(super::device_number(8, 3), 0x0803);
        assert_eq!(super::device_number(226, 128), (226 << 8) | 128);
        let wide = super::device_number(0x12345, 0xabcde);
        assert_eq!(wide, (0xde) | (0x345 << 8) | (0xabc << 20) | (0x12 << 44));
        assert_eq!((super::major(wide), super::minor(wide)), (0x12345, 0xabcde));
    }

    /// The seals of a memory file, added and asked, beside the two calls.
    #[expect(
        clippy::disallowed_methods,
        reason = "the call itself, held by its own tests: each seal added, refused and said back"
    )]
    mod seals {
        use atomos_syscall_process::Errno;

        use crate::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create};

        #[test]
        fn a_memory_file_is_sealed_and_says_its_seals() {
            let file = memfd_create("atomos-syscall", MemfdFlags::ALLOW_SEALING).expect("made");
            assert_eq!(fcntl_get_seals(&file), Ok(SealFlags::empty()));
            fcntl_add_seals(&file, SealFlags::SHRINK | SealFlags::GROW).expect("sealed");
            assert_eq!(
                fcntl_get_seals(&file),
                Ok(SealFlags::SHRINK | SealFlags::GROW)
            );
            fcntl_add_seals(&file, SealFlags::SEAL).expect("sealed against sealing");
            assert_eq!(fcntl_add_seals(&file, SealFlags::WRITE), Err(Errno::PERM));
            // One made without sealing allowed is born sealed against it.
            let unsealable = memfd_create(c"atomos-syscall", MemfdFlags::empty()).expect("made");
            assert_eq!(fcntl_get_seals(&unsealable), Ok(SealFlags::SEAL));
        }

        /// Technique: partition (each size seal alone), ported from rustix
        /// 1.1.7's `tests/fs/seals.rs` `test_seals`. Oracle: specification --
        /// `memfd_create(2)`: `F_SEAL_GROW` refuses a change that grows the file
        /// and lets it shrink, `F_SEAL_SHRINK` refuses one that shrinks it, each
        /// with `EPERM`, and neither keeps the bytes there from being written.
        #[test]
        fn each_size_seal_refuses_its_own_change_alone() {
            use std::os::unix::fs::FileExt as _;

            let refused =
                |result: std::io::Result<()>| result.map_err(|error| error.raw_os_error());
            let file = memfd_create(c"atomos-syscall", MemfdFlags::ALLOW_SEALING).expect("made");
            let mut written = std::fs::File::from(file);
            std::io::Write::write_all(&mut written, b"Hello!\n").expect("written");
            fcntl_add_seals(&written, SealFlags::GROW).expect("sealed");
            assert_eq!(fcntl_get_seals(&written), Ok(SealFlags::GROW));
            assert_eq!(
                refused(std::io::Write::write_all(&mut written, b"World?\n")),
                Err(Some(libc::EPERM))
            );
            written.set_len(1).expect("shrunk");
            fcntl_add_seals(&written, SealFlags::SHRINK).expect("sealed");
            assert_eq!(
                fcntl_get_seals(&written),
                Ok(SealFlags::GROW | SealFlags::SHRINK)
            );
            assert_eq!(refused(written.set_len(0)), Err(Some(libc::EPERM)));
            written.write_all_at(b"h", 0).expect("written over");
            let mut kept = [0_u8; 2];
            assert_eq!(written.read_at(&mut kept, 0).expect("read"), 1);
            assert_eq!(kept[0], b'h');
        }
    }

    /// The read-only mapping of atomos-syscall-process (`mapping`, SC-20)
    /// asked of memory files that lack a seal, or are sealed after they
    /// grew, which only the call itself makes: moved here from
    /// `tests/mapping.rs`, where every file is `memfd_sealed`'s.
    #[expect(
        clippy::disallowed_methods,
        reason = "files sealed short of a mapping's seals, which memfd_sealed never makes (SC-20)"
    )]
    mod mapped {
        use std::io::Write as _;

        use atomos_syscall_process::Errno;
        use atomos_syscall_process::mapping::{Error, ReadOnly, SEALS};

        use crate::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};

        /// The seals a mapping needs, as this crate's flags.
        fn both() -> SealFlags {
            SealFlags::from_bits_retain(SEALS)
        }

        /// A memory file of the name `name`, holding `bytes`, sealed with `seals`.
        fn sealed(name: &str, bytes: &[u8], seals: SealFlags) -> std::fs::File {
            let file = memfd_create(name, MemfdFlags::ALLOW_SEALING).expect("a memory file");
            let mut file = std::fs::File::from(file);
            file.write_all(bytes).expect("its bytes");
            fcntl_add_seals(&file, seals).expect("its seals");
            file
        }

        /// The lines of this process's `/proc/self/maps` that map the memory file
        /// `name`: its range, its permissions, its offset, its device, its inode,
        /// and `/memfd:<name> (deleted)`.
        fn mapped(name: &str) -> Vec<String> {
            let shown = format!("/memfd:{name} (deleted)");
            std::fs::read_to_string("/proc/self/maps")
                .expect("this process's mappings")
                .lines()
                .filter(|line| line.ends_with(&shown))
                .map(str::to_owned)
                .collect()
        }

        /// A name for a memory file no other test of this process uses.
        fn memory_file(what: &str) -> String {
            format!("atomos-syscall-mapping-{what}")
        }

        /// Verifies: SC-20. Technique: decision-table. Oracle: specification.
        ///
        /// A memory file is mapped only with both seals, `WRITE` and `SHRINK`,
        /// whatever else it carries; each rule of the two conditions, on a real
        /// memory file: neither, one, the other, both -- and `F_SEAL_FUTURE_WRITE`
        /// in `WRITE`'s place, which leaves a writable mapping made before it
        /// writable, is refused as lacking `WRITE`. A refusal names the seals
        /// missing; a file without the write seal and one without the shrink seal
        /// are each refused, and nothing of either is mapped.
        #[test]
        fn a_memory_file_is_mapped_only_sealed_against_writing_and_shrinking() {
            let future_write =
                SealFlags::from_bits_retain(libc::F_SEAL_FUTURE_WRITE.cast_unsigned());
            let rules = [
                (SealFlags::empty(), Err(Error::Unsealed { missing: SEALS })),
                (
                    SealFlags::SHRINK | SealFlags::GROW,
                    Err(Error::Unsealed {
                        missing: SealFlags::WRITE.bits(),
                    }),
                ),
                (
                    SealFlags::WRITE,
                    Err(Error::Unsealed {
                        missing: SealFlags::SHRINK.bits(),
                    }),
                ),
                (
                    future_write | SealFlags::SHRINK,
                    Err(Error::Unsealed {
                        missing: SealFlags::WRITE.bits(),
                    }),
                ),
                (both(), Ok(b"bytes".as_slice())),
                (
                    both() | SealFlags::GROW | SealFlags::SEAL,
                    Ok(b"bytes".as_slice()),
                ),
            ];
            let name = memory_file("seals");
            for (seals, wanted) in rules {
                let file = sealed(&name, b"bytes", seals);
                let mapping = ReadOnly::of_memory_file(&file);
                assert_eq!(
                    mapping.as_deref(),
                    wanted.as_ref().map(|bytes| *bytes),
                    "{seals:?}"
                );
                let lines = mapped(&name);
                assert_eq!(lines.len(), usize::from(wanted.is_ok()), "{lines:?}");
            }
        }

        /// Verifies: SC-20. Technique: partition. Oracle: specification.
        ///
        /// A memory file made without the right to be sealed carries the seal
        /// against sealing alone, as the kernel makes it, and is refused as
        /// lacking both.
        #[test]
        fn a_memory_file_that_cannot_be_sealed_is_refused_as_lacking_both_seals() {
            let file = memfd_create(memory_file("unsealable"), MemfdFlags::empty())
                .expect("a memory file");
            assert_eq!(
                fcntl_add_seals(&file, both()),
                Err(Errno::PERM),
                "the kernel's refusal to seal it"
            );
            assert_eq!(
                ReadOnly::of_memory_file(&file).map(drop),
                Err(Error::Unsealed { missing: SEALS })
            );
        }

        /// Verifies: SC-20, SC-21. Technique: scenario. Oracle: specification.
        ///
        /// A mapping is read on another thread than the one that made it and
        /// dropped there, and a file grown after it was mapped -- its maker left it
        /// free to grow -- leaves the bytes mapped as they were.
        #[test]
        fn a_mapping_is_read_and_dropped_on_another_thread_as_it_was_made() {
            let name = memory_file("threads");
            let mut file = sealed(&name, b"frame", both());
            let mapping = ReadOnly::of_memory_file(&file).expect("mapped");
            file.write_all(b"more").expect_err("sealed against writing");
            file.set_len(4096).expect("grown, as its seals allow");
            let read = std::thread::spawn(move || mapping.to_vec())
                .join()
                .expect("the thread's end");
            assert_eq!(read, b"frame");
            assert_eq!(mapped(&name), Vec::<String>::new());
        }

        /// Verifies: SC-20. Technique: boundary, fault-injection. Oracle: specification.
        ///
        /// A sealed memory file larger than any process's address space -- an
        /// exbibyte, its pages never made -- is refused with the kernel's answer,
        /// `ENOMEM`.
        #[test]
        fn a_file_larger_than_the_address_space_is_refused_with_the_kernel_s_answer() {
            let file = sealed(&memory_file("vast"), b"", SealFlags::empty());
            file.set_len(1 << 60).expect("grown, its pages never made");
            fcntl_add_seals(&file, both()).expect("its seals");
            assert_eq!(
                ReadOnly::of_memory_file(&file).map(drop),
                Err(Error::Unmapped(Errno::NOMEM))
            );
        }
    }
}
