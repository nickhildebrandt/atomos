// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/fs/copy_file_range.rs`, `src/fs/fadvise.rs`,
//! `src/fs/fcntl.rs`, `src/fs/fd.rs`, `src/fs/ioctl.rs`,
//! `src/fs/memfd_create.rs`, `src/io/ioctl.rs`; the clone of a range, the map
//! of extents and the console's requests are atomos's own.
//!
//! What is done to an open file through its descriptor: its status flags,
//! its offset, its blocks, the cache of its pages, a copy and a
//! clone of its contents, and a file in memory.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{Advice, FallocateFlags, InodeFlags, MemfdFlags, OFlags, SeekFrom};
use crate::io::kernel_offset;
use crate::path::Argument;
use crate::raw;

/// `fcntl(F_GETFL)`: the status flags an open file has.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_getfl(file: impl AsFd) -> Result<OFlags, Errno> {
    raw::fs::fcntl(file.as_fd(), libc::F_GETFL, 0)
        .map(|flags| OFlags::from_bits_retain(flags.cast_unsigned()))
}

/// `fcntl(F_SETFL)`: the status flags set. The kernel changes only
/// `O_APPEND`, `O_ASYNC`, `O_DIRECT`, `O_NOATIME` and `O_NONBLOCK`.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_setfl(file: impl AsFd, flags: OFlags) -> Result<(), Errno> {
    raw::fs::fcntl(file.as_fd(), libc::F_SETFL, flags.bits().cast_signed()).map(drop)
}

/// `ioctl(BLKSSZGET)`: a block device's logical block size, the unit I/O
/// past its page cache is aligned to.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a file no block device.
pub fn ioctl_blksszget(device: impl AsFd) -> Result<u32, Errno> {
    raw::fs::ioctl_int(device.as_fd(), raw::fs::IntRequest::BlockSize)
}

/// `ioctl(FIONREAD)`: the bytes waiting to be read from a pipe, a socket
/// or a terminal -- on a socket, whatever holds a copy of the descriptor
/// asks it, what its peer sent that nobody read yet.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a file that keeps no
/// such count, a directory.
pub fn ioctl_fionread(file: impl AsFd) -> Result<u32, Errno> {
    raw::fs::ioctl_int(file.as_fd(), raw::fs::IntRequest::Waiting)
}

/// `ioctl(FS_IOC_GETFLAGS)`: the flags of a file's inode -- whether it
/// is immutable, written only at its end -- every bit the kernel set kept.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a file whose file system
/// keeps no such flags, a pipe.
pub fn ioctl_getflags(file: impl AsFd) -> Result<InodeFlags, Errno> {
    raw::fs::ioctl_int(file.as_fd(), raw::fs::IntRequest::InodeFlags)
        .map(InodeFlags::from_bits_retain)
}

/// `ioctl(FS_IOC_SETFLAGS)`: the flags of a file's inode set to `flags`,
/// read first by [`ioctl_getflags`] so that the bits not meant stay as
/// they were.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] where
/// [`InodeFlags::IMMUTABLE`] or [`InodeFlags::APPEND`] would change without
/// `CAP_LINUX_IMMUTABLE`, or the caller neither owns the file nor holds
/// `CAP_FOWNER`; [`Errno::NOTTY`] for a file system that keeps no such
/// flags.
pub fn ioctl_setflags(file: impl AsFd, flags: InodeFlags) -> Result<(), Errno> {
    raw::fs::ioctl_setflags(file.as_fd(), flags.bits())
}

/// `ioctl(FBIOPUT_CON2FBMAP)`, asked of a framebuffer `device`: the
/// virtual console `console`, numbered from 1, drawn on the framebuffer
/// numbered `framebuffer`. Where the framebuffer console drew no console
/// yet -- every one mapped to a framebuffer that does not exist
/// (`fbcon=map:`) --, it takes every console onto that framebuffer.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a file no framebuffer,
/// [`Errno::INVAL`] for a console or a framebuffer there is not.
pub fn ioctl_fbioput_con2fbmap(
    device: impl AsFd,
    console: u32,
    framebuffer: u32,
) -> Result<(), Errno> {
    raw::fs::ioctl_fbioput_con2fbmap(
        device.as_fd(),
        &raw::fs::ConsoleMap {
            console,
            framebuffer,
        },
    )
}

/// `ioctl(VT_OPENQRY)`: the first virtual console no process has open,
/// asked of a console.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a file no console;
/// [`Errno::INVAL`] where every console is open, which the kernel answers
/// with -1.
pub fn ioctl_vt_openqry(console: impl AsFd) -> Result<u32, Errno> {
    raw::fs::ioctl_int(console.as_fd(), raw::fs::IntRequest::FreeConsole)
}

/// A descriptor of a terminal, borrowed: one the kernel read a terminal's
/// settings of (`tcgetattr(3)`) as it was made. The two requests below
/// are a terminal's alone and take nothing else, so that a call of
/// either names the terminal it asks before the kernel is asked.
#[derive(Debug, Clone, Copy)]
pub struct TerminalFd<'fd>(BorrowedFd<'fd>);

impl<'fd> TerminalFd<'fd> {
    /// `file` as a terminal's descriptor, where the kernel says it is one.
    ///
    /// # Errors
    ///
    /// What the kernel answered the settings' reading: [`Errno::NOTTY`]
    /// for a file no terminal.
    pub fn of(file: BorrowedFd<'fd>) -> Result<Self, Errno> {
        atomos_syscall_process::termios::tcgetattr(file)?;
        Ok(Self(file))
    }
}

impl AsFd for TerminalFd<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0
    }
}

/// The last virtual console's number, the kernel's `MAX_NR_CONSOLES`:
/// they are numbered from 1 to 63.
const MAX_NR_CONSOLES: u32 = 63;

/// `ioctl(VT_ACTIVATE)`: the virtual console `number`, numbered from 1,
/// brought to the front, asked of a console. The kernel grants it to a
/// process whose controlling terminal the console is, or one with
/// `CAP_SYS_TTY_CONFIG`; atomos's consoles are switched by logind alone
/// (decision 0293). The attacker's, for
/// crates/atomos-testkit/tests/console_race.rs alone, which races for a
/// console as a person's process would (`ci/owners.tsv`).
///
/// # Errors
///
/// [`Errno::NXIO`] for a number that is no console, 0 or above 63 (the
/// kernel's `MAX_NR_CONSOLES`), refused before the kernel is asked; what the
/// kernel answered: [`Errno::NOTTY`] for a terminal no console;
/// [`Errno::PERM`] for a caller the console is not the terminal of.
pub fn ioctl_vt_activate(console: TerminalFd<'_>, number: u32) -> Result<(), Errno> {
    if !(1..=MAX_NR_CONSOLES).contains(&number) {
        return Err(Errno::NXIO);
    }
    raw::fs::ioctl_vt_activate(console.0, number.into())
}

/// `ioctl(TIOCNOTTY)`: the caller's controlling terminal given up, asked
/// of that terminal. A session's leader that gives it up sends `SIGHUP`
/// and `SIGCONT` to the terminal's foreground group, which its own group
/// is where it reads the terminal. The attacker's, for
/// crates/atomos-testkit/tests/console_race.rs alone (`ci/owners.tsv`).
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a terminal that is not
/// the caller's controlling terminal.
pub fn ioctl_tiocnotty(terminal: TerminalFd<'_>) -> Result<(), Errno> {
    raw::fs::ioctl_tiocnotty(terminal.0)
}

/// `lseek(2)`: the offset moved, and where it is now.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NXIO`] past the last data or hole.
pub fn seek(file: impl AsFd, from: SeekFrom) -> Result<u64, Errno> {
    let (offset, whence) = match from {
        SeekFrom::Data(offset) => (i64::try_from(offset), libc::SEEK_DATA),
        SeekFrom::Hole(offset) => (i64::try_from(offset), libc::SEEK_HOLE),
        SeekFrom::End(offset) => (Ok(offset), libc::SEEK_END),
    };
    let offset = offset.map_err(|_| Errno::INVAL)?;
    raw::fs::lseek(file.as_fd(), offset, whence)
}

/// `fallocate(2)`: a range of the file's blocks done to as `flags` says.
///
/// # Errors
///
/// What the kernel answered: [`Errno::OPNOTSUPP`] where the file system
/// cannot.
pub fn fallocate(
    file: impl AsFd,
    flags: FallocateFlags,
    offset: u64,
    length: u64,
) -> Result<(), Errno> {
    let offset = i64::try_from(offset).map_err(|_| Errno::INVAL)?;
    let length = i64::try_from(length).map_err(|_| Errno::INVAL)?;
    raw::fs::fallocate(file.as_fd(), flags.bits(), offset, length)
}

/// `posix_fadvise(2)`: the kernel told how a range will be used; `None`
/// as the length is to the end of the file.
///
/// # Errors
///
/// What the kernel answered.
pub fn fadvise(
    file: impl AsFd,
    offset: u64,
    length: Option<u64>,
    advice: Advice,
) -> Result<(), Errno> {
    let offset = i64::try_from(offset).map_err(|_| Errno::INVAL)?;
    let length = i64::try_from(length.unwrap_or(0)).map_err(|_| Errno::INVAL)?;
    raw::fs::fadvise(file.as_fd(), offset, length, advice.raw())
}

/// `copy_file_range(2)`: up to `length` bytes copied from `from` at
/// `from_offset` to `to` at `to_offset`, each offset moved on by what was
/// copied and the descriptors' own offsets left as they were; how many
/// bytes were.
///
/// # Errors
///
/// What the kernel answered: [`Errno::XDEV`] across file systems on an
/// older kernel, [`Errno::INVAL`] or [`Errno::OPNOTSUPP`] where the file
/// systems cannot; [`Errno::INVAL`] for an offset beyond what a file can
/// hold, before the kernel is asked.
pub fn copy_file_range(
    from: impl AsFd,
    from_offset: &mut u64,
    to: impl AsFd,
    to_offset: &mut u64,
    length: usize,
) -> Result<usize, Errno> {
    let mut source = kernel_offset(*from_offset)?;
    let mut target = kernel_offset(*to_offset)?;
    let copied =
        raw::fs::copy_file_range(from.as_fd(), &mut source, to.as_fd(), &mut target, length)?;
    *from_offset = source.unsigned_abs();
    *to_offset = target.unsigned_abs();
    Ok(copied)
}

/// The most bytes [`copy_whole`] reads and writes at once where the kernel
/// cannot copy: its buffer, whatever chunk it is given.
const BUFFER: usize = 8 << 20;

/// What stopped [`copy_whole`].
#[derive(Debug, thiserror::Error)]
pub enum Copying {
    /// The kernel refused a copy: of the first chunk, for a reason other
    /// than that it cannot copy between the two; of any later one.
    #[error("the kernel could not copy it")]
    Copy(#[source] Errno),
    /// The source could not be read, where the kernel cannot copy it.
    #[error("it could not be read")]
    Read(#[source] std::io::Error),
    /// The target could not be written, where the kernel cannot copy.
    #[error("it could not be written")]
    Write(#[source] std::io::Error),
    /// `copied` said to stop, after `bytes` were copied.
    #[error("it was stopped after {bytes} bytes")]
    Stopped {
        /// How many bytes were copied when it stopped.
        bytes: u64,
    },
}

/// `from` copied whole into `to` from `at` on, the one loop over
/// [`copy_file_range`]: calls of at most `chunk` bytes, from `from`'s
/// start, until the kernel copies nothing, `copied` told each chunk's
/// bytes after it and the copy stopped where it says `false`; how many
/// bytes were. Where the kernel cannot copy between the two
/// ([`Errno::XDEV`], [`Errno::INVAL`], [`Errno::OPNOTSUPP`] before
/// anything is copied: across file systems of two kinds -- a file of
/// `/proc` or `/sys` among them, whose size says 0 though it is read
/// whole --, from a pipe, on a file system with no copy of its own),
/// `from` is read from its own offset -- its start, as it was opened --
/// and written at `to`'s place, in chunks of at most `chunk` bytes and
/// 8 MiB, its buffer. A `chunk` of 0 copies nothing.
///
/// # Errors
///
/// [`Copying`]: what the kernel answered, what reading or writing said
/// where it cannot copy, or that `copied` stopped it.
pub fn copy_whole(
    from: &std::fs::File,
    (to, at): (&std::fs::File, u64),
    chunk: usize,
    mut copied: impl FnMut(usize) -> bool,
) -> Result<u64, Copying> {
    let (mut read_at, mut written_at) = (0, at);
    loop {
        let bytes = written_at - at;
        match copy_file_range(from, &mut read_at, to, &mut written_at, chunk) {
            Ok(0) => return Ok(bytes),
            Ok(moved) if copied(moved) => {}
            Ok(_) => {
                return Err(Copying::Stopped {
                    bytes: written_at - at,
                });
            }
            Err(Errno::XDEV | Errno::INVAL | Errno::OPNOTSUPP) if bytes == 0 => {
                return copy_by_reading(from, (to, at), chunk, copied);
            }
            Err(error) => return Err(Copying::Copy(error)),
        }
    }
}

/// [`copy_whole`] where the kernel cannot copy: `from` read from its own
/// offset and written at `to`'s place.
fn copy_by_reading(
    mut from: &std::fs::File,
    (to, at): (&std::fs::File, u64),
    chunk: usize,
    mut copied: impl FnMut(usize) -> bool,
) -> Result<u64, Copying> {
    use std::io::Read as _;
    use std::os::unix::fs::FileExt as _;
    let mut buffer = vec![0_u8; chunk.min(BUFFER)];
    let mut bytes = 0_u64;
    loop {
        let read = from.read(&mut buffer).map_err(Copying::Read)?;
        if read == 0 {
            return Ok(bytes);
        }
        to.write_all_at(&buffer[..read], at + bytes)
            .map_err(Copying::Write)?;
        bytes += read as u64;
        if !copied(read) {
            return Err(Copying::Stopped { bytes });
        }
    }
}

/// `ioctl(FICLONE)`: `to`'s contents made `from`'s, sharing its blocks.
///
/// # Errors
///
/// What the kernel answered: [`Errno::OPNOTSUPP`] or [`Errno::XDEV`]
/// where the file systems cannot.
pub fn ioctl_ficlone(to: impl AsFd, from: impl AsFd) -> Result<(), Errno> {
    raw::fs::ioctl_ficlone(to.as_fd(), from.as_fd())
}

/// `ioctl(FICLONERANGE)`: the `length` bytes of `to` from `to_offset` made
/// those of `from` from `from_offset`, sharing their blocks -- no byte
/// copied, and none of the disk taken twice. Each offset, and the length
/// unless it reaches `from`'s end, a multiple of the file system's block.
///
/// # Errors
///
/// What the kernel answered: [`Errno::OPNOTSUPP`] or [`Errno::XDEV`] where
/// the file systems cannot, [`Errno::INVAL`] for a range not on its
/// blocks.
pub fn ioctl_ficlonerange(
    (to, to_offset): (impl AsFd, u64),
    (from, from_offset): (impl AsFd, u64),
    length: u64,
) -> Result<(), Errno> {
    raw::fs::ioctl_ficlonerange(to.as_fd(), to_offset, from.as_fd(), from_offset, length)
}

/// One extent of a file: a run of its bytes that lie together on its disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Where in the file it begins, in bytes.
    pub logical: u64,
    /// How long it is, in bytes.
    pub length: u64,
    /// Whether its blocks are shared with another file's
    /// (`FIEMAP_EXTENT_SHARED`): a reflink's, a snapshot's.
    pub shared: bool,
}

/// `FIEMAP_FLAG_SYNC`: what was written made to reach the disk first, so
/// that every extent is placed.
const FIEMAP_FLAG_SYNC: u32 = 0x1;
/// `FIEMAP_EXTENT_LAST`: the file's last extent.
const FIEMAP_EXTENT_LAST: u32 = 0x1;
/// `FIEMAP_EXTENT_SHARED`.
const FIEMAP_EXTENT_SHARED: u32 = 0x2000;

/// `ioctl(FS_IOC_FIEMAP)`: the extents of `file` among the `length` bytes
/// from `start`, in order -- a hole is none -- what was written made to
/// reach the disk first.
///
/// # Errors
///
/// What the kernel answered: [`Errno::OPNOTSUPP`] where the file system
/// maps no extents (tmpfs), [`Errno::NOTTY`] for no regular file.
pub fn ioctl_fiemap(file: impl AsFd, start: u64, length: u64) -> Result<Vec<Extent>, Errno> {
    let end = start.saturating_add(length);
    let mut extents = Vec::new();
    let mut from = start;
    while from < end {
        let map = raw::fs::ioctl_fiemap(file.as_fd(), from, end - from, FIEMAP_FLAG_SYNC)?;
        let mapped = &map.extents[..map.extents.len().min(map.mapped as usize)];
        let Some(last) = mapped.last() else {
            break;
        };
        extents.extend(mapped.iter().map(|extent| Extent {
            logical: extent.logical,
            length: extent.length,
            shared: extent.flags & FIEMAP_EXTENT_SHARED != 0,
        }));
        if last.flags & FIEMAP_EXTENT_LAST != 0 {
            break;
        }
        from = last.logical.saturating_add(last.length);
    }
    Ok(extents)
}

/// `syncfs(2)`: everything written to the file system an open file is on
/// -- every file's data and every folder's names -- on its disk: one call
/// for many files, where an `fsync(2)` each would wait for the disk once a
/// file.
///
/// # Errors
///
/// What the kernel answered: [`Errno::IO`] where writing failed.
pub fn syncfs(file: impl AsFd) -> Result<(), Errno> {
    atomos_syscall_process::file::syncfs(file.as_fd())
}

/// `memfd_create(2)`: a file in memory, named for what `/proc` shows,
/// closed when the process executes a program, whatever `flags` say (`MFD_CLOEXEC`).
///
/// # Errors
///
/// What the kernel answered.
pub fn memfd_create(name: impl Argument, flags: MemfdFlags) -> Result<OwnedFd, Errno> {
    name.with_c_str(|name| raw::fs::memfd_create(name, flags.bits() | libc::MFD_CLOEXEC))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::fd::AsFd as _;

    use atomos_syscall_process::Errno;

    use super::super::{
        Advice, CWD, FallocateFlags, InodeFlags, MemfdFlags, Mode, OFlags, SeekFrom,
    };

    fn temporary() -> (tempfile::TempDir, std::fs::File) {
        let directory = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::from(
            super::super::openat(
                CWD,
                directory.path().join("file"),
                OFlags::RDWR | OFlags::CREATE,
                Mode::RUSR | Mode::WUSR,
            )
            .expect("made"),
        );
        (directory, file)
    }

    /// Partition: the flags of a file read and written back as they are
    /// (the owner's own change, which needs no capability). Oracle:
    /// `ioctl_iflags(2)`: a file made by `open` carries no immutable flag.
    #[test]
    fn a_file_s_inode_flags_are_read_and_written_back_as_they_are() {
        let (_directory, file) = temporary();
        let flags = super::ioctl_getflags(&file).expect("its flags");
        assert!(!flags.contains(InodeFlags::IMMUTABLE));
        super::ioctl_setflags(&file, flags).expect("written back");
        assert_eq!(super::ioctl_getflags(&file), Ok(flags));
    }

    /// Partition: the immutable flag asked for by a holder of no
    /// `CAP_LINUX_IMMUTABLE`, as every test runs. Oracle: `ioctl_iflags(2)`,
    /// "`EPERM` ... without the `CAP_LINUX_IMMUTABLE` capability".
    #[test]
    fn a_file_is_made_immutable_only_by_a_holder_of_the_capability() {
        let (_directory, file) = temporary();
        let flags = super::ioctl_getflags(&file).expect("its flags");
        let asked = super::ioctl_setflags(&file, flags | InodeFlags::IMMUTABLE);
        if asked.is_ok() {
            // Run with the capability after all: the flag taken away again,
            // so that the directory can go, and the test fails below.
            super::ioctl_setflags(&file, flags).expect("taken away again");
        }
        assert_eq!(asked, Err(Errno::PERM));
    }

    /// Partition: a file of no file system's, a pipe. Oracle:
    /// `ioctl_iflags(2)` -- the flags are a file system's.
    #[test]
    fn a_pipe_has_no_inode_flags() {
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(super::ioctl_getflags(&reader), Err(Errno::NOTTY));
    }

    #[test]
    fn a_file_system_is_synced_through_any_open_file_on_it() {
        let (directory, file) = temporary();
        super::syncfs(&file).expect("synced through the file");
        let folder = std::fs::File::open(directory.path()).expect("the folder");
        super::syncfs(&folder).expect("synced through its folder");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        // A pipe is on the kernel's own file system of pipes, which has
        // nothing to write.
        super::syncfs(&reader).expect("synced through a pipe");
    }

    #[test]
    fn only_a_block_device_says_its_block_size() {
        let (_directory, file) = temporary();
        assert_eq!(super::ioctl_blksszget(&file), Err(Errno::NOTTY));
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(super::ioctl_blksszget(&reader), Err(Errno::NOTTY));
    }

    #[test]
    fn only_a_console_says_which_console_is_free() {
        let (_directory, file) = temporary();
        assert_eq!(super::ioctl_vt_openqry(&file), Err(Errno::NOTTY));
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(super::ioctl_vt_openqry(&reader), Err(Errno::NOTTY));
    }

    #[test]
    fn only_a_console_is_asked_to_switch_the_consoles() {
        // Technique: partition -- a file, a pipe and a pseudo-terminal,
        // none a virtual console. Oracle: specification, a file and a pipe
        // are no terminal, so no terminal's descriptor is made of them,
        // and `vt_ioctl` is a console's alone: a terminal of another kind
        // answers ENOTTY. The switch a console grants or refuses is the
        // QEMU test's, on a machine's console (atomos-testkit's
        // `console_race`).
        let (_directory, file) = temporary();
        assert_eq!(
            super::TerminalFd::of(file.as_fd()).map(drop),
            Err(Errno::NOTTY)
        );
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(
            super::TerminalFd::of(reader.as_fd()).map(drop),
            Err(Errno::NOTTY)
        );
        let terminal = crate::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = super::super::open(
            terminal.path(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .expect("its terminal side");
        let side = super::TerminalFd::of(side.as_fd()).expect("a terminal");
        assert_eq!(super::ioctl_vt_activate(side, 1), Err(Errno::NOTTY));
    }

    #[test]
    fn a_number_that_is_no_console_is_refused_before_the_kernel_is_asked() {
        // Technique: boundary values -- 0, 1, 63 and 64 of MAX_NR_CONSOLES's
        // range, asked of a pseudo-terminal. Oracle: specification, a number
        // outside 1..=63 is no console and is refused with ENXIO unasked,
        // while one inside it reaches the kernel, which answers a terminal no
        // console with ENOTTY (the coordinator's ruling D-20261227-1526-33).
        let terminal = crate::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = super::super::open(
            terminal.path(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .expect("its terminal side");
        let side = super::TerminalFd::of(side.as_fd()).expect("a terminal");
        assert_eq!(super::ioctl_vt_activate(side, 0), Err(Errno::NXIO));
        assert_eq!(
            super::ioctl_vt_activate(side, super::MAX_NR_CONSOLES + 1),
            Err(Errno::NXIO)
        );
        assert_eq!(super::ioctl_vt_activate(side, u32::MAX), Err(Errno::NXIO));
        assert_eq!(super::ioctl_vt_activate(side, 1), Err(Errno::NOTTY));
        assert_eq!(
            super::ioctl_vt_activate(side, super::MAX_NR_CONSOLES),
            Err(Errno::NOTTY)
        );
    }

    #[test]
    fn a_terminal_not_the_callers_own_is_not_given_up() {
        // Technique: partition -- a pseudo-terminal opened without
        // becoming the caller's. Oracle: specification, `TIOCNOTTY` gives
        // up the caller's controlling terminal alone and answers ENOTTY of
        // any other, which sends no signal.
        let terminal = crate::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = super::super::open(
            terminal.path(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .expect("its terminal side");
        let side = super::TerminalFd::of(side.as_fd()).expect("a terminal");
        assert_eq!(super::ioctl_tiocnotty(side), Err(Errno::NOTTY));
    }

    #[test]
    fn an_int_a_request_writes_is_what_the_kernel_wrote() {
        // A block device's size is read as every `int` request's answer is:
        // a pipe's bytes waiting, which any process may ask, are read so.
        use std::os::fd::AsFd as _;

        use crate::raw::fs::{IntRequest, ioctl_int};
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        assert_eq!(ioctl_int(reader.as_fd(), IntRequest::Waiting), Ok(0));
        writer.write_all(b"seven b").expect("written");
        assert_eq!(ioctl_int(reader.as_fd(), IntRequest::Waiting), Ok(7));
    }

    #[test]
    fn what_a_socket_s_peer_sent_waits_until_it_is_read() {
        let (mut reading, mut peer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        assert_eq!(super::ioctl_fionread(&reading), Ok(0));
        peer.write_all(b"seven b").expect("sent");
        assert_eq!(super::ioctl_fionread(&reading), Ok(7));
        let mut read = [0; 7];
        reading.read_exact(&mut read).expect("read");
        assert_eq!(super::ioctl_fionread(&reading), Ok(0));
        let directory = tempfile::tempdir().expect("a directory");
        let directory = std::fs::File::open(directory.path()).expect("opened");
        assert_eq!(super::ioctl_fionread(&directory), Err(Errno::NOTTY));
    }

    #[test]
    fn a_file_s_status_flags_are_read_and_set() {
        let (_directory, file) = temporary();
        let flags = super::fcntl_getfl(&file).expect("read");
        assert!(
            flags.contains(OFlags::RDWR) && !flags.contains(OFlags::NONBLOCK),
            "{flags:?}"
        );
        super::fcntl_setfl(&file, flags | OFlags::NONBLOCK).expect("set");
        assert!(
            super::fcntl_getfl(&file)
                .expect("read")
                .contains(OFlags::NONBLOCK)
        );
    }

    #[test]
    fn a_memory_file_named_with_a_nul_is_refused_before_the_kernel_is_asked() {
        assert_eq!(
            super::memfd_create("a\0b", MemfdFlags::empty()).map(drop),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_seek_finds_the_data_and_the_holes_of_a_sparse_file() {
        let (_directory, mut file) = temporary();
        let block = 1 << 20;
        file.seek(std::io::SeekFrom::Start(block)).expect("moved");
        file.write_all(b"data").expect("written");
        file.set_len(block * 3).expect("grown");
        let data = super::seek(&file, SeekFrom::Data(0)).expect("data");
        assert!(data <= block, "{data}");
        let hole = super::seek(&file, SeekFrom::Hole(data)).expect("a hole");
        assert!(hole > block && hole <= block * 3, "{hole}");
        assert_eq!(
            super::seek(&file, SeekFrom::Data(block * 3)),
            Err(Errno::NXIO)
        );
        assert_eq!(
            super::seek(&file, SeekFrom::Hole(u64::MAX)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_seek_to_the_end_is_the_file_s_length_and_never_before_its_start() {
        let (_directory, file) = temporary();
        file.set_len(4096).expect("grown");
        assert_eq!(super::seek(&file, SeekFrom::End(0)), Ok(4096));
        assert_eq!(super::seek(&file, SeekFrom::End(-96)), Ok(4000));
        // Before the file's start is refused, as lseek(2) says.
        assert_eq!(super::seek(&file, SeekFrom::End(-4097)), Err(Errno::INVAL));
    }

    /// A file in memory, on the kernel's tmpfs whatever the test's
    /// directory is on: what it can and cannot do is the same everywhere.
    fn in_memory(name: &str) -> std::fs::File {
        std::fs::File::from(super::memfd_create(name, MemfdFlags::empty()).expect("made"))
    }

    #[test]
    fn space_is_allocated_with_or_without_the_size_changing() {
        let file = in_memory("allocated");
        super::fallocate(&file, FallocateFlags::KEEP_SIZE, 0, 4096).expect("allocated");
        assert_eq!(file.metadata().expect("its status").len(), 0);
        super::fallocate(&file, FallocateFlags::empty(), 0, 8192).expect("allocated");
        assert_eq!(file.metadata().expect("its status").len(), 8192);
        // tmpfs zeroes no range in place: the kernel says so, and nothing
        // changes.
        assert_eq!(
            super::fallocate(
                &file,
                FallocateFlags::ZERO_RANGE | FallocateFlags::KEEP_SIZE,
                0,
                4096
            ),
            Err(Errno::OPNOTSUPP)
        );
    }

    #[test]
    fn the_kernel_is_told_a_range_s_pages_are_not_needed() {
        let (_directory, file) = temporary();
        super::fadvise(&file, 0, None, Advice::DontNeed).expect("told");
        super::fadvise(&file, 0, Some(4096), Advice::DontNeed).expect("told");
        assert_eq!(
            super::fadvise(&file, u64::MAX, None, Advice::DontNeed),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::fadvise(&file, 0, Some(u64::MAX), Advice::DontNeed),
            Err(Errno::INVAL)
        );
        // A pipe has no pages to advise on.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(
            super::fadvise(&reader, 0, None, Advice::DontNeed).map_err(Errno::raw_os_error),
            Err(libc::ESPIPE)
        );
    }

    #[test]
    fn a_copy_moves_the_bytes_and_both_offsets() {
        let (_from_directory, mut from) = temporary();
        let (_to_directory, mut to) = temporary();
        from.write_all(b"copied bytes").expect("written");
        let (mut source, mut target) = (7, 2);
        assert_eq!(
            super::copy_file_range(&from, &mut source, &to, &mut target, 64),
            Ok(5)
        );
        assert_eq!((source, target), (12, 7));
        assert_eq!(
            super::copy_file_range(&from, &mut source, &to, &mut target, 64),
            Ok(0)
        );
        assert_eq!(from.stream_position().expect("where it stands"), 12);
        assert_eq!(to.stream_position().expect("where it stands"), 0);
        let mut read = Vec::new();
        to.read_to_end(&mut read).expect("read");
        assert_eq!(read, b"\0\0bytes");
        let mut beyond = u64::MAX;
        assert_eq!(
            super::copy_file_range(&from, &mut beyond, &to, &mut target, 1),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::copy_file_range(&from, &mut source, &to, &mut beyond, 1),
            Err(Errno::INVAL)
        );
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert!(super::copy_file_range(&reader, &mut source, &to, &mut target, 1).is_err());
    }

    #[test]
    fn a_whole_file_is_copied_chunk_by_chunk_to_where_it_is_placed() {
        let (_from_directory, mut from) = temporary();
        let (_to_directory, mut to) = temporary();
        from.write_all(b"ten bytes!").expect("written");
        let mut chunks = Vec::new();
        let copied = super::copy_whole(&from, (&to, 2), 4, |bytes| {
            chunks.push(bytes);
            true
        });
        assert_eq!(copied.ok(), Some(10));
        // More than one call's chunk: three calls, the last one short.
        assert_eq!(chunks, [4, 4, 2]);
        let mut read = Vec::new();
        to.read_to_end(&mut read).expect("read");
        assert_eq!(read, b"\0\0ten bytes!");
        // An empty file: nothing copied, nothing told.
        let (_empty_directory, empty) = temporary();
        let (_into_directory, into) = temporary();
        let mut told = 0;
        let copied = super::copy_whole(&empty, (&into, 0), 4, |_| {
            told += 1;
            true
        });
        assert_eq!((copied.ok(), told), (Some(0), 0));
        assert_eq!(into.metadata().expect("its status").len(), 0);
        // Told to stop after the first chunk, it stops there.
        let (_stopped_directory, stopped) = temporary();
        let copied = super::copy_whole(&from, (&stopped, 0), 4, |_| false);
        assert!(
            matches!(copied, Err(super::Copying::Stopped { bytes: 4 })),
            "{copied:?}"
        );
        assert_eq!(stopped.metadata().expect("its status").len(), 4);
    }

    #[test]
    fn a_file_whose_size_says_nothing_is_copied_whole_by_reading() {
        // The kernel's own text, a file whose size says 0 though it reads
        // whole: copy_file_range(2) refuses it across file systems.
        let from = std::fs::File::open("/proc/version").expect("/proc/version");
        assert_eq!(from.metadata().expect("its status").len(), 0);
        let text = std::fs::read("/proc/version").expect("/proc/version");
        assert_ne!(text.len(), 0);
        let (_to_directory, mut to) = temporary();
        let mut told = 0;
        let copied = super::copy_whole(&from, (&to, 0), 1 << 20, |bytes| {
            told += bytes;
            true
        });
        assert_eq!(copied.ok(), Some(text.len() as u64));
        assert_eq!(told, text.len());
        let mut read = Vec::new();
        to.read_to_end(&mut read).expect("read");
        assert_eq!(read, text);
    }

    #[test]
    fn a_whole_copy_says_what_the_kernel_answered() {
        let (_from_directory, mut from) = temporary();
        from.write_all(b"bytes").expect("written");
        let (directory, _) = temporary();
        let read_only = std::fs::File::open(directory.path().join("file")).expect("opened");
        let copied = super::copy_whole(&from, (&read_only, 0), 4, |_| true);
        assert!(
            matches!(copied, Err(super::Copying::Copy(Errno::BADF))),
            "{copied:?}"
        );
    }

    #[test]
    fn a_whole_copy_reads_and_writes_where_the_kernel_cannot_copy() {
        // A pipe, which copy_file_range(2) refuses.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"piped bytes").expect("written");
        drop(writer);
        let from = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        let (_to_directory, mut to) = temporary();
        let mut chunks = Vec::new();
        let copied = super::copy_whole(&from, (&to, 1), 4, |bytes| {
            chunks.push(bytes);
            true
        });
        assert_eq!(copied.ok(), Some(11));
        assert_eq!(chunks.iter().sum::<usize>(), 11);
        assert!(chunks.iter().all(|&bytes| bytes <= 4), "{chunks:?}");
        let mut read = Vec::new();
        to.read_to_end(&mut read).expect("read");
        assert_eq!(read, b"\0piped bytes");
        // Told to stop, it stops after the chunk it was told of.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"piped").expect("written");
        drop(writer);
        let from = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        let (_stopped_directory, stopped) = temporary();
        let copied = super::copy_whole(&from, (&stopped, 0), 4, |_| false);
        assert!(
            matches!(copied, Err(super::Copying::Stopped { bytes: 4 })),
            "{copied:?}"
        );
        // A source that cannot be read: a pipe's end for writing.
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        let unread = std::fs::File::from(std::os::fd::OwnedFd::from(writer));
        let copied = super::copy_whole(&unread, (&to, 0), 4, |_| true);
        assert!(matches!(copied, Err(super::Copying::Read(_))), "{copied:?}");
        // A target that cannot be written: open only for reading.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"piped").expect("written");
        drop(writer);
        let from = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        let (directory, _) = temporary();
        let read_only = std::fs::File::open(directory.path().join("file")).expect("opened");
        let copied = super::copy_whole(&from, (&read_only, 0), 4, |_| true);
        assert!(
            matches!(copied, Err(super::Copying::Write(_))),
            "{copied:?}"
        );
    }

    #[test]
    fn a_console_is_mapped_only_by_a_framebuffer_device() {
        // `include/uapi/linux/fb.h`: two `__u32`.
        assert_eq!(size_of::<crate::raw::fs::ConsoleMap>(), 8);
        let null = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        assert_eq!(
            super::ioctl_fbioput_con2fbmap(&null, 1, 0),
            Err(Errno::NOTTY)
        );
    }

    #[test]
    fn a_clone_the_file_system_cannot_make_is_refused() {
        // tmpfs shares no blocks between files; a file system that does
        // (Btrfs, XFS) answers the same call by sharing them.
        let from = in_memory("from");
        let to = in_memory("to");
        assert_eq!(super::ioctl_ficlone(&to, &from), Err(Errno::OPNOTSUPP));
        assert_eq!(
            super::ioctl_ficlonerange((&to, 0), (&from, 0), 4096),
            Err(Errno::OPNOTSUPP)
        );
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert!(super::ioctl_ficlone(&to, &reader).is_err());
        assert!(super::ioctl_ficlonerange((&to, 0), (&reader, 0), 4096).is_err());
        // `include/uapi/linux/fs.h`: one `__s64` and three `__u64`.
        assert_eq!(size_of::<libc::file_clone_range>(), 32);
    }

    #[test]
    fn a_file_s_extents_are_mapped_in_order_however_many_answers_they_take() {
        const BYTES: u64 = 40;
        const APART: u64 = 64 << 10;
        // Requirement: every extent of a range is said, in order, with
        // whether its blocks are shared, however many requests of
        // `EXTENTS_AT_ONCE` it takes; a file system that maps none refuses.
        // Technique: a file beside this test's program, in the build's
        // directory (a file system that maps extents, as tmpfs does not),
        // with a byte every 64 KiB written from its end back -- no write
        // past its end, so that nothing is allocated ahead -- and holes
        // between them. Oracle: one extent at each byte's block, none
        // shared; tmpfs's refusal.
        // `include/uapi/linux/fiemap.h`: `struct fiemap_extent` five
        // `__u64`, two of them reserved, and four `__u32`, three reserved;
        // `struct fiemap` two `__u64` and four `__u32` before its extents.
        assert_eq!(size_of::<crate::raw::fs::FileExtent>(), 56);
        assert_eq!(
            size_of::<crate::raw::fs::ExtentMap>(),
            32 + 56 * crate::raw::fs::EXTENTS_AT_ONCE as usize
        );
        assert_eq!(
            super::ioctl_fiemap(in_memory("mapped"), 0, 4096),
            Err(Errno::OPNOTSUPP)
        );
        let program = std::env::current_exe().expect("this test's program");
        let directory =
            tempfile::tempdir_in(program.parent().expect("its directory")).expect("a directory");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("holes"))
            .expect("made");
        file.set_len(BYTES * APART).expect("its length");
        for at in (0..BYTES).rev() {
            std::os::unix::fs::FileExt::write_all_at(&file, b"x", at * APART).expect("written");
        }
        let extents = match super::ioctl_fiemap(&file, 0, BYTES * APART) {
            // A build directory on a file system that maps no extents --
            // OpenZFS, tmpfs -- has nothing more to show here.
            Err(Errno::OPNOTSUPP) => return,
            extents => extents.expect("mapped"),
        };
        assert_eq!(
            extents
                .iter()
                .map(|extent| extent.logical)
                .collect::<Vec<_>>(),
            (0..BYTES)
                .map(|at| at * APART - at * APART % 4096)
                .collect::<Vec<_>>(),
            "{extents:?}"
        );
        assert!(
            extents
                .iter()
                .all(|extent| !extent.shared && extent.length < APART)
        );
        // A range after the last byte: no extent.
        assert_eq!(
            super::ioctl_fiemap(&file, BYTES * APART, 4096).expect("mapped"),
            []
        );
    }
}
