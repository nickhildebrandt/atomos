// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/fs/copy_file_range.rs`, `src/fs/fadvise.rs`,
//! `src/fs/fcntl.rs`, `src/fs/fd.rs`, `src/fs/ioctl.rs`,
//! `src/fs/memfd_create.rs`, `src/io/ioctl.rs`; the clone of a range, the map
//! of extents, the whole copy and the console's requests are atomos's own.
//!
//! What is done to an open file through its descriptor: its status flags,
//! its offset, its blocks, the cache of its pages, a copy and a
//! clone of its contents, and a file in memory.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{
    Advice, FallocateFlags, FileType, InodeFlags, MemfdFlags, OFlags, SeekFrom, Stat, fstat,
};
use crate::io::{SpliceFlags, kernel_offset, retry_on_intr, splice};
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
/// asked of a console. Called outside this crate by atomos-compositor's
/// test `console`.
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

/// The most bytes [`copy_whole`] reads and writes at once through a buffer
/// of the process, for a copy `splice(2)` refuses on either side: its
/// buffer, whatever chunk it is given.
const BUFFER: usize = 8 << 20;

/// What stopped [`copy_whole`].
#[derive(Debug, thiserror::Error)]
pub enum Copying {
    /// The source is the target itself -- one device and inode, under one
    /// name or two --, refused before anything is written: a copy into
    /// itself reads back what it wrote and never ends.
    #[error("it is the file it was to be copied into")]
    Itself,
    /// The source's `bytes` placed at `at` would end past the last offset
    /// a file can hold (`i64::MAX`): refused before anything is written
    /// where its size says so, and where its size says less than it holds
    /// -- a file of `/proc` or `/sys`, a device -- once it is copied to
    /// that offset and holds a byte more.
    #[error("{bytes} bytes placed at {at} would end past the last offset a file can hold")]
    Beyond {
        /// Where the copy was to begin in the target.
        at: u64,
        /// How many bytes the source said it holds, or, where it said
        /// fewer, how many it was read to hold.
        bytes: u64,
    },
    /// The kernel refused a copy: of the first chunk, for a reason other
    /// than that it cannot copy between the two; of any later one.
    #[error("the kernel could not copy it")]
    Copy(#[source] Errno),
    /// The pipe the bytes are moved through could not be made, where the
    /// kernel cannot copy between the two: no descriptor left (`EMFILE`).
    #[error("no pipe could be made to copy it through")]
    Pipe(#[source] std::io::Error),
    /// The source could not be read: its status, or, where the kernel
    /// cannot copy it, its offset, where its data lies or its bytes.
    #[error("it could not be read")]
    Read(#[source] std::io::Error),
    /// The target could not be written: its status, or, where the kernel
    /// cannot copy, its length or its bytes.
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
/// [`copy_file_range`]: calls of at most `chunk` bytes, read from `from`'s
/// start whatever its own offset says, until the kernel copies nothing,
/// `copied` told each chunk's bytes after it and the copy stopped where it
/// says `false`; how many bytes were. A call a signal interrupts is made
/// again. A source that is the target itself, and one that would end past
/// the last offset a file can hold, are refused before anything is
/// written; one whose size says less than it holds is refused at that
/// offset. A `chunk` of 0 copies nothing.
///
/// Where the kernel cannot copy between the two ([`Errno::XDEV`],
/// [`Errno::INVAL`], [`Errno::OPNOTSUPP`] before anything is copied: across
/// file systems -- a file of `/proc` or `/sys` among them, whose size says
/// 0 though it is read whole --, from a pipe, a socket or a terminal, which
/// have no place but their next byte), the same bytes are moved from the
/// same place to the same place by `splice(2)`, inside the kernel, through
/// a pipe of the copy's own, in chunks of at most `chunk` bytes. Where
/// `splice(2)` refuses either side before a byte has gone through -- a
/// source or a target with no way into or out of a pipe, some of `/proc`
/// among them --, the bytes are read by `pread(2)`, or by `read(2)` at the
/// next byte of a source with no offset, and written by `pwrite(2)` through
/// a buffer of at most 8 MiB, what the pipe holds first. The target is
/// written at its place: one that has none, a pipe, is refused. There the
/// holes of a sparse source -- a regular file that holds fewer blocks than
/// its size takes -- stay holes (`SEEK_DATA`, `SEEK_HOLE`) where the target
/// is a regular file holding nothing from `at` on: the target is extended
/// over each, never written with zeroes, and `copied` told each hole's
/// bytes at once; from where the source cannot say where its data lies, it
/// is copied as data. Into a target that holds bytes there -- a device, a
/// file written before -- a hole is written as the zeroes it reads as. A
/// source cut short while it is copied is copied as far as it reached.
///
/// Neither descriptor's own offset is left moved: finding the holes moves
/// the source's, which is put back before the copy answers; another
/// holder of the same open file may still see it moved meanwhile.
///
/// # Errors
///
/// [`Copying`]: that the source is the target, or would end past a file's
/// last offset; what the kernel answered, what reading or writing said
/// where it cannot copy, that no pipe could be made, or that `copied`
/// stopped it.
pub fn copy_whole(
    from: &std::fs::File,
    (to, at): (&std::fs::File, u64),
    chunk: usize,
    mut copied: impl FnMut(usize) -> bool,
) -> Result<u64, Copying> {
    let source = fstat(from).map_err(|errno| Copying::Read(errno.into()))?;
    let target = fstat(to).map_err(|errno| Copying::Write(errno.into()))?;
    if (source.st_dev, source.st_ino) == (target.st_dev, target.st_ino) {
        return Err(Copying::Itself);
    }
    let size = source.st_size.unsigned_abs();
    if at
        .checked_add(size)
        .is_none_or(|end| kernel_offset(end).is_err())
    {
        return Err(Copying::Beyond { at, bytes: size });
    }
    if chunk == 0 {
        return Ok(0);
    }
    let (mut read_at, mut written_at) = (0, at);
    loop {
        // The kernel moves the offset on from `at` alone.
        let bytes = written_at.abs_diff(at);
        match retry_on_intr(|| copy_file_range(from, &mut read_at, to, &mut written_at, chunk)) {
            Ok(0) => return Ok(bytes),
            Ok(moved) if copied(moved) => {}
            Ok(_) => {
                return Err(Copying::Stopped {
                    bytes: written_at.abs_diff(at),
                });
            }
            Err(Errno::XDEV | Errno::INVAL | Errno::OPNOTSUPP) if bytes == 0 => {
                return Apart::new((from, &source), (to, &target, at), chunk)?.copy(copied);
            }
            Err(error) => return Err(Copying::Copy(error)),
        }
    }
}

/// [`copy_whole`] where the kernel cannot copy between the two: each run
/// of the source's bytes moved to the same place past `at` in the target.
struct Apart<'a> {
    /// The source.
    from: &'a std::fs::File,
    /// Whether the source has no offset -- a pipe, a socket, a terminal,
    /// whose `lseek(2)` answers `ESPIPE` --, read at its next byte.
    streamed: bool,
    /// Whether the source's holes stay holes: a regular source that holds
    /// fewer blocks than its size takes, into a regular target that holds
    /// nothing from `at` on.
    holes: bool,
    /// The target.
    to: &'a std::fs::File,
    /// Where the copy begins in the target.
    at: u64,
    /// The most bytes moved before `copied` is told.
    chunk: usize,
    /// The copy's own pipe, through which `splice(2)` moves the bytes; none
    /// once either side refused it.
    pipe: Option<(std::io::PipeReader, std::io::PipeWriter)>,
    /// Whether a byte has gone through the pipe into the target, after
    /// which a refusal is a failure.
    proven: bool,
    /// The buffer of a copy `splice(2)` refuses, empty until then.
    buffer: Vec<u8>,
}

impl<'a> Apart<'a> {
    /// The copy of `from`, whose status is `source`, into `to`, whose status
    /// is `target`, from `at` on.
    fn new(
        (from, source): (&'a std::fs::File, &Stat),
        (to, target, at): (&'a std::fs::File, &Stat, u64),
        chunk: usize,
    ) -> Result<Self, Copying> {
        use std::io::Seek as _;
        let kind = |status: &Stat| FileType::from_raw_mode(status.st_mode);
        let mut offset = from;
        Ok(Self {
            from,
            streamed: offset
                .stream_position()
                .is_err_and(|error| error.raw_os_error() == Some(Errno::SPIPE.raw_os_error())),
            holes: kind(source) == FileType::RegularFile
                && source.st_blocks.unsigned_abs().saturating_mul(512)
                    < source.st_size.unsigned_abs()
                && kind(target) == FileType::RegularFile
                && target.st_size.unsigned_abs() <= at,
            to,
            at,
            chunk,
            pipe: Some(std::io::pipe().map_err(Copying::Pipe)?),
            proven: false,
            buffer: Vec::new(),
        })
    }

    /// The whole source copied; where its holes are kept, its own offset,
    /// which finding them moves, put back where it was.
    fn copy(mut self, mut copied: impl FnMut(usize) -> bool) -> Result<u64, Copying> {
        use std::io::Seek as _;
        if !self.holes {
            return self.run(0, u64::MAX, &mut copied);
        }
        let mut source = self.from;
        let kept = source.stream_position().map_err(Copying::Read)?;
        let answered = self.holes_kept(&mut copied);
        let put_back = source.seek(std::io::SeekFrom::Start(kept));
        let bytes = answered?;
        put_back.map_err(Copying::Read)?;
        Ok(bytes)
    }

    /// Each run of data moved and each hole passed, in order, to the end
    /// of the source's last hole.
    fn holes_kept(&mut self, copied: &mut impl FnMut(usize) -> bool) -> Result<u64, Copying> {
        let mut read_at = 0;
        loop {
            let run = match seek(self.from, SeekFrom::Data(read_at)) {
                Err(Errno::NXIO) => {
                    let end = seek(self.from, SeekFrom::End(0))
                        .map_err(|errno| Copying::Read(errno.into()))?;
                    return self.passed(read_at, end, copied);
                }
                data => data
                    .ok()
                    .and_then(|data| Some((data, seek(self.from, SeekFrom::Hole(data)).ok()?))),
            };
            // A source that cannot say where its data lies from here -- a
            // call it refuses, an answer that goes nowhere, as a file whose
            // `lseek(2)` leaves its offset gives -- is copied as data to its
            // end.
            let Some((data, hole)) = run.filter(|&(data, hole)| read_at <= data && data < hole)
            else {
                return self.run(read_at, u64::MAX, copied);
            };
            read_at = self.passed(read_at, data, copied)?;
            let reached = self.run(read_at, hole, copied)?;
            if reached < hole {
                // The source ended before the hole it said: it was cut
                // short while it was copied.
                return Ok(reached);
            }
            read_at = hole;
        }
    }

    /// The hole from `read_at` to `until` passed: the target extended over
    /// it, never written, and `copied` told its bytes at once; where the
    /// copy has come to.
    fn passed(
        &self,
        read_at: u64,
        until: u64,
        copied: &mut impl FnMut(usize) -> bool,
    ) -> Result<u64, Copying> {
        if until <= read_at {
            return Ok(read_at);
        }
        self.to
            .set_len(self.at.saturating_add(until))
            .map_err(Copying::Write)?;
        if !copied(usize::try_from(until.saturating_sub(read_at)).unwrap_or(usize::MAX)) {
            return Err(Copying::Stopped { bytes: until });
        }
        Ok(until)
    }

    /// The source's bytes from `read_at` moved until `until` or its end,
    /// `copied` told after each chunk; where the copy has come to.
    fn run(
        &mut self,
        mut read_at: u64,
        until: u64,
        copied: &mut impl FnMut(usize) -> bool,
    ) -> Result<u64, Copying> {
        while read_at < until {
            let asked = usize::try_from(until.saturating_sub(read_at))
                .map_or(self.chunk, |left| left.min(self.chunk));
            let moved = self.moved(read_at, asked)?;
            if moved == 0 {
                break;
            }
            // A move is at most a chunk, and the source's offsets end at
            // the last a file can hold: the sum never saturates.
            read_at = read_at.saturating_add(moved as u64);
            if !copied(moved) {
                return Err(Copying::Stopped { bytes: read_at });
            }
        }
        Ok(read_at)
    }

    /// Up to `asked` bytes from `read_at` moved, no further than the last
    /// offset a file can hold, by `splice(2)` or, once either side refused
    /// it before a byte had gone through -- a file with no way into or out
    /// of a pipe, some of `/proc` among them --, by a buffer; how many
    /// were, nought at the source's end. A source that holds a byte more
    /// where the target is at that offset is refused.
    fn moved(&mut self, read_at: u64, asked: usize) -> Result<usize, Copying> {
        /// The last offset a file can hold, `i64::MAX`.
        const LAST: u64 = i64::MAX.unsigned_abs();
        let written_at = self.at.saturating_add(read_at);
        let place = (!self.streamed).then_some(read_at);
        let asked = match usize::try_from(LAST.saturating_sub(written_at)) {
            Ok(0) => {
                return match read_from((self.from, place), &mut [0])? {
                    0 => Ok(0),
                    _ => Err(Copying::Beyond {
                        at: self.at,
                        bytes: read_at.saturating_add(1),
                    }),
                };
            }
            room => room.map_or(asked, |room| room.min(asked)),
        };
        if let Some(pipe) = &self.pipe {
            match spliced(
                (self.from, place),
                pipe,
                &mut self.proven,
                (self.to, written_at),
                asked,
            )? {
                Spliced::Moved(moved) => return Ok(moved),
                Spliced::Refused(moved) => {
                    self.pipe = None;
                    self.buffer = vec![0; self.chunk.min(BUFFER)];
                    if moved > 0 {
                        return Ok(moved);
                    }
                }
            }
        }
        // The buffer holds a chunk, or [`BUFFER`] where that is less, and
        // `asked` is at most a chunk.
        let length = asked.min(self.buffer.len());
        let buffer = self.buffer.get_mut(..length).unwrap_or_default();
        buffered((self.from, place), buffer, (self.to, written_at))
    }
}

/// How far [`spliced`] came.
enum Spliced {
    /// So many bytes moved, fewer than asked only at the source's end.
    Moved(usize),
    /// `splice(2)` refused ([`Errno::INVAL`]) by either side before a byte
    /// had gone through the pipe into the target, which `proven` says; so
    /// many bytes, taken into the pipe before the target refused them,
    /// read back and written by `pwrite(2)`.
    Refused(usize),
}

/// Up to `asked` bytes of `from` at its offset, where it is given -- at its
/// next byte, a source with none -- moved into `to` at `written_at` by
/// `splice(2)` through `pipe`, inside the kernel, each call a signal
/// interrupts made again.
fn spliced(
    (from, mut read_at): (&std::fs::File, Option<u64>),
    pipe: &(std::io::PipeReader, std::io::PipeWriter),
    proven: &mut bool,
    (to, mut written_at): (&std::fs::File, u64),
    asked: usize,
) -> Result<Spliced, Copying> {
    use std::io::Read as _;
    use std::os::unix::fs::FileExt as _;
    let (reader, writer) = pipe;
    let mut moved = 0;
    while moved < asked {
        let left = asked.saturating_sub(moved);
        let taken = retry_on_intr(|| {
            splice(
                from,
                read_at.as_mut(),
                writer,
                None,
                left,
                SpliceFlags::empty(),
            )
        });
        let taken = match taken {
            Ok(0) => break,
            Ok(taken) => taken,
            Err(Errno::INVAL) if !*proven => return Ok(Spliced::Refused(0)),
            Err(errno) => return Err(Copying::Read(errno.into())),
        };
        let mut held = taken;
        while held > 0 {
            let written = match retry_on_intr(|| {
                splice(
                    reader,
                    None,
                    to,
                    Some(&mut written_at),
                    held,
                    SpliceFlags::empty(),
                )
            }) {
                Ok(written) => written,
                Err(Errno::INVAL) if !*proven => {
                    // What the pipe holds read back whole (the standard
                    // library's `read_exact` makes a call a signal
                    // interrupts again) and written at its place.
                    let (mut left, mut back) = (vec![0; held], reader);
                    back.read_exact(&mut left).map_err(Copying::Read)?;
                    to.write_all_at(&left, written_at).map_err(Copying::Write)?;
                    return Ok(Spliced::Refused(taken));
                }
                Err(errno) => return Err(Copying::Write(errno.into())),
            };
            // A target that takes none of what is held would be asked
            // again for ever.
            let written = std::num::NonZeroUsize::new(written)
                .ok_or_else(|| Copying::Write(std::io::ErrorKind::WriteZero.into()))?;
            // A splice moves at most what it was asked, what the pipe holds.
            held = held.saturating_sub(written.get());
        }
        *proven = true;
        moved = moved.saturating_add(taken);
    }
    Ok(Spliced::Moved(moved))
}

/// Up to `buffer`'s length of `from` read ([`read_from`]) and written into
/// `to` at `written_at` by `pwrite(2)` (the standard library's
/// `write_all_at` makes a call a signal interrupts again); how many bytes
/// were, nought at the source's end.
fn buffered(
    from: (&std::fs::File, Option<u64>),
    buffer: &mut [u8],
    (to, written_at): (&std::fs::File, u64),
) -> Result<usize, Copying> {
    use std::os::unix::fs::FileExt as _;
    let read = read_from(from, buffer)?;
    // A read answers at most its buffer's length (`Read::read`).
    to.write_all_at(buffer.get(..read).unwrap_or_default(), written_at)
        .map_err(Copying::Write)?;
    Ok(read)
}

/// Up to `buffer`'s length of `from` read at `read_at` by `pread(2)`, or,
/// where no offset is given, at its next byte by `read(2)`, each call a
/// signal interrupts made again; how many bytes were, nought at its end.
fn read_from(
    (from, read_at): (&std::fs::File, Option<u64>),
    buffer: &mut [u8],
) -> Result<usize, Copying> {
    let reading = |errno: Errno| Copying::Read(errno.into());
    let Some(read_at) = read_at else {
        return retry_on_intr(|| crate::io::read(from, buffer)).map_err(reading);
    };
    let offset = kernel_offset(read_at).map_err(reading)?;
    retry_on_intr(|| raw::io::pread(from.as_fd(), buffer, offset)).map_err(reading)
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
/// Read outside this crate by atomos-installer's unit tests of `device`,
/// as [`ioctl_fiemap`] answers it.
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
/// reach the disk first. Called outside this crate by atomos-installer's
/// unit tests of `device`.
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
        // `from` is short of `end` here: the bytes from it to the end.
        let left = end.abs_diff(from);
        let map = raw::fs::ioctl_fiemap(file.as_fd(), from, left, FIEMAP_FLAG_SYNC)?;
        let mut last = None;
        for extent in map.extents.iter().take(map.mapped as usize) {
            extents.push(Extent {
                logical: extent.logical,
                length: extent.length,
                shared: extent.flags & FIEMAP_EXTENT_SHARED != 0,
            });
            last = Some(extent);
        }
        let Some(last) = last else {
            break;
        };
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
    use std::os::unix::fs::FileExt as _;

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
        // A chunk of nought: nothing copied, nothing told.
        let (_nought_directory, nought) = temporary();
        let mut told = 0;
        let copied = super::copy_whole(&from, (&nought, 0), 0, |_| {
            told += 1;
            true
        });
        assert_eq!((copied.ok(), told), (Some(0), 0));
        assert_eq!(nought.metadata().expect("its status").len(), 0);
    }

    /// What `file` holds, read at its offsets: its own offset left.
    fn held_bytes(file: &std::fs::File) -> Vec<u8> {
        let length = file.metadata().expect("its status").len();
        let mut read = vec![0; usize::try_from(length).expect("a length")];
        file.read_exact_at(&mut read, 0).expect("read");
        read
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- the kernel's
    /// files `copy_file_range(2)` refuses across file systems: one whose
    /// size says 0 that `splice(2)` reads (`/proc/version`), one whose size
    /// says 0 that it cannot (`/proc/self/cmdline`, read by its own reader
    /// and no page cache's), one whose size says a page though it holds a
    /// line (`/sys/devices/system/cpu/possible`); each read 3 bytes into
    /// first. Oracle: reference -- the kernel's own reading of each.
    #[test]
    fn a_file_of_the_kernel_s_is_copied_whole_whatever_its_size_says() {
        // The class a buffer serves: a file `splice(2)` refuses.
        let cmdline = std::fs::File::open("/proc/self/cmdline").expect("/proc/self/cmdline");
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        assert_eq!(
            crate::io::splice(
                &cmdline,
                Some(&mut 0),
                &writer,
                None,
                1,
                crate::io::SpliceFlags::empty()
            ),
            Err(Errno::INVAL)
        );
        for path in [
            "/proc/version",
            "/proc/self/cmdline",
            "/sys/devices/system/cpu/possible",
        ] {
            let mut from = std::fs::File::open(path).expect(path);
            let text = std::fs::read(path).expect(path);
            from.read_exact(&mut [0; 3]).expect("read into");
            assert_ne!(text.len(), 0, "{path}");
            assert_ne!(
                from.metadata().expect("its status").len(),
                text.len() as u64,
                "{path}"
            );
            let (_to_directory, to) = temporary();
            let mut told = 0;
            let copied = super::copy_whole(&from, (&to, 0), 1 << 20, |bytes| {
                told += bytes;
                true
            });
            assert_eq!(copied.ok(), Some(text.len() as u64), "{path}");
            assert_eq!(told, text.len(), "{path}");
            assert_eq!(held_bytes(&to), text, "{path}");
        }
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- the kernel's
    /// copy (both files on one file system) and the copy apart (into a file
    /// in memory, on the kernel's own), each of a source read 5 bytes into
    /// first. Oracle: specification -- the target holds the source whole,
    /// and neither descriptor's own offset moved.
    /// Escape: ESC-118.
    #[test]
    fn a_source_read_into_is_copied_from_its_start_on_either_path() {
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(1 << 20).collect();
        let (directory, mut from) = temporary();
        from.write_all(&bytes).expect("written");
        from.seek(std::io::SeekFrom::Start(5)).expect("read into");
        let beside = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("beside"))
            .expect("made");
        for mut to in [beside, in_memory("apart")] {
            let copied = super::copy_whole(&from, (&to, 0), 1 << 16, |_| true);
            assert_eq!(copied.ok(), Some(bytes.len() as u64));
            assert_eq!(held_bytes(&to), bytes);
            assert_eq!(from.stream_position().expect("where it stands"), 5);
            assert_eq!(to.stream_position().expect("where it stands"), 0);
        }
    }

    /// Verifies: REQ-SYSCALL-129. Technique: fault-injection -- `SIGUSR2`,
    /// whose handler asks no restart, as a foreign library's may not, sent
    /// to the copying thread a hundred times before each byte a pipe is fed
    /// with while the copy apart waits to read it, the pipe closed after
    /// the last. Oracle: specification -- every byte copied; a copy that
    /// handed an interruption on would end at the first with
    /// `Read(Interrupted)`.
    #[test]
    fn a_copy_apart_a_signal_interrupts_goes_on_to_the_end() {
        use atomos_syscall_process::process::Signal;
        const FED: u8 = 64;
        // No other test of the crate's catches or sends `SIGUSR2`.
        crate::raw::signal::interrupt_with(libc::SIGUSR2).expect("caught");
        let taken = || crate::raw::signal::INTERRUPTIONS.load(std::sync::atomic::Ordering::SeqCst);
        let before = taken();
        let this = crate::thread::gettid().expect("its ID");
        let thread = crate::process::pidfd_open(this, crate::process::PidfdFlags::THREAD)
            .expect("its descriptor");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let from = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        let (_to_directory, to) = temporary();
        let feeder = std::thread::spawn(move || {
            for byte in 0..FED {
                for _ in 0..100 {
                    crate::process::pidfd_send_signal(&thread, Signal::USR2).expect("sent");
                }
                writer.write_all(&[byte]).expect("fed");
            }
        });
        let copied = super::copy_whole(&from, (&to, 0), 1, |_| true);
        feeder.join().expect("the feeder ended well");
        assert_eq!(copied.as_ref().ok(), Some(&u64::from(FED)), "{copied:?}");
        // Signals sent while one waits to be taken are taken as one.
        assert_ne!(taken(), before);
        assert_eq!(held_bytes(&to), (0..FED).collect::<Vec<_>>());
    }

    /// Verifies: REQ-SYSCALL-129. Technique: boundary -- a source of ten
    /// bytes placed to end one before the last offset a file can hold, at
    /// it, one past it, and at the last offsets `u64` holds. Oracle: specification --
    /// past it refused by its own error before anything is written; at it,
    /// whatever the kernel answers.
    #[test]
    fn a_copy_that_would_end_past_a_file_s_last_offset_is_refused_before_anything_is_written() {
        let (_from_directory, mut from) = temporary();
        from.write_all(b"ten bytes!").expect("written");
        let last = i64::MAX.unsigned_abs();
        for at in [last - 9, u64::MAX - 10, u64::MAX] {
            let (_to_directory, to) = temporary();
            let copied = super::copy_whole(&from, (&to, at), 4, |_| true);
            assert!(
                matches!(copied, Err(super::Copying::Beyond { at: refused, bytes: 10 }) if refused == at),
                "{at}: {copied:?}"
            );
            assert_eq!(to.metadata().expect("its status").len(), 0, "{at}");
        }
        for at in [last - 10, last - 11] {
            let (_to_directory, to) = temporary();
            let copied = super::copy_whole(&from, (&to, at), 4, |_| true);
            assert!(
                !matches!(copied, Err(super::Copying::Beyond { .. })),
                "{at}: {copied:?}"
            );
        }
    }

    /// Verifies: REQ-SYSCALL-129. Technique: boundary -- a file of the
    /// kernel's whose size says 0 though it holds six bytes
    /// (`/proc/sys/kernel/ostype`), placed to end at the last offset a
    /// file can hold and one past it, in chunks larger than it. Oracle:
    /// specification -- at it, copied whole; past it, copied to that offset
    /// and refused by its own error, saying the bytes it was read to hold.
    #[test]
    fn a_source_whose_size_says_less_is_refused_at_a_file_s_last_offset() {
        const OSTYPE: &str = "/proc/sys/kernel/ostype";
        let last = i64::MAX.unsigned_abs();
        let from = std::fs::File::open(OSTYPE).expect(OSTYPE);
        assert_eq!(from.metadata().expect("its status").len(), 0);
        let to = in_memory("at the last offset");
        let copied = super::copy_whole(&from, (&to, last - 6), 1 << 16, |_| true);
        assert_eq!(copied.ok(), Some(6));
        let mut read = [0; 6];
        to.read_exact_at(&mut read, last - 6).expect("read");
        assert_eq!(&read, b"Linux\n");
        let to = in_memory("past the last offset");
        let copied = super::copy_whole(&from, (&to, last - 5), 1 << 16, |_| true);
        assert!(
            matches!(copied, Err(super::Copying::Beyond { at, bytes: 6 }) if at == last - 5),
            "{copied:?}"
        );
        let mut read = [0; 5];
        to.read_exact_at(&mut read, last - 5).expect("read");
        assert_eq!(&read, b"Linux");
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- the target the
    /// source's own descriptor, a second descriptor of its name, and one of
    /// a second name (a hard link), each placed at the file's start, its
    /// middle and its end. Oracle: specification -- refused, and the file's
    /// bytes as they were.
    #[test]
    fn a_file_copied_into_itself_is_refused_and_left_as_it_was() {
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(1 << 16).collect();
        let (directory, mut file) = temporary();
        file.write_all(&bytes).expect("written");
        atomos_testkit::links::hard(directory.path().join("file"), directory.path().join("link"))
            .expect("linked");
        let writing = |name: &str| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(directory.path().join(name))
                .expect("opened")
        };
        let (again, linked) = (writing("file"), writing("link"));
        let length = bytes.len() as u64;
        for target in [&file, &again, &linked] {
            for at in [0, length / 2, length] {
                // A copy into itself never ends: stopped after 64 chunks.
                let mut told = 0;
                let copied = super::copy_whole(&file, (target, at), 4096, |_| {
                    told += 1;
                    told < 64
                });
                assert!(
                    matches!(copied, Err(super::Copying::Itself)),
                    "{at}: {copied:?}"
                );
                assert_eq!(held_bytes(&file), bytes, "{at}");
            }
        }
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- a sparse source
    /// of 64 MiB on two file systems, one block written at its middle,
    /// copied apart into a file in memory that holds nothing, once whole and
    /// once stopped at the first hole; and a sparse source into one that
    /// holds bytes already.
    /// Oracle: observation -- the kernel's count of the target's blocks
    /// (`st_blocks`) beside the source's, and the target's bytes.
    #[test]
    fn a_sparse_source_s_holes_stay_holes_in_a_target_that_holds_nothing() {
        let program = std::env::current_exe().expect("this test's program");
        // The test's own directory (tmpfs on a build machine) and the
        // build's (XFS there), beside the test's program.
        for directory in [
            tempfile::tempdir().expect("a directory"),
            tempfile::tempdir_in(program.parent().expect("its directory")).expect("a directory"),
        ] {
            sparse_source_copied_apart(&directory);
        }
        // Into a target that holds bytes, a hole reads as the zeroes it is.
        let (_small_directory, small) = temporary();
        small.set_len(1 << 20).expect("its length");
        small.write_all_at(&[7; 4096], 1 << 19).expect("written");
        let written = in_memory("written");
        written
            .write_all_at(&vec![0xff; 1 << 20], 0)
            .expect("written");
        let copied = super::copy_whole(&small, (&written, 0), 1 << 16, |_| true);
        assert_eq!(copied.ok(), Some(1 << 20));
        assert_eq!(held_bytes(&written), held_bytes(&small));
    }

    /// A sparse source of 64 MiB in `directory`, one block written at its
    /// middle, copied apart into a file in memory that holds nothing, once
    /// whole and once stopped at the first hole.
    fn sparse_source_copied_apart(directory: &tempfile::TempDir) {
        const SIZE: u64 = 64 << 20;
        const BLOCK: usize = 4096;
        let mut from = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("sparse"))
            .expect("made");
        from.set_len(SIZE).expect("its length");
        from.write_all_at(&[7; BLOCK], SIZE / 2).expect("written");
        from.seek(std::io::SeekFrom::Start(3)).expect("read into");
        let fresh = in_memory("fresh");
        let mut told = 0;
        let copied = super::copy_whole(&from, (&fresh, 0), 1 << 20, |bytes| {
            told += bytes;
            true
        });
        assert_eq!(copied.ok(), Some(SIZE));
        assert_eq!(told as u64, SIZE);
        let held = super::super::fstat(&from).expect("its status");
        let taken = super::super::fstat(&fresh).expect("its status");
        assert_eq!(taken.st_size.unsigned_abs(), SIZE);
        // The block written, and no more than a mebibyte beside what the
        // source holds -- where a copy that filled its holes takes 64 MiB.
        assert!(
            taken.st_blocks <= held.st_blocks + 2048,
            "{} blocks against the source's {}",
            taken.st_blocks,
            held.st_blocks
        );
        let mut read = held_bytes(&fresh);
        let middle = usize::try_from(SIZE / 2).expect("an offset");
        assert_eq!(read[middle..middle + BLOCK], [7; BLOCK]);
        read[middle..middle + BLOCK].fill(0);
        assert!(read.iter().all(|&byte| byte == 0));
        // Finding the holes moved the source's own offset, put back after.
        assert_eq!(from.stream_position().expect("where it stands"), 3);
        // Stopped at the first hole: the target extended over it alone.
        let stopped = in_memory("stopped");
        let copied = super::copy_whole(&from, (&stopped, 0), 1 << 20, |_| false);
        assert!(
            matches!(copied, Err(super::Copying::Stopped { bytes }) if bytes == SIZE / 2),
            "{copied:?}"
        );
        assert_eq!(stopped.metadata().expect("its status").len(), SIZE / 2);
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- a sparse source
    /// beginning with data, cut short by the copy's own `copied` while its
    /// second run of data is copied apart. Oracle: specification -- the
    /// copy answers the bytes it reached, and the target holds those.
    #[test]
    fn a_sparse_source_cut_short_while_it_is_copied_is_copied_as_far_as_it_reached() {
        const RUN: u64 = 1 << 19;
        let (_directory, from) = temporary();
        from.set_len(1 << 20).expect("its length");
        from.write_all_at(&[1; 4096], 0).expect("written");
        from.write_all_at(&vec![2; 1 << 16], RUN).expect("written");
        let to = in_memory("cut");
        let mut told = 0;
        let copied = super::copy_whole(&from, (&to, 0), 4096, |bytes| {
            told += bytes as u64;
            if told > RUN {
                // Inside the second run: the source cut to 8 KiB of it.
                from.set_len(RUN + 8192).expect("cut");
            }
            true
        });
        assert_eq!(copied.ok(), Some(RUN + 8192));
        let read = held_bytes(&to);
        assert_eq!(read.len() as u64, RUN + 8192);
        assert_eq!(read[..4096], [1; 4096]);
        assert!(read[4096..1 << 19].iter().all(|&byte| byte == 0));
        assert!(read[1 << 19..].iter().all(|&byte| byte == 2));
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

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- sources with no
    /// offset (a pipe, a socket), a target with no place (a pipe), a source
    /// that cannot be read and a target that cannot be written, copied
    /// apart. Oracle: specification -- the bytes, or the failure said as
    /// the side it is of.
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
        // A socket, which has no offset either: read at its next byte.
        let (socket, mut peer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        peer.write_all(b"sent bytes").expect("sent");
        drop(peer);
        let from = std::fs::File::from(std::os::fd::OwnedFd::from(socket));
        let (_socket_directory, into) = temporary();
        let copied = super::copy_whole(&from, (&into, 0), 4, |_| true);
        assert_eq!(copied.ok(), Some(10));
        assert_eq!(held_bytes(&into), b"sent bytes");
        // A target with no place to write at: a pipe.
        let (_kept_reader, writer) = std::io::pipe().expect("a pipe");
        let unplaced = std::fs::File::from(std::os::fd::OwnedFd::from(writer));
        let copied = super::copy_whole(&into, (&unplaced, 0), 4, |_| true);
        assert!(
            matches!(&copied, Err(super::Copying::Write(error)) if error.raw_os_error() == Some(Errno::SPIPE.raw_os_error())),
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

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- a target
    /// `splice(2)` cannot write into (`/proc/self/mem`, a file of the
    /// kernel's with no way out of a pipe, whose offsets are the process's
    /// addresses), copied into in one chunk and in three, each at a buffer
    /// of the test's own. Oracle: specification -- the buffer holds the
    /// source, told in the chunks it was copied in.
    #[test]
    fn a_target_splice_cannot_write_into_is_written_by_the_buffer() {
        const MEMORY: &str = "/proc/self/mem";
        let (_from_directory, mut from) = temporary();
        from.write_all(b"copywhole").expect("written");
        let to = std::fs::OpenOptions::new()
            .write(true)
            .open(MEMORY)
            .expect(MEMORY);
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"held").expect("written");
        let mut held = vec![0_u8; 4];
        let mut address = held.as_ptr() as u64;
        assert_eq!(
            crate::io::splice(
                &reader,
                None,
                &to,
                Some(&mut address),
                4,
                crate::io::SpliceFlags::empty()
            ),
            Err(Errno::INVAL)
        );
        assert_eq!(std::hint::black_box(&mut held), &[0; 4]);
        for (chunk, told) in [(1 << 16, vec![9]), (4, vec![4, 4, 1])] {
            let mut into = vec![0_u8; 9];
            let at = into.as_ptr() as u64;
            let mut chunks = Vec::new();
            let copied = super::copy_whole(&from, (&to, at), chunk, |bytes| {
                chunks.push(bytes);
                true
            });
            assert_eq!(copied.as_ref().ok(), Some(&9), "{copied:?}");
            assert_eq!(chunks, told);
            assert_eq!(std::hint::black_box(&mut into), b"copywhole");
        }
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition -- a source with no
    /// offset that `splice(2)` cannot read (`/dev/rfkill`, a device with no
    /// way into a pipe), opened not to wait. Oracle: specification -- read
    /// by `read(2)`, whose answer the copy says: nothing to read yet
    /// (`EAGAIN`), where `splice(2)` answered `EINVAL`.
    #[test]
    fn a_source_with_no_offset_splice_cannot_read_is_read_by_the_buffer() {
        const RFKILL: &str = "/dev/rfkill";
        let from = std::fs::File::open(RFKILL).expect(RFKILL);
        super::fcntl_setfl(&from, OFlags::NONBLOCK).expect("set");
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        assert_eq!(
            crate::io::splice(
                &from,
                None,
                &writer,
                None,
                8,
                crate::io::SpliceFlags::empty()
            ),
            Err(Errno::INVAL)
        );
        let to = in_memory("read by the buffer");
        let copied = super::copy_whole(&from, (&to, 0), 1 << 16, |_| true);
        assert!(
            matches!(&copied, Err(super::Copying::Read(error)) if error.raw_os_error() == Some(Errno::AGAIN.raw_os_error())),
            "{copied:?}"
        );
    }

    /// What `copy` answers on a thread of its own, on which the kernel
    /// answers `call` -- where `third` is given, only with it as its third
    /// argument, `lseek(2)`'s whence -- as a call it does not have
    /// (`ENOSYS`), by a seccomp filter of that thread alone: one call's
    /// failure injected where it occurs.
    fn refusing<T: Send + 'static>(
        call: &str,
        third: Option<u32>,
        copy: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        use crate::seccomp::{Action, Argument, Half, Instruction, SystemCall};
        let call = call.parse::<SystemCall>().expect("a call");
        let mut filter = vec![Instruction::load_system_call()];
        match third {
            Some(value) => filter.extend([
                Instruction::jump_if_equal(call.number(), 0, 3),
                Instruction::load_argument(Argument::Third, Half::Low),
                Instruction::jump_if_equal(value, 0, 1),
            ]),
            None => filter.push(Instruction::jump_if_equal(call.number(), 0, 1)),
        }
        filter.extend([
            Instruction::give(Action::Unsupported),
            Instruction::give(Action::Allow),
        ]);
        std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("no new privileges");
            crate::seccomp::seccomp_set_mode_filter(&filter).expect("the filter");
            copy()
        })
        .join()
        .expect("the copy ended well")
    }

    /// A sparse file of a mebibyte in `directory`, its one block of sevens
    /// at its middle.
    fn sparse_in(directory: &tempfile::TempDir) -> std::fs::File {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("sparse"))
            .expect("made");
        file.set_len(1 << 20).expect("its length");
        file.write_all_at(&[7; 4096], 1 << 19).expect("written");
        file
    }

    /// Verifies: REQ-SYSCALL-129. Technique: fault-injection -- each call
    /// the copy apart makes refused in turn where it occurs: `lseek(2)`'s
    /// `SEEK_DATA` and `SEEK_HOLE` (a source that cannot say where its
    /// data lies), its `SEEK_END` and the `SEEK_SET` that puts the offset
    /// back, `ftruncate(2)` over a hole, `pread(2)` and `pwrite(2)` of the
    /// buffer, and `pipe2(2)`. Oracle: specification -- a source that
    /// cannot say copied as data, whole; every other failure said as the
    /// side it is of, with the kernel's answer.
    #[test]
    fn each_call_of_a_copy_apart_that_fails_is_said_as_the_side_it_is_of() {
        const SEEK_SET: u32 = 0;
        const SEEK_END: u32 = 2;
        const SEEK_DATA: u32 = 3;
        const SEEK_HOLE: u32 = 4;
        let nosys = Some(Errno::NOSYS.raw_os_error());
        let apart = |call: &'static str, third: Option<u32>| {
            let directory = tempfile::tempdir().expect("a directory");
            let from = sparse_in(&directory);
            let to = in_memory("apart");
            let (copied, to) = refusing(call, third, move || {
                (super::copy_whole(&from, (&to, 0), 1 << 16, |_| true), to)
            });
            (copied, held_bytes(&to), directory)
        };
        let mut whole = vec![0; 1 << 20];
        whole[1 << 19..(1 << 19) + 4096].fill(7);
        for whence in [SEEK_DATA, SEEK_HOLE] {
            let (copied, held, _directory) = apart("lseek", Some(whence));
            assert_eq!(copied.ok(), Some(1 << 20), "{whence}");
            assert_eq!(held, whole, "{whence}");
        }
        for whence in [SEEK_END, SEEK_SET] {
            let (copied, ..) = apart("lseek", Some(whence));
            assert!(
                matches!(&copied, Err(super::Copying::Read(error)) if error.raw_os_error() == nosys),
                "{whence}: {copied:?}"
            );
        }
        let (copied, ..) = apart("ftruncate", None);
        assert!(
            matches!(&copied, Err(super::Copying::Write(error)) if error.raw_os_error() == nosys),
            "{copied:?}"
        );
        let (copied, ..) = apart("pipe2", None);
        assert!(
            matches!(&copied, Err(super::Copying::Pipe(error)) if error.raw_os_error() == nosys),
            "{copied:?}"
        );
        // A buffer's calls: a file `splice(2)` refuses.
        for (call, read) in [("pread64", true), ("pwrite64", false)] {
            let from = std::fs::File::open("/proc/self/cmdline").expect("/proc/self/cmdline");
            let (directory, to) = temporary();
            let copied = refusing(call, None, move || {
                let copied = super::copy_whole(&from, (&to, 0), 1 << 16, |_| true);
                drop(directory);
                copied
            });
            let said = match &copied {
                Err(super::Copying::Read(error)) if read => error.raw_os_error(),
                Err(super::Copying::Write(error)) if !read => error.raw_os_error(),
                _ => None,
            };
            assert_eq!(said, nosys, "{call}: {copied:?}");
        }
    }

    /// Verifies: REQ-SYSCALL-129. Technique: fault-injection -- the first
    /// `splice(2)` from the copy's pipe into the target (the call with no
    /// source offset) answered by a seccomp listener of the copying thread
    /// as having taken nothing, every later call let run. Oracle:
    /// specification -- a target that takes nothing of what is held is
    /// said (`WriteZero`), where asking it again would never end.
    #[test]
    fn a_target_that_takes_nothing_of_a_copy_apart_is_said() {
        use atomos_testkit::peers;
        use atomos_testkit::timeout::Timeout;

        use crate::seccomp::{Action, Argument, Half, Instruction, SystemCall};
        let splice = "splice".parse::<SystemCall>().expect("a call");
        let filter = [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(splice.number(), 0, 5),
            Instruction::load_argument(Argument::Second, Half::Low),
            Instruction::jump_if_equal(0, 0, 3),
            Instruction::load_argument(Argument::Second, Half::High),
            Instruction::jump_if_equal(0, 0, 1),
            Instruction::give(Action::Notify),
            Instruction::give(Action::Allow),
        ];
        let (_directory, mut from) = temporary();
        from.write_all(b"held bytes").expect("written");
        let to = in_memory("nothing taken");
        let (handing, handed) = std::sync::mpsc::channel();
        let copying = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("no new privileges");
            let listener =
                crate::seccomp::seccomp_set_mode_filter_listener(&filter).expect("the filter");
            handing.send(listener).expect("handed over");
            super::copy_whole(&from, (&to, 0), 4, |_| true)
        });
        let listener = handed.recv().expect("the listener");
        let mut answered = 0;
        // Until the copying thread has ended, and its filter with it: the
        // listener is told of each call the thread waits in, and hangs up
        // once the thread is gone, which has finished its copy before.
        loop {
            assert!(
                peers::readable(&listener, Timeout::Answer),
                "neither a call nor the copy's end"
            );
            if copying.is_finished() {
                break;
            }
            let asked = crate::seccomp::seccomp_notify_receive(&listener).expect("received");
            if answered == 0 {
                crate::seccomp::seccomp_notify_answer(&listener, asked.id, 0).expect("answered");
            } else {
                crate::seccomp::seccomp_notify_continue(&listener, asked.id).expect("let run");
            }
            answered += 1;
        }
        let copied = copying.join().expect("the copy ended well");
        assert!(
            matches!(&copied, Err(super::Copying::Write(error)) if error.kind() == std::io::ErrorKind::WriteZero),
            "{copied:?}"
        );
        assert_eq!(answered, 1);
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
