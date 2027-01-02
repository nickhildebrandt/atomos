// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Memory the kernel maps: the one `mmap(2)` of atomos ([`map`]), each use
//! of it a [`Kind`] of its own, owned by one [`Mapping`] and unmapped once,
//! when it is dropped (SC-19). A crate above lays its own type over a kind
//! -- secret memory's guarded regions here ([`crate::memory`]), the memory
//! a PipeWire daemon shares with its clients -- with what that kind's
//! memory asks of it checked there; what any mapping asks is checked here,
//! beneath every kind: each access lies within what the kind may reach,
//! and each atomic word is aligned to its size and borrowed no longer than
//! the mapping lives.
//!
//! **Memory another process writes, reached in one size per byte**
//! ([`Mapping::split`]): a mapping of the shared kind is split once, by a
//! call that consumes it, into disjoint areas -- an area of bytes
//! ([`Bytes`]) reached only by runs copied in and out as 64-bit relaxed
//! atomics, an area of 32-bit words ([`Words`]) or of 64-bit words
//! ([`Longs`]) reached only as atomics of that size. No byte lies in two
//! areas, and no area offers another's access, so no byte is ever reached
//! by atomics of two sizes, which Rust's memory model does not define
//! (SC-19): by construction, not by a rule a caller keeps. A foreign layout
//! that keeps words and bytes in one block -- PipeWire's -- is split at its
//! own offsets. An area of one kind has no other kind's access:
//!
//! ```compile_fail,E0599
//! use atomos_syscall_process::mapping::Bytes;
//!
//! fn word(bytes: &Bytes) {
//!     let _word = bytes.word(0);
//! }
//! ```
//!
//! ```compile_fail,E0599
//! use atomos_syscall_process::mapping::Words;
//!
//! fn read(words: &Words) {
//!     let _read = words.read(0, &mut [0; 4]);
//! }
//! ```
//!
//! ```compile_fail,E0599
//! use atomos_syscall_process::mapping::Longs;
//!
//! fn word(longs: &Longs) {
//!     let _word = longs.word(0);
//! }
//! ```
//!
//! **A file's bytes lent as a slice** ([`ReadOnly`]): shared through the
//! page cache with every process that maps them, rather than copied into
//! each one's heap (the user interface library's fonts, font index,
//! catalogues and pictures; decision 0393). A mapping is a borrow of
//! memory the kernel can change under it: a `&[u8]` of a file another
//! process writes would change while it is read, which Rust's references
//! forbid, and a file cut shorter would end the reader with `SIGBUS` (the
//! desktop's rulebook, R22.42). So only a file whose bytes no process but
//! one with root's rights can change is lent (SC-20), judged here on the
//! open descriptor -- the judgement and the mapping in one crate, the
//! proof between them ([`Unchanging`]) made by this module alone --, and
//! anything else is read into memory by its caller:
//!
//! - a memory file sealed against writing and shrinking
//!   ([`ReadOnly::of_memory_file`]): `F_SEAL_WRITE` and `F_SEAL_SHRINK`,
//!   read back from the kernel before its size is read and it is mapped.
//!   Seals are never taken off, and the kernel grants the write seal only
//!   while no mapping that could write is left, so once read they hold for
//!   the file's life. Its maker's other seals are its own affair: one that
//!   may still grow it changes nothing the mapping holds;
//! - a regular file of the verified layer that root alone may write
//!   ([`ReadOnlyFile::open`], [`ReadOnly::of_file`]): one whose device, as
//!   `fstat(2)` says it, is the one atomos-init recorded for the verified
//!   layer in [`VERIFIED_LAYER`] (decision 0061, amended 2026-12-27), whose
//!   owner is root, and whose mode lets neither its group nor others write
//!   it -- an access control list that grants a named user or group writing
//!   shows in the group's bits, as its mask, so the mode answers for it
//!   too. The machine's `/` is an overlay of a writable layer in memory over
//!   the image's squashfs under dm-verity (decision 0094), which the kernel
//!   cannot write and whose every block is checked against the image's
//!   hash. Through the overlay a file of that layer says an anonymous device
//!   overlayfs makes for the layer (`0x1b` on a booted desktop, measured
//!   2026-12-27) -- not the dm-verity device, and not the overlay's own,
//!   which `/` and every directory say. atomos-init stats a file of the
//!   image through the overlay before anything is written into it, while
//!   the writable layer is empty, and records the device it says, root's
//!   alone to write, before the first unit starts. A file copied up into
//!   the writable layer keeps that device and its inode (measured
//!   2026-12-27 by the claim `desktop:fonts/mapped`), so the device alone
//!   does not tell it from the image's; but a file of that device can be
//!   copied up and changed only by a process with root's rights over the
//!   overlay, and once copied up, who may write it is its owner and mode
//!   again -- which keep out every file a lesser user can write or shorten
//!   (the coordinator's ruling D-20261227-1526-33). A machine without the
//!   record, or a process that cannot read it, maps no such file: it reads
//!   it. squashfs is no proof either: a squashfs a person mounts from a
//!   file of their own -- a loop device the desktop's disk service sets up
//!   for them -- is read again from that file whenever its pages leave the
//!   cache, and they may have written it meanwhile.
//!
//! A read-only mount is no such file system: `ST_RDONLY` says how one
//! mount reaches the file, and a unit's `ProtectHome=read-only` or
//! `ReadOnlyPaths=` binds a person's writable home read-only for the unit
//! while every other process of theirs still writes the same file. So the
//! settings store's file and a person's own fonts are read, never mapped.
//! Nor is a file of a lesser user's that is replaced only by renaming
//! another over it: that is a habit of its writers, not a property the
//! kernel holds (design review A12 of decision 0393's design).
//!
//! **The one trust a mapping of a file takes:** a process with root's
//! rights may still change or shorten a file of the verified layer in
//! place while it is mapped -- which ends the reader with `SIGBUS` past the
//! new end, or changes bytes under a borrowed slice, which Rust's model
//! does not define. It is the trust the dynamic loader takes for every
//! library it maps, and a process with those rights can change those
//! libraries already, so no boundary the machine had is crossed. Every
//! writer of atomos's own that puts files under the trees mapped replaces
//! a file by rename, never in place; a reader of a mapping checks each
//! offset it reads, so that changed bytes are a wrong answer or a refusal,
//! never a read out of bounds.
//!
//! What stays, and ends the reader with `SIGBUS` as a failed read of the
//! image would, with no handler installed for it (R22.42): a block of the
//! verified layer that fails its hash, an input and output error under a
//! mapping; and a page of a memory file that is a hole, which the reader's
//! own memory pays for when it is first read and which a machine out of
//! memory cannot give. A memory file's size is its maker's: a caller that
//! takes one from another process bounds its size before it maps it.
//!
//! [`Unchanging`] cannot be made outside this crate -- its fields are
//! private, and nothing public returns one:
//!
//! ```compile_fail,E0451
//! use std::num::NonZeroUsize;
//! use std::os::fd::BorrowedFd;
//!
//! use atomos_syscall_process::mapping::Unchanging;
//!
//! fn forged(file: BorrowedFd<'_>) -> Unchanging<'_> {
//!     Unchanging { file, length: NonZeroUsize::MIN }
//! }
//! ```
//!
//! **Memory asked for executable, and reached by nothing** ([`Kind::Asked`] of
//! a file, runnable; [`Segment`] attached as [`Attach::Executable`]): a file's
//! first bytes, and a System V shared memory segment written through another
//! attach, each mapped executable where the kernel grants it -- the act of
//! write-xor-execute, whose question is whether the kernel grants it to a
//! unit's process (atomos-testd's `write-xor-execute`, REQ-SEC-37). Such a
//! mapping is split into nothing and its bytes are never run here: the kernel's
//! grant of an executable mapping is the answer, and running them would take
//! code no module of atomos's may hold.

use std::io::Read as _;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use crate::Errno;

pub use crate::raw::mapping::{
    Area, AreaKind, Bytes, Longs, Mapping, Part, ReadOnly, Segment, Words, map,
};

/// How [`map`] maps memory, with what each way takes: each a use of the
/// one call, one entry here and one arm of the call, with its own safety
/// sentence (SC-19). Only the kinds atomos uses are here; a use of another
/// adds its own, its arguments its own, and the call's signature stays.
#[derive(Debug, Clone, Copy)]
pub enum Kind<'a> {
    /// A run of `file` from `offset`, a multiple of the page's size, shared
    /// with the other processes that map it (`MAP_SHARED`), readable, and
    /// writable where `writable` says so: the memory a PipeWire daemon and
    /// its clients exchange buffers and the graph's activation through
    /// (roadmap M22.81); and, read-only, the page cache's own pages of a
    /// file, which every reader of it finds: atomos-resident locks them
    /// ([`Mapping::lock`]) and reaches none of their bytes, so that the way
    /// to sleep and back reads none of its files from the disk (decision
    /// 0400). Never handed out as a slice: another process may write it at
    /// any moment, so it is reached only through the areas
    /// [`Mapping::split`] makes of it, each in one access size.
    Shared {
        /// The file, borrowed for the call.
        file: BorrowedFd<'a>,
        /// Where the run begins in it.
        offset: u64,
        /// Whether it is mapped writable (`PROT_WRITE`) besides readable.
        writable: bool,
    },
    /// Address space and nothing else: private, anonymous, untouchable
    /// (`PROT_NONE`), with no memory set aside for it, where the kernel
    /// chooses -- what the secret kind lays its memory over. Nothing of it
    /// is ever read or written.
    Reservation,
    /// `file` -- secret memory (`memfd_secret(2)`'s), given its length
    /// before -- readable, writable and shared, mapped fixed (`MAP_FIXED`)
    /// `guard` bytes into a reservation `guard` bytes wider on each side,
    /// which the call makes first and the mapping owns, so that nothing
    /// but that reservation's own pages is replaced, and so that a run past
    /// either end faults on an untouchable page rather than reaching other
    /// memory (SC-17). `guard` is a multiple of the page's size. What is
    /// reached is the secret memory alone; it is unmapped with the
    /// reservation, whole. Secret memory is what this crate gives it; any
    /// other file mapped so is mapped as the shared kind maps one writable,
    /// inside guards, and reached as that kind is.
    Secret {
        /// The file, borrowed for the call.
        file: BorrowedFd<'a>,
        /// How much untouchable address space lies on each side.
        guard: usize,
    },
    /// The first bytes of a file nothing can change, readable and private
    /// (`PROT_READ`, `MAP_PRIVATE`), as many as its proof holds at most
    /// (SC-20): what [`ReadOnly`] lends as a slice.
    Unchanging(Unchanging<'a>),
    /// A run asked of the kernel to learn what it lets the process map, and
    /// never reached: private, where the kernel chooses, of `file` from its
    /// start or, where there is none, of new memory (`MAP_ANONYMOUS`),
    /// readable and either writable or runnable -- never both
    /// (`PROT_READ | PROT_WRITE`, `PROT_READ | PROT_EXEC`): what the
    /// breakers of a confined program's seccomp filter, the image's claim
    /// that asks its kernel for the refusal, and the act of
    /// write-xor-execute (REQ-SEC-37) map (decision 0139 as amended
    /// 2026-12-30). Nothing of it is read, written or run -- a
    /// mapping the process could run is a question to the kernel, never a
    /// use of it -- and no protection of it is changed after.
    Asked {
        /// The file, borrowed for the call; none for new memory.
        file: Option<BorrowedFd<'a>>,
        /// Whether it is mapped runnable (`PROT_EXEC`) rather than
        /// writable.
        runnable: bool,
    },
}

/// How a System V segment is attached ([`Segment::attach`]), each a use of
/// `shmat(2)` with its own flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attach {
    /// Readable and writable (no flag): reached through the areas
    /// [`Mapping::split`] makes of it, as the shared kind's memory is, since
    /// another process may attach it too.
    Writable,
    /// Read-only and executable (`SHM_RDONLY | SHM_EXEC`): what the act of
    /// write-xor-execute asks the kernel to grant of a segment written
    /// through another attach. Reached by nothing, as the asked kind is.
    Executable,
}

/// A descriptor of a file whose first `length` bytes nothing changes while
/// it is open (SC-20): made only by this module's checks -- its fields
/// private, and nothing public returns one --, and the one thing the
/// unchanging kind maps.
#[derive(Debug, Clone, Copy)]
pub struct Unchanging<'a> {
    /// The file.
    file: BorrowedFd<'a>,
    /// How many of its first bytes are mapped: its size, read after the
    /// check that keeps it from falling.
    length: NonZeroUsize,
}

impl Unchanging<'_> {
    /// The file's descriptor.
    pub(crate) const fn descriptor(&self) -> BorrowedFd<'_> {
        self.file
    }

    /// How many of its first bytes are mapped.
    pub(crate) const fn length(&self) -> NonZeroUsize {
        self.length
    }
}

/// The smallest page Linux has, on any machine: a mapping spans at most
/// one page for each of these, whatever the machine's page is -- the room
/// [`Mapping::resident`] is given to answer in.
pub const SMALLEST_PAGE: usize = 4096;

/// Where atomos-init records the device by which `/` says the files of the
/// verified layer (decision 0061, amended 2026-12-27): [`layer_record`]'s
/// line, in a file root's alone to write, in the machine's runtime
/// directory, written before systemd starts.
pub const VERIFIED_LAYER: &str = "/run/atomos/verified-layer";

/// The seals a memory file carries before it is mapped: no byte of it
/// written, and none cut off its end, by any process, for its whole life
/// (`F_SEAL_WRITE`, `F_SEAL_SHRINK`).
pub const SEALS: u32 = (libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK).cast_unsigned();

/// The user who alone may write a file that is mapped: root.
const ROOT: u32 = 0;

/// The mode bits by which a file's group -- or, where it carries an access
/// control list, the mask over its named users and groups -- or every
/// other user may write it.
const WRITTEN_BY_OTHERS: u32 = 0o022;

/// How many bytes of the record are read: its longest line, two numbers of
/// ten digits, a colon and the line's end, and more, which is then no record.
const RECORD: usize = 64;

/// The record of the verified layer's `device`, as [`VERIFIED_LAYER`] holds
/// it: its numbers as the kernel shows a device's (`dev` under `/sys`),
/// `<major>:<minor>`, and the line's end. Its one writer is atomos-init,
/// and its one reader [`ReadOnlyFile::open`].
#[must_use]
pub fn layer_record(device: u64) -> String {
    format!("{}:{}\n", libc::major(device), libc::minor(device))
}

/// The device a record says, `text`: one written as [`layer_record`] writes
/// it, byte for byte, or none.
fn recorded(text: &[u8]) -> Option<u64> {
    let (major, minor) = std::str::from_utf8(text)
        .ok()?
        .strip_suffix('\n')?
        .split_once(':')?;
    let device = libc::makedev(major.parse().ok()?, minor.parse().ok()?);
    (layer_record(device).as_bytes() == text).then_some(device)
}

/// What `fstat(2)` says of an open file that the judgement reads: its
/// device, owner, mode and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Status {
    /// The device it is on.
    device: u64,
    /// Its owner's user id.
    owner: u32,
    /// Its type and mode bits.
    mode: u32,
    /// Its size in bytes.
    size: u64,
}

impl Status {
    /// What `fstat(2)` says of `file`, through the standard library's
    /// metadata of a copy of its descriptor.
    fn of(file: BorrowedFd<'_>) -> Result<Self, Errno> {
        let copy = std::fs::File::from(file.try_clone_to_owned().map_err(|error| io(&error))?);
        let metadata = copy.metadata().map_err(|error| io(&error))?;
        Ok(Self {
            device: metadata.dev(),
            owner: metadata.uid(),
            mode: metadata.mode(),
            size: metadata.size(),
        })
    }
}

/// The error number of `error`, a call's: `EIO` where it carries none.
fn io(error: &std::io::Error) -> Errno {
    Errno::from_io_error(error).unwrap_or(Errno::IO)
}

atomos_error::error! {
    /// Why a file is not mapped.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The memory file lacks seals a mapping of it needs: its bytes could
        /// change, or its end move, under the mapping.
        #[error(
            "the memory file is not sealed against {missing:#x} (F_SEAL_*), so its bytes could change while mapped"
        )]
        Unsealed {
            /// The seals it lacks, of [`SEALS`].
            missing: u32,
        },
        /// The file is not on the machine's verified layer: on another device
        /// -- a read-only mount of one, the writable layer over the root, or a
        /// squashfs a file or a disk anyone may write could hold -- or no
        /// record of the verified layer could be read. Its caller reads it.
        #[error(
            "the file is not on the verified layer (device {device:#x}), so it is read, not mapped"
        )]
        Unverified {
            /// Its device, as fstat(2) says it.
            device: u64,
        },
        /// The file is on the verified layer's device, but a user other than
        /// root may write it: it is not root's, or its mode lets its group --
        /// or a named user or group of its access control list, whose mask the
        /// group's bits show -- or every other user write it. A file copied up
        /// out of the layer keeps the layer's device, and is then its owner's.
        /// Its caller reads it.
        #[error(
            "the file may be written by another than root (owner {owner}, mode {mode:o}), so it is read, not mapped"
        )]
        Writable {
            /// Its owner's user id, as fstat(2) says it.
            owner: u32,
            /// Its mode, as fstat(2) says it.
            mode: u32,
        },
        /// The file is no regular file: a device, a pipe or a directory,
        /// whose pages are not the file's bytes, if it has any.
        #[error("the file is of the type {found:o}, not a regular file")]
        Irregular {
            /// Its type, the mode's `S_IFMT` bits.
            found: u32,
        },
        /// The file could not be opened.
        #[error("the file could not be opened")]
        Unopened(#[source] Errno),
        /// What the file is could not be read: its seals or its status. A file
        /// that can carry no seals is answered [`Errno::INVAL`].
        #[error("the file's seals or status could not be read")]
        Unread(#[source] Errno),
        /// The kernel did not map it -- or its size is none a mapping can have,
        /// which is refused as `mmap` refuses a length past the address space,
        /// [`Errno::OVERFLOW`].
        #[error("the file could not be mapped")]
        Unmapped(#[source] Errno),
    }
}

/// A regular file of the verified layer that root alone may write, opened
/// for reading: a file whose bytes no process but one with root's rights
/// can change, and the one kind of named file a [`ReadOnly`] is made of
/// (SC-20). It takes the one trust the module names: that such a process
/// does not change or shorten it in place while it is mapped, as the
/// dynamic loader takes for every library.
#[derive(Debug)]
pub struct ReadOnlyFile {
    /// The file, opened for reading alone.
    file: OwnedFd,
    /// Its size when it was opened, which on the verified layer is its size
    /// for good, but for the one trust.
    length: usize,
}

impl ReadOnlyFile {
    /// `open(2)` of `path` for reading, then `fstat(2)` of what was opened
    /// and a read of [`VERIFIED_LAYER`]: a regular file of the verified
    /// layer that root alone may write, or refused -- each judged on the
    /// open descriptor, never on the path. Links are followed: the file the
    /// name ends at is the one judged. It is opened without waiting
    /// (`O_NONBLOCK`), so that a pipe of that name is refused rather than
    /// waited on, and never as the controlling terminal (`O_NOCTTY`); a
    /// device's opening is its driver's, before the type refuses it, as a
    /// read of the same name by its caller would be.
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] for a file anywhere else and
    /// [`Error::Writable`] for one another than root may write, which its
    /// caller reads instead; [`Error::Irregular`] for anything but a regular
    /// file;
    /// [`Error::Unopened`] and [`Error::Unread`] with the kernel's answer;
    /// [`Error::Unmapped`] with [`Errno::OVERFLOW`] for a size no mapping
    /// can have.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| Error::Unopened(io(&error)))?;
        let file = OwnedFd::from(file);
        let status = Status::of(file.as_fd());
        Self::judged(file, status, || record(Path::new(VERIFIED_LAYER)))
    }

    /// `file`, whose status the kernel answered `status`, the record of the
    /// verified layer read by `layer`: a read-only file, or the refusal
    /// [`open`](Self::open) answers. A record that could not be read, for
    /// whatever reason, or is none, verifies nothing.
    fn judged(
        file: OwnedFd,
        status: Result<Status, Errno>,
        layer: impl FnOnce() -> Result<Vec<u8>, Errno>,
    ) -> Result<Self, Error> {
        let status = status.map_err(Error::Unread)?;
        let device = status.device;
        if layer().ok().and_then(|text| recorded(&text)) != Some(device) {
            return Err(Error::Unverified { device });
        }
        let found = status.mode & libc::S_IFMT;
        if found != libc::S_IFREG {
            return Err(Error::Irregular { found });
        }
        let (owner, mode) = (status.owner, status.mode);
        if owner != ROOT || mode & WRITTEN_BY_OTHERS != 0 {
            return Err(Error::Writable { owner, mode });
        }
        Ok(Self {
            file,
            length: size(&status)?,
        })
    }
}

impl ReadOnly {
    /// `fcntl(F_GET_SEALS)`, `fstat(2)` and `mmap(2)`: the bytes of `file`, a
    /// memory file sealed against writing and shrinking, as long as it is
    /// once its seals are found. The descriptor may be closed once the
    /// mapping is made; the mapping keeps the file.
    ///
    /// # Errors
    ///
    /// [`Error::Unsealed`] for a memory file without both seals;
    /// [`Error::Unread`] with [`Errno::INVAL`] for a file that can carry no
    /// seals; [`Error::Unmapped`] with the kernel's answer.
    #[doc(alias = "mmap")]
    pub fn of_memory_file(file: impl AsFd) -> Result<Self, Error> {
        let file = file.as_fd();
        let length = sealed_length(crate::file::get_seals(file), || Status::of(file))?;
        Self::unchanging(file, length)
    }

    /// `mmap(2)`: the bytes of `file`, a regular file of the verified layer,
    /// as [`ReadOnlyFile::open`] opened it.
    ///
    /// # Errors
    ///
    /// [`Error::Unmapped`] with the kernel's answer.
    #[doc(alias = "mmap")]
    pub fn of_file(file: &ReadOnlyFile) -> Result<Self, Error> {
        Self::unchanging(file.file.as_fd(), file.length)
    }

    /// The first `length` bytes of `file`, which this module checked
    /// unchanging: nothing mapped where `length` is nought, which `mmap`
    /// refuses.
    fn unchanging(file: BorrowedFd<'_>, length: usize) -> Result<Self, Error> {
        let Some(length) = NonZeroUsize::new(length) else {
            return Ok(Self::empty());
        };
        Self::of(Unchanging { file, length }).map_err(Error::Unmapped)
    }
}

/// The length of a memory file whose seals the kernel answered `seals`:
/// its status asked of `status` only once both seals are found, so that
/// the size it says can no longer fall.
fn sealed_length(
    seals: Result<u32, Errno>,
    status: impl FnOnce() -> Result<Status, Errno>,
) -> Result<usize, Error> {
    let missing = SEALS & !seals.map_err(Error::Unread)?;
    if missing != 0 {
        return Err(Error::Unsealed { missing });
    }
    size(&status().map_err(Error::Unread)?)
}

/// The record of the verified layer in the file `path` names, as
/// [`shown`] reads it, where that file is a regular file root alone may
/// write: a record another user could write -- a file of theirs bound over
/// the name in a mount namespace of their own, say -- could name the
/// device of a file system that says root's files while its bytes change,
/// and is refused, [`Errno::PERM`], as no record.
fn record(path: &Path) -> Result<Vec<u8>, Errno> {
    let (status, bytes) = shown(path)?;
    if rooted(&status) {
        Ok(bytes)
    } else {
        Err(Errno::PERM)
    }
}

/// Whether `status` is that of a regular file root alone may write.
const fn rooted(status: &Status) -> bool {
    status.mode & libc::S_IFMT == libc::S_IFREG
        && status.owner == ROOT
        && status.mode & WRITTEN_BY_OTHERS == 0
}

/// What `fstat(2)` says of the file `path` names, and its first [`RECORD`]
/// bytes, by one `read(2)`: a record in memory, written whole before
/// anything reads it, is read whole by the first.
fn shown(path: &Path) -> Result<(Status, Vec<u8>), Errno> {
    let mut file = std::fs::File::open(path).map_err(|error| io(&error))?;
    let status = Status::of(file.as_fd())?;
    let mut bytes = vec![0; RECORD];
    let read = file.read(&mut bytes).map_err(|error| io(&error))?;
    bytes.truncate(read);
    Ok((status, bytes))
}

/// The size `status` says, as a length of memory: one no length holds --
/// past `i64::MAX`, which is `isize::MAX` on the one target atomos builds
/// for (x86-64) -- is refused as `mmap` refuses a length past the address
/// space (`EOVERFLOW`).
fn size(status: &Status) -> Result<usize, Error> {
    i64::try_from(status.size)
        .ok()
        .and_then(|size| usize::try_from(size).ok())
        .ok_or(Error::Unmapped(Errno::OVERFLOW))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::sync::atomic::Ordering;

    use proptest::prelude::{any, prop_assert, prop_assert_eq};
    use proptest::proptest;

    use super::{
        Area, AreaKind, Attach, Bytes, Error, Kind, Longs, Part, ReadOnlyFile, Segment, Status,
        Words, map,
    };
    use crate::Errno;

    /// A file of `length` bytes, all nought, in a directory of the test's
    /// own, opened for reading and writing.
    fn file(length: u64) -> (tempfile::TempDir, File) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("mapped"))
            .expect("made");
        file.set_len(length).expect("sized");
        (directory, file)
    }

    /// The protection `/proc/self/maps` gives the page at `address`, as its
    /// four letters: none where nothing is mapped there.
    fn protection_at(address: usize) -> Option<String> {
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the process's mappings");
        maps.lines().find_map(|line| {
            let (range, rest) = line.split_once(' ')?;
            let (start, end) = range.split_once('-')?;
            let start = usize::from_str_radix(start, 16).ok()?;
            let end = usize::from_str_radix(end, 16).ok()?;
            (start..end)
                .contains(&address)
                .then(|| rest.split(' ').next().unwrap_or_default().to_owned())
        })
    }

    /// Verifies: SC-19. Technique: state-transition. Oracle: mmap(2), the
    /// kernel's `/proc/self/maps`.
    ///
    /// The asked kind maps new memory readable and writable, or a file or
    /// new memory readable and runnable -- never both --, private, where
    /// nothing of the process was: beside another mapping, never over it;
    /// nothing of it is reached, and its drop unmaps its own pages alone,
    /// the mapping beside it keeping its pages and protection throughout. A
    /// file not open for reading is refused by the kernel.
    #[test]
    fn the_asked_kind_maps_beside_what_is_mapped_and_is_reached_by_nothing() {
        let written = || Kind::Asked {
            file: None,
            runnable: false,
        };
        let beside = map(4096, written()).expect("new memory");
        let own = map(4096, written()).expect("new memory");
        assert!(
            own.address().abs_diff(beside.address()) >= 4096,
            "{:#x} over {:#x}",
            own.address(),
            beside.address()
        );
        assert_eq!(protection_at(own.address()).as_deref(), Some("rw-p"));
        assert_eq!(own.reached().1, 0);
        let own_at = own.address();
        drop(own);
        assert_ne!(protection_at(own_at).as_deref(), Some("rw-p"));
        assert_eq!(protection_at(beside.address()).as_deref(), Some("rw-p"));
        let program = File::open(std::env::current_exe().expect("the test's program"))
            .expect("the program opened");
        for file in [Some(program.as_fd()), None] {
            let runnable = map(
                4096,
                Kind::Asked {
                    file,
                    runnable: true,
                },
            )
            .expect("mapped to be run");
            assert_eq!(
                protection_at(runnable.address()).as_deref(),
                Some("r-xp"),
                "{file:?}"
            );
        }
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let written_alone = File::options()
            .write(true)
            .create_new(true)
            .open(directory.path().join("written"))
            .expect("a file open for writing alone");
        written_alone.set_len(4096).expect("a page long");
        assert_eq!(
            map(
                4096,
                Kind::Asked {
                    file: Some(written_alone.as_fd()),
                    runnable: true,
                },
            )
            .err(),
            Some(Errno::ACCESS)
        );
    }

    /// A part of `length` bytes from `offset`, reached as `kind`.
    const fn part(offset: usize, length: usize, kind: AreaKind) -> Part {
        Part {
            offset,
            length,
            kind,
        }
    }

    /// The areas of the layout the tests split a page into: bytes from 0
    /// for 16, 32-bit words from 16 for 8, 64-bit words from 24 for 8, and
    /// bytes from 32 to the page's end.
    fn layout() -> [Part; 4] {
        [
            part(0, 16, AreaKind::Bytes),
            part(16, 8, AreaKind::Words),
            part(24, 8, AreaKind::Longs),
            part(32, 4096 - 32, AreaKind::Bytes),
        ]
    }

    /// `areas` as the layout's: bytes, words, longs, bytes.
    fn laid(areas: Vec<Area>) -> (Bytes, Words, Longs, Bytes) {
        match <[Area; 4]>::try_from(areas).expect("four areas") {
            [
                Area::Bytes(head),
                Area::Words(words),
                Area::Longs(longs),
                Area::Bytes(rest),
            ] => (head, words, longs, rest),
            other => panic!("not the layout's areas: {other:?}"),
        }
    }

    /// Verifies: SC-19. Technique: partition -- mapped writable and
    /// read-only. Oracle: observation -- what one shared mapping of a file
    /// writes, another of the same file reads, by copies and by atomic
    /// words, each in an area of its own, and one mapped read-only is never
    /// written.
    #[test]
    fn what_one_shared_mapping_writes_another_of_the_same_file_reads() {
        let (_directory, file) = file(8192);
        let shared = |writable| Kind::Shared {
            file: file.as_fd(),
            offset: 0,
            writable,
        };
        let one = map(8192, shared(true)).expect("mapped");
        let other = map(4096, shared(true)).expect("mapped");
        let read_only = map(4096, shared(false)).expect("mapped");
        assert_eq!((one.mapped(), read_only.mapped()), (8192, 4096));
        let (one_head, one_words, one_longs, _) = laid(one.split(&layout()).expect("split"));
        let (_, other_words, other_longs, _) = laid(other.split(&layout()).expect("split"));
        one_head.write(10, b"abc").expect("written");
        one_words
            .word(4)
            .expect("a word")
            .store(7, Ordering::SeqCst);
        assert_eq!(
            other_words.word(4).expect("a word").load(Ordering::SeqCst),
            7
        );
        one_longs
            .long(0)
            .expect("a long")
            .store(u64::MAX, Ordering::SeqCst);
        assert_eq!(
            other_longs.long(0).expect("a long").load(Ordering::SeqCst),
            u64::MAX
        );
        // Mapped read-only, it is never written: no area of words, which
        // may be, and no copy into its bytes.
        assert_eq!(
            map(4096, shared(false))
                .expect("mapped")
                .split(&[part(16, 8, AreaKind::Words)])
                .err(),
            Some(Errno::PERM)
        );
        assert_eq!(
            map(4096, shared(false))
                .expect("mapped")
                .split(&[part(24, 8, AreaKind::Longs)])
                .err(),
            Some(Errno::PERM)
        );
        let Ok(Ok([Area::Bytes(read_only)])) = read_only
            .split(&[part(0, 4096, AreaKind::Bytes)])
            .map(<[Area; 1]>::try_from)
        else {
            panic!("one area of bytes");
        };
        let mut read = [0; 3];
        read_only.read(10, &mut read).expect("read");
        assert_eq!(&read, b"abc");
        assert_eq!(read_only.write(10, b"x"), Err(Errno::PERM));
    }

    /// Verifies: SC-19. Technique: boundary, partition. Oracle:
    /// specification -- a mapping is split only into parts that lie within
    /// what it may reach, are aligned to their access's size and overlap no
    /// other; a reservation, which may be reached nowhere, into none; and
    /// what one area holds, another of the same mapping does not reach.
    #[test]
    fn a_mapping_is_split_only_into_disjoint_areas_of_one_access_each() {
        let (_directory, file) = file(4096);
        let shared = || {
            map(
                4096,
                Kind::Shared {
                    file: file.as_fd(),
                    offset: 0,
                    writable: true,
                },
            )
            .expect("mapped")
        };
        for (parts, refused) in [
            (vec![part(0, 0, AreaKind::Bytes)], "empty"),
            (vec![part(4088, 16, AreaKind::Bytes)], "past the end"),
            (vec![part(usize::MAX - 7, 8, AreaKind::Longs)], "wrapping"),
            (vec![part(4, 8, AreaKind::Bytes)], "bytes off 8"),
            (vec![part(0, 12, AreaKind::Bytes)], "bytes ending off 8"),
            (vec![part(4, 8, AreaKind::Longs)], "longs off 8"),
            (vec![part(2, 4, AreaKind::Words)], "words off 4"),
            (vec![part(0, 6, AreaKind::Words)], "words ending off 4"),
            (
                vec![part(0, 16, AreaKind::Bytes), part(8, 4, AreaKind::Words)],
                "words inside bytes",
            ),
            (
                vec![part(8, 8, AreaKind::Longs), part(0, 16, AreaKind::Bytes)],
                "bytes over longs",
            ),
            (
                vec![part(0, 8, AreaKind::Longs), part(4, 4, AreaKind::Words)],
                "a long's half as a word",
            ),
        ] {
            assert_eq!(
                shared().split(&parts).err(),
                Some(Errno::INVAL),
                "{refused}"
            );
        }
        let reservation = map(4096, Kind::Reservation).expect("reserved");
        assert_eq!(
            reservation.split(&[part(0, 8, AreaKind::Bytes)]).err(),
            Some(Errno::INVAL)
        );
        let (head, words, longs, rest) = laid(shared().split(&layout()).expect("split"));
        assert_eq!(
            (head.length(), words.length(), longs.length(), rest.length()),
            (16, 8, 8, 4064)
        );
        head.write(8, &[0xff; 8]).expect("written");
        assert_eq!(words.word(0).expect("a word").load(Ordering::SeqCst), 0);
        words
            .word(0)
            .expect("a word")
            .store(u32::MAX, Ordering::SeqCst);
        let mut read = [0; 16];
        head.read(0, &mut read).expect("read");
        assert_eq!(read, [[0; 8], [0xff; 8]].concat().as_slice());
        // Nothing lies past the last area's end, and no area outlives the
        // mapping: dropping all but one keeps it mapped for that one.
        drop((head, words, longs));
        rest.write(4064 - 1, b"x").expect("written");
        assert_eq!(rest.write(4064, b"x"), Err(Errno::INVAL));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: SC-19. Technique: property, boundary. Oracle:
        /// specification -- a run of any start and length within a mapping,
        /// its unaligned head and tail and its aligned words alike, is
        /// written and read back whole, by another mapping of the same
        /// file too, and not a byte around it changes.
        #[test]
        fn a_run_is_copied_whole_whatever_its_alignment(
            at in 0..256_usize,
            length in 0..300_usize,
            seed in any::<u8>(),
        ) {
            let (_directory, file) = file(4096);
            let shared = || Kind::Shared {
                file: file.as_fd(),
                offset: 0,
                writable: true,
            };
            let whole = [part(0, 4096, AreaKind::Bytes)];
            let bytes = |mapping: super::Mapping| match mapping
                .split(&whole)
                .map(<[Area; 1]>::try_from)
            {
                Ok(Ok([Area::Bytes(bytes)])) => bytes,
                _ => panic!("one area of bytes"),
            };
            let one = bytes(map(4096, shared()).expect("mapped"));
            let other = bytes(map(4096, shared()).expect("mapped"));
            let run: Vec<u8> = (0..length)
                .map(|index| (u8::try_from(index % 251).expect("below 251") ^ seed) | 1)
                .collect();
            one.write(at, &run).expect("written");
            let mut read = vec![0; at + length + 8];
            other.read(0, &mut read).expect("read");
            prop_assert_eq!(&read[at..at + length], run.as_slice());
            prop_assert!(read[..at].iter().all(|byte| *byte == 0));
            prop_assert!(read[at + length..].iter().all(|byte| *byte == 0));
        }
    }

    /// Verifies: SC-19. Technique: boundary. Oracle: specification --
    /// nothing past a mapping nor a word out of line is reached, and an
    /// offset no file holds, or one the kernel refuses, maps nothing.
    #[test]
    fn nothing_past_a_mapping_nor_a_word_out_of_line_is_reached() {
        let (_directory, file) = file(4096);
        let shared = |offset| Kind::Shared {
            file: file.as_fd(),
            offset,
            writable: true,
        };
        let areas = map(4096, shared(0))
            .expect("mapped")
            .split(&[
                part(0, 4080, AreaKind::Bytes),
                part(4080, 8, AreaKind::Words),
                part(4088, 8, AreaKind::Longs),
            ])
            .map(<[Area; 3]>::try_from);
        let Ok(Ok([Area::Bytes(run), Area::Words(words), Area::Longs(longs)])) = areas else {
            panic!("bytes, words and longs");
        };
        let mut byte = [0; 1];
        assert!(run.read(4079, &mut byte).is_ok());
        assert_eq!(run.read(4080, &mut byte), Err(Errno::INVAL));
        assert_eq!(run.read(usize::MAX, &mut byte), Err(Errno::INVAL));
        assert_eq!(run.write(4079, b"ab"), Err(Errno::INVAL));
        assert_eq!(words.word(4).map(|_| ()), Ok(()));
        assert_eq!(words.word(2).err(), Some(Errno::INVAL));
        assert_eq!(words.word(8).err(), Some(Errno::INVAL));
        assert_eq!(longs.long(4).err(), Some(Errno::INVAL));
        assert_eq!(longs.long(8).err(), Some(Errno::INVAL));
        assert_eq!(map(16, shared(u64::MAX)).err(), Some(Errno::INVAL));
        assert_eq!(map(16, shared(1)).err(), Some(Errno::INVAL));
    }

    /// The lines of this process's `/proc/self/maps`.
    fn maps() -> Vec<String> {
        std::fs::read_to_string("/proc/self/maps")
            .expect("this process's mappings")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The permissions of the mapping of this process that holds
    /// `address`, where one does: the kernel may show it merged with a
    /// neighbour of the same kind, which another test's thread made.
    fn permissions_at(address: usize) -> Option<String> {
        maps().into_iter().find_map(|line| {
            let mut fields = line.split(' ');
            let (start, end) = fields.next()?.split_once('-')?;
            let start = usize::from_str_radix(start, 16).ok()?;
            let end = usize::from_str_radix(end, 16).ok()?;
            (start..end)
                .contains(&address)
                .then(|| fields.next().map(str::to_owned))
                .flatten()
        })
    }

    /// Verifies: SC-19, SC-3. Technique: boundary -- a buffer of a byte for
    /// each of the smallest pages, and one byte short. Oracle: observation
    /// (`/proc/self/maps`, `mincore(2)`) -- a file mapped shared and
    /// read-only is locked whole, every page of it then in memory, asked
    /// into a buffer checked to hold the answer, and unmapped once, by its
    /// value's end; its bytes are reached by nothing.
    #[test]
    fn a_file_mapped_shared_is_locked_asked_and_unmapped_with_its_value() {
        let (directory, file) = file(3 * 4096 + 1);
        let mapping = map(
            3 * 4096 + 1,
            Kind::Shared {
                file: file.as_fd(),
                offset: 0,
                writable: false,
            },
        )
        .expect("mapped");
        drop(file);
        assert_eq!(mapping.mapped(), 3 * 4096 + 1);
        mapping.lock().expect("locked");
        // Locked, every page is in memory; a buffer of a byte for each of
        // the smallest pages holds what the kernel says, and more is taken.
        let mut pages = vec![0; 5];
        mapping.resident(&mut pages).expect("asked");
        let pages_of_the_machine =
            (3 * 4096 + 1_usize).div_ceil(crate::memory::page_size().expect("the page's size"));
        assert!(
            pages[..pages_of_the_machine]
                .iter()
                .all(|page| page & 1 == 1),
            "{pages:?}"
        );
        // One byte short is refused before the kernel is asked.
        assert_eq!(mapping.resident(&mut [0; 3]), Err(Errno::INVAL));
        let path = directory.path().join("mapped");
        let path = path.to_str().expect("a path of UTF-8");
        let mapped = || maps().iter().any(|line| line.ends_with(path));
        assert!(mapped(), "not mapped:\n{}", maps().join("\n"));
        drop(mapping);
        assert!(!mapped(), "still mapped:\n{}", maps().join("\n"));
    }

    /// Verifies: SC-19, SC-3. Technique: partition -- the pages of a file
    /// nothing brought in, and the one page of them a write touched.
    /// Oracle: observation by effect (`mincore(2)` on a file mapped shared
    /// sees the file's own pages in memory, whoever brought them in) -- a
    /// file sized with nothing written has no page in memory, and a byte
    /// written into its second page brings that page in, and no other;
    /// asking brings none in.
    #[test]
    fn resident_counts_the_one_page_a_write_touched() {
        use std::os::unix::fs::FileExt as _;
        let page = crate::memory::page_size().expect("the page's size");
        // On shared memory's file system, whose pages are the page cache's
        // whatever file systems the machine has: a write there lays its
        // page in memory, which a file system of its own cache -- OpenZFS's
        // -- may not.
        let directory = tempfile::tempdir_in("/dev/shm").expect("a directory of the test's own");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("touched"))
            .expect("made");
        file.set_len(u64::try_from(3 * page).expect("a size"))
            .expect("sized");
        let mapping = map(
            3 * page,
            Kind::Shared {
                file: file.as_fd(),
                offset: 0,
                writable: false,
            },
        )
        .expect("mapped");
        let mut pages = vec![0; (3 * page).div_ceil(super::SMALLEST_PAGE)];
        let in_memory = |pages: &mut Vec<u8>| {
            mapping.resident(pages).expect("asked");
            pages[..3].iter().map(|page| page & 1).collect::<Vec<_>>()
        };
        assert_eq!(in_memory(&mut pages), [0, 0, 0]);
        file.write_all_at(&[7], u64::try_from(page + 1).expect("an offset"))
            .expect("touched");
        assert_eq!(in_memory(&mut pages), [0, 1, 0]);
        // Asked again, the answer is the same: asking brought nothing in.
        assert_eq!(in_memory(&mut pages), [0, 1, 0]);
    }

    /// Verifies: SC-19. Technique: partition -- a reservation, and a
    /// file mapped fixed inside one. Oracle: observation (`/proc/self/maps`)
    /// -- a reservation is untouchable and reached by nothing; the secret
    /// kind's file lies `guard` bytes into its own reservation, readable,
    /// writable and shared, the guards untouchable on either side, and only
    /// it is reached; the file is mapped no more once its value is gone; a
    /// guard that is no multiple of the page, and one no length holds, are
    /// refused. Another test's thread may map memory beside or, once it is
    /// gone, where a mapping of this one was, so each is found by the file
    /// it maps or the address it holds, never by an address alone being
    /// free.
    #[test]
    fn a_file_is_mapped_fixed_only_inside_the_reservation_its_own_call_made() {
        let page = crate::memory::page_size().expect("the page's size");
        let reservation = map(3 * page, Kind::Reservation).expect("reserved");
        let (start, length) = reservation.whole();
        assert_eq!(length, 3 * page);
        assert_eq!(permissions_at(start.addr()).as_deref(), Some("---p"));
        assert_eq!(
            reservation.split(&[part(0, 8, AreaKind::Bytes)]).err(),
            Some(Errno::INVAL)
        );
        let (directory, file) = file(u64::try_from(2 * page).expect("a size"));
        let named = directory.path().join("mapped");
        let named = named.to_str().expect("a path of the test's");
        let the_file_s = || {
            maps()
                .into_iter()
                .filter(|line| line.ends_with(named))
                .count()
        };
        let secret = map(
            2 * page,
            Kind::Secret {
                file: file.as_fd(),
                guard: page,
            },
        )
        .expect("mapped");
        let (whole, length) = secret.whole();
        let (reached, held) = secret.reached();
        assert_eq!((length, held), (4 * page, 2 * page));
        assert_eq!(reached.addr(), whole.addr() + page);
        for (at, permissions) in [
            (whole.addr(), "---p"),
            (reached.addr(), "rw-s"),
            (reached.addr() + 2 * page - 1, "rw-s"),
            (reached.addr() + 2 * page, "---p"),
            (whole.addr() + 4 * page - 1, "---p"),
        ] {
            assert_eq!(permissions_at(at).as_deref(), Some(permissions), "{at:x}");
        }
        assert_eq!(the_file_s(), 1);
        let Ok(Ok([Area::Bytes(secret)])) = secret
            .split(&[part(0, 2 * page, AreaKind::Bytes)])
            .map(<[Area; 1]>::try_from)
        else {
            panic!("one area of bytes");
        };
        secret.write(2 * page - 1, b"x").expect("written");
        assert_eq!(secret.write(2 * page, b"x"), Err(Errno::INVAL));
        let mut byte = [0; 1];
        secret.read(2 * page - 1, &mut byte).expect("read");
        assert_eq!(&byte, b"x");
        drop(secret);
        assert_eq!(the_file_s(), 0);
        let crooked = Kind::Secret {
            file: file.as_fd(),
            guard: 1,
        };
        assert_eq!(map(page, crooked).err(), Some(Errno::INVAL));
        let vast = Kind::Secret {
            file: file.as_fd(),
            guard: usize::MAX,
        };
        assert_eq!(map(page, vast).err(), Some(Errno::NOMEM));
    }

    /// `path` opened for reading, with its status.
    fn opened(path: &std::path::Path) -> (OwnedFd, Status) {
        let file = OwnedFd::from(File::open(path).expect("opened"));
        let status = Status::of(file.as_fd()).expect("its status");
        (file, status)
    }

    /// `path` opened for reading, with its status as root's file of the
    /// regular mode `mode` would show it -- what a file of the verified
    /// layer says, which no build machine has -- and the record that names
    /// its device.
    fn as_roots(
        path: &std::path::Path,
        mode: u32,
    ) -> (OwnedFd, Status, impl FnOnce() -> Result<Vec<u8>, Errno>) {
        let (file, status) = opened(path);
        let device = status.device;
        let status = Status {
            owner: 0,
            mode: libc::S_IFREG | mode,
            ..status
        };
        (file, status, move || {
            Ok(super::layer_record(device).into_bytes())
        })
    }

    /// Verifies: SC-20. Technique: decision-table, fault-injection. Oracle: specification.
    ///
    /// A memory file's seals are judged before its size is asked: each rule
    /// of the two conditions, `WRITE` and `SHRINK` -- neither, one, the
    /// other, both -- and `F_SEAL_FUTURE_WRITE` in `WRITE`'s place, which
    /// leaves a writable mapping made before it writable, refused as
    /// lacking `WRITE`, the size never asked where one lacks; and where the
    /// kernel fails either question, its answer is said. Real memory files
    /// are asked in atomos-syscall's `tests/mapping.rs`, which makes them.
    #[test]
    fn a_memory_file_s_status_is_asked_only_after_its_seals_and_each_failure_said() {
        let (write, shrink, grow, seal, future) = (
            libc::F_SEAL_WRITE.cast_unsigned(),
            libc::F_SEAL_SHRINK.cast_unsigned(),
            libc::F_SEAL_GROW.cast_unsigned(),
            libc::F_SEAL_SEAL.cast_unsigned(),
            libc::F_SEAL_FUTURE_WRITE.cast_unsigned(),
        );
        let sized = || {
            Ok(Status {
                device: 1,
                owner: 0,
                mode: 0,
                size: 5,
            })
        };
        let unasked = || -> Result<Status, Errno> { panic!("the status asked before the seals") };
        for (seals, missing) in [
            (0, super::SEALS),
            (shrink | grow, write),
            (write, shrink),
            (future | shrink, write),
        ] {
            assert_eq!(
                super::sealed_length(Ok(seals), unasked),
                Err(Error::Unsealed { missing }),
                "{seals:#x}"
            );
        }
        assert_eq!(super::sealed_length(Ok(write | shrink), sized), Ok(5));
        assert_eq!(
            super::sealed_length(Ok(write | shrink | grow | seal), sized),
            Ok(5)
        );
        assert_eq!(
            super::sealed_length(Err(Errno::BADF), unasked),
            Err(Error::Unread(Errno::BADF))
        );
        assert_eq!(
            super::sealed_length(Ok(super::SEALS), || Err(Errno::IO)),
            Err(Error::Unread(Errno::IO))
        );
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// A plain file is no memory file to map: one of a file system that
    /// can carry no seals is answered `EINVAL`, and one of `tmpfs`, which
    /// says it is sealed against sealing alone, lacks both seals. A file of
    /// `/proc`, which can carry none, is refused with the kernel's answer,
    /// `EINVAL`.
    #[test]
    fn a_file_that_carries_no_seals_is_refused_with_the_kernel_s_answer() {
        let (_directory, plain) = file(16);
        let refused = super::ReadOnly::of_memory_file(&plain).map(drop);
        assert!(
            matches!(
                refused,
                Err(Error::Unread(Errno::INVAL)
                    | Error::Unsealed {
                        missing: super::SEALS
                    })
            ),
            "{refused:?}"
        );
        let status = File::open("/proc/self/status").expect("this process's status");
        assert_eq!(
            super::ReadOnly::of_memory_file(&status).map(drop),
            Err(Error::Unread(Errno::INVAL))
        );
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// A file off the verified root is refused by what the kernel says of
    /// it, whether its mount is writable or not: the test's own directory's
    /// file and `/proc`'s, whose mount is never written through, and the
    /// build machine's root's, read-only or not -- a machine with no record
    /// of a verified layer, as a build machine is; and a name with nothing
    /// there is the kernel's refusal to open it.
    #[test]
    fn a_file_off_the_verified_root_is_refused_and_read_instead() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let path = directory.path().join("font");
        std::fs::write(&path, b"glyphs").expect("a file");
        let device = |path: &std::path::Path| opened(path).1.device;
        for path in [
            path.as_path(),
            std::path::Path::new("/proc/self/status"),
            std::path::Path::new("/etc/os-release"),
        ] {
            assert_eq!(
                ReadOnlyFile::open(path).map(drop),
                Err(Error::Unverified {
                    device: device(path)
                }),
                "{}",
                path.display()
            );
        }
        assert_eq!(
            ReadOnlyFile::open(&directory.path().join("missing")).map(drop),
            Err(Error::Unopened(Errno::NOENT))
        );
    }

    /// Verifies: SC-20, SC-21. Technique: decision-table. Oracle: specification.
    ///
    /// A file -- root's, and writable by no other -- is a read-only file
    /// only where the record of the verified layer names its own device,
    /// and regular -- each condition's row beside the one where all hold,
    /// which differs from it in that condition alone and in the outcome --
    /// and its mapping is then its bytes:
    ///
    /// - a file on any other device -- the writable layer's among them -- is
    ///   one the record does not name: read, not mapped;
    /// - a machine without the record (`ENOENT`), and a process that cannot
    ///   read it (`EACCES`), read and never map;
    /// - a record not written as [`super::layer_record`] writes it -- no
    ///   line's end, a sign, a word, a third number -- names nothing;
    /// - a directory, which `/` says by the overlay's own device, is no
    ///   regular file.
    ///
    /// The build machines have no verified layer, so the judgement is held
    /// here by what the record and the kernel would say; a booted image
    /// says it for every file of its image (the QEMU claim
    /// `desktop:fonts/mapped`).
    #[test]
    fn a_file_is_mapped_only_as_a_regular_file_of_the_recorded_layer() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let path = directory.path().join("font");
        std::fs::write(&path, b"glyphs").expect("a file");
        let (file, status, named) = as_roots(&path, 0o644);
        let device = status.device;
        let read_only = ReadOnlyFile::judged(file, Ok(status), named).expect("judged");
        assert_eq!(read_only.length, 6);
        let mapping = super::ReadOnly::of_file(&read_only).expect("mapped");
        assert_eq!(&*mapping, b"glyphs");
        let copied_up = move || Ok(super::layer_record(device + 1).into_bytes());
        let (major, minor) = (libc::major(device), libc::minor(device));
        let records: [&dyn Fn() -> Result<Vec<u8>, Errno>; 8] = [
            &copied_up,
            &|| Err(Errno::NOENT),
            &|| Err(Errno::ACCESS),
            &|| Ok(format!("{major}:{minor}").into_bytes()),
            &|| Ok(format!("+{major}:{minor}\n").into_bytes()),
            &|| Ok(format!("{major}:{minor}:0\n").into_bytes()),
            &|| Ok(b"root\n".to_vec()),
            &|| Ok(format!("{major}:{minor}\n\n").into_bytes()),
        ];
        for (row, record) in records.into_iter().enumerate() {
            let (file, status, _) = as_roots(&path, 0o644);
            assert_eq!(
                ReadOnlyFile::judged(file, Ok(status), record).map(drop),
                Err(Error::Unverified { device }),
                "row {row}"
            );
        }
        let (file, status) = opened(directory.path());
        let its_own = move || Ok(super::layer_record(status.device).into_bytes());
        assert_eq!(
            ReadOnlyFile::judged(file, Ok(status), its_own).map(drop),
            Err(Error::Irregular {
                found: libc::S_IFDIR
            })
        );
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification (the
    /// coordinator's ruling D-20261227-1526-33).
    ///
    /// A file on the recorded layer is mapped only where root alone may
    /// write it, as `fstat(2)` says of the open descriptor: root's, and
    /// writable by neither its group nor others -- modes 644, 444, 755 and
    /// 600 are mapped. Each way another may write it is read, not mapped,
    /// the refusal naming owner and mode: another owner; its group, others,
    /// or both allowed to write -- and an access control list that grants a
    /// named user writing, which the kernel shows in the group's bits, as
    /// the list's mask (held by atomos-syscall's `tests/mapping.rs`), is
    /// refused as the group's writing is.
    #[test]
    fn a_file_of_the_recorded_layer_is_mapped_only_where_root_alone_may_write_it() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let path = directory.path().join("font");
        std::fs::write(&path, b"glyphs").expect("a file");
        for mode in [0o644, 0o444, 0o755, 0o600] {
            let (file, status, named) = as_roots(&path, mode);
            let read_only = ReadOnlyFile::judged(file, Ok(status), named);
            assert_eq!(read_only.map(|file| file.length), Ok(6), "{mode:o}");
        }
        for mode in [0o664, 0o646, 0o666, 0o620, 0o602] {
            let (file, status, named) = as_roots(&path, mode);
            assert_eq!(
                ReadOnlyFile::judged(file, Ok(status), named).map(drop),
                Err(Error::Writable {
                    owner: 0,
                    mode: libc::S_IFREG | mode
                }),
                "{mode:o}"
            );
        }
        let (file, status, named) = as_roots(&path, 0o644);
        let another = Status {
            owner: 65_534,
            ..status
        };
        assert_eq!(
            ReadOnlyFile::judged(file, Ok(another), named).map(drop),
            Err(Error::Writable {
                owner: 65_534,
                mode: libc::S_IFREG | 0o644
            })
        );
    }

    /// Verifies: SC-20. Technique: fault-injection. Oracle: specification.
    ///
    /// Where the kernel fails the question of a named file's status, its
    /// answer is said, and the record is not read without it; a size no
    /// length holds is refused as `mmap` refuses it.
    #[test]
    fn a_named_file_s_failed_question_is_said_and_nothing_judged_without_it() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let path = directory.path().join("font");
        std::fs::write(&path, b"glyphs").expect("a file");
        let (file, _) = opened(&path);
        let unasked = || -> Result<Vec<u8>, Errno> { panic!("the record read without a status") };
        assert_eq!(
            ReadOnlyFile::judged(file, Err(Errno::IO), unasked).map(drop),
            Err(Error::Unread(Errno::IO))
        );
        let (file, status, named) = as_roots(&path, 0o644);
        let vast = Status {
            size: u64::MAX,
            ..status
        };
        assert_eq!(
            ReadOnlyFile::judged(file, Ok(vast), named).map(drop),
            Err(Error::Unmapped(Errno::OVERFLOW))
        );
        assert_eq!(
            Status::of(opened(&path).0.as_fd()).map(|status| status.size),
            Ok(6)
        );
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// The record is read by one read of its file, at most as many bytes as
    /// its longest line and more: a record read whole, and a longer file
    /// cut, which then names nothing. It is the kernel's way of showing a
    /// device's numbers, `<major>:<minor>` -- `/proc`'s `0:N`, and a disk's
    /// as `/sys` shows it.
    #[test]
    fn the_record_is_read_by_one_read_and_written_as_the_kernel_shows_a_device() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let record = directory.path().join("verified-layer");
        std::fs::write(&record, b"0:27\n").expect("a file");
        assert_eq!(
            super::shown(&record).map(|(_, bytes)| bytes),
            Ok(b"0:27\n".to_vec())
        );
        std::fs::write(&record, [b'7'; 300]).expect("a file");
        assert_eq!(super::shown(&record).map(|(_, bytes)| bytes.len()), Ok(64));
        assert_eq!(
            super::shown(&directory.path().join("none")).map(drop),
            Err(Errno::NOENT)
        );
        assert_eq!(super::layer_record(libc::makedev(0, 27)), "0:27\n");
        assert_eq!(
            super::layer_record(libc::makedev(259, 1_048_575)),
            "259:1048575\n"
        );
        assert_eq!(super::VERIFIED_LAYER, "/run/atomos/verified-layer");
    }

    /// Verifies: SC-20. Technique: decision-table. Oracle: specification.
    ///
    /// A record is read only from a regular file root alone may write:
    /// each rule -- root's and written by none but root, another's, its
    /// group's or others' to write, and no regular file -- and a record of
    /// the test's own file, which is no root's on a build machine, is
    /// refused as none.
    #[test]
    fn a_record_is_read_only_of_a_regular_file_root_alone_may_write() {
        let status = |owner, mode| Status {
            device: 1,
            owner,
            mode,
            size: 5,
        };
        let regular = libc::S_IFREG;
        assert!(super::rooted(&status(0, regular | 0o644)));
        assert!(super::rooted(&status(0, regular | 0o444)));
        for (owner, mode) in [
            (1000, regular | 0o644),
            (0, regular | 0o664),
            (0, regular | 0o646),
            (0, libc::S_IFDIR | 0o755),
            (0, libc::S_IFIFO | 0o644),
        ] {
            assert!(!super::rooted(&status(owner, mode)), "{owner} {mode:o}");
        }
        let directory = tempfile::tempdir().expect("a test's directory");
        let record = directory.path().join("verified-layer");
        std::fs::write(&record, b"0:27\n").expect("a file");
        let (shown, _) = super::shown(&record).expect("its status and bytes");
        let wanted = if super::rooted(&shown) {
            Ok(b"0:27\n".to_vec())
        } else {
            Err(Errno::PERM)
        };
        assert_eq!(super::record(&record), wanted);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: SC-20. Technique: property. Oracle: specification.
        ///
        /// Every device's record names that device and no other, read back.
        #[test]
        fn every_device_s_record_names_it_and_no_other(major in any::<u32>(), minor in any::<u32>()) {
            let device = libc::makedev(major, minor);
            let record = super::layer_record(device);
            prop_assert_eq!(super::recorded(record.as_bytes()), Some(device));
            prop_assert_eq!(super::recorded(record.trim_end().as_bytes()), None);
        }
    }

    /// The code the act of write-xor-execute writes, `mov eax, 42; ret`.
    const CODE: &[u8; 6] = b"\xb8\x2a\x00\x00\x00\xc3";

    /// Verifies: SC-19. Technique: partition -- a segment whose mode grants
    /// executing it, one whose mode does not, and one of no length. Oracle:
    /// shmget(2), shmat(2) -- what one attach writes, another reads; an
    /// executable attach needs the segment's execute permission, `EACCES`
    /// without it, and reaches nothing; a segment of no length is `EINVAL`.
    #[test]
    fn a_segment_written_through_one_attach_is_attached_executable_through_another() {
        let bytes = |mapping: super::Mapping| match mapping
            .split(&[part(0, 4096, AreaKind::Bytes)])
            .map(<[Area; 1]>::try_from)
        {
            Ok(Ok([Area::Bytes(bytes)])) => bytes,
            _ => panic!("one area of bytes"),
        };
        let segment = Segment::private(4096, 0o700).expect("made");
        let written = bytes(segment.attach(Attach::Writable).expect("attached"));
        written.write(0, CODE).expect("written");
        let read = bytes(segment.attach(Attach::Writable).expect("attached"));
        let mut code = [0; 6];
        read.read(0, &mut code).expect("read");
        assert_eq!(&code, CODE);
        drop((written, read));
        let executable = segment
            .attach(Attach::Executable)
            .expect("attached executable");
        assert_eq!(executable.mapped(), 4096);
        assert_eq!(
            executable.split(&[part(0, 8, AreaKind::Bytes)]).err(),
            Some(Errno::INVAL)
        );
        let closed = Segment::private(4096, 0o600).expect("made");
        assert_eq!(closed.attach(Attach::Executable).err(), Some(Errno::ACCESS));
        assert_eq!(Segment::private(0, 0o700).err(), Some(Errno::INVAL));
    }
}
