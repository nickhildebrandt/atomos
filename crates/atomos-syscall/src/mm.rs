// SPDX-License-Identifier: Apache-2.0

//! Files mapped for reading: their bytes shared through the page cache
//! with every process that maps them, rather than copied into each one's
//! heap (the user interface library's fonts, font index, catalogues and
//! pictures; decision 0393).
//!
//! A mapping is a borrow of memory the kernel can change under it: a
//! `&[u8]` of a file another process writes would change while it is read,
//! which Rust's references forbid, and a file cut shorter would end the
//! reader with `SIGBUS` (the desktop's rulebook, R22.42). So only a file
//! whose bytes no process but one with root's rights can change is mapped
//! (SC-20), judged on the open descriptor, and anything else is read into
//! memory by its caller:
//!
//! - a memory file sealed against writing and shrinking
//!   ([`Mapping::of_memory_file`]): `F_SEAL_WRITE` and `F_SEAL_SHRINK`,
//!   read back from the kernel before its size is read and it is mapped.
//!   Seals are never taken off, and the kernel grants the write seal only
//!   while no mapping that could write is left, so once read they hold for
//!   the file's life. Its maker's other seals are its own affair: one that
//!   may still grow it changes nothing the mapping holds;
//! - a regular file of the verified layer that root alone may write
//!   ([`ReadOnlyFile::open`], [`Mapping::of_file`]): one whose device, as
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
//! ```
//! use std::io::Write as _;
//!
//! use atomos_syscall::fs::{self, MemfdFlags, SealFlags};
//! use atomos_syscall::mm::Mapping;
//!
//! let file = fs::memfd_create("table", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
//! let mut written = std::fs::File::from(file);
//! written.write_all(b"formats")?;
//! fs::fcntl_add_seals(&written, SealFlags::WRITE | SealFlags::SHRINK)?;
//! let mapping = Mapping::of_memory_file(&written)?;
//! assert_eq!(&*mapping, b"formats");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use crate::fs::{self, FileType, Mode, OFlags, SealFlags, Stat};
use crate::path::Argument;
use crate::raw::mm::Region;

/// Where atomos-init records the device by which `/` says the files of the
/// verified layer (decision 0061, amended 2026-12-27): [`layer_record`]'s
/// line, in a file root's alone to write, in the machine's runtime
/// directory, written before systemd starts.
pub const VERIFIED_LAYER: &str = "/run/atomos/verified-layer";

/// The seals a memory file carries before it is mapped: no byte of it
/// written, and none cut off its end, by any process, for its whole life.
const SEALS: SealFlags = SealFlags::WRITE.union(SealFlags::SHRINK);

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
    format!("{}:{}\n", fs::major(device), fs::minor(device))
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

/// Why a file is not mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The memory file lacks seals a mapping of it needs: its bytes could
    /// change, or its end move, under the mapping.
    #[error(
        "the memory file is not sealed against {missing:?}, so its bytes could change while mapped"
    )]
    Unsealed {
        /// The seals it lacks, of `WRITE` and `SHRINK`.
        missing: SealFlags,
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
    #[error("the file is a {found:?}, not a regular file")]
    Irregular {
        /// What it is.
        found: FileType,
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

/// A regular file of the verified layer that root alone may write, opened
/// for reading: a file whose bytes no process but one with root's rights
/// can change, and the one kind of named file a [`Mapping`] is made of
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
    /// waited on.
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
    pub fn open(path: impl Argument) -> Result<Self, Error> {
        let file = fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(Error::Unopened)?;
        let status = fs::fstat(&file);
        Self::judged(file, status, || shown(VERIFIED_LAYER))
    }

    /// `file`, whose status the kernel answered `status`, the record of the
    /// verified layer read by `layer`: a read-only file, or the refusal
    /// [`open`](Self::open) answers. A record that could not be read, for
    /// whatever reason, or is none, verifies nothing.
    fn judged(
        file: OwnedFd,
        status: Result<Stat, Errno>,
        layer: impl FnOnce() -> Result<Vec<u8>, Errno>,
    ) -> Result<Self, Error> {
        let status = status.map_err(Error::Unread)?;
        let device = status.st_dev;
        if layer().ok().and_then(|text| recorded(&text)) != Some(device) {
            return Err(Error::Unverified { device });
        }
        let found = FileType::from_raw_mode(status.st_mode);
        if found != FileType::RegularFile {
            return Err(Error::Irregular { found });
        }
        let (owner, mode) = (status.st_uid, status.st_mode);
        if owner != ROOT || mode & WRITTEN_BY_OTHERS != 0 {
            return Err(Error::Writable { owner, mode });
        }
        Ok(Self {
            file,
            length: size(&status)?,
        })
    }
}

/// A descriptor of a file whose first `length` bytes nothing changes while
/// it is open (SC-20): made only by this module's checks, and the one thing
/// `raw::mm` maps.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unchanging<'a> {
    /// The file.
    file: BorrowedFd<'a>,
    /// How many of its first bytes are mapped: its size, read after the
    /// check that keeps it from falling.
    length: NonZeroUsize,
}

impl Unchanging<'_> {
    /// The file's descriptor.
    pub(crate) fn descriptor(&self) -> BorrowedFd<'_> {
        self.file
    }

    /// How many of its first bytes are mapped.
    pub(crate) fn length(&self) -> NonZeroUsize {
        self.length
    }
}

/// A file's bytes, mapped readable and private: shared through the page
/// cache, lent as a slice for as long as the mapping is borrowed, and
/// unmapped (`munmap(2)`) when it is dropped (SC-21). An empty file maps
/// nothing, and its slice is empty.
///
/// It may be sent to and read from any thread: nothing changes its bytes.
#[derive(Debug)]
pub struct Mapping {
    /// The region mapped, where the file has bytes.
    region: Option<Region>,
}

impl Mapping {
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
        let length = sealed_length(fs::fcntl_get_seals(file), || fs::fstat(file))?;
        Self::of(file, length)
    }

    /// `mmap(2)`: the bytes of `file`, a regular file of the verified layer,
    /// as [`ReadOnlyFile::open`] opened it.
    ///
    /// # Errors
    ///
    /// [`Error::Unmapped`] with the kernel's answer.
    #[doc(alias = "mmap")]
    pub fn of_file(file: &ReadOnlyFile) -> Result<Self, Error> {
        Self::of(file.file.as_fd(), file.length)
    }

    /// The first `length` bytes of `file`, which this module checked
    /// unchanging: nothing mapped where `length` is nought, which `mmap`
    /// refuses.
    fn of(file: BorrowedFd<'_>, length: usize) -> Result<Self, Error> {
        let Some(length) = NonZeroUsize::new(length) else {
            return Ok(Self { region: None });
        };
        let region = Region::map(&Unchanging { file, length }).map_err(Error::Unmapped)?;
        Ok(Self {
            region: Some(region),
        })
    }
}

impl std::ops::Deref for Mapping {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.region.as_ref().map_or(&[], Region::bytes)
    }
}

impl AsRef<[u8]> for Mapping {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

/// The length of a memory file whose seals the kernel answered `seals`:
/// its status asked of `status` only once both seals are found, so that
/// the size it says can no longer fall.
fn sealed_length(
    seals: Result<SealFlags, Errno>,
    status: impl FnOnce() -> Result<Stat, Errno>,
) -> Result<usize, Error> {
    let missing = SEALS.difference(seals.map_err(Error::Unread)?);
    if !missing.is_empty() {
        return Err(Error::Unsealed { missing });
    }
    size(&status().map_err(Error::Unread)?)
}

/// The first [`RECORD`] bytes of the file `path` names, by one `read(2)`:
/// a record in memory, written whole before anything reads it, is read
/// whole by the first.
fn shown(path: impl Argument) -> Result<Vec<u8>, Errno> {
    let file = fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
    let mut bytes = vec![0; RECORD];
    let read = crate::io::read(&file, &mut bytes)?;
    bytes.truncate(read);
    Ok(bytes)
}

/// The size `status` says, as a length of memory: one no length holds is
/// refused as `mmap` refuses a length past the address space
/// (`EOVERFLOW`). A length is then at most `i64::MAX`, which is
/// `isize::MAX` on the one target atomos builds for (x86-64).
fn size(status: &Stat) -> Result<usize, Error> {
    usize::try_from(status.st_size).map_err(|_| Error::Unmapped(Errno::OVERFLOW))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof};
    use proptest::proptest;

    use super::{Error, Mapping, ReadOnlyFile, SEALS, Stat};
    use crate::fs::{self, CWD, FileType, MemfdFlags, Mode, SealFlags};

    /// A memory file of the name `name`, holding `bytes`, sealed with
    /// `seals`.
    fn sealed(name: &str, bytes: &[u8], seals: SealFlags) -> std::fs::File {
        let file = fs::memfd_create(name, MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
            .expect("a memory file");
        let mut file = std::fs::File::from(file);
        file.write_all(bytes).expect("its bytes");
        fs::fcntl_add_seals(&file, seals).expect("its seals");
        file
    }

    /// The lines of this process's `/proc/self/maps` that map the memory
    /// file `name`: its range, its permissions, its offset, its device, its
    /// inode, and `/memfd:<name> (deleted)`.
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
    fn named(what: &str) -> String {
        format!("atomos-syscall-mm-{what}")
    }

    /// `path` opened for reading, with its status.
    fn opened(path: &std::path::Path) -> (OwnedFd, Stat) {
        let file = OwnedFd::from(std::fs::File::open(path).expect("opened"));
        let status = fs::fstat(&file).expect("its status");
        (file, status)
    }

    /// `path` opened for reading, with its status as root's file of the
    /// regular mode `mode` would show it -- what a file of the verified
    /// layer says, which no build machine has -- and the record that names
    /// its device.
    fn as_roots(
        path: &std::path::Path,
        mode: u32,
    ) -> (OwnedFd, Stat, impl FnOnce() -> Result<Vec<u8>, Errno>) {
        let (file, status) = opened(path);
        let device = status.st_dev;
        let status = Stat {
            st_uid: 0,
            st_mode: libc::S_IFREG | mode,
            ..status
        };
        (file, status, move || {
            Ok(super::layer_record(device).into_bytes())
        })
    }

    /// Verifies: SC-20. Technique: decision-table. Oracle: specification.
    ///
    /// A memory file is mapped only with both seals, `WRITE` and `SHRINK`,
    /// whatever else it carries; each rule of the two conditions: neither,
    /// one, the other, both -- and `F_SEAL_FUTURE_WRITE` in `WRITE`'s
    /// place, which leaves a writable mapping made before it writable, is
    /// refused as lacking `WRITE`. A refusal names the seals missing.
    #[test]
    fn a_memory_file_is_mapped_only_sealed_against_writing_and_shrinking() {
        let future_write = SealFlags::from_bits_retain(libc::F_SEAL_FUTURE_WRITE.cast_unsigned());
        let rules = [
            (SealFlags::empty(), Err(Error::Unsealed { missing: SEALS })),
            (
                SealFlags::SHRINK | SealFlags::GROW,
                Err(Error::Unsealed {
                    missing: SealFlags::WRITE,
                }),
            ),
            (
                SealFlags::WRITE,
                Err(Error::Unsealed {
                    missing: SealFlags::SHRINK,
                }),
            ),
            (
                future_write | SealFlags::SHRINK,
                Err(Error::Unsealed {
                    missing: SealFlags::WRITE,
                }),
            ),
            (SEALS, Ok(b"bytes".as_slice())),
            (
                SEALS | SealFlags::GROW | SealFlags::SEAL,
                Ok(b"bytes".as_slice()),
            ),
        ];
        for (seals, wanted) in rules {
            let file = sealed("atomos-syscall-mm-seals", b"bytes", seals);
            let mapping = Mapping::of_memory_file(&file);
            assert_eq!(
                mapping.as_deref(),
                wanted.as_ref().map(|bytes| *bytes),
                "{seals:?}"
            );
        }
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// A file that can carry no seals at all -- one of `/proc`'s -- is no
    /// memory file to map: the kernel's answer to the question for its
    /// seals, `EINVAL`, is said.
    #[test]
    fn a_file_that_carries_no_seals_is_refused_with_the_kernel_s_answer() {
        let status = std::fs::File::open("/proc/self/status").expect("this process's status");
        assert_eq!(
            Mapping::of_memory_file(&status).map(drop),
            Err(Error::Unread(Errno::INVAL))
        );
    }

    /// Verifies: SC-20. Technique: fault-injection. Oracle: specification.
    ///
    /// Where the kernel fails a question of a memory file's, its answer is
    /// said, and a size is asked only once both seals are found: never
    /// where the seals could not be read, or lack one.
    #[test]
    fn a_memory_file_s_status_is_asked_only_after_its_seals_and_each_failure_said() {
        let unasked = || -> Result<Stat, Errno> { panic!("the status asked before the seals") };
        assert_eq!(
            super::sealed_length(Err(Errno::BADF), unasked),
            Err(Error::Unread(Errno::BADF))
        );
        assert_eq!(
            super::sealed_length(Ok(SealFlags::WRITE), unasked),
            Err(Error::Unsealed {
                missing: SealFlags::SHRINK
            })
        );
        assert_eq!(
            super::sealed_length(Ok(SEALS), || Err(Errno::IO)),
            Err(Error::Unread(Errno::IO))
        );
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// A file off the verified root is refused by what the kernel says of
    /// it, whether its mount is writable or not: the test's own directory's
    /// file and `/proc`'s, whose mount is never written through, and the
    /// build machine's root's, read-only or not -- a machine with no record
    /// of a verified layer, as a build machine is; a named pipe is opened
    /// without waiting for a
    /// writer and refused the same way; and a name with nothing there is
    /// the kernel's refusal to open it.
    #[test]
    fn a_file_off_the_verified_root_is_refused_and_read_instead() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let path = directory.path().join("font");
        std::fs::write(&path, b"glyphs").expect("a file");
        let device = fs::stat(&path).expect("its status").st_dev;
        assert_eq!(
            ReadOnlyFile::open(&path).map(drop),
            Err(Error::Unverified { device })
        );
        let pipe = directory.path().join("pipe");
        fs::mknodat(CWD, &pipe, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("a pipe");
        assert_eq!(
            ReadOnlyFile::open(&pipe).map(drop),
            Err(Error::Unverified { device })
        );
        assert_eq!(
            ReadOnlyFile::open(c"/proc/self/status").map(drop),
            Err(Error::Unverified {
                device: fs::stat(c"/proc/self/status").expect("its status").st_dev,
            })
        );
        assert_eq!(
            ReadOnlyFile::open(c"/etc/os-release").map(drop),
            Err(Error::Unverified {
                device: fs::stat(c"/etc/os-release").expect("its status").st_dev,
            })
        );
        assert_eq!(
            ReadOnlyFile::open(directory.path().join("missing")).map(drop),
            Err(Error::Unopened(Errno::NOENT))
        );
    }

    /// Verifies: SC-20, SC-21. Technique: decision-table. Oracle: specification.
    ///
    /// A file -- root's, and writable by no other -- is a read-only file
    /// only where the record of the verified layer names its own device,
    /// and regular -- each condition's row
    /// beside the one where all hold, which differs from it in that
    /// condition alone and in the outcome -- and its mapping is then its
    /// bytes:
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
        let device = status.st_dev;
        let read_only = ReadOnlyFile::judged(file, Ok(status), named).expect("judged");
        assert_eq!(read_only.length, 6);
        let mapping = Mapping::of_file(&read_only).expect("mapped");
        assert_eq!(&*mapping, b"glyphs");
        let copied_up = move || Ok(super::layer_record(device + 1).into_bytes());
        let (major, minor) = (fs::major(device), fs::minor(device));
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
        let its_own = move || Ok(super::layer_record(status.st_dev).into_bytes());
        assert_eq!(
            ReadOnlyFile::judged(file, Ok(status), its_own).map(drop),
            Err(Error::Irregular {
                found: FileType::Directory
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
    /// or both allowed to write; and an access control list that grants a
    /// named user writing, which the kernel shows in the group's bits, as
    /// the list's mask -- so the mode refuses it with no question of the
    /// list.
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
        let another = Stat {
            st_uid: 65_534,
            ..status
        };
        assert_eq!(
            ReadOnlyFile::judged(file, Ok(another), named).map(drop),
            Err(Error::Writable {
                owner: 65_534,
                mode: libc::S_IFREG | 0o644
            })
        );
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .expect("its mode, whatever the test's mask");
        let (_, before) = opened(&path);
        assert_eq!(before.st_mode & 0o777, 0o644, "the file as moded");
        // The named user is the file's own owner: the kernel refuses
        // (EINVAL) a list naming an ID the test's user namespace does not
        // map, and a namespace of the test's own maps that one ID alone.
        // A named user's entry needs the mask whoever it names.
        let granted = before.st_uid;
        fs::setxattr(&path, c"system.posix_acl_access", &granting(granted))
            .expect("an access control list granting a named user writing");
        let (file, status) = opened(&path);
        assert_eq!(
            fs::getxattr(&path, c"system.posix_acl_access").expect("the list read back"),
            granting(granted)
        );
        assert_eq!(
            status.st_mode & 0o070,
            0o060,
            "the list's mask is the group's bits"
        );
        let device = status.st_dev;
        let roots = Stat {
            st_uid: 0,
            ..status
        };
        let named = move || Ok(super::layer_record(device).into_bytes());
        assert_eq!(
            ReadOnlyFile::judged(file, Ok(roots), named).map(drop),
            Err(Error::Writable {
                owner: 0,
                mode: status.st_mode
            })
        );
    }

    /// An access control list as the kernel keeps it
    /// (`system.posix_acl_access`, version 2): its owner may read and
    /// write, the user `named` may read and write, its group and others
    /// may read, and its mask allows reading and writing.
    fn granting(named: u32) -> Vec<u8> {
        let undefined = u32::MAX;
        let entries: [(u16, u16, u32); 5] = [
            (0x01, 0o6, undefined),
            (0x02, 0o6, named),
            (0x04, 0o4, undefined),
            (0x10, 0o6, undefined),
            (0x20, 0o4, undefined),
        ];
        let mut list = 2_u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in entries {
            list.extend(tag.to_le_bytes());
            list.extend(permissions.to_le_bytes());
            list.extend(id.to_le_bytes());
        }
        list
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
        let negative = Stat {
            st_size: -1,
            ..status
        };
        assert_eq!(
            ReadOnlyFile::judged(file, Ok(negative), named).map(drop),
            Err(Error::Unmapped(Errno::OVERFLOW))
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
        assert_eq!(super::shown(&record).as_deref(), Ok(&b"0:27\n"[..]));
        std::fs::write(&record, [b'7'; 300]).expect("a file");
        assert_eq!(super::shown(&record).map(|bytes| bytes.len()), Ok(64));
        assert_eq!(
            super::shown(directory.path().join("none")),
            Err(Errno::NOENT)
        );
        assert_eq!(super::layer_record(libc::makedev(0, 27)), "0:27\n");
        assert_eq!(
            super::layer_record(libc::makedev(259, 1_048_575)),
            "259:1048575\n"
        );
        assert_eq!(super::VERIFIED_LAYER, "/run/atomos/verified-layer");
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

    /// Verifies: SC-20. Technique: partition. Oracle: observation.
    ///
    /// A mapping is readable and private, and no more: the kernel lists it
    /// `r--p`, neither writable nor executable, as no argument of this
    /// module can ask otherwise.
    #[test]
    fn a_mapping_is_readable_and_private_and_nothing_more() {
        let name = named("protection");
        let file = sealed(&name, &[7; 10_000], SEALS);
        let mapping = Mapping::of_memory_file(&file).expect("mapped");
        let lines = mapped(&name);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let permissions = lines[0].split(' ').nth(1).expect("its permissions");
        assert_eq!(permissions, "r--p");
        drop(mapping);
    }

    /// Verifies: SC-21. Technique: state-transition. Oracle: observation.
    ///
    /// A mapping lives as long as its value: mapped once it is made, its
    /// descriptor closed or not, and gone from the process's mappings once
    /// the value is dropped. An empty file maps nothing at all.
    #[test]
    fn a_mapping_is_gone_once_its_value_is_dropped() {
        let name = named("dropped");
        let file = sealed(&name, b"catalogue", SEALS);
        let mapping = Mapping::of_memory_file(&file).expect("mapped");
        drop(file);
        assert_eq!(mapped(&name).len(), 1);
        assert_eq!(&*mapping, b"catalogue");
        drop(mapping);
        assert_eq!(mapped(&name), Vec::<String>::new());
        let empty_name = named("empty");
        let empty = sealed(&empty_name, b"", SEALS);
        let nothing = Mapping::of_memory_file(&empty).expect("mapped");
        assert_eq!(nothing.as_ref(), b"");
        assert_eq!(mapped(&empty_name), Vec::<String>::new());
    }

    /// Verifies: SC-20, SC-21. Technique: scenario. Oracle: specification.
    ///
    /// A mapping is read on another thread than the one that made it and
    /// dropped there, and a file grown after it was mapped -- its maker
    /// left it free to grow -- leaves the bytes mapped as they were.
    #[test]
    fn a_mapping_is_read_and_dropped_on_another_thread_as_it_was_made() {
        let name = named("threads");
        let mut file = sealed(&name, b"frame", SEALS);
        let mapping = Mapping::of_memory_file(&file).expect("mapped");
        file.write_all(b"more").expect_err("sealed against writing");
        file.set_len(4096).expect("grown, as its seals allow");
        let read = std::thread::spawn(move || mapping.to_vec())
            .join()
            .expect("the thread's end");
        assert_eq!(read, b"frame");
        assert_eq!(mapped(&name), Vec::<String>::new());
    }

    /// The sizes a mapping is held over: nought, one byte, the bytes on
    /// either side of the first and second page's end and on them, and any
    /// up to five pages.
    fn sizes() -> impl Strategy<Value = usize> {
        let page = crate::system::page_size().expect("the page's size");
        prop_oneof![
            Just(0),
            Just(1),
            Just(page - 1),
            Just(page),
            Just(page + 1),
            Just(2 * page - 1),
            Just(2 * page),
            Just(2 * page + 1),
            0..5 * page,
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: SC-20, SC-21. Technique: property, boundary. Oracle: specification.
        ///
        /// For any size -- nought, the bytes on either side of a page's
        /// end and of two pages', and any between -- the mapping is the
        /// file's bytes, no more and no fewer.
        #[test]
        fn a_mapping_is_the_file_s_bytes_for_any_size(length in sizes(), seed in any::<u8>()) {
            let bytes: Vec<u8> = (0..length)
                .map(|index| u8::try_from(index % 251).expect("below 251") ^ seed)
                .collect();
            let file = sealed("atomos-syscall-mm-sizes", &bytes, SEALS);
            let mapping = Mapping::of_memory_file(&file).expect("mapped");
            prop_assert_eq!(&*mapping, bytes.as_slice());
        }
    }

    /// Verifies: SC-20. Technique: boundary, fault-injection. Oracle: specification.
    ///
    /// A sealed memory file larger than any process's address space -- an
    /// exbibyte, its pages never made -- is refused with the kernel's
    /// answer, `ENOMEM`.
    #[test]
    fn a_file_larger_than_the_address_space_is_refused_with_the_kernel_s_answer() {
        let file = sealed("atomos-syscall-mm-vast", b"", SealFlags::empty());
        file.set_len(1 << 60).expect("grown, its pages never made");
        fs::fcntl_add_seals(&file, SEALS).expect("its seals");
        assert_eq!(
            Mapping::of_memory_file(&file).map(drop),
            Err(Error::Unmapped(Errno::NOMEM))
        );
    }
}
