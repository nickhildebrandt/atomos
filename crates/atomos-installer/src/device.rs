// SPDX-License-Identifier: Apache-2.0

//! A disk image written onto a device, the one way the installer writes a
//! disk -- an installation's (`atomos install`) and an installer medium's
//! (`atomos installer write`) -- once it has laid the disk out in the
//! device's own sectors (decision 0133).
//!
//! **What is written to is opened once, by its own name.** A destination is
//! opened as a path (`O_PATH`), never through a link (`O_NOFOLLOW`), and
//! what was opened is asked what it is (`fstat`): a block device, a regular
//! file, or neither, which is refused -- a link among them, said with where
//! it leads. A device is then opened for this program alone through the
//! descriptor itself (`/proc/self/fd`, `O_EXCL`), and a file written through
//! it, so that nothing put at the name meanwhile -- the node of a stick the
//! kernel makes a moment later, a link -- is ever written. Under `/dev`,
//! where the kernel names its disks, only a device is written: a name there
//! nothing is at is refused, never made a file in memory.
//!
//! Everything that could stop it is asked before the first byte is
//! written: whether this is root, which writing to a device needs, whether
//! the device is a whole disk, in use by nothing, large enough, and of the
//! sectors the image was laid out in -- never found out halfway. Writing
//! over a device is confirmed by typing its name, `sdc`, as the kernel
//! names it and as it is said with its maker, model, size and serial; under
//! `--yes`, by giving that name as its value, `--yes=sdc`.
//!
//! What the image does not store is not written as zeroes: the device is told
//! to zero those ranges itself (`fallocate` with `FALLOC_FL_ZERO_RANGE`, the
//! kernel's `BLKZEROOUT`), which a disk that knows how does without a byte of
//! them crossing the bus. And it is written past the page cache, as the
//! device says it is aligned ([`atomos_init::direct`]).

use std::cell::Cell;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_hardware::serial::Shown;
use atomos_image::sector;
use atomos_image::sparse::Extent;
use atomos_init::direct::{self, Alignment};
use atomos_mounts::Mount;
use atomos_output::{Output, Route};
use atomos_quantity_notation::{Notation, Rounding, Stored};
use atomos_syscall::fs::{Mode, OFlags};

use crate::admission::{Admitted, Disk, EspExclusive, WholeDiskExclusive, reopened};
use crate::error::{Error, Said as _};
use crate::held::Held;

/// How much is read and written at once.
const CHUNK: usize = 4 << 20;

/// How much of a device's end is zeroed whatever lies there: where what was
/// on it before says what it was -- md's 0.90 superblock 64 KiB to 128 KiB
/// before the end, a whole-disk ZFS vdev's two labels in the last 512 KiB
/// -- which blkid, udev and mdadm would find beside the new table.
const END: u64 = 1 << 20;

/// A page, which a file system holds what is written in: x86-64's, 4 KiB.
const PAGE: u64 = 4096;

/// How far the write is, said to the step it is.
struct Moved<'a> {
    route: &'a Route,
    step: usize,
    done: Cell<u64>,
    total: u64,
}

impl Moved<'_> {
    fn advance(&self, bytes: u64) {
        self.done.set(self.done.get() + bytes);
        self.route.bytes(self.step, self.done.get(), self.total);
    }
}

/// A disk laid out and ready to be written: an installation's or an
/// installer medium's, and how far its partitions reach -- past that, on a
/// device larger than it, nothing is written but the table's backup at the
/// end.
#[derive(Debug)]
pub struct Laid<'a> {
    reach: u64,
    of: Of<'a>,
    streams: Vec<Stream<'a>>,
}

/// What is written from a file rather than from memory: where on the disk,
/// and the file of a build it is read from, through what was opened when it
/// was verified -- a system and its verity partition, which a medium of
/// many machines would otherwise hold in memory all at once.
#[derive(Debug, Clone, Copy)]
pub struct Stream<'a> {
    /// Where on the disk it goes, in bytes.
    pub at: u64,
    /// The file, as it was opened and verified.
    pub from: &'a Held,
}

/// What [`Laid`] lays out.
#[derive(Debug)]
enum Of<'a> {
    /// A disk of the one layout ([`atomos_image::disk`]).
    Disk(Box<atomos_image::disk::Laid<'a>>),
    /// An installer medium ([`atomos_image::installer`]).
    Medium(atomos_image::installer::Laid<'a>),
}

impl<'a> Laid<'a> {
    /// The disk `layout` describes.
    ///
    /// # Errors
    ///
    /// What [`atomos_image::disk::lay_out`] refuses.
    pub fn disk(layout: &atomos_image::disk::Layout<'a>) -> Result<Self, Error> {
        Ok(Self {
            reach: atomos_image::disk::place(&layout.data, layout.sector).bytes(),
            of: Of::Disk(Box::new(
                atomos_image::disk::lay_out(layout).said("laying the disk out")?,
            )),
            streams: Vec::new(),
        })
    }

    /// The installer medium `medium` describes, each machine's system and
    /// verity partition read from `files` -- opened when they were verified
    /// -- in the order the medium carries the machines, where it places
    /// them.
    ///
    /// # Errors
    ///
    /// What [`atomos_image::installer::lay_out`] refuses.
    pub fn medium(
        medium: &atomos_image::installer::Medium<'a>,
        files: &[[&'a Held; 2]],
    ) -> Result<Self, Error> {
        let laid = atomos_image::installer::lay_out(medium).said("laying the medium out")?;
        let one = medium.sector.bytes();
        let streams = laid
            .placed()
            .systems
            .iter()
            .zip(files)
            .flat_map(|(pair, [image, verity])| {
                [
                    Stream {
                        at: pair[0].0 * one,
                        from: image,
                    },
                    Stream {
                        at: pair[1].0 * one,
                        from: verity,
                    },
                ]
            })
            .collect();
        Ok(Self {
            reach: atomos_image::installer::place(medium.carried, medium.menu, medium.sector)
                .bytes(),
            of: Of::Medium(laid),
            streams,
        })
    }

    /// How large the disk is, in bytes: the whole device where it is laid
    /// out for one.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        match &self.of {
            Of::Disk(laid) => laid.bytes(),
            Of::Medium(laid) => laid.bytes(),
        }
    }

    /// How many bytes its image holds at most where it is laid out before
    /// it is written ([`raw_at`]): every extent and every stream, each in
    /// whole pages, the holes between them nothing -- what a file system
    /// that keeps holes as holes, a `tmpfs` among them, is asked for.
    #[must_use]
    pub fn stored(&self) -> u64 {
        // In whole pages, one more for an extent that starts within one:
        // what a file system holds of a page written at all.
        let page = |bytes: u64| bytes.div_ceil(PAGE).saturating_add(1).saturating_mul(PAGE);
        let extents = self
            .extents()
            .iter()
            .map(|extent| page(extent.bytes.len() as u64))
            .fold(0, u64::saturating_add);
        self.streams
            .iter()
            .map(|stream| page(stream.from.bytes))
            .fold(extents, u64::saturating_add)
    }

    /// What is on it.
    fn extents(&self) -> Vec<Extent<'_>> {
        match &self.of {
            Of::Disk(laid) => laid.extents(),
            Of::Medium(laid) => laid.extents(),
        }
    }
}

/// Where a disk is written: a whole device, opened and checked, or a file
/// standing for a disk of the sectors said of it -- found and opened in one
/// step, by its own name.
#[derive(Debug)]
pub enum Onto {
    /// A whole disk: a stick, a card, a drive.
    Device(Device),
    /// A regular file there, opened: written over through what was opened.
    File {
        /// What was opened.
        file: std::fs::File,
        /// The sectors it stands for.
        sector: sector::Size,
    },
    /// Nothing there yet: a file made when it is written, in the directory
    /// found -- not one put at its name meanwhile -- at a name nothing may
    /// be put at meanwhile.
    New {
        /// The directory, opened as a path.
        directory: OwnedFd,
        /// The name in it.
        name: std::ffi::OsString,
        /// The sectors it stands for.
        sector: sector::Size,
    },
}

impl Onto {
    /// What is at `at`, opened as a path and never through a link, and asked
    /// what it is: a device -- given no `--sector-size`, which it answers
    /// itself -- opened for this program alone; a regular file, opened, or
    /// nothing, made when written, either of the sectors `files` says, 512
    /// where it says none. Under `/dev` only a device: `/dev` by its name,
    /// and the filesystem the kernel names its disks on however it is
    /// reached -- a link to a directory of it among the way.
    ///
    /// # Errors
    ///
    /// A name under `/dev` the kernel made nothing of, a directory that is
    /// not there, or what [`crate::admission::Found::of`] refuses under
    /// [`WholeDiskExclusive`].
    pub fn opened(at: &Path, files: Option<sector::Size>) -> Result<Self, Error> {
        // Opened and asked what it is in one step, never through a link:
        // what is asked is what was opened.
        let Some(found) = crate::admission::Found::opened(at, OFlags::NOFOLLOW)? else {
            let directory = at
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let directory = atomos_syscall::fs::open(
                directory,
                OFlags::PATH | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .and_then(|directory| {
                atomos_syscall::fs::fstat(&directory).map(|stat| (directory, stat.st_dev))
            });
            let (directory, filesystem) =
                directory.said_with(|| format!("cannot write {}", at.display()))?;
            if crate::admission::under_devices(at, filesystem) {
                return Err(crate::admission::not_made(at));
            }
            let name = at
                .file_name()
                .said_with(|| format!("{} names no file", at.display()))?
                .to_owned();
            return Ok(Self::New {
                directory,
                name,
                sector: files.unwrap_or(sector::Size::Bytes512),
            });
        };
        Ok(match found.of(&WholeDiskExclusive, files)? {
            Admitted {
                disk: Disk::Device(device),
                ..
            } => Self::Device(device),
            Admitted {
                disk: Disk::FileStandIn(file),
                sector,
                ..
            } => Self::File { file, sector },
        })
    }

    /// The sectors the disk is laid out in: the device's own, or the file's
    /// as said.
    #[must_use]
    pub fn sector(&self) -> sector::Size {
        match self {
            Self::Device(device) => device.sector,
            Self::File { sector, .. } | Self::New { sector, .. } => *sector,
        }
    }

    /// How many of those sectors the disk is, where it is a device: the
    /// table's backup goes at its end. A file is as large as its layout.
    #[must_use]
    pub fn whole(&self) -> Option<u64> {
        match self {
            Self::Device(device) => Some(device.bytes / device.sector.bytes()),
            Self::File { .. } | Self::New { .. } => None,
        }
    }

    /// The device, where it is one.
    #[must_use]
    pub fn device(&self) -> Option<&Device> {
        match self {
            Self::Device(device) => Some(device),
            Self::File { .. } | Self::New { .. } => None,
        }
    }

    /// The file's device and inode numbers, where a file was there: what
    /// tells it from the files it must not be.
    ///
    /// # Errors
    ///
    /// Where it cannot be looked at.
    pub fn identity(&self) -> Result<Option<(u64, u64)>, Error> {
        match self {
            Self::File { file, .. } => {
                let there = file.metadata().said("cannot look at the file")?;
                Ok(Some((there.dev(), there.ino())))
            }
            Self::Device(_) | Self::New { .. } => Ok(None),
        }
    }

    /// The disk `laid` written at `at` -- onto the device, from an image of
    /// it laid out first under `named` in the directory `beside` gives, one
    /// nobody but the writer may write to and asked for only for a device,
    /// or into the file -- how it is said, its path and a device as a
    /// person recognises it, and what was written, open to be read back
    /// through: never opened again by name.
    ///
    /// # Errors
    ///
    /// As [`Device::laid_out`] and [`raw_into`]; a file that cannot be
    /// made, or no directory `beside` gives.
    pub fn written(
        self,
        at: &Path,
        (named, laid): (&str, &Laid<'_>),
        beside: impl FnOnce() -> Result<PathBuf, Error>,
        output: &Output,
    ) -> Result<(String, std::fs::File), Error> {
        match self {
            Self::Device(device) => {
                let said = format!("{} ({device})", at.display());
                let written = device.laid_out((named, laid), &beside()?, output)?;
                Ok((said, written))
            }
            Self::File { mut file, .. } => {
                raw_into(&mut file, at, laid)?;
                Ok((at.display().to_string(), file))
            }
            Self::New {
                directory, name, ..
            } => {
                let mut file = made_in(&directory, &name, at)?;
                raw_into(&mut file, at, laid)?;
                Ok((at.display().to_string(), file))
            }
        }
    }

    /// The file at `at`, which `what` -- a virtual machine's disk, or the
    /// descriptor VMware reads it through (decision 0141) -- is written
    /// into: found and opened as every destination is, and refused where it
    /// is a device, which a hypervisor imports no file from. Nothing is
    /// written to it yet.
    ///
    /// # Errors
    ///
    /// A device.
    pub fn into_file(self, at: &Path, what: &str) -> Result<IntoFile, Error> {
        match self {
            Self::Device(device) => Err(Error::new(format!(
                "{} is the disk {}, and {what} goes into a file its hypervisor imports: name a \
             file -- nothing has been written",
                at.display(),
                device.name
            ))),
            Self::File { file, .. } => Ok(IntoFile::There(file)),
            Self::New {
                directory, name, ..
            } => Ok(IntoFile::New { directory, name }),
        }
    }
}

/// A file a virtual machine's disk or its descriptor is written into, found
/// and opened as [`Onto`] finds it, and not written to yet.
#[derive(Debug)]
pub enum IntoFile {
    /// A regular file there, opened: emptied and written through what was
    /// opened.
    There(std::fs::File),
    /// Nothing there yet: made in the directory found.
    New {
        /// The directory, opened as a path.
        directory: OwnedFd,
        /// The name in it.
        name: std::ffi::OsString,
    },
}

impl IntoFile {
    /// The file, at `at`, empty and ready to be written: what it held
    /// before gone, or made new where nothing was -- never through a link.
    ///
    /// # Errors
    ///
    /// A file that cannot be emptied, or made.
    pub fn emptied(self, at: &Path) -> Result<std::fs::File, Error> {
        match self {
            Self::There(file) => {
                file.set_len(0)
                    .said_with(|| format!("cannot write {}", at.display()))?;
                Ok(file)
            }
            Self::New { directory, name } => made_in(&directory, &name, at),
        }
    }
}

/// The file `name` made in `directory`, opened as a path, for `at`: never
/// one there already, nor through a link.
fn made_in(directory: &OwnedFd, name: &std::ffi::OsStr, at: &Path) -> Result<std::fs::File, Error> {
    atomos_syscall::fs::openat(
        directory,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o644),
    )
    .map(std::fs::File::from)
    .said_with(|| format!("cannot write {}", at.display()))
}

/// The disk `laid` written as a raw disk image of its size into a file of
/// atomos's own made anew at `at`, beside the build's cache or in the memory
/// atomos Setup runs in -- what is written onto a device, from what it was
/// made as: never from what is at its name by then. Whatever was at the
/// name -- a link someone else put there among them -- is taken away, and
/// the file is readable by its owner alone.
///
/// # Errors
///
/// A file that cannot be made or written, said by its name.
#[expect(
    clippy::disallowed_methods,
    reason = "a disk image is made new, its owner's alone at 0600"
)]
pub fn raw_at(at: &Path, laid: &Laid<'_>) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::OpenOptionsExt as _;
    match std::fs::remove_file(at) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).said_with(|| format!("removing {}", at.display()));
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(at)
        .said_with(|| format!("cannot write {}", at.display()))?;
    raw_into(&mut file, at, laid)?;
    Ok(file)
}

/// The disk `laid` written into `file`, at `at`, whole: what it held before
/// gone, its holes holes, and flushed.
///
/// # Errors
///
/// What went wrong writing it, naming `at`.
pub fn raw_into(file: &mut std::fs::File, at: &Path, laid: &Laid<'_>) -> Result<(), Error> {
    let extents = laid.extents();
    let disk = atomos_image::sparse::Disk {
        sectors: laid.bytes() / atomos_image::sparse::SECTOR,
        extents: &extents,
    };
    file.set_len(0)
        .and_then(|()| atomos_image::raw::write(&disk, file).map_err(std::io::Error::other))
        .said_with(|| format!("writing {}", at.display()))?;
    for stream in &laid.streams {
        streamed(file, stream).said_with(|| {
            format!(
                "writing {} into {} at byte {}",
                stream.from.path.display(),
                at.display(),
                stream.at
            )
        })?;
    }
    file.sync_all()
        .said_with(|| format!("making sure it reached {}", at.display()))
}

/// `stream`'s bytes placed in `file` where it goes, from what was opened
/// when it was verified, and held to what it was verified by: every one of
/// them, as many as it held then, and the bytes it was verified by -- a
/// file shorter now, or written to since, is refused.
///
/// Placed by sharing the source's blocks where the file system can
/// ([`blocks_shared`]: XFS, Btrfs, ZFS's block cloning) -- no byte copied, and
/// none of the disk taken twice -- the rest of a block read and written,
/// and what lies there then read back from `file` and hashed. Where it
/// cannot -- ext4, tmpfs, files of two file systems -- read and written a
/// piece at a time, each hashed on its way ([`by_reading`]). A copy within
/// the kernel (`copy_file_range(2)`) is no third way: what it copies would
/// be read back to be hashed, which reading and writing does at once and
/// faster (measurement 0370).
fn streamed(file: &mut std::fs::File, stream: &Stream<'_>) -> Result<(), Error> {
    let held = stream.from;
    let sha256 = if let Some(shared) = blocks_shared(&held.file, file, stream.at, held.bytes) {
        // The rest of a block written alone: the read back below is the
        // only hash that proves what lies in the disk.
        file.seek(SeekFrom::Start(stream.at + shared))?;
        let rest = copied((&held.file, shared), file, held.bytes - shared)?;
        all_of(shared + rest, held)?;
        file.seek(SeekFrom::Start(stream.at))?;
        crate::held::sha256_of(&mut (&mut *file).take(held.bytes))?
    } else {
        let (copied, sha256) = by_reading((&held.file, 0), file, stream.at, held.bytes)?;
        all_of(copied, held)?;
        sha256
    };
    held.unchanged(&sha256)
}

/// Refused where `copied` bytes are fewer than `held` held when it was
/// verified: a file shorter now is never padded.
///
/// # Errors
///
/// Fewer bytes.
fn all_of(copied: u64, held: &Held) -> Result<(), std::io::Error> {
    if copied == held.bytes {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        format!(
            "{copied} bytes of the {} it held when it was verified",
            held.bytes
        ),
    ))
}

/// How many of the first `bytes` of `from` were made `into`'s at `at` by
/// sharing their blocks (`FICLONERANGE`): every whole block of `from`'s
/// file system among them. Nothing where it shares none -- a file system
/// that cannot, another file system's file, `at` on no block's start, a
/// source shorter now -- and every refusal is the same: the bytes are then
/// read and written, which says any fault of the files themselves.
fn blocks_shared(from: &std::fs::File, into: &std::fs::File, at: u64, bytes: u64) -> Option<u64> {
    let block = from.metadata().ok()?.blksize();
    let whole = bytes - bytes.checked_rem(block)?;
    if whole == 0 || !at.is_multiple_of(block) {
        return None;
    }
    atomos_syscall::fs::ioctl_ficlonerange((into, at), (from, 0), whole)
        .ok()
        .map(|()| whole)
}

/// `bytes` of `from` read from its offset and written into `into` at `at` a
/// piece at a time ([`atomos_cryptography::digest::in_pieces`]), each
/// hashed in turn as it is written
/// ([`atomos_cryptography::digest::HashingWriter`]): how many there were,
/// fewer where `from` ends first, and their SHA-256.
///
/// # Errors
///
/// What reading or writing said.
fn by_reading(
    (mut from, offset): (&std::fs::File, u64),
    into: &mut std::fs::File,
    at: u64,
    bytes: u64,
) -> Result<(u64, String), std::io::Error> {
    into.seek(SeekFrom::Start(at))?;
    from.seek(SeekFrom::Start(offset))?;
    let mut hashing = atomos_cryptography::digest::HashingWriter::new(into);
    let copied = atomos_cryptography::digest::in_pieces(&mut from.take(bytes), |piece| {
        hashing.write_all(piece)
    })?;
    Ok((copied, hex::encode(hashing.finish())))
}

/// `bytes` of `from` read from its offset and written into `into` where it
/// stands, a piece at a time ([`atomos_cryptography::digest::in_pieces`]):
/// how many there were, fewer where `from` ends first.
///
/// # Errors
///
/// What reading or writing said.
fn copied(
    (mut from, offset): (&std::fs::File, u64),
    into: &mut dyn std::io::Write,
    bytes: u64,
) -> Result<u64, std::io::Error> {
    from.seek(SeekFrom::Start(offset))?;
    atomos_cryptography::digest::in_pieces(&mut from.take(bytes), |piece| into.write_all(piece))
}

/// A whole disk, opened to be written by this program alone once
/// everything that would stop the write has been asked: what it holds, the
/// sectors the kernel says it has, its name, and what it is as a person
/// recognises it -- read once, as it was admitted
/// ([`crate::admission::WholeDiskExclusive`]).
#[derive(Debug)]
pub struct Device {
    path: PathBuf,
    out: Out,
    bytes: u64,
    sector: sector::Size,
    name: String,
    said: String,
}

impl Device {
    /// The block device `found`, opened as a path at `at`, of the kernel's
    /// `numbers`, admitted to be written over whole: opened for this program
    /// alone through its descriptor once this is root, it is a whole disk
    /// and nothing has it mounted; past the page cache as the kernel says
    /// it may be, and with what it is -- its size, its sectors, its name and
    /// what it is as a person recognises it.
    ///
    /// # Errors
    ///
    /// Why it will not be written, said before anything is: not root, a
    /// partition, mounted, held by something else, of sectors no disk atomos
    /// lays out has, or one the kernel says nothing of.
    pub fn admitted(
        at: &Path,
        found: &OwnedFd,
        numbers: (u32, u32),
    ) -> Result<Admitted<Self>, Error> {
        let sys = whole(at, numbers)?;
        let used = in_use(&sys, &atomos_mounts::table().unwrap_or_default());
        if !used.is_empty() {
            return Err(Error::new(format!(
                "{} is in use -- mounted at {} -- and nothing has been written: unmount it first",
                at.display(),
                used.join(", ")
            )));
        }
        // Exclusively, and through what was found: the kernel refuses a
        // device something else holds, which is what a check of the mounts
        // cannot see -- a swap, a RAID, a volume group -- and what is opened
        // is what was checked, whatever is at the name now.
        let file = alone(found, at)?;
        let sector = sector_of(&file, at)?;
        let alignment = direct::device_past_the_cache(&file, true, at)?;
        let mut out = Out::new(file, alignment);
        let bytes = out
            .file
            .seek(SeekFrom::End(0))
            .said_with(|| format!("cannot tell how large {} is", at.display()))?;
        out.file.seek(SeekFrom::Start(0))?;
        Ok(Admitted {
            disk: Disk::Device(Self {
                path: at.to_path_buf(),
                out,
                bytes,
                sector,
                name: named(&sys, at),
                said: said(&sys, bytes),
            }),
            bytes,
            sector,
            numbers,
        })
    }

    /// Its name as the kernel gives it, `sdc`: what writing over it is
    /// confirmed by.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What it is as a person recognises it: its maker, model, size and
    /// serial, and whether it comes out.
    #[must_use]
    pub fn said(&self) -> &str {
        &self.said
    }

    /// Where it was opened.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The disk `laid` written onto it, from an image of it laid out first
    /// in `beside` under `named`, which is taken away after, written or not.
    /// Every partition within what the layout places is zeroed where nothing
    /// is written, and the device's last mebibyte (`END`) with the table's
    /// backup; between them, on a device larger than the layout, what was
    /// there is left. What was written, open to be read back through.
    ///
    /// # Errors
    ///
    /// As [`raw_into`] and [`Device::written`].
    pub fn laid_out(
        self,
        (named, laid): (&str, &Laid<'_>),
        beside: &Path,
        output: &Output,
    ) -> Result<std::fs::File, Error> {
        std::fs::create_dir_all(beside).said_with(|| format!("making {}", beside.display()))?;
        let image = beside.join(format!("install-{named}.raw"));
        // Passed over: from the end of what the layout places to the last
        // mebibyte, in no partition and with no signature of what was there.
        let passed = laid.reach..self.bytes.saturating_sub(END).max(laid.reach);
        // Written onto the device through what it was made as, never
        // opened by its name again: whatever is put at the name meanwhile
        // is never read.
        let onto =
            raw_at(&image, laid).and_then(|staged| self.written((&image, staged), passed, output));
        let _ = std::fs::remove_file(&image);
        onto
    }

    /// The disk image at `image`, opened as `source`, laid out in the
    /// device's sectors -- read of it as it was admitted -- written onto it
    /// with the progress on `output`: every byte the image stores,
    /// the device told to zero what it does not but within `passed` -- in no
    /// partition, nothing there that anything reads -- and flushed to the
    /// device. What lies within `passed` is left: zeroing it would cost a
    /// large stick the minutes of writing every byte of it where it cannot
    /// zero a range itself. The device, flushed and open to be read back
    /// through, past nothing.
    ///
    /// # Errors
    ///
    /// An image larger than it, refused before a byte; or what went wrong
    /// while it was written, saying that what is there now is neither what
    /// was nor the image.
    pub fn written(
        mut self,
        (image, mut source): (&Path, std::fs::File),
        passed: std::ops::Range<u64>,
        output: &Output,
    ) -> Result<std::fs::File, Error> {
        let route = output.route(format!(
            "Write {} to {}",
            image.display(),
            self.path.display()
        ));
        let writing = route.add(format!("Write {} ({})", self.path.display(), self.said));
        let flushing = route.add("Flush to the device");
        route.plan();
        let size = source
            .metadata()
            .said_with(|| format!("cannot look at {}", image.display()))?
            .len();
        if self.bytes < size {
            return Err(Error::new(format!(
                "{} holds {} and the disk laid out for it {}: it does not fit, and nothing has \
                 been written",
                self.path.display(),
                Stored(self.bytes).exactly(&Notation::ENGLISH),
                Stored(size).exactly(&Notation::ENGLISH)
            )));
        }
        let moved = Moved {
            route: &route,
            step: writing,
            done: Cell::new(0),
            total: size,
        };
        let interrupted = |error: Error| {
            Error::because(
                format!(
                    "writing {} to {}: what is there now is neither the old contents nor the image",
                    image.display(),
                    self.path.display()
                ),
                error,
            )
        };
        route
            .run(writing, || {
                copy(&mut source, &mut self.out, (size, &passed), &moved)
            })
            .map_err(interrupted)?;
        // On the device, not in the page cache: a stick pulled out the
        // moment this says it is done has the image on it.
        route
            .run(flushing, || {
                self.out
                    .file
                    .sync_all()
                    .said("making sure it reached the device")
            })
            .map_err(interrupted)?;
        self.out
            .through_the_cache()
            .said_with(|| format!("reading {} back", self.path.display()))?;
        Ok(self.out.file)
    }
}

/// The disk as it is confirmed by: its name as the kernel gives it, and what
/// it is as a person recognises it -- `sdc: SanDisk Cruzer Blade, 28.7 GiB,
/// serial 4C530001, removable`.
impl std::fmt::Display for Device {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.name, self.said)
    }
}

/// The block device `found`, opened as a path at `at`, of the kernel's
/// `numbers`, admitted to be written beside the systems on it
/// ([`crate::admission::SharedDiskBeside`]): opened to be read and written
/// through its descriptor -- never alone, which the kernel refuses while a
/// partition of it is mounted -- once this is root and it is a whole disk;
/// with its size and the sectors the kernel says it has.
///
/// # Errors
///
/// Not root, a partition, a device that cannot be opened to be written, or
/// of sectors no disk atomos lays out has: each before anything is written.
pub fn shared(
    at: &Path,
    found: &OwnedFd,
    numbers: (u32, u32),
) -> Result<Admitted<std::fs::File>, Error> {
    whole(at, numbers)?;
    let file =
        reopened(found, OFlags::RDWR).map_err(|error| unopened(std::io::Error::from(error), at))?;
    measured(file, at, numbers)
}

/// The partition `found`, opened as a path at `at`, of the kernel's
/// `numbers`, admitted as `esp`, the ESP of the disk written beside
/// ([`EspExclusive`]): the partition the kernel lists where the disk's
/// table puts the ESP, by the numbers of what was opened -- never what its
/// name leads to by then -- nothing of it mounted, and opened for this
/// program alone through its descriptor (`O_EXCL`), which the kernel
/// refuses where anything holds it; with its size and its sectors. Root is
/// asked for by its disk's admission, which comes first.
///
/// # Errors
///
/// Another device than the ESP the kernel lists, mounted, held by another
/// program, or one that cannot be opened: each before anything is written.
pub fn esp_alone(
    esp: &EspExclusive<'_>,
    at: &Path,
    found: &OwnedFd,
    numbers: (u32, u32),
) -> Result<Admitted<std::fs::File>, Error> {
    let disk = esp.disk.display();
    let (major, minor) = numbers;
    if numbers != esp.numbers {
        return Err(Error::new(format!(
            "{} is the device {major}:{minor}, not the ESP of {disk}, which the kernel lists as \
             {}:{} -- its partitions changed while they were read -- and nothing has been \
             written: run it again",
            at.display(),
            esp.numbers.0,
            esp.numbers.1
        )));
    }
    esp_unmounted(esp)?;
    let file = reopened(found, OFlags::RDWR | OFlags::EXCL)
        .map_err(|error| esp_unopened(at, std::io::Error::from(error)))?;
    measured(file, at, numbers)
}

/// Refused where the ESP `esp` names, by its numbers, is mounted, as its
/// mount table says: what is written beneath a mounted filesystem is what
/// its driver writes over again -- whether it is written through its own
/// device or, where the kernel has none for it, through the whole disk.
///
/// # Errors
///
/// The ESP mounted.
pub fn esp_unmounted(esp: &EspExclusive<'_>) -> Result<(), Error> {
    let (major, minor) = esp.numbers;
    let mounted = mounted(&[format!("{major}:{minor}")], esp.mounts);
    if !mounted.is_empty() {
        return Err(Error::new(format!(
            "the ESP of {} is mounted at {}, and nothing has been written: unmount it first, as \
             what is written beneath a mounted filesystem its driver writes over again",
            esp.disk.display(),
            mounted.join(", ")
        )));
    }
    Ok(())
}

/// Why the ESP's partition at `at` was not opened for this program alone,
/// as `error` says: held -- mounted or in another program's hands -- where
/// the kernel says it is busy.
fn esp_unopened(at: &Path, error: std::io::Error) -> Error {
    if error.raw_os_error() == Some(atomos_syscall_process::Errno::BUSY.raw_os_error()) {
        return Error::new(format!(
            "the ESP, {}, is mounted or held by another program, and nothing has been written: \
             what is written beneath a filesystem in use its driver writes over again -- \
             unmount it, or close what holds it",
            at.display()
        ));
    }
    Error::because(format!("opening the ESP, {}", at.display()), error)
}

/// The device opened as `file`, at `at`, of the kernel's `numbers`,
/// admitted: with its size and the sectors the kernel says it has.
///
/// # Errors
///
/// Where the kernel does not say its sectors, or how large it is.
fn measured(
    file: std::fs::File,
    at: &Path,
    numbers: (u32, u32),
) -> Result<Admitted<std::fs::File>, Error> {
    let sector = sector_of(&file, at)?;
    let bytes = (&file)
        .seek(SeekFrom::End(0))
        .said_with(|| format!("cannot tell how large {} is", at.display()))?;
    Ok(Admitted {
        disk: Disk::Device(file),
        bytes,
        sector,
        numbers,
    })
}

/// The device at `at`, of the kernel's `numbers`, held to be written as a
/// disk: once this is root -- asked first, as the one a person can do
/// something about at once -- and it is a whole disk ([`whole_disk`]).
/// Where the kernel says what it knows of it.
///
/// # Errors
///
/// Not root, or a partition.
fn whole(at: &Path, (major, minor): (u32, u32)) -> Result<PathBuf, Error> {
    if !atomos_syscall::process::geteuid().is_root() {
        return Err(Error::new(format!(
            "writing onto {} needs root, and nothing has been written: run it again as root, \
             with what was built named (`--image` for `atomos install`, `--images` for `atomos \
             installer write`) -- root never builds",
            at.display()
        )));
    }
    let sys = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    whole_disk(at, &sys)?;
    Ok(sys)
}

/// Refused where the device at `at`, which the kernel describes under
/// `sys`, is a partition: a disk is written whole -- its own table, or
/// another system's partitions in the table beside the new ones -- never
/// into a partition of it.
///
/// # Errors
///
/// A partition.
fn whole_disk(at: &Path, sys: &Path) -> Result<(), Error> {
    if sys.join("partition").exists() {
        return Err(Error::new(format!(
            "{} is a partition, and a disk is written whole, its table and all: name the disk \
             it is on -- nothing has been written",
            at.display()
        )));
    }
    Ok(())
}

/// The device `found`, at `device`, opened to be written -- and read back
/// -- by this program alone (`O_EXCL`) through its descriptor: the kernel
/// refuses one
/// something else holds (`EBUSY`).
fn alone(found: &OwnedFd, device: &Path) -> Result<std::fs::File, Error> {
    reopened(found, OFlags::RDWR | OFlags::EXCL)
        .map_err(|error| unopened(std::io::Error::from(error), device))
}

/// Why the device at `device` was not opened, as `error` says: something
/// holds it, or it cannot be opened at all.
fn unopened(error: std::io::Error, device: &Path) -> Error {
    let why = if error.raw_os_error() == Some(atomos_syscall_process::Errno::BUSY.raw_os_error()) {
        format!(
            "{} could not be opened for this program alone -- something holds it, a swap, a \
             RAID or a volume group -- and nothing has been written",
            device.display()
        )
    } else {
        format!(
            "cannot open {} to write it, and nothing has been written",
            device.display()
        )
    };
    Error::because(why, error)
}

/// The size of the logical sector of the device opened as `file`, at `at`,
/// as the kernel says it (`BLKSSZGET`, as `fdisk` asks it): the size the
/// kernel's own partition code reads a table in, and what the installer
/// lays the disk out in (decision 0133). Asked of the descriptor that is
/// written, so that it is the opened device's; `atomos-update`, which opens
/// no whole disk, reads the same number for the disk it started from where
/// the kernel shows it, `/sys/class/block/<disk>/queue/logical_block_size`.
/// Never assumed where the kernel does not say it.
///
/// # Errors
///
/// Where the kernel does not say it, or says a size no disk atomos lays out
/// has.
pub fn sector_of(file: &std::fs::File, at: &Path) -> Result<sector::Size, Error> {
    let block = atomos_syscall::fs::ioctl_blksszget(file).said_with(|| {
        format!(
            "cannot ask the kernel how large the sectors of {} are (ioctl, BLKSSZGET), and \
             nothing has been written",
            at.display()
        )
    })?;
    sector_said(at, block)
}

/// Sectors of `block` bytes, the device's at `at`, as a size the disk is
/// laid out in.
fn sector_said(at: &Path, block: u32) -> Result<sector::Size, Error> {
    sector::Size::try_from(u64::from(block)).said_with(|| {
        format!(
            "the kernel says {} has sectors of {block} bytes, and nothing has been written",
            at.display()
        )
    })
}

/// The disk's name as the kernel gives it, `sdc`: where its directory under
/// `sys` leads, and the name it was opened at where that cannot be found.
fn named(sys: &Path, device: &Path) -> String {
    std::fs::canonicalize(sys)
        .ok()
        .as_deref()
        .and_then(Path::file_name)
        .or_else(|| device.file_name())
        .map_or_else(
            || device.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        )
}

/// A disk as a person recognises it: who made it, what it is called, how
/// large it is, its serial and whether it comes out -- `SanDisk Cruzer
/// Blade, 30.8 GB, serial 4C530001, removable`. What the kernel does not
/// know is left out rather than guessed.
fn said(sys: &Path, holds: u64) -> String {
    let read = |at: &Path| {
        std::fs::read_to_string(at)
            .ok()
            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|text| !text.is_empty())
    };
    let mut parts = Vec::new();
    let maker: Vec<String> = [
        read(&sys.join("device/vendor")),
        read(&sys.join("device/model")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !maker.is_empty() {
        parts.push(maker.join(" "));
    }
    // What a disk holds rounds down, as every line of an install says it:
    // never more room than it has.
    parts.push(Stored(holds).written_rounded(Rounding::Down, &Notation::ENGLISH));
    // The serial by the one reader, spelled as udev spells it: the string
    // the machine's hardware record writes and a settings file names the
    // disk by (`atomos_hardware::serial`).
    match atomos_hardware::serial::shown(sys).ok().flatten() {
        Some(Shown::Disk(serial)) => parts.push(format!("serial {serial}")),
        Some(Shown::Bridge(serial)) => {
            parts.push(format!("its USB bridge's serial {serial}"));
        }
        None => {}
    }
    parts.push(
        match read(&sys.join("removable")).as_deref() {
            Some("1") => "removable",
            _ => "not removable",
        }
        .to_owned(),
    );
    parts.join(", ")
}

/// Where the disk under `sys` or any of its partitions is mounted, as the
/// mount table says.
fn in_use(sys: &Path, mounts: &[Mount]) -> Vec<String> {
    let mut numbers: Vec<String> =
        std::fs::read_to_string(sys.join("dev")).map_or_default(|dev| vec![dev.trim().to_owned()]);
    if let Ok(entries) = std::fs::read_dir(sys) {
        for entry in entries.flatten() {
            if entry.path().join("partition").exists()
                && let Ok(dev) = std::fs::read_to_string(entry.path().join("dev"))
            {
                numbers.push(dev.trim().to_owned());
            }
        }
    }
    mounted(&numbers, mounts)
}

/// The mount points of these devices, by their numbers, in a mount table.
fn mounted(numbers: &[String], mounts: &[Mount]) -> Vec<String> {
    mounts
        .iter()
        .filter(|mount| numbers.contains(&mount.device))
        .map(|mount| mount.point.display().to_string())
        .collect()
}

/// Every byte of the image onto the device: what the image stores, and
/// zeroes where it stores nothing -- the device holds whatever was there
/// before -- but within `passed`, which is left as it is.
fn copy(
    image: &mut std::fs::File,
    out: &mut Out,
    (size, passed): (u64, &std::ops::Range<u64>),
    progress: &Moved<'_>,
) -> Result<(), Error> {
    // A buffer the kernel can move straight to the device: aligned in memory
    // as it says, which a vector of bytes is not of its own accord.
    let (mut storage, start) = direct::aligned(CHUNK, out.alignment.memory());
    let buffer = &mut storage[start..start + CHUNK];
    let mut at = 0;
    while at < size {
        // Where the image next holds anything; the end when nothing does. A
        // filesystem that cannot say is taken to hold data here, so that
        // nothing it holds is taken for a hole.
        let data = match atomos_syscall::fs::seek(&*image, atomos_syscall::fs::SeekFrom::Data(at)) {
            Ok(data) => data.min(size),
            Err(atomos_syscall_process::Errno::NXIO) => size,
            Err(_) => at,
        };
        if data > at {
            // Zeroed before what is passed over and after it, passed over
            // within it.
            let mut from = at;
            while from < data {
                if passed.contains(&from) {
                    let to = data.min(passed.end);
                    out.skip(to - from)?;
                    from = to;
                } else {
                    let to = if from < passed.start {
                        data.min(passed.start)
                    } else {
                        data
                    };
                    out.zero(to - from, buffer)?;
                    from = to;
                }
            }
            progress.advance(data - at);
            at = data;
            continue;
        }
        let hole = atomos_syscall::fs::seek(&*image, atomos_syscall::fs::SeekFrom::Hole(at))
            .unwrap_or(size);
        image.seek(SeekFrom::Start(at))?;
        let mut left = hole.min(size) - at;
        while left > 0 {
            let take = usize::try_from(left.min(CHUNK as u64)).map_err(std::io::Error::other)?;
            image.read_exact(&mut buffer[..take])?;
            out.write(&buffer[..take])?;
            progress.advance(take as u64);
            left -= take as u64;
            at += take as u64;
        }
    }
    Ok(())
}

/// Where the bytes go, and how.
///
/// Onto a device, **past the page cache** (`O_DIRECT`): what the progress says
/// is written is on the device rather than in memory, and the flush at the end
/// is not a minute of silence while a stick takes the hundreds of megabytes the
/// page cache held back. Such a write wants its buffer, its place and its
/// length aligned as the kernel says for the device ([`Alignment`]); one that
/// is not -- the end of an image whose size is no multiple of the device's
/// logical block -- goes through the page cache instead, and the flush at the
/// end covers it.
#[derive(Debug)]
struct Out {
    file: std::fs::File,
    /// How a write is aligned: as past the page cache, or to nothing while
    /// the writes go through it ([`Alignment::CACHED`]).
    alignment: Alignment,
    at: u64,
}

impl Out {
    /// `file`, written as `alignment` says: past the page cache where
    /// [`direct::device_past_the_cache`] opened it so.
    const fn new(file: std::fs::File, alignment: Alignment) -> Self {
        Self {
            file,
            alignment,
            at: 0,
        }
    }

    /// From here on through the page cache.
    fn through_the_cache(&mut self) -> Result<(), std::io::Error> {
        let flags = atomos_syscall::fs::fcntl_getfl(&self.file)?;
        atomos_syscall::fs::fcntl_setfl(&self.file, flags - atomos_syscall::fs::OFlags::DIRECT)?;
        self.alignment = Alignment::CACHED;
        Ok(())
    }

    /// These bytes, here.
    fn write(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        if !self.alignment.admits(bytes, self.at) {
            self.through_the_cache()?;
        }
        self.file.write_all(bytes)?;
        self.at += bytes.len() as u64;
        Ok(())
    }

    /// Past this many bytes, which the device was told to zero.
    fn skip(&mut self, length: u64) -> Result<(), std::io::Error> {
        self.at += length;
        self.file.seek(SeekFrom::Start(self.at)).map(drop)
    }

    /// This many zeroes from here.
    ///
    /// The device is told to zero the range itself -- `FALLOC_FL_ZERO_RANGE`,
    /// the kernel's `BLKZEROOUT` -- which a disk that can does without the
    /// zeroes crossing the bus, and the kernel does for one that cannot.
    /// Written by hand only where the kernel refuses the call: a device older
    /// than it, or a range it will not take.
    fn zero(&mut self, length: u64, buffer: &mut [u8]) -> Result<(), std::io::Error> {
        if atomos_syscall::fs::fallocate(
            &self.file,
            atomos_syscall::fs::FallocateFlags::ZERO_RANGE
                | atomos_syscall::fs::FallocateFlags::KEEP_SIZE,
            self.at,
            length,
        )
        .is_ok()
        {
            return self.skip(length);
        }
        buffer.fill(0);
        let mut left = length;
        while left > 0 {
            let take =
                usize::try_from(left.min(buffer.len() as u64)).map_err(std::io::Error::other)?;
            self.write(&buffer[..take])?;
            left -= take as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_image::sector;
    use atomos_init::direct::Alignment;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Device, IntoFile, Laid, Onto, Out, alone, esp_alone, esp_unopened, in_use, mounted, named,
        said, sector_of, sector_said, unopened, whole_disk,
    };

    /// A block of the writes a test makes: a page, a multiple of every
    /// logical block a disk of Linux 6.12 has on x86-64.
    const ALIGNED: usize = 4096;

    #[test]
    fn a_file_that_cannot_be_emptied_is_said_and_one_that_can_is_empty() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("runner.img");
        std::fs::write(&at, b"what it held").expect("written");
        // Opened for reading alone, it cannot be cut short.
        let read_only = std::fs::File::open(&at).expect("opened");
        let refused = IntoFile::There(read_only)
            .emptied(&at)
            .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains(&format!("cannot write {}", at.display())),
            "{said}"
        );
        let writable = std::fs::OpenOptions::new()
            .write(true)
            .open(&at)
            .expect("opened");
        let emptied = IntoFile::There(writable).emptied(&at).expect("emptied");
        assert_eq!(emptied.metadata().expect("there").len(), 0);
    }

    #[test]
    fn a_device_s_sectors_are_the_kernel_s_and_a_size_no_disk_has_is_refused() {
        // Either size a disk answers in is laid out in (decision 0133); a
        // size none does is refused before a byte, naming it.
        let device = Path::new("/dev/sdx");
        assert_eq!(
            sector_said(device, 512).expect("512"),
            sector::Size::Bytes512
        );
        assert_eq!(
            sector_said(device, 4096).expect("4Kn"),
            sector::Size::Bytes4096
        );
        for block in [1024, 8192] {
            let refused = sector_said(device, block).expect_err("no such disk");
            let said = atomos_error::said(&refused);
            assert!(
                said.starts_with(&format!(
                    "the kernel says /dev/sdx has sectors of {block} bytes, and nothing has been \
                     written: a disk of {block}-byte logical sectors"
                )),
                "{said}"
            );
        }
    }

    #[test]
    fn a_disk_whose_sectors_the_kernel_does_not_say_is_refused_not_guessed() {
        // A file has no logical block for the kernel to say (ENOTTY): never
        // taken for 512.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk");
        std::fs::write(&path, [0u8; 512]).expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        let refused = sector_of(&file, Path::new("/dev/sdx")).expect_err("not said");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "cannot ask the kernel how large the sectors of /dev/sdx are (ioctl, BLKSSZGET), \
                 and nothing has been written: "
            ),
            "{said}"
        );
        let mut cause: &(dyn std::error::Error + 'static) = &refused;
        while let Some(beneath) = cause.source() {
            cause = beneath;
        }
        assert_eq!(
            cause
                .downcast_ref::<atomos_syscall_process::Errno>()
                .copied(),
            Some(atomos_syscall_process::Errno::NOTTY),
            "{said}"
        );
    }

    /// A file at `path` standing for a device of `bytes` that held `0xee`
    /// before, of `sector`-byte sectors, opened as one is: written through
    /// the page cache, as a file of the test's own directory may not be
    /// written past it.
    fn stood_in(path: &Path, bytes: u64, sector: sector::Size) -> Device {
        std::fs::write(path, vec![0xee; usize::try_from(bytes).expect("small")])
            .expect("what was there before");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("opened");
        Device {
            path: path.to_path_buf(),
            out: Out::new(file, Alignment::CACHED),
            bytes,
            sector,
            name: "sdx".to_owned(),
            said: "a test's, 1.0\u{a0}MB, removable".to_owned(),
        }
    }

    #[test]
    fn a_disk_goes_onto_a_device_or_into_a_file_of_the_sectors_it_is_said_to_stand_for() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("medium.img");
        let opened = Onto::opened(&file, None).expect("a file to make");
        assert!(matches!(
            opened,
            Onto::New {
                sector: sector::Size::Bytes512,
                ..
            }
        ));
        assert_eq!(opened.identity().expect("asked"), None);
        assert!(opened.device().is_none());
        std::fs::write(&file, b"there").expect("written");
        let there = Onto::opened(&file, Some(sector::Size::Bytes4096)).expect("a file there");
        assert!(matches!(
            there,
            Onto::File {
                sector: sector::Size::Bytes4096,
                ..
            }
        ));
        let metadata = std::fs::metadata(&file).expect("there");
        assert_eq!(
            there.identity().expect("asked"),
            Some((
                std::os::unix::fs::MetadataExt::dev(&metadata),
                std::os::unix::fs::MetadataExt::ino(&metadata)
            ))
        );
        assert!(there.device().is_none());
        assert_eq!(
            (there.sector(), there.whole()),
            (sector::Size::Bytes4096, None)
        );
        let directory_refused =
            atomos_error::said(&Onto::opened(directory.path(), None).expect_err("refused"));
        assert!(
            directory_refused.contains("is neither a disk nor a file"),
            "{directory_refused}"
        );
        // Under a file, which nothing is: what was asked said.
        let under = atomos_error::said(
            &Onto::opened(&file.join("medium.img"), None).expect_err("not a directory"),
        );
        assert!(under.starts_with("cannot look at "), "{under}");
        // A link whose end is gone: said as a link, with where it led.
        let link = directory.path().join("link.img");
        std::os::unix::fs::symlink(directory.path().join("gone"), &link).expect("a link");
        let led = atomos_error::said(&Onto::opened(&link, None).expect_err("a link"));
        assert!(led.contains("is a link to "), "{led}");
        // A device answers for itself, and is refused a size it is told.
        if let Some(device) = atomos_testkit::disks::a_disk_of_this_machine() {
            let told = atomos_error::said(
                &Onto::opened(&device, Some(sector::Size::Bytes512)).expect_err("told"),
            );
            assert!(
                told.contains("--sector-size is for a disk that is a file"),
                "{told}"
            );
            // Not told: opened as a device, which only root does.
            if !atomos_syscall::process::geteuid().is_root() {
                let root = atomos_error::said(&Onto::opened(&device, None).expect_err("not root"));
                assert!(root.contains("needs root"), "{root}");
            }
        }
    }

    #[test]
    fn a_device_is_confirmed_by_its_name_and_said_as_a_person_recognises_it() {
        // What a front end confirms writing over it by, and says it as: its
        // name, what it is, where it was opened. Technique: example.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("device");
        let device = stood_in(&at, 4096, sector::Size::Bytes512);
        assert_eq!(device.name(), "sdx");
        assert_eq!(device.said(), "a test's, 1.0\u{a0}MB, removable");
        assert_eq!(device.path(), at);
        assert_eq!(device.to_string(), "sdx: a test's, 1.0\u{a0}MB, removable");
    }

    #[test]
    fn a_device_is_no_file_a_virtual_machine_s_disk_goes_into() {
        // Decision 0141: a virtual machine's disk goes into a file in its
        // hypervisor's format, never onto a device, which is refused before
        // anything is written. Technique: example. Oracle: the decision.
        let directory = tempfile::tempdir().expect("a directory");
        let stick = directory.path().join("stick.img");
        let device = stood_in(&stick, 1 << 20, sector::Size::Bytes512);
        let said = atomos_error::said(
            &Onto::Device(device)
                .into_file(&stick, "the virtual machine runner's disk")
                .map(drop)
                .expect_err("a device"),
        );
        assert!(
            said.contains("is the disk sdx")
                && said.contains("the virtual machine runner's disk goes into a file"),
            "{said}"
        );
    }

    #[test]
    fn an_image_of_its_own_is_made_anew_and_never_through_a_link_someone_left() {
        // Root writes it on its way onto a device: a link at its name to a
        // file of somebody's is taken away, and the file left as it was.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-install-raw-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let theirs = at.join("theirs");
        std::fs::write(&theirs, b"not to be written over").expect("written");
        let image = at.join("install-S1.raw");
        std::os::unix::fs::symlink(&theirs, &image).expect("a link");
        let layout = a_layout(sector::Size::Bytes512, None);
        let laid = Laid::disk(&layout).expect("laid out");
        let bytes = laid.bytes();
        super::raw_at(&image, &laid).expect("written");
        assert_eq!(
            std::fs::read(&theirs).expect("theirs"),
            b"not to be written over"
        );
        let written = std::fs::symlink_metadata(&image).expect("there");
        assert!(written.is_file(), "a file of its own, not the link");
        assert_eq!(written.len(), bytes);
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&written.permissions()) & 0o777,
            0o600
        );
        // At a name nothing is at, made; at a directory, refused; somewhere
        // nothing can be made, said.
        super::raw_at(&at.join("install-S2.raw"), &laid).expect("made");
        std::fs::create_dir(at.join("install-S3.raw")).expect("a directory");
        let directory = super::raw_at(&at.join("install-S3.raw"), &laid).expect_err("a directory");
        assert!(
            atomos_error::said(&directory).starts_with("removing "),
            "{}",
            atomos_error::said(&directory)
        );
        let nowhere = super::raw_at(&at.join("gone/disk.raw"), &laid).expect_err("no directory");
        assert!(
            atomos_error::said(&nowhere).starts_with("cannot write "),
            "{}",
            atomos_error::said(&nowhere)
        );
    }

    #[test]
    fn a_disk_is_named_as_the_kernel_names_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("block/sdc");
        std::fs::create_dir_all(&disk).expect("made");
        let sys = directory.path().join("8:32");
        std::os::unix::fs::symlink(&disk, &sys).expect("a link");
        assert_eq!(named(&sys, Path::new("/dev/odd")), "sdc");
        // Where the kernel shows nothing, the name it was opened at.
        assert_eq!(
            named(&directory.path().join("gone"), Path::new("/dev/sdx")),
            "sdx"
        );
        assert_eq!(named(&directory.path().join("gone"), Path::new("/")), "/");
    }

    #[test]
    fn a_device_is_said_as_a_person_recognises_it_and_in_use_by_its_partitions_mounts() {
        let directory = tempfile::tempdir().expect("a directory");
        let sys = directory.path().join("8:0");
        std::fs::create_dir_all(sys.join("device")).expect("made");
        // Nothing the kernel says of it but its size.
        assert_eq!(said(&sys, 30 << 30), "32.2\u{a0}GB, not removable");
        std::fs::write(sys.join("device/vendor"), "SanDisk \n").expect("written");
        std::fs::write(sys.join("device/model"), " Cruzer   Blade\n").expect("written");
        std::fs::write(sys.join("removable"), "1\n").expect("written");
        assert_eq!(
            said(&sys, 30 << 30),
            "SanDisk Cruzer Blade, 32.2\u{a0}GB, removable"
        );
        std::fs::write(sys.join("device/vendor"), "  \n").expect("written");
        assert_eq!(said(&sys, 1 << 30), "Cruzer Blade, 1.0\u{a0}GB, removable");
        // Its serial: the device's, or the nearest above it with one -- a
        // USB stick's -- or its own, as a virtio disk shows it.
        let usb = directory.path().join("usb1/1-2");
        std::fs::create_dir_all(usb.join("host0/target0/0:0:0:0")).expect("made");
        std::fs::write(usb.join("serial"), "4C530001\n").expect("written");
        std::fs::write(usb.join("idVendor"), "0781\n").expect("written");
        std::fs::remove_dir_all(sys.join("device")).expect("removed");
        std::os::unix::fs::symlink(usb.join("host0/target0/0:0:0:0"), sys.join("device"))
            .expect("a link");
        assert_eq!(
            said(&sys, 1 << 30),
            "1.0\u{a0}GB, serial 4C530001, removable"
        );
        // A disk that does not come out: the serial is its USB bridge's.
        std::fs::write(sys.join("removable"), "0\n").expect("written");
        assert_eq!(
            said(&sys, 1 << 30),
            "1.0\u{a0}GB, its USB bridge's serial 4C530001, not removable"
        );
        std::fs::write(sys.join("removable"), "1\n").expect("written");
        std::fs::write(sys.join("serial"), "virtio-1\n").expect("written");
        assert_eq!(
            said(&sys, 1 << 30),
            "1.0\u{a0}GB, serial virtio-1, removable"
        );
        std::fs::remove_file(sys.join("serial")).expect("removed");
        // A USB device without a serial ends the search: its hub's, above
        // it, is no serial of the disk's.
        std::fs::remove_file(usb.join("serial")).expect("removed");
        std::fs::write(usb.join("idVendor"), "0781\n").expect("written");
        std::fs::write(directory.path().join("usb1/serial"), "HUB00001\n").expect("written");
        assert_eq!(said(&sys, 1 << 30), "1.0\u{a0}GB, removable");
        // In use where it, or a partition of it, is mounted.
        std::fs::write(sys.join("dev"), "8:0\n").expect("written");
        for (name, partition) in [("sda1", true), ("queue", false)] {
            let at = sys.join(name);
            std::fs::create_dir_all(&at).expect("made");
            if partition {
                std::fs::write(at.join("partition"), "1\n").expect("written");
            }
            std::fs::write(at.join("dev"), "8:1\n").expect("written");
        }
        let mount = |device: &str, point: &str| atomos_mounts::Mount {
            id: 1,
            device: device.to_owned(),
            root: std::path::PathBuf::from("/"),
            point: std::path::PathBuf::from(point),
            options: Vec::new(),
            kind: "vfat".to_owned(),
            source: "/dev/sda1".into(),
        };
        assert_eq!(in_use(&sys, &[mount("8:16", "/srv")]), Vec::<String>::new());
        assert_eq!(in_use(&sys, &[mount("8:1", "/boot/efi")]), ["/boot/efi"]);
        assert_eq!(in_use(&sys, &[mount("8:0", "/mnt")]), ["/mnt"]);
        assert_eq!(
            in_use(&directory.path().join("gone"), &[mount("8:1", "/boot")]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_partition_is_refused_and_a_whole_disk_admitted() {
        // Partition: what the kernel says of a device under its numbers --
        // a partition, whose directory holds `partition`, or a whole disk.
        let directory = tempfile::tempdir().expect("a directory");
        let sys = directory.path().join("8:1");
        std::fs::create_dir_all(&sys).expect("made");
        whole_disk(Path::new("/dev/sda"), &sys).expect("a whole disk");
        std::fs::write(sys.join("partition"), "1\n").expect("written");
        let said =
            atomos_error::said(&whole_disk(Path::new("/dev/sda1"), &sys).expect_err("a partition"));
        assert_eq!(
            said,
            "/dev/sda1 is a partition, and a disk is written whole, its table and all: name the \
             disk it is on -- nothing has been written"
        );
    }

    /// A boot disk with nothing in its slots, of `sector` sectors and
    /// `whole` of them where it is laid out for a device.
    fn a_layout(sector: sector::Size, whole: Option<u64>) -> atomos_image::disk::Layout<'static> {
        atomos_image::disk::Layout {
            sector,
            guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
            esp: atomos_image::gpt::Guid::from_bytes([2; 16]),
            uki: b"MZ",
            beside: &[],
            system: None,
            data: Vec::new(),
            whole,
        }
    }

    #[test]
    fn where_a_disk_is_written_says_its_sectors_its_size_and_refuses_a_layout_larger() {
        let directory = tempfile::tempdir().expect("a directory");
        let device = directory.path().join("device");
        let large = Onto::Device(stood_in(&device, 8 * 4096, sector::Size::Bytes4096));
        assert_eq!(
            (large.sector(), large.whole()),
            (sector::Size::Bytes4096, Some(8))
        );
        assert!(large.device().is_some());
        assert_eq!(large.identity().expect("asked"), None);
        let file = Onto::opened(&directory.path().join("new.img"), None).expect("to be made");
        assert_eq!(
            (file.sector(), file.whole()),
            (sector::Size::Bytes512, None)
        );
        // A boot disk is larger than this device: refused as it is laid out.
        let refused = Laid::disk(&a_layout(large.sector(), large.whole())).expect_err("small");
        assert!(
            atomos_error::said(&refused).contains("laying the disk out"),
            "{}",
            atomos_error::said(&refused)
        );
        // Laid out for a larger device than the one opened: the image laid
        // out first, refused before a byte of it reaches the device, and
        // taken away.
        let laid = Laid::disk(&a_layout(sector::Size::Bytes4096, Some(8 << 20))).expect("laid out");
        let beside = directory.path().join("beside");
        let said = atomos_error::said(
            &large
                .written(
                    &device,
                    ("medium", &laid),
                    || Ok(beside.clone()),
                    &atomos_output::Output::new(false),
                )
                .expect_err("too small"),
        );
        assert!(said.contains("it does not fit"), "{said}");
        assert!(
            std::fs::read(&device)
                .expect("there")
                .iter()
                .all(|byte| *byte == 0xee),
            "not a byte written"
        );
        assert!(
            !beside.join("install-medium.raw").exists(),
            "the image laid out first taken away"
        );
        // Into a file, made: as large as the layout, its table where a
        // reader finds it.
        let made = directory.path().join("made.img");
        let laid = Laid::disk(&a_layout(sector::Size::Bytes512, None)).expect("laid out");
        let made_later = directory.path().join("made-later.img");
        let later = Onto::opened(&made_later, None).expect("to be made");
        let (said, _) = Onto::opened(&made, None)
            .expect("to be made")
            .written(
                &made,
                ("medium", &laid),
                || Ok(directory.path().to_owned()),
                &atomos_output::Output::new(false),
            )
            .expect("written");
        assert_eq!(said, made.display().to_string());
        assert_eq!(
            std::fs::metadata(&made).expect("there").len(),
            atomos_image::disk::BOOT_DISK
        );
        // Made anew only: something put at the name meanwhile is refused.
        std::fs::write(&made_later, b"put there meanwhile").expect("written");
        let refused = atomos_error::said(
            &later
                .written(
                    &made_later,
                    ("medium", &laid),
                    || Ok(directory.path().to_owned()),
                    &atomos_output::Output::new(false),
                )
                .expect_err("there now"),
        );
        assert!(refused.starts_with("cannot write "), "{refused}");
    }

    #[test]
    fn a_stream_is_written_as_it_was_verified_or_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let from = directory.path().join("system.raw");
        std::fs::write(&from, b"a system").expect("written");
        let held = crate::held::Held::opened(&from).expect("opened");
        let into = directory.path().join("disk.raw");
        let mut file = std::fs::File::create(&into).expect("made");
        // Another file put at its name after it was verified: what was
        // verified is written, through what was opened.
        let other = directory.path().join("other.raw");
        std::fs::write(&other, b"swapped!").expect("written");
        // Over it: the file verified keeps no name.
        moved(Name::path(&other), Name::path(&from), Existing::Replaced).expect("put in its place");
        super::streamed(
            &mut file,
            &super::Stream {
                at: 4096,
                from: &held,
            },
        )
        .expect("written");
        let written = std::fs::read(&into).expect("there");
        assert_eq!(&written[4096..], b"a system");
        assert!(written[..4096].iter().all(|byte| *byte == 0));
        // The file itself written to after it was verified: refused, by the
        // bytes that were written.
        let held = crate::held::Held::opened(&from).expect("opened");
        std::fs::write(&from, b"changed!").expect("written over");
        let said = format!(
            "{:#}",
            super::streamed(&mut file, &super::Stream { at: 0, from: &held }).expect_err("changed")
        );
        assert!(
            said.contains("system.raw changed after it was held to its record"),
            "{said}"
        );
        // Shorter now than when it was verified: refused, never padded.
        std::fs::write(&from, b"short").expect("shortened");
        let said = format!(
            "{:#}",
            super::streamed(&mut file, &super::Stream { at: 0, from: &held }).expect_err("shorter")
        );
        assert!(
            said.contains("5 bytes of the 8 it held when it was verified"),
            "{said}"
        );
    }

    /// A file of a build held as [`crate::held::Held`] holds
    /// one, `bytes`, in a memory file: on a file system of its own, between
    /// which and any other the kernel copies nothing (`EXDEV`).
    fn held_in_memory(bytes: &[u8]) -> crate::held::Held {
        let mut file = std::fs::File::from(
            atomos_syscall::fs::memfd_create("held", atomos_syscall::fs::MemfdFlags::empty())
                .expect("a memory file"),
        );
        std::io::Write::write_all(&mut file, bytes).expect("written");
        crate::held::Held {
            path: "held.raw".into(),
            file,
            bytes: bytes.len() as u64,
            sha256: hex::encode(atomos_cryptography::digest::content(bytes)),
        }
    }

    #[test]
    fn a_stream_whose_blocks_cannot_be_shared_is_read_and_written_and_held_the_same() {
        // Requirement: a system streamed from a file whose blocks the disk's
        // file cannot share -- another file system's -- is written whole and
        // held to the bytes it was verified by, as a shared one is.
        // Technique: a memory file as the source, whose FICLONERANGE into a
        // file of the test's directory is refused. Oracle: the bytes, and
        // the refusal of a changed source.
        let directory = tempfile::tempdir().expect("a directory");
        let into = directory.path().join("disk.raw");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&into)
            .expect("made");
        // More than two pieces, so that the source is read, hashed and
        // written more than once, and its last piece is a part of one.
        let system: Vec<u8> = (0..atomos_cryptography::digest::PIECE * 5 / 2)
            .map(|at| u8::try_from(at % 253).expect("under 253"))
            .collect();
        let held = held_in_memory(&system);
        assert_eq!(super::blocks_shared(&held.file, &file, 0, held.bytes), None);
        super::streamed(
            &mut file,
            &super::Stream {
                at: 4096,
                from: &held,
            },
        )
        .expect("written");
        let written = std::fs::read(&into).expect("there");
        assert_eq!(&written[4096..], system.as_slice());
        // Written to since it was verified: refused by what was written.
        let mut changed = held_in_memory(b"a system");
        changed.sha256 = hex::encode(atomos_cryptography::digest::content(b"another"));
        let said = atomos_error::said(
            &super::streamed(
                &mut file,
                &super::Stream {
                    at: 0,
                    from: &changed,
                },
            )
            .expect_err("changed"),
        );
        assert!(
            said.contains("held.raw changed after it was held to its record"),
            "{said}"
        );
    }

    #[test]
    fn a_disk_s_file_that_cannot_be_written_shares_nothing_and_is_said() {
        // Requirement: a refusal to share blocks sends the stream to be read
        // and written, which says the fault of the files themselves.
        // Technique: a disk's file opened for reading alone, which
        // FICLONERANGE refuses and a write refuses as no file to write
        // (EBADF). Oracle: nothing shared, and the write's error.
        let directory = tempfile::tempdir().expect("a directory");
        let from = directory.path().join("system.raw");
        std::fs::write(&from, vec![7_u8; 8192]).expect("written");
        let held = crate::held::Held::opened(&from).expect("opened");
        let into = directory.path().join("disk.raw");
        std::fs::write(&into, b"").expect("made");
        let mut file = std::fs::File::open(&into).expect("opened");
        assert_eq!(super::blocks_shared(&held.file, &file, 0, held.bytes), None);
        let refused = super::streamed(&mut file, &super::Stream { at: 0, from: &held })
            .expect_err("not open for writing");
        assert_eq!(
            refused.to_string(),
            std::io::Error::from_raw_os_error(atomos_syscall_process::Errno::BADF.raw_os_error())
                .to_string()
        );
    }

    #[test]
    fn the_rest_of_a_shared_stream_is_written_from_its_offset_as_far_as_it_reaches() {
        // Requirement: the part of a system after its shared blocks is
        // written from where they end, and no further than asked or than
        // the source reaches. Technique: a source of known bytes, copied
        // from an offset within it and past its end. Oracle: the bytes
        // written, and their count.
        let source = held_in_memory(b"0123456789");
        let mut written = Vec::new();
        let copied = super::copied((&source.file, 4), &mut written, 3).expect("copied");
        assert_eq!((copied, written.as_slice()), (3, &b"456"[..]));
        let mut written = Vec::new();
        let copied = super::copied((&source.file, 8), &mut written, 5).expect("copied");
        assert_eq!((copied, written.as_slice()), (2, &b"89"[..]));
    }

    #[test]
    fn a_stream_on_a_file_system_that_shares_blocks_is_placed_by_them_and_read_back() {
        // Requirement: a system streamed into a disk's file on the file
        // system of its build is placed by sharing its whole blocks, the
        // rest of a block written, and held to the bytes it was verified by
        // as they lie in the disk's file. Technique: the files beside this
        // test's own program, in the build's directory -- XFS with reflinks
        // on the build machines, where the blocks are shared; elsewhere read
        // and written -- a system of two blocks and a part of a third, at a
        // block's start and off one. Oracle: whether the file system shares
        // at all (`FICLONE` asked of two files of its own), the extents the
        // kernel maps as shared (`FS_IOC_FIEMAP`), the bytes, and the
        // refusal of a source written to since it was verified, by what lies
        // in the disk's file.
        let program = std::env::current_exe().expect("this test's program");
        let beside = program.parent().expect("its directory");
        let directory = tempfile::tempdir_in(beside).expect("a directory beside it");
        let from = directory.path().join("system.raw");
        let system: Vec<u8> = (0..2 * 4096 + 100)
            .map(|at| u8::try_from(at % 251).expect("under 251"))
            .collect();
        std::fs::write(&from, &system).expect("written");
        let into = directory.path().join("disk.raw");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&into)
            .expect("made");
        let held = crate::held::Held::opened(&from).expect("opened");
        // Whether this file system shares blocks at all, asked of the
        // kernel with two files of its own: the oracle of what is shared.
        let probe = directory.path().join("probe");
        std::fs::write(&probe, vec![1_u8; 4096]).expect("written");
        let shares = atomos_syscall::fs::ioctl_ficlone(
            std::fs::File::create(directory.path().join("probed")).expect("made"),
            std::fs::File::open(&probe).expect("opened"),
        )
        .is_ok();
        // The whole blocks shared at a block's start -- two of XFS's and
        // Btrfs's 4 KiB -- the rest written; off a block's start, none.
        let block =
            std::os::unix::fs::MetadataExt::blksize(&held.file.metadata().expect("its size"));
        assert_eq!(
            super::blocks_shared(&held.file, &file, 1 << 20, held.bytes),
            shares
                .then_some(held.bytes - held.bytes % block)
                .filter(|whole| *whole > 0)
        );
        assert_eq!(
            super::blocks_shared(&held.file, &file, 3 * 4096 + 512, held.bytes),
            None
        );
        for at in [1 << 20, 3 * 4096 + 512] {
            super::streamed(&mut file, &super::Stream { at, from: &held }).expect("placed");
            if shares && at == 1 << 20 {
                // What the stream placed by sharing lies in the disk's file
                // as the source's blocks: every extent of its whole blocks
                // shared, as the kernel maps them.
                let whole = held.bytes - held.bytes % block;
                match atomos_syscall::fs::ioctl_fiemap(&file, at, whole) {
                    // OpenZFS clones blocks but maps no extents: what it
                    // shared cannot be seen.
                    Err(atomos_syscall_process::Errno::OPNOTSUPP) => {}
                    extents => {
                        let extents = extents.expect("its extents");
                        assert!(
                            !extents.is_empty() && extents.iter().all(|extent| extent.shared),
                            "{extents:?}"
                        );
                        assert!(
                            extents.iter().map(|extent| extent.length).sum::<u64>() >= whole,
                            "{extents:?}"
                        );
                    }
                }
            }
            let written = std::fs::read(&into).expect("there");
            let at = usize::try_from(at).expect("small");
            assert_eq!(&written[at..at + system.len()], system.as_slice());
        }
        // Written to since it was verified, the same length: what lies in
        // the disk's file is the new bytes, and refused.
        std::fs::write(&from, vec![0_u8; system.len()]).expect("written over");
        let said = atomos_error::said(
            &super::streamed(
                &mut file,
                &super::Stream {
                    at: 1 << 20,
                    from: &held,
                },
            )
            .expect_err("changed"),
        );
        assert!(
            said.contains("system.raw changed after it was held to its record"),
            "{said}"
        );
    }

    /// A system of a gibibyte streamed into a disk's file on the file
    /// system of `TMPDIR`, and made to reach its disk as [`super::raw_into`]
    /// makes it: placed by sharing its blocks ([`super::streamed`]), read
    /// and written ([`super::by_reading`]), and -- a way kept here alone, so
    /// that its rows can be taken again -- copied within the kernel
    /// ([`copied_within_the_kernel`]) and read back, the way measurement 0370
    /// refused; the three taken in turn, the one first changing every round
    /// -- each way's time and the space it took: the bytes of the disk's file that
    /// it alone holds, its extents not shared (`FS_IOC_FIEMAP`, which other
    /// writers to the file system cannot change; none where the file system
    /// maps none), and how far the file system's free blocks fell, signed,
    /// each reading after `syncfs(2)` has made the file system settle what
    /// it frees (`du` counts a shared block for every file it is in).
    #[test]
    #[ignore = "a measurement: run it with --ignored when measurement 0370 is taken again, alone, in a release build"]
    fn a_gibibyte_system_streamed_by_shared_blocks_and_read_and_written() {
        const ROUNDS: usize = 9;
        const WAYS: [&str; 3] = [
            "shared, read back",
            "read and written",
            "copied in the kernel, read back",
        ];
        let directory = tempfile::tempdir().expect("a directory");
        let system = directory.path().join("system.raw");
        let block: Vec<u8> = (0..1 << 20)
            .map(|at: usize| {
                u8::try_from(at.wrapping_mul(2_654_435_761) >> 24 & 0xff).expect("a byte")
            })
            .collect();
        let mut written = std::fs::File::create(&system).expect("made");
        for _ in 0..1024 {
            std::io::Write::write_all(&mut written, &block).expect("written");
        }
        written.sync_all().expect("on its disk");
        let held = crate::held::Held::opened(&system).expect("held");
        let settled = std::fs::File::open(directory.path()).expect("its directory");
        let free = || {
            atomos_syscall::fs::syncfs(&settled).expect("settled");
            let status = atomos_syscall::fs::statvfs(directory.path()).expect("its status");
            i128::from(status.f_bfree * status.f_frsize)
        };
        let own = |file: &std::fs::File| {
            atomos_syscall::fs::ioctl_fiemap(file, 0, u64::MAX)
                .ok()
                .map(|extents| {
                    extents
                        .iter()
                        .filter(|extent| !extent.shared)
                        .map(|extent| extent.length)
                        .sum::<u64>()
                })
        };
        let mut runs = [const { Vec::new() }; WAYS.len()];
        let mut owned = [const { Vec::new() }; WAYS.len()];
        let mut fallen = [const { Vec::new() }; WAYS.len()];
        for round in 0..ROUNDS {
            for turn in 0..WAYS.len() {
                let way = (turn + round) % WAYS.len();
                let into = directory.path().join("disk.raw");
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&into)
                    .expect("made");
                let before = free();
                let started = std::time::Instant::now();
                placed_by(way, &held, &mut file);
                file.sync_all().expect("on its disk");
                runs[way].push(started.elapsed());
                owned[way].push(own(&file));
                fallen[way].push((before - free()) >> 20);
                drop(file);
                std::fs::remove_file(&into).expect("removed");
            }
        }
        println!(
            "way\tfastest ms\tmedian ms\tits own MiB, by its extents (median)\tfree blocks fallen MiB (median)"
        );
        for (way, ((runs, owned), fallen)) in WAYS
            .iter()
            .zip(runs.iter_mut().zip(owned.iter_mut()).zip(fallen.iter_mut()))
        {
            runs.sort_unstable();
            owned.sort_unstable();
            fallen.sort_unstable();
            println!(
                "{way}\t{:.1}\t{:.1}\t{}\t{}",
                runs[0].as_secs_f64() * 1e3,
                runs[ROUNDS / 2].as_secs_f64() * 1e3,
                owned[ROUNDS / 2]
                    .map_or_else(|| "--".to_owned(), |bytes| (bytes >> 20).to_string()),
                fallen[ROUNDS / 2],
            );
        }
    }

    /// A gibibyte's system `held` placed in `file` at 1 MiB the way
    /// numbered `way` of the measurement above, and held to its hash.
    fn placed_by(way: usize, held: &crate::held::Held, file: &mut std::fs::File) {
        if way == 0 {
            super::streamed(
                file,
                &super::Stream {
                    at: 1 << 20,
                    from: held,
                },
            )
            .expect("placed");
        } else if way == 1 {
            let (copied, sha256) =
                super::by_reading((&held.file, 0), file, 1 << 20, held.bytes).expect("copied");
            assert_eq!(copied, held.bytes);
            held.unchanged(&sha256).expect("as verified");
        } else {
            copied_within_the_kernel(&held.file, file, 1 << 20, held.bytes);
            std::io::Seek::seek(file, std::io::SeekFrom::Start(1 << 20)).expect("its start");
            let sha256 = crate::held::sha256_of(&mut std::io::Read::take(file, held.bytes))
                .expect("read back");
            held.unchanged(&sha256).expect("as verified");
        }
    }

    /// `bytes` of `from` copied within the kernel into `into` at `at`
    /// (`copy_file_range(2)`, which XFS answers by sharing blocks): the
    /// first design's step, which measurement 0370 refused and which the
    /// measurement above keeps for its rows alone.
    fn copied_within_the_kernel(from: &std::fs::File, into: &std::fs::File, at: u64, bytes: u64) {
        let (mut from_offset, mut to_offset) = (0, at);
        while from_offset < bytes {
            let length = usize::try_from(bytes - from_offset).unwrap_or(usize::MAX);
            let copied = atomos_syscall::fs::copy_file_range(
                from,
                &mut from_offset,
                into,
                &mut to_offset,
                length,
            )
            .expect("copied");
            assert_ne!(copied, 0, "{from_offset} of {bytes} bytes copied");
        }
    }

    #[test]
    fn a_disk_written_into_a_file_says_what_it_could_not_write_and_where() {
        let directory = tempfile::tempdir().expect("a directory");
        let into = directory.path().join("disk.raw");
        std::fs::write(&into, b"there before").expect("written");
        let laid = Laid::disk(&a_layout(sector::Size::Bytes512, None)).expect("laid out");
        // A file that is not open for writing.
        let said = atomos_error::said(
            &super::raw_into(
                &mut std::fs::File::open(&into).expect("opened"),
                &into,
                &laid,
            )
            .expect_err("read only"),
        );
        assert!(
            said.contains(&format!("writing {}", into.display())),
            "{said}"
        );
        // A system shorter than it was verified: said with where it went.
        let from = directory.path().join("system.raw");
        std::fs::write(&from, b"a system").expect("written");
        let held = crate::held::Held::opened(&from).expect("opened");
        std::fs::write(&from, b"a sys").expect("shortened");
        let streamed = Laid {
            streams: vec![super::Stream {
                at: 1 << 20,
                from: &held,
            }],
            ..laid
        };
        let said = atomos_error::said(
            &super::raw_into(
                &mut std::fs::OpenOptions::new()
                    .write(true)
                    .open(&into)
                    .expect("opened"),
                &into,
                &streamed,
            )
            .expect_err("shorter"),
        );
        assert!(
            said.contains(&format!(
                "writing {} into {} at byte 1048576",
                from.display(),
                into.display()
            )),
            "{said}"
        );
        assert!(said.contains("5 bytes of the 8"), "{said}");
    }

    #[test]
    fn a_destination_with_no_name_or_not_to_be_written_is_refused_before_it_is() {
        let said = atomos_error::said(
            &Onto::opened(Path::new(""), None)
                .map(drop)
                .expect_err("no name"),
        );
        assert!(said.contains(" names no file"), "{said}");
        // A file this user may not write, where the user is not root, who
        // may write any.
        if !atomos_syscall::process::geteuid().is_root() {
            let directory = tempfile::tempdir().expect("a directory");
            let kept = directory.path().join("kept.img");
            std::fs::write(&kept, b"kept").expect("written");
            atomos_testkit::mode::set(&kept, 0o444).expect("read only");
            let said =
                atomos_error::said(&Onto::opened(&kept, None).map(drop).expect_err("read only"));
            assert!(
                said.contains(&format!("cannot write {}", kept.display())),
                "{said}"
            );
            assert_eq!(std::fs::read(&kept).expect("there"), b"kept");
        }
    }

    #[test]
    fn an_image_is_written_onto_a_device_every_byte_holes_as_zeroes_and_nothing_past_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let image = directory.path().join("disk.raw");
        // Data, a hole, data: a disk image as the installer leaves one.
        let file = std::fs::File::create(&image).expect("made");
        std::os::unix::fs::FileExt::write_all_at(&file, &[0x11; 4096], 0).expect("written");
        std::os::unix::fs::FileExt::write_all_at(&file, b"later", 3 * 4096).expect("written");
        // And a hole to its end, which the filesystem says holds no data.
        file.set_len(5 * 4096).expect("its size");
        drop(file);
        // Written from what it was made as: another image put at its name
        // after is never read (the coordinator's security review,
        // 2026-12-20).
        let staged = std::fs::File::open(&image).expect("opened");
        let other = directory.path().join("other.raw");
        std::fs::write(&other, vec![0x99; 5 * 4096]).expect("written");
        // Over it: the image made keeps no name.
        moved(Name::path(&other), Name::path(&image), Existing::Replaced)
            .expect("put in its place");
        let device = directory.path().join("device");
        let output = atomos_output::Output::new(false);
        let disk = stood_in(&device, 8 * 4096, sector::Size::Bytes4096);
        assert_eq!(
            (disk.bytes, disk.sector, disk.to_string()),
            (
                8 * 4096,
                sector::Size::Bytes4096,
                "sdx: a test's, 1.0\u{a0}MB, removable".to_owned()
            )
        );
        // Its partitions within the first two blocks and its end from the
        // fourth: the holes zeroed there, and between them left as it was.
        disk.written((&image, staged), 2 * 4096..4 * 4096, &output)
            .expect("written");
        let held = std::fs::read(&device).expect("there");
        assert!(held[..4096].iter().all(|byte| *byte == 0x11));
        assert!(
            held[4096..2 * 4096].iter().all(|byte| *byte == 0),
            "the hole zeroed within the partitions"
        );
        assert!(
            held[2 * 4096..3 * 4096].iter().all(|byte| *byte == 0xee),
            "past them, in no partition, left as it was"
        );
        assert_eq!(&held[3 * 4096..3 * 4096 + 5], b"later");
        assert!(held[3 * 4096 + 5..4 * 4096].iter().all(|byte| *byte == 0));
        assert!(
            held[4 * 4096..5 * 4096].iter().all(|byte| *byte == 0),
            "the hole at its end zeroed"
        );
        assert!(
            held[5 * 4096..].iter().all(|byte| *byte == 0xee),
            "nothing past it"
        );
    }

    #[test]
    fn an_image_larger_than_the_device_is_refused_before_a_byte() {
        let directory = tempfile::tempdir().expect("a directory");
        let image = directory.path().join("disk.raw");
        std::fs::write(&image, vec![0x11; 4 * 4096]).expect("written");
        let device = directory.path().join("device");
        let output = atomos_output::Output::new(false);
        let small = atomos_error::said(
            &stood_in(&device, 2 * 4096, sector::Size::Bytes512)
                .written(
                    (&image, std::fs::File::open(&image).expect("opened")),
                    4 * 4096..4 * 4096,
                    &output,
                )
                .expect_err("refused"),
        );
        assert!(
            small.contains(&format!(
                "{} holds 8.2\u{a0}kB (8192 bytes) and the disk laid out for it 16.4\u{a0}kB \
                 (16384 bytes): it does not fit",
                device.display()
            )),
            "{small}"
        );
        assert!(
            std::fs::read(&device)
                .expect("there")
                .iter()
                .all(|byte| *byte == 0xee),
            "not a byte written"
        );
    }

    /// Write data, zeroes and a tail that no block is a multiple of, as a
    /// device would be written, into a file in `directory`; answer whether the
    /// writes went past the page cache, and what the file holds.
    fn as_onto_a_device(directory: &Path) -> (bool, Vec<u8>) {
        std::fs::create_dir_all(directory).expect("made");
        let path = directory.join(format!("device-{}", std::process::id()));
        std::fs::write(&path, vec![0xee; 5 * ALIGNED]).expect("what was there before");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("opened");
        let found = atomos_init::direct::past_the_cache(&file).expect("asked");
        let mut out = Out::new(file, found.unwrap_or(Alignment::CACHED));
        let direct = found.is_some();
        let mut storage = vec![0u8; 3 * ALIGNED];
        let start = storage.as_ptr().align_offset(ALIGNED);
        let buffer = &mut storage[start..start + 2 * ALIGNED];
        buffer.fill(0x11);
        out.write(buffer).expect("two blocks");
        out.zero(ALIGNED as u64, buffer).expect("one of zeroes");
        out.write(&[0x22; 100]).expect("a tail");
        out.file.sync_all().expect("flushed");
        let held = std::fs::read(&path).expect("there");
        let _ = std::fs::remove_file(&path);
        (direct, held)
    }

    /// Written past the cache as onto a disk of `offset`-byte blocks whose
    /// writes past it are aligned in memory to `memory`, whatever the
    /// filesystem of the test's own directories says: into a file on the
    /// tmpfs every Linux system has at `/dev/shm`, which takes `O_DIRECT` at
    /// any alignment since Linux 6.6 -- the turn to the cache is the
    /// writer's. A whole block and its memory at the place, then a tail no
    /// block is a multiple of, then a whole block again.
    fn turned_at_a_tail(offset: u32, memory: u32) {
        let block = usize::try_from(offset).expect("small");
        let directory = tempfile::tempdir_in("/dev/shm").expect("a directory in memory");
        let path = directory.path().join("device");
        std::fs::write(&path, vec![0xee; 2 * block + ALIGNED]).expect("what was there before");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened");
        let flags = atomos_syscall::fs::fcntl_getfl(&file).expect("its flags");
        atomos_syscall::fs::fcntl_setfl(&file, flags | atomos_syscall::fs::OFlags::DIRECT)
            .expect("past it");
        let alignment = Alignment::reported(
            atomos_syscall::fs::StatxFlags::DIOALIGN.bits(),
            offset,
            memory,
        )
        .expect("an alignment");
        let mut out = Out {
            file: file.try_clone().expect("a second descriptor"),
            alignment,
            at: 0,
        };
        let mut storage = vec![0u8; 3 * ALIGNED];
        let start = storage.as_ptr().align_offset(ALIGNED);
        storage[start..start + block].fill(0x11);
        let whole = &storage[start..start + block];
        out.write(whole).expect("a block");
        assert_eq!(out.alignment, alignment, "a whole block, past the cache");
        let flags = atomos_syscall::fs::fcntl_getfl(&out.file).expect("its flags");
        assert!(
            flags.contains(atomos_syscall::fs::OFlags::DIRECT),
            "{flags:?}"
        );
        out.write(&[0x22; 100]).expect("a tail");
        assert_eq!(out.alignment, Alignment::CACHED, "the rest through it");
        let flags = atomos_syscall::fs::fcntl_getfl(&out.file).expect("its flags");
        assert!(
            !flags.contains(atomos_syscall::fs::OFlags::DIRECT),
            "{flags:?}"
        );
        out.write(whole).expect("a block");
        assert_eq!(out.at, 2 * u64::from(offset) + 100);
        let mut held = vec![0u8; 2 * block + ALIGNED];
        std::os::unix::fs::FileExt::read_exact_at(&file, &mut held, 0).expect("there");
        assert!(held[..block].iter().all(|byte| *byte == 0x11));
        assert!(held[block..block + 100].iter().all(|byte| *byte == 0x22));
        assert!(
            held[block + 100..2 * block + 100]
                .iter()
                .all(|byte| *byte == 0x11)
        );
        assert!(held[2 * block + 100..].iter().all(|byte| *byte == 0xee));
    }

    #[test]
    fn a_write_its_alignment_does_not_admit_turns_the_rest_to_the_cache() {
        // Disks of 512-byte and of 4096-byte logical blocks, their memory
        // aligned as virtio's (512), NVMe's (4) and a page.
        for (offset, memory) in [(512, 512), (512, 4), (4096, 4096), (4096, 512)] {
            turned_at_a_tail(offset, memory);
        }
    }

    #[test]
    fn a_device_is_opened_alone_or_said_why_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("device");
        std::fs::write(&path, [0u8; 512]).expect("written");
        // O_EXCL without O_CREAT asks nothing of a file: only a block
        // device is held for one opener -- through what was found, which a
        // name taken away meanwhile does not change.
        let found = atomos_syscall::fs::open(
            &path,
            atomos_syscall::fs::OFlags::PATH,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("found");
        moved(
            Name::path(&path),
            Name::path(&directory.path().join("moved")),
            Existing::Refused,
        )
        .expect("moved");
        std::fs::write(&path, b"another").expect("written");
        let mut opened = alone(&found, &path).expect("opened");
        std::io::Write::write_all(&mut opened, b"x").expect("written");
        assert_eq!(std::fs::read(&path).expect("there"), b"another");
        assert_eq!(
            std::fs::read(directory.path().join("moved")).expect("there")[0],
            b'x',
            "what was found is what was written"
        );
        let said = atomos_error::said(&unopened(
            std::io::Error::from_raw_os_error(atomos_syscall_process::Errno::NOENT.raw_os_error()),
            &directory.path().join("missing"),
        ));
        assert!(
            said.starts_with(&format!(
                "cannot open {}/missing to write it, and nothing has been written: ",
                directory.path().display()
            )),
            "{said}"
        );
        // What the kernel answers for a device something else holds.
        let held = unopened(
            std::io::Error::from_raw_os_error(atomos_syscall_process::Errno::BUSY.raw_os_error()),
            Path::new("/dev/sdx"),
        );
        let said = atomos_error::said(&held);
        assert!(
            said.starts_with(
                "/dev/sdx could not be opened for this program alone -- something holds it, a \
                 swap, a RAID or a volume group -- and nothing has been written: "
            ),
            "{said}"
        );
    }

    #[test]
    fn an_esp_held_is_said_as_held_and_anything_else_as_the_kernel_says_it() {
        // Partition of what the kernel answers an ESP's opening alone:
        // busy, where it is mounted or another program holds it, and
        // anything else, said with the kernel's word.
        let at = Path::new("/dev/block/8:1");
        let busy = esp_unopened(
            at,
            std::io::Error::from_raw_os_error(atomos_syscall_process::Errno::BUSY.raw_os_error()),
        );
        assert!(
            busy.to_string().starts_with(
                "the ESP, /dev/block/8:1, is mounted or held by another program, and nothing has \
                 been written"
            ),
            "{}",
            atomos_error::said(&busy)
        );
        let other = esp_unopened(at, std::io::Error::other("refused"));
        assert_eq!(
            atomos_error::said(&other),
            "opening the ESP, /dev/block/8:1: refused"
        );
    }

    #[test]
    fn a_device_is_written_past_the_cache_where_it_can_be_and_through_it_where_not() {
        let expected = |held: &[u8]| {
            held[..2 * ALIGNED].iter().all(|byte| *byte == 0x11)
                && held[2 * ALIGNED..3 * ALIGNED].iter().all(|byte| *byte == 0)
                && held[3 * ALIGNED..3 * ALIGNED + 100]
                    .iter()
                    .all(|byte| *byte == 0x22)
                && held[3 * ALIGNED + 100..].iter().all(|byte| *byte == 0xee)
        };
        // A filesystem that writes past its cache, as a disk does: the tail
        // goes through the cache after the blocks went past it.
        let (direct, held) =
            as_onto_a_device(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/devices"));
        assert!(expected(&held), "every byte where it belongs");
        // And one that takes no such write: through the cache from the start.
        // The system's temporary directory, as /tmp is memory on many
        // systems -- Debian's since 13.
        let memory = tempfile::Builder::new()
            .prefix("atomos-devices-")
            .tempdir()
            .expect("a directory of the test's own");
        let (cached, held) = as_onto_a_device(memory.path());
        assert!(expected(&held), "every byte where it belongs");
        assert!(
            direct || !cached,
            "where one goes past the cache, it is the disk's"
        );
    }

    #[test]
    fn a_device_is_in_use_where_it_or_a_partition_of_it_is_mounted() {
        let mountinfo = atomos_mounts::read(
            b"22 1 259:2 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw\n\
              30 22 8:17 / /media/stick rw - vfat /dev/sdb1 rw\n\
              31 22 0:5 / /dev rw - devtmpfs udev rw\n",
        )
        .expect("a mount table");
        let numbers = ["8:16".to_owned(), "8:17".to_owned()];
        assert_eq!(mounted(&numbers, &mountinfo), ["/media/stick"]);
        assert_eq!(
            mounted(&["8:32".to_owned()], &mountinfo),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_usb_disk_without_a_serial_is_said_without_its_hub_s() {
        // Boundary of the search upwards: the USB device it is, which shows
        // no serial, ends it. Oracle: the serial a person recognises is the
        // disk's own; what is above the USB device, its hub's, is not.
        let directory = tempfile::tempdir().expect("a directory");
        let sys = directory.path().join("8:16");
        std::fs::create_dir_all(&sys).expect("made");
        let usb = directory.path().join("usb1/1-3");
        std::fs::create_dir_all(usb.join("host1/target1/1:0:0:0")).expect("made");
        std::fs::write(usb.join("idVendor"), "0781\n").expect("written");
        std::fs::write(directory.path().join("usb1/serial"), "HUB-0001\n").expect("written");
        std::os::unix::fs::symlink(usb.join("host1/target1/1:0:0:0"), sys.join("device"))
            .expect("a link");
        std::fs::write(sys.join("removable"), "1\n").expect("written");
        assert_eq!(said(&sys, 1 << 30), "1.0\u{a0}GB, removable");
    }

    #[test]
    fn a_device_this_user_may_not_write_is_said_as_not_opened() {
        // Partition of the kernel's answers to opening alone: refused for
        // its permissions, said as a device that cannot be opened, with the
        // kernel's word.
        // Root may write anywhere, its permissions or not: what follows only
        // where this is not root.
        if atomos_syscall::process::geteuid().is_root() {
            return;
        }
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("device");
        std::fs::write(&path, [0u8; 512]).expect("written");
        atomos_testkit::mode::set(&path, 0o444).expect("read only");
        let found = atomos_syscall::fs::open(
            &path,
            atomos_syscall::fs::OFlags::PATH,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("found");
        let refused = alone(&found, &path).expect_err("not this user's to write");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "cannot open {} to write it, and nothing has been written: ",
                path.display()
            )),
            "{said}"
        );
        assert_eq!(std::fs::read(&path).expect("there"), [0u8; 512]);
    }

    #[test]
    fn an_esp_admitted_alone_is_held_to_the_sectors_the_kernel_says() {
        // State transition through the ESP's admission: its numbers the
        // ones listed, nothing of it mounted, opened alone -- and then
        // measured, where the kernel says its sectors. A file says none
        // (ENOTTY): refused, never taken for 512 (decision 0133).
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("esp");
        std::fs::write(&path, [0u8; 4096]).expect("written");
        let found = atomos_syscall::fs::open(
            &path,
            atomos_syscall::fs::OFlags::PATH,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("found");
        let esp = crate::admission::EspExclusive {
            disk: Path::new("/dev/sdx"),
            numbers: (8, 1),
            mounts: &[],
        };
        let refused = esp_alone(&esp, &path, &found, (8, 1)).expect_err("no sectors said");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "cannot ask the kernel how large the sectors of {} are (ioctl, BLKSSZGET), and \
                 nothing has been written: ",
                path.display()
            )),
            "{said}"
        );
    }

    #[test]
    fn an_image_whose_holes_cannot_be_asked_is_read_never_zeroed_in_its_place() {
        // Boundary of what the image's filesystem says of its data: neither
        // where it is nor that there is none -- an error, here a descriptor
        // that reads nothing (O_PATH). Oracle: a filesystem that cannot say
        // is taken to hold data there, so nothing it holds is taken for a
        // hole: the image is read, the read refused, and said as a write cut
        // short -- the device not zeroed in its place.
        let directory = tempfile::tempdir().expect("a directory");
        let image = directory.path().join("disk.raw");
        std::fs::write(&image, vec![0x11; 2 * 4096]).expect("written");
        let unreadable = std::fs::File::from(
            atomos_syscall::fs::open(
                &image,
                atomos_syscall::fs::OFlags::PATH,
                atomos_syscall::fs::Mode::empty(),
            )
            .expect("found"),
        );
        let device = directory.path().join("device");
        let said = atomos_error::said(
            &stood_in(&device, 4 * 4096, sector::Size::Bytes4096)
                .written(
                    (&image, unreadable),
                    4 * 4096..4 * 4096,
                    &atomos_output::Output::new(false),
                )
                .expect_err("not read"),
        );
        assert!(
            said.starts_with(&format!(
                "writing {} to {}: what is there now is neither the old contents nor the image",
                image.display(),
                device.display()
            )),
            "{said}"
        );
        assert!(
            std::fs::read(&device)
                .expect("there")
                .iter()
                .all(|byte| *byte == 0xee),
            "nothing zeroed in place of what it holds"
        );
    }

    // The whole way onto a device, as root, is a QEMU test in
    // crates/atomos-testkit/tests/qemu/installer.rs, whose guest is root and
    // has disks of its own of both sector sizes:
    // installer::atomos_installer_write_lays_a_medium_out_in_each_disk_s_sectors_and_it_starts
}
