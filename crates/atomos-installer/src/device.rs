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
//! device says it is aligned ([`crate::direct`]).

use std::cell::Cell;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_image::sector;
use atomos_image::sparse::Extent;
use atomos_mounts::Mount;
use atomos_output::{Output, Route};
use atomos_syscall::fs::{FileType, Mode, OFlags};

use crate::direct::{self, Alignment};
use crate::error::{Error, Result, Said as _};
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

/// Where the kernel names its disks: what is written there is a device.
const DEVICES: &str = "/dev";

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
/// installer medium's, in the sectors it was laid out in, and how far its
/// partitions reach -- past that, on a device larger than it, nothing is
/// written but the table's backup at the end.
#[derive(Debug)]
pub struct Laid<'a> {
    sector: sector::Size,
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
    pub fn disk(layout: &atomos_image::disk::Layout<'a>) -> Result<Self> {
        Ok(Self {
            sector: layout.sector,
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
    ) -> Result<Self> {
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
            sector: medium.sector,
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
    /// A link, a name under `/dev` that is no device, what is neither a disk
    /// nor a file, a device told its sectors, a directory that is not there,
    /// or what [`Device::opened`] refuses.
    pub fn opened(at: &Path, files: Option<sector::Size>) -> Result<Self> {
        let devices = atomos_syscall::fs::stat(DEVICES)
            .ok()
            .map(|devices| devices.st_dev);
        let on_devices = |found: &OwnedFd| {
            atomos_syscall::fs::fstat(found).is_ok_and(|stat| Some(stat.st_dev) == devices)
        };
        let lexically = std::path::absolute(at).is_ok_and(|at| at.starts_with(DEVICES));
        let sector = files.unwrap_or(sector::Size::Bytes512);
        // Opened and asked what it is in one step: what is asked is what
        // was opened.
        let (found, stat) = match atomos_syscall::fs::open(
            at,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .and_then(|found| atomos_syscall::fs::fstat(&found).map(|stat| (found, stat)))
        {
            Ok(found) => found,
            Err(atomos_syscall_process::Errno::NOENT) => {
                let directory = at
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let directory = atomos_syscall::fs::open(
                    directory,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .said_with(|| format!("cannot write {}", at.display()))?;
                if lexically || on_devices(&directory) {
                    return Err(Error::new(format!(
                        "{} is not there, and a disk under {DEVICES} is one the kernel made: is \
                         the disk in? Nothing has been written -- `lsblk` lists the disks it has \
                         made",
                        at.display()
                    )));
                }
                let name = at
                    .file_name()
                    .said_with(|| format!("{} names no file", at.display()))?
                    .to_owned();
                return Ok(Self::New {
                    directory,
                    name,
                    sector,
                });
            }
            Err(error) => {
                return Err(error).said_with(|| format!("cannot look at {}", at.display()));
            }
        };
        let under = lexically || Some(stat.st_dev) == devices;
        let kind = FileType::from_raw_mode(stat.st_mode);
        match kind {
            FileType::BlockDevice => match files {
                None => Ok(Self::Device(Device::of(at, &found)?)),
                Some(_) => Err(Error::new(format!(
                    "{} is a device, whose sectors the kernel says: --sector-size is for a disk \
                     that is a file",
                    at.display()
                ))),
            },
            FileType::RegularFile if under => Err(Error::new(format!(
                "{} is a file under {DEVICES}, where the kernel names its disks: no disk, and \
                 nothing has been written to it -- name the disk the kernel made",
                at.display()
            ))),
            FileType::RegularFile => Ok(Self::File {
                file: reopened(&found, OFlags::RDWR)
                    .said_with(|| format!("cannot write {}", at.display()))?,
                sector,
            }),
            FileType::Symlink => {
                let leads = std::fs::read_link(at)
                    .map_or_else(|_| "somewhere".to_owned(), |to| to.display().to_string());
                Err(Error::new(format!(
                    "{} is a link to {leads}, and a disk is written by its own name: name what it \
                     leads to -- nothing has been written",
                    at.display()
                )))
            }
            _ => Err(Error::new(format!(
                "{} is neither a disk nor a file: name the disk, /dev/sdb for example, or a file",
                at.display()
            ))),
        }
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
    pub fn identity(&self) -> Result<Option<(u64, u64)>> {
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
        beside: impl FnOnce() -> Result<PathBuf>,
        output: &Output,
    ) -> Result<(String, std::fs::File)> {
        match self {
            Self::Device(device) => {
                let said = format!("{} ({}: {})", at.display(), device.name, device.said);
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

    /// The file at `at`, which `what` -- a virtual machine's disk, in a
    /// format of its own (decision 0141) -- is written into: found and
    /// opened as every destination is, and refused where it is a device,
    /// which no format but the disk itself is written onto. Nothing is
    /// written to it yet.
    ///
    /// # Errors
    ///
    /// A device.
    pub fn into_file(self, at: &Path, what: &str) -> Result<IntoFile> {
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

/// A file a disk is written into in a format of its own, found and opened
/// as [`Onto`] finds it, and not written to yet.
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
    pub fn emptied(self, at: &Path) -> Result<std::fs::File> {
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
fn made_in(directory: &OwnedFd, name: &std::ffi::OsStr, at: &Path) -> Result<std::fs::File> {
    atomos_syscall::fs::openat(
        directory,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map(std::fs::File::from)
    .said_with(|| format!("cannot write {}", at.display()))
}

/// What `found` opened as a path is, opened again through its descriptor
/// with `flags`: the same file, whatever is at its name now.
fn reopened(
    found: &OwnedFd,
    flags: OFlags,
) -> std::result::Result<std::fs::File, atomos_syscall_process::Errno> {
    atomos_syscall::fs::open(
        format!("/proc/self/fd/{}", found.as_raw_fd()),
        flags | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
}

/// One disk written as a raw disk image of its size, at `at`: a file of its
/// own, its old contents gone, which is the disk where a file was named for
/// it, and what is written onto a device where it is one. Made anew where
/// `fresh` says so -- refusing whatever is at its name, a link someone else
/// put there among them, and readable by its owner alone -- or the
/// operator's file, written over.
/// What was written, opened to be read: a device is written from it, never
/// from what is at its name by then.
///
/// # Errors
///
/// A file that cannot be made or written, said by its name.
pub fn raw_at(at: &Path, laid: &Laid<'_>, fresh: bool) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    if fresh {
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::remove_file(at) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).said_with(|| format!("removing {}", at.display()));
            }
        }
        options.create_new(true).mode(0o600);
    } else {
        // Emptied as it is written, not as it is opened.
        options.create(true).truncate(false);
    }
    let mut file = options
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
pub fn raw_into(file: &mut std::fs::File, at: &Path, laid: &Laid<'_>) -> Result<()> {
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

/// `stream`'s bytes written into `file` where it goes, read through what
/// was opened when it was verified and hashed as they are written: every
/// one of them, as many as it held then, and the bytes it was verified by
/// -- a file shorter now, or written to since, is refused.
fn streamed(file: &mut std::fs::File, stream: &Stream<'_>) -> Result<()> {
    let held = stream.from;
    std::io::Seek::rewind(&mut &held.file)?;
    file.seek(SeekFrom::Start(stream.at))?;
    let mut digest = atomos_cryptography::digest::Sha256::new();
    let mut copied = 0;
    let mut buffer = vec![0; CHUNK];
    let mut from = (&held.file).take(held.bytes);
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        file.write_all(&buffer[..read])?;
        copied += read as u64;
    }
    if copied != held.bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "{copied} bytes of the {} it held when it was verified",
                held.bytes
            ),
        )
        .into());
    }
    held.unchanged(&hex::encode(digest.finish()))
}

/// The sectors of the disk at `at`, opened as `file`: a device's, as the
/// kernel says them -- refused `--sector-size`, which is for a file -- and
/// a file's as `files` says, 512 where it says none.
///
/// # Errors
///
/// A device told its sectors, or one whose sectors the kernel does not say
/// ([`sector_of`]).
pub fn sector_of_disk(
    file: &std::fs::File,
    at: &Path,
    (device, files): (bool, Option<sector::Size>),
) -> Result<sector::Size> {
    match (device, files) {
        (true, None) => sector_of(file, at),
        (true, Some(_)) => Err(Error::new(format!(
            "{} is a device, whose sectors the kernel says: --sector-size is for a disk that is \
             a file",
            at.display()
        ))),
        (false, files) => Ok(files.unwrap_or(sector::Size::Bytes512)),
    }
}

/// A whole disk, opened to be written by this program alone once
/// everything that would stop the write has been asked: what it holds, the
/// sectors the kernel says it has, its name, and what it is as a person
/// recognises it.
#[derive(Debug)]
pub struct Device {
    path: PathBuf,
    out: Out,
    numbers: (u32, u32),
    bytes: u64,
    sector: sector::Size,
    name: String,
    said: String,
}

impl Device {
    /// The device at `device`, opened by its own name ([`Onto::opened`]'s
    /// way) for this program alone once this is root, it is a whole disk and
    /// nothing has it mounted.
    ///
    /// # Errors
    ///
    /// As `Device::of`, which reads what it opened; a name that is not there, a link, or no device.
    pub fn opened(device: &Path) -> Result<Self> {
        let found = atomos_syscall::fs::open(
            device,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .said_with(|| {
            format!(
                "cannot open {}, and nothing has been written",
                device.display()
            )
        })?;
        Self::of(device, &found)
    }

    /// The device `found`, opened as a path at `device`, opened for this
    /// program alone through its descriptor once this is root, it is a block
    /// device, a whole disk and nothing has it mounted.
    ///
    /// # Errors
    ///
    /// Why it will not be written, said before anything is: not root, no
    /// device, a partition, mounted, held by something else, of sectors no
    /// disk atomos lays out has, or one the kernel says nothing of.
    fn of(device: &Path, found: &OwnedFd) -> Result<Self> {
        // First, because it is the one a person can do something about at
        // once.
        if !atomos_syscall::process::geteuid().is_root() {
            return Err(Error::new(format!(
                "writing onto {} needs root, and nothing has been written: run it again as root, \
                 the finished builds named with --images -- root never builds",
                device.display()
            )));
        }
        let stat = atomos_syscall::fs::fstat(found)
            .said_with(|| format!("cannot look at {}", device.display()))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::BlockDevice {
            return Err(Error::new(format!(
                "{} is no device, and nothing has been written to it",
                device.display()
            )));
        }
        let numbers = (
            atomos_syscall::fs::major(stat.st_rdev),
            atomos_syscall::fs::minor(stat.st_rdev),
        );
        let sys = PathBuf::from(format!("/sys/dev/block/{}:{}", numbers.0, numbers.1));
        if sys.join("partition").exists() {
            return Err(Error::new(format!(
                "{} is a partition, and a disk atomos writes is a whole disk with its own table: \
                 name the disk it is on",
                device.display()
            )));
        }
        let used = in_use(&sys, &atomos_mounts::table().unwrap_or_default());
        if !used.is_empty() {
            return Err(Error::new(format!(
                "{} is in use -- mounted at {} -- and nothing has been written: unmount it first",
                device.display(),
                used.join(", ")
            )));
        }
        // Exclusively, and through what was found: the kernel refuses a
        // device something else holds, which is what a check of the mounts
        // cannot see -- a swap, a RAID, a volume group -- and what is opened
        // is what was checked, whatever is at the name now.
        let file = alone(found, device)?;
        let sector = sector_of(&file, device)?;
        let alignment = direct::device_past_the_cache(&file, true, device)?;
        let mut out = Out::new(file, alignment);
        let bytes = out
            .file
            .seek(SeekFrom::End(0))
            .said_with(|| format!("cannot tell how large {} is", device.display()))?;
        out.file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            path: device.to_path_buf(),
            out,
            numbers,
            bytes,
            sector,
            name: named(&sys, device),
            said: said(&sys, bytes),
        })
    }

    /// The device at `at`, opened ([`Device::opened`]) as the one measured
    /// and confirmed for `serial`: of these `numbers` and `bytes`, not
    /// another disk put in its place since. Where `at` is a link -- a disk
    /// named by one under `/dev/disk/by-id` -- the device it leads to,
    /// which the numbers hold to the one measured.
    ///
    /// # Errors
    ///
    /// As [`Device::opened`]; or another disk than the one measured.
    pub fn measured(at: &Path, (numbers, bytes): ((u32, u32), u64), serial: &str) -> Result<Self> {
        let real = std::fs::canonicalize(at)
            .said_with(|| format!("cannot find {}, and nothing has been written", at.display()))?;
        let device = Self::opened(&real)?;
        if (device.numbers, device.bytes) != (numbers, bytes) {
            return Err(Error::new(format!(
                "{} is another disk than the one measured and confirmed for {serial} -- its \
                 numbers or its size changed -- and nothing has been written to it",
                at.display()
            )));
        }
        Ok(device)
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
    ) -> Result<std::fs::File> {
        std::fs::create_dir_all(beside).said_with(|| format!("making {}", beside.display()))?;
        let image = beside.join(format!("install-{named}.raw"));
        // Passed over: from the end of what the layout places to the last
        // mebibyte, in no partition and with no signature of what was there.
        let passed = laid.reach..self.bytes.saturating_sub(END).max(laid.reach);
        // Written onto the device through what it was made as, never
        // opened by its name again: whatever is put at the name meanwhile
        // is never read.
        let onto = raw_at(&image, laid, true)
            .and_then(|staged| self.written((&image, staged), (laid.sector, passed), output));
        let _ = std::fs::remove_file(&image);
        onto
    }

    /// The disk image at `image`, opened as `source`, laid out in sectors of
    /// `laid`, written
    /// onto it with the progress on `output`: every byte the image stores,
    /// the device told to zero what it does not but within `passed` -- in no
    /// partition, nothing there that anything reads -- and flushed to the
    /// device. What lies within `passed` is left: zeroing it would cost a
    /// large stick the minutes of writing every byte of it where it cannot
    /// zero a range itself. The device, flushed and open to be read back
    /// through, past nothing.
    ///
    /// # Errors
    ///
    /// An image laid out in other sectors than the device's or larger than
    /// it, refused before a byte; or what went wrong while it was written,
    /// saying that what is there now is neither what was nor the image.
    pub fn written(
        mut self,
        (image, mut source): (&Path, std::fs::File),
        (laid, passed): (sector::Size, std::ops::Range<u64>),
        output: &Output,
    ) -> Result<std::fs::File> {
        if laid != self.sector {
            return Err(Error::new(format!(
                "{} has {} sectors, and the disk was laid out in {} ones for it: nothing has been \
                 written -- was another disk put in its place?",
                self.path.display(),
                self.sector,
                laid
            )));
        }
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
                "{} holds {} bytes and the disk laid out for it {size}: it does not fit, and \
                 nothing has been written",
                self.path.display(),
                self.bytes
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

/// The device `found`, at `device`, opened to be written -- and read back
/// -- by this program alone (`O_EXCL`) through its descriptor: the kernel
/// refuses one
/// something else holds (`EBUSY`).
fn alone(found: &OwnedFd, device: &Path) -> Result<std::fs::File> {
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
pub fn sector_of(file: &std::fs::File, at: &Path) -> Result<sector::Size> {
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
fn sector_said(at: &Path, block: u32) -> Result<sector::Size> {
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
/// Blade, 28.7 GiB, serial 4C530001, removable`. What the kernel does not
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
    parts.push(atomos_output::size(holds));
    if let Some(serial) = serial(sys, &read) {
        parts.push(format!("serial {serial}"));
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

/// The serial the kernel knows of the disk under `sys`: its own -- a
/// virtio disk's -- or its device's, an `NVMe` controller's, or the nearest
/// above it that has one, up to the USB device it is, a stick's. Nothing for
/// a disk whose serial the kernel does not show, a SATA drive's, which only
/// an inquiry asks, nor for a USB device without one.
fn serial(sys: &Path, read: &impl Fn(&Path) -> Option<String>) -> Option<String> {
    read(&sys.join("serial")).or_else(|| {
        let device = std::fs::canonicalize(sys.join("device")).ok()?;
        for above in device.ancestors().take(8) {
            if let Some(serial) = read(&above.join("serial")) {
                return Some(serial);
            }
            // A USB device ends the search, with its serial or without: what
            // is above it, its hub's, is no serial of the disk's.
            if above.join("idVendor").exists() {
                return None;
            }
        }
        None
    })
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
#[must_use]
pub fn mounted(numbers: &[String], mounts: &[Mount]) -> Vec<String> {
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
) -> Result<()> {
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
            let take = usize::try_from(left.min(CHUNK as u64)).unwrap_or(CHUNK);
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
    fn through_the_cache(&mut self) -> std::io::Result<()> {
        let flags = atomos_syscall::fs::fcntl_getfl(&self.file)?;
        atomos_syscall::fs::fcntl_setfl(&self.file, flags - atomos_syscall::fs::OFlags::DIRECT)?;
        self.alignment = Alignment::CACHED;
        Ok(())
    }

    /// These bytes, here.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if !self.alignment.admits(bytes, self.at) {
            self.through_the_cache()?;
        }
        self.file.write_all(bytes)?;
        self.at += bytes.len() as u64;
        Ok(())
    }

    /// Past this many bytes, which the device was told to zero.
    fn skip(&mut self, length: u64) -> std::io::Result<()> {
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
    fn zero(&mut self, length: u64, buffer: &mut [u8]) -> std::io::Result<()> {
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
pub(crate) mod tests {
    use std::path::Path;

    use atomos_image::sector;

    use super::{
        Device, IntoFile, Laid, Onto, Out, alone, in_use, mounted, named, said, sector_of,
        sector_of_disk, sector_said, unopened,
    };
    use crate::direct::Alignment;

    /// A block of the writes a test makes: a page, a multiple of every
    /// logical block a disk of Linux 6.12 has on x86-64.
    const ALIGNED: usize = 4096;

    #[test]
    fn a_file_that_cannot_be_emptied_is_said_and_one_that_can_is_empty() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("runner.qcow2");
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
        assert_eq!(
            std::error::Error::source(&refused)
                .and_then(|source| source.downcast_ref::<atomos_syscall_process::Errno>())
                .copied(),
            Some(atomos_syscall_process::Errno::NOTTY),
            "{said}"
        );
    }

    /// A file at `path` standing for a device of `bytes` that held `0xee`
    /// before, of `sector`-byte sectors, opened as one is: written through
    /// the page cache, as a file of the test's own directory may not be
    /// written past it.
    pub(crate) fn stood_in(path: &Path, bytes: u64, sector: sector::Size) -> Device {
        std::fs::write(path, vec![0xee; usize::try_from(bytes).expect("small")])
            .expect("what was there before");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("opened");
        Device {
            path: path.to_path_buf(),
            out: Out::new(file, Alignment::CACHED),
            numbers: (0, 0),
            bytes,
            sector,
            name: "sdx".to_owned(),
            said: "a test's, 1 MiB, removable".to_owned(),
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
        if let Some(device) = std::fs::read_dir("/sys/block")
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| Path::new("/dev").join(entry.file_name()))
            .find(|path| path.exists())
        {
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
        assert_eq!(said(&sys, 30 << 30), "30.0 GiB, not removable");
        std::fs::write(sys.join("device/vendor"), "SanDisk \n").expect("written");
        std::fs::write(sys.join("device/model"), " Cruzer   Blade\n").expect("written");
        std::fs::write(sys.join("removable"), "1\n").expect("written");
        assert_eq!(
            said(&sys, 30 << 30),
            "SanDisk Cruzer Blade, 30.0 GiB, removable"
        );
        std::fs::write(sys.join("device/vendor"), "  \n").expect("written");
        assert_eq!(said(&sys, 1 << 30), "Cruzer Blade, 1.0 GiB, removable");
        // Its serial: the device's, or the nearest above it with one -- a
        // USB stick's -- or its own, as a virtio disk shows it.
        let usb = directory.path().join("usb1/1-2");
        std::fs::create_dir_all(usb.join("host0/target0/0:0:0:0")).expect("made");
        std::fs::write(usb.join("serial"), "4C530001\n").expect("written");
        std::fs::remove_dir_all(sys.join("device")).expect("removed");
        std::os::unix::fs::symlink(usb.join("host0/target0/0:0:0:0"), sys.join("device"))
            .expect("a link");
        assert_eq!(said(&sys, 1 << 30), "1.0 GiB, serial 4C530001, removable");
        std::fs::write(sys.join("serial"), "virtio-1\n").expect("written");
        assert_eq!(said(&sys, 1 << 30), "1.0 GiB, serial virtio-1, removable");
        std::fs::remove_file(sys.join("serial")).expect("removed");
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
    fn a_disk_s_sectors_are_a_device_s_own_and_a_file_s_as_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        std::fs::write(&path, b"a disk").expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        assert_eq!(
            sector_of_disk(&file, &path, (false, None)).expect("a file"),
            sector::Size::Bytes512
        );
        assert_eq!(
            sector_of_disk(&file, &path, (false, Some(sector::Size::Bytes4096))).expect("said"),
            sector::Size::Bytes4096
        );
        let told = atomos_error::said(
            &sector_of_disk(&file, &path, (true, Some(sector::Size::Bytes512)))
                .expect_err("a device answers itself"),
        );
        assert!(
            told.contains("--sector-size is for a disk that is a file"),
            "{told}"
        );
        // A device the kernel says nothing of -- a file here -- is refused.
        let unsaid =
            atomos_error::said(&sector_of_disk(&file, &path, (true, None)).expect_err("no"));
        assert!(unsaid.contains("BLKSSZGET"), "{unsaid}");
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
        std::fs::rename(&other, &from).expect("put in its place");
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
        let uki = vec![0xAB; 4096];
        let layout = atomos_image::disk::Layout {
            sector: atomos_image::sector::Size::Bytes512,
            guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
            esp: atomos_image::gpt::Guid::from_bytes([2; 16]),
            uki: &uki,
            beside: &[],
            system: None,
            data: Vec::new(),
            whole: None,
        };
        let laid = super::Laid::disk(&layout).expect("laid out");
        let bytes = laid.bytes();
        super::raw_at(&image, &laid, true).expect("written");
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
        super::raw_at(&at.join("install-S2.raw"), &laid, true).expect("made");
        std::fs::create_dir(at.join("install-S3.raw")).expect("a directory");
        let directory =
            super::raw_at(&at.join("install-S3.raw"), &laid, true).expect_err("a directory");
        assert!(
            atomos_error::said(&directory).starts_with("removing "),
            "{}",
            atomos_error::said(&directory)
        );
        let nowhere =
            super::raw_at(&at.join("gone/disk.raw"), &laid, false).expect_err("no directory");
        assert!(
            atomos_error::said(&nowhere).starts_with("cannot write "),
            "{}",
            atomos_error::said(&nowhere)
        );
    }

    #[test]
    fn a_device_is_no_file_a_virtual_machine_s_disk_goes_into() {
        // Decision 0141: a virtual machine's disk goes into a file in its
        // hypervisor's format, never onto a device, which is refused before
        // anything is written. Technique: example. Oracle: the decision.
        let directory = tempfile::tempdir().expect("a directory");
        let stick = directory.path().join("stick.qcow2");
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
        assert!(
            std::fs::read(&stick)
                .expect("there")
                .iter()
                .all(|byte| *byte == 0xee),
            "nothing written"
        );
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
            std::fs::set_permissions(&kept, std::os::unix::fs::PermissionsExt::from_mode(0o444))
                .expect("read only");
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
        std::fs::rename(&other, &image).expect("put in its place");
        let device = directory.path().join("device");
        let output = atomos_output::Output::new(false);
        let disk = stood_in(&device, 8 * 4096, sector::Size::Bytes4096);
        assert_eq!(
            (disk.bytes, disk.sector, disk.said.as_str(), disk.numbers),
            (
                8 * 4096,
                sector::Size::Bytes4096,
                "a test's, 1 MiB, removable",
                (0, 0)
            )
        );
        // Its partitions within the first two blocks and its end from the
        // fourth: the holes zeroed there, and between them left as it was.
        disk.written(
            (&image, staged),
            (sector::Size::Bytes4096, 2 * 4096..4 * 4096),
            &output,
        )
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
    fn an_image_of_other_sectors_or_larger_than_the_device_is_refused_before_a_byte() {
        let directory = tempfile::tempdir().expect("a directory");
        let image = directory.path().join("disk.raw");
        std::fs::write(&image, vec![0x11; 4 * 4096]).expect("written");
        let device = directory.path().join("device");
        let output = atomos_output::Output::new(false);
        let said = |result: crate::Result<std::fs::File>| {
            atomos_error::said(&result.expect_err("refused"))
        };
        let other = said(
            stood_in(&device, 8 * 4096, sector::Size::Bytes4096).written(
                (&image, std::fs::File::open(&image).expect("opened")),
                (sector::Size::Bytes512, 4 * 4096..4 * 4096),
                &output,
            ),
        );
        assert!(
            other.contains("has 4096-byte sectors, and the disk was laid out in 512-byte ones"),
            "{other}"
        );
        let small = said(stood_in(&device, 2 * 4096, sector::Size::Bytes512).written(
            (&image, std::fs::File::open(&image).expect("opened")),
            (sector::Size::Bytes512, 4 * 4096..4 * 4096),
            &output,
        ));
        assert!(small.contains("it does not fit"), "{small}");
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
        let found = crate::direct::past_the_cache(&file).expect("asked");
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
            atomos_syscall::fs::OFlags::PATH | atomos_syscall::fs::OFlags::CLOEXEC,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("found");
        std::fs::rename(&path, directory.path().join("moved")).expect("moved");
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
    fn a_device_is_refused_to_anybody_but_root_before_anything_is_written() {
        // Only where this is not root: as root the refusal would not come,
        // and no test writes onto a real disk.
        if atomos_syscall::process::geteuid().is_root() {
            return;
        }
        let Some(disk) = std::fs::read_dir("/sys/block")
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| Path::new("/dev").join(entry.file_name()))
            .find(|path| path.exists())
        else {
            return;
        };
        // The one thing asked before any other: whether this is root.
        let why = Device::opened(&disk)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(
            why.contains("needs root") && why.contains("nothing has been written"),
            "{why}"
        );
        assert!(why.contains("root never builds"), "{why}");
    }

    // The whole way onto a device, as root, is a QEMU test in
    // crates/atomos-testkit/tests/qemu.rs, whose guest is root and has disks
    // of its own of both sector sizes:
    // atomos_installer_write_lays_a_medium_out_in_each_disk_s_sectors_and_it_starts
}
