// SPDX-License-Identifier: Apache-2.0

//! The UKI in whatever a build wrote: the `.efi` itself, or a disk with it on
//! its EFI System Partition -- raw, fixed VHD, qcow2 or stream-optimised VMDK.
//!
//! What `atomos test` reads an image it is handed with: the claims are in the
//! UKI's own sections ([`crate::uki::carried`]), and a virtual machine's UKI
//! is on its disk, where the firmware finds it. So this reads each format the
//! way a hypervisor does -- the disk a guest sees, wherever the format keeps
//! each part of it -- then the partition table for the ESP, then FAT32 for
//! the UKI: on a disk whose system is in a slot, the version's under
//! `EFI/Linux/` that systemd-boot at `EFI/BOOT/BOOTX64.EFI` starts (decision
//! 0061); on any other, the file at that fallback path itself.
//!
//! Nothing is read that is not needed: a disk of many gigabytes is opened, not
//! loaded. Each format is read as it is specified, not only as this project
//! writes it; what this project never writes -- a qcow2 with compressed
//! clusters, a dynamic VHD -- is refused by name rather than read wrong. So
//! is a qcow2 with a backing file, but for the one this project does write:
//! the disk `atomos test` starts a disk image from ([`crate::overlay`]), read
//! by [`overlay`] through the image it is named over and no other file.
//!
//! [`esp`] reads every file of a disk's ESP, and where the partition lies:
//! what that disk holds again, around another UKI.
//!
//! The file may be anyone's, so nothing it says is taken on trust: no table is
//! allocated larger than the format's largest disk needs, no grain inflates
//! past a grain, and a chain of clusters that loops ends as an error.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::gpt::{Guid, Kind};
use crate::load_option::{HardDrive, LoadOption};
use crate::sector;

/// What could not be read, and of which file.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read.
    #[error("{}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// It is not what it would have to be.
    #[error("{}: {why}", path.display())]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        why: Unreadable,
    },
}

/// What is wrong with a file, or with the disk or the EFI System Partition
/// in it, that it holds no UKI this reads.
#[derive(Debug, thiserror::Error)]
pub enum Unreadable {
    /// A read past the end of what is read from.
    #[error("{length} bytes at {at} are past the end of {what}")]
    PastEnd {
        /// How many bytes.
        length: usize,
        /// Where.
        at: u64,
        /// What they would have been read from.
        what: &'static str,
    },
    /// A part of the file could not be read.
    #[error("{what}: {why}")]
    Unread {
        /// Which part.
        what: &'static str,
        /// What the system said.
        why: std::io::Error,
    },
    /// A VHD of a type other than fixed.
    #[error("a VHD of type {kind}, and only a fixed one ({FIXED_VHD}) is read")]
    VhdUnfixed {
        /// Its type.
        kind: u32,
    },
    /// A qcow2 of a version this does not read.
    #[error("qcow2 version {version}, and 2 and 3 are read")]
    Qcow2Version {
        /// The version it says.
        version: u32,
    },
    /// A qcow2 asking for features this does not read.
    #[error(
        "a qcow2 with features this does not read ({features:#x}): an external data file, \
         another compression, or entries of another size"
    )]
    Qcow2Features {
        /// Its incompatible features.
        features: u64,
    },
    /// A qcow2 with a backing file.
    #[error("a qcow2 with a backing file, whose disk is partly elsewhere")]
    Qcow2Backed,
    /// What is read as an overlay that is none: no qcow2, or one with no
    /// backing file.
    #[error("no qcow2 over another file: not the disk a test starts a disk image from")]
    NotAnOverlay,
    /// An overlay over another file than the one it is read over.
    #[error("an overlay of {named}, not of the disk it is read over")]
    OverlayOfAnother {
        /// The backing file it names.
        named: String,
    },
    /// An overlay that reads its backing file in another format than it
    /// has, or in one it does not name.
    #[error(
        "an overlay that names {said:?} as its backing file's format, which is {is}: QEMU \
         would read the disk otherwise than this does"
    )]
    OverlayFormat {
        /// The format it names, empty where it names none.
        said: String,
        /// The format the backing file has.
        is: &'static str,
    },
    /// An encrypted qcow2.
    #[error("an encrypted qcow2")]
    Qcow2Encrypted,
    /// A qcow2 of a cluster size no qcow2 has.
    #[error("qcow2 clusters of 2^{bits} bytes, which no qcow2 has")]
    Qcow2Clusters {
        /// The size, as a power of two.
        bits: u32,
    },
    /// A qcow2 whose first table is larger than any disk needs.
    #[error("a qcow2 first table of {bytes} bytes")]
    Qcow2Table {
        /// Its size.
        bytes: u64,
    },
    /// A qcow2 cluster that is compressed.
    #[error("a compressed qcow2 cluster, which this does not read")]
    Qcow2Compressed,
    /// A VMDK that is not stream-optimised.
    #[error("a VMDK that is not stream-optimised, which this does not read")]
    VmdkUnstreamed,
    /// A VMDK without its footer where the format puts it.
    #[error("a VMDK whose footer is not where the format puts it")]
    VmdkFooter,
    /// A VMDK of grains or tables no VMDK has.
    #[error("a VMDK with grains of {sectors} sectors and tables of {per_table}")]
    VmdkGeometry {
        /// The sectors of a grain.
        sectors: u64,
        /// The entries of a table.
        per_table: u64,
    },
    /// A VMDK whose directory is larger than any disk needs.
    #[error("a VMDK directory of {bytes} bytes")]
    VmdkDirectory {
        /// Its size.
        bytes: u64,
    },
    /// A VMDK grain longer than deflate makes of one.
    #[error("a VMDK grain of {length} compressed bytes")]
    VmdkGrain {
        /// Its compressed length.
        length: u32,
    },
    /// A VMDK grain that does not inflate.
    #[error("a VMDK grain that does not inflate: {why}")]
    VmdkDeflated {
        /// What inflating it said.
        why: std::io::Error,
    },
    /// A VMDK grain that inflates past a grain.
    #[error("a VMDK grain that inflates past a grain")]
    VmdkInflated,
    /// Something larger than this machine addresses.
    #[error("{what} too large")]
    Oversized {
        /// What.
        what: &'static str,
    },
    /// A place past what this machine addresses.
    #[error("past the {what}")]
    Unaddressed {
        /// Past what.
        what: &'static str,
    },
    /// A disk without a GPT.
    #[error("no GPT partition table: not a disk an image is on")]
    Unpartitioned,
    /// A partition table of entries no GPT has.
    #[error("a partition table of {count} entries of {size} bytes, which no GPT is")]
    GptEntries {
        /// How many entries.
        count: u32,
        /// How large each.
        size: u32,
    },
    /// An EFI System Partition that ends before it starts.
    #[error("an EFI System Partition that ends before it starts")]
    EspReversed,
    /// A disk without an EFI System Partition.
    #[error("no EFI System Partition on the disk")]
    NoEsp,
    /// An EFI System Partition that is not FAT32.
    #[error("an EFI System Partition that is not FAT32")]
    NotFat32,
    /// A FAT32 volume of a sector size FAT32 does not have.
    #[error("a FAT32 volume of sectors of {sector} bytes")]
    FatSectors {
        /// Its sector size.
        sector: u64,
    },
    /// A FAT32 volume of clusters that are not a power of two sectors.
    #[error("a FAT32 volume of clusters of {sectors} sectors")]
    FatClusters {
        /// Its sectors per cluster.
        sectors: u64,
    },
    /// A FAT chain longer than its size allows.
    #[error("a FAT chain that goes on past the {most} clusters its size allows")]
    ChainOverlong {
        /// The most clusters it may have.
        most: u64,
    },
    /// A FAT chain through a cluster past the volume.
    #[error("a FAT chain through cluster {cluster}, past the volume")]
    ChainOutside {
        /// The cluster.
        cluster: u32,
    },
    /// A FAT chain that loops.
    #[error("a FAT chain that comes back to cluster {cluster}")]
    ChainLoop {
        /// The cluster it comes back to.
        cluster: u32,
    },
    /// A directory reached twice, from two entries or from below itself.
    #[error("a FAT directory at cluster {cluster} reached twice")]
    DirectoryTwice {
        /// Its first cluster.
        cluster: u32,
    },
    /// Files whose lengths together are more than the volume holds: one
    /// cluster's bytes named by two of them.
    #[error("files of {length} bytes on a FAT32 volume that holds {held}")]
    FilesOverlong {
        /// Their lengths, together.
        length: u64,
        /// What the volume's clusters hold.
        held: u64,
    },
    /// A file longer than its clusters.
    #[error("a file of {length} bytes in {held} bytes of clusters")]
    FileOverlong {
        /// The length it says.
        length: u64,
        /// What its clusters hold.
        held: u64,
    },
    /// No file where the firmware looks.
    #[error("no {BOOT_FILE} on the EFI System Partition")]
    NoBootFile,
}

/// What a file a build wrote is, as a hypervisor tells the formats apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// The UKI itself, which firmware starts from an ESP.
    Uki,
    /// A disk, byte for byte.
    Raw,
    /// A fixed VHD: a raw disk and a footer.
    Vhd,
    /// A qcow2 file.
    Qcow2,
    /// A stream-optimised VMDK.
    Vmdk,
}

/// A file a build wrote: what it is, and the UKI it is or carries.
#[derive(Debug)]
pub struct Image {
    /// Its format.
    pub format: Format,
    /// The UKI: the file itself, or what the disk holds where the firmware
    /// looks -- or, where that is systemd-boot, the newest version's it
    /// starts.
    pub uki: Vec<u8>,
    /// What starts that UKI where it is a version's under `EFI/Linux/`
    /// (decision 0061): nothing for a UKI, a disk that holds it where the
    /// firmware looks, or one with no boot loader to start it by.
    pub started: Option<Started>,
    /// The list of the partitions the machine may create its pools on, as
    /// its ESP holds it (Q-370, [`crate::disk::MEMBERS_FILE`]): nothing for a
    /// UKI, or a disk whose ESP holds none.
    pub members: Option<Vec<u8>>,
    /// The unique GUID of every partition its table holds, in the order a
    /// GPT stores it and the table lists them: what tells a member the list
    /// names on this disk from one on another. Nothing for a UKI.
    pub partitions: Vec<[u8; 16]>,
    /// The boot entry the firmware has to be given to start the disk
    /// (decision 0061): where its ESP holds atomos's systemd-boot under
    /// `EFI/atomos/` ([`crate::disk::BESIDE_LOADER`]) and the fallback path
    /// is not atomos's ([`crate::disk::owns_the_fallback`]) -- a disk
    /// `atomos install --beside` installed beside another system's loader
    /// -- one that names that loader on the ESP's partition
    /// ([`LoadOption::atomos`]). Nothing for a UKI, or a disk the firmware
    /// starts from its fallback path by itself.
    pub entry: Option<LoadOption>,
}

/// How a disk's ESP starts the version whose UKI it holds under
/// `EFI/Linux/`: what a disk that starts the same version elsewhere -- the
/// one `atomos test` starts a disk image's test image from -- holds as this
/// one does, so that the machine boots as it would from this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The version, as the UKI's name says it: `20261209T0130Z`.
    pub version: String,
    /// The UKI's name under `EFI/Linux/`, its boot counter with it where it
    /// has one -- `atomos_20261209T0130Z+2-1.efi` -- as systemd-boot reads
    /// and renames it.
    pub name: String,
    /// The boot loader the firmware starts it by: systemd-boot under
    /// `EFI/atomos/` on an ESP shared with another system
    /// ([`crate::disk::BESIDE_LOADER`]), at the fallback path on any other.
    pub loader: Vec<u8>,
}

/// A disk's EFI System Partition, every file on it and where it lies: what
/// the disk `atomos test` starts a disk image from holds again, around the
/// test's UKI ([`crate::overlay`]).
#[derive(Debug)]
pub struct Esp {
    /// The disk's format.
    pub format: Format,
    /// How large the disk is, in bytes, as a guest sees it.
    pub disk: u64,
    /// The size of the logical sector the disk is laid out in: where its
    /// partition table's header is, at the second.
    pub sector: sector::Size,
    /// Where the partition starts on the disk, in bytes.
    pub at: u64,
    /// How large it is, in bytes.
    pub size: u64,
    /// Every file on it, by its path from the root, its directories' and
    /// its own long names where they have them, in the order the
    /// directories list them.
    pub files: Vec<(String, Vec<u8>)>,
    /// The path of the UKI the disk starts, as [`Image::uki`] is found: a
    /// version's under `EFI/Linux/`, or the file at the fallback path.
    pub started: String,
    /// What the volume records of how it was last let go.
    pub state: crate::fat::State,
}

impl Format {
    /// QEMU's name for the format of a disk in it -- what a qcow2 over the
    /// disk names as its backing file's -- and nothing for a UKI, which is
    /// no disk.
    #[must_use]
    pub fn qemu(self) -> Option<&'static str> {
        match self {
            Self::Uki => None,
            Self::Raw => Some("raw"),
            Self::Vhd => Some("vpc"),
            Self::Qcow2 => Some("qcow2"),
            Self::Vmdk => Some("vmdk"),
        }
    }
}

/// Read the file at `path`.
///
/// # Errors
///
/// [`Error`]: a file that cannot be read, or holds neither a UKI nor a disk
/// with one on its ESP.
pub fn image(path: &Path) -> Result<Image, Error> {
    let (file, length) = opened(path)?;
    from_reader(file, length, path)
}

/// Read what `source` holds, `length` bytes of it, as [`image`] reads a
/// file; `path` is what an error calls it.
///
/// # Errors
///
/// As [`image`].
pub fn from_reader<'r, R: Read + Seek + 'r>(
    file: R,
    length: u64,
    path: &Path,
) -> Result<Image, Error> {
    match held(file, length, path)? {
        Held::Uki(mut file) => {
            let mut uki = Vec::new();
            file.read_to_end(&mut uki).map_err(|source| Error::Io {
                path: path.to_owned(),
                source,
            })?;
            Ok(Image {
                format: Format::Uki,
                uki,
                started: None,
                members: None,
                partitions: Vec::new(),
                entry: None,
            })
        }
        Held::Disk(format, mut disk) => {
            on_the_disk(format, disk.as_mut()).map_err(|why| unreadable(path, why))
        }
    }
}

/// Read the disk at `path`, a qcow2 over the disk at `backing` -- the disk
/// `atomos test` starts a disk image from ([`crate::overlay`]) -- as
/// [`image`] reads a disk: what the overlay holds, and beneath it what the
/// backing file does, read in the format it has, which the overlay names.
/// The backing file is the one given, never one the overlay names
/// otherwise.
///
/// # Errors
///
/// As [`image`], of either file; and a file that is no overlay of
/// `backing`, or names another format for it than it has.
pub fn overlay(path: &Path, backing: &Path) -> Result<Image, Error> {
    let (file, _) = opened(path)?;
    let beneath = opened(backing)?;
    overlay_from_reader(file, beneath, (path, backing))
}

/// Read what `file` holds over what `backing` holds, a reader and its
/// length, as [`overlay`] reads the files at `paths`: the overlay's, and the
/// backing file's, the name the overlay has to name it by.
///
/// # Errors
///
/// As [`overlay`].
pub fn overlay_from_reader<'r, R: Read + Seek + 'r, B: Read + Seek + 'r>(
    mut file: R,
    (backing, backing_length): (B, u64),
    (path, backing_path): (&Path, &Path),
) -> Result<Image, Error> {
    let mut start = [0u8; 4];
    read_file_at(&mut file, 0, &mut start, "the overlay's header")
        .map_err(|why| unreadable(path, why))?;
    if start != QCOW2_MAGIC {
        return Err(unreadable(path, Unreadable::NotAnOverlay));
    }
    let Held::Disk(format, beneath) = held(backing, backing_length, backing_path)? else {
        return Err(unreadable(path, Unreadable::NotAnOverlay));
    };
    let mut disk = Qcow2::open(
        file,
        Some(Beneath {
            disk: beneath,
            named: name_of(backing_path),
            format: format.qemu().unwrap_or_default(),
        }),
    )
    .map_err(|why| unreadable(path, why))?;
    on_the_disk(Format::Qcow2, &mut disk).map_err(|why| unreadable(path, why))
}

/// The logical sector the disk at `path` is laid out in: where its
/// partition table's header is, at the second sector of 512 bytes or of
/// 4096 -- what a hypervisor is to present the disk in, for its firmware to
/// find the table where it is (decision 0133).
///
/// # Errors
///
/// As [`image`]; a UKI, which is no disk, has no table.
pub fn sector(path: &Path) -> Result<sector::Size, Error> {
    let (file, length) = opened(path)?;
    let Held::Disk(_, mut disk) = held(file, length, path)? else {
        return Err(unreadable(path, Unreadable::Unpartitioned));
    };
    header_of(disk.as_mut())
        .map(|(sector, _)| sector)
        .map_err(|why| unreadable(path, why))
}

/// Read the ESP of the disk at `path`: every file on it, and where it lies.
///
/// # Errors
///
/// As [`image`]; a UKI, which is no disk, has none.
pub fn esp(path: &Path) -> Result<Esp, Error> {
    let (file, length) = opened(path)?;
    esp_from_reader(file, length, path)
}

/// Read the ESP of the disk `source` holds, `length` bytes of it, as
/// [`esp`] reads a file's; `path` is what an error calls it.
///
/// # Errors
///
/// As [`esp`].
pub fn esp_from_reader<'r, R: Read + Seek + 'r>(
    file: R,
    length: u64,
    path: &Path,
) -> Result<Esp, Error> {
    let Held::Disk(format, mut disk) = held(file, length, path)? else {
        return Err(unreadable(path, Unreadable::Unpartitioned));
    };
    esp_on(format, disk.as_mut()).map_err(|why| unreadable(path, why))
}

/// The ESP of the disk `disk`, of `format`: every file on it, and where it
/// lies.
fn esp_on(format: Format, disk: &mut dyn Disk) -> Result<Esp, Unreadable> {
    let size = disk.size();
    let (esp, _) = esp_of(disk)?;
    let (at, partition, sector) = (esp.at, esp.size, esp.sector);
    let mut fat = Fat::open(esp)?;
    let (_, started) = fat.boot_file()?;
    Ok(Esp {
        format,
        disk: size,
        sector,
        at,
        size: partition,
        files: fat.files()?,
        started: started.map_or_else(
            || crate::disk::BOOT_FILE.to_owned(),
            |started| format!("{}/{}", crate::disk::BOOT_IMAGES, started.name),
        ),
        state: fat.state,
    })
}

/// The file at `path`, opened, and its length: where its end is, which a
/// block device -- a medium read back where it was written -- says as a file
/// does, and its metadata, whose length is nought for a device, does not.
fn opened(path: &Path) -> Result<(std::fs::File, u64), Error> {
    use std::io::Seek as _;
    let io = |source| Error::Io {
        path: path.to_owned(),
        source,
    };
    let mut file = std::fs::File::open(path).map_err(io)?;
    let length = file.seek(std::io::SeekFrom::End(0)).map_err(io)?;
    file.rewind().map_err(io)?;
    Ok((file, length))
}

/// What a file is unreadable as, said with its name.
fn unreadable(path: &Path, why: Unreadable) -> Error {
    Error::Unreadable {
        path: path.to_owned(),
        why,
    }
}

/// The name a qcow2 over the file at `path` names it by: the path's bytes.
fn name_of(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    path.as_os_str().as_bytes().to_vec()
}

/// What a file holds: a UKI, handed back to be read whole, or a disk, as
/// its format has a guest see it.
enum Held<'r, R> {
    Uki(R),
    Disk(Format, Box<dyn Disk + 'r>),
}

/// What `file`, `length` bytes long, holds, by what it starts or ends with;
/// `path` is what an error calls it.
fn held<'r, R: Read + Seek + 'r>(
    mut file: R,
    length: u64,
    path: &Path,
) -> Result<Held<'r, R>, Error> {
    let io = |source| Error::Io {
        path: path.to_owned(),
        source,
    };
    let mut start = [0u8; 4];
    file.read_exact(&mut start).map_err(io)?;
    file.seek(SeekFrom::Start(0)).map_err(io)?;

    if start[..2] == *b"MZ" {
        return Ok(Held::Uki(file));
    }
    Ok(if start == QCOW2_MAGIC {
        Held::Disk(
            Format::Qcow2,
            Box::new(Qcow2::open(file, None).map_err(|why| unreadable(path, why))?),
        )
    } else if start == VMDK_MAGIC {
        Held::Disk(
            Format::Vmdk,
            Box::new(Vmdk::open(file, length).map_err(|why| unreadable(path, why))?),
        )
    } else {
        match vhd(&mut file, length).map_err(io)? {
            Some(FIXED_VHD) => Held::Disk(
                Format::Vhd,
                Box::new(Raw {
                    file,
                    size: length - SECTOR,
                }),
            ),
            Some(other) => {
                return Err(unreadable(path, Unreadable::VhdUnfixed { kind: other }));
            }
            None => Held::Disk(Format::Raw, Box::new(Raw { file, size: length })),
        }
    })
}

/// What the disk `disk`, of `format`, holds on its ESP: the UKI it starts,
/// what starts it, and the list of its pools' members; and its partitions.
fn on_the_disk(format: Format, disk: &mut dyn Disk) -> Result<Image, Unreadable> {
    let (esp, partitions) = esp_of(disk)?;
    let partition = HardDrive::of_a_gpt(
        esp.named.0,
        Guid::stored(esp.named.1),
        esp.at / esp.sector.bytes(),
        esp.size / esp.sector.bytes(),
    );
    let mut fat = Fat::open(esp)?;
    let (uki, started) = fat.boot_file()?;
    let members = fat.members()?;
    let entry = fat.entry(partition)?;
    Ok(Image {
        format,
        uki,
        started,
        members,
        partitions,
        entry,
    })
}

/// A sector, as every one of these formats counts them.
const SECTOR: u64 = 512;

/// The largest table a reader allocates: QEMU's own limit on a qcow2's first
/// table, which covers a disk far larger than any configuration declares.
const LARGEST_TABLE: u64 = 32 << 20;

/// Where the firmware looks, as the error says it is missing.
const BOOT_FILE: &str = "EFI/BOOT/BOOTX64.EFI";

/// The `N` bytes at `at`, or zeroes for what is past the end.
fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    bytes
        .get(at..)
        .and_then(<[u8]>::first_chunk)
        .copied()
        .unwrap_or([0; N])
}

/// `value` as this machine addresses memory, or `unaddressed` where it is
/// past what it can.
fn addressed(value: u64, unaddressed: Unreadable) -> Result<usize, Unreadable> {
    usize::try_from(value).map_err(|_| unaddressed)
}

/// What a read of `into.len()` bytes at `at` says when it is past `size`.
fn within(at: u64, length: usize, size: u64, what: &'static str) -> Result<(), Unreadable> {
    if at.saturating_add(length as u64) > size {
        return Err(Unreadable::PastEnd { length, at, what });
    }
    Ok(())
}

/// A disk a guest sees, read at any offset.
trait Disk {
    /// Fill `into` from `at`; what the format does not hold is zeroes.
    fn read_at(&mut self, at: u64, into: &mut [u8]) -> Result<(), Unreadable>;

    /// How large the disk is, in bytes.
    fn size(&self) -> u64;
}

/// Read `into` from `file` at `at`, saying what was being read where it fails.
fn read_file_at<R: Read + Seek>(
    file: &mut R,
    at: u64,
    into: &mut [u8],
    what: &'static str,
) -> Result<(), Unreadable> {
    file.seek(SeekFrom::Start(at))
        .and_then(|_| file.read_exact(into))
        .map_err(|why| Unreadable::Unread { what, why })
}

/// A raw disk, or the disk in a fixed VHD, which is a raw one with a footer.
struct Raw<R> {
    file: R,
    size: u64,
}

impl<R: Read + Seek> Disk for Raw<R> {
    fn read_at(&mut self, at: u64, into: &mut [u8]) -> Result<(), Unreadable> {
        within(at, into.len(), self.size, "the disk")?;
        read_file_at(&mut self.file, at, into, "the disk")
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// A fixed VHD's type: its disk is the file but for the footer.
const FIXED_VHD: u32 = 2;

/// The type of VHD the file is, where it is one: a footer of 512 bytes at its
/// end, saying `conectix`, and the type at byte 60.
fn vhd<R: Read + Seek>(file: &mut R, length: u64) -> std::io::Result<Option<u32>> {
    if length < SECTOR {
        return Ok(None);
    }
    let mut footer = [0u8; 512];
    file.seek(SeekFrom::Start(length - SECTOR))?;
    file.read_exact(&mut footer)?;
    file.seek(SeekFrom::Start(0))?;
    Ok((footer[..8] == *b"conectix").then(|| u32::from_be_bytes(field(&footer, 60))))
}

/// What a qcow2 file begins with.
const QCOW2_MAGIC: [u8; 4] = [b'Q', b'F', b'I', 0xfb];

/// The bits of a table entry that are an offset in the file.
const QCOW2_OFFSET: u64 = 0x00ff_ffff_ffff_fe00;

/// A cluster whose data is compressed, which this project never writes.
const QCOW2_COMPRESSED: u64 = 1 << 62;

/// The one incompatible feature a reader may ignore: the file was not closed
/// cleanly, which leaves its reference counts in doubt and not its data.
const QCOW2_DIRTY: u64 = 1;

/// A qcow2 disk: its clusters, found through two levels of tables -- and,
/// for an overlay, the disk beneath, which every cluster it does not hold
/// is read from.
struct Qcow2<'r, R> {
    file: R,
    cluster_bits: u32,
    size: u64,
    /// The first level: where each second-level table is.
    l1: Vec<u64>,
    /// The last second-level table read, by its index in the first: one
    /// covers half a gibibyte of disk, so a UKI is read through one or two.
    l2: Option<(usize, Vec<u64>)>,
    beneath: Option<Box<dyn Disk + 'r>>,
}

/// The disk an overlay is read over, the name the overlay must name it by,
/// and QEMU's name for its format, which the overlay must name too.
struct Beneath<'r> {
    disk: Box<dyn Disk + 'r>,
    named: Vec<u8>,
    format: &'static str,
}

/// Where a cluster of a qcow2's disk is read from.
#[derive(Debug, PartialEq, Eq)]
enum Cluster {
    /// The file, at this offset.
    At(u64),
    /// Nowhere: it reads as zeroes, as its entry says.
    Zeroes,
    /// The file does not hold it: the disk beneath, or zeroes where there
    /// is none.
    Beneath,
}

/// The header extension of a qcow2 that names its backing file's format,
/// and the most extensions a header is read through.
const QCOW2_BACKING_FORMAT: u32 = 0xE279_2ACA;
const QCOW2_EXTENSIONS: usize = 64;

/// The longest name of a backing file, and of its format, a qcow2 may give.
const QCOW2_BACKING_NAME: u32 = 1023;
const QCOW2_FORMAT_NAME: u32 = 16;

impl<'r, R: Read + Seek> Qcow2<'r, R> {
    fn open(mut file: R, beneath: Option<Beneath<'r>>) -> Result<Self, Unreadable> {
        let mut header = [0u8; 104];
        read_file_at(&mut file, 0, &mut header, "the qcow2 header")?;
        let be32 = |at: usize| u32::from_be_bytes(field(&header, at));
        let be64 = |at: usize| u64::from_be_bytes(field(&header, at));
        let version = be32(4);
        if !(2..=3).contains(&version) {
            return Err(Unreadable::Qcow2Version { version });
        }
        // A version 3 file says what a reader must understand to read it at
        // all.
        let incompatible = if version == 3 { be64(72) } else { 0 };
        if incompatible & !QCOW2_DIRTY != 0 {
            return Err(Unreadable::Qcow2Features {
                features: incompatible,
            });
        }
        let beneath = match (be64(8), beneath) {
            (0, None) => None,
            (_, None) => return Err(Unreadable::Qcow2Backed),
            (0, Some(_)) => return Err(Unreadable::NotAnOverlay),
            (at, Some(beneath)) => {
                // The extensions start after the header: its length a field
                // of version 3's, version 2's a fixed 72 bytes.
                let extensions = if version == 3 {
                    u64::from(be32(100))
                } else {
                    72
                };
                Some(over(&mut file, (at, be32(16)), extensions, beneath)?)
            }
        };
        if be32(32) != 0 {
            return Err(Unreadable::Qcow2Encrypted);
        }
        let cluster_bits = be32(20);
        if !(9..=21).contains(&cluster_bits) {
            return Err(Unreadable::Qcow2Clusters { bits: cluster_bits });
        }
        let l1_bytes = u64::from(be32(36)) * 8;
        if l1_bytes > LARGEST_TABLE {
            return Err(Unreadable::Qcow2Table { bytes: l1_bytes });
        }
        let mut l1 = vec![0u8; addressed(l1_bytes, Unreadable::Oversized { what: "a table" })?];
        read_file_at(&mut file, be64(40), &mut l1, "the qcow2's first table")?;
        Ok(Self {
            file,
            cluster_bits,
            size: be64(24),
            l1: l1
                .as_chunks()
                .0
                .iter()
                .map(|entry| u64::from_be_bytes(*entry))
                .collect(),
            l2: None,
            beneath,
        })
    }

    /// Where the cluster holding `at` is read from.
    fn cluster(&mut self, at: u64) -> Result<Cluster, Unreadable> {
        let per_table = 1u64 << (self.cluster_bits - 3);
        let index = at >> self.cluster_bits;
        let table = addressed(
            index / per_table,
            Unreadable::Unaddressed { what: "tables" },
        )?;
        let Some(&first) = self.l1.get(table) else {
            return Ok(Cluster::Beneath);
        };
        let table_at = first & QCOW2_OFFSET;
        if table_at == 0 {
            return Ok(Cluster::Beneath);
        }
        if self.l2.as_ref().is_none_or(|(cached, _)| *cached != table) {
            let mut entries = vec![0u8; 1 << self.cluster_bits];
            read_file_at(&mut self.file, table_at, &mut entries, "a qcow2 table")?;
            let entries = entries
                .as_chunks()
                .0
                .iter()
                .map(|entry| u64::from_be_bytes(*entry))
                .collect();
            self.l2 = Some((table, entries));
        }
        let entry = self
            .l2
            .as_ref()
            .and_then(|(_, entries)| entries.get(usize::try_from(index % per_table).ok()?))
            .copied()
            .unwrap_or(0);
        if entry & QCOW2_COMPRESSED != 0 {
            return Err(Unreadable::Qcow2Compressed);
        }
        // Bit 0 says the cluster reads as zeroes, whatever the offset and
        // whatever is beneath.
        let cluster = entry & QCOW2_OFFSET;
        Ok(match (entry & 1, cluster) {
            (1, _) => Cluster::Zeroes,
            (_, 0) => Cluster::Beneath,
            (_, at) => Cluster::At(at),
        })
    }
}

/// The disk `beneath` an overlay `file`, once the overlay's header names
/// it as it must be named and in the format it has: the name `named`, its
/// offset and length, and the extensions from `extensions`, through the
/// first of type nought or the most read.
fn over<'r, R: Read + Seek>(
    file: &mut R,
    (at, length): (u64, u32),
    extensions: u64,
    beneath: Beneath<'r>,
) -> Result<Box<dyn Disk + 'r>, Unreadable> {
    if length > QCOW2_BACKING_NAME {
        return Err(Unreadable::NotAnOverlay);
    }
    let mut named = vec![0u8; length as usize];
    read_file_at(file, at, &mut named, "the overlay's backing file")?;
    if named != beneath.named {
        return Err(Unreadable::OverlayOfAnother {
            named: String::from_utf8_lossy(&named).into_owned(),
        });
    }
    let mut said = String::new();
    let mut extension = extensions;
    for _ in 0..QCOW2_EXTENSIONS {
        let mut head = [0u8; 8];
        read_file_at(file, extension, &mut head, "a qcow2 header extension")?;
        let (kind, length) = (
            u32::from_be_bytes(field(&head, 0)),
            u32::from_be_bytes(field(&head, 4)),
        );
        if kind == 0 {
            break;
        }
        if kind == QCOW2_BACKING_FORMAT && length <= QCOW2_FORMAT_NAME {
            let mut format = vec![0u8; length as usize];
            read_file_at(file, extension + 8, &mut format, "a qcow2 header extension")?;
            said = String::from_utf8_lossy(&format).into_owned();
        }
        extension += 8 + u64::from(length).next_multiple_of(8);
    }
    if said != beneath.format {
        return Err(Unreadable::OverlayFormat {
            said,
            is: beneath.format,
        });
    }
    Ok(beneath.disk)
}

impl<R: Read + Seek> Disk for Qcow2<'_, R> {
    fn read_at(&mut self, at: u64, into: &mut [u8]) -> Result<(), Unreadable> {
        within(at, into.len(), self.size, "the disk")?;
        let cluster_size = 1u64 << self.cluster_bits;
        let mut done = 0;
        while done < into.len() {
            let here = at + done as u64;
            let offset = here % cluster_size;
            let take = usize::try_from(cluster_size - offset)
                .unwrap_or(usize::MAX)
                .min(into.len() - done);
            let part = &mut into[done..done + take];
            match (self.cluster(here)?, &mut self.beneath) {
                (Cluster::At(cluster), _) => {
                    read_file_at(&mut self.file, cluster + offset, part, "a qcow2 cluster")?;
                }
                (Cluster::Beneath, Some(beneath)) => beneath.read_at(here, part)?,
                (Cluster::Zeroes | Cluster::Beneath, _) => part.fill(0),
            }
            done += take;
        }
        Ok(())
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// What a VMDK file begins with.
const VMDK_MAGIC: [u8; 4] = *b"KDMV";

/// The header's flag for table entries of one meaning a grain of zeroes.
const VMDK_ZEROED_GRAINS: u32 = 1 << 2;

/// The header's flag for grains that are compressed, behind markers.
const VMDK_COMPRESSED: u32 = 1 << 16;

/// The largest grain a header may name: 1 MiB, sixteen times what every
/// writer of the format uses.
const VMDK_LARGEST_GRAIN: u64 = 1 << 20;

/// A stream-optimised VMDK: grains of compressed data, found through the
/// directory and the tables its footer points at.
struct Vmdk<R> {
    file: R,
    size: u64,
    grain: usize,
    per_table: u64,
    /// The directory: where each grain table is, in sectors.
    directory: Vec<u32>,
    /// Whether a table entry of one is a grain of zeroes.
    zeroed_grains: bool,
    /// The last grain read, which the next read is most often in.
    cached: Option<(u64, Vec<u8>)>,
}

impl<R: Read + Seek> Vmdk<R> {
    fn open(mut file: R, length: u64) -> Result<Self, Unreadable> {
        let mut header = [0u8; 512];
        read_file_at(&mut file, 0, &mut header, "the VMDK header")?;
        let le32 = |header: &[u8; 512], at: usize| u32::from_le_bytes(field(header, at));
        let le64 = |header: &[u8; 512], at: usize| u64::from_le_bytes(field(header, at));
        if le32(&header, 8) & VMDK_COMPRESSED == 0 {
            return Err(Unreadable::VmdkUnstreamed);
        }
        // A stream-optimised file says where its directory is in a copy of the
        // header near its end -- the footer, a sector before the end-of-stream
        // marker -- and the header at its start says "at the end" with all
        // ones.
        if le64(&header, 56) == u64::MAX {
            let at = length.saturating_sub(2 * SECTOR);
            read_file_at(&mut file, at, &mut header, "the VMDK footer")?;
            if header[..4] != VMDK_MAGIC {
                return Err(Unreadable::VmdkFooter);
            }
        }
        // In sectors, as the header counts them: compared before they are
        // made bytes, which a count of the file's choosing could overflow.
        let sectors = le64(&header, 20);
        let per_table = u64::from(le32(&header, 44));
        if sectors == 0 || sectors > VMDK_LARGEST_GRAIN / SECTOR || per_table == 0 {
            return Err(Unreadable::VmdkGeometry { sectors, per_table });
        }
        let grain = sectors * SECTOR;
        let size = le64(&header, 12).saturating_mul(SECTOR);
        let directory_bytes = size.div_ceil(grain * per_table).saturating_mul(4);
        if directory_bytes > LARGEST_TABLE {
            return Err(Unreadable::VmdkDirectory {
                bytes: directory_bytes,
            });
        }
        let too_large = Unreadable::Oversized {
            what: "a directory",
        };
        let mut directory = vec![0u8; addressed(directory_bytes, too_large)?];
        let at = le64(&header, 56).saturating_mul(SECTOR);
        read_file_at(&mut file, at, &mut directory, "the VMDK's directory")?;
        Ok(Self {
            file,
            size,
            grain: addressed(grain, Unreadable::Oversized { what: "a grain" })?,
            per_table,
            directory: directory
                .as_chunks()
                .0
                .iter()
                .map(|entry| u32::from_le_bytes(*entry))
                .collect(),
            zeroed_grains: le32(&header, 8) & VMDK_ZEROED_GRAINS != 0,
            cached: None,
        })
    }

    /// The grain `index`, inflated, or nothing for one the file does not hold.
    fn grain(&mut self, index: u64) -> Result<Option<&[u8]>, Unreadable> {
        if self
            .cached
            .as_ref()
            .is_some_and(|(cached, _)| *cached == index)
        {
            return Ok(self.cached.as_ref().map(|(_, grain)| grain.as_slice()));
        }
        let past = Unreadable::Unaddressed { what: "directory" };
        let table = addressed(index / self.per_table, past)?;
        let table_at = u64::from(self.directory.get(table).copied().unwrap_or(0));
        if table_at == 0 {
            return Ok(None);
        }
        let mut entry = [0u8; 4];
        let at = table_at * SECTOR + (index % self.per_table) * 4;
        read_file_at(&mut self.file, at, &mut entry, "a VMDK grain table")?;
        let grain_at = u64::from(u32::from_le_bytes(entry));
        // Nought is a grain never written; one, where the header allows it, a
        // grain written as zeroes. Both read as zeroes.
        if grain_at == 0 || (grain_at == 1 && self.zeroed_grains) {
            return Ok(None);
        }
        // A marker before each grain: where it goes, in sectors, and how many
        // compressed bytes follow -- never more than deflate makes of a grain
        // it cannot compress at all.
        let mut marker = [0u8; 12];
        read_file_at(
            &mut self.file,
            grain_at * SECTOR,
            &mut marker,
            "a VMDK grain",
        )?;
        let compressed_length = u32::from_le_bytes(field(&marker, 8));
        let largest = self.grain + self.grain / 1000 + 64;
        let compressed_length = usize::try_from(compressed_length)
            .ok()
            .filter(|length| *length <= largest)
            .ok_or(Unreadable::VmdkGrain {
                length: compressed_length,
            })?;
        let mut compressed = vec![0u8; compressed_length];
        self.file
            .read_exact(&mut compressed)
            .map_err(|why| Unreadable::Unread {
                what: "a VMDK grain",
                why,
            })?;
        let mut inflated = Vec::with_capacity(self.grain);
        flate2::read::ZlibDecoder::new(compressed.as_slice())
            .take(self.grain as u64 + 1)
            .read_to_end(&mut inflated)
            .map_err(|why| Unreadable::VmdkDeflated { why })?;
        if inflated.len() > self.grain {
            return Err(Unreadable::VmdkInflated);
        }
        inflated.resize(self.grain, 0);
        self.cached = Some((index, inflated));
        Ok(self.cached.as_ref().map(|(_, grain)| grain.as_slice()))
    }
}

impl<R: Read + Seek> Disk for Vmdk<R> {
    fn read_at(&mut self, at: u64, into: &mut [u8]) -> Result<(), Unreadable> {
        within(at, into.len(), self.size, "the disk")?;
        let grain = self.grain as u64;
        let mut done = 0;
        while done < into.len() {
            let here = at + done as u64;
            let offset = usize::try_from(here % grain).unwrap_or(0);
            let take = (self.grain - offset).min(into.len() - done);
            let part = &mut into[done..done + take];
            match self.grain(here / grain)? {
                None => part.fill(0),
                Some(bytes) => part.copy_from_slice(&bytes[offset..offset + take]),
            }
            done += take;
        }
        Ok(())
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// The EFI System Partition of a disk, read as a disk of its own.
struct Partition<'a> {
    disk: &'a mut dyn Disk,
    /// The size of the disk's logical sector, which its table counts in.
    sector: sector::Size,
    at: u64,
    size: u64,
    /// Its number in the table, counted from one, and its unique GUID: what
    /// a boot entry names it by.
    named: (u32, [u8; 16]),
}

impl Partition<'_> {
    fn read_at(&mut self, at: u64, into: &mut [u8]) -> Result<(), Unreadable> {
        within(at, into.len(), self.size, "the EFI System Partition")?;
        // Where the partition says it starts is the file's to say: a start
        // past any disk is a read past this one, which the disk refuses.
        self.disk.read_at(self.at.saturating_add(at), into)
    }
}

/// The disk's EFI System Partition, by its type in the GPT -- the first
/// the table lists -- and the unique GUID of every partition the table
/// holds, an entry of type nought being none.
///
/// The table is read in the sectors it was laid out in ([`header_of`]).
fn esp_of(disk: &mut dyn Disk) -> Result<(Partition<'_>, Vec<[u8; 16]>), Unreadable> {
    let (sector, header) = header_of(disk)?;
    let entries_at = u64::from_le_bytes(field(&header, 72)).saturating_mul(sector.bytes());
    let count = u32::from_le_bytes(field(&header, 80));
    let size = u32::from_le_bytes(field(&header, 84));
    // An entry is 128 bytes times a power of two; a table holds 128 of them
    // where it is written by anything this side of a disk utility's options.
    if size < 128 || !size.is_power_of_two() || size > 4096 || count > 1024 {
        return Err(Unreadable::GptEntries { count, size });
    }
    let esp = Kind::EfiSystem.guid().bytes();
    let mut entry = vec![0u8; size as usize];
    let mut found = None;
    let mut partitions = Vec::new();
    for (index, number) in (0..u64::from(count)).zip(1..) {
        disk.read_at(
            entries_at.saturating_add(index * u64::from(size)),
            &mut entry,
        )?;
        if entry[..16] == [0; 16] {
            continue;
        }
        partitions.push(field(&entry, 16));
        if found.is_none() && entry[..16] == esp {
            let first = u64::from_le_bytes(field(&entry, 32));
            let last = u64::from_le_bytes(field(&entry, 40));
            if last < first {
                return Err(Unreadable::EspReversed);
            }
            found = Some((first, last, (number, field(&entry, 16))));
        }
    }
    let (first, last, named) = found.ok_or(Unreadable::NoEsp)?;
    Ok((
        Partition {
            disk,
            sector,
            at: first.saturating_mul(sector.bytes()),
            size: (last - first)
                .saturating_add(1)
                .saturating_mul(sector.bytes()),
            named,
        },
        partitions,
    ))
}

/// The disk's partition table's header, and the sector it was found in --
/// the second of 512 bytes or of 4096, where a table of the other size holds
/// noughts: the rest of the protective MBR's sector, or a part of its
/// entries, and never the header's signature.
fn header_of(disk: &mut dyn Disk) -> Result<(sector::Size, [u8; 92]), Unreadable> {
    let mut header = [0u8; 92];
    disk.read_at(sector::Size::Bytes512.bytes(), &mut header)?;
    let mut sector = sector::Size::Bytes512;
    if header[..8] != *b"EFI PART" && disk.size() >= sector::Size::Bytes4096.bytes() + 92 {
        disk.read_at(sector::Size::Bytes4096.bytes(), &mut header)?;
        sector = sector::Size::Bytes4096;
    }
    if header[..8] != *b"EFI PART" {
        return Err(Unreadable::Unpartitioned);
    }
    Ok((sector, header))
}

/// The highest cluster number FAT32 has: its entries are 28 bits.
const FAT32_LAST: u32 = 0x0FFF_FFF6;

/// A directory entry's attribute bits this reads.
const VOLUME_LABEL: u8 = 0x08;
const DIRECTORY: u8 = 0x10;

/// The first byte of an entry given back.
const DELETED: u8 = 0xE5;

/// The most a directory holds: 65 536 entries of 32 bytes, which FAT says and
/// which bounds the chain of one that loops.
const DIRECTORY_LARGEST: u64 = 65_536 * 32;

/// The FAT32 filesystem on an EFI System Partition.
struct Fat<'a> {
    esp: Partition<'a>,
    /// Where the first table is, in bytes.
    table_at: u64,
    /// Where cluster 2 is, in bytes.
    data_at: u64,
    cluster: u64,
    /// How many clusters the volume has, which no chain is longer than.
    clusters: u64,
    root: u32,
    /// What the volume records of how it was last let go.
    state: crate::fat::State,
}

impl<'a> Fat<'a> {
    fn open(mut esp: Partition<'a>) -> Result<Self, Unreadable> {
        let mut boot = [0u8; 512];
        esp.read_at(0, &mut boot)?;
        let le16 = |at: usize| u64::from(u16::from_le_bytes(field(&boot, at)));
        let le32 = |at: usize| u64::from(u32::from_le_bytes(field(&boot, at)));
        let sector = le16(11);
        let per_cluster = u64::from(boot[13]);
        // FAT32 has no root directory of a fixed size, and the size of its
        // tables in a field of its own: the FAT16 fields for both are nought.
        if le16(17) != 0 || le16(22) != 0 || boot[510..] != [0x55, 0xAA] {
            return Err(Unreadable::NotFat32);
        }
        if !sector.is_power_of_two() || !(512..=4096).contains(&sector) {
            return Err(Unreadable::FatSectors { sector });
        }
        if !per_cluster.is_power_of_two() {
            return Err(Unreadable::FatClusters {
                sectors: per_cluster,
            });
        }
        let table_at = le16(14) * sector;
        let data_at = table_at + u64::from(boot[16]) * le32(36) * sector;
        let cluster = per_cluster * sector;
        let mut second_entry = [0u8; 4];
        esp.read_at(table_at + 4, &mut second_entry)?;
        Ok(Self {
            state: crate::fat::State::of(&boot, u32::from_le_bytes(second_entry)),
            clusters: esp.size.saturating_sub(data_at) / cluster,
            esp,
            table_at,
            data_at,
            cluster,
            root: u32::from_le_bytes(field(&boot, 44)),
        })
    }

    /// The clusters a file or directory is in, in order, as the table chains
    /// them from its first, which end within the `most` its size allows: a
    /// chain that goes on past them -- a loop that comes back only later, or
    /// a file longer than its length -- is no chain FAT makes.
    fn chain(&mut self, first: u32, most: u64) -> Result<Vec<u32>, Unreadable> {
        let mut clusters = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut cluster = first;
        // Nought is an empty file's first cluster; anything above the last is
        // the end of a chain.
        while (2..=FAT32_LAST).contains(&cluster) {
            if clusters.len() as u64 == most {
                return Err(Unreadable::ChainOverlong { most });
            }
            if u64::from(cluster) - 2 >= self.clusters {
                return Err(Unreadable::ChainOutside { cluster });
            }
            if !seen.insert(cluster) {
                return Err(Unreadable::ChainLoop { cluster });
            }
            clusters.push(cluster);
            let mut next = [0u8; 4];
            let at = self.table_at + u64::from(cluster) * 4;
            self.esp.read_at(at, &mut next)?;
            cluster = u32::from_le_bytes(next) & 0x0FFF_FFFF;
        }
        Ok(clusters)
    }

    /// The first `length` bytes of what is in these clusters.
    fn contents(&mut self, clusters: &[u32], length: u64) -> Result<Vec<u8>, Unreadable> {
        let held = clusters.len() as u64 * self.cluster;
        if length > held {
            return Err(Unreadable::FileOverlong { length, held });
        }
        let mut out = vec![0u8; addressed(length, Unreadable::Oversized { what: "a file" })?];
        let cluster = addressed(self.cluster, Unreadable::Oversized { what: "a cluster" })?;
        for (part, number) in out.chunks_mut(cluster).zip(clusters) {
            let at = self.data_at + (u64::from(*number) - 2) * self.cluster;
            self.esp.read_at(at, part)?;
        }
        Ok(out)
    }

    /// Every entry of the directory at `cluster` -- not a piece of a long
    /// name, not the volume's label, which is eleven characters too and may
    /// say "EFI", not one given back -- with the long name the pieces before
    /// it carry, where they do.
    fn listed(&mut self, cluster: u32) -> Result<Vec<Listed>, Unreadable> {
        let clusters = self.chain(cluster, DIRECTORY_LARGEST.div_ceil(self.cluster))?;
        let entries = self.contents(&clusters, clusters.len() as u64 * self.cluster)?;
        let mut reading = atomos_init::esp::long_names::Reading::default();
        let mut listed = Vec::new();
        for entry in entries
            .as_chunks::<32>()
            .0
            .iter()
            .take_while(|entry| entry[0] != 0)
        {
            if entry[11] == atomos_init::esp::long_names::PIECE {
                reading.piece(entry);
                continue;
            }
            let short: [u8; 11] = field(entry, 0);
            let long = reading.of(&short);
            if entry[0] == DELETED || entry[11] & VOLUME_LABEL != 0 {
                continue;
            }
            let high = u32::from(u16::from_le_bytes(field(entry, 20)));
            let low = u32::from(u16::from_le_bytes(field(entry, 26)));
            listed.push(Listed {
                short,
                long,
                directory: entry[11] & DIRECTORY != 0,
                first: (high << 16) | low,
                length: u64::from(u32::from_le_bytes(field(entry, 28))),
            });
        }
        Ok(listed)
    }

    /// The entry named `name` -- as an eight-and-three name in any case, or
    /// as its long name -- in the directory at `cluster`: its first cluster
    /// and its length.
    fn find(
        &mut self,
        cluster: u32,
        name: &str,
        directory: bool,
    ) -> Result<(u32, u64), Unreadable> {
        self.listed(cluster)?
            .into_iter()
            .find(|entry| entry.directory == directory && entry.named(name))
            .map(|entry| (entry.first, entry.length))
            .ok_or(Unreadable::NoBootFile)
    }

    /// The file at `path`, its directories and its name each found as
    /// [`Self::find`] finds one: nothing where any of them is not there.
    fn file(&mut self, path: &str) -> Result<Option<Vec<u8>>, Unreadable> {
        let (directories, name) = path.rsplit_once('/').unwrap_or(("", path));
        let mut directory = self.root;
        for part in directories.split('/').filter(|part| !part.is_empty()) {
            match found(self.find(directory, part, true))? {
                Some((cluster, _)) => directory = cluster,
                None => return Ok(None),
            }
        }
        match found(self.find(directory, name, false))? {
            Some((first, length)) => self.read_file(first, length).map(Some),
            None => Ok(None),
        }
    }

    /// The UKI the disk starts: of the versions' under `EFI/Linux/`, the
    /// one systemd-boot starts on a disk whose system is in a slot (decision
    /// 0061, [`Entry::rank`]), with its name and that boot loader; where
    /// there is none, the file at the fallback path itself.
    fn boot_file(&mut self) -> Result<(Vec<u8>, Option<Started>), Unreadable> {
        let (efi, _) = self.find(self.root, "EFI", true)?;
        let versions = match self.find(efi, "Linux", true) {
            Ok((linux, _)) => self.listed(linux)?,
            Err(_) => Vec::new(),
        };
        let started = versions
            .into_iter()
            .filter(|entry| !entry.directory)
            .filter_map(|entry| Some((Entry::named(entry.long.as_deref()?)?, entry)))
            .max_by(|one, other| one.0.rank().cmp(&other.0.rank()));
        let Some((version, entry)) = started else {
            return self
                .file(crate::disk::BOOT_FILE)?
                .map(|uki| (uki, None))
                .ok_or(Unreadable::NoBootFile);
        };
        let uki = self.read_file(entry.first, entry.length)?;
        // The fallback path is read only where atomos's own loader is not
        // there: beside another system it is that system's.
        let loader = match self.file(crate::disk::BESIDE_LOADER)? {
            Some(beside) => Some(beside),
            None => self.file(crate::disk::BOOT_FILE)?,
        };
        Ok((
            uki,
            loader.map(|loader| Started {
                version: version.version,
                name: version.name,
                loader,
            }),
        ))
    }

    /// The file of `length` bytes whose chain starts at `first`.
    fn read_file(&mut self, first: u32, length: u64) -> Result<Vec<u8>, Unreadable> {
        let clusters = self.chain(first, length.div_ceil(self.cluster))?;
        self.contents(&clusters, length)
    }

    /// The boot entry the firmware has to be given to start the loader
    /// under `EFI/atomos/` from `partition`, the ESP: one where that loader
    /// is there and the fallback path is not atomos's; nothing otherwise.
    fn entry(&mut self, partition: HardDrive) -> Result<Option<LoadOption>, Unreadable> {
        let Some(loader) = self.file(crate::disk::BESIDE_LOADER)? else {
            return Ok(None);
        };
        let fallback = self.file(crate::disk::BOOT_FILE)?;
        Ok(
            (!crate::disk::owns_the_fallback(fallback.as_deref(), Some(&loader)))
                .then(|| LoadOption::atomos(&[], partition, crate::load_option::LOADER)),
        )
    }

    /// The list of the pools' members, `EFI/ATOMOS/MEMBERS.ID`: nothing
    /// where the ESP holds none.
    fn members(&mut self) -> Result<Option<Vec<u8>>, Unreadable> {
        self.file(crate::disk::MEMBERS_FILE)
    }

    /// Every file on the volume, by its path from the root, in the order
    /// the directories list them: each directory's entries but `.` and
    /// `..`, under the long name where it has one. A directory reached
    /// twice is no tree FAT makes, and files longer together than the
    /// volume holds are clusters named twice: neither is read on, as either
    /// would have this read the same bytes without end.
    fn files(&mut self) -> Result<Vec<(String, Vec<u8>)>, Unreadable> {
        let held = self.clusters.saturating_mul(self.cluster);
        let (mut files, mut length) = (Vec::new(), 0u64);
        let mut seen = std::collections::HashSet::new();
        let mut directories = vec![(String::new(), self.root)];
        while let Some((path, cluster)) = directories.pop() {
            if !seen.insert(cluster) {
                return Err(Unreadable::DirectoryTwice { cluster });
            }
            for entry in self.listed(cluster)? {
                if entry.short[0] == b'.' {
                    continue;
                }
                let named = match path.as_str() {
                    "" => entry.name(),
                    path => format!("{path}/{}", entry.name()),
                };
                if entry.directory {
                    directories.push((named, entry.first));
                    continue;
                }
                length = length.saturating_add(entry.length);
                if length > held {
                    return Err(Unreadable::FilesOverlong { length, held });
                }
                let contents = self.read_file(entry.first, entry.length)?;
                files.push((named, contents));
            }
        }
        Ok(files)
    }
}

/// A version's UKI under `EFI/Linux/`, as systemd-boot reads its name (the
/// Boot Loader Specification's type #2 entry, with its automatic boot
/// assessment): `atomos_<version>.efi`, the `.efi` in any case, and where
/// its boots are counted `+<left>` or `+<left>-<done>` before it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    version: String,
    name: String,
    /// The tries left and done, where they are counted.
    counted: Option<(u32, u32)>,
}

impl Entry {
    /// The version a UKI named `name` is; nothing for a name of anybody
    /// else's. A counter that is no number is no counter, as systemd-boot
    /// reads one ([`atomos_init::esp::boot_count::read`]): the name is then
    /// no version's.
    fn named(name: &str) -> Option<Self> {
        let named = atomos_init::esp::boot_count::read(name).ok()?;
        Some(Self {
            version: crate::disk::version_of(named.stem())?.to_owned(),
            name: name.to_owned(),
            counted: named.count().map(|count| (count.left(), count.done())),
        })
    }

    /// Where systemd-boot ranks it, the greatest the one it starts: one
    /// with no tries left last, then one that counts no boots above one
    /// that does -- every UKI of atomos's says the same version to
    /// systemd-boot, Debian's, and systemd-boot 257 ranks so before it
    /// compares names (measured, 2026-12-14) -- then the newest version,
    /// then the one with the most tries left and the fewest done.
    fn rank(
        &self,
    ) -> (
        bool,
        bool,
        &str,
        Option<u32>,
        std::cmp::Reverse<Option<u32>>,
    ) {
        let (left, done) = self.counted.unzip();
        (
            left != Some(0),
            self.counted.is_none(),
            &self.version,
            left,
            std::cmp::Reverse(done),
        )
    }
}

/// What [`Fat::find`] found, as something there or not: nothing where it
/// found no entry of the name.
fn found(found: Result<(u32, u64), Unreadable>) -> Result<Option<(u32, u64)>, Unreadable> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(Unreadable::NoBootFile) => Ok(None),
        Err(other) => Err(other),
    }
}

/// An entry of a directory, as [`Fat::listed`] reads it.
struct Listed {
    /// Its eleven characters.
    short: [u8; 11],
    /// The long name the pieces before it carry, where they do.
    long: Option<String>,
    directory: bool,
    first: u32,
    length: u64,
}

impl Listed {
    /// Its name: the long name where it has one, and otherwise its eleven
    /// characters as an eight-and-three name is written, `BOOTX64.EFI`.
    fn name(&self) -> String {
        if let Some(long) = &self.long {
            return long.clone();
        }
        let part = |bytes: &[u8]| {
            String::from_utf8_lossy(bytes)
                .trim_end_matches(' ')
                .to_owned()
        };
        let (stem, extension) = (part(&self.short[..8]), part(&self.short[8..]));
        if extension.is_empty() {
            stem
        } else {
            format!("{stem}.{extension}")
        }
    }

    /// Whether it is named `name`, as FAT matches a name: its eleven
    /// characters as an eight-and-three `name` is written -- `Linux` is
    /// `LINUX`, which atomos's writer of another system's ESP writes with no
    /// long name ([`atomos_init::esp::shared`]) -- or its long name, in any case.
    fn named(&self, name: &str) -> bool {
        atomos_init::esp::long_names::short(&name.to_ascii_uppercase())
            .is_some_and(|short| self.short.eq_ignore_ascii_case(&short))
            || self
                .long
                .as_deref()
                .is_some_and(|long| long.eq_ignore_ascii_case(name))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{Beneath, Disk, Entry, QCOW2_MAGIC, Qcow2, Raw, Unreadable};

    /// A cluster of the qcow2 below: 512 bytes, the smallest a qcow2 has, so
    /// that a second-level table is 64 entries and covers 32 KiB of disk.
    const CLUSTER: usize = 512;

    /// Write `value` big-endian at `at`, as qcow2 has every number.
    fn put(file: &mut [u8], at: usize, value: u64) {
        file[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    /// A qcow2 of two second-level tables, laid out by hand, a cluster each:
    /// the header; the first table; the two second-level tables; then the
    /// data, each cluster of one byte repeated. The disk's cluster 0 is the
    /// file's 4, and its cluster 1 the file's 6 -- not the one after it, 5,
    /// which the disk's cluster 2 names with the flag that says it reads as
    /// zeroes. The disk's cluster 3 is not in the file; its cluster 64, the
    /// first of the second table, is the file's 7.
    fn tabled() -> Vec<u8> {
        let mut file = vec![0u8; 8 * CLUSTER];
        file[..4].copy_from_slice(&QCOW2_MAGIC);
        file[4..8].copy_from_slice(&3u32.to_be_bytes());
        file[20..24].copy_from_slice(&9u32.to_be_bytes());
        put(&mut file, 24, 2 * 64 * 512);
        file[36..40].copy_from_slice(&2u32.to_be_bytes());
        put(&mut file, 40, 512);
        put(&mut file, CLUSTER, 2 * 512);
        put(&mut file, CLUSTER + 8, 3 * 512);
        put(&mut file, 2 * CLUSTER, 4 * 512);
        put(&mut file, 2 * CLUSTER + 8, 6 * 512);
        put(&mut file, 2 * CLUSTER + 16, (5 * 512) | 1);
        put(&mut file, 3 * CLUSTER, 7 * 512);
        for (cluster, byte) in [(4, 0xA0), (5, 0xEE), (6, 0xB1), (7, 0xC2)] {
            file[cluster * CLUSTER..(cluster + 1) * CLUSTER].fill(byte);
        }
        file
    }

    #[test]
    fn a_qcow2_is_read_through_whichever_table_holds_each_cluster() {
        let mut disk = Qcow2::open(Cursor::new(tabled()), None).expect("opened");
        let mut read = |at: u64, length: usize| {
            let mut into = vec![0u8; length];
            disk.read_at(at, &mut into).expect("read");
            into
        };
        // From the middle of a cluster into the next, which the file keeps
        // elsewhere than after it.
        assert_eq!(read(256, 512), [[0xA0; 256], [0xB1; 256]].concat());
        // In the second table, after a read in the first; then the first
        // again.
        assert_eq!(read(64 * 512, 512), [0xC2; 512]);
        assert_eq!(read(0, 512), [0xA0; 512]);
        // A cluster flagged as zeroes, though it names one that is not, and
        // a cluster the file does not hold.
        assert_eq!(read(2 * 512, 1024), [0; 1024]);
    }

    #[test]
    fn a_version_s_uki_is_named_and_ranked_as_systemd_boot_reads_it() {
        let named = |name: &str| Entry::named(name).map(|entry| entry.counted);
        assert_eq!(named("atomos_20261209T0130Z.efi"), Some(None));
        assert_eq!(named("atomos_20261209T0130Z.EFI"), Some(None));
        assert_eq!(named("atomos_20261209T0130Z+3.efi"), Some(Some((3, 0))));
        assert_eq!(named("atomos_20261209T0130Z+2-1.efi"), Some(Some((2, 1))));
        // No version of atomos's, or a counter that is no number.
        for other in [
            "efi",
            "atomos_20261209T0130Z.img",
            "another.efi",
            "atomos_20261209T0130Z+x.efi",
            "atomos_20261209T0130Z+1-y.efi",
        ] {
            assert_eq!(named(other), None, "{other}");
        }
        // Ranked: one with no tries left below every other, then one that
        // counts its boots below one that does not, whatever its version
        // -- the reason the writer counts the boots of the version that runs
        // before it puts a new one in place -- then the newest version,
        // then the most tries left and the fewest done.
        let rank = |names: [&str; 2]| {
            let [one, other] = names.map(|name| Entry::named(name).expect("a version"));
            one.rank().cmp(&other.rank())
        };
        for lower in [
            ["atomos_20261210T0800Z+0-3.efi", "atomos_20261209T0130Z.efi"],
            ["atomos_20261210T0800Z+3-0.efi", "atomos_20261209T0130Z.efi"],
            [
                "atomos_20261209T0130Z+3.efi",
                "atomos_20261210T0800Z+3-0.efi",
            ],
            ["atomos_20261209T0130Z.efi", "atomos_20261210T0800Z.efi"],
            [
                "atomos_20261209T0130Z+1-2.efi",
                "atomos_20261209T0130Z+2-1.efi",
            ],
            [
                "atomos_20261209T0130Z+2-2.efi",
                "atomos_20261209T0130Z+2-1.efi",
            ],
        ] {
            assert_eq!(rank(lower), std::cmp::Ordering::Less, "{lower:?}");
        }
    }

    /// A qcow2 of `version` over another file, of 512-byte clusters and no
    /// cluster of its own: its header, `extensions` after it -- a type and
    /// what it holds each -- and the backing file's name `named` after
    /// them, then an empty first table.
    fn overlaid(version: u32, extensions: &[(u32, &[u8])], named: &[u8]) -> Vec<u8> {
        let mut file = vec![0u8; 4 * CLUSTER];
        file[..4].copy_from_slice(&QCOW2_MAGIC);
        file[4..8].copy_from_slice(&version.to_be_bytes());
        file[20..24].copy_from_slice(&9u32.to_be_bytes());
        put(&mut file, 24, 64 * 512);
        file[36..40].copy_from_slice(&1u32.to_be_bytes());
        put(&mut file, 40, 3 * 512);
        file[100..104].copy_from_slice(&104u32.to_be_bytes());
        let mut at = if version == 3 { 104 } else { 72 };
        for (kind, data) in extensions {
            file[at..at + 4].copy_from_slice(&kind.to_be_bytes());
            let length = u32::try_from(data.len()).expect("short");
            file[at + 4..at + 8].copy_from_slice(&length.to_be_bytes());
            file[at + 8..at + 8 + data.len()].copy_from_slice(data);
            at += 8 + data.len().next_multiple_of(8);
        }
        at += 8;
        put(&mut file, 8, at as u64);
        file[16..20].copy_from_slice(&u32::try_from(named.len()).expect("short").to_be_bytes());
        file.resize(file.len().max(at + named.len()), 0);
        file[at..at + named.len()].copy_from_slice(named);
        file
    }

    /// What opening `file` over a raw disk of sixteen sectors of 0xAA,
    /// named `/image.raw`, finds: its first sector, or why it is refused.
    fn opened_over(file: Vec<u8>) -> Result<Vec<u8>, Unreadable> {
        let beneath = Beneath {
            disk: Box::new(Raw {
                file: Cursor::new(vec![0xAA; 16 * 512]),
                size: 16 * 512,
            }),
            named: b"/image.raw".to_vec(),
            format: "raw",
        };
        let mut disk = Qcow2::open(Cursor::new(file), Some(beneath))?;
        let mut first = vec![0u8; 512];
        disk.read_at(0, &mut first)?;
        Ok(first)
    }

    #[test]
    fn a_disk_s_format_is_named_as_qemu_names_it() {
        use super::Format;
        assert_eq!(
            [
                Format::Uki,
                Format::Qcow2,
                Format::Raw,
                Format::Vhd,
                Format::Vmdk
            ]
            .map(Format::qemu),
            [None, Some("qcow2"), Some("raw"), Some("vpc"), Some("vmdk")]
        );
    }

    #[test]
    fn an_overlay_s_header_is_read_as_qemu_reads_it_and_no_further() {
        const FORMAT: u32 = 0xE279_2ACA;
        // Version 3 and version 2, whose extensions start where its shorter
        // header ends; one of another kind before the format's, passed
        // over: the disk beneath read where the overlay holds nothing.
        for version in [3, 2] {
            let file = overlaid(version, &[(7, b"other"), (FORMAT, b"raw")], b"/image.raw");
            assert_eq!(opened_over(file).expect("read"), [0xAA; 512], "{version}");
        }
        let format = |file| match opened_over(file) {
            Err(Unreadable::OverlayFormat { said, is }) => (said, is),
            other => panic!("{other:?}"),
        };
        // A format of another, of none, and one longer than any QEMU names,
        // which is no name.
        assert_eq!(
            format(overlaid(3, &[(FORMAT, b"qcow2")], b"/image.raw")),
            ("qcow2".to_owned(), "raw")
        );
        assert_eq!(format(overlaid(3, &[], b"/image.raw")).0, "");
        assert_eq!(
            format(overlaid(
                3,
                &[(FORMAT, b"raw-but-longer-than-16")],
                b"/image.raw"
            ))
            .0,
            ""
        );
        // Extensions read through no further than the most there are, so
        // that a header of nothing but extensions ends.
        let many: Vec<(u32, &[u8])> = (0..70).map(|_| (7, b"x".as_slice())).collect();
        let mut file = overlaid(3, &many, b"/image.raw");
        file[104 + 64 * 16..104 + 64 * 16 + 4].copy_from_slice(&FORMAT.to_be_bytes());
        file[104 + 64 * 16 + 8..104 + 64 * 16 + 11].copy_from_slice(b"raw");
        assert_eq!(format(file).0, "");
        // A name of another file, or longer than any QEMU reads.
        assert!(matches!(
            opened_over(overlaid(3, &[(FORMAT, b"raw")], b"/other.raw")),
            Err(Unreadable::OverlayOfAnother { named }) if named == "/other.raw"
        ));
        let long = [b'/'; 1024];
        assert!(matches!(
            opened_over(overlaid(3, &[(FORMAT, b"raw")], &long)),
            Err(Unreadable::NotAnOverlay)
        ));
        // And a qcow2 of no backing file, opened as an overlay.
        let mut whole = overlaid(3, &[], b"");
        whole[8..16].fill(0);
        assert!(matches!(opened_over(whole), Err(Unreadable::NotAnOverlay)));
    }
}
