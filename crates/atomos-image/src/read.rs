// SPDX-License-Identifier: Apache-2.0

//! The UKI in whatever a build or the installer wrote: the `.efi` itself, or
//! a disk with it on its EFI System Partition -- the raw disk every
//! hypervisor imports (Q-427), or the qcow2 a test starts a machine from.
//!
//! What `atomos test` reads an image it is handed with: the claims are in the
//! UKI's own sections ([`crate::uki::carried`]), and a virtual machine's UKI
//! is on its disk, where the firmware finds it. So this reads each format the
//! way a hypervisor does -- the disk a guest sees, wherever the format keeps
//! each part of it -- then the partition table for the ESP, then its FAT, by
//! atomos's one reader of it (`atomos_fat::read`), for the UKI: on a disk
//! whose system is in a slot, the one the entry systemd-boot at
//! `EFI/BOOT/BOOTX64.EFI` starts names -- a version's system entry under
//! `loader/entries/` (decision 0061, roadmap M8.32); on any other, the file
//! at that fallback path itself.
//!
//! Nothing is read that is not needed: a disk of many gigabytes is opened, not
//! loaded. Each format is read as it is specified, not only as this project
//! writes it; what this project never writes -- a qcow2 with compressed
//! clusters -- is refused by name rather than read wrong. So is a qcow2 with
//! a backing file, but for the one this project does write: the disk `atomos
//! test` starts a disk image from ([`crate::overlay`]), read by [`overlay`]
//! through the image it is named over and no other file. And so is the
//! descriptor VMware reads a raw disk through ([`crate::vmdk`]), which holds
//! no disk: the raw file it names is the one to read.
//!
//! [`esp`] reads every file of a disk's ESP, and where the partition lies:
//! what that disk holds again, around another UKI.
//!
//! The file may be anyone's, so nothing it says is taken on trust: no table is
//! allocated larger than the format's largest disk needs, and a chain of
//! clusters that loops ends as an error.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use atomos_fat::read::Reader;
use atomos_syscall_process::bounded;

use crate::gpt::{self, Guid, Kind};
use crate::load_option::{HardDrive, LoadOption};
use crate::sector;

atomos_error::error! {
    /// What could not be read, and of which file.
    #[derive(Debug)]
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
}

atomos_error::error! {
    /// What is wrong with a file, or with the disk or the EFI System Partition
    /// in it, that it holds no UKI this reads.
    #[derive(Debug)]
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
        /// A VMDK descriptor, which describes a disk held in another file.
        #[error(
            "a VMDK descriptor, which holds no disk: name the raw disk it describes, the file \
             its extent names beside it"
        )]
        Descriptor,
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
        /// An entry of the partition table that is no partition a disk can
        /// hold, by the one check of a table's partitions (`gpt::checked`):
        /// outside the header's usable sectors, ending before it begins, or on
        /// another's sectors.
        #[error("the partition table's entry {number} is no partition a disk can hold: {error}")]
        GptPartition {
            /// Its number, as the kernel numbers a partition.
            number: u32,
            /// What is wrong with it.
            error: crate::gpt::Error,
        },
        /// An EFI System Partition that ends past the disk's last sector, in a
        /// table whose usable sectors say the disk is larger than it is.
        #[error(
            "an EFI System Partition from sector {first} to {last}, and the disk's last sector is \
             {disk_last}"
        )]
        EspPastEnd {
            /// Its first sector, as its entry says.
            first: u64,
            /// Its last.
            last: u64,
            /// The disk's last.
            disk_last: u64,
        },
        /// A disk without an EFI System Partition.
        #[error("no EFI System Partition on the disk")]
        NoEsp,
        /// An EFI System Partition whose FAT could not be read: why said in the
        /// message, as the reason of a disk this reads is.
        #[error("the EFI System Partition: {0}")]
        Fat(atomos_fat::read::Error),
        /// No file where the firmware looks.
        #[error("no {BOOT_FILE} on the EFI System Partition")]
        NoBootFile,
        /// Files under `EFI/Linux` or `loader/entries` of which systemd-boot
        /// makes no entry -- a UKI that is no PE image of this machine's or
        /// names the system in no `.osrel` ([`crate::boot_entries::of_uki`]),
        /// an entry whose program is not there
        /// ([`crate::boot_entries::of_conf`]) -- and no other: the boot loader
        /// starts none of them.
        #[error(
            "systemd-boot makes no entry of {}: no UKI under {} names the system in an .osrel, and \
             no entry under {} names a program that is there",
            files.join(", "),
            crate::boot_entries::UNIFIED,
            crate::boot_entries::DESCRIBED
        )]
        NoEntry {
            /// Their paths from the ESP's root.
            files: Vec<String>,
        },
        /// Two entries systemd-boot ranks the same, first in its menu, of two
        /// files of different bytes.
        #[error(transparent)]
        Tie(#[from] crate::boot_entries::Error),
        /// systemd-boot starts an entry that names a kernel (`linux`), not a
        /// UKI (`efi`): what starts is no UKI a test's image is laid over.
        #[error(
            "systemd-boot starts {}/{file}, an entry that names a kernel to start, not a UKI",
            crate::boot_entries::DESCRIBED
        )]
        Kernel {
            /// Its file.
            file: String,
        },
    }
}

impl From<atomos_fat::read::Error> for Unreadable {
    fn from(error: atomos_fat::read::Error) -> Self {
        Self::Fat(error)
    }
}

/// What a file a build or the installer wrote is, as a hypervisor tells the
/// formats apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// The UKI itself, which firmware starts from an ESP.
    Uki,
    /// A disk, byte for byte: the one image every hypervisor imports.
    Raw,
    /// A qcow2 file: the disk a test starts a machine from.
    Qcow2,
}

/// A file a build wrote: what it is, and the UKI it is or carries.
#[derive(Debug)]
pub struct Image {
    /// Its format.
    pub format: Format,
    /// The UKI: the file itself, or what the disk holds where the firmware
    /// looks -- or, where that is systemd-boot, the newest version's it
    /// starts, or on an installer medium the UKI of the entry its menu
    /// begins on, its `default`.
    pub uki: Vec<u8>,
    /// What starts that UKI where an entry of systemd-boot's starts it -- a
    /// version's system entry (decision 0061), or a machine's on an
    /// installer medium: nothing for a UKI, a disk that holds it where the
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
    /// `EFI/ATOMOS/` ([`crate::disk::BESIDE_LOADER`]) and the fallback path
    /// is not atomos's ([`crate::disk::owns_the_fallback`]) -- a disk
    /// `atomos install --beside` installed beside another system's loader
    /// -- one that names that loader on the ESP's partition
    /// ([`LoadOption::atomos`]). Nothing for a UKI, or a disk the firmware
    /// starts from its fallback path by itself.
    pub entry: Option<LoadOption>,
}

/// How a disk's ESP starts the version whose UKI and entries it holds:
/// what a disk that starts the same version elsewhere -- the
/// one `atomos test` starts a disk image's test image from -- holds as this
/// one does, so that the machine boots as it would from this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The name of the entry systemd-boot starts
    /// ([`crate::boot_entries::started`]): a version's system entry under
    /// `loader/entries/`, its boot counter with it where it has one --
    /// `atomos_20261209t0130z+2-1.conf` -- as systemd-boot reads and renames
    /// it; on an installer medium the machine's entry, which counts
    /// nothing.
    pub name: String,
    /// The boot loader the firmware starts it by: systemd-boot under
    /// `EFI/ATOMOS/` on an ESP shared with another system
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
    /// What the volume records of how it was last let go.
    pub state: atomos_fat::boot::State,
}

impl Esp {
    /// The entries systemd-boot makes of [`Self::files`], in the order it
    /// ranks them ([`menu_of`]).
    #[must_use]
    pub fn menu(&self) -> Vec<crate::boot_entries::Entry> {
        menu_of(&self.listed())
    }

    /// The path of the UKI the disk starts, as [`Image::uki`] is found
    /// ([`started_in`]).
    ///
    /// # Errors
    ///
    /// As [`started_in`].
    pub fn started(&self) -> Result<String, Unreadable> {
        started_in(&self.listed())
    }

    /// [`Self::files`], each path and its contents.
    fn listed(&self) -> Vec<(&str, &[u8])> {
        self.files
            .iter()
            .map(|(path, contents)| (path.as_str(), contents.as_slice()))
            .collect()
    }
}

/// The entries systemd-boot makes of `files`, an ESP's, each its path from
/// the root and its contents, in the order it ranks them
/// ([`crate::boot_entries::ranked`]): every UKI's under `EFI/Linux/`, then
/// every `.conf`'s under `loader/entries/`, each directory as `files` lists
/// it -- directories' names in any case, as FAT matches them.
#[must_use]
pub fn menu_of(files: &[(&str, &[u8])]) -> Vec<crate::boot_entries::Entry> {
    use crate::boot_entries::{DESCRIBED, UNIFIED};
    let unified: Vec<_> = in_directory(files, UNIFIED).collect();
    let described: Vec<_> = in_directory(files, DESCRIBED).collect();
    menu(&unified, &described, |path| listed_in(files, path))
}

/// The menu systemd-boot makes of the files `unified` under `EFI/Linux/`
/// and `described` under `loader/entries/`, each its name and its
/// contents, as the directories list them; `present` says whether a path
/// on the ESP, as a `.conf` writes it, is a file. The one way every reader
/// of a disk here asks [`crate::boot_entries`].
fn menu(
    unified: &[Named<'_>],
    described: &[Named<'_>],
    mut present: impl FnMut(&str) -> bool,
) -> Vec<crate::boot_entries::Entry> {
    use crate::boot_entries;
    let entries = unified
        .iter()
        .flat_map(|(file, contents)| boot_entries::of_uki(file, contents))
        .chain(described.iter().filter_map(|(file, contents)| {
            boot_entries::of_conf(file, contents, |path| present(&from_the_root(path)))
        }))
        .collect();
    boot_entries::ranked(entries)
}

/// A file of an ESP's directory: its name and its contents.
type Named<'a> = (&'a str, &'a [u8]);

/// A UKI as the menu reads it off a FAT: its name, where its chain starts
/// and its length, and the part of it the menu reads.
type Part = (String, (u32, u64), Vec<u8>);

/// A `.conf` as the menu reads it off a FAT: its name and its text.
type Text = (String, Vec<u8>);

/// A path a `.conf` writes, `\EFI\ATOMOS\a.efi` or `/EFI/ATOMOS/a.efi`, as
/// a path from the ESP's root is written here: `EFI/ATOMOS/a.efi`.
fn from_the_root(path: &str) -> String {
    path.trim_start_matches(['/', '\\']).replace('\\', "/")
}

/// Whether `files` hold one at `path`, from the root, in any case, as FAT
/// matches a name.
fn listed_in(files: &[(&str, &[u8])], path: &str) -> bool {
    files
        .iter()
        .any(|(file, _)| file.eq_ignore_ascii_case(path))
}

/// The pattern systemd-boot's settings name as the `default`, `settings`
/// being `loader/loader.conf` where it is there: its last `default` line
/// ([`crate::boot_entries::value`]).
fn default_of(settings: Option<&[u8]>) -> Option<String> {
    settings.and_then(|settings| crate::boot_entries::value(settings, "default"))
}

/// The program the `.conf` entry `file` names, `found` as it was read at
/// the path its `efi` line names: none where it is not there, and so no
/// entry -- systemd-boot takes a `.conf` into its menu only where its
/// program is there (`boot_entry_add_type1`), and the menu read here is
/// made by the same finding of a file, so none is only a program gone
/// between the two reads.
fn program_of(found: Option<Vec<u8>>, file: &str) -> Result<Vec<u8>, Unreadable> {
    found.ok_or_else(|| Unreadable::NoEntry {
        files: vec![format!("{}/{file}", crate::boot_entries::DESCRIBED)],
    })
}

/// What systemd-boot starts of `menu` ([`menu`]), `default` being its
/// settings' pattern and `same` saying whether two of its files hold the
/// same bytes: the entry, and the path of the UKI it starts from the ESP's
/// root -- a UKI's own under `EFI/Linux/`, or the one a `.conf` names as
/// its `efi`, read by `efi` from that entry's text. Nothing for an empty
/// menu.
///
/// # Errors
///
/// [`Unreadable::Tie`] where two files of different bytes rank the same
/// first, and [`Unreadable::Kernel`] where the entry it starts names a
/// kernel and no UKI.
fn started_of(
    menu: &[crate::boot_entries::Entry],
    default: Option<&str>,
    same: impl FnMut(&str, &str) -> bool,
    mut efi: impl FnMut(&str) -> Option<String>,
) -> Result<Option<(crate::boot_entries::Entry, String)>, Unreadable> {
    use crate::boot_entries::{DESCRIBED, Kind, UNIFIED};
    let Some(entry) = crate::boot_entries::started(menu, default, same)? else {
        return Ok(None);
    };
    let path = match entry.kind {
        Kind::Unified => format!("{UNIFIED}/{}", entry.file),
        Kind::Described => efi(&format!("{DESCRIBED}/{}", entry.file))
            .map(|program| from_the_root(&program))
            .ok_or_else(|| Unreadable::Kernel {
                file: entry.file.clone(),
            })?,
    };
    Ok(Some((entry.clone(), path)))
}

/// The path of the UKI an ESP of `files` starts, as [`Image::uki`] is found:
/// the one the entry systemd-boot starts names ([`menu_of`],
/// [`crate::boot_entries::started`], with the `default` of its settings);
/// where it makes no entry and no file is there to make one of, the file
/// at the fallback path.
///
/// # Errors
///
/// [`Unreadable::Tie`] where two files of different bytes rank the same
/// first, [`Unreadable::Kernel`] where the entry it starts names a kernel,
/// and [`Unreadable::NoEntry`] where `EFI/Linux/` or `loader/entries/`
/// holds files systemd-boot makes no entry of, and no other.
pub fn started_in(files: &[(&str, &[u8])]) -> Result<String, Unreadable> {
    use crate::boot_entries::{DESCRIBED, UNIFIED};
    let menu = menu_of(files);
    let file = |path: &str| {
        files
            .iter()
            .find(|(file, _)| file.eq_ignore_ascii_case(path))
            .map(|(_, contents)| *contents)
    };
    let default = default_of(file(crate::entries::LOADER_CONF));
    let started = started_of(
        &menu,
        default.as_deref(),
        |one, other| {
            let at = |name: &str| {
                in_directory(files, UNIFIED)
                    .chain(in_directory(files, DESCRIBED))
                    .find(|(file, _)| *file == name)
                    .map(|(_, contents)| contents)
            };
            at(one) == at(other)
        },
        |path| file(path).and_then(|text| crate::boot_entries::value(text, "efi")),
    )?;
    match started {
        Some((_, path)) => Ok(path),
        None => unstarted(
            in_directory(files, UNIFIED)
                .filter(|(name, _)| crate::boot_entries::unified(name))
                .map(|(name, _)| format!("{UNIFIED}/{name}"))
                .chain(
                    in_directory(files, DESCRIBED)
                        .filter(|(name, _)| crate::boot_entries::described(name))
                        .map(|(name, _)| format!("{DESCRIBED}/{name}")),
                )
                .collect(),
        )
        .map(|()| crate::disk::BOOT_FILE.to_owned()),
    }
}

/// Where systemd-boot makes no entry: refused where `candidates`, the
/// files under `EFI/Linux/` and `loader/entries/` it reads as entries by
/// their names, are any -- it starts none of them -- and nothing where
/// there are none, as on a disk the firmware starts from its fallback
/// path.
fn unstarted(candidates: Vec<String>) -> Result<(), Unreadable> {
    if candidates.is_empty() {
        Ok(())
    } else {
        Err(Unreadable::NoEntry { files: candidates })
    }
}

/// The files of `files` directly in `directory`, matched in any case: each
/// its name and its contents.
fn in_directory<'a>(
    files: &'a [(&'a str, &'a [u8])],
    directory: &str,
) -> impl Iterator<Item = (&'a str, &'a [u8])> {
    let directory = directory.to_owned();
    files.iter().filter_map(move |(path, contents)| {
        let (within, file) = path.rsplit_once('/')?;
        within
            .eq_ignore_ascii_case(&directory)
            .then_some((file, *contents))
    })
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
            Self::Qcow2 => Some("qcow2"),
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

/// The disk the file at `path` holds -- a raw disk, or a qcow2 read through
/// its tables -- written into `out` as the disk a guest reads, byte for
/// byte: raw, sparse, each piece that holds anything where it goes and the
/// file given the disk's length (roadmap M0.136: the disk a crash test
/// records, as it was when the record began, which the record is replayed
/// onto). The disk's bytes.
///
/// # Errors
///
/// As [`image`]: a file that cannot be read, or a UKI, which is no disk;
/// and `out` that cannot be made or written.
pub fn raw(path: &Path, out: &Path) -> Result<u64, Error> {
    /// The bytes read and written at a time: a qcow2's largest cluster.
    const PIECE: usize = 2 << 20;
    let (file, length) = opened(path)?;
    let Held::Disk(_, mut disk) = held(file, length, path)? else {
        return Err(unreadable(path, Unreadable::Unpartitioned));
    };
    let written = |source| Error::Io {
        path: out.to_owned(),
        source,
    };
    let raw = std::fs::File::create(out).map_err(written)?;
    let size = disk.size();
    raw.set_len(size).map_err(written)?;
    let mut piece = vec![0; PIECE];
    let mut at = 0;
    while at < size {
        let take = usize::try_from(size - at).map_or(PIECE, |left| left.min(PIECE));
        let piece = &mut piece[..take];
        disk.read_at(at, piece)
            .map_err(|why| unreadable(path, why))?;
        if piece.iter().any(|&byte| byte != 0) {
            std::os::unix::fs::FileExt::write_all_at(&raw, piece, at).map_err(written)?;
        }
        at += take as u64;
    }
    raw.sync_all().map_err(written)?;
    Ok(size)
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
    let disk = Bytes(std::cell::RefCell::new(esp.disk));
    let fat = Fat(Reader::open(&disk, at, partition)?);
    Ok(Esp {
        format,
        disk: size,
        sector,
        at,
        size: partition,
        files: fat.0.files()?,
        state: fat.0.state(),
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

/// What `file`, `length` bytes long, holds, by what it starts with;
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
    } else if descriptor(&mut file).map_err(io)? {
        return Err(unreadable(path, Unreadable::Descriptor));
    } else {
        Held::Disk(Format::Raw, Box::new(Raw { file, size: length }))
    })
}

/// Whether `file` is a VMDK descriptor, by how it begins
/// ([`crate::vmdk::FIRST_LINE`]), its beginning read as a prefix through
/// the one bounded read (`atomos_syscall_process::bounded`); read from its
/// start, and left there.
fn descriptor<R: Read + Seek>(file: &mut R) -> Result<bool, std::io::Error> {
    let first = crate::vmdk::FIRST_LINE.as_bytes();
    let start = bounded::prefix(file.by_ref(), first.len() as u64)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(start == first)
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
    let disk = Bytes(std::cell::RefCell::new(esp.disk));
    let fat = Fat(Reader::open(&disk, esp.at, esp.size)?);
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

/// A raw disk.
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

/// A disk read as the source of the FAT volume on it, by position: what
/// the one FAT reader reads through (`atomos_fat::read`).
struct Bytes<'d>(std::cell::RefCell<&'d mut dyn Disk>);

impl atomos_fat::medium::Source for Bytes<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.0
            .borrow_mut()
            .read_at(at, bytes)
            .map_err(std::io::Error::other)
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
    let mut used: Vec<Used> = Vec::new();
    for (index, number) in (0..u64::from(count)).zip(1..) {
        disk.read_at(
            entries_at.saturating_add(index * u64::from(size)),
            &mut entry,
        )?;
        if entry[..16] == [0; 16] {
            continue;
        }
        let units: Vec<u16> = entry[56..128]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .take_while(|unit| *unit != 0)
            .collect();
        used.push(Used {
            number,
            kind: field(&entry, 0),
            guid: field(&entry, 16),
            first: u64::from_le_bytes(field(&entry, 32)),
            last: u64::from_le_bytes(field(&entry, 40)),
            name: String::from_utf16_lossy(&units),
        });
    }
    // The one check of a table's partitions, inside the header's first and
    // last usable sector (the UEFI Specification 2.11, 5.3.2 and 5.3.3).
    let usable = (
        u64::from_le_bytes(field(&header, 40)),
        u64::from_le_bytes(field(&header, 48)),
    );
    let extents = gpt::checked(
        used.iter()
            .map(|one| gpt::Claim::stored(&one.name, one.first, one.last)),
        usable,
    )
    .map_err(|(index, error)| Unreadable::GptPartition {
        number: used[index].number,
        error,
    })?;
    let partitions = used.iter().map(|one| one.guid).collect();
    let (extent, named) = used
        .iter()
        .zip(&extents)
        .find(|(one, _)| one.kind == esp)
        .map(|(one, extent)| (*extent, (one.number, one.guid)))
        .ok_or(Unreadable::NoEsp)?;
    // On the disk, every sector of it, whatever the header says of the
    // disk's size: so that where it lies and how large it is are bytes of
    // the disk, never a number past it.
    let sectors = disk.size() / sector.bytes();
    if extent.last() >= sectors {
        return Err(Unreadable::EspPastEnd {
            first: extent.first(),
            last: extent.last(),
            // A disk of a header has a sector at least ([`header_of`]).
            disk_last: sectors - 1,
        });
    }
    Ok((
        Partition {
            disk,
            sector,
            at: extent.first() * sector.bytes(),
            size: extent.sectors() * sector.bytes(),
            named,
        },
        partitions,
    ))
}

/// An entry of a partition table in use, as it says itself.
struct Used {
    /// Its number, as the kernel numbers a partition.
    number: u32,
    /// Its type.
    kind: [u8; 16],
    /// Its unique GUID.
    guid: [u8; 16],
    /// Its first sector.
    first: u64,
    /// Its last.
    last: u64,
    /// Its name.
    name: String,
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

/// The FAT volume on an EFI System Partition, read by the one FAT reader,
/// and what this reads on it: the UKI the disk starts, its loader, its boot
/// entry and the pools' members.
struct Fat<'s>(Reader<'s>);

impl Fat<'_> {
    /// The file at `path`, whole: nothing where it is not there.
    fn file(&self, path: &str) -> Result<Option<Vec<u8>>, Unreadable> {
        Ok(self.0.file(path, u32::MAX)?)
    }

    /// The files of the directory at `path`, its directories each found as
    /// the one reader finds one, as it lists them -- no directory, not the
    /// volume's label: none where it is not there.
    fn files_in(&self, path: &str) -> Result<Vec<atomos_fat::entry::Listed>, Unreadable> {
        let Some(directory) = self.0.directory(path)? else {
            return Ok(Vec::new());
        };
        Ok(self
            .0
            .listed(directory)?
            .into_iter()
            .filter(|listed| !listed.entry.directory() && !listed.entry.label())
            .collect())
    }

    /// Whether a file is at `path`, as [`Self::file`] finds one, unread.
    fn exists(&self, path: &str) -> Result<bool, Unreadable> {
        let (directories, name) = path.rsplit_once('/').unwrap_or(("", path));
        Ok(self
            .files_in(directories)?
            .iter()
            .any(|listed| listed.named(name)))
    }

    /// The UKI the disk starts, on a disk whose system is in a slot
    /// (decision 0061) or an installer medium, as the one model of
    /// systemd-boot's menu says it ([`crate::boot_entries`], [`started_of`]):
    /// of every UKI under `EFI/Linux/` only what the menu reads of it
    /// ([`crate::uki::menu_part`]), every `.conf` under `loader/entries/`
    /// and the `default` of `loader/loader.conf`; read whole, the UKI it
    /// starts, and two files that rank alike where their bytes are to be
    /// held the same -- with the entry's name and that boot loader; where
    /// it makes no entry and no file is there to make one of, the file at
    /// the fallback path itself.
    fn boot_file(&self) -> Result<(Vec<u8>, Option<Started>), Unreadable> {
        use crate::boot_entries::{self, DESCRIBED, UNIFIED};
        let (parts, texts) = self.menu_files()?;
        let unified: Vec<Named<'_>> = parts
            .iter()
            .map(|(name, _, part)| (name.as_str(), part.as_slice()))
            .collect();
        let described: Vec<Named<'_>> = texts
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_slice()))
            .collect();
        let mut unread = None;
        let menu = menu(&unified, &described, |path| {
            self.exists(path).unwrap_or_else(|why| {
                unread.get_or_insert(why);
                false
            })
        });
        if let Some(why) = unread {
            return Err(why);
        }
        let default = default_of(self.file(crate::entries::LOADER_CONF)?.as_deref());
        let whole = |file: &str| {
            parts
                .iter()
                .find(|(name, ..)| name == file)
                .map(|(_, at, _)| *at)
        };
        let text = |file: &str| {
            texts
                .iter()
                .find(|(name, _)| name == file)
                .map(|(_, text)| text.as_slice())
        };
        // Read whole only here: two files ranked alike, held to the same
        // bytes -- a UKI's whole, a `.conf`'s as read.
        let mut unread_whole = Vec::new();
        let started = started_of(
            &menu,
            default.as_deref(),
            |one, other| match (whole(one), whole(other)) {
                (Some(one), Some(other)) => {
                    let same = self.same_files(one, other);
                    let held = same.as_ref().is_ok_and(|same| *same);
                    unread_whole.extend(same.err());
                    held
                }
                // A UKI and a `.conf` never rank alike (their IDs end in
                // `.efi` and `.conf`); were they to, they are not the same.
                (one_whole, other_whole) => {
                    one_whole.or(other_whole).is_none()
                        && text(one).is_some()
                        && text(one) == text(other)
                }
            },
            |path| {
                let name = path.rsplit('/').next().unwrap_or_default();
                text(name).and_then(|text| boot_entries::value(text, "efi"))
            },
        );
        if let Some(why) = unread_whole.into_iter().next() {
            return Err(why);
        }
        let Some((entry, path)) = started? else {
            unstarted(
                parts
                    .iter()
                    .map(|(name, ..)| format!("{UNIFIED}/{name}"))
                    .chain(texts.iter().map(|(name, _)| format!("{DESCRIBED}/{name}")))
                    .collect(),
            )?;
            return self
                .file(crate::disk::BOOT_FILE)?
                .map(|uki| (uki, None))
                .ok_or(Unreadable::NoBootFile);
        };
        let uki = match whole(&entry.file).filter(|_| entry.kind == boot_entries::Kind::Unified) {
            Some((first, length)) => self.read_file(first, length)?,
            None => program_of(self.file(&path)?, &entry.file)?,
        };
        // The fallback path is read only where atomos's own loader is not
        // there: beside another system it is that system's.
        let loader = match self.file(crate::disk::BESIDE_LOADER)? {
            Some(beside) => Some(beside),
            None => self.file(crate::disk::BOOT_FILE)?,
        };
        Ok((
            uki,
            loader.map(|loader| Started {
                name: entry.file,
                loader,
            }),
        ))
    }

    /// What the menu is made of ([`Self::boot_file`]): of each UKI under
    /// `EFI/Linux/` its name, where its chain starts and its length, and the
    /// part the menu reads of it; of each `.conf` under `loader/entries/`
    /// its name and text.
    fn menu_files(&self) -> Result<(Vec<Part>, Vec<Text>), Unreadable> {
        use crate::boot_entries::{self, DESCRIBED, UNIFIED};
        let mut parts = Vec::new();
        for listed in self.files_in(UNIFIED)? {
            let name = listed.name();
            if boot_entries::unified(&name) {
                let (first, length) = (listed.entry.first(), u64::from(listed.entry.size()));
                let clusters = self.file_chain(first, length)?;
                let part =
                    crate::uki::menu_part(length, |at, into| self.0.part(&clusters, at, into))?;
                parts.push((name, (first, length), part));
            }
        }
        let mut texts = Vec::new();
        for listed in self.files_in(DESCRIBED)? {
            let name = listed.name();
            if boot_entries::described(&name) {
                texts.push((name, self.0.read(&listed)?));
            }
        }
        Ok((parts, texts))
    }

    /// Whether the files `one` and `other`, each where its chain starts and
    /// its length, hold the same bytes: each read whole.
    fn same_files(&self, one: (u32, u64), other: (u32, u64)) -> Result<bool, Unreadable> {
        Ok(self.read_file(one.0, one.1)? == self.read_file(other.0, other.1)?)
    }

    /// The clusters of the file of `length` bytes whose chain starts at
    /// `first`, which hold it whole.
    fn file_chain(&self, first: u32, length: u64) -> Result<Vec<u32>, Unreadable> {
        let cluster = u64::from(self.0.geometry().cluster);
        let clusters = self.0.chain(first, length.div_ceil(cluster))?;
        let held = clusters.len() as u64 * cluster;
        if length > held {
            return Err(atomos_fat::read::Error::FileOverlong { length, held }.into());
        }
        Ok(clusters)
    }

    /// The file of `length` bytes whose chain starts at `first`.
    fn read_file(&self, first: u32, length: u64) -> Result<Vec<u8>, Unreadable> {
        let clusters = self.file_chain(first, length)?;
        Ok(self.0.contents(&clusters, length)?)
    }

    /// The boot entry the firmware has to be given to start the loader
    /// under `EFI/ATOMOS/` from `partition`, the ESP: one where that loader
    /// is there and the fallback path is not atomos's; nothing otherwise.
    fn entry(&self, partition: HardDrive) -> Result<Option<LoadOption>, Unreadable> {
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
    fn members(&self) -> Result<Option<Vec<u8>>, Unreadable> {
        self.file(crate::disk::MEMBERS_FILE)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{Beneath, Disk, QCOW2_MAGIC, Qcow2, Raw, Unreadable, program_of};

    /// Verifies: a `.conf` entry whose program is gone when it is read is
    /// no entry, named (roadmap M8.32; the review of setupentrylay's
    /// coverage). Technique: partition -- the program read, and none.
    /// Oracle: specification -- `boot_entry_add_type1` takes an entry only
    /// where its program is there.
    #[test]
    fn an_entry_whose_program_is_gone_is_none_and_named() {
        assert_eq!(
            program_of(Some(b"MZ".to_vec()), "atomos_1.conf").expect("read"),
            b"MZ"
        );
        assert!(matches!(
            program_of(None, "atomos_1.conf"),
            Err(Unreadable::NoEntry { files }) if files == ["loader/entries/atomos_1.conf"]
        ));
    }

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

    /// Verifies: REQ-TEST-90. Technique: partition (a qcow2 whose clusters
    /// lie in two tables, a cluster of zeroes, one not held; a raw disk; a
    /// UKI). Oracle: the guest's reading of each disk through
    /// [`Disk::read_at`], byte for byte, and the raw file sparse where it
    /// reads as zeroes.
    #[test]
    fn a_disk_is_written_raw_as_a_guest_reads_it_and_sparse_where_it_holds_nothing() {
        use std::os::unix::fs::MetadataExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let qcow2 = directory.path().join("disk.qcow2");
        std::fs::write(&qcow2, tabled()).expect("written");
        let raw = directory.path().join("disk.raw");
        let size = super::raw(&qcow2, &raw).expect("written raw");
        let mut disk = Qcow2::open(Cursor::new(tabled()), None).expect("opened");
        assert_eq!(size, disk.size());
        let mut guest = vec![0u8; usize::try_from(size).expect("small")];
        disk.read_at(0, &mut guest).expect("read");
        assert_eq!(std::fs::read(&raw).expect("read"), guest);
        // A raw disk, written raw again: itself.
        let again = directory.path().join("again.raw");
        assert_eq!(super::raw(&raw, &again).expect("written raw"), size);
        assert_eq!(std::fs::read(&again).expect("read"), guest);
        // Sparse: a disk of nothing holds no block of the file system's.
        let nothing = directory.path().join("nothing.raw");
        std::fs::File::create(&nothing)
            .and_then(|file| file.set_len(64 << 20))
            .expect("a raw disk of nothing");
        let empty = directory.path().join("empty.raw");
        assert_eq!(super::raw(&nothing, &empty).expect("written raw"), 64 << 20);
        let held = std::fs::metadata(&empty).expect("its metadata");
        assert_eq!((held.len(), held.blocks()), (64 << 20, 0));
        // A UKI is no disk.
        let uki = directory.path().join("image.efi");
        std::fs::write(&uki, b"MZ a UKI").expect("written");
        let refused = super::raw(&uki, &directory.path().join("uki.raw")).expect_err("no disk");
        assert!(
            matches!(
                refused,
                super::Error::Unreadable {
                    why: Unreadable::Unpartitioned,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&refused)
        );
        // An output that cannot be made.
        let unmade =
            super::raw(&raw, &directory.path().join("absent/disk.raw")).expect_err("no directory");
        assert!(
            matches!(unmade, super::Error::Io { .. }),
            "{}",
            atomos_error::said(&unmade)
        );
        // A disk whose table names a cluster past the file's end: refused
        // where its read fails, never written as if it read.
        let mut cut = tabled();
        put(&mut cut, 2 * CLUSTER + 24, 100 * 512);
        let broken = directory.path().join("broken.qcow2");
        std::fs::write(&broken, cut).expect("written");
        let unread = super::raw(&broken, &directory.path().join("broken.raw")).expect_err("unread");
        assert!(
            matches!(unread, super::Error::Unreadable { .. }),
            "{}",
            atomos_error::said(&unread)
        );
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
            [Format::Uki, Format::Qcow2, Format::Raw].map(Format::qemu),
            [None, Some("qcow2"), Some("raw")]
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
