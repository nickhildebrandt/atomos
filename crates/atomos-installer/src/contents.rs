// SPDX-License-Identifier: Apache-2.0

//! What a disk holds before it is erased (roadmap M8.50): read once,
//! through what its admission opened, before anything is written -- the
//! descriptor [`crate::admission::WholeDiskExclusive`] holds for this
//! program alone, never the disk's name again -- so that atomos Setup says
//! it of each disk it erases, tells the machine it installs from any
//! other's ([`Holds::of_this`]), and erases nothing a disk holds before
//! a person confirmed it ([`crate::erasure`]). `atomos install`, whose
//! disks a person types by their paths, reads it all the same and shows it
//! not yet.
//!
//! The partition table is read by the one reader of tables
//! ([`atomos_boot_disk::gpt::read`]), an atomos installation's ESP by the one
//! reader of a FAT volume on a disk ([`atomos_fat::edit`]), and a
//! pool's member by the one reader of ZFS's labels
//! ([`atomos_pools_model::content`]):
//!
//! - no GUID partition table and no partition in a DOS one, no signature
//!   of a format at any place it keeps one -- a file system, an encrypted
//!   volume, a RAID member, an LVM volume, a swap area, by the one table of
//!   them ([`atomos_pools_model::signatures`]) -- and its first and last
//!   mebibyte blank: the disk is blank ([`Holds::Nothing`]), a positive
//!   finding; with a signature, or anything at its front or its end, it
//!   holds that, or something unknown ([`Holds::Unpartitioned`]);
//! - a table whose ESP holds an atomos machine's ID
//!   ([`atomos_boot_disk::esp::ID_FILE`], as every disk's of an installation
//!   holds it), or a partition of atomos's pool member's type: an atomos
//!   installation ([`Holds::Atomos`]): its table's own GUID, which atomos
//!   draws from the machine and the disk's serial; whether its ESP holds
//!   the machine's record, its ID; the machine its settings on that ESP
//!   name ([`crate::install::SETTINGS_ON_THE_ESP`], read by the one reader
//!   of a machine's settings) where they name one, what it is called to a
//!   person; the versions of the UKIs that ESP holds
//!   ([`atomos_boot_disk::esp::BOOT_IMAGES`]) which the running image's
//!   project signed, each as its signed `.osrel` says it, never as a file's
//!   name says it (roadmap M8.51); and each pool's member, with its size
//!   and what ZFS's labels on it say -- the pool and its name, no pool made
//!   yet, a creation cut short, or anything else. All of them together
//!   tell whose installation it is ([`Holds::of_this`]);
//! - any other table, a DOS one or a GUID one atomos does not read among
//!   them: partitions ([`Holds::Partitions`]). What they are -- a file
//!   system's type and label, `BitLocker`, LVM, a foreign pool -- is the
//!   storage dialogue's reading (05-setupfindings), which extends this one.
//!
//! Nothing a disk says is taken on trust: the table is held to its
//! checksums, the ESP's files are read only as long as their bounds
//! ([`ID_LONGEST`](atomos_boot_disk::esp::ID_LONGEST), [`SETTINGS_LONGEST`]), an
//! ESP that does not read as FAT32 tells of no installation, and a label
//! counts only as its own checksums hold. A pool's datasets are not read:
//! they lie in the pool's own objects, which only ZFS reads, once the pool
//! is imported -- what a person is told is lost is each pool by its name
//! and the room its member takes on the disk.

use atomos_boot_disk::gpt::{self, Guid};
use atomos_boot_disk::sector;
use atomos_fat::edit::Editor;
use atomos_fat::medium::Medium;
use atomos_image::signed_data::Vouching;
use atomos_pools_model::Content;
use atomos_quantity_notation::{Notation, Rounding, Stored};

/// The longest settings file read from a disk's ESP to learn the machine it
/// names: a mebibyte, far past any settings file -- one longer names no
/// machine here.
pub const SETTINGS_LONGEST: u32 = 1 << 20;

/// The longest UKI read from a disk's ESP to learn the version it is: as
/// long as the largest an update brings (`atomos_update::manifest::LARGEST_UKI`,
/// decision 0061) -- one longer is no version of this project's here.
pub const UKI_LONGEST: u32 = 256 << 20;

/// The most UKIs read from one ESP: an installation keeps two, and three
/// for a moment while it is updated -- what lies past these is not read,
/// so that no disk keeps Setup reading.
pub const UKIS_READ: usize = 8;

/// What a disk holds, as it is read before it is erased.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holds {
    /// Blank: no partition table, no format's signature, and its first
    /// and last mebibyte noughts.
    Nothing,
    /// No partition table, but the format whose signature is on the disk,
    /// or, where none is, something unknown at its front or its end: a
    /// whole-disk file system, encrypted volume, RAID member, LVM volume,
    /// swap area or pool, or data.
    Unpartitioned(Option<&'static str>),
    /// A partition table and partitions, none of them an atomos
    /// installation's.
    Partitions,
    /// An atomos installation.
    Atomos {
        /// Its partition table's own GUID, which atomos draws from the
        /// machine it installs and the disk's serial
        /// ([`crate::layout::disk_guid`]).
        disk: Guid,
        /// Whether its ESP holds an atomos machine's record, its ID
        /// ([`atomos_boot_disk::esp::ID_FILE`]): none where it has no ESP
        /// of atomos's, a pool's member alone.
        record: bool,
        /// The machine its ESP's settings name, where they name one -- a
        /// class's machine's name none, its image does -- and can be read:
        /// what it is called to a person.
        machine: Option<String>,
        /// The versions of the UKIs its ESP holds that the running image's
        /// project signed, as each one's signed `.osrel` says it, each once
        /// and in order, the newest last: none where its ESP is another
        /// disk's, holds none -- an installation cut short -- or holds
        /// only another project's.
        versions: Vec<String>,
        /// Each partition of a pool's member on it, in the table's order.
        members: Vec<Member>,
    },
}

/// A partition of a pool's member on an atomos disk: how large it is, and
/// what ZFS's labels on it say it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its size, in bytes, as its table says it.
    pub bytes: u64,
    /// What its labels say ([`atomos_pools_model::content`]).
    pub content: Content,
}

impl Holds {
    /// Whether it is this project's atomos installation of the machine
    /// `machine` on the disk the settings name by `serial`, all of it read
    /// (the independent review of realuse-r4-1, finding 1): its table's
    /// GUID the one atomos writes there for `machine`
    /// ([`crate::layout::disk_guid`]); its ESP holding the machine's
    /// record; its settings naming `machine` where they name one; a UKI
    /// there the running image's project signed -- a version read; and a
    /// pool's member whose labels read as atomos leaves them -- a pool,
    /// none made yet, or a creation cut short. Anything less -- a table
    /// alone, as a power lost while it was written leaves one, another
    /// project's installation of a machine of the same name, a disk whose
    /// ESP is another's -- is not, and is asked for as anything else a
    /// disk holds; so are a blank disk, one without an atomos table, and
    /// another machine's installation.
    #[must_use]
    pub fn of_this(&self, machine: &str, serial: &str) -> bool {
        match self {
            Self::Atomos {
                disk,
                record,
                machine: named,
                versions,
                members,
            } => {
                *disk == crate::layout::disk_guid(machine, serial)
                    && *record
                    && named.as_deref().is_none_or(|named| named == machine)
                    && !versions.is_empty()
                    && members.iter().any(|member| {
                        matches!(
                            member.content,
                            Content::Pool(_) | Content::Empty | Content::Unfinished
                        )
                    })
            }
            Self::Nothing | Self::Partitions | Self::Unpartitioned(_) => false,
        }
    }
}

/// As a person reads it after the disk's description: `holds no partition
/// table`, `holds partitions`, `holds the atomos installation of box
/// (version 20261229t1000z; the pool data, 25.4 GB)`.
impl std::fmt::Display for Holds {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (record, machine, versions, members) = match self {
            Self::Nothing => return formatter.write_str("holds no partition table"),
            Self::Unpartitioned(Some(format)) => {
                return write!(formatter, "holds no partition table but {format}");
            }
            Self::Unpartitioned(None) => {
                return formatter.write_str(
                    "holds no partition table but data atomos does not recognise at its front or \
                     its end",
                );
            }
            Self::Partitions => return formatter.write_str("holds partitions"),
            Self::Atomos {
                record,
                machine,
                versions,
                members,
                ..
            } => (record, machine, versions, members),
        };
        match machine {
            Some(machine) => write!(formatter, "holds the atomos installation of {machine}")?,
            None => formatter.write_str("holds an atomos installation that names no machine")?,
        }
        let mut facts: Vec<String> = Vec::new();
        match versions.as_slice() {
            [] if *record => facts.push("no version this project signed".to_owned()),
            [] => {}
            [one] => facts.push(format!("version {one}")),
            [before @ .., last] => facts.push(format!("versions {} and {last}", before.join(", "))),
        }
        facts.extend(members.iter().map(ToString::to_string));
        if facts.is_empty() {
            return Ok(());
        }
        write!(formatter, " ({})", facts.join("; "))
    }
}

/// As a person reads it among what a disk holds: `the pool data, 25.4
/// GB`, or what else the member's labels say.
impl std::fmt::Display for Member {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // What a disk holds rounds down, as every line of an install says
        // it: never more room than it has.
        let size = Stored(self.bytes).written_rounded(Rounding::Down, &Notation::ENGLISH);
        match &self.content {
            Content::Pool(identity) => write!(formatter, "the pool {}, {size}", identity.name),
            Content::Empty => write!(formatter, "a pool's member of {size}, no pool made on it"),
            Content::Unfinished => write!(
                formatter,
                "a pool's member of {size}, its pool's creation cut short"
            ),
            Content::Other(Some(format)) => {
                write!(formatter, "a pool's member of {size}, holding {format}")
            }
            Content::Other(None) => write!(
                formatter,
                "a pool's member of {size}, holding what atomos does not read"
            ),
        }
    }
}

/// What the disk `medium` -- of `bytes`, laid out in `sector` -- holds,
/// its versions those of the UKIs `signers` vouch for: none where there
/// are none to vouch.
///
/// # Errors
///
/// What the disk said where its front, its ESP or a pool member's labels
/// could not be read.
pub fn read(
    medium: &dyn Medium,
    sector: sector::Size,
    bytes: u64,
    signers: Option<&Vouching>,
) -> Result<Holds, std::io::Error> {
    let front_bytes = gpt::front_bytes(sector);
    let length = usize::try_from(bytes).map_or(front_bytes, |bytes| bytes.min(front_bytes));
    let mut front = vec![0; length];
    medium.load(&mut front, 0)?;
    let table = match gpt::read(&front, sector) {
        Ok(table) => table,
        Err(gpt::Malformed::Unpartitioned) if !partitioned_by_dos(&front) => {
            return unpartitioned(medium, bytes);
        }
        // A DOS table, or a GUID one no common tool writes: partitions,
        // none atomos's -- atomos writes only the usual GUID table.
        Err(_) => return Ok(Holds::Partitions),
    };
    let (member, esp) = (gpt::Kind::PoolMember.guid(), gpt::Kind::EfiSystem.guid());
    let held = table.held();
    // Where a partition lies, in bytes, where the disk holds it whole: a
    // table may name one past the disk's end, its CRCs whole -- a disk
    // smaller than the one it was written for -- with nothing there to
    // read.
    let placed = |partition: &gpt::Held| {
        partition
            .extent
            .first()
            .checked_mul(sector.bytes())
            .zip(partition.extent.sectors().checked_mul(sector.bytes()))
            .filter(|(at, size)| at.checked_add(*size).is_some_and(|end| end <= bytes))
    };
    let mut atomos = None;
    for (at, size) in held
        .iter()
        .filter(|partition| partition.kind == esp)
        .filter_map(placed)
    {
        if let Esp::Atomos { machine, versions } = installation(medium, (at, size), signers)? {
            atomos = Some((machine, versions));
            break;
        }
    }
    let mut members = Vec::new();
    for partition in held.iter().filter(|partition| partition.kind == member) {
        members.push(Member {
            bytes: partition.extent.sectors().saturating_mul(sector.bytes()),
            content: match placed(partition) {
                Some((at, size)) => labelled(medium, at, size)?,
                // Past the disk's end: nothing of it there to read.
                None => Content::Other(None),
            },
        });
    }
    Ok(match atomos {
        Some((machine, versions)) => Holds::Atomos {
            disk: table.guid(),
            record: true,
            machine,
            versions,
            members,
        },
        None if members.is_empty() => Holds::Partitions,
        None => Holds::Atomos {
            disk: table.guid(),
            record: false,
            machine: None,
            versions: Vec::new(),
            members,
        },
    })
}

/// How much of a disk's front and of its end has to be noughts for a disk
/// without a table or a signature to be blank: a mebibyte each, where every
/// format of [`atomos_pools_model::signatures`] and ZFS's labels keep
/// theirs, and more.
const ENDS: u64 = 1 << 20;

/// What a disk of `bytes` without a partition table holds: the format
/// whose signature is on it; else nothing, where its first and its last
/// [`ENDS`] are noughts; else something unknown.
fn unpartitioned(medium: &dyn Medium, bytes: u64) -> Result<Holds, std::io::Error> {
    let mut reading = Reading {
        medium,
        at: 0,
        bytes,
    };
    if let Some(format) = atomos_pools_model::signatures::on(&mut reading, bytes)? {
        return Ok(Holds::Unpartitioned(Some(format)));
    }
    let end = ENDS.min(bytes);
    let mut stretch = vec![0; usize::try_from(end).map_err(std::io::Error::other)?];
    for at in [0, bytes.saturating_sub(end)] {
        medium.load(&mut stretch, at)?;
        if stretch.iter().any(|byte| *byte != 0) {
            return Ok(Holds::Unpartitioned(None));
        }
    }
    Ok(Holds::Nothing)
}

/// A disk read as a stream of its `bytes`, from `at`: what the one table of
/// signatures reads ([`atomos_pools_model::signatures::on`]).
struct Reading<'m> {
    /// The disk.
    medium: &'m dyn Medium,
    /// Where the next read begins.
    at: u64,
    /// How long it is.
    bytes: u64,
}

impl std::io::Read for Reading<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.bytes.saturating_sub(self.at);
        let length = u64::try_from(buffer.len())
            .map_err(std::io::Error::other)?
            .min(left);
        let taken = usize::try_from(length).map_err(std::io::Error::other)?;
        // Never past the buffer: `taken` is at most its length.
        let (into, _) = buffer.split_at_mut(taken);
        self.medium.load(into, self.at)?;
        self.at = self.at.saturating_add(length);
        Ok(taken)
    }
}

impl std::io::Seek for Reading<'_> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let at = match to {
            std::io::SeekFrom::Start(at) => Some(at),
            std::io::SeekFrom::End(by) => self.bytes.checked_add_signed(by),
            std::io::SeekFrom::Current(by) => self.at.checked_add_signed(by),
        };
        self.at = at.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "before the disk's start")
        })?;
        Ok(self.at)
    }
}

/// How long one of ZFS's labels is, in memory: `atomos_pools_model::LABEL`,
/// 256 KiB, which a test holds it to.
const LABEL: usize = 256 << 10;

/// What ZFS's labels say the pool's member of `size` bytes at `at` on
/// `medium` holds: its four places read whole, each where ZFS keeps it
/// ([`atomos_pools_model::label_places`]); a member too small for four
/// labels holds no pool ZFS could make.
///
/// # Errors
///
/// What the disk said.
fn labelled(medium: &dyn Medium, at: u64, size: u64) -> Result<Content, std::io::Error> {
    let Some(places) = atomos_pools_model::label_places(size) else {
        return Ok(Content::Other(None));
    };
    let mut labels = Vec::with_capacity(places.len());
    for place in places {
        // Within the member, which holds four labels: never past it.
        let mut label = vec![0; LABEL];
        medium.load(&mut label, at + place)?;
        labels.push((place, label));
    }
    let read: Vec<(u64, &[u8])> = labels
        .iter()
        .map(|(place, label)| (*place, label.as_slice()))
        .collect();
    Ok(atomos_pools_model::content(&read))
}

/// Whether the master boot record at the front of `front` lists a
/// partition: its signature, `55 AA`, and an entry of its four whose type
/// is not nought (the UEFI Specification 2.11, 5.2.1, Legacy MBR).
fn partitioned_by_dos(front: &[u8]) -> bool {
    front.get(510..512) == Some(&[0x55, 0xaa][..])
        && front.get(446..510).is_some_and(|entries| {
            entries
                .as_chunks::<16>()
                .0
                .iter()
                .any(|entry| entry[4] != 0)
        })
}

/// What an ESP is.
enum Esp {
    /// Another system's, or none atomos wrote.
    Foreign,
    /// An atomos installation's: the machine its settings name where they
    /// name one and read, and the versions whose UKIs it holds.
    Atomos {
        /// The machine.
        machine: Option<String>,
        /// The versions.
        versions: Vec<String>,
    },
}

/// What the FAT32 volume of `size` bytes at `at` on `medium` is the ESP
/// of: an atomos installation where it holds an atomos machine's ID, its
/// versions those of its UKIs `signers` vouch for; and another system's
/// where it holds no ID or reads as no FAT32 volume.
///
/// # Errors
///
/// What the disk said.
fn installation(
    medium: &dyn Medium,
    (at, size): (u64, u64),
    signers: Option<&Vouching>,
) -> Result<Esp, std::io::Error> {
    // What a volume says that atomos's reader does not take is no
    // installation atomos wrote: another system's, or damaged.
    let unless_the_disk = |error| the_disk_s(error).map(|()| Esp::Foreign);
    let volume = match Editor::open(medium, at, size) {
        Ok(volume) => volume,
        Err(error) => return unless_the_disk(error),
    };
    let id = match volume.file(
        atomos_boot_disk::esp::ID_FILE,
        atomos_boot_disk::esp::ID_LONGEST,
    ) {
        Ok(id) => id,
        Err(error) => return unless_the_disk(error),
    };
    if id
        .as_deref()
        .and_then(atomos_boot_disk::esp::machine_id)
        .is_none()
    {
        return Ok(Esp::Foreign);
    }
    // What a volume of atomos's says past its ID that its reader does not
    // take tells nothing more of it: the installation stands, its machine
    // or its versions unsaid.
    let settings = file(
        &volume,
        crate::install::SETTINGS_ON_THE_ESP,
        SETTINGS_LONGEST,
    )?;
    let names = match volume.names(atomos_boot_disk::esp::BOOT_IMAGES) {
        Ok(names) => names,
        Err(error) => the_disk_s(error).map(|()| Vec::new())?,
    };
    Ok(Esp::Atomos {
        // The name alone, read as every form of the settings writes it: a
        // field this Setup's reader would refuse never hides whose disk it
        // is.
        machine: settings
            .and_then(|text| String::from_utf8(text).ok())
            .and_then(|text| atomos_settings::Settings::machine_named(&text)),
        versions: match signers {
            Some(signers) => versions(&volume, &names, signers)?,
            None => Vec::new(),
        },
    })
}

/// The file at `path` on `volume`, up to `most` bytes: none where it is not
/// there, or where it is past `most` or what atomos's reader of a FAT
/// volume does not take -- what a volume of atomos's says that its reader
/// does not take tells nothing more of it.
///
/// # Errors
///
/// What the disk said.
fn file(volume: &Editor<'_>, path: &str, most: u32) -> Result<Option<Vec<u8>>, std::io::Error> {
    match volume.file(path, most) {
        Ok(file) => Ok(file),
        Err(error) => the_disk_s(error).map(|()| None),
    }
}

/// What the disk said, where `error` is the disk's own; nothing where it is
/// what atomos's reader of a FAT volume does not take of the volume.
///
/// # Errors
///
/// The disk's own error.
fn the_disk_s(error: atomos_fat::edit::Error) -> Result<(), std::io::Error> {
    match error {
        atomos_fat::edit::Error::Io(error) => Err(error),
        _ => Ok(()),
    }
}

/// The versions of the UKIs among `names` on `volume` that `signers`
/// vouch for, each once and in order -- as the build writes a version, the
/// newest last: each as its signed `.osrel` says it
/// ([`atomos_image::admission::admitted`]), never as its name says it. The
/// files read are those named as the build names a UKI, `atomos_`, `.efi`
/// in any case, as FAT matches names, [`UKIS_READ`] of them at most, each
/// up to [`UKI_LONGEST`]; one another project signed, none signed, or one
/// that does not read as a UKI says no version.
///
/// # Errors
///
/// What the disk said.
fn versions(
    volume: &Editor<'_>,
    names: &[String],
    signers: &Vouching,
) -> Result<Vec<String>, std::io::Error> {
    let mut found = Vec::new();
    for name in names.iter().filter(|name| uki_named(name)).take(UKIS_READ) {
        let path = format!("{}/{name}", atomos_boot_disk::esp::BOOT_IMAGES);
        let uki = file(volume, &path, UKI_LONGEST)?;
        if let Some(admitted) =
            uki.and_then(|uki| atomos_image::admission::admitted(&uki, signers).ok())
        {
            found.push(admitted.version);
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// Whether `name` is named as the build names a UKI: `atomos_`, `.efi`, in
/// any case.
fn uki_named(name: &str) -> bool {
    let named = std::path::Path::new(name);
    name.get(..7)
        .is_some_and(|start| start.eq_ignore_ascii_case("atomos_"))
        && named
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("efi"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::fs::FileExt as _;
    use std::path::Path;

    use atomos_boot_disk::gpt::{Guid, Kind, Partition, Table};
    use atomos_boot_disk::sector::Size;
    use atomos_image::signed_data::{Signatory, Vouching};
    use atomos_testkit::secure_boot::{ANOTHER, DbKey, PROJECT};
    use proptest::prelude::*;

    use super::{Content, Holds, Member, SETTINGS_LONGEST, read};

    /// The version every installation a test lays out holds a UKI of.
    const VERSION: &str = "20261229t1000z";

    /// The certificates the running image names in a test: the test
    /// project's.
    fn signers() -> Vouching {
        Vouching::read_pem(&PROJECT.pem()).expect("the project's certificate")
    }

    /// A UKI of `version`, signed with `key` as a build signs one: on the
    /// testkit's stub with the sixteen data directories a linker writes,
    /// the certificate table's among them, which a signature is named in.
    pub(crate) fn uki_of(version: &str, key: &DbKey) -> Vec<u8> {
        let mut stub = atomos_testkit::uki::stub();
        stub[260..264].copy_from_slice(&16u32.to_le_bytes());
        let release = atomos_testkit::uki::release_of(version);
        let (mut uki, opened) = atomos_boot_disk::uki::open(
            &stub,
            &[atomos_boot_disk::uki::Payload {
                section: atomos_boot_disk::uki::Section::OsRelease,
                data: release.as_bytes(),
            }],
            atomos_boot_disk::uki::Section::Cmdline,
            &[],
        )
        .expect("opened");
        uki.extend_from_slice(b"a test's");
        let uki = opened.close(uki).expect("closed");
        Signatory::of(&key.certificate)
            .expect("a db certificate")
            .signed(uki, &key.key)
            .expect("signed")
    }

    /// The serial a test's settings name its disk by.
    const SERIAL: &str = "S1";

    /// The GUID of the table atomos writes on that disk for `machine`.
    fn disk_of(machine: &str) -> Guid {
        crate::layout::disk_guid(machine, SERIAL)
    }

    /// The GUID of a table no atomos installation draws: another tool's.
    fn another_tool_s() -> Guid {
        Guid::from_bytes([3; 16])
    }

    /// An atomos installation of `box`'s disk, its settings naming
    /// `machine` where they name one.
    fn box_s(machine: Option<&str>) -> Holds {
        atomos_of(disk_of("box"), machine)
    }

    /// An atomos installation whose table bears `disk`, its ESP holding
    /// the machine's record, its settings naming `machine` where they name
    /// one, and the project's UKI of [`VERSION`], and beside it the pool's
    /// member a test lays out, its labels noughts: no pool made on it yet.
    fn atomos_of(disk: Guid, machine: Option<&str>) -> Holds {
        Holds::Atomos {
            disk,
            record: true,
            machine: machine.map(str::to_owned),
            versions: vec![VERSION.to_owned()],
            members: vec![Member {
                bytes: 1 << 20,
                content: Content::Empty,
            }],
        }
    }

    /// A pool's member alone on a disk whose table bears `disk`, its ESP
    /// another disk's: no record, no version.
    fn member_alone(disk: Guid) -> Holds {
        Holds::Atomos {
            disk,
            record: false,
            machine: None,
            versions: Vec::new(),
            members: vec![Member {
                bytes: 1 << 20,
                content: Content::Empty,
            }],
        }
    }

    /// How large a test's disk is: room for its ESP of [`ESP`] and a
    /// partition beside it, in a sparse file.
    const DISK: u64 = 320 << 20;

    /// Where its ESP is and how large: from the first mebibyte, large
    /// enough to be FAT32 in sectors of 4096 bytes as well beside the
    /// machine record's two rooms of 4 MiB (`Format::ESP`'s
    /// `Room::MachineRecord`): 272 MiB leave some 67,400 clusters of
    /// 4096 bytes, past FAT32's least of 65,525.
    const ESP: (u64, u64) = (1 << 20, 272 << 20);

    /// Where the partition beside it is, of a mebibyte.
    const BESIDE: u64 = 274 << 20;

    /// A machine's ID, as every installed disk's ESP holds it.
    const ID: &[u8] = b"0123456789abcdef0123456789abcdef\n";

    /// What a test lays out on a disk.
    #[derive(Debug, Clone)]
    enum Laid {
        /// Nothing: a blank disk.
        Blank,
        /// A DOS partition table with one partition.
        Dos,
        /// A GUID partition table: an ESP holding `files`, where there is
        /// one -- a volume of noughts where they are none -- and one
        /// partition of `beside`'s type beside it.
        Table {
            /// The ESP's files, where it has one.
            esp: Option<Vec<(String, Vec<u8>)>>,
            /// The partition beside it.
            beside: Kind,
            /// The table's own GUID.
            disk: Guid,
        },
    }

    /// The files an atomos installation's ESP holds -- its record, its
    /// settings `settings` and the project's UKI of [`VERSION`] -- on a
    /// disk installed for `box`.
    fn installed(settings: &[u8]) -> Laid {
        installed_for("box", settings)
    }

    /// [`installed`], on a disk installed for `owner`.
    fn installed_for(owner: &str, settings: &[u8]) -> Laid {
        Laid::Table {
            disk: disk_of(owner),
            esp: Some(vec![
                ("EFI/ATOMOS/MACHINE.ID".to_owned(), ID.to_vec()),
                ("EFI/ATOMOS/SETTINGS.YML".to_owned(), settings.to_vec()),
                (
                    format!("EFI/ATOMOS/atomos_{VERSION}.efi"),
                    uki_of(VERSION, &PROJECT),
                ),
            ]),
            beside: Kind::PoolMember,
        }
    }

    /// `laid` laid out at `path`, a disk of `sector`'s sectors.
    fn lay(path: &Path, sector: Size, laid: &Laid) {
        let file = std::fs::File::create(path).expect("a disk");
        file.set_len(DISK).expect("sparse");
        let per = sector.bytes();
        match laid {
            Laid::Blank => {}
            Laid::Dos => {
                let mut front = [0u8; 512];
                front[446 + 4] = 0x07;
                front[510..].copy_from_slice(&[0x55, 0xaa]);
                file.write_all_at(&front, 0).expect("written");
            }
            Laid::Table { esp, beside, disk } => {
                let mut partitions = vec![Partition {
                    kind: *beside,
                    guid: Guid::from_bytes([2; 16]),
                    first: BESIDE / per,
                    sectors: (1 << 20) / per,
                    name: "beside".to_owned(),
                }];
                if esp.is_some() {
                    partitions.insert(
                        0,
                        Partition {
                            kind: Kind::EfiSystem,
                            guid: Guid::from_bytes([1; 16]),
                            first: ESP.0 / per,
                            sectors: ESP.1 / per,
                            name: "EFI system partition".to_owned(),
                        },
                    );
                }
                let table = atomos_boot_disk::gpt::write(&Table {
                    guid: *disk,
                    sector,
                    sectors: DISK / per,
                    partitions,
                })
                .expect("a table");
                file.write_all_at(&table.front, 0).expect("written");
                file.write_all_at(&table.back, DISK - table.back.len() as u64)
                    .expect("written");
                if let Some(files) = esp.as_ref().filter(|files| !files.is_empty()) {
                    let files: Vec<atomos_fat::write::File<'_>> = files
                        .iter()
                        .map(|(path, contents)| atomos_fat::write::File { path, contents })
                        .collect();
                    let volume = atomos_fat::write::write(
                        &files,
                        atomos_fat::write::Layout {
                            hidden: u32::try_from(ESP.0 / per).expect("small"),
                            sectors: u32::try_from(ESP.1 / per).expect("small"),
                            sector: sector.fat(),
                        },
                        &atomos_fat::write::Format::ESP,
                    )
                    .expect("a volume");
                    for piece in &volume.pieces {
                        file.write_all_at(&piece.bytes, ESP.0 + piece.at)
                            .expect("written");
                    }
                }
            }
        }
    }

    /// What the disk `laid` out in `sector`'s sectors holds, as [`read`]
    /// reads it through a file.
    fn held(sector: Size, laid: &Laid) -> Holds {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, sector, laid);
        let file = std::fs::File::open(&path).expect("opened");
        read(&file, sector, DISK, Some(&signers())).expect("read")
    }

    #[test]
    fn what_a_disk_holds_is_read_from_its_table_and_its_esp() {
        // Requirement: roadmap M8.50, each disk erased said with what
        // it holds -- an atomos installation named as one, with its
        // machine's name where its ESP tells it, anything else as
        // partitions. Technique: partition, tables laid out as files --
        // none, DOS, another system's, an atomos installation of a machine
        // its settings name, of a class's machine, one whose ID or settings
        // are past their bounds or do not read, a pool's member alone, an
        // ESP that is no FAT volume, a table whose checksum fails -- in
        // sectors of 512 and 4096 bytes. Oracle: the ESP's settings and
        // the table's type GUIDs laid out.
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let holds = |laid: &Laid| held(sector, laid);
            assert_eq!(holds(&Laid::Blank), Holds::Nothing);
            assert_eq!(holds(&Laid::Dos), Holds::Partitions);
            let windows = Laid::Table {
                esp: Some(vec![(
                    "EFI/Microsoft/Boot/bootmgfw.efi".to_owned(),
                    b"MZ".to_vec(),
                )]),
                beside: Kind::LinuxData,
                disk: another_tool_s(),
            };
            assert_eq!(holds(&windows), Holds::Partitions);
            assert_eq!(holds(&installed(b"hostname: box\n")), box_s(Some("box")));
            assert_eq!(
                holds(&installed(b"pools:\n  - pool: data\n    disks: [S1]\n")),
                box_s(None)
            );
        }
        let holds = |laid: &Laid| held(Size::Bytes512, laid);
        // Settings of another form -- a key this Setup does not know, a
        // field its reader refuses -- still name their machine: a change of
        // the settings never opens another machine's disk to be written.
        assert_eq!(
            holds(&installed(
                b"hostname: other\nadded-later: 1\nnetworks:\n  - network: lan\n    socket: nowhere\n    tagged: maybe\n"
            )),
            box_s(Some("other"))
        );
        // Settings that do not read, as UTF-8 or as YAML, or are past
        // their bound, name no machine.
        for unread in [
            b"\xff\xfe".to_vec(),
            b"hostname: [\n".to_vec(),
            vec![b'#'; SETTINGS_LONGEST as usize + 1],
        ] {
            assert_eq!(holds(&installed(&unread)), box_s(None));
        }
        // An ID past its bound, or no ID, is no installation of atomos's.
        let not_an_id = |id: &[u8]| Laid::Table {
            esp: Some(vec![
                ("EFI/ATOMOS/MACHINE.ID".to_owned(), id.to_vec()),
                (
                    "EFI/ATOMOS/SETTINGS.YML".to_owned(),
                    b"hostname: box\n".to_vec(),
                ),
            ]),
            beside: Kind::LinuxData,
            disk: another_tool_s(),
        };
        assert_eq!(holds(&not_an_id(&[b'0'; 40])), Holds::Partitions);
        assert_eq!(holds(&not_an_id(b"not an ID\n")), Holds::Partitions);
        // A pool's member alone, its ESP on another disk.
        let member = Laid::Table {
            esp: None,
            beside: Kind::PoolMember,
            disk: another_tool_s(),
        };
        assert_eq!(holds(&member), member_alone(another_tool_s()));
        // An ESP of noughts is no FAT volume: another system's, or none.
        let unformatted = Laid::Table {
            esp: Some(Vec::new()),
            beside: Kind::LinuxData,
            disk: another_tool_s(),
        };
        assert_eq!(holds(&unformatted), Holds::Partitions);
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &installed(b"hostname: box\n"));
        // A whole table that names an ESP past the disk's end -- a disk
        // smaller than the one it was written for -- has no volume there
        // to read, never an abort: the pool's member beside it says atomos,
        // and past the disk's end too, holds nothing atomos reads.
        let file = std::fs::File::open(&path).expect("opened");
        assert_eq!(
            read(&file, Size::Bytes512, ESP.0 + ESP.1 - 1, None).expect("read"),
            Holds::Atomos {
                disk: disk_of("box"),
                record: false,
                machine: None,
                versions: Vec::new(),
                members: vec![Member {
                    bytes: 1 << 20,
                    content: Content::Other(None),
                }],
            }
        );
        // A table whose checksum fails is no table atomos wrote.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened");
        file.write_all_at(b"X", 512 + 60).expect("written");
        assert_eq!(
            read(&file, Size::Bytes512, DISK, None).expect("read"),
            Holds::Partitions
        );
        // A disk smaller than a table's front: its protective record still
        // names partitions, and it is never taken for blank; a blank one
        // holds none.
        assert_eq!(
            read(&file, Size::Bytes512, 1024, None).expect("read"),
            Holds::Partitions
        );
        let blank = directory.path().join("blank.raw");
        std::fs::write(&blank, [0; 1024]).expect("written");
        let blank = std::fs::File::open(&blank).expect("opened");
        assert_eq!(
            read(&blank, Size::Bytes512, 1024, None).expect("read"),
            Holds::Nothing
        );
    }

    #[test]
    fn what_a_disk_holds_is_read_through_whole_blocks_as_a_device_is() {
        // Requirement: the disk is read through what its admission opened,
        // past the page cache as a device is, in whole aligned blocks.
        // Technique: example, a file read through the installer's reader of
        // a device of 4096-byte blocks. Oracle: the same disk read through
        // the file as it is.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &installed(b"hostname: other\n"));
        let file = std::fs::File::open(&path).expect("opened");
        let alignment = atomos_init::direct::Alignment::reported(
            atomos_syscall::fs::StatxFlags::DIOALIGN.bits(),
            4096,
            4096,
        )
        .expect("an alignment");
        let direct = atomos_init::direct::Direct::new(&file, alignment);
        let signers = signers();
        let through_direct = read(&direct, Size::Bytes512, DISK, Some(&signers)).expect("read");
        assert_eq!(
            through_direct,
            read(&file, Size::Bytes512, DISK, Some(&signers)).expect("read")
        );
        assert_eq!(through_direct, atomos_of(disk_of("box"), Some("other")));
    }

    /// A disk that answers nothing past its first `answered` bytes.
    struct Failing {
        file: std::fs::File,
        answered: u64,
    }

    impl atomos_fat::medium::Source for Failing {
        fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            if at + bytes.len() as u64 > self.answered {
                return Err(std::io::Error::from_raw_os_error(5));
            }
            self.file.read_exact_at(bytes, at)
        }
    }

    impl atomos_fat::medium::Medium for Failing {
        fn store(&self, _: &[u8], _: u64) -> Result<(), std::io::Error> {
            Err(std::io::Error::from_raw_os_error(30))
        }

        fn settled(&self) -> Result<(), std::io::Error> {
            Ok(())
        }
    }

    #[test]
    fn a_disk_that_cannot_be_read_is_said_never_taken_for_blank() {
        // Requirement: what cannot be read is no disk that holds nothing
        // (detect and warn). Technique: fault injection -- the front
        // unread, the ESP unread. Oracle: the disk's own error, EIO.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &installed(b"hostname: box\n"));
        // Its front, its ESP, and a pool member's labels, each unread.
        for answered in [0, ESP.0, BESIDE] {
            let failing = Failing {
                file: std::fs::File::open(&path).expect("opened"),
                answered,
            };
            let error = read(&failing, Size::Bytes512, DISK, Some(&signers())).expect_err("unread");
            assert_eq!(error.raw_os_error(), Some(5));
        }
        let failing = Failing {
            file: std::fs::File::open(&path).expect("opened"),
            answered: 0,
        };
        assert!(atomos_fat::medium::Medium::store(&failing, &[], 0).is_err());
        assert!(atomos_fat::medium::Medium::settled(&failing).is_ok());
    }

    #[test]
    fn what_a_disk_holds_is_said_as_a_person_reads_it() {
        // Requirement: roadmap M8.50, an atomos installation named as one,
        // with its machine's name where its ESP tells it; realuse-r4-1, what
        // is lost said with it -- the version installed and each pool by
        // its name and size. Technique: exhaustive over the kinds of disk,
        // the counts of versions (none, one, several) and every kind of
        // content a member's labels say. Oracle: the words written out.
        let installation = |versions: &[&str], contents: Vec<Content>| Holds::Atomos {
            disk: disk_of("box"),
            record: true,
            machine: Some("box".to_owned()),
            versions: versions
                .iter()
                .map(|version| (*version).to_owned())
                .collect(),
            members: contents
                .into_iter()
                .map(|content| Member {
                    bytes: 230 << 30,
                    content,
                })
                .collect(),
        };
        let pool = Content::Pool(atomos_pools_model::configuration::Identity {
            name: "data".to_owned(),
            guid: 7,
            hostid: None,
        });
        for (holds, said) in [
            (Holds::Nothing, "holds no partition table"),
            (Holds::Partitions, "holds partitions"),
            (
                box_s(Some("box")),
                "holds the atomos installation of box (version 20261229t1000z; a pool's member \
                 of 1.0\u{a0}MB, no pool made on it)",
            ),
            (
                box_s(None),
                "holds an atomos installation that names no machine (version 20261229t1000z; a \
                 pool's member of 1.0\u{a0}MB, no pool made on it)",
            ),
            (
                member_alone(disk_of("box")),
                "holds an atomos installation that names no machine (a pool's member of \
                 1.0\u{a0}MB, no pool made on it)",
            ),
            (
                installation(&[], Vec::new()),
                "holds the atomos installation of box (no version this project signed)",
            ),
            (
                installation(&["20261229t1000z"], vec![pool.clone()]),
                "holds the atomos installation of box (version 20261229t1000z; the pool data, \
                 246\u{a0}GB)",
            ),
            (
                installation(
                    &["20261101t0000z", "20261201t0000z", "20261229t1000z"],
                    vec![
                        pool,
                        Content::Unfinished,
                        Content::Other(Some("ext4")),
                        Content::Other(None),
                    ],
                ),
                "holds the atomos installation of box (versions 20261101t0000z, 20261201t0000z \
                 and 20261229t1000z; the pool data, 246\u{a0}GB; a pool's member of 246\u{a0}GB, its \
                 pool's creation cut short; a pool's member of 246\u{a0}GB, holding ext4; a \
                 pool's member of 246\u{a0}GB, holding what atomos does not read)",
            ),
        ] {
            assert_eq!(holds.to_string(), said);
        }
    }

    #[test]
    fn the_versions_an_installation_holds_are_read_from_the_ukis_its_project_signed() {
        // Requirement: roadmap M8.51, a version is what a UKI's signed
        // `.osrel` says, never a file's name; the independent review of
        // realuse-r4-1, finding 1, this project's installation told by a UKI
        // the running image's project signed. Technique: partition of the
        // UKIs a directory holds -- the project's, named as the build names
        // them in any case and under a name that says another version;
        // another project's; unsigned; no UKI at all; one of the project's
        // not named as a UKI -- read from a disk laid out as a file, with
        // the project's certificates and with none; boundary of how many
        // are read. Oracle: the versions the signed UKIs were made saying.
        let esp = |ukis: Vec<(String, Vec<u8>)>| {
            let mut files = vec![
                ("EFI/ATOMOS/MACHINE.ID".to_owned(), ID.to_vec()),
                (
                    "EFI/ATOMOS/SETTINGS.YML".to_owned(),
                    b"hostname: box\n".to_vec(),
                ),
            ];
            files.extend(ukis);
            Laid::Table {
                esp: Some(files),
                beside: Kind::PoolMember,
                disk: disk_of("box"),
            }
        };
        let in_linux = |name: &str, uki: Vec<u8>| {
            (
                format!("{}/{name}", atomos_boot_disk::esp::BOOT_IMAGES),
                uki,
            )
        };
        let laid = esp(vec![
            in_linux("atomos_20261229t1000z+2-1.efi", uki_of(VERSION, &PROJECT)),
            in_linux(
                "ATOMOS_20991231T0000Z.EFI",
                uki_of("20261101t0000z", &PROJECT),
            ),
            in_linux(
                "atomos_20270101t0000z.efi",
                uki_of("20270101t0000z", &ANOTHER),
            ),
            in_linux(
                "atomos_20270102t0000z.efi",
                atomos_testkit::uki::of_version("20270102t0000z", "unsigned"),
            ),
            in_linux("atomos_not-a-uki.efi", b"MZ".to_vec()),
            in_linux("another.efi", uki_of("20270103t0000z", &PROJECT)),
        ]);
        let versions_of = |holds: &Holds| match holds {
            Holds::Atomos { versions, .. } => Some(versions.clone()),
            _ => None,
        };
        assert_eq!(
            versions_of(&held(Size::Bytes512, &laid)),
            Some(vec!["20261101t0000z".to_owned(), VERSION.to_owned()])
        );
        // With no certificates to vouch, no version is read.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &laid);
        let file = std::fs::File::open(&path).expect("opened");
        let unvouched = read(&file, Size::Bytes512, DISK, None).expect("read");
        assert_eq!(versions_of(&unvouched), Some(Vec::new()));
        assert!(!unvouched.of_this("box", SERIAL), "{unvouched:?}");
        // Past the most read, a UKI of the project's says nothing.
        let mut many: Vec<(String, Vec<u8>)> = (0..super::UKIS_READ)
            .map(|index| in_linux(&format!("atomos_{index}.efi"), b"MZ".to_vec()))
            .collect();
        many.push(in_linux("atomos_last.efi", uki_of(VERSION, &PROJECT)));
        assert_eq!(
            versions_of(&held(Size::Bytes512, &esp(many))),
            Some(Vec::new())
        );
        assert!(super::uki_named("ATOMOS_X.EFI"));
        assert!(!super::uki_named("atomos_x.conf"));
        assert!(!super::uki_named("linux.efi"));
    }

    /// What a disk of [`DISK`] noughts without a table holds with `parts`
    /// written: each bytes at a place.
    fn bare(parts: &[(u64, &[u8])]) -> Holds {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("a disk");
        file.set_len(DISK).expect("sparse");
        for (at, bytes) in parts {
            file.write_all_at(bytes, *at).expect("written");
        }
        read(&file, Size::Bytes512, DISK, None).expect("read")
    }

    #[test]
    fn a_disk_without_a_table_is_blank_only_where_nothing_is_found_on_it() {
        // Requirement: the coordinator's ruling of 2026-12-29 23:3x on
        // realuse-r4-1 -- blank is a positive finding: no table, no format's
        // signature where it keeps one, the first and last mebibyte noughts;
        // a whole-disk file system, encrypted volume, RAID member at either
        // end, LVM volume or swap area is said by its format, and anything
        // else at the front or the end is something unknown -- never blank.
        // Technique: partition -- one disk per format, its magic where
        // libblkid finds it; a byte at the front, at the end, and in the
        // middle alone (boundary: a mebibyte from either end). Oracle:
        // util-linux's libblkid places (atomos-pools-model's table cites
        // them), written here by hand, not read from that table. A
        // recogniser taken away leaves its disk unknown, which this names
        // apart.
        let md_1_0 = (DISK - (8 << 10)) & !0xFFF;
        for (parts, format) in [
            (
                vec![(1080, &[0x53, 0xef][..])],
                "an ext2, ext3 or ext4 file system",
            ),
            (vec![(0, &b"XFSB"[..])], "an XFS file system"),
            (vec![(0, &b"LUKS\xba\xbe"[..])], "a LUKS volume"),
            (
                vec![(4096, &[0xfc, 0x4e, 0x2b, 0xa9][..])],
                "a Linux RAID member (md 1.2)",
            ),
            (
                vec![(md_1_0, &[0xfc, 0x4e, 0x2b, 0xa9][..])],
                "a Linux RAID member (md 1.0)",
            ),
            (
                vec![(512, &b"LABELONE"[..]), (536, &b"LVM2 001"[..])],
                "an LVM2 physical volume",
            ),
            (
                vec![(4086, &b"SWAPSPACE2"[..])],
                "a Linux swap area (4 KiB pages)",
            ),
        ] {
            assert_eq!(bare(&parts), Holds::Unpartitioned(Some(format)), "{format}");
        }
        assert_eq!(bare(&[]), Holds::Nothing);
        for at in [0, (1 << 20) - 1, DISK - (1 << 20), DISK - 1] {
            assert_eq!(bare(&[(at, &[1][..])]), Holds::Unpartitioned(None), "{at}");
        }
        // Past both mebibytes, alone: blank by the finding's own bounds.
        for at in [1 << 20, DISK - (1 << 20) - 1] {
            assert_eq!(bare(&[(at, &[1][..])]), Holds::Nothing, "{at}");
        }
        assert_eq!(
            Holds::Unpartitioned(Some("a LUKS volume")).to_string(),
            "holds no partition table but a LUKS volume"
        );
        assert_eq!(
            Holds::Unpartitioned(None).to_string(),
            "holds no partition table but data atomos does not recognise at its front or its end"
        );
        assert!(!Holds::Unpartitioned(None).of_this("box", SERIAL));
    }

    #[test]
    fn a_disk_read_as_a_stream_is_read_within_it_alone() {
        // Requirement: the signatures' reader reads the disk where it asks,
        // and never past its end. Technique: example of each seek. Oracle:
        // std::io::Seek's contract.
        use std::io::{Read as _, Seek as _, SeekFrom};
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        std::fs::write(&path, b"0123456789").expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        let mut reading = super::Reading {
            medium: &file,
            at: 0,
            bytes: 10,
        };
        assert_eq!(reading.seek(SeekFrom::End(-3)).expect("seek"), 7);
        let mut four = [0; 4];
        assert_eq!(reading.read(&mut four).expect("read"), 3);
        assert_eq!(&four[..3], b"789");
        assert_eq!(reading.read(&mut four).expect("read"), 0);
        assert_eq!(reading.seek(SeekFrom::Current(-5)).expect("seek"), 5);
        assert_eq!(reading.seek(SeekFrom::Start(2)).expect("seek"), 2);
        assert!(reading.seek(SeekFrom::Current(-3)).is_err());
    }

    #[test]
    fn a_label_read_is_as_long_as_zfs_writes_one() {
        // Requirement: the reader reads whole labels. Technique: example.
        // Oracle: atomos-pools-model's length of a label.
        assert_eq!(u64::try_from(super::LABEL), Ok(atomos_pools_model::LABEL));
    }

    #[test]
    fn a_pool_s_member_is_read_by_zfs_s_labels_at_their_four_places() {
        // Requirement: realuse-r4-1, what a pool's member holds read by the
        // one reader of ZFS's labels, at the places ZFS keeps them, never
        // taken from its partition's name. Technique: partition -- noughts
        // there; a label's place written over at each of the four; a
        // member too small for four labels. Oracle: atomos-pools-model's
        // own reader of what is at those places, and its places.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &installed(b"hostname: box\n"));
        let places = atomos_pools_model::label_places(1 << 20).expect("room for four");
        for place in places {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect("opened");
            file.write_all_at(b"not a label", BESIDE + place)
                .expect("written");
            let held = read(&file, Size::Bytes512, DISK, None).expect("read");
            let mut label = vec![0; 256 << 10];
            label[..11].copy_from_slice(b"not a label");
            let blank = vec![0; 256 << 10];
            let expected: Vec<(u64, &[u8])> = places
                .iter()
                .map(|at| (*at, if *at == place { &label[..] } else { &blank[..] }))
                .collect();
            let member = Member {
                bytes: 1 << 20,
                content: atomos_pools_model::content(&expected),
            };
            assert_ne!(member.content, Content::Empty);
            assert!(
                matches!(&held, Holds::Atomos { members, .. } if *members == [member.clone()]),
                "{held:?}"
            );
            file.write_all_at(&[0; 11], BESIDE + place)
                .expect("written");
        }
        // Too small for four labels: no pool ZFS could make.
        let file = std::fs::File::open(&path).expect("opened");
        assert_eq!(
            super::labelled(&file, BESIDE, 1 << 19).expect("read"),
            Content::Other(None)
        );
    }

    /// Any machine's name a test's settings write: one of few, so that the
    /// machine chosen and the one a disk holds meet often.
    fn any_machine() -> impl Strategy<Value = String> {
        proptest::sample::select(vec!["box", "gw", "desk01"]).prop_map(str::to_owned)
    }

    /// Any disk a test lays out, beside what it holds by construction and
    /// the machine whose installation it is, where it is one, with the
    /// machine its settings name where they name one: that machine,
    /// another, none, or none that read.
    fn any_laid() -> impl Strategy<Value = (Laid, Holds, Option<(String, Option<String>)>)> {
        let named = (any_machine(), any_machine()).prop_map(|(owner, named)| {
            (
                installed_for(&owner, format!("hostname: {named}\n").as_bytes()),
                atomos_of(disk_of(&owner), Some(&named)),
                Some((owner, Some(named))),
            )
        });
        let unnamed = (
            any_machine(),
            proptest::sample::select(vec![
                &b"pools:\n  - pool: data\n    disks: [S1]\n"[..],
                &b"hostname: [\n"[..],
                &b"\xff"[..],
            ]),
        )
            .prop_map(|(owner, settings)| {
                (
                    installed_for(&owner, settings),
                    atomos_of(disk_of(&owner), None),
                    Some((owner, None)),
                )
            });
        prop_oneof![
            Just((Laid::Blank, Holds::Nothing, None)),
            Just((Laid::Dos, Holds::Partitions, None)),
            Just((
                Laid::Table {
                    esp: Some(vec![("EFI/BOOT/BOOTX64.EFI".to_owned(), b"MZ".to_vec())]),
                    beside: Kind::LinuxData,
                    disk: another_tool_s(),
                },
                Holds::Partitions,
                None
            )),
            named,
            unnamed,
        ]
    }

    proptest! {
        // Each case lays out a disk with a FAT volume of 272 MiB in a
        // sparse file: a few dozen cover the kinds of disk and the three
        // machines many times over (§5d rule 34).
        #![proptest_config(atomos_testkit::properties::with_cases(48))]

        /// Roadmap M8.50 and realuse-r4-1: for any pair of a machine
        /// chosen and a disk's contents, a whole installation of this
        /// project's holds the chosen machine's exactly where its table was
        /// written for that machine and its settings name that machine or
        /// none; another machine's never, a blank disk and another
        /// system's never.
        #[test]
        fn a_disk_is_this_machine_s_exactly_where_its_table_was_written_for_it(
            chosen in any_machine(),
            (laid, expected, owner) in any_laid(),
        ) {
            let holds = held(Size::Bytes512, &laid);
            prop_assert_eq!(&holds, &expected);
            prop_assert_eq!(
                holds.of_this(&chosen, SERIAL),
                owner.is_some_and(|(owner, named)| {
                    owner == chosen && named.is_none_or(|named| named == chosen)
                })
            );
        }
    }

    #[test]
    fn whose_installation_a_disk_holds_is_told_by_its_table_never_by_its_settings() {
        // Requirement: roadmap M8.50 (setupconsent review, finding 1) and
        // realuse-r4-1 -- a disk of another class device, whose settings
        // name no machine, or whose settings are damaged, is told by its
        // table's GUID; so is the machine's own, whatever its settings say.
        // Technique: example. Oracle: the GUID atomos draws for the machine
        // and the serial.
        let unnamed = installed_for("desk01", b"pools: []\n");
        let holds = held(Size::Bytes512, &unnamed);
        assert!(!holds.of_this("box", SERIAL), "{holds:?}");
        assert!(holds.of_this("desk01", SERIAL), "{holds:?}");
        // The same machine on another serial is another disk's table.
        assert!(!holds.of_this("desk01", "S2"), "{holds:?}");
        // Its settings naming `box` do not make it `box`'s.
        let lying = held(Size::Bytes512, &installed_for("other", b"hostname: box\n"));
        assert!(!lying.of_this("box", SERIAL), "{lying:?}");
        // Nor does `box`'s table make settings naming another `box`'s.
        let renamed = held(Size::Bytes512, &installed_for("box", b"hostname: other\n"));
        assert!(!renamed.of_this("box", SERIAL), "{renamed:?}");
        assert!(!Holds::Nothing.of_this("box", SERIAL));
        assert!(!Holds::Partitions.of_this("box", SERIAL));
    }

    #[test]
    fn this_machine_s_installation_is_every_part_of_it_read_never_its_table_alone() {
        // Requirement: the independent review of realuse-r4-1, finding 1 --
        // the machine installed is told only where its table, its ESP's
        // record, a UKI the running image's project signed and a pool's
        // member as atomos leaves it are all read; a table alone, another
        // project's UKIs, a member of another format are anything else a
        // disk holds, asked for by its serial. Technique: exhaustive over
        // each part present or taken away, on the machine's own table.
        // Oracle: every part present, and only then.
        let pool = Content::Pool(atomos_pools_model::configuration::Identity {
            name: "data".to_owned(),
            guid: 7,
            hostid: None,
        });
        for record in [true, false] {
            for named in [None, Some("box"), Some("other")] {
                for versions in [Vec::new(), vec![VERSION.to_owned()]] {
                    for contents in [
                        Vec::new(),
                        vec![pool.clone()],
                        vec![Content::Empty],
                        vec![Content::Unfinished],
                        vec![Content::Other(Some("ext4"))],
                        vec![Content::Other(None), Content::Empty],
                    ] {
                        let whole = record
                            && named != Some("other")
                            && !versions.is_empty()
                            && contents
                                .iter()
                                .any(|content| !matches!(content, Content::Other(_)));
                        let holds = Holds::Atomos {
                            disk: disk_of("box"),
                            record,
                            machine: named.map(str::to_owned),
                            versions: versions.clone(),
                            members: contents
                                .iter()
                                .map(|content| Member {
                                    bytes: 1 << 20,
                                    content: content.clone(),
                                })
                                .collect(),
                        };
                        assert_eq!(holds.of_this("box", SERIAL), whole, "{holds:?}");
                        assert!(!holds.of_this("box", "S2"), "{holds:?}");
                    }
                }
            }
        }
        // The disk the review names: a table cut short, its ESP holding no
        // record and no pool beside it, is no installation to update.
        let cut_short = held(
            Size::Bytes512,
            &Laid::Table {
                esp: Some(vec![(
                    "EFI/ATOMOS/atomos_x.efi".to_owned(),
                    uki_of(VERSION, &PROJECT),
                )]),
                beside: Kind::LinuxData,
                disk: disk_of("box"),
            },
        );
        assert_eq!(cut_short, Holds::Partitions);
        // Another project's installation of a machine of the same name.
        let another_project_s = held(
            Size::Bytes512,
            &Laid::Table {
                esp: Some(vec![
                    ("EFI/ATOMOS/MACHINE.ID".to_owned(), ID.to_vec()),
                    (
                        "EFI/ATOMOS/SETTINGS.YML".to_owned(),
                        b"hostname: box\n".to_vec(),
                    ),
                    (
                        format!("EFI/ATOMOS/atomos_{VERSION}.efi"),
                        uki_of(VERSION, &ANOTHER),
                    ),
                ]),
                beside: Kind::PoolMember,
                disk: disk_of("box"),
            },
        );
        assert!(
            !another_project_s.of_this("box", SERIAL),
            "{another_project_s:?}"
        );
        assert_eq!(
            another_project_s.to_string(),
            "holds the atomos installation of box (no version this project signed; a pool's \
             member of 1.0\u{a0}MB, no pool made on it)"
        );
    }
}
