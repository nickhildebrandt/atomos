// SPDX-License-Identifier: Apache-2.0

//! A boot disk: the partition table, the ESP, two slots for the system and
//! the pools -- one layout for every disk atomos writes ([decision 0027],
//! [decision 0061], Q-403).
//!
//! | Partition | Type | Size |
//! | --- | --- | --- |
//! | ESP | EFI System, FAT32 | [`ESP`]: systemd-boot, the UKIs of both slots and the ESP's atomos files |
//! | System A | Root (x86-64) | [`SYSTEM`]: the system image, read-only, compressed, `atomos-a` |
//! | Verity A | Root verity (x86-64) | [`VERITY`]: its hash tree and parity, `atomos-a-verity` |
//! | System B | Root (x86-64) | [`SYSTEM`], `atomos-b`, empty until an update writes it |
//! | Verity B | Root verity (x86-64) | [`VERITY`], `atomos-b-verity` likewise |
//! | A pool's member | [`Kind::PoolMember`], named [`member`]'s | What the configuration says for a virtual machine; the rest of the disk for an installed one |
//!
//! A pool's members come last, in the order the configuration declares the
//! pools, each empty and marked as a member of its pool -- the GPT type
//! [`Kind::PoolMember`] and the name [`member`] gives it -- which the machine
//! creates the pool on at its first start (Q-370): a pool is never written by
//! a build. Firmware reads the table, finds the ESP, and starts
//! `/EFI/BOOT/BOOTX64.EFI`: systemd-boot, which starts the newest version's
//! system entry ([`crate::entries`]) -- the version's UKI under
//! `/EFI/atomos/` ([`boot_image`]) -- and counts the boots of one an update
//! wrote in its entry's name (decision 0061, roadmap M8.32).
//!
//! **A version is its build's moment** (Q-325), UTC to the minute, written
//! `20261209t0130z`: the name of its UKI carries it, never the bytes of the
//! system or the UKI, which stay the same for the same inputs (§13).
//!
//! The types are the Discoverable Partitions Specification's. Each slot's
//! partitions are named for where they lie ([`SLOT_NAMES`]) and identified
//! by a GUID derived from the disk's own and that name
//! ([`slot_partitions`]), once: no update writes the table (decision 0067).
//! The root hash on the signed UKI's command line names no partition; the
//! slot holding its system is the one whose verity partition's top block
//! the root hash is the digest of ([`crate::verity::Verity::tops`]), on any
//! disk.
//!
//! **The sizes are fixed** -- a requirement of the system, never a parameter
//! -- so that every disk of every machine has room for the largest system
//! atomos can build, and an update never finds a slot too small. A system
//! image larger than its slot is refused when it is made, naming both sizes.
//! [`BOOT_DISK`] follows from them: the least a disk of atomos's is.
//!
//! Every partition starts on a mebibyte, which is what every tool that
//! partitions a disk does and what keeps a partition aligned to whatever the
//! storage underneath considers a block.
//!
//! **A disk is laid out in its own logical sectors** ([`sector::Size`],
//! [decision 0133]): the table counts in them and the ESP's FAT is made of
//! them, 512 bytes or 4096, by this one path. The sizes here are bytes and
//! the same on either -- a mebibyte is 2048 sectors of the one and 256 of the
//! other -- so a disk of either holds the same partitions at the same bytes,
//! and what a build writes into a slot holds on both.
//!
//! **A disk that holds another system** is never laid out whole: [`beside`]
//! places the slots in its free space, or in room an installer takes from the
//! end of a partition of atomos's own, and keeps the ESP it finds. A foreign
//! partition is never moved, shrunk or written.
//!
//! [decision 0027]: ../../../docs/decisions/0027-every-disk-from-one-layout.md
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md
//! [decision 0133]: ../../../docs/decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md

use std::borrow::Cow;
use std::io::Write;

use atomos_fat::write::{self as fat, File};

use crate::entries::{self, Version};
use crate::gpt::{self, Guid, Kind, Partition, Table};
use crate::qcow2::{self, Packed};
use crate::sector;
use crate::sparse::{Disk, Extent};
use crate::verity::Verity;

/// Where everything is aligned: one mebibyte.
pub(crate) const ALIGNMENT: u64 = 1 << 20;

/// A mebibyte in sectors of `sector`'s size: where everything is aligned.
pub(crate) fn aligned(sector: sector::Size) -> u64 {
    ALIGNMENT / sector.bytes()
}

/// The EFI System Partition: one gibibyte, on every disk (Q-403). Two UKIs
/// of a kernel, a small initramfs and a command line -- about a hundred
/// megabytes each -- and the ESP's atomos files, the machine's ID and its
/// settings, many times over; FAT32's tables take four megabytes of it.
pub const ESP: u64 = 1 << 30;

/// A slot for the system image: eight gibibytes (decision 0061). The largest
/// system atomos can plausibly build -- a GNOME desktop, an office suite,
/// every firmware, developer tools -- packs to
/// about five at 128 KiB blocks ([measurement 0092]: 5.0 GiB, 6.5 on the
/// most pessimistic ratio, 6.8 with every recommend), and the 64 KiB blocks
/// of [`crate::squashfs::BLOCK_SIZE`] make an image 1.9 to 3.6 % larger
/// ([measurement 0196]): 5.2, 6.7 and 7.0 GiB at most; the rest is the
/// margin for the images of Debian releases to come, which are not smaller.
///
/// [measurement 0092]: ../../../docs/measurements/0092-erofs-or-squashfs.md
/// [measurement 0196]: ../../../docs/measurements/0196-the-system-read-from-its-slot.md
pub const SYSTEM: u64 = 8 << 30;

/// A slot's verity partition: room for the hash tree of a full [`SYSTEM`]
/// slot -- 64.5 MiB -- and its parity at two roots -- 65.3 MiB -- twice
/// over, so that more roots stay possible without a new layout.
pub const VERITY: u64 = 256 << 20;

/// The least a boot disk of atomos's is, without a pool: the table and its
/// backup, the ESP and both slots, each on a mebibyte -- the same in sectors
/// of either size.
pub const BOOT_DISK: u64 = ALIGNMENT + ESP + 2 * (SYSTEM + VERITY) + ALIGNMENT;

/// The names of the slots' partitions in the table, in the order they lie
/// on the disk: slot A's system and verity partition, then slot B's. Set
/// once, when the disk is laid out or atomos installed beside another
/// system, and never changed: a slot is known by where it lies, and the
/// system it holds by its verity partition's top block, which the root
/// hash is the digest of (decision 0067).
pub const SLOT_NAMES: [&str; 4] = ["atomos-a", "atomos-a-verity", "atomos-b", "atomos-b-verity"];

/// What every name of a version's UKI begins with.
const NAMED: &str = "atomos_";

/// What `version` is called where it is named: `atomos_20261209t0130z`,
/// the stem of its UKI's name on the ESP.
#[must_use]
pub fn version_name(version: &str) -> String {
    format!("{NAMED}{version}")
}

/// Where on the ESP the UKI of `version` lies:
/// `EFI/ATOMOS/atomos_20261209t0130z.efi`, which the version's two entries
/// start ([`crate::entries`]) -- never under `EFI/Linux/`, where
/// systemd-boot would list an entry of its own for it. Its name never
/// changes: a version's tries are counted in its system entry's name.
#[must_use]
pub fn boot_image(version: &str) -> String {
    format!("{BOOT_IMAGES}/{NAMED}{version}.efi")
}

/// Where the UKIs of the versions lie on the ESP: atomos's own directory,
/// spelled as every other file of atomos's there is ([`MEMBERS_FILE`],
/// [`BESIDE_LOADER`]) -- FAT holds one directory of a name in any case.
pub const BOOT_IMAGES: &str = "EFI/ATOMOS";

/// The version `name` names: what follows [`version_name`]'s beginning,
/// a version as a build writes one ([`atomos_init::esp::is_version`]).
/// Nothing for a name of anybody else's.
#[must_use]
pub fn version_of(name: &str) -> Option<&str> {
    name.strip_prefix(NAMED)
        .filter(|version| atomos_init::esp::is_version(version))
}

/// A disk too small to be a boot disk with a pool on it (Q-070): what it
/// holds, and what it would have to -- each in bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "it holds {} MiB, and a boot disk holds its partition table, an ESP of {} MiB, two slots \
     of {} MiB for the system with {} MiB of verity each, and at least {} MiB for the pool: \
     {} MiB in all",
    .holds / (1 << 20),
    ESP / (1 << 20),
    SYSTEM / (1 << 20),
    VERITY / (1 << 20),
    .pool.div_ceil(1 << 20),
    .needs.div_ceil(1 << 20)
)]
pub struct TooSmall {
    /// What it holds.
    pub holds: u64,
    /// The least the pool's partition on it is.
    pub pool: u64,
    /// All it would have to hold, each part where it is placed.
    pub needs: u64,
}

/// Whether a disk of `bytes`, of `sector`-byte sectors, holds what every
/// boot disk with a pool does (Q-070, decision 0003): its partition table,
/// the ESP, both slots, and a partition of at least `pool` bytes -- laid out
/// as [`place`] lays a disk out. Refused before anything is written to it, by
/// whoever has the disk in front of it; a pure function of the sizes, so that
/// a disk is not needed to know.
///
/// # Errors
///
/// [`TooSmall`], where it is.
pub fn fits(bytes: u64, pool: u64, sector: sector::Size) -> Result<(), TooSmall> {
    let partition = Data {
        name: String::new(),
        bytes: pool,
        guid: Guid::from_bytes([0; 16]),
    };
    let needs = place(&[partition], sector).bytes();
    if bytes >= needs {
        Ok(())
    } else {
        Err(TooSmall {
            holds: bytes,
            pool,
            needs,
        })
    }
}

/// Where the firmware looks for the program it starts: systemd-boot, on a
/// disk whose system is in a slot; the UKI itself, on one a test lays out
/// around a UKI with no system of its own to read -- the prober's.
pub const BOOT_FILE: &str = "EFI/BOOT/BOOTX64.EFI";

/// Where systemd-boot is on an ESP atomos shares with another system
/// (decision 0061): under a directory of atomos's own, which a boot entry
/// names, in the eight-and-three name the firmware finds in whichever case.
pub const BESIDE_LOADER: &str = "EFI/ATOMOS/ATOMOS.EFI";

/// Whether atomos owns the fallback path, [`BOOT_FILE`], of an ESP it shares
/// with another system (decision 0061), which holds `fallback` there and
/// `loader` at [`BESIDE_LOADER`]: a UKI of atomos's -- one that carries
/// what its configuration claims, a section no other boot image has -- or
/// the systemd-boot an earlier installation put both there and under
/// atomos's own directory. A path that holds nothing is nobody's, and
/// atomos does not take it. Where atomos does not own it, the firmware
/// starts atomos only by a boot entry that names its loader
/// ([`crate::load_option`]) -- what `atomos install --beside` writes into
/// the firmware, and what `atomos test` gives the firmware it starts such a
/// disk in.
#[must_use]
pub fn owns_the_fallback(fallback: Option<&[u8]>, loader: Option<&[u8]>) -> bool {
    fallback.is_some_and(|found| {
        crate::uki::carried(found, crate::uki::Section::Claims).is_ok() || loader == Some(found)
    })
}

/// Where on the ESP the machine finds the partitions it may create its
/// pools on (Q-370): `EFI/ATOMOS/members.id`, in the eight-and-three name
/// atomos's FAT writer writes, beside the machine's ID.
pub const MEMBERS_FILE: &str = "EFI/ATOMOS/MEMBERS.ID";

/// The installation's mark that the machine's SSH host key is to be made:
/// on the ESP of every disk atomos lays out with a system in its slot -- an
/// installation, never a medium, whose atomos Setup makes no key -- in the
/// eight-and-three name atomos's FAT writer writes, where the running
/// machine reads `atomos_init_interface::sealed_key::HOST_KEY`'s mark in whichever
/// case. The first start that finds it and no sealed key makes and seals a
/// key, and takes it away once the key is put; a start that finds neither
/// makes none, as a key made then would be another identity than the one
/// the machine had (roadmap M4.276). A disk laid out anew -- installing
/// anew -- is a new installation, and carries it again.
pub const HOST_KEY_TO_MAKE: &str = "EFI/ATOMOS/SSH/HOST.NEW";

/// What [`HOST_KEY_TO_MAKE`] holds: words for whoever looks, as only that it
/// is there is read.
pub const HOST_KEY_TO_MAKE_SAYS: &[u8] =
    b"atomos: the first start of this installation makes and seals its SSH host key\n";

/// The installation's mark that atomos's NV indices are to be laid in the
/// machine's TPM at its first start (decision 0094 as amended 2026-12-31;
/// the coordinator's answer (d) to 03-ledgergeneration): on the ESP of every
/// disk atomos lays out with a system in its slot, as [`HOST_KEY_TO_MAKE`]
/// is, in the eight-and-three name atomos's FAT writer writes. `atomos
/// install` writes the disk on the administrator's machine, which reaches
/// no TPM of the installed one; atomos Setup runs on the machine, but in
/// the medium's start, whose PCR 7 the record of the last version marked
/// good need not be written under (decision 0094: Setup's own branch of its
/// policy comes with the owner's authorization). So the installed system's
/// own first start lays them, by the one lay
/// (`atomos_tpm::nv::first_start`), before anything that is not atomos's
/// runs, and takes the mark away. The ESP is not signed: a mark
/// put back lays nothing over an index the TPM holds, and nothing a store
/// that holds a record is held to.
pub const INDICES_TO_LAY: &str = "EFI/ATOMOS/NV.NEW";

/// What [`INDICES_TO_LAY`] holds: words for whoever looks, as only that it
/// is there is read.
pub const INDICES_TO_LAY_SAYS: &[u8] =
    b"atomos: the first start of this installation lays atomos's NV indices in its TPM\n";

/// The installation's marks on the ESP, each with what it holds: every one
/// laid where atomos installs a system, and each taken away by the first
/// start that does what it marks ([`HOST_KEY_TO_MAKE`], [`INDICES_TO_LAY`]).
pub const MARKS: [(&str, &[u8]); 2] = [
    (HOST_KEY_TO_MAKE, HOST_KEY_TO_MAKE_SAYS),
    (INDICES_TO_LAY, INDICES_TO_LAY_SAYS),
];

/// What carries a member's disk, as whoever marks it sees it (Q-370): the
/// machine takes a listed member only where what carries it now is what the
/// list says, so a copy of a member's GUID on a stick is no member of a pool
/// listed on a disk fixed in the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Fixed in the machine: ATA, NVM Express, SCSI, `virtio` -- on no bus anybody
    /// can put a disk on or take it off.
    Internal,
    /// One anybody can put in or take out: on USB, an MMC or SD card,
    /// Thunderbolt, IEEE 1394, behind a port the firmware calls external,
    /// or removable.
    External,
}

impl Transport {
    /// The word the list says it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::External => "external",
        }
    }
}

/// The list of `members` -- each a partition's name, [`member`]'s, its
/// identifier, and what carries its disk -- as the machine reads it from
/// [`MEMBERS_FILE`]: a line each, `<pool>:<n> <partition GUID> <transport>`,
/// the GUID written as the kernel says it. Whoever marks a member lists it
/// -- the `vm` target as it writes its disk, `atomos install` every disk's,
/// `atomos test` the disks it stands in -- and the machine creates a pool on
/// listed partitions alone, never on one merely marked: a mark is what
/// anybody can write on a disk they put in.
#[must_use]
pub fn members_list(members: &[(&str, Guid, Transport)]) -> String {
    let mut out = String::new();
    for (name, guid, transport) in members {
        out.push_str(name);
        out.push(' ');
        out.push_str(&guid.written());
        out.push(' ');
        out.push_str(transport.word());
        out.push('\n');
    }
    out
}

/// The name of the partition that is the `number`th member of the pool
/// `pool`, counted from one: the pool's name, a colon, the number. With
/// [`Kind::PoolMember`], what marks a partition as one the machine creates
/// the pool on (Q-370).
#[must_use]
pub fn member(pool: &str, number: u32) -> String {
    format!("{pool}:{number}")
}

/// A disk that is one member of a pool and nothing else (Q-370): its table,
/// identified by `guid`, holding one partition from the first mebibyte to
/// the end of the disk's `sectors` of `sector`'s size, identified by
/// `partition`, of the type
/// [`Kind::PoolMember`] and named the `number`th member of `pool` --
/// [`member`] -- and empty, which the machine creates the pool on. What a
/// disk of a pool beside the one that boots is: the installer's, and the
/// one `atomos test` stands in for an installation's.
///
/// # Errors
///
/// What the table writer refuses: a disk too small to hold the table and a
/// partition, or a name too long for an entry.
pub fn member_disk(
    (guid, partition): (Guid, Guid),
    (pool, number): (&str, u32),
    (sectors, sector): (u64, sector::Size),
) -> Result<gpt::Written, gpt::Error> {
    let last = sectors.saturating_sub(gpt::Written::reserved_at_the_end(sector) + 1);
    gpt::write(&Table {
        guid,
        sector,
        sectors,
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: partition,
            first: aligned(sector),
            sectors: (last + 1).saturating_sub(aligned(sector)),
            name: member(pool, number),
        }],
    })
}

/// One data partition: a member of a pool, empty -- the machine creates the
/// pool on it at its first start (Q-370).
#[derive(Debug, Clone)]
pub struct Data {
    /// Its name in the partition table: [`member`]'s.
    pub name: String,
    /// How large it is, in bytes.
    pub bytes: u64,
    /// Its identifier, derived by the caller.
    pub guid: Guid,
}

/// The system a disk carries in its first slot: the image, its verity
/// partition, what the one holds the other to, the version they are, and
/// the boot loader that starts the version's UKI.
#[derive(Debug, Clone, Copy)]
pub struct System<'a> {
    /// The system image, a whole number of verity blocks.
    pub image: &'a [u8],
    /// Its verity partition: superblock, tree and parity.
    pub verity: &'a [u8],
    /// What the verity partition holds the image to: its root hash, which
    /// the UKI's command line names and `atomos-init` finds the slot by.
    pub held: Verity,
    /// The version, the moment of its build's inputs (Q-325, amended
    /// 2026-12-23): `20261209t0130z`, as its UKI's `.osrel` says it.
    pub version: &'a str,
    /// systemd-boot, signed as the UKI is, which the firmware starts at
    /// [`BOOT_FILE`] and which counts the boots of an updated version.
    pub loader: &'a [u8],
}

/// The system for a disk's first slot, owned: what [`System`] borrows, held
/// once for whoever holds one -- the build that made it, atomos Setup that
/// read it back from the system the machine started, the command line tool
/// that read what a build wrote beside its UKI. Owned and borrowed, as
/// std's `OwnedFd` and `BorrowedFd` are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedSystem {
    /// The system image, a whole number of verity blocks.
    pub image: Vec<u8>,
    /// Its verity partition, and what it holds the image to.
    pub verity: crate::verity::Written,
    /// The version, the moment of its build's inputs (Q-325, amended
    /// 2026-12-23), as its `os-release` and its UKI's `.osrel` say it.
    pub version: String,
    /// systemd-boot, signed as the UKI is.
    pub loader: Vec<u8>,
}

impl OwnedSystem {
    /// The system as a disk's slot A carries it.
    #[must_use]
    pub fn in_its_slot(&self) -> System<'_> {
        System {
            image: &self.image,
            verity: &self.verity.partition,
            held: self.verity.verity,
            version: &self.version,
            loader: &self.loader,
        }
    }
}

/// What goes on the disk.
#[derive(Debug, Clone)]
pub struct Layout<'a> {
    /// The size of the disk's logical sector, which the table counts in and
    /// the ESP's FAT is made of: the one the kernel says of the disk it is
    /// written onto, and 512 for a hypervisor's virtual disk.
    pub sector: sector::Size,
    /// The disk's identifier, derived by the caller.
    pub guid: Guid,
    /// The ESP's identifier.
    pub esp: Guid,
    /// The UKI: at [`boot_image`] beside the boot loader, and started by
    /// the version's two entries ([`crate::entries`]), where the disk
    /// carries a system in its slot; at [`BOOT_FILE`] itself where it does
    /// not.
    pub uki: &'a [u8],
    /// What else is on the ESP: on an installed machine's disk, the copy of
    /// its settings, its machine ID and the list of its pools' members, which
    /// the installer writes to every disk's ESP (Q-130, Q-370); on a virtual
    /// machine's the list alone, whose ID is written there at its first boot.
    pub beside: &'a [File<'a>],
    /// The system in slot A, as a build wrote it; nothing for a disk whose
    /// UKI is at the fallback path, which no build writes and a test lays
    /// out only to read one so. Slot B is empty either way until an update
    /// writes it.
    pub system: Option<System<'a>>,
    /// The data partitions, in the order they go on the disk.
    pub data: Vec<Data>,
    /// The whole disk, in its sectors, where it is larger than what is laid out
    /// on it -- a real one, or a virtual machine's made as large as a disk
    /// of atomos's is held to be: the backup table goes at its last sector,
    /// as firmware looks for it there. Nothing where the disk is as large as
    /// its layout.
    pub whole: Option<u64>,
}

/// Why a disk could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The disk is smaller than what is laid out on it.
    #[error("the disk is {whole} sectors, and what is laid out on it {laid}")]
    Smaller {
        /// The disk's sectors.
        whole: u64,
        /// The layout's.
        laid: u64,
    },

    /// A system image or its verity partition larger than its slot.
    #[error(
        "the {what} is {} MiB ({bytes} bytes), and its slot holds {} MiB ({room} bytes): the \
         slots are the same on every disk (decision 0061), so a system this large is one no \
         machine of atomos's can carry -- make it smaller: fewer packages, the large data on a \
         pool",
        .bytes.div_ceil(1 << 20),
        .room / (1 << 20)
    )]
    Oversized {
        /// What is too large: the system image, or its verity partition.
        what: &'static str,
        /// How large it is.
        bytes: u64,
        /// What its slot holds.
        room: u64,
    },

    /// An installer medium of no machine ([`crate::installer`]).
    #[error("an installer medium carries at least one machine, and this none")]
    Unmachined,

    /// The ESP could not be written: a name that does not fit FAT, or a UKI
    /// it cannot hold.
    #[error("the EFI System Partition")]
    Esp(#[from] fat::Error),
    /// A version that names no entry.
    #[error(transparent)]
    Unversioned(#[from] crate::entries::Unversioned),
    /// The partition table refused the layout.
    #[error("the partition table")]
    Table(#[from] gpt::Error),
    /// The disk image could not be written.
    #[error("the disk image")]
    Image(#[from] qcow2::Error),
}

/// Whether a system image and its verity partition fit their slots.
///
/// # Errors
///
/// [`Error::Oversized`], naming which and both sizes.
pub fn holds(image: u64, verity: u64) -> Result<(), Error> {
    if image > SYSTEM {
        return Err(Error::Oversized {
            what: "system image",
            bytes: image,
            room: SYSTEM,
        });
    }
    if verity > VERITY {
        return Err(Error::Oversized {
            what: "system image's verity partition",
            bytes: verity,
            room: VERITY,
        });
    }
    Ok(())
}

/// Where each partition starts, in sectors, and how large the disk is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The size of the sectors every number here counts.
    pub sector: sector::Size,
    /// The ESP's first sector and its size.
    pub esp: (u64, u64),
    /// System A, verity A, system B and verity B: each one's first sector and
    /// size.
    pub slots: [(u64, u64); 4],
    /// Each data partition's first sector and size, in order.
    pub data: Vec<(u64, u64)>,
    /// The whole disk, in sectors.
    pub sectors: u64,
}

impl Placed {
    /// How large the disk is, in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.sectors * self.sector.bytes()
    }
}

/// Work out where everything goes, in sectors of `sector`'s size.
#[must_use]
pub fn place(data: &[Data], sector: sector::Size) -> Placed {
    let one = sector.bytes();
    let alignment = aligned(sector);
    let esp = (alignment, ESP / one);
    let mut next = esp.0 + esp.1;
    let mut slots = [(0, 0); 4];
    for (slot, bytes) in slots.iter_mut().zip([SYSTEM, VERITY, SYSTEM, VERITY]) {
        *slot = (next, bytes / one);
        next += bytes / one;
    }
    let mut placed = Vec::with_capacity(data.len());
    for partition in data {
        let first = next.next_multiple_of(alignment);
        let sectors = partition.bytes.div_ceil(one);
        placed.push((first, sectors));
        next = first + sectors;
    }
    // Room for the backup table after the last partition, and the whole disk a
    // whole number of mebibytes.
    let sectors = (next + gpt::Written::reserved_at_the_end(sector)).next_multiple_of(alignment);
    Placed {
        sector,
        esp,
        slots,
        data: placed,
        sectors,
    }
}

/// A disk laid out: its partition table and its ESP, which every format
/// writes the same way.
#[derive(Debug)]
pub struct Laid<'a> {
    placed: Placed,
    table: gpt::Written,
    esp: fat::Volume<'a>,
    system: Option<System<'a>>,
}

/// Lay the disk out: the ESP as a FAT32 volume holding the UKI, what is
/// beside it and, where a system is in its slot, the installation's marks
/// ([`HOST_KEY_TO_MAKE`], [`INDICES_TO_LAY`]); the slots; and the table.
///
/// # Errors
///
/// [`Error`] for a system larger than its slot, a UKI the ESP cannot hold, or
/// a layout the table cannot describe.
pub fn lay_out<'a>(layout: &Layout<'a>) -> Result<Laid<'a>, Error> {
    if let Some(system) = layout.system {
        holds(system.image.len() as u64, system.verity.len() as u64)?;
    }
    let mut placed = place(&layout.data, layout.sector);
    if let Some(whole) = layout.whole {
        if whole < placed.sectors {
            return Err(Error::Smaller {
                whole,
                laid: placed.sectors,
            });
        }
        placed.sectors = whole;
    }

    // A FAT32 volume of exactly the ESP's size: the UKI and what is beside
    // it. A gibibyte is far below the two tebibytes a count of sectors stops
    // fitting at.
    let esp_sectors = u32::try_from(placed.esp.1).unwrap_or(u32::MAX);
    let esp_first = u32::try_from(placed.esp.0).unwrap_or(u32::MAX);
    let booting: Vec<(String, Cow<'a, [u8]>)> = match layout.system {
        Some(system) => {
            let version = Version::new(system.version)?;
            let mut booting = vec![
                (BOOT_FILE.to_owned(), Cow::Borrowed(system.loader)),
                (boot_image(system.version), Cow::Borrowed(layout.uki)),
            ];
            for kind in [entries::Kind::System, entries::Kind::Setup] {
                booting.push((
                    entries::path(version, kind),
                    Cow::Owned(entries::installed(version, kind).into_bytes()),
                ));
            }
            // The ESP is atomos's own: systemd-boot's default names system
            // entries alone, so that no Setup entry is ever started where
            // nobody chose it (roadmap M8.32).
            booting.push((
                entries::LOADER_CONF.to_owned(),
                Cow::Owned(entries::loader_conf().into_bytes()),
            ));
            booting
        }
        None => vec![(BOOT_FILE.to_owned(), Cow::Borrowed(layout.uki))],
    };
    let installed = layout.system.into_iter().flat_map(|_| MARKS);
    let files = booting
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.clone()))
        .chain(
            layout
                .beside
                .iter()
                .map(|file| (file.path, Cow::Borrowed(file.contents))),
        )
        .chain(installed.map(|(path, says)| (path, Cow::Borrowed(says))));
    let esp = fat::written(
        files,
        fat::Layout {
            hidden: esp_first,
            sectors: esp_sectors,
            sector: layout.sector.fat(),
        },
        &fat::Format::ESP,
    )?;

    let mut partitions = vec![Partition {
        kind: Kind::EfiSystem,
        guid: layout.esp,
        first: placed.esp.0,
        sectors: placed.esp.1,
        name: "EFI System".to_owned(),
    }];
    partitions.extend(slot_partitions(layout.guid, placed.slots));
    for (partition, (first, sectors)) in layout.data.iter().zip(&placed.data) {
        partitions.push(Partition {
            kind: Kind::PoolMember,
            guid: partition.guid,
            first: *first,
            sectors: *sectors,
            name: partition.name.clone(),
        });
    }
    let table = gpt::write(&Table {
        guid: layout.guid,
        sector: layout.sector,
        sectors: placed.sectors,
        partitions,
    })?;
    Ok(Laid {
        placed,
        table,
        esp,
        system: layout.system,
    })
}

/// The four partitions of the two slots, at `placed`, as [`SLOT_NAMES`]
/// names them: their identifiers derived from the disk's, `disk`, and the
/// same whatever version either slot holds -- an update writes a slot's
/// partitions and never the table.
#[must_use]
pub fn slot_partitions(disk: Guid, placed: [(u64, u64); 4]) -> Vec<Partition> {
    [Kind::Root, Kind::RootVerity, Kind::Root, Kind::RootVerity]
        .into_iter()
        .zip(SLOT_NAMES)
        .zip(placed)
        .map(|((kind, name), (first, sectors))| Partition {
            kind,
            guid: derived(disk, name),
            first,
            sectors,
            name: name.to_owned(),
        })
        .collect()
}

/// One of a disk's two slots, as the table found on it holds them: the
/// system's partition, and the verity partition right after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// The partition of the root's type.
    pub system: gpt::Held,
    /// Its verity partition.
    pub verity: gpt::Held,
}

/// The two slots of the table `found`, in the order they lie on the disk --
/// A, then B -- each a partition of the root's type and one of its verity's
/// that begins where it ends, named as [`SLOT_NAMES`] names them, as every
/// disk atomos writes lays them out and `install --beside` places them.
/// Nothing for a table that does not hold exactly two so named: an
/// installer medium's systems are no slots, though two of them lie as two
/// would ([`crate::installer`]), and an update never writes one.
#[must_use]
pub fn slots(found: &gpt::Found) -> Option<[Slot; 2]> {
    let held = found.held();
    let mut slots: Vec<Slot> = held
        .iter()
        .filter(|system| system.kind == Kind::Root.guid())
        .filter_map(|system| {
            let verity = held.iter().find(|verity| {
                verity.kind == Kind::RootVerity.guid()
                    && verity.extent.first() == system.extent.end()
            })?;
            Some(Slot {
                system: system.clone(),
                verity: verity.clone(),
            })
        })
        .collect();
    slots.sort_by_key(|slot| slot.system.extent.first());
    let named = slots
        .iter()
        .flat_map(|slot| [slot.system.name.as_str(), slot.verity.name.as_str()]);
    if !named.eq(SLOT_NAMES) {
        return None;
    }
    slots.try_into().ok()
}

/// An identifier derived from the disk's and what it is for: the same for
/// the same disk in every build (§13), another for every disk.
pub(crate) fn derived(disk: Guid, role: &str) -> Guid {
    let digest = atomos_cryptography::digest::framed(
        "atomos disk part identifier",
        &[&disk.bytes(), role.as_bytes()],
    );
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Guid::from_bytes(bytes)
}

impl Laid<'_> {
    /// How large the disk is, in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.placed.bytes()
    }

    /// What is on the disk, in order: the table at the front, the ESP's
    /// pieces, slot A's image and verity partition, the backup table at the
    /// end. A pool's partition is empty -- noughts, which the machine finds
    /// it so by before it creates the pool -- and no extent at all.
    ///
    /// Most of the disk is not an extent at all: slot B and the pools'
    /// members are empty, and most of the ESP is free, its pieces its tables,
    /// its directories and the UKI, which is the caller's own bytes rather
    /// than a copy -- as the system image and its verity partition are.
    /// Every format says the rest is zeroes
    /// without storing it.
    #[must_use]
    pub fn extents(&self) -> Vec<Extent<'_>> {
        let sector = self.placed.sector;
        let one = sector.bytes();
        let back = (self.placed.sectors - gpt::Written::reserved_at_the_end(sector)) * one;
        let mut extents = vec![Extent {
            at: 0,
            bytes: &self.table.front,
        }];
        extents.extend(self.esp.pieces.iter().map(|piece| Extent {
            at: self.placed.esp.0 * one + piece.at,
            bytes: &piece.bytes,
        }));
        if let Some(system) = &self.system {
            extents.push(Extent {
                at: self.placed.slots[0].0 * one,
                bytes: system.image,
            });
            extents.push(Extent {
                at: self.placed.slots[1].0 * one,
                bytes: system.verity,
            });
        }
        extents.push(Extent {
            at: back,
            bytes: &self.table.back,
        });
        extents
    }
}

/// Write the disk as a qcow2 file.
///
/// # Errors
///
/// [`Error`], saying which of the layers refused: a system larger than its
/// slot, a UKI the ESP cannot hold, a layout the table cannot describe, or a
/// file that could not be written.
pub fn write(layout: &Layout<'_>, out: &mut impl Write) -> Result<Packed, Error> {
    let laid = lay_out(layout)?;
    let extents = laid.extents();
    Ok(qcow2::write(
        &Disk {
            sectors: laid.bytes() / crate::sparse::SECTOR,
            extents: &extents,
        },
        out,
    )?)
}

/// A partition a disk already holds, as an installer finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Present {
    /// Its first sector.
    pub first: u64,
    /// How many sectors it holds.
    pub sectors: u64,
    /// Whose it is.
    pub owner: Owner,
}

/// Whose a partition is, and so what atomos may do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// An EFI System Partition: shared, atomos writing only its own files on
    /// it -- `EFI/ATOMOS/` and the fallback path, where it already owns it.
    Esp,
    /// atomos's own data, of which `used` bytes are taken: room may be made
    /// at its end, never more than leaves it what it holds and a margin.
    Atomos {
        /// What its filesystem holds, in bytes.
        used: u64,
    },
    /// Anybody else's -- another system's, or one atomos cannot tell: never
    /// moved, shrunk or written.
    Foreign,
}

/// Where the slots go on a disk that already holds other systems or data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beside {
    /// Which of the partitions found is the ESP atomos shares.
    pub esp: usize,
    /// The partition of atomos's own whose end is given up for the slots, and
    /// the sectors it keeps -- nothing where free space held them.
    pub shrunk: Option<(usize, u64)>,
    /// System A, verity A, system B and verity B: each one's first sector and
    /// size.
    pub slots: [(u64, u64); 4],
}

/// Why the slots have no place on a disk that holds other things.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoRoom {
    /// No ESP, or none that holds two UKIs and atomos's files.
    #[error(
        "the disk has no EFI System Partition of {} MiB or more: atomos shares one, writing \
         only its own files on it, and never makes one where it would have to move another \
         system's partitions",
        ESP / (1 << 20)
    )]
    Esp,
    /// Neither free space nor a partition of atomos's own that can spare it.
    #[error(
        "the slots need {} MiB in one piece, and the disk's largest free stretch is {} MiB, \
         with no partition of atomos's own that can give the room up at its end and keep what \
         it holds and a margin: a partition of another system is never shrunk",
        .needs.div_ceil(1 << 20),
        .free / (1 << 20)
    )]
    Slots {
        /// What the slots need, in bytes.
        needs: u64,
        /// The largest free stretch the disk has, on a mebibyte, in bytes.
        free: u64,
    },
}

/// The margin a partition of atomos's own keeps beyond what it holds when
/// room is taken from it: a tenth of what it holds, and never less than four
/// gibibytes -- room to write in, and for a filesystem to stay healthy.
#[must_use]
pub fn margin(used: u64) -> u64 {
    (used / 10).max(4 << 30)
}

/// Where the slots go on a disk of `sector`'s size whose table lets a
/// partition use the sectors `usable` -- its header's first usable sector to
/// its last, both included, as [`gpt::Found::usable`] says them -- and that
/// holds `present`, sorted or not: in the first free stretch that holds them
/// all, or else at the end
/// of the partition of atomos's own that can give the room up -- never in or
/// over a foreign partition. The ESP is the one found, of [`ESP`] or more.
///
/// A pure function of what was found: the installer reads the table, asks
/// the filesystem what it holds, and shrinks the partition this names before
/// it writes the slots.
///
/// # Errors
///
/// [`NoRoom`], naming what is missing.
pub fn beside(
    present: &[Present],
    usable: std::ops::RangeInclusive<u64>,
    sector: sector::Size,
) -> Result<Beside, NoRoom> {
    let one = sector.bytes();
    let alignment = aligned(sector);
    let esp = present
        .iter()
        .position(|found| found.owner == Owner::Esp && found.sectors * one >= ESP)
        .ok_or(NoRoom::Esp)?;
    let needs = 2 * (SYSTEM + VERITY) / one;
    let placed = |first: u64| {
        let mut slots = [(0, 0); 4];
        let mut next = first;
        for (slot, bytes) in slots.iter_mut().zip([SYSTEM, VERITY, SYSTEM, VERITY]) {
            *slot = (next, bytes / one);
            next += bytes / one;
        }
        slots
    };

    // Free space first: between the partitions, from the first mebibyte
    // the table lets a partition use to the sector after its last usable
    // one -- the range `gpt::Found::with` holds the slots to, so that what
    // is planned here is what it takes.
    let mut taken: Vec<(u64, u64)> = present
        .iter()
        .map(|found| (found.first, found.first + found.sectors))
        .collect();
    taken.sort_unstable();
    // A range that ends on the largest sector number counts one sector
    // short, which no disk has: the stretch is never larger than it is.
    let end_of_usable = usable.end().saturating_add(1);
    let mut from = alignment.max(*usable.start());
    let mut free = 0;
    for (start, end) in taken
        .iter()
        .copied()
        .chain([(end_of_usable, end_of_usable)])
    {
        let first = from.next_multiple_of(alignment);
        free = free.max(start.saturating_sub(first));
        if start >= first + needs {
            return Ok(Beside {
                esp,
                shrunk: None,
                slots: placed(first),
            });
        }
        from = from.max(end);
    }

    // Then the end of a partition of atomos's own, keeping what it holds and
    // its margin.
    for (index, found) in present.iter().enumerate() {
        let Owner::Atomos { used } = found.owner else {
            continue;
        };
        let end = found.first + found.sectors;
        let Some(first) = end
            .checked_sub(needs)
            .map(|first| first / alignment * alignment)
        else {
            continue;
        };
        let keeps = first.saturating_sub(found.first);
        if first > found.first && keeps * one >= used + margin(used) {
            return Ok(Beside {
                esp,
                shrunk: Some((index, keeps)),
                slots: placed(first),
            });
        }
    }
    Err(NoRoom::Slots {
        needs: needs * one,
        free: free * one,
    })
}

#[cfg(test)]
mod tests {
    use super::{OwnedSystem, derived};
    use crate::gpt::Guid;

    #[test]
    fn a_system_owned_is_borrowed_for_its_slot_part_for_part() {
        // Requirement: one system for a slot, held once and borrowed for the
        // disk (decision 0061). Technique: example. Oracle: the parts it
        // owns.
        let image = vec![3; 2 * crate::verity::BLOCK];
        let owned = OwnedSystem {
            verity: crate::verity::write(&image, [4; 32]).expect("whole blocks"),
            image,
            version: "20261228T1200Z".to_owned(),
            loader: b"systemd-boot".to_vec(),
        };
        let slot = owned.in_its_slot();
        assert_eq!(slot.image, owned.image.as_slice());
        assert_eq!(slot.verity, owned.verity.partition.as_slice());
        assert_eq!(slot.held, owned.verity.verity);
        assert_eq!(slot.version, "20261228T1200Z");
        assert_eq!(slot.loader, b"systemd-boot");
    }

    #[test]
    fn an_identifier_derived_for_a_disk_is_its_own_kind_of_digest() {
        // Technique: known answer against the bare digest; oracle: §13's
        // framing -- a domain first, so that no other digest of the same
        // bytes names it.
        let disk = Guid::from_bytes([7; 16]);
        let mut bare = [0u8; 16];
        bare.copy_from_slice(
            &atomos_cryptography::digest::content(&[&[7u8; 16][..], b"swap"].concat())[..16],
        );
        assert_ne!(derived(disk, "swap"), Guid::from_bytes(bare));
        assert_ne!(derived(disk, "swap"), derived(disk, "root"));
        assert_eq!(derived(disk, "swap"), derived(disk, "swap"));
    }
}
