// SPDX-License-Identifier: Apache-2.0

//! A disk atomos writes: the partition table, on a disk of the boot set the
//! ESP and two slots for the system, and the pools' members -- one layout
//! for every disk atomos writes ([decision 0027], [decision 0061], Q-403),
//! by the disk's role ([decision 0003] and [decision 0061] as amended
//! 2026-12-20, Q-508): the boot region on the one to three disks of the
//! boot set alone, a disk that carries a pool's member and nothing else
//! that member from its first mebibyte, so that its table shows plainly
//! that it is no boot disk.
//!
//! | Partition | Type | Size |
//! | --- | --- | --- |
//! | ESP | EFI System, FAT32 | [`ESP`]: systemd-boot, the UKIs of both slots and the ESP's atomos files |
//! | System A | Root (x86-64) | [`SYSTEM`]: the system image, read-only, compressed, `atomos-a` |
//! | Verity A | Root verity (x86-64) | [`VERITY`]: its hash tree and parity, `atomos-a-verity` |
//! | System B | Root (x86-64) | [`SYSTEM`], `atomos-b`, empty until an update writes it |
//! | Verity B | Root verity (x86-64) | [`VERITY`], `atomos-b-verity` likewise |
//! | A pool's member | [`Kind::PoolMember`], named [`member`]'s | What the configuration says for a virtual machine; for an installed one, the pool's smallest room rounded down to a gibibyte, less one (`atomos_hardware::roles::member`) |
//!
//! A pool's members come last, in the order the configuration declares the
//! pools, each empty and marked as a member of its pool -- the GPT type
//! [`Kind::PoolMember`] and the name [`member`] gives it -- which the machine
//! creates the pool on at its first start (Q-370): a pool is never written by
//! a build. Firmware reads the table, finds the ESP, and starts
//! `/EFI/BOOT/BOOTX64.EFI`: systemd-boot, which starts the newest version's
//! UKI under `/EFI/Linux/` ([`boot_image`]) and counts the boots of one an
//! update wrote (decision 0061).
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
//! [decision 0003]: ../../../docs/decisions/0003-esp-on-every-pool-disk.md
//! [decision 0027]: ../../../docs/decisions/0027-every-disk-from-one-layout.md
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md
//! [decision 0133]: ../../../docs/decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md

use std::io::Write;

use crate::fat::{self, File};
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

/// The EFI System Partition: one gibibyte, on every disk of the boot set
/// (Q-403; decision 0003 as amended 2026-12-20). Two UKIs
/// of a kernel, a small initramfs and a command line -- about a hundred
/// megabytes each -- and the ESP's atomos files, the machine's ID and its
/// settings, many times over; FAT32's tables take four megabytes of it.
pub const ESP: u64 = 1 << 30;

/// A slot for the system image: eight gibibytes (decision 0061). The largest
/// system atomos can plausibly build -- a GNOME desktop, an office suite,
/// every firmware, NVIDIA's driver and CUDA, developer tools -- packs to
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

/// The least a disk of the boot set is, without a pool: the table and its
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

/// Where on the ESP the UKI of `version` lies, as the Boot Loader
/// Specification's second type of entry, which systemd-boot finds by itself:
/// `EFI/Linux/atomos_20261209t0130z.efi`. One an update writes carries its
/// boots to count as well (`+3-0`), until `systemd-bless-boot` takes them
/// off.
#[must_use]
pub fn boot_image(version: &str) -> String {
    format!("{BOOT_IMAGES}/{NAMED}{version}.efi")
}

/// Where the UKIs of the versions lie on the ESP.
pub const BOOT_IMAGES: &str = "EFI/Linux";

/// The version `name` names: what follows [`version_name`]'s beginning,
/// a version as a build writes one ([`atomos_init::esp::is_version`]).
/// Nothing for a name of anybody else's.
#[must_use]
pub fn version_of(name: &str) -> Option<&str> {
    name.strip_prefix(NAMED)
        .filter(|version| atomos_init::esp::is_version(version))
}

/// A disk too small for what its role lays on it (Q-070, decision 0061 as
/// amended 2026-12-20): what it holds, whether it is a disk of the boot set,
/// the least its pool's member is, and what it would have to hold -- each in
/// bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.said())]
pub struct TooSmall {
    /// What it holds.
    pub holds: u64,
    /// Whether it is a disk of the boot set, which carries the boot region
    /// before its member.
    pub boot: bool,
    /// The least the pool's partition on it is.
    pub pool: u64,
    /// All it would have to hold, each part where it is placed.
    pub needs: u64,
}

impl TooSmall {
    /// What it says: what the disk holds, what its role lays on it, and
    /// how much that is in all -- a member's least where it carries one.
    fn said(&self) -> String {
        let laid = if self.boot {
            format!(
                "a disk of the boot set holds its partition table, an ESP of {} MiB, two slots of \
                 {} MiB for the system with {} MiB of verity each",
                ESP / (1 << 20),
                SYSTEM / (1 << 20),
                VERITY / (1 << 20)
            )
        } else {
            "a disk that carries a pool's member alone holds its partition table".to_owned()
        };
        let member = if self.pool > 0 {
            format!(
                "{} and at least {} MiB for a pool's member",
                if self.boot { "," } else { "" },
                self.pool.div_ceil(1 << 20)
            )
        } else {
            String::new()
        };
        format!(
            "it holds {} MiB, and {laid}{member}: {} MiB in all",
            self.holds / (1 << 20),
            self.needs.div_ceil(1 << 20)
        )
    }
}

/// Whether a disk of `bytes`, of `sector`-byte sectors, holds what its role
/// lays on it (Q-070; decisions 0003 and 0061 as amended 2026-12-20): its
/// partition table, and -- where it is a disk of the boot set, `boot` --
/// the ESP and both slots, then a partition of at least `pool` bytes, laid
/// out as [`place`] lays a disk out. Refused before anything is written to
/// it, by whoever has the disk in front of it; a pure function of the
/// sizes, so that a disk is not needed to know.
///
/// # Errors
///
/// [`TooSmall`], where it is.
pub fn fits(bytes: u64, boot: bool, pool: u64, sector: sector::Size) -> Result<(), TooSmall> {
    let partition = Data {
        name: String::new(),
        bytes: pool,
        guid: Guid::from_bytes([0; 16]),
    };
    let needs = place(boot, &[partition], sector).bytes();
    if bytes >= needs {
        Ok(())
    } else {
        Err(TooSmall {
            holds: bytes,
            boot,
            pool,
            needs,
        })
    }
}

/// The room a disk of `bytes`, of `sector`-byte sectors, gives a pool's
/// member, in bytes: what lies between the end of what precedes it -- the
/// table, and on a disk of the boot set, `boot`, the boot region -- on its
/// mebibyte and the backup table before the disk's last whole mebibyte
/// ends: the largest member [`fits`] holds the disk to, so that a member of
/// the room always fits and one a sector larger never does. Nought where
/// nothing is left. What the member's size is worked out from
/// (`atomos_hardware::roles::member`).
#[must_use]
pub fn room(bytes: u64, boot: bool, sector: sector::Size) -> u64 {
    let one = sector.bytes();
    let alignment = aligned(sector);
    let first = place(boot, &[], sector).first_data();
    let whole = (bytes / one) / alignment * alignment;
    let last = whole.saturating_sub(gpt::Written::reserved_at_the_end(sector));
    last.saturating_sub(first) * one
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
/// pools on (Q-370): `EFI/atomos/members.id`, in the eight-and-three name
/// atomos's FAT writer writes, beside the machine's ID.
pub const MEMBERS_FILE: &str = "EFI/ATOMOS/MEMBERS.ID";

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

/// What goes on the disk: its table, the boot region where it is a disk of
/// the boot set, and its pools' members. A disk's role shows in its table
/// (decisions 0003 and 0061 as amended 2026-12-20, the owner's "a disk's
/// layout must show plainly whether it is a boot disk"): the region on a
/// disk of the boot set alone, a disk that carries members alone the
/// members from its first mebibyte -- what the machine can never later
/// start from without moving its data.
#[derive(Debug, Clone)]
pub struct Layout<'a> {
    /// The size of the disk's logical sector, which the table counts in and
    /// the ESP's FAT is made of: the one the kernel says of the disk it is
    /// written onto, and 512 for a hypervisor's virtual disk.
    pub sector: sector::Size,
    /// The disk's identifier, derived by the caller.
    pub guid: Guid,
    /// The boot region -- the ESP and both slots -- on a disk of the boot
    /// set; nothing on a disk that carries its pools' members alone.
    pub boot: Option<Boot<'a>>,
    /// The data partitions, in the order they go on the disk.
    pub data: Vec<Data>,
    /// The whole disk, in its sectors, where it is larger than what is laid out
    /// on it -- a real one, or a virtual machine's made as large as a disk
    /// of atomos's is held to be: the backup table goes at its last sector,
    /// as firmware looks for it there. Nothing where the disk is as large as
    /// its layout.
    pub whole: Option<u64>,
}

/// The boot region of a disk of the boot set: its ESP and what is on it,
/// and the system in slot A.
#[derive(Debug, Clone, Copy)]
pub struct Boot<'a> {
    /// The ESP's identifier.
    pub esp: Guid,
    /// The UKI: at [`boot_image`] beside the boot loader where the disk
    /// carries a system in its slot, at [`BOOT_FILE`] itself where it does
    /// not.
    pub uki: &'a [u8],
    /// What else is on the ESP: on an installed machine's disk, the copy of
    /// its settings, its machine ID and the list of its pools' members, which
    /// the installer writes to every ESP of the boot set (Q-130, Q-370); on
    /// a virtual machine's the list alone, whose ID is written there at its
    /// first boot.
    pub beside: &'a [File<'a>],
    /// The system in slot A, as a build wrote it; nothing for a disk whose
    /// UKI is at the fallback path, which no build writes and a test lays
    /// out only to read one so. Slot B is empty either way until an update
    /// writes it.
    pub system: Option<System<'a>>,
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
    /// The boot region, on a disk of the boot set; nothing on a disk that
    /// carries its pools' members alone.
    pub region: Option<Region>,
    /// Each data partition's first sector and size, in order.
    pub data: Vec<(u64, u64)>,
    /// The whole disk, in sectors.
    pub sectors: u64,
}

/// Where the boot region's partitions start, in sectors, and how large each
/// is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// The ESP's first sector and its size.
    pub esp: (u64, u64),
    /// System A, verity A, system B and verity B: each one's first sector and
    /// size.
    pub slots: [(u64, u64); 4],
}

impl Region {
    /// The boot region on a disk of `sector`s: where it is on every disk of
    /// the boot set, the ESP first after the table, aligned, then each slot.
    #[must_use]
    pub fn at(sector: sector::Size) -> Self {
        let one = sector.bytes();
        let esp = (aligned(sector), ESP / one);
        let mut next = esp.0 + esp.1;
        let mut slots = [(0, 0); 4];
        for (slot, bytes) in slots.iter_mut().zip([SYSTEM, VERITY, SYSTEM, VERITY]) {
            *slot = (next, bytes / one);
            next += bytes / one;
        }
        Self { esp, slots }
    }

    /// The first sector after it.
    fn end(&self) -> u64 {
        let (first, sectors) = self.slots[3];
        first + sectors
    }
}

impl Placed {
    /// How large the disk is, in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.sectors * self.sector.bytes()
    }

    /// Where the first data partition starts, or would: the first mebibyte
    /// after the boot region, or after the table on a disk without one.
    #[must_use]
    pub fn first_data(&self) -> u64 {
        let alignment = aligned(self.sector);
        self.region
            .map_or(alignment, |region| region.end().next_multiple_of(alignment))
    }
}

/// Work out where everything goes, in sectors of `sector`'s size: the boot
/// region first where the disk is of the boot set, `boot`, then each of
/// `data` on its mebibyte.
#[must_use]
pub fn place(boot: bool, data: &[Data], sector: sector::Size) -> Placed {
    let one = sector.bytes();
    let alignment = aligned(sector);
    let region = boot.then(|| Region::at(sector));
    let mut next = region.map_or(alignment, |region| region.end());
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
        region,
        data: placed,
        sectors,
    }
}

/// A disk laid out: its partition table and, on a disk of the boot set, its
/// ESP, which every format writes the same way.
#[derive(Debug)]
pub struct Laid<'a> {
    placed: Placed,
    table: gpt::Written,
    esp: Option<(Region, fat::Volume<'a>)>,
    system: Option<System<'a>>,
}

/// Lay the disk out: on a disk of the boot set, the ESP as a FAT32 volume
/// holding the UKI, and the slots; the pools' members; and the table.
///
/// # Errors
///
/// [`Error`] for a system larger than its slot, a UKI the ESP cannot hold, or
/// a layout the table cannot describe.
pub fn lay_out<'a>(layout: &Layout<'a>) -> Result<Laid<'a>, Error> {
    let system = layout.boot.and_then(|boot| boot.system);
    if let Some(system) = system {
        holds(system.image.len() as u64, system.verity.len() as u64)?;
    }
    let mut placed = place(layout.boot.is_some(), &layout.data, layout.sector);
    if let Some(whole) = layout.whole {
        if whole < placed.sectors {
            return Err(Error::Smaller {
                whole,
                laid: placed.sectors,
            });
        }
        placed.sectors = whole;
    }

    let mut partitions = Vec::new();
    let esp = match (layout.boot, placed.region) {
        (Some(boot), Some(region)) => {
            partitions.push(Partition {
                kind: Kind::EfiSystem,
                guid: boot.esp,
                first: region.esp.0,
                sectors: region.esp.1,
                name: "EFI System".to_owned(),
            });
            partitions.extend(slot_partitions(layout.guid, region.slots));
            Some((region, esp_volume(&boot, region, layout.sector)?))
        }
        _ => None,
    };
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
        system,
    })
}

/// The ESP of `boot`, at `region`: a FAT32 volume of exactly the ESP's size,
/// of `sector`'s sectors, holding the UKI and what is beside it -- and the
/// boot loader where the disk carries a system. A gibibyte is far below the
/// two tebibytes a count of sectors stops fitting at.
fn esp_volume<'a>(
    boot: &Boot<'a>,
    region: Region,
    sector: sector::Size,
) -> Result<fat::Volume<'a>, Error> {
    let esp_sectors = u32::try_from(region.esp.1).unwrap_or(u32::MAX);
    let esp_first = u32::try_from(region.esp.0).unwrap_or(u32::MAX);
    let named = boot.system.map(|system| boot_image(system.version));
    let booting: Vec<(&str, &'a [u8])> = match (boot.system, &named) {
        (Some(system), Some(image)) => {
            vec![(BOOT_FILE, system.loader), (image.as_str(), boot.uki)]
        }
        _ => vec![(BOOT_FILE, boot.uki)],
    };
    let files = booting
        .into_iter()
        .chain(boot.beside.iter().map(|file| (file.path, file.contents)));
    Ok(fat::written(files, (esp_first, esp_sectors), sector)?)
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

    /// What is on the disk, in order: the table at the front, on a disk of
    /// the boot set the ESP's pieces and slot A's image and verity
    /// partition, the backup table at the end. A pool's partition is empty -- noughts, which the machine finds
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
        if let Some((region, esp)) = &self.esp {
            extents.extend(esp.pieces.iter().map(|piece| Extent {
                at: region.esp.0 * one + piece.at,
                bytes: &piece.bytes,
            }));
            if let Some(system) = &self.system {
                extents.push(Extent {
                    at: region.slots[0].0 * one,
                    bytes: system.image,
                });
                extents.push(Extent {
                    at: region.slots[1].0 * one,
                    bytes: system.verity,
                });
            }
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
    /// it -- `EFI/atomos/` and the fallback path, where it already owns it.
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
    use super::derived;
    use crate::gpt::Guid;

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
