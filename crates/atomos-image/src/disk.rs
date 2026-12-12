// SPDX-License-Identifier: Apache-2.0

//! A whole virtual machine's disk: the three encoders put together.
//!
//! What the `vm` target produces ([§14a], Q-070): one qcow2 file holding a GUID
//! partition table, an EFI System Partition with the UKI on it, and one
//! partition per storage pool, in the order the configuration declares them,
//! each empty and marked as a member of its pool -- the GPT type
//! [`Kind::PoolMember`] and the name [`member`] gives it -- which the machine
//! creates on it at its first start (Q-370): a pool is never written by a
//! build.
//! Firmware reads the table, finds the ESP, and starts `/EFI/BOOT/BOOTX64.EFI`;
//! nothing else about the disk matters until the machine is up.
//!
//! ## Why no drivers for the disk are carried
//!
//! The root filesystem is **inside the UKI** — a squashfs in the initrd, like
//! every other target — so the kernel never reads its own disk to start. The
//! data partitions are for after boot, and the driver for a `virtio` disk is
//! loaded then like any other hardware's (module loading is open, §12). A VM
//! image therefore needs nothing in its initramfs that another image does not.
//!
//! ## Sizes
//!
//! | | |
//! | --- | --- |
//! | The ESP | [`esp_size`]: room for three versions of an image half again as large as this one, and never less than [`SMALLEST_ESP`] -- the largest UKI there can be and a gibibyte (Q-138). The same in every format; a qcow2 stores only what is written, so the room costs nothing on disk |
//! | A data partition | What the configuration says, at the level of the VM image — a real machine's pools are sized by its disks, which a build does not know |
//! | The disk | The sum: the table, the ESP, every partition aligned to a mebibyte, and the backup table at the end |
//!
//! Everything starts on a mebibyte boundary, which is what every tool that
//! partitions a disk does and what keeps a partition aligned to whatever the
//! storage underneath considers a block.
//!
//! [§14a]: ../../../CONTRIBUTING.md

use std::io::Write;

use crate::fat::{self, File};
use crate::gpt::{self, Guid, Kind, Partition, Table};
use crate::qcow2::{self, Packed};
use crate::sparse::{Disk, Extent, SECTOR};

/// Where everything is aligned: one mebibyte, in sectors.
const ALIGNMENT: u64 = 2048;

/// The smallest EFI System Partition there is, whatever is on it (Q-138):
/// the largest UKI there can be -- FAT32's largest file, which [decision
/// 0002] makes the UKI's limit -- and a gibibyte of room, which holds the
/// filesystem's own tables many times over.
///
/// [decision 0002]: ../../../docs/decisions/0002-efi-size-limit.md
pub const SMALLEST_ESP: u64 = 5 << 30;

/// The EFI System Partition for a UKI of `uki` bytes and `configuration`
/// bytes of configuration files beside it on the ESP (Q-138):
///
/// > ESP = max(5 GiB, 3 × (1.5 × the UKI's size) + 2 × the configuration
/// > files' size)
///
/// -- room for three versions of an image half again as large as this one,
/// which is what an update and the version it can fall back to need, in whole
/// mebibytes. A UKI cannot outgrow its own: one that would not fit on FAT32 is
/// refused when it is made.
#[must_use]
pub fn esp_size(uki: u64, configuration: u64) -> u64 {
    let room = uki
        .saturating_mul(9)
        .div_ceil(2)
        .saturating_add(configuration.saturating_mul(2));
    room.max(SMALLEST_ESP).next_multiple_of(1 << 20)
}

/// A disk too small to be a disk of a pool (Q-070): what it holds, and what
/// it would have to -- each in bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "it holds {} MiB, and a disk of a pool holds its partition table, an ESP of {} MiB \
     and at least {} MiB for the pool: {} MiB in all",
    .holds / (1 << 20),
    .esp.div_ceil(1 << 20),
    .pool.div_ceil(1 << 20),
    .needs.div_ceil(1 << 20)
)]
pub struct TooSmall {
    /// What it holds.
    pub holds: u64,
    /// The ESP every disk of a pool carries (decision 0003).
    pub esp: u64,
    /// The least the pool's partition on it is.
    pub pool: u64,
    /// All it would have to hold: the partition table and its backup, the
    /// ESP and the pool's partition, each where it is placed.
    pub needs: u64,
}

/// Whether a disk of `bytes` holds what every disk of a pool does (Q-070,
/// decision 0003): its partition table, an ESP for a UKI of `uki` bytes with
/// `configuration` bytes beside it, and a partition of at least `pool` bytes
/// for the pool -- laid out as [`place`] lays a disk out. Refused before
/// anything is written to it, by whoever has the disk in front of it; a pure
/// function of the sizes, so that a disk is not needed to know.
///
/// # Errors
///
/// [`TooSmall`], where it is.
pub fn fits(bytes: u64, (uki, configuration): (u64, u64), pool: u64) -> Result<(), TooSmall> {
    let esp = esp_size(uki, configuration);
    let partition = Data {
        name: String::new(),
        bytes: pool,
        guid: Guid::from_bytes([0; 16]),
    };
    let needs = place(esp, &[partition]).sectors * SECTOR;
    if bytes >= needs {
        Ok(())
    } else {
        Err(TooSmall {
            holds: bytes,
            esp,
            pool,
            needs,
        })
    }
}

/// Where the firmware looks for the program it starts.
const BOOT_FILE: &str = "EFI/BOOT/BOOTX64.EFI";

/// Where on the ESP the machine finds the partitions it may create its
/// pools on (Q-370): `EFI/atomos/members.id`, in the eight-and-three name
/// atomos's FAT writer writes, beside the machine's ID.
pub const MEMBERS_FILE: &str = "EFI/ATOMOS/MEMBERS.ID";

/// The list of `members` -- each a partition's name, [`member`]'s, and its
/// identifier -- as the machine reads it from [`MEMBERS_FILE`]: a line each,
/// `<pool>:<n> <partition GUID>`, the GUID written as the kernel says it.
/// Whoever marks a member lists it -- the `vm` target as it writes its disk,
/// `atomos install` every disk's, `atomos test` the disks it stands in --
/// and the machine creates a pool on listed partitions alone, never on one
/// merely marked: a mark is what anybody can write on a disk they put in.
#[must_use]
pub fn members_list(members: &[(&str, Guid)]) -> String {
    let mut out = String::new();
    for (name, guid) in members {
        out.push_str(name);
        out.push(' ');
        out.push_str(&guid.written());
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
/// the end of the disk's `sectors`, identified by `partition`, of the type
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
    sectors: u64,
) -> Result<gpt::Written, gpt::Error> {
    let last = sectors.saturating_sub(gpt::Written::reserved_at_the_end() + 1);
    gpt::write(&Table {
        guid,
        sectors,
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: partition,
            first: ALIGNMENT,
            sectors: (last + 1).saturating_sub(ALIGNMENT),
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

/// What goes on the disk.
#[derive(Debug, Clone)]
pub struct Layout<'a> {
    /// The disk's identifier, derived by the caller.
    pub guid: Guid,
    /// The ESP's identifier.
    pub esp: Guid,
    /// The image the firmware starts.
    pub uki: &'a [u8],
    /// What else is on the ESP: on an installed machine's disk, the copy of
    /// its settings, its machine ID and the list of its pools' members, which
    /// the installer writes to every disk's ESP (Q-130, Q-370); on a virtual
    /// machine's the list alone, whose ID is written there at its first boot.
    pub beside: &'a [File<'a>],
    /// The data partitions, in the order they go on the disk.
    pub data: Vec<Data>,
    /// The whole disk, in sectors, where it is a real one and larger than
    /// what is laid out on it: the backup table goes at its last sector, as
    /// firmware looks for it there. Nothing where the disk is as large as its
    /// layout -- a virtual machine's.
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

    /// The ESP could not be written: a name that does not fit FAT.
    #[error("the EFI System Partition")]
    Esp(#[from] fat::Error),
    /// The partition table refused the layout.
    #[error("the partition table")]
    Table(#[from] gpt::Error),
    /// The disk image could not be written.
    #[error("the disk image")]
    Image(#[from] qcow2::Error),
}

/// Where each partition starts, in sectors, and how large the disk is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The ESP's first sector and its size.
    pub esp: (u64, u64),
    /// Each data partition's first sector and size, in order.
    pub data: Vec<(u64, u64)>,
    /// The whole disk, in sectors.
    pub sectors: u64,
}

/// Work out where everything goes, for an ESP of this many bytes.
#[must_use]
pub fn place(esp_bytes: u64, data: &[Data]) -> Placed {
    let esp = (ALIGNMENT, esp_bytes / SECTOR);
    let mut next = esp.0 + esp.1;
    let mut placed = Vec::with_capacity(data.len());
    for partition in data {
        let first = next.next_multiple_of(ALIGNMENT);
        let sectors = partition.bytes.div_ceil(SECTOR);
        placed.push((first, sectors));
        next = first + sectors;
    }
    // Room for the backup table after the last partition, and the whole disk a
    // whole number of mebibytes.
    let sectors = (next + gpt::Written::reserved_at_the_end()).next_multiple_of(ALIGNMENT);
    Placed {
        esp,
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
}

/// Lay the disk out: the ESP as a FAT32 volume holding the UKI, and the table.
///
/// # Errors
///
/// [`Error`] for a UKI the ESP cannot hold, or a layout the table cannot
/// describe.
pub fn lay_out<'a>(layout: &Layout<'a>) -> Result<Laid<'a>, Error> {
    // The UKI, and what is beside it: on a virtual machine's disk the list
    // of its pools' members -- the machine ID is written there at boot
    // (Q-130), thirty-three bytes the mebibytes the size is rounded to hold
    // many times over -- and on an installed machine's its settings, its ID
    // and the list.
    let configuration = layout
        .beside
        .iter()
        .map(|file| file.contents.len() as u64)
        .sum();
    let mut placed = place(
        esp_size(layout.uki.len() as u64, configuration),
        &layout.data,
    );
    if let Some(whole) = layout.whole {
        if whole < placed.sectors {
            return Err(Error::Smaller {
                whole,
                laid: placed.sectors,
            });
        }
        placed.sectors = whole;
    }

    // A FAT32 volume of exactly the ESP's size, holding one file. A UKI is
    // below four gibibytes, so its partition -- four and a half times that at
    // most -- is far below the two tebibytes a count of sectors stops fitting
    // at.
    let esp_sectors = u32::try_from(placed.esp.1).unwrap_or(u32::MAX);
    let boot = File {
        path: BOOT_FILE,
        contents: layout.uki,
    };
    let files: Vec<File<'a>> = std::iter::once(boot)
        .chain(layout.beside.iter().copied())
        .collect();
    let esp = fat::write(&files, esp_sectors)?;

    let mut partitions = vec![Partition {
        kind: Kind::EfiSystem,
        guid: layout.esp,
        first: placed.esp.0,
        sectors: placed.esp.1,
        name: "EFI System".to_owned(),
    }];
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
        sectors: placed.sectors,
        partitions,
    })?;
    Ok(Laid { placed, table, esp })
}

impl Laid<'_> {
    /// How large the disk is, in sectors.
    #[must_use]
    pub fn sectors(&self) -> u64 {
        self.placed.sectors
    }

    /// What is on the disk, in order: the table at the front, the ESP's
    /// pieces, the backup table at the end. A pool's partition is empty --
    /// noughts, which the machine finds it so by before it creates the pool
    /// -- and no extent at all.
    ///
    /// Most of the disk is not an extent at all: most of the ESP is free, its
    /// pieces its tables, its directories and the UKI, which is the caller's
    /// own bytes rather than a copy. Every format says the rest is zeroes
    /// without storing it.
    #[must_use]
    pub fn extents(&self) -> Vec<Extent<'_>> {
        let back = (self.placed.sectors - gpt::Written::reserved_at_the_end()) * SECTOR;
        let mut extents = vec![Extent {
            at: 0,
            bytes: &self.table.front,
        }];
        extents.extend(self.esp.pieces.iter().map(|piece| Extent {
            at: self.placed.esp.0 * SECTOR + piece.at,
            bytes: &piece.bytes,
        }));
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
/// [`Error`], saying which of the three layers refused: a UKI the ESP cannot
/// hold, a layout the table cannot describe, or a file that could not be
/// written.
pub fn write(layout: &Layout<'_>, out: &mut impl Write) -> Result<Packed, Error> {
    let laid = lay_out(layout)?;
    let extents = laid.extents();
    Ok(qcow2::write(
        &Disk {
            sectors: laid.sectors(),
            extents: &extents,
        },
        out,
    )?)
}
