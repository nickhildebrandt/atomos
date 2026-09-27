// SPDX-License-Identifier: Apache-2.0

//! A whole virtual machine's disk: the three encoders put together.
//!
//! What the `vm` target produces ([§14a], Q-070): one qcow2 file holding a GUID
//! partition table, an EFI System Partition with the UKI on it, and one empty
//! partition per storage pool, in the order the configuration declares them.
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
//! | The ESP | **Fixed**: [`ESP`], one gibibyte. The UKI is the whole system and grows with it; a qcow2 stores only what is written, so the room costs nothing on disk |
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
use crate::qcow2::{self, Disk, Extent, Packed};

/// A sector.
const SECTOR: u64 = 512;

/// Where everything is aligned: one mebibyte, in sectors.
const ALIGNMENT: u64 = 2048;

/// The EFI System Partition's size: one gibibyte.
pub const ESP: u64 = 1024 * 1024 * 1024;

/// Where the firmware looks for the program it starts.
const BOOT_FILE: &str = "EFI/BOOT/BOOTX64.EFI";

/// One data partition.
#[derive(Debug, Clone)]
pub struct Data {
    /// Its name in the partition table: the pool's.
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
    /// The data partitions, in the order they go on the disk.
    pub data: Vec<Data>,
}

/// Why a disk could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The UKI does not fit the ESP, or a name does not fit FAT.
    #[error("the EFI System Partition: {0}")]
    Esp(#[from] fat::Error),
    /// The partition table refused the layout.
    #[error("the partition table: {0}")]
    Table(#[from] gpt::Error),
    /// The disk image could not be written.
    #[error("the disk image: {0}")]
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

/// Work out where everything goes.
#[must_use]
pub fn place(data: &[Data]) -> Placed {
    let esp = (ALIGNMENT, ESP / SECTOR);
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

/// Write the disk.
///
/// # Errors
///
/// [`Error`], saying which of the three layers refused: a UKI the ESP cannot
/// hold, a layout the table cannot describe, or a file that could not be
/// written.
pub fn write(layout: &Layout<'_>, out: &mut impl Write) -> Result<Packed, Error> {
    let placed = place(&layout.data);

    // A FAT32 volume of exactly the ESP's size, holding one file. The sizes
    // are the constant above, so the conversion cannot lose anything.
    let esp_sectors = u32::try_from(placed.esp.1).unwrap_or(u32::MAX);
    let esp = fat::write(
        &[File {
            path: BOOT_FILE,
            contents: layout.uki,
        }],
        esp_sectors,
    )?;

    let mut partitions = vec![Partition {
        kind: Kind::EfiSystem,
        guid: layout.esp,
        first: placed.esp.0,
        sectors: placed.esp.1,
        name: "EFI System".to_owned(),
    }];
    for (partition, (first, sectors)) in layout.data.iter().zip(&placed.data) {
        partitions.push(Partition {
            kind: Kind::LinuxData,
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

    // The data partitions are not extents at all: they are empty, and an empty
    // stretch of a qcow2 is one it does not store.
    let back = (placed.sectors - gpt::Written::reserved_at_the_end()) * SECTOR;
    Ok(qcow2::write(
        &Disk {
            sectors: placed.sectors,
            extents: &[
                Extent {
                    at: 0,
                    bytes: &table.front,
                },
                Extent {
                    at: placed.esp.0 * SECTOR,
                    bytes: &esp,
                },
                Extent {
                    at: back,
                    bytes: &table.back,
                },
            ],
        },
        out,
    )?)
}
