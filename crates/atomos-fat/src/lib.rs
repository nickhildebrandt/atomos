// SPDX-License-Identifier: Apache-2.0

//! FAT12, FAT16 and FAT32: atomos's one implementation of them (the owner,
//! D-20261223-0355), after Microsoft's FAT specification (fatgen103).
//!
//! - [`write`](mod@write): a volume written whole, a tree of files or nothing -- the EFI
//!   System Partition firmware reads ([`write::Format::ESP`]), the
//!   installer's medium, and what `mkfs` makes.
//! - [`read`]: a volume read, its directories and files, whoever wrote it.
//! - [`edit`]: a FAT32 volume another made, changed in place in an order a
//!   cut power leaves harmless -- another system's ESP that atomos shares.
//! - [`check`]: a volume checked, read-only and bounded, every finding
//!   typed with its class of damage: what the ESP's healer and a person's
//!   repair read.
//! - [`transaction`]: a FAT32 volume changed by one transaction, the new
//!   tree beside the old and one block switching to it, so that a cut power
//!   leaves the old tree or the new; or laid anew where none reads.
//! - [`crash`]: every state a recorded sequence of writes leaves at a cut,
//!   what a writer's tests hold it to.
//!
//! Beneath them, each once: the boot sector's numbers and the allocation
//! table's entries ([`boot`]), names short and long ([`names`]), a
//! directory's entries and the one walk of a directory ([`entry`]), the
//! moments an entry holds ([`time`]), and what a volume is read from and
//! written to ([`medium`]).
//!
//! No `unsafe`, no process-wide state, no external command: a volume is
//! bytes through a [`medium::Source`] or a [`medium::Medium`], whatever
//! holds them.
//!
//! A FAT16 volume of one file written, read back and checked clean:
//!
//! ```
//! use atomos_fat::boot::{Kind, Sector};
//! use atomos_fat::check::{self, Volume};
//! use atomos_fat::read::Reader;
//! use atomos_fat::write::{self, File, Format, Layout, Room};
//!
//! let files = [File {
//!     path: "EFI/BOOT/BOOTX64.EFI",
//!     contents: b"MZ",
//! }];
//! let layout = Layout {
//!     hidden: 2_048,
//!     sectors: 8_400,
//!     sector: Sector::Bytes512,
//! };
//! let format = Format {
//!     kind: Some(Kind::Fat16),
//!     cluster: Some(512),
//!     label: *b"NO NAME    ",
//!     serial: 1,
//!     room: Room::Whole,
//! };
//! let bytes = write::write(&files, layout, &format)?
//!     .laid()
//!     .ok_or("no room in memory")?;
//! let reader = Reader::open(&bytes, 0, bytes.len() as u64)?;
//! let read = reader.file("efi/boot/bootx64.efi", 1 << 20)?;
//! assert_eq!(read, Some(b"MZ".to_vec()));
//! let volume = Volume {
//!     at: 0,
//!     bytes: bytes.len() as u64,
//!     first: Some(2_048),
//! };
//! assert!(check::check(&bytes, volume)?.clean());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod boot;
pub mod check;
pub mod crash;
pub mod edit;
pub mod entry;
pub mod medium;
pub mod names;
pub mod read;
pub mod time;
pub mod transaction;
pub mod write;
