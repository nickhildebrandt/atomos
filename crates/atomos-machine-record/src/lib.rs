// SPDX-License-Identifier: Apache-2.0

//! The ESP's machine record (decision 0304 §3, roadmap M7.61): what of a
//! machine lies on its boot partitions and nowhere else -- its ID, its
//! settings as installed, the vault's seal and wraps, the sealed SSH host
//! key, the updater's notes, the machine's selections -- and the intent of
//! the ESP's content -- every file its FAT tree must hold and atomos's
//! `Boot####` entry --, kept in two copies on every ESP of the boot set,
//! outside the FAT tree ([`region`]).
//!
//! Each copy is a generation of typed, bounded entries ([`entry`],
//! [`record::Record`]) under a checksum, a tag and an anchor ([`copy`]): the
//! checksum holds it against an accident before the vault opens, the tag --
//! HMAC-SHA-256 under a key the vault derives -- against a forgery after
//! it, and the anchor -- a count of the record's counter in the TPM, by
//! `atomos_ledger::anchor`, the one anti-rollback protocol of atomos --
//! against an older copy put back. Which copy counts, by who reads, is
//! [`chosen`]'s; what PID 1 hands the vault's opener of it, [`handed`]'s;
//! the order of a write's steps, [`mod@write`]'s. Every path the
//! intent names is one atomos's FAT writers write, by the one rule of a
//! name on FAT (`atomos_fat::names`); the record's room on an ESP is the
//! one geometry of the FAT writer's (`atomos_fat::write::Room`).
//!
//! The one reader and writer of the format (C-TECHNOLOGIES-1), linking no
//! cryptography and no TPM: PID 1 reads the record before the vault
//! opens, hashing by the kernel, so that the digest, the tag's verdict and
//! the anchor's are handed to this crate, never computed by it.
//!
//! A record written as a copy and read back from its region:
//!
//! ```
//! use atomos_machine_record::copy::{Header, Message, Parsed};
//! use atomos_machine_record::entry::{Entry, File};
//! use atomos_machine_record::record::Record;
//! use atomos_machine_record::region::Region;
//!
//! let esp = [0xA5; 16];
//! let mut record = Record::new();
//! record.put(Entry::File(File::MachineId, b"0123456789abcdef0123456789abcdef\n".to_vec()))?;
//! let header = Header { partition: esp, generation: 1, anchored: Some(0) };
//! let message = Message::of(&header, &record)?;
//! // The writer's SHA-256 and the vault's tag; stand-ins here.
//! let (checksum, tag) = ([0x11; 32], [0x22; 32]);
//! let mut region = message.sealed(checksum, tag);
//! region.resize(1 << 20, 0);
//!
//! let parsed = Parsed::read(&region, esp)?;
//! assert_eq!(parsed.header(), header);
//! // The reader's SHA-256 of `parsed.message()`, which is the writer's.
//! let copy = parsed.checked(checksum)?;
//! assert_eq!(copy.record().file(File::MachineId).map(<[u8]>::len), Some(33));
//! assert_eq!(Region::Reserved.within(1 << 30)?, 256 << 10..4 << 20);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod chosen;
pub mod copy;
pub mod entry;
pub mod handed;
pub mod record;
pub mod region;
pub mod write;
