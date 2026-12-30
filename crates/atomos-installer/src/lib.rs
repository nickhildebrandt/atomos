// SPDX-License-Identifier: Apache-2.0

//! The installer's core, behind every front end (roadmap M8.18, M8.29):
//! `atomos install` and `atomos installer write` on the command line, and
//! atomos Setup's install program on the machine itself call it, one way.
//!
//! - [`installation`]: the one installation, every hold before anything is
//!   written -- the settings, the disks, the machine's hardware -- and then
//!   the writing, behind every front end;
//! - [`declared`]: what an image declares its installation is held to and
//!   lays out, the file every image carries;
//! - [`attached`]: the disks attached, each found by the one rule of
//!   [`serial::found`] and, where it is not there yet, waited for as the
//!   kernel and udev report it;
//! - [`serial`]: each disk, found or named, held to the serial its settings
//!   name it by;
//! - [`admission`]: a disk admitted to be written, held once to every rule
//!   of the command that writes it -- written over whole, written beside
//!   another system, or that system's ESP -- and opened as what is written;
//! - [`layout`]: each disk laid out by the one layout (decisions 0061,
//!   0133, 0141), its members' GUIDs drawn as it is written (Q-543);
//! - [`device`]: the one writer, onto a device opened once by its own
//!   name, or into a file, past the page cache as `atomos_init::direct`
//!   aligns it (decision 0133);
//! - [`contents`]: what a disk holds before it is written over, read
//!   through what its admission opened; [`erasure`]: what an
//!   installation's disks hold, decided once for all of them -- blank, the
//!   machine installed already, or anything else -- and what a person
//!   confirms before anything they hold is written over;
//! - [`held`]: a file written from, held to what it held when verified;
//! - [`firmware`]: the boot entries written into the firmware (decision
//!   0102);
//! - [`install`]: each step of an installation's disks -- held to what
//!   they must hold, written, read back and started.
//!
//! It runs on the target as well as on the build PC, so it depends on
//! nothing from the build side (§5): what it knows of a configuration is
//! what the image declares ([`declared`]).
//!
//! ## Example
//!
//! A disk found by the serial its settings name it by, as udev links it in
//! `/dev/disk/by-id` -- here in a directory of the test's own:
//!
//! ```
//! use atomos_installer::serial::{self, Sources};
//!
//! let root = tempfile::tempdir()?;
//! let (by_id, devices) = (root.path().join("by-id"), root.path().join("block"));
//! std::fs::create_dir(&by_id)?;
//! let disk = root.path().join("sdb");
//! std::fs::write(&disk, b"")?;
//! std::os::unix::fs::symlink(&disk, by_id.join("ata-CT250_S1"))?;
//! let sources = Sources {
//!     by_id: &by_id,
//!     devices: &devices,
//! };
//! assert_eq!(serial::found("S1", &sources)?, Some(disk.canonicalize()?));
//! assert_eq!(serial::found("S2", &sources)?, None);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod admission;
pub mod attached;
pub mod contents;
pub mod declared;
pub mod device;
pub mod erasure;
mod error;
pub mod firmware;
pub mod held;
pub mod install;
pub mod installation;
pub mod layout;
pub mod serial;

pub use error::Error;
