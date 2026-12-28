// SPDX-License-Identifier: Apache-2.0

//! The drawing tablets' facts: libwacom's descriptions of tablets and
//! styli, read by atomos's one key-file reader out of the archive of
//! libwacom's release this crate carries, made into a database at build
//! time, matched to a device as libwacom matches one, and the facts
//! libinput gave of them through libwacom given by the compositor instead
//! (the coordinator's ruling of 2026-12-26 ~23:10 on the owner's "GLib
//! gone and no function lost"; roadmap M22.705, M22.155).
//!
//! libinput is built without libwacom (`-Dlibwacom=false`), so that
//! neither libwacom nor GLib, GObject and libgudev beneath it are loaded
//! into the compositor. What libinput asked libwacom, the compositor asks
//! this crate:
//!
//! - [`tablet`]: a tablet file read ([`tablet::read`]) -- its matches, its
//!   integration, its features, its pad's buttons, controls, mode switches
//!   and status LEDs;
//! - [`stylus`]: a stylus file read ([`stylus::read`]) -- each stylus's
//!   kind, buttons, eraser and axes, and what a tool of it is to libinput;
//! - [`database`]: the files made into one database, styli resolved, and a
//!   device looked up in it as libwacom looks one up; [`database::carried`]
//!   is the release's, compiled in;
//! - [`pad`]: a pad's mode groups and its buttons' numbers, as libinput
//!   builds them of a description;
//! - [`identity`]: the bus, the matches and the styli's identifiers;
//! - [`code`]: the kernel's event codes a description names;
//! - [`files`]: the files an image installs beside libinput, written of
//!   the database -- libwacom's hardware database, and libinput's quirks of
//!   the tablets taking an AES pen;
//! - [`group`]: the group of a tablet's input device, its pen and its touch
//!   in one, which the program `atomos-tablet-group` gives udev in place of
//!   libinput's `libinput-device-group`.
//!
//! The files are libwacom's, under its licence, the Historical Permission
//! Notice and Disclaimer of the sell variant (`HPND-sell-variant`): the
//! release's archive is held in `data/` with its record, taken in by
//! `cargo xtask build tablets` only as libwacom published it, by its SHA-256
//! (`ATTRIBUTION.md`). The database is generated from the files by
//! `tests/carried.rs`, which reads them out of the archive once its digest
//! is the published one, into one table of constants in `src/carried/`,
//! never written by hand; every file is read at that build: a file that
//! does not read is refused there, at its line, and nothing is read at run
//! time.
//!
//! ```
//! use atomos_drawing_tablets::database;
//! use atomos_drawing_tablets::identity::Bus;
//!
//! // An Intuos4 6x9 on USB, as the kernel announces it.
//! let carried = database::carried();
//! let tablet = carried
//!     .tablet(Some(Bus::Usb), 0x056a, 0x00b9, Some("Wacom Intuos4 6x9"), None)
//!     .expect("libwacom knows the Intuos4 6x9");
//! assert!(tablet.left_handed());
//! assert_eq!(tablet.rings(), 1);
//! ```

#![forbid(unsafe_code)]

mod carried;
pub mod code;
pub mod database;
pub mod files;
pub mod group;
pub mod identity;
pub mod pad;
pub mod stylus;
pub mod tablet;
