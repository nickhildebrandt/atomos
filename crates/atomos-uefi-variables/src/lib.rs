// SPDX-License-Identifier: Apache-2.0

//! The firmware's UEFI variables (UEFI 2.10 section 8.2), read and written
//! at one place of atomos: through efivarfs, the kernel's file system of
//! them, which has a file `<name>-<vendor>` for each, reads it as the
//! variable's four bytes of attributes and its data, and hands one write of
//! both to the firmware whole.
//!
//! A variable is a [`Variable`](atomos_uefi_identifiers::Variable) -- its
//! name under its vendor's GUID -- and those atomos asks for are named
//! once, in `atomos-uefi-identifiers`, for efivarfs and atomos's own stub
//! alike. Its value is a [`Value`]: its [`Attributes`] and its data, with
//! the forms of data the variables atomos reads hold. [`Variables`] is
//! efivarfs at a place -- on a machine UEFI started, [`EFIVARS`] -- with
//! the five calls atomos makes of it: [`Variables::read`],
//! [`Variables::make`] -- a variable kept open as [`Held`], to be spent
//! through what made it --, [`Variables::replace`], [`Variables::append`]
//! with an authentication, and [`Variables::delete`]. The kernel lays the
//! immutable flag on every variable it does not know; each call that
//! replaces, appends to or deletes one lifts the flag and lays it again
//! itself, and nothing else of atomos touches it; a flag on a variable the
//! kernel knows is a person's, never lifted: the write is refused
//! ([`Error::Pinned`]). A variable made needs no lifting: it is written,
//! and spent, through the descriptor that made it, which the kernel opened
//! before it laid the flag.
//!
//! A test's writer writes into a `StandIn` (feature `stand-in`, a seam
//! for tests alone): a directory held to the kernel's and the firmware's
//! rules.
//!
//! ```
//! use atomos_uefi_identifiers::Variable;
//! use atomos_uefi_variables::Variables;
//!
//! // efivarfs as a machine's kernel shows `SecureBoot` on: its attributes,
//! // then one byte.
//! let efivarfs = tempfile::tempdir()?;
//! std::fs::write(
//!     efivarfs.path().join(Variable::SECURE_BOOT.file_name()),
//!     [6, 0, 0, 0, 1],
//! )?;
//! let variables = Variables::at(efivarfs.path());
//! let secure_boot = variables
//!     .read(&Variable::SECURE_BOOT)?
//!     .and_then(|value| value.switch());
//! assert_eq!(secure_boot, Some(true));
//! assert_eq!(variables.read(&Variable::SETUP_MODE)?, None);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod efivarfs;
#[cfg(any(test, feature = "stand-in"))]
mod stand_in;
mod value;
mod variables;

#[cfg(any(test, feature = "stand-in"))]
pub use stand_in::StandIn;
pub use value::{Attributes, Truncated, Value};
pub use variables::{Doing, Error, Held, LONGEST_FILE, Variables};

/// Where efivarfs is mounted on a machine UEFI started.
pub const EFIVARS: &str = "/sys/firmware/efi/efivars";
