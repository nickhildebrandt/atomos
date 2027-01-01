// SPDX-License-Identifier: Apache-2.0

//! linux-firmware as its release describes itself, and which of its files
//! a set of kernel modules asks for (roadmap M24.15; decision 0300, Q-466
//! as amended): the firmware an image carries is exactly what its kernel's
//! drivers name in their `.modinfo` (`atomos_kernel_modules::modinfo`) and
//! what the release's own `WHENCE` keeps for each of them -- never a
//! vendor's whole directory, never a package of a distribution, and never
//! a file `WHENCE` does not list.
//!
//! - [`whence`]: the one reader of `WHENCE` -- every file, every link and
//!   the licence of each.
//! - [`selection`]: what a set of modules asks of it, as far as the
//!   project's consent admits (decision 0118).
//! - [`microcode`]: the one reader of Intel's microcode updates, as the
//!   kernel's early loader reads a file of them.
//! - [`minimum`]: the one reader of the kernel's table of the oldest
//!   acceptable microcode, and a set of updates judged against it as the
//!   kernel judges a running processor (decision 0416 as amended
//!   2027-01-01: no image carries microcode its own kernel calls old).
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use atomos_kernel_firmware::selection::{Admitted, select};
//! use atomos_kernel_firmware::whence;
//! use atomos_kernel_modules::Name;
//!
//! # fn main() -> Result<(), whence::Error> {
//! let catalogue = whence::read(
//!     "Driver: iwlwifi - Intel Wireless Wi-Fi\n\
//!      \n\
//!      File: intel/iwlwifi/iwlwifi-so-a0-gf-a0-89.ucode\n\
//!      Link: iwlwifi-so-a0-gf-a0-89.ucode -> intel/iwlwifi/iwlwifi-so-a0-gf-a0-89.ucode\n\
//!      File: intel/iwlwifi/iwlwifi-so-a0-gf-a0.pnvm\n\
//!      \n\
//!      Licence: Redistributable. See LICENCE.iwlwifi_firmware for details.\n\
//!      SPDX-License-Identifier: LicenseRef-LICENCE.iwlwifi_firmware\n",
//! )?;
//! // The module, with the firmware its .modinfo names.
//! let modules = BTreeMap::from([(
//!     Name::new("iwlwifi"),
//!     vec!["iwlwifi-so-a0-gf-a0-89.ucode".to_owned(), "iwlwifi-so-a0-gf-a0-90.ucode".to_owned()],
//! )]);
//! let selection = select(&catalogue, &modules, Admitted::Proprietary);
//! // Its name, through its link; and what the release keeps for it.
//! assert!(selection.links.contains_key("iwlwifi-so-a0-gf-a0-89.ucode"));
//! assert!(selection.files.contains("intel/iwlwifi/iwlwifi-so-a0-gf-a0.pnvm"));
//! // A name the release lists nothing at is named, never looked for.
//! assert!(selection.unlisted.contains("iwlwifi-so-a0-gf-a0-90.ucode"));
//! // A project that admits free licences alone takes none of it.
//! assert!(select(&catalogue, &modules, Admitted::Free).files.is_empty());
//! # Ok(())
//! # }
//! ```
//!
//! ## Why it is a crate of its own
//!
//! `WHENCE` is a format of its own, another project's, and the crate that
//! owns a format reads it (§5a); the selection is the one place a module's
//! firmware names become files, which the kernel step lays and its tests and
//! claims read back. Intel's microcode updates and the kernel's table of the
//! oldest acceptable ones are two more formats of what the kernel loads as
//! firmware, read here for the same step, which holds the microcode it lays
//! to the table. Of this project it depends on `atomos-kernel-modules` alone,
//! for a module's name as kmod compares one.

#![forbid(unsafe_code)]

pub mod families;
pub mod microcode;
pub mod minimum;
pub mod selection;
pub mod whence;
