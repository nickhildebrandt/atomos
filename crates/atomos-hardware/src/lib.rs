// SPDX-License-Identifier: Apache-2.0

//! The hardware an image needs and a machine has (Q-289, Q-318, Q-343, the
//! owner's decision of 2026-12-16): one place in the code for both, so that
//! the build, the installer, the updater on the machine and `atomos doctor`
//! judge a machine by one comparison.
//!
//! - [`requirements`]: what an image needs, at its minimum and its
//!   recommended level -- derived from its configuration by
//!   `atomos_config::requirements`, carried in its build's record and
//!   signed in its manifest, as two lines this module writes and reads;
//! - [`capability`]: what a processor and a platform can do, by name;
//! - [`inventory`]: what a machine has, read from what its kernel says
//!   ([`sysfs`] and [`cpulist`] read the kernel's files) and what its
//!   processor answers ([`cpuid`]);
//! - [`transport`]: what carries a disk, fixed in the machine or not -- the
//!   one definition the pools, the installer and the inventory share;
//! - [`fact`]: what a reading is -- known, not reported, unread, or a
//!   virtual machine's host's -- so that nothing is judged on less than a
//!   known fact;
//! - [`judged`]: the one comparison of the two, with the rules of
//!   [`fitness`] beyond the dimensions -- the processor's flaws
//!   ([`vulnerability`]), judged only on a machine of its own
//!   ([`hypervisor`]);
//! - [`devices`]: the devices a configuration may use, and which of them
//!   the system that runs has no driver for, by the image's driver tables
//!   ([`drivers`], the one reader of them, which decision 0310's choice of
//!   a USB interface's driver reads too);
//! - [`parts`]: what each part of a machine is -- maker, model, serial,
//!   firmware -- the record of its hardware every machine keeps and what
//!   changed between two of them (Q-594, M17.3), with the two structures
//!   of the firmware's it reads, [`smbios`]'s memory devices and
//!   [`signatures`]' Secure Boot databases;
//! - [`memory`]: a share of the memory the machine has, which the kernel's
//!   tables an image sizes by it -- the ARC, the connection table -- are
//!   given at every start.
//!
//! ## Why it is a crate of its own
//!
//! The build side derives requirements and the target side holds an update
//! to them, and §5 lets neither reach the other: no crate both may reach
//! held the responsibility (§5d rule 28). It depends on nothing of this
//! project but the one reader of the kernel's module tables
//! (`atomos-kernel-modules`, pure as it is), and on nothing that reaches a
//! process or the network: what it
//! reads, it reads under a root it is handed, and the processor's answer to
//! CPUID; the one cryptography library's SHA-256, which [`parts`] takes a
//! digest with, it is handed by its caller.

#![forbid(unsafe_code)]

pub mod capability;
pub mod cpuid;
pub mod cpulist;
pub mod devices;
pub mod drivers;
pub mod fact;
pub mod fitness;
pub mod hypervisor;
pub mod inventory;
pub mod judged;
pub mod level;
pub mod memory;
pub mod parts;
pub mod requirements;
pub mod signatures;
pub mod smbios;
pub mod sysfs;
pub mod transport;
pub mod vulnerability;
