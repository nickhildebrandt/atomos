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
//! - [`judged`]: the one comparison of the two;
//! - [`redundancy`]: how many of its disks a pool survives by the standard,
//!   for its members' medium and count, and the layout that keeps a number
//!   -- the one table `validate`, the installation's plan and the pools'
//!   creation read.
//!
//! ## Why it is a crate of its own
//!
//! The build side derives requirements and the target side holds an update
//! to them, and §5 lets neither reach the other: no crate both may reach
//! held the responsibility (§5d rule 28). It depends on nothing of this
//! project, and on nothing that reaches a process or the network: what it
//! reads, it reads under a root it is handed, and the processor's answer to
//! CPUID.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod capability;
pub mod cpuid;
pub mod cpulist;
pub mod inventory;
pub mod judged;
pub mod level;
pub mod redundancy;
pub mod requirements;
pub mod sysfs;
pub mod transport;
