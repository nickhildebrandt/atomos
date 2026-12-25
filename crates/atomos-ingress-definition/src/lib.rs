// SPDX-License-Identifier: Apache-2.0

//! The XDP ingress program's one definition (decision 0086): what the
//! build, the program's units and the test daemon share of it, as data and
//! readers, with no call to the kernel. The build compiles the program's
//! sources ([`layout::SOURCES`]) and writes the attachments the units start
//! it with ([`attachment::Attachment`]), and the units by their names
//! ([`units`]); `atomos-ingress`, the loader those units run, reads the
//! same attachments, budgets, layout and leases; the test daemon asks the
//! machine for what they name; and the fuzz targets feed the readers.
//! Nothing here loads or attaches anything, so the configuration and the
//! build link none of the loader.
//!
//! A network's attachment, read as its unit's command line gives it, and
//! what the loader sets its interface to:
//!
//! ```
//! use atomos_ingress_definition::attachment::{self, Protection};
//!
//! let lan = attachment::read("1:lan=early,dhcp@192.168.10.0")?;
//! assert!(lan.protections.contains(&Protection::Dhcp));
//! assert_eq!(lan.bits(), 0b011);
//! println!("{} is set to {:#05b}", lan.interface, lan.bits());
//! # Ok::<(), attachment::Error>(())
//! ```
//!
//! - [`attachment`]: the protections, a network's attachment and its
//!   reader.
//! - [`budgets`]: the rates the program holds DHCP, broadcast and
//!   multicast to, per source, per network and in total.
//! - [`layout`]: every name and number the C program and its loader share,
//!   the sources, and where the program, its maps and its links are pinned.
//! - [`leases`]: the clients that hold a lease, read from Kea's lease file.
//! - [`protected`]: what each network's unit states.
//! - [`units`]: the names the build and the units share.

#![forbid(unsafe_code)]

pub mod attachment;
pub mod budgets;
pub mod layout;
pub mod leases;
pub mod protected;
pub mod units;
