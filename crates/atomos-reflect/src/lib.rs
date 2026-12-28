// SPDX-License-Identifier: Apache-2.0

//! The reflector of multicast DNS and SSDP (decision 0284, roadmap M5.68):
//! on a router, what is announced on one network it provides passed into
//! another only where that network's clients may reach what is announced,
//! and what they ask passed the other way -- one way, along the firewall's
//! allowances, which the build computes into the reflector's table.
//!
//! One program, two instances, `atomos-reflect@mdns.service` and
//! `atomos-reflect@ssdp.service`, each a user of the moment with no
//! capability: the ports 5353 and 1900 are unprivileged, joining a group
//! asks for nothing, and binding a socket to its card asks for nothing
//! since Linux 5.7.
//!
//! A library for what else links it: the program's own `main`, the tests
//! in `tests/`, the fuzz targets `read_reflect_table`, `read_ssdp_message`,
//! `reflect_mdns` and `reflect_ssdp`, and the build's module that writes the
//! table.
//!
//! - [`table`]: the table, written by the build and read here.
//! - [`mdns`]: multicast DNS, filtered record by record.
//! - [`ssdp`]: SSDP's messages read, and filtered by where their devices
//!   are.
//! - [`limit`]: each sender's and each network's budget.
//! - [`serving`]: the sockets, the loop and what is said to the journal.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod limit;
pub mod mdns;
pub mod serving;
pub mod ssdp;
pub mod table;
