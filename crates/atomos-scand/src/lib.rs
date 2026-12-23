// SPDX-License-Identifier: Apache-2.0

//! The atomos scan service (decision 0224): the one owner of every scanner
//! the machine reaches, serving the desktop's apps over Varlink as
//! `org.atomos.Scanner`. The program is `src/main.rs`; this library holds
//! what its tests and the fuzz target `read_scanner_call` must link, and
//! what atomos-modules reads to write the service's unit and the
//! firewall's opening for its browse: the local networks and multicast DNS
//! groups it reaches ([`found::LOCAL_NETWORKS`], [`found::MDNS_GROUPS`],
//! of [`found::Prefix`] and [`found::Group`]) and the most threads it runs
//! ([`serving::MOST_THREADS`]) -- one source for each, so that the unit
//! holds the program to what the program does -- and, in its tests, where
//! the program and its socket are ([`serving::PROGRAM`],
//! [`serving::SOCKET`]), which the configuration's own names are held
//! equal to.
//!
//! - [`interface`]: the interface's description, and a call read into the
//!   request it is, every parameter held to its type and bound.
//! - [`found`]: the scanners a DNS-SD browse found, one for each device,
//!   TLS preferred, on the local network alone.
//! - [`keys`]: the keys people confirmed for scanners, kept by the service.
//! - [`service`]: each call made into the eSCL a scanner speaks, and each
//!   failure into the interface's error; a scan streamed page by page,
//!   each page a pipe.
//! - [`serving`]: systemd's socket, a thread for each connection, and the
//!   process's end once nobody asks.
//!
//! What the service does not do yet, by the roadmap's rows: eSCL over
//! IPP-USB, the owner's Canon `LiDE 400` among the devices it serves; plain
//! eSCL to a peer the configuration names as an exception (DQ-14); and the
//! caller judged by its unit and its session (`atomos-peer`, M22.2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod found;
pub mod interface;
pub mod keys;
pub mod service;
pub mod serving;
