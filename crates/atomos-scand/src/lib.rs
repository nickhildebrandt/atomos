// SPDX-License-Identifier: Apache-2.0

//! The atomos scan service (decision 0224): the one owner of every scanner
//! the machine reaches, serving the desktop's apps over Varlink as
//! `org.atomos.Scanner`. The program is `src/main.rs`; this library holds
//! what its tests and the fuzz target `read_scanner_call` must link.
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
//! - [`usb`]: the scanners on the machine's USB, eSCL over IPP over USB --
//!   the owner's Canon `LiDE 400` among them -- found as sysfs lists them
//!   and reached over their interfaces.
//!
//! What the service does not do yet, by the roadmap's rows: plain eSCL to
//! a peer the configuration names as an exception (DQ-14); and the caller
//! judged by its unit and its session (`atomos-peer`, M22.2), which SC-10
//! asks of a scan from a device on USB.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod found;
pub mod interface;
pub mod keys;
pub mod service;
pub mod serving;
pub mod usb;
pub mod usb_scanners;
