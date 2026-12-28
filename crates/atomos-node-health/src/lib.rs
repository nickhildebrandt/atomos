// SPDX-License-Identifier: Apache-2.0

//! The health part of the agent every machine runs (Q-366, roadmap M7.16,
//! decision 0256 §6): the machine's hardware watched in Rust, in place of
//! the `/bin/sh -c` watches every image carried, as a library its program
//! and its integration tests link. A temperature is judged by the runtime
//! catalogue's check (`atomos_catalogue::runtime::evaluate`), and the
//! verdict told to systemd in the catalogue's words, which the claims of a
//! test image read back without linking the watch.
//!
//! - [`observation`]: what the sensors and the memory controllers say at
//!   one moment, read through `atomos-hardware`, the one reader of them;
//! - [`verdict`]: what changed between two moments, said once, and the
//!   verdict in a line;
//! - [`kernel`]: what wakes the watch -- the kernel's announcements, an
//!   alarm's notification, a timer of the boot clock;
//! - [`kept`]: the last moment, kept over a restart of the unit;
//! - [`program`]: the run.
//!
//! **A program of its own beside `atomos-node`.** The agent's other part
//! ships the journal over TLS and links OpenSSL, Zstandard and XZ for it
//! (roadmap M7.5); the watch runs on every machine, with no network, as one
//! job with its own least privilege, and links the C library and
//! `libgcc_s` alone (the `libraries` its crate declares, which the
//! release's bytes are held to). The table of programs gives each package one program
//! (`crates/atomos-programs`), so the part is a package, named for the
//! agent it is a part of.
//!
//! # Example
//!
//! ```
//! use atomos_catalogue::runtime::health::SENSORS_WITHIN;
//! use atomos_node_health::observation::Observed;
//! use atomos_node_health::verdict;
//!
//! // A machine with no sensor past a limit and no memory error.
//! let nothing = Observed::default();
//! assert_eq!(verdict::changes(&nothing, &nothing).len(), 0);
//! assert!(verdict::status(&nothing).starts_with(SENSORS_WITHIN));
//! ```

#![forbid(unsafe_code)]

pub mod kept;
pub mod kernel;
pub mod observation;
pub mod program;
pub mod verdict;
