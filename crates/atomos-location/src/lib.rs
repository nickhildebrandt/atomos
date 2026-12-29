// SPDX-License-Identifier: Apache-2.0

//! The atomos location service (decision 0201): where the machine is, for
//! the applications a person granted it -- precisely or approximately --
//! from the sources the project allows, as a library its program runs and
//! its tests and fuzz targets hold to their rules.
//!
//! - [`position`]: a place on the Earth and the radius around it.
//! - [`accuracy`]: the levels an application asks for, and the grant that
//!   caps them.
//! - [`access_point`]: the access points a scan saw, and which may leave.
//! - [`lookup`]: the Geolocation API that beaconDB and Google answer.
//! - [`ranking`]: which source a position comes from.
//! - [`coarsening`]: an approximate position, as no averaging undoes it.
//! - [`settings`]: what the build tells the service.
//! - [`interface`]: `de.ts13.atomos.Location`, the Varlink interface the
//!   desktop's portal and shell call.
//! - [`service`]: the sessions, the uses and the lookups, decided.
//! - [`asking`]: a lookup asked over HTTPS.
//! - [`journal`]: the messages more than one place says.
//! - [`program`]: the socket, the connections, the lookups' thread and the
//!   offset kept.
//! - [`command_line`]: its command line's tree, by which the program reads
//!   its words.
//!
//! The library is the program's, for its tests and fuzz targets, and for
//! `atomos-modules`, which writes [`settings`] into an image.

#![forbid(unsafe_code)]

pub mod access_point;
pub mod accuracy;
pub mod asking;
pub mod coarsening;
pub mod command_line;
pub mod interface;
pub mod journal;
pub mod lookup;
pub mod position;
pub mod program;
pub mod ranking;
pub mod service;
pub mod settings;

/// The credential the keyring gives its unit, in the directory systemd
/// names in `$CREDENTIALS_DIRECTORY`: the key of a service that takes one.
pub const CREDENTIAL: &str = "key";

/// How it introduces itself to a service: beaconDB asks every client to
/// name itself; a program's name and version, nothing of the machine's.
pub const USER_AGENT: &str = concat!("atomos-location/", env!("CARGO_PKG_VERSION"));
