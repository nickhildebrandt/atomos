// SPDX-License-Identifier: Apache-2.0

//! What the keyring answers once its vault is open, apart from the program that
//! opens it: NetworkManager's secrets (decision 0032) and the table that says
//! which they are; the machine's runtime vault, what it keeps there, and what
//! it gives the units systemd starts (decision 0033) and the table that says
//! which.
//!
//! A library beside the program so that a test can put the keyring on a bus of
//! its own, with a NetworkManager of its own, and ask it: the program's paths
//! are the image's, and only a file under `tests/` may start the bus (§3).
//! The program is `main.rs`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const VAULT: &str = "/usr/lib/atomos/vault";

pub mod credentials;
pub mod give;
pub mod keep;
pub mod kept;
pub mod networkmanager;
pub mod peer;
pub mod secrets;
