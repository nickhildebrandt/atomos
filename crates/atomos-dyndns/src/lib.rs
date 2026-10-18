// SPDX-License-Identifier: Apache-2.0

//! The service that keeps the instance's domain pointing at the machine's
//! public address (Q-019, Q-135), as a library its program runs and its tests
//! hold to the protocols: dyndns2 and RFC 2136 signed with TSIG.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod address;
pub mod base64;
pub mod dyndns2;
pub mod settings;
pub mod tsig;
pub mod update;
pub mod wire;

/// The credential the vault's agent gives its unit, in the directory systemd
/// names in `$CREDENTIALS_DIRECTORY`: the password, or the key.
pub const CREDENTIAL: &str = "secret";

/// How it introduces itself to a provider, which Dyn asks to name the maker,
/// the client and its version.
pub const USER_AGENT: &str = concat!("atomos atomos-dyndns/", env!("CARGO_PKG_VERSION"));
