// SPDX-License-Identifier: Apache-2.0

//! The router's resolver served over TLS (Q-634, RFC 7858), as a library its
//! program runs and its tests hold to the protocols.
//!
//! Unbound binds its ports only when it starts, and a port of TLS without
//! its key answers in the clear (measured on Unbound 1.26.3, 2026-12-28):
//! so Unbound itself never serves port 853. This service does, in a process
//! of its own that alone waits for the keyring -- as the time service's
//! server does for NTS -- while Unbound answers on port 53 from the boot on,
//! whatever the vault does (decision 0152 §7). Each query read over TLS
//! is handed to Unbound over a connection of the loopback that
//! begins with the client's address ([`proxy`], PROXY v2), which Unbound
//! takes for the asker's: its access control and its views answer as they
//! answer the same client on port 53 (measured the same day). [`relay`]
//! carries a connection's queries and answers; [`serve`] accepts them;
//! [`peer`] proves each connection to Unbound reached Unbound's account
//! before a byte of it is sent. [`command_line`] is its command line's
//! tree, by which its program reads its words and answers `--help` and
//! `--version` (D-20261223-0659-4).

#![forbid(unsafe_code)]

pub mod command_line;
pub mod peer;
pub mod proxy;
pub mod relay;
pub mod serve;

/// The certificate's file among systemd's credentials: the server's own,
/// then the chain above it, PEM, as the keyring issues it.
pub const CERTIFICATE: &str = "dns.pem";

/// The key's file among systemd's credentials, PEM.
pub const KEY: &str = "dns.key";
