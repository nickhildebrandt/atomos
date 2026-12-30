// SPDX-License-Identifier: Apache-2.0

//! The node's listener of the instance channel (decision 0374, roadmap
//! M11.18) -- as a library its program runs and its tests hold to their
//! rules.
//!
//! A virtual machine instance of atomos's own cluster proves its identity
//! to its node's issuer over vsock (research stateless-ha section 4.2).
//! The issuer holds the rights -- the node's TPM, the cluster's view of
//! the instances on the node, the certificates -- and reads nothing a guest
//! wrote before this listener did. The listener is the one process of the
//! node that hears a guest: it holds no device, no credential and no
//! privilege; systemd binds its port, below 1024, and hands it the socket.
//! For each connection it:
//!
//! - takes the context ID the host's kernel reported at the connection,
//!   and refuses a peer that is no instance ([`program::attributed`]);
//! - reads each request the instance sends as a whole frame of the
//!   channel's format, refusing anything else before the issuer sees it
//!   ([`relay::request`]);
//! - asks the issuer for it over the issuer's Varlink interface, as from
//!   that context ID, and hands back the reply as the channel's answer,
//!   held to the frame's bounds ([`relay::Relay::advanced`]).
//!
//! - [`relay`]: one connection's exchange, which never waits.
//! - [`exchange`]: an exchange as a source of the program's loop, waited
//!   for by its sockets' readiness within its deadline.
//! - [`program`]: the socket, accepted from on the one serving core's loop
//!   (atomos-serving), each connection admitted to the census within the
//!   bounds and its exchange on the same loop, and the journal.

#![forbid(unsafe_code)]

pub mod exchange;
pub mod program;
pub mod relay;
