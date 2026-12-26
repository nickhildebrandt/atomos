// SPDX-License-Identifier: Apache-2.0

//! The atomos RADIUS server (decision 0390; roadmap M18.16): atomos's own,
//! EAP-TLS alone (Q-348), over RADIUS/TLS 1.3 with RADIUS/1.1, and nothing
//! else.
//!
//! - [`program`]: the process -- the stream sockets systemd hands it, the
//!   certificate, key and authorities systemd's credentials hold, a thread
//!   for each socket. It binds nothing and holds no capability: RADIUS/TLS's
//!   port, 2083, is above 1024, and its socket is systemd's. Its sockets are
//!   stream sockets alone: [`program::Listeners`] holds no other kind, so
//!   that no RADIUS over UDP can be served, the historic form a forged
//!   answer breaks (CVE-2024-3596).
//! - [`serving`]: each connection on a thread of its own, the connections
//!   at once and those of one address bounded, its handshake within
//!   [`serving::HANDSHAKE_WITHIN`], each packet whole within
//!   [`serving::IDLE`] of the last, every packet read whole by its Length
//!   ([`atomos_radius::framing`]) and answered in its order.
//! - [`answering`]: what each request is answered with: Status-Server by
//!   the server, an Access-Request by the [`answering::Authentication`] it
//!   is built with, a request of a service it does not serve with
//!   Protocol-Error, a packet that answers nothing discarded.
//! - [`journal`]: what it says, each line held to the journal's limit.
//! - [`slots`]: the connections it runs at once, in all and of one
//!   address -- the server's own until the census of the socket services
//!   (`atomos_serving::Caps`) counts by address as well as by user.
//!
//! EAP-TLS -- RFC 5216 and RFC 9190, the method an Access-Request's EAP is
//! judged by -- is the second part of roadmap M18.16; until it is built,
//! the server's authentication is [`answering::Refusing`], which accepts
//! nobody.

#![forbid(unsafe_code)]

pub mod answering;
pub mod journal;
pub mod program;
pub mod serving;
pub mod slots;
