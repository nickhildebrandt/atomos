// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The server's half of NTS and NTP (RFC 8915, RFC 5905), written for
//! atomos -- ntp-proto's server is not taken (decision 0153) -- and pure as
//! the rest of the crate: it takes bytes and moments and gives bytes.
//! `atomos-time serve` holds the sockets, the TLS and the clock.
//!
//! - [`cookie`]: the master keys, rotated and forgotten, and the cookies
//!   sealed under them in RFC 8915 section 6's format;
//! - [`key_exchange`]: a client's request of the key exchange read, and the
//!   answer or the error written (section 4);
//! - [`request`]: an NTP request read and answered, over NTS with new
//!   cookies (section 5.7), refused with NTS's negative acknowledgement, or
//!   plain for a device that speaks no NTS (Q-263).

pub mod cookie;
pub mod key_exchange;
pub mod request;
