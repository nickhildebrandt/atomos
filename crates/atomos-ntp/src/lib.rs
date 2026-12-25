// SPDX-License-Identifier: Apache-2.0
//
// Follows statime-ntp 2.0.0's src/lib.rs (ntp-proto 1.9.0's, before its
// upstream, ntpd-rs, was renamed Statime), by the ntpd-rs and Statime
// contributors (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0 OR
// MIT (ATTRIBUTION.md).

//! The Network Time Protocol as atomos keeps time by it (decision 0153):
//! adopted from ntp-proto 1.9.0, the protocol core of ntpd-rs (now
//! Statime, whose statime-ntp 2.0.0 its protocol half follows), as atomos
//! code, trimmed to an NTS client of NTP version 4, and a server of atomos's
//! own beside it.
//!
//! - [`packet`]: NTP version 4's packet with NTS's extension fields, its request
//!   written and its answer read and authenticated;
//! - [`key_exchange`]: NTS's key exchange, its records written and read,
//!   with no TLS of its own;
//! - [`server`]: the server's half -- the cookies and the keys they are
//!   sealed under, the key exchange's request read and answered, and an
//!   NTP request answered over NTS or plain;
//! - [`source`]: a server's source, asked at its poll interval, and the
//!   hypervisor's clock, read directly;
//! - [`system`] and [`algorithm`]: every source's Kalman filter, the
//!   selection of those that agree -- counted by operator, the owner's
//!   quorum rule (decision 0207) -- and what the clock is told;
//! - [`configuration`], [`time`] and [`identifiers`]: what the caller says,
//!   and how NTP counts time and names a reference.
//!
//! Nothing here has a socket, a clock, a file or a thread: the time
//! service, `atomos-time`, does the TLS, the network and the clock, and
//! hands what comes and goes through these types. Its cryptography is
//! `atomos-cryptography`'s, on OpenSSL (CONTRIBUTING §4).

#![forbid(unsafe_code)]

pub mod algorithm;
pub mod configuration;
mod cookies;
pub mod identifiers;
pub mod key_exchange;
pub mod packet;
pub mod server;
pub mod source;
pub mod system;
pub mod time;
