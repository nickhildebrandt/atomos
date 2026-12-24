// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): the head of an HTTP answer as the TLS checker reads it, from a
//! server under test that may send anything ([`head`]), a TCP segment as
//! the prober reads it off a network's wire, from anybody ([`segment`]),
//! a DNS message on a stream as the world's resolvers read it, from
//! any client ([`framed`]), and what a desktop session's claims read of the
//! machine's files: a page of the manual ([`manual`]). Its desktop entries
//! and `mimeapps.list` are read by the one reader of their format,
//! `atomos-desktop-entry` (decision 0342).
//! The rest is the program's, `src/main.rs`, and no crate can link it. The
//! checker's handshake, which offers what the policy refuses, is
//! atomos-cryptography's `tls::audit`, behind the feature `audit` that this
//! program alone enables (decision 0074).

#![forbid(unsafe_code)]

pub mod framed;
pub mod head;
pub mod manual;
pub mod segment;
