// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): the head of an HTTP answer as the TLS checker reads it, from a
//! server under test that may send anything ([`head`]), a TCP segment as
//! the prober reads it off a network's wire, from anybody ([`segment`]),
//! a DNS message on a stream as the world's resolvers read it, from
//! any client ([`framed`]), and what a desktop session's claims read of the
//! machine's files: a desktop entry or a `mimeapps.list` ([`keyfile`]) and
//! a page of the manual ([`manual`]); a kernel setting's name, as a
//! claim, a breaker and the prober name one ([`setting`]); and a
//! configuration file of systemd's with its drop-ins, as systemd reads it
//! ([`configuration`]).
//! The rest is the program's, `src/main.rs`, and no crate can link it. The
//! checker's handshake, which offers what the policy refuses, is
//! atomos-cryptography's `tls::audit`, behind the feature `audit` that this
//! program alone enables (decision 0074).

#![forbid(unsafe_code)]

pub mod configuration;
pub mod framed;
pub mod head;
pub mod keyfile;
pub mod manual;
pub mod segment;
pub mod setting;
