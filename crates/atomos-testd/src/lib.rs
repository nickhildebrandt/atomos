// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): what an SSH server offers before a key is agreed as the SSH auditor
//! reads it, from a server under test that may send anything ([`kexinit`]),
//! a TCP segment as the prober reads it off a network's wire, from
//! anybody ([`segment`]), and what a desktop session's claims read of the
//! machine's files: a desktop entry or a `mimeapps.list` ([`keyfile`]) and
//! a page of the manual ([`manual`]).
//!
//! What the tests of every starter of the daemon read its words with --
//! the claims' scripts atomos-config writes, the unit atomos-test-image
//! lays, the QEMU tests' (CONTRIBUTING "A crate" rule 4): its command
//! line's tree ([`command_line`]) and the kinds of the words it reads
//! ([`values`]).
//!
//! The rest is the program's, `src/main.rs`, and no crate can link it. The
//! checker's handshake, which offers what the policy refuses, is
//! atomos-cryptography's `tls::audit`, behind the feature `audit` that this
//! program alone enables (decision 0074).

#![forbid(unsafe_code)]

pub mod command_line;
pub mod kexinit;
pub mod keyfile;
pub mod manual;
pub mod segment;
pub mod values;
