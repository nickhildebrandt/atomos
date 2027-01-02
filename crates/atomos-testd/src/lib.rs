// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): what an SSH server offers before a key is agreed as the SSH auditor
//! reads it, from a server under test that may send anything ([`kexinit`]),
//! a TCP segment as the prober reads it off a network's wire, from
//! anybody ([`segment`]), and what a desktop session's claims read of the
//! machine's files: a page of the manual ([`manual`]), its desktop entries
//! and `mimeapps.list` being read by the one reader of their format,
//! `atomos-desktop-entry` (decision 0342); and libwayland's log of a
//! client's messages ([`wayland_log`]), which no start of the daemon reads
//! until `read-cost`'s `window:` comes back with 05-fixtureunits2 (roadmap
//! M3.387, "Left"); a kernel setting's name, as a claim, a breaker and the
//! prober name one ([`setting`]).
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
pub mod manual;
pub mod segment;
pub mod setting;
pub mod values;
pub mod wayland_log;
