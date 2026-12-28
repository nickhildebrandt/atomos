// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): what an SSH server offers before a key is agreed as the SSH auditor
//! reads it, from a server under test that may send anything ([`kexinit`]),
//! a TCP segment as the prober reads it off a network's wire, from
//! anybody ([`segment`]), and what a desktop session's claims read of the
//! machine's files: a page of the manual ([`manual`]), its desktop entries
//! and `mimeapps.list` being read by the one reader of their format,
//! `atomos-desktop-entry` (decision 0342); and libwayland's log of a
//! client's messages as `read-cost` times a window's start by it, from any
//! program it starts ([`wayland_log`]); and the record of what a start
//! wrote beside the image, which the daemon writes as it starts and reads
//! as a claim asks, from `/run`, where a crash may leave it cut short
//! ([`start_written`]).
//! The rest is the program's, `src/main.rs`, and no crate can link it. The
//! checker's handshake, which offers what the policy refuses, is
//! atomos-cryptography's `tls::audit`, behind the feature `audit` that this
//! program alone enables (decision 0074).

#![forbid(unsafe_code)]

pub mod kexinit;
pub mod manual;
pub mod segment;
pub mod start_written;
pub mod wayland_log;
