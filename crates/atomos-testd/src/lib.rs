// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): what an SSH server offers before a key is agreed as the SSH auditor
//! reads it, from a server under test that may send anything ([`kexinit`]),
//! a TCP segment as the prober reads it off a network's wire, from
//! anybody ([`segment`]), and what a desktop session's claims read of the
//! machine's files: a desktop entry or a `mimeapps.list` ([`keyfile`]) and
//! a page of the manual ([`manual`]); what a cluster's etcd answers,
//! its members and the other members its streams reach ([`etcd`]), which a
//! claim that takes this server's voter asks first; and libwayland's log of
//! a client's messages as `read-cost` times a window's start by it, from any
//! program it starts ([`wayland_log`]).
//! The rest is the program's, `src/main.rs`, and no crate can link it. The
//! checker's handshake, which offers what the policy refuses, is
//! atomos-cryptography's `tls::audit`, behind the feature `audit` that this
//! program alone enables (decision 0074).

#![forbid(unsafe_code)]

pub mod etcd;
pub mod kexinit;
pub mod keyfile;
pub mod manual;
pub mod segment;
pub mod wayland_log;
