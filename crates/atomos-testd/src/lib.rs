// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): what an SSH server offers before a key is agreed as the SSH auditor
//! reads it, from a server under test that may send anything ([`kexinit`]),
//! a TCP segment as the prober reads it off a network's wire, from
//! anybody ([`segment`]), and what a desktop session's claims read of the
<<<<<<< 0f483eae02
//! machine's files: a desktop entry or a `mimeapps.list` ([`keyfile`]) and
//! a page of the manual ([`manual`]); a kernel setting's name, as a
//! claim, a breaker and the prober name one ([`setting`]); a
//! configuration file of systemd's with its drop-ins, as systemd reads it
//! ([`configuration`]); and what a cluster's etcd answers, its members and
//! the other members its streams reach ([`etcd`]), which a claim that
//! takes this server's voter asks first.
||||||| 9cf6fc58702b
//! machine's files: a desktop entry or a `mimeapps.list` ([`keyfile`]) and
//! a page of the manual ([`manual`]); and what a cluster's etcd answers,
//! its members and the other members its streams reach ([`etcd`]), which a
//! claim that takes this server's voter asks first.
=======
//! machine's files: a page of the manual ([`manual`]), its desktop entries
//! and `mimeapps.list` being read by the one reader of their format,
//! `atomos-desktop-entry` (decision 0342); and what a cluster's etcd
//! answers, its members and the other members its streams reach
//! ([`etcd`]), which a claim that takes this server's voter asks first.
>>>>>>> caa90019f4
//! The rest is the program's, `src/main.rs`, and no crate can link it. The
//! checker's handshake, which offers what the policy refuses, is
//! atomos-cryptography's `tls::audit`, behind the feature `audit` that this
//! program alone enables (decision 0074).

#![forbid(unsafe_code)]

pub mod configuration;
pub mod etcd;
pub mod kexinit;
pub mod manual;
pub mod segment;
pub mod setting;
