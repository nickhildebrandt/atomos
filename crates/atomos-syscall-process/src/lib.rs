// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6 by Dan Gohman and the rustix
// contributors, under the Apache License 2.0, as this crate's
// ATTRIBUTION.md records; the code is atomos's own, as decision 0125
// records.

//! A process's own system calls, beneath atomos-syscall: the error number a
//! call fails with, the signals a process notes and sends, the process
//! groups and children it ends and waits for, the orphans it reaps, the
//! parent whose end it hears, its mask of permissions, its terminal, the
//! locks it holds on files ([`locked`]), a file opened beneath a
//! directory through no symbolic link ([`fs`]), the namespaces its thread
//! leaves ([`thread`]), and a network card's index and flags, read and set
//! by its name ([`netdevice`]) -- the loopback of a network of its own
//! brought up (decision 0200).
//!
//! It is the part of atomos-syscall that the CI's driver and atomos-output
//! link, moved here with its raw module and SAFETY comments unchanged, so
//! that the driver builds while atomos-syscall does not -- a commit may hold
//! code that does not build (decision 0059), and the commit-msg hook must
//! still commit it. atomos-syscall depends on this crate, and a caller of
//! these calls depends on it too and names them here (§5d rule 11): each
//! call is made here, and only here.
//!
//! The rules are atomos-syscall's: every `unsafe` block is in the
//! [`raw`](self) module, one call each, under the preconditions that module
//! names; no function is `unsafe` to call; each is named for the system
//! call it makes, as its manual page names it.

#![deny(unsafe_code)]

mod errno;
pub mod fs;
pub mod locked;
pub mod netdevice;
pub mod process;
mod raw;
pub mod termios;
pub mod thread;

pub use errno::Errno;
