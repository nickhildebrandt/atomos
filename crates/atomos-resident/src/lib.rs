// SPDX-License-Identifier: Apache-2.0

//! The service that keeps the way to sleep and back in memory (decision
//! 0400).
//!
//! A disk may sleep where the kernel cannot see it: the test laptop's USB
//! SSD answered its first read after 45 idle minutes in about 880 ms, and a
//! lid closed while one page of the way to sleep was not in memory waited
//! that long before the machine froze (2026-12-26). Every file that way
//! reads -- the programs systemd starts for it and the libraries they load,
//! the login manager's, PID 1's and the system bus's, the units and the
//! configuration they read -- is listed by the image's build
//! (`atomos-engine`'s `resident`), and this program holds each: open, which
//! keeps its name and its inode in the kernel's caches, and mapped and
//! locked, which keeps every page of it in memory whoever else reads it.
//! It holds them until it ends, and does nothing else: it reads no disk
//! after its start, and the machine's own steps to sleep are systemd's.
//!
//! A library for what else links it: the program's own `main`, its tests,
//! the fuzz target `read_resident_list`, and the build that writes the list.
//!
//! - [`list`]: the list, written by the build and read here.
//! - [`held`]: each file of it opened, mapped and locked.

#![forbid(unsafe_code)]

pub mod held;
pub mod list;
