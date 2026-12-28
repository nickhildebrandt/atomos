// SPDX-License-Identifier: GPL-3.0-or-later

//! The System Monitor's model, without a screen: what GNOME System Monitor
//! (`main` at d464bed8) decides without GTK, ported to Rust, and the kernel
//! read in place of libgtop.
//!
//! Upstream decides these inside its widgets and asks libgtop for the
//! machine; here each is a value or a pure function the program
//! (`atomos-system-monitor`) asks, tested without a display:
//!
//! - what the kernel writes: the [`proc`] files' parsers, each a pure
//!   `read`, and the [`accounts`]' names;
//! - one look at the machine, a [`sample`], and the [`reader`] that takes
//!   it -- the one module that makes system calls;
//! - the Processes page's [`processes`], the [`signal`]s a person sends
//!   them and who may, their [`priority`] in words, the table's [`smooth`]
//!   refresh, a process's [`open_files`], the Resources page's
//!   [`resources`] and the File Systems page's [`file_systems`];
//! - the [`text`] of every message, untranslated;
//! - what the program is started with: its [`command_line`], the page to
//!   show.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod command_line;
pub mod file_systems;
pub mod open_files;
pub mod origin;
pub mod priority;
pub mod proc;
pub mod processes;
mod ratio;
pub mod reader;
pub mod resources;
pub mod sample;
pub mod signal;
pub mod smooth;
pub mod text;
