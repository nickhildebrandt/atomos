// SPDX-License-Identifier: Apache-2.0

//! The atomos command line: its grammar, the manual pages written from it,
//! and its run -- everything `atomos` does once clap has parsed the words
//! it was given. The program, `src/main.rs`, parses and hands over to
//! [`program::run`] (M3.40, the program shape of roadmap M3.85), so that
//! every command's work is a library's, reached by its tests as by the
//! program. `cargo xtask manual` links the grammar, [`command_line`], to
//! render the manual's command reference and hold it and the manual pages
//! to the parser; the pages themselves are written by the program, `atomos
//! __manual`, which the Debian package is made with (decision 0071): the
//! pages of a build are that build's.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod examples;
pub mod man;
pub mod program;

mod admin;
mod approve;
mod authorities;
mod brake;
mod build;
mod cache;
mod claiming;
mod derived;
mod diff;
mod dns;
mod doc;
mod doctor;
mod fetching;
mod format;
mod git_signing;
mod init;
mod install;
mod installer;
mod journal;
mod key;
mod lock;
mod machine;
mod material;
mod module;
mod peers;
mod placing;
mod protection;
mod publish;
mod reach;
mod reading;
mod recipes;
mod register;
mod restore;
mod scan;
mod shipped;
mod slot;
mod ssh_hosts;
mod testing;
mod validate;
mod vault;
