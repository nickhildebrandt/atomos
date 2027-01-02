// SPDX-License-Identifier: Apache-2.0

//! The atomos command line: its grammar and its run -- everything `atomos`
//! does once clap has parsed the words it was given. The program,
//! `src/main.rs`, parses and hands over to [`program::run`] (M3.40, the
//! program shape of roadmap M3.85), so that every command's work is a
//! library's, reached by its tests as by the program. `cargo xtask build
//! manual` links the grammar, [`command_line`], to render the manual's
//! command reference and hold it to the parser (decision 0071). atomos has
//! no manual pages: `--help` is its only help in the terminal
//! (D-20261227-1912-7).

#![forbid(unsafe_code)]

pub mod command_line;
pub mod events;
pub mod examples;
pub mod program;

mod admin;
mod approve;
mod assignment;
mod authorities;
mod brake;
mod build;
mod cache;
mod claiming;
mod coverage;
mod derived;
mod diff;
mod dns;
mod doc;
mod doctor;
mod fetching;
mod findings;
mod generations;
mod init;
mod install;
mod installer;
mod journal;
mod key;
mod ledger;
mod lock;
mod machine;
mod material;
mod module;
mod placing;
mod project_store;
mod protection;
mod publish;
mod reading;
mod recipes;
mod register;
mod restore;
mod revocation;
mod sarif;
mod scan;
mod shipped;
mod signer;
mod slot;
mod ssh_agent;
mod ssh_hosts;
mod testing;
mod together;
mod validate;
mod vault;
mod vpn;
mod writing;
