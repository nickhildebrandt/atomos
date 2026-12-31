// SPDX-License-Identifier: Apache-2.0

//! `atomos-resident`'s parts, a library beside the program for its own
//! targets alone (§5d rule 4): the service that holds every file the way to
//! sleep and back reads in memory (decision 0400).
//!
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod command_line;
