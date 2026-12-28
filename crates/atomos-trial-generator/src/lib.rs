// SPDX-License-Identifier: Apache-2.0

//! The trial generator's command line, a library beside the program
//! (`src/main.rs`) for what its tests and its starters' tests link
//! (CONTRIBUTING "A crate", rule 4): systemd's generator calling
//! convention read by the tree every program of atomos reads its words by.
//!
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod command_line;
