// SPDX-License-Identifier: Apache-2.0

//! The service's journal: atomos-journal's journal of a program, shared by
//! the threads that answer its connections (decision 0256); each entry said
//! whole, with its priority and the line that said it, through its one
//! `say` (§5d rule 27).
//!
//! What it says of a fetch names the cell and never a position a caller
//! gave: the cell's centre is all of a place the service knows past the
//! call that asked.

use atomos_journal::shared::Shared;

/// The program's name, said before every entry's text.
pub const PROGRAM: &str = "atomos-forecasts";

/// Where the service's entries go.
pub type Journal = Shared;
