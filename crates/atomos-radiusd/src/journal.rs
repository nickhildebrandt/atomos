// SPDX-License-Identifier: Apache-2.0

//! The server's journal: atomos-journal's journal of a program, shared by
//! the threads that serve its connections (decision 0256); each entry said
//! whole, with its priority and the line that said it, through its one
//! `say` (§5d rule 27).
//!
//! A refusal is said with what the connection was -- its address, and why
//! it was closed -- as RFC 9765 section 3.3 asks of a server that closes a
//! connection. Since anyone may open connection after connection, each line
//! is held to the journal's limit of a line ([`atomos_journal::limit`]),
//! the count of those left out said once its interval is over, so that a
//! flood fills no journal (draft-ietf-radext-radiusdtls-bis-18 section
//! 3.12) and one line's flood silences no other.

use atomos_journal::shared::Shared;

/// The program's name, said before every entry's text.
pub const PROGRAM: &str = "atomos-radiusd";

/// Where the server's entries go.
pub type Journal = Shared;
