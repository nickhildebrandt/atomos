// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share (§5d rule 30): the ticket of
//! a one-page PDF a person prints.

use atomos_ipp::ticket::Ticket;

/// A ticket for a PDF named "A page", asked by "person".
pub(crate) fn ticket() -> Ticket {
    Ticket::new("A page", "person", "application/pdf")
}
