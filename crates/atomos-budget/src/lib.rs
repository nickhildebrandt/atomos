// SPDX-License-Identifier: Apache-2.0

//! The one budget of a document's work (decision 0254 sections 1 and 2).
//!
//! A document from outside the machine decides how much a reader of it
//! would allocate and compute: a 97-byte JPEG 2000 stream that asks for
//! 95 GB, a Flate stream that inflates a thousandfold, a page tree that
//! points at itself. A failed allocation in Rust aborts the process, so a
//! limit checked after the allocation is no limit. Every engine crate
//! therefore asks this crate *before* it allocates or computes much, and
//! stops with what it has when the answer is no.
//!
//! - [`Budget`]: a document's account of bytes and work units, drawn down
//!   atomically; a child account per stream, page or decode that draws on
//!   its parent too; a [`Reservation`] that gives its bytes back when it is
//!   dropped.
//! - [`Cancellation`] and [`Ticket`]: the generation a request carries; when the person moves
//!   on, the document's generation advances, and work for a stale
//!   generation stops at its next check.
//! - [`Store`]: the one byte-bounded least-recently-used store of a
//!   document's reusable results -- objects, decoded streams, fonts, images,
//!   colour transforms, glyph coverage -- whose entries hold reservations of
//!   the budget and are evicted when the budget runs short (`MuPDF`'s
//!   `fz_store` is the model, not the code); each value a [`Stored`], its
//!   reservation in its own allocation, so that its bytes stay held for as
//!   long as anyone holds it.
//! - [`HeldVec`]: the one growing list whose capacity is reserved before
//!   it is allocated -- the cross-reference data, a symbol dictionary, a
//!   tile's code-blocks -- and given back when it is dropped.
//!
//! The crate depends on nothing of atomos's: the PDF crates and the shared
//! display list (`atomos-paint`, which knows no PDF) both reach it.

#![forbid(unsafe_code)]

mod budget;
mod cancel;
mod held;
mod store;

pub use budget::{Budget, Exhausted, Limits, Relief, Reservation, Resource};
pub use cancel::{Cancellation, Cancelled, Ticket};
pub use held::{HeldVec, bytes_of};
pub use store::{EntryKind, Key, Store, Stored};

atomos_error::error! {
    /// Why work stopped before it was done: its budget refused, or the request
    /// it was done for is stale.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Stop {
        /// The budget refused a reservation or a draw of work.
        #[error(transparent)]
        Exhausted(#[from] Exhausted),
        /// The request's generation is no longer the document's.
        #[error(transparent)]
        Cancelled(#[from] Cancelled),
    }
}
