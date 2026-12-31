// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What a dispatch tells of each handler it runs: what the handler
//! handles, whose object it is for, and the part of the call it runs in --
//! the client's requests, or the clean-up after them -- so that a meter
//! around every handler can count what each kind of message costs and whom
//! it is charged to.
//!
//! The display hands every handler it calls to the meter its caller gives
//! ([`crate::Display::dispatch_client`], [`crate::Display::clean_up`]): a
//! request, a request that makes an object among them, an object's
//! destruction and a global's bind. No interface reaches its handlers by
//! another way, so none is served unmetered where a meter is given, and a
//! protocol is written without a word of it. The requests the server
//! answers itself, under its lock and with no handler -- `wl_display`'s
//! `sync` and `get_registry` -- are handed to the meter too, once
//! answered, as a request of `wl_display` with nothing left to run: a
//! meter that counts a handler from the end of the one before it counts
//! their reading and answer there, so that a client that floods them is
//! told apart as any other (archreview-r115, R115-9). `()` meters nothing:
//! the handler is run as it is, at no cost.
//!
//! **The two parts.** A dispatch reads the client's requests and runs their
//! handlers -- the destructors of the objects its destructor requests end
//! among them -- in [`Part::Requests`]; then the destructors queued since
//! the last clean-up and those of the client where it was ended run in
//! [`Part::CleanUp`]: the objects the compositor destroyed outside a
//! dispatch, whatever client they are of, and the objects of a client gone.
//! A clean-up called on its own ([`crate::Display::clean_up`]) is that part
//! alone.

use crate::ClientId;
use crate::protocol::Interface;

/// What a handler handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handling {
    /// The request of this opcode: one that makes an object among them.
    Request(u16),
    /// The object's destruction: by its destructor request, or by the
    /// clean-up.
    Destruction,
    /// A global of the interface bound (`wl_registry.bind`).
    Bind,
}

/// The part of a call a handler runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The requests of the client dispatched.
    Requests,
    /// The clean-up after them, or a clean-up on its own.
    CleanUp,
}

/// A handler about to run, as its meter is told.
#[derive(Debug, Clone, Copy)]
pub struct Handled<'a> {
    /// The interface of the object it is for.
    pub interface: &'static Interface,
    /// What of that interface it handles.
    pub handling: Handling,
    /// The client whose object it is.
    pub client: &'a ClientId,
    /// The part of the call it runs in.
    pub part: Part,
}

/// What runs every handler a dispatch calls: to count it, or to run it as
/// it is (`()`).
pub trait Meter {
    /// Runs `handler`, which handles what `what` says, and answers what
    /// it answers.
    fn run<R>(&self, what: &Handled<'_>, handler: impl FnOnce() -> R) -> R;
}

impl Meter for () {
    fn run<R>(&self, _what: &Handled<'_>, handler: impl FnOnce() -> R) -> R {
        handler()
    }
}
