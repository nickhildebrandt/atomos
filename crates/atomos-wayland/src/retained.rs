// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The bytes a client has the compositor keep, counted against one bound,
//! [`quota::RETAINED_BYTES`] (desktop-quality ST-7, rules R22.33).
//!
//! Much of what a client says the compositor keeps until the client
//! changes it or goes, at a size the client chooses: the rectangles of a
//! region, the damage and the regions a surface holds, a window's title,
//! application id and tag, its name in a session, the mime types a source
//! offers and the one a drag's target accepts, the application id a token
//! is asked for. Each store is bounded on its own ([`quota`]), but a client
//! may make as many of them as it holds objects ([`quota::OBJECTS`]): four
//! thousand sources of sixty-four long mime types, or two thousand regions
//! of a thousand rectangles each, made the compositor keep about 20 KiB an
//! object, 1.2 GiB at the bound of the objects, a sandboxed client's as
//! well (archreview-r49, measured on a build VM) -- within the person's
//! slice, whose bound on its memory ends the whole session. A store a
//! client may make only a few of is left to its own bound: its security
//! contexts' metadata ([`quota::SECURITY_CONTEXTS_PER_CLIENT`]), the
//! application ids of the tokens minted for it
//! ([`quota::ACTIVATION_TOKENS_PER_PROCESS`]).
//!
//! So every store a client may multiply is counted in one [`Retained`] of
//! the display, the one the compositor's state hands out
//! ([`RetainedHandler`]): one ledger a client for the one resource
//! (`atomos_wayland_server::Ledger`), as the server's side counts the
//! descriptors, which no client doubles by spreading its bytes over kinds
//! or objects. A value a client sized is held only as a [`Kept`], made by
//! `Retained::keep` alone, which holds it with its [`Charge`]: its bytes
//! counted while it is kept -- counted again as it is changed
//! (`Kept::change`, `put`) -- and given back as it goes, so that no such
//! value can be kept uncounted. A surface's double-buffered state, which
//! moves between its pending state, its cache, its queue of content updates
//! and its current state and is added up on the way, is counted whole by
//! one charge of the surface's instead, counted again at every change
//! (`hold`). Past the bound, its client is ended with
//! `wl_display.no_memory`, as every bound of [`quota`] that ends a client
//! ends it. What a store is charged is what it holds -- each rectangle's
//! size, each string's text and the string that holds it ([`Footprint`])
//! -- not what the allocator rounds it to: the bound is set far above what
//! any real client keeps, so that the difference is no client's to exploit.

use std::ops::Deref;
use std::sync::Arc;

use atomos_wayland_protocols::WireString;
use atomos_wayland_server::{Client, ClientId, DisplayHandle, Ledger};

use crate::compositor::exhausted;
use crate::quota;

/// What a client past [`quota::RETAINED_BYTES`] is told.
pub const EXHAUSTED: &str = "the client has the compositor keep more bytes than it keeps for one";

/// What the compositor's state hands every module that keeps what a client
/// says: the display's one [`Retained`].
pub trait RetainedHandler {
    /// The bytes the display's clients have the compositor keep.
    fn retained(&self) -> &Retained;
}

/// How many bytes each client has the compositor keep, against
/// [`quota::RETAINED_BYTES`]: a client counted from its first charge until
/// its last is given back.
#[derive(Debug, Clone)]
pub struct Retained {
    ledger: Ledger,
}

impl Default for Retained {
    fn default() -> Self {
        Self {
            ledger: Ledger::new(quota::RETAINED_BYTES),
        }
    }
}

impl Retained {
    /// No byte kept yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many bytes `client` has the compositor keep.
    #[must_use]
    pub fn held(&self, client: &ClientId) -> usize {
        self.ledger.held(client)
    }

    /// `bytes` kept for `client` and counted, where they keep it within
    /// [`quota::RETAINED_BYTES`]; none where they would take it past.
    #[must_use]
    pub fn charge(&self, client: &ClientId, bytes: usize) -> Option<Charge> {
        self.ledger.charge(client, bytes).map(Charge)
    }

    /// `bytes` kept for `client`, as [`Retained::charge`] keeps them; past
    /// the bound, `client` is ended with `wl_display.no_memory` and none is
    /// charged: what every module that keeps what a client says does with a
    /// request that would take it past.
    fn charge_or_end(
        &self,
        client: &Client,
        handle: &DisplayHandle,
        bytes: usize,
    ) -> Option<Charge> {
        let charge = self.charge(&client.id(), bytes);
        if charge.is_none() {
            exhausted(client, handle, EXHAUSTED);
        }
        charge
    }

    /// `value`, which `client` sized, kept and counted at its
    /// [`Footprint`]; past the bound, `client` is ended with
    /// `wl_display.no_memory` and nothing is kept.
    pub(crate) fn keep<T: Footprint>(
        &self,
        client: &Client,
        handle: &DisplayHandle,
        value: T,
    ) -> Option<Kept<T>> {
        let charge = self.charge_or_end(client, handle, value.footprint())?;
        Some(Kept { value, charge })
    }
}

/// `charge`, a store's, counting `bytes` from now on: made of `retained` at
/// the store's first byte, resized after. Past the bound, `client` is ended
/// with `wl_display.no_memory`, the charge left as it was, and `false`
/// answered: what the one store counted apart from its values -- a
/// surface's double-buffered state -- does before it keeps more of what a
/// client says.
pub(crate) fn hold(
    retained: &Retained,
    charge: &mut Option<Charge>,
    client: &Client,
    handle: &DisplayHandle,
    bytes: usize,
) -> bool {
    if let Some(held) = charge {
        return held.resize_or_end(client, handle, bytes);
    }
    *charge = retained.charge_or_end(client, handle, bytes);
    charge.is_some()
}

/// `slot` holds `value` from now on, or nothing, counted as it is kept:
/// a value in place of another is counted in the other's stead, so that
/// only what the slot holds afterwards is judged against the bound. Past
/// it, `client` is ended with `wl_display.no_memory`, the slot left as it
/// was, and `false` answered.
pub(crate) fn put<T: Footprint>(
    retained: &Retained,
    slot: &mut Option<Kept<T>>,
    client: &Client,
    handle: &DisplayHandle,
    value: Option<T>,
) -> bool {
    match (slot.as_mut(), value) {
        (_, None) => {
            *slot = None;
            true
        }
        (Some(kept), Some(value)) => kept.replace(client, handle, value),
        (None, Some(value)) => {
            *slot = retained.keep(client, handle, value);
            slot.is_some()
        }
    }
}

/// The bytes a value a client sized holds, which its client is charged
/// while it is kept: its text or its items, and the string that holds a
/// text -- not what the allocator rounds them to.
pub trait Footprint {
    /// The bytes it holds.
    fn footprint(&self) -> usize;
}

impl Footprint for WireString {
    fn footprint(&self) -> usize {
        size_of::<Self>() + self.as_str().len()
    }
}

impl Footprint for String {
    fn footprint(&self) -> usize {
        size_of::<Self>() + self.len()
    }
}

impl<T: Footprint> Footprint for Vec<T> {
    fn footprint(&self) -> usize {
        self.iter().map(Footprint::footprint).sum()
    }
}

/// A value shared -- a region with every surface state that took it --
/// counts whole where it is kept, as a copy would: a bound above what the
/// sharing holds.
impl<T: Footprint> Footprint for Arc<T> {
    fn footprint(&self) -> usize {
        T::footprint(self)
    }
}

/// A value a client sized, kept with its [`Charge`]: counted against its
/// client's [`quota::RETAINED_BYTES`] while it is kept, counted again as
/// it changes, and given back as it goes. Made by `Retained::keep` alone,
/// so that nothing a client sizes is kept uncounted, and let go of
/// uncounted by `Kept::release` within this crate alone, where a store of a
/// bounded count takes it; outside it, a value kept leaves its charge
/// never:
///
/// ```compile_fail,E0624
/// use atomos_wayland::retained::Kept;
///
/// fn uncounted(kept: Kept<String>) -> String {
///     kept.release()
/// }
/// ```
#[derive(Debug)]
pub struct Kept<T> {
    value: T,
    charge: Charge,
}

impl<T> Kept<T> {
    /// The value, counted no more: handed on to a store bounded by a count
    /// of its own, which no client multiplies
    /// ([`quota::ACTIVATION_TOKENS_PER_PROCESS`]).
    #[must_use]
    pub(crate) fn release(self) -> T {
        self.value
    }
}

impl<T: Footprint> Kept<T> {
    /// `value` kept in place of the value, counted in its stead: past the
    /// bound, `client` is ended with `wl_display.no_memory`, the value left
    /// as it was, and `false` answered.
    pub(crate) fn replace(&mut self, client: &Client, handle: &DisplayHandle, value: T) -> bool {
        if !self.charge.resize_or_end(client, handle, value.footprint()) {
            return false;
        }
        self.value = value;
        true
    }
}

impl<T: Footprint + Default> Kept<T> {
    /// The value changed by `change` and counted again; past the bound,
    /// `client` is ended with `wl_display.no_memory` and the value let go
    /// of -- emptied, its bytes given back --, so that nothing is kept
    /// uncounted for even the moment its client has left, and `false`
    /// answered. A change that keeps fewer bytes is always taken.
    pub(crate) fn change(
        &mut self,
        client: &Client,
        handle: &DisplayHandle,
        change: impl FnOnce(&mut T),
    ) -> bool {
        change(&mut self.value);
        if self
            .charge
            .resize_or_end(client, handle, self.value.footprint())
        {
            return true;
        }
        self.value = T::default();
        // Fewer bytes are always taken.
        let _emptied = self.charge.0.resize(self.value.footprint());
        false
    }
}

impl<T> Deref for Kept<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

/// The bytes one store of a client's holds, counted against its client's
/// [`quota::RETAINED_BYTES`] while it lives, and given back as it goes.
#[derive(Debug)]
pub struct Charge(atomos_wayland_server::Charge);

impl Charge {
    /// The bytes charged.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.0.units()
    }

    /// The store's bytes are `bytes` from now on: counted, where they keep
    /// its client within [`quota::RETAINED_BYTES`]; where they would take it
    /// past, the charge stays as it was and `false` is answered. Fewer
    /// bytes are always taken.
    #[must_use]
    pub fn resize(&mut self, bytes: usize) -> bool {
        self.0.resize(bytes)
    }

    /// [`Charge::resize`], where past the bound `client` is ended with
    /// `wl_display.no_memory`: what a store that grows does with a request
    /// that would take its client past.
    fn resize_or_end(&mut self, client: &Client, handle: &DisplayHandle, bytes: usize) -> bool {
        let resized = self.resize(bytes);
        if !resized {
            exhausted(client, handle, EXHAUSTED);
        }
        resized
    }
}
