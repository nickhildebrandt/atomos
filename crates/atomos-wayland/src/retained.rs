// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The bytes a client has the compositor keep, counted against one bound,
//! [`quota::RETAINED_BYTES`] (desktop-quality ST-7, rules R22.33).
//!
//! Much of what a client says the compositor keeps until the client
//! changes it or goes, at a size the client chooses: the rectangles of a
//! region, the damage and the regions a surface holds, a window's title and
//! application id, the mime types a source offers, the application id a
//! token is asked for. Each store is bounded on its own ([`quota`]), but a
//! client may make as many of them as it holds objects ([`quota::OBJECTS`]):
//! four thousand sources of sixty-four long mime types, or two thousand
//! regions of a thousand rectangles each, made the compositor keep about
//! 20 KiB an object, 1.2 GiB at the bound of the objects, a sandboxed
//! client's as well (archreview-r49, measured on a build VM) -- within the
//! person's slice, whose bound on its memory ends the whole session. The
//! stores a client may make only a few of are left to their own bounds: its
//! text inputs' surrounding text ([`quota::TEXT_INPUTS`]), its input
//! method's text, its virtual keyboards' keymaps
//! ([`quota::VIRTUAL_KEYBOARDS`]), its security contexts' metadata
//! ([`quota::SECURITY_CONTEXTS_PER_CLIENT`]).
//!
//! So every store a client may multiply is kept through one [`Retained`] of
//! the display, the one the compositor's state hands out
//! ([`RetainedHandler`]): one counter a client for the one resource, as
//! [`crate::descriptors`] counts the descriptors, which no client doubles by
//! spreading its bytes over kinds or objects. A store holds a [`Charge`],
//! made by [`Retained::charge`] alone, which counts its bytes while it
//! lives -- grown or shrunk with the store ([`Charge::resize`]) -- and gives
//! them back when the store goes; past the bound, its client is ended with
//! `wl_display.no_memory`, as every bound of [`quota`] that ends a client
//! ends it. What a store is charged is what it holds -- each rectangle's
//! size, each string's text and the string that holds it -- not what the
//! allocator rounds it to: the bound is set far above what any real client
//! keeps, so that the difference is no client's to exploit.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use atomos_wayland_server::ClientId;
use atomos_wayland_server::{Client, DisplayHandle};

use crate::compositor::exhausted;
use crate::locking::locked;
use crate::quota;

/// What a client past [`quota::RETAINED_BYTES`] is told.
pub const EXHAUSTED: &str = "the client has the compositor keep more bytes than it keeps for one";

/// What the compositor's state hands every module that keeps what a client
/// says: the display's one [`Retained`].
pub trait RetainedHandler {
    /// The bytes the display's clients have the compositor keep.
    fn retained(&self) -> &Retained;
}

/// How many bytes each client has the compositor keep: a client counted
/// from its first charge until its last is given back.
#[derive(Debug, Clone, Default)]
pub struct Retained {
    held: Arc<Mutex<HashMap<ClientId, usize>>>,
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
        locked(&self.held).get(client).copied().unwrap_or(0)
    }

    /// `bytes` kept for `client` and counted, where they keep it within
    /// [`quota::RETAINED_BYTES`]; none where they would take it past.
    #[must_use]
    pub fn charge(&self, client: &ClientId, bytes: usize) -> Option<Charge> {
        let mut charge = Charge {
            held: Arc::clone(&self.held),
            client: client.clone(),
            bytes: 0,
        };
        charge.resize(bytes).then_some(charge)
    }

    /// `bytes` kept for `client`, as [`Retained::charge`] keeps them; past
    /// the bound, `client` is ended with `wl_display.no_memory` and none is
    /// charged: what every module that keeps what a client says does with a
    /// request that would take it past.
    pub(crate) fn charge_or_end(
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
}

/// `charge`, a store's, counting `bytes` from now on: made of `retained` at
/// the store's first byte, resized after. Past the bound, `client` is ended
/// with `wl_display.no_memory`, the charge left as it was, and `false`
/// answered: what every module does before it keeps more of what a client
/// says.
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

/// The bytes one store of a client's holds, counted against its client's
/// [`quota::RETAINED_BYTES`] while it lives, and given back as it goes.
#[derive(Debug)]
pub struct Charge {
    held: Arc<Mutex<HashMap<ClientId, usize>>>,
    client: ClientId,
    bytes: usize,
}

impl Charge {
    /// The bytes charged.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// The store's bytes are `bytes` from now on: counted, where they keep
    /// its client within [`quota::RETAINED_BYTES`]; where they would take it
    /// past, the charge stays as it was and `false` is answered. Fewer
    /// bytes are always taken.
    #[must_use]
    pub fn resize(&mut self, bytes: usize) -> bool {
        let mut held = locked(&self.held);
        let count = held.entry(self.client.clone()).or_default();
        let others = *count - self.bytes;
        if bytes > self.bytes && others.saturating_add(bytes) > quota::RETAINED_BYTES {
            if *count == 0 {
                held.remove(&self.client);
            }
            return false;
        }
        *count = others + bytes;
        if *count == 0 {
            held.remove(&self.client);
        }
        self.bytes = bytes;
        true
    }

    /// [`Charge::resize`], where past the bound `client` is ended with
    /// `wl_display.no_memory`: what a store that grows does with a request
    /// that would take its client past.
    pub(crate) fn resize_or_end(
        &mut self,
        client: &Client,
        handle: &DisplayHandle,
        bytes: usize,
    ) -> bool {
        let resized = self.resize(bytes);
        if !resized {
            exhausted(client, handle, EXHAUSTED);
        }
        resized
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let mut held = locked(&self.held);
        // Its client's count holds this charge's bytes.
        let left = held.get_mut(&self.client).map(|count| {
            *count -= self.bytes;
            *count
        });
        if left == Some(0) {
            held.remove(&self.client);
        }
    }
}
