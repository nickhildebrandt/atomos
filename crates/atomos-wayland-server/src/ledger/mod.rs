// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The descriptors a client has the server keep, counted against one
//! bound, [`DESCRIPTORS`] (desktop-quality ST-7, rules R22.33).
//!
//! A client hands the server a descriptor beside a message's bytes. Until a
//! request takes it, it waits in the client's connection; a request may
//! then have it kept -- a `wl_shm` pool keeps its file for as long as the
//! pool or a buffer of it lives, a DMA-BUF plane its buffer. Each is a slot
//! of the server's table of descriptors, which one limit bounds for every
//! client together; a client that had descriptors kept without end -- by
//! requests, or by sending them beside messages that take none -- would
//! fill it, and another client's next descriptor would arrive closed.
//!
//! So both are counted in one [`Descriptors`] of the display: one counter a
//! client for the one resource, which a client cannot double by mixing the
//! two ways. A descriptor is held only as a [`Kept`], which counts it while
//! it lives and gives its place back when it is closed or handed on
//! ([`Kept::release`]). The bound is judged in one place, as a descriptor
//! comes ([`Descriptors::admit`]), and nowhere else is a descriptor
//! counted: a request hands its handler the very [`Kept`] it was admitted
//! as, the count going with it, so a handler keeps what it was handed and
//! can keep nothing more.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::ClientId;
use crate::bounds::DESCRIPTORS;
use crate::state::locked;

/// How many descriptors each client has the server keep: a client counted
/// from its first until its last is closed.
#[derive(Debug, Clone, Default)]
pub struct Descriptors {
    held: Arc<Mutex<BTreeMap<ClientId, usize>>>,
}

impl Descriptors {
    /// No descriptor kept yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many descriptors `client` has the server keep.
    #[must_use]
    pub fn held(&self, client: &ClientId) -> usize {
        locked(&self.held).get(client).copied().unwrap_or(0)
    }

    /// `descriptor`, sent by `client`, counted while it waits for a
    /// request, where the client has fewer than [`DESCRIPTORS`] counted;
    /// none where it has that many, and the descriptor is closed as it goes.
    #[must_use]
    pub fn admit<T>(&self, client: &ClientId, descriptor: T) -> Option<Kept<T>> {
        let mut held = locked(&self.held);
        let count = held.entry(client.clone()).or_default();
        if *count >= DESCRIPTORS {
            return None;
        }
        *count += 1;
        Some(self.counted(client, descriptor))
    }

    /// `descriptor`, its count taken for `client`.
    fn counted<T>(&self, client: &ClientId, descriptor: T) -> Kept<T> {
        Kept {
            descriptor,
            counted: Counted {
                held: Arc::clone(&self.held),
                client: client.clone(),
            },
        }
    }
}

/// A descriptor a client has the server keep, counted against its
/// client's [`DESCRIPTORS`] while it lives: closed first, then given back.
#[derive(Debug)]
pub struct Kept<T> {
    descriptor: T,
    counted: Counted,
}

impl<T> Kept<T> {
    /// The descriptor.
    #[must_use]
    pub const fn get(&self) -> &T {
        &self.descriptor
    }

    /// The descriptor made `made`, counted as it was: a file of it, say,
    /// kept as long as the descriptor.
    pub fn map<U>(self, made: impl FnOnce(T) -> U) -> Kept<U> {
        let Self {
            descriptor,
            counted,
        } = self;
        Kept {
            descriptor: made(descriptor),
            counted,
        }
    }

    /// The descriptor, no longer counted: handed on to another, which
    /// counts it where it keeps it.
    #[must_use]
    pub fn release(self) -> T {
        let Self {
            descriptor,
            counted,
        } = self;
        drop(counted);
        descriptor
    }
}

/// One of a client's count, given back when it goes; the client forgotten
/// with its last.
#[derive(Debug)]
struct Counted {
    held: Arc<Mutex<BTreeMap<ClientId, usize>>>,
    client: ClientId,
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut held = locked(&self.held);
        // Its client's count is there, with this one in it.
        let left = held.get_mut(&self.client).map(|count| {
            *count = count.saturating_sub(1);
            *count
        });
        if left == Some(0) {
            held.remove(&self.client);
        }
    }
}

#[cfg(test)]
mod tests;
