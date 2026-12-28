// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The descriptors a client has the compositor keep, counted against one
//! bound, [`quota::DESCRIPTORS`] (desktop-quality ST-7, rules R22.33).
//!
//! A client hands the compositor a descriptor with a request, and some
//! requests have it kept: a `wl_shm` pool keeps its file for as long as the
//! pool or a buffer of it lives ([`crate::shm`]), a DMA-BUF plane its
//! buffer for as long as the params object or the buffer made of it lives
//! ([`crate::linux_dmabuf`]). Each is a slot of the compositor's table of
//! descriptors, which one limit bounds for every client together; a client
//! that kept descriptors without end would fill it, and another client's
//! next descriptor would arrive closed, its pool never made.
//!
//! So every kind is kept through one [`Descriptors`] of the display, the one
//! the compositor's state hands out ([`DescriptorHandler`]): one counter a
//! client for the one resource, which a client cannot double by mixing
//! kinds. A descriptor is kept only as a [`Kept`], made by
//! [`Descriptors::keep`] alone, which counts it while it lives and gives
//! its place back when it is closed; past the bound, its client is ended
//! with `wl_display.no_memory`, as every bound of [`quota`] that ends a
//! client ends it, and the descriptor closed.
//!
//! What is counted here is what a request keeps. A descriptor a client
//! sends beside a message that takes none reaches no request:
//! `wayland-backend` queues it uncounted (the porting record's D-1), so a
//! client can still fill the table by that road until the backend of
//! roadmap M22.5 counts those against [`quota::DESCRIPTORS`] too.

use std::collections::HashMap;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};

use wayland_server::backend::ClientId;
use wayland_server::{Client, DisplayHandle};

use crate::compositor::exhausted;
use crate::locking::locked;
use crate::quota;

/// What a client past [`quota::DESCRIPTORS`] is told.
pub const EXHAUSTED: &str = "the client keeps more descriptors than the compositor keeps for one";

/// What the compositor's state hands every module that keeps a client's
/// descriptor: the display's one [`Descriptors`].
pub trait DescriptorHandler {
    /// The descriptors the display's clients have the compositor keep.
    fn descriptors(&self) -> &Descriptors;
}

/// How many descriptors each client has the compositor keep: a client
/// counted from its first until its last is closed.
#[derive(Debug, Clone, Default)]
pub struct Descriptors {
    held: Arc<Mutex<HashMap<ClientId, usize>>>,
}

impl Descriptors {
    /// No descriptor kept yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many descriptors `client` has the compositor keep.
    #[must_use]
    pub fn held(&self, client: &ClientId) -> usize {
        locked(&self.held).get(client).copied().unwrap_or(0)
    }

    /// `descriptor` kept for `client` and counted, where the client keeps
    /// fewer than [`quota::DESCRIPTORS`]; none where it keeps that many,
    /// and the descriptor is closed as it goes.
    #[must_use]
    pub fn keep<T: AsFd>(&self, client: &ClientId, descriptor: T) -> Option<Kept<T>> {
        let mut held = locked(&self.held);
        let count = held.entry(client.clone()).or_default();
        if *count >= quota::DESCRIPTORS {
            return None;
        }
        *count += 1;
        Some(Kept {
            descriptor,
            _counted: Counted {
                held: Arc::clone(&self.held),
                client: client.clone(),
            },
        })
    }

    /// `descriptor` kept for `client`, as [`Descriptors::keep`] keeps it;
    /// past the bound, `client` is ended with `wl_display.no_memory` and
    /// none is kept: what every module that keeps a descriptor does with
    /// one a request hands it.
    pub(crate) fn keep_or_end<T: AsFd>(
        &self,
        client: &Client,
        handle: &DisplayHandle,
        descriptor: T,
    ) -> Option<Kept<T>> {
        let kept = self.keep(&client.id(), descriptor);
        if kept.is_none() {
            exhausted(client, handle, EXHAUSTED);
        }
        kept
    }
}

/// A descriptor a client has the compositor keep, counted against its
/// client's [`quota::DESCRIPTORS`] while it lives: closed first, then
/// given back.
#[derive(Debug)]
pub struct Kept<T> {
    descriptor: T,
    _counted: Counted,
}

impl<T> Kept<T> {
    /// The descriptor.
    #[must_use]
    pub const fn get(&self) -> &T {
        &self.descriptor
    }
}

/// One of a client's count, given back when it goes; the client forgotten
/// with its last.
#[derive(Debug)]
struct Counted {
    held: Arc<Mutex<HashMap<ClientId, usize>>>,
    client: ClientId,
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut held = locked(&self.held);
        // Its client's count is there: this one is in it.
        let left = held.get_mut(&self.client).map(|count| {
            *count -= 1;
            *count
        });
        if left == Some(0) {
            held.remove(&self.client);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use wayland_server::Display;
    use wayland_server::backend::ClientId;

    use super::Descriptors;
    use crate::locking::locked;
    use crate::quota;

    /// Two clients of a display, and the sockets that keep them.
    fn clients() -> (Display<()>, Vec<UnixStream>, Vec<ClientId>) {
        let display = Display::<()>::new().expect("a display");
        let mut handle = display.handle();
        let mut sockets = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..2 {
            let (theirs, ours) = UnixStream::pair().expect("a socket pair");
            clients.push(
                handle
                    .insert_client(theirs, Arc::new(()))
                    .expect("a client")
                    .id(),
            );
            sockets.push(ours);
        }
        (display, sockets, clients)
    }

    /// Verifies: R22.33. Technique: boundary. Oracle: specification.
    #[test]
    fn a_client_keeps_its_bound_and_not_one_more_and_another_keeps_its_own() {
        let (_display, _sockets, clients) = clients();
        let file = File::open("/dev/null").expect("a descriptor");
        let descriptors = Descriptors::new();
        let kept: Vec<_> = (0..quota::DESCRIPTORS)
            .map(|_| {
                descriptors
                    .keep(&clients[0], &file)
                    .expect("within the bound")
            })
            .collect();
        assert_eq!(descriptors.held(&clients[0]), quota::DESCRIPTORS);
        assert!(descriptors.keep(&clients[0], &file).is_none());
        assert_eq!(descriptors.held(&clients[0]), quota::DESCRIPTORS);
        // The other client's count is its own, and a clone of the ledger is
        // the same ledger.
        let shared = descriptors.clone();
        let other = shared.keep(&clients[1], &file).expect("the other's first");
        assert_eq!(descriptors.held(&clients[1]), 1);
        assert_eq!(locked(&descriptors.held).len(), 2);
        assert!(std::ptr::eq(*other.get(), &raw const file));
        drop(kept);
        assert_eq!(descriptors.held(&clients[0]), 0);
        drop(other);
        assert_eq!(locked(&descriptors.held).len(), 0);
    }

    mod properties {
        //! A client keeps at most `quota::DESCRIPTORS`, each given back as
        //! it goes, whatever it keeps and closes: the bound's property test.

        use std::collections::HashMap;
        use std::fs::File;

        use proptest::prelude::*;
        use wayland_server::backend::ClientId;

        use super::clients;
        use crate::descriptors::{Descriptors, Kept};
        use crate::locking::locked;
        use crate::quota;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: R22.33. Technique: property, state-transition. Oracle: invariant.
            #[test]
            fn a_client_keeps_up_to_the_bound_and_no_count_outlives_its_descriptors(
                steps in prop::collection::vec((0usize..2, prop::bool::weighted(0.8)), 0..1000),
            ) {
                let (_display, _sockets, clients) = clients();
                let file = File::open("/dev/null").expect("a descriptor");
                let descriptors = Descriptors::new();
                let mut kept: Vec<Vec<Kept<&File>>> = vec![Vec::new(), Vec::new()];
                for (client, keeping) in steps {
                    if keeping {
                        let taken = descriptors.keep(&clients[client], &file);
                        prop_assert_eq!(taken.is_some(), kept[client].len() < quota::DESCRIPTORS);
                        kept[client].extend(taken);
                    } else {
                        kept[client].pop();
                    }
                    let expected: HashMap<ClientId, usize> = clients
                        .iter()
                        .zip(&kept)
                        .filter(|(_, held)| !held.is_empty())
                        .map(|(id, held)| (id.clone(), held.len()))
                        .collect();
                    prop_assert_eq!(&*locked(&descriptors.held), &expected);
                }
                kept.clear();
                prop_assert!(locked(&descriptors.held).is_empty());
            }
        }
    }
}
