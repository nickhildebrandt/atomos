// SPDX-License-Identifier: Apache-2.0

//! The generation a request carries.
//!
//! A document's [`Cancellation`] holds its current generation. A request --
//! draw these tiles, find this word -- takes a [`Ticket`] of the generation
//! current when it was made. When the person moves on (scrolls away, types
//! another word), the document [advances](Cancellation::advance) its
//! generation, and every ticket taken before is stale: the work done for it
//! stops at its next [check](Ticket::check), at an object, a decode or an
//! operator boundary, and returns what it has.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A document's current generation, shared by every ticket taken of it.
#[derive(Debug, Clone, Default)]
pub struct Cancellation {
    generation: Arc<AtomicU64>,
}

impl Cancellation {
    /// A document's generations, starting at the first.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A ticket of the current generation.
    #[must_use]
    pub fn ticket(&self) -> Ticket {
        Ticket {
            source: Arc::clone(&self.generation),
            generation: self.generation.load(Ordering::SeqCst),
        }
    }

    /// Makes every ticket taken so far stale, and returns the new
    /// generation.
    #[expect(
        clippy::must_use_candidate,
        reason = "a document advances for the effect; the new generation is for a caller that records it"
    )]
    pub fn advance(&self) -> u64 {
        self.generation
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1)
    }
}

/// The generation a request was made in.
#[derive(Debug, Clone)]
pub struct Ticket {
    source: Arc<AtomicU64>,
    generation: u64,
}

impl Ticket {
    /// The generation the request was made in.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the request is still current.
    ///
    /// # Errors
    ///
    /// [`Cancelled`] once the document's generation has moved past the
    /// ticket's.
    pub fn check(&self) -> Result<(), Cancelled> {
        let current = self.source.load(Ordering::SeqCst);
        if current == self.generation {
            Ok(())
        } else {
            Err(Cancelled {
                generation: self.generation,
                current,
            })
        }
    }
}

atomos_error::error! {
    /// A request's work stopped because its generation is stale.
    #[error("the request of generation {generation} is stale: the document is at {current}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Cancelled {
        /// The request's generation.
        pub generation: u64,
        /// The document's generation when the request was checked.
        pub current: u64,
    }
}
