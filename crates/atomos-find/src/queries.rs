// SPDX-License-Identifier: Apache-2.0

//! Each new query cancels the last: a search bar's [`Queries`] gives every
//! query typed a [`Ticket`], and a search that holds an older one stops
//! before the next chunk it would visit.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The queries of one search bar, of which only the latest is searched.
///
/// A clone shares the count: the thread that searches holds the ticket,
/// the bar that begins the next query a clone of this.
#[derive(Debug, Clone, Default)]
pub struct Queries {
    /// The latest query's number.
    latest: Arc<AtomicU64>,
}

impl Queries {
    /// A bar's queries, none begun.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The ticket of a new query: from now on every ticket given before
    /// it is cancelled.
    #[must_use]
    pub fn begin(&self) -> Ticket {
        // Ordering: AcqRel -- the new number is published to every ticket's
        // Acquire load, and taken after every number begun or cancelled before.
        let own = self.latest.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        Ticket {
            latest: Arc::clone(&self.latest),
            own,
        }
    }

    /// Cancels every ticket given: the bar closed, or its text cleared.
    pub fn cancel(&self) {
        // Ordering: AcqRel -- as `begin`'s: the cancel is published to every
        // ticket's Acquire load.
        self.latest.fetch_add(1, Ordering::AcqRel);
    }
}

/// A query's leave to search, until a newer query begins or the bar
/// cancels.
#[derive(Debug, Clone)]
pub struct Ticket {
    /// The bar's latest query's number.
    latest: Arc<AtomicU64>,
    /// This query's.
    own: u64,
}

impl Ticket {
    /// Whether this query is still the latest.
    #[must_use]
    pub fn is_current(&self) -> bool {
        // Ordering: Acquire -- pairs with `begin`'s and `cancel`'s AcqRel: a
        // newer query's number is seen once it is published.
        self.latest.load(Ordering::Acquire) == self.own
    }
}

#[cfg(test)]
mod tests {
    use super::Queries;

    /// Verifies: R23.19. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_new_query_cancels_every_ticket_before_it_and_a_cancel_cancels_the_last() {
        let queries = Queries::new();
        let first = queries.begin();
        assert!(first.is_current());
        let second = queries.clone().begin();
        assert!(!first.is_current());
        assert!(second.is_current());
        queries.cancel();
        assert!(!second.is_current());
        assert!(queries.begin().is_current());
    }
}
