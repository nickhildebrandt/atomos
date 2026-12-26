// SPDX-License-Identifier: Apache-2.0

//! The tabs a window closed, kept to open again (the rulebook, R23.3:
//! Shift+Ctrl+T reopens the last closed): one policy for every tabbed app
//! -- the newest first, at most [`MOST_CLOSED_TABS`], the oldest let go
//! past them -- whatever a tab is to its app, a worksheet or a place with
//! its history (archreview-r10 R10-10: one policy, not one per app).
//!
//! Kept for a window's life only: a window's tabs written between runs
//! are the kit's session module's (roadmap M22.388), which takes this
//! store and its bound over. No GTK: a plain value an app's window holds.

use std::collections::VecDeque;

/// The most closed tabs a window keeps to open again, each with what its
/// app keeps of it: the bound a person reopening tabs one after another
/// never reaches in practice, and memory bounded (R4.6) -- as Firefox's
/// `browser.sessionstore.max_tabs_undo` keeps 25.
pub const MOST_CLOSED_TABS: usize = 25;

/// The tabs a window closed, each its app's `T`, the newest first, at most
/// [`MOST_CLOSED_TABS`] of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedTabs<T>(VecDeque<T>);

impl<T> Default for ClosedTabs<T> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<T> ClosedTabs<T> {
    /// Keeps what an app keeps of a tab closed, the oldest kept let go
    /// where [`MOST_CLOSED_TABS`] are kept.
    pub fn closed(&mut self, tab: T) {
        if self.0.len() == MOST_CLOSED_TABS {
            self.0.pop_back();
        }
        self.0.push_front(tab);
    }

    /// The tab closed last, no longer kept.
    pub fn reopened(&mut self) -> Option<T> {
        self.0.pop_front()
    }

    /// Whether no closed tab is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{ClosedTabs, MOST_CLOSED_TABS};

    /// State transitions: closed tabs open again the last closed first,
    /// each whole, until none is kept.
    #[test]
    fn closed_tabs_open_again_the_last_closed_first() {
        let mut closed = ClosedTabs::default();
        assert!(closed.is_empty());
        assert_eq!(closed.reopened(), None);
        closed.closed(vec!["a", "b"]);
        closed.closed(vec!["starred"]);
        assert!(!closed.is_empty());
        assert_eq!(closed.reopened(), Some(vec!["starred"]));
        assert_eq!(
            closed.reopened(),
            Some(vec!["a", "b"]),
            "a tab comes back whole"
        );
        assert_eq!(closed.reopened(), None);
        assert_eq!(closed, ClosedTabs::default());
    }

    /// Boundary values: one below, at and one above the bound, the oldest
    /// let go.
    #[test]
    fn a_window_keeps_the_newest_closed_tabs_up_to_its_bound() {
        for count in [MOST_CLOSED_TABS - 1, MOST_CLOSED_TABS, MOST_CLOSED_TABS + 1] {
            let mut closed = ClosedTabs::default();
            for index in 0..count {
                closed.closed(index);
            }
            let mut reopened = Vec::new();
            while let Some(tab) = closed.reopened() {
                reopened.push(tab);
            }
            let newest: Vec<usize> = (0..count).rev().take(MOST_CLOSED_TABS).collect();
            assert_eq!(reopened, newest, "{count} closed");
        }
    }
}
