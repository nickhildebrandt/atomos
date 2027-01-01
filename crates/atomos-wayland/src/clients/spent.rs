// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The processor time one holder's dispatches used over the last
//! [`crate::quota::DISPATCH_WINDOW`] -- a process's, a sandboxed app's
//! instance's or a role's, over every connection of it
//! (`super::connections::Holder`): what bounds a holder that writes in
//! bursts, on one connection or on many, with pauses between, and so would
//! hold every other client's frames at each burst for as long as it
//! writes.
//!
//! The window is kept as [`SPANS`] spans of equal length, each the sum of
//! the dispatches that began in it: a constant sixteen numbers a client,
//! however many dispatches it makes, and the window slides a span at a
//! time -- the time summed is that of the last fifteen spans whole and of
//! the current one so far, between fifteen sixteenths of the window and
//! all of it.

use std::time::Duration;

/// The spans the window is kept in, as the array of them is long.
const LENGTH: usize = 16;

/// The spans the window is kept in, as spans are counted.
pub(crate) const SPANS: u64 = LENGTH as u64;

/// What one holder's dispatches used, span by span.
#[derive(Debug, Default)]
pub(crate) struct Spent {
    /// The processor time of each span, at its index modulo [`SPANS`].
    spans: [Duration; LENGTH],
    /// The latest span a dispatch was added in.
    latest: u64,
}

impl Spent {
    /// Adds `used`, the processor time of a dispatch that began in span
    /// `span` -- spans counted from the clients' start, never fewer than
    /// at the last call -- and answers the time of the window that ends
    /// with it.
    pub(crate) fn add(&mut self, span: u64, used: Duration) -> Duration {
        // The spans since the latest are past, and empty: at most a whole
        // window of them.
        let passed = span.saturating_sub(self.latest).min(SPANS);
        let first = (self.latest + 1) % SPANS;
        let current = span % SPANS;
        for (index, time) in (0..SPANS).zip(self.spans.iter_mut()) {
            // A span past the latest lies `passed` or fewer spans after it.
            if (index + SPANS - first) % SPANS < passed {
                *time = Duration::ZERO;
            }
            if index == current {
                *time = time.saturating_add(used);
            }
        }
        self.latest = self.latest.max(span);
        self.spans.iter().sum()
    }

    /// Whether the window that ends with span `span` -- never before the
    /// latest added -- holds no dispatch: the latest is a whole window
    /// past, or none used any time.
    pub(crate) fn is_passed(&self, span: u64) -> bool {
        span.saturating_sub(self.latest) >= SPANS || self.spans.iter().all(Duration::is_zero)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{SPANS, Spent};

    #[test]
    fn what_one_window_s_dispatches_used_is_summed() {
        let mut spent = Spent::default();
        let tenth = Duration::from_millis(100);
        assert_eq!(spent.add(0, tenth), tenth);
        assert_eq!(spent.add(0, tenth), tenth * 2);
        assert_eq!(spent.add(7, tenth), tenth * 3);
        // The last span of the window that began with the first.
        assert_eq!(spent.add(SPANS - 1, tenth), tenth * 4);
    }

    #[test]
    fn a_span_past_the_window_is_forgotten_and_the_ones_within_kept() {
        let mut spent = Spent::default();
        let tenth = Duration::from_millis(100);
        spent.add(0, tenth);
        spent.add(3, tenth);
        // A window on, the first span is gone and the fourth still in;
        // three spans later, the fourth is gone too.
        assert_eq!(spent.add(SPANS, tenth), tenth * 2);
        assert_eq!(spent.add(SPANS + 3, Duration::ZERO), tenth);
        // Long after, all of it is.
        assert_eq!(spent.add(SPANS * 40, tenth), tenth);
    }

    /// Verifies: R22.33. (a holder's window kept for one window after its
    /// last connection). Technique: boundary. Oracle: specification -- the
    /// window that ends with a span holds the fifteen before it.
    #[test]
    fn a_window_is_passed_once_its_latest_dispatch_is_a_window_behind() {
        let mut spent = Spent::default();
        assert!(spent.is_passed(0));
        spent.add(3, Duration::ZERO);
        assert!(spent.is_passed(3));
        // However little: a thousandth of a second, a 250th of the budget.
        spent.add(3, crate::quota::DISPATCH_TIME / 250);
        assert!(!spent.is_passed(3));
        assert!(!spent.is_passed(3 + SPANS - 1));
        assert!(spent.is_passed(3 + SPANS));
    }
}
