// SPDX-License-Identifier: Apache-2.0

//! The processor time one client's dispatches used over the last
//! [`crate::quota::DISPATCH_WINDOW`]: what bounds a client that writes in
//! bursts, each short of the deadline of one dispatch
//! ([`crate::quota::DISPATCH_TIME`]), with pauses between, and so would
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

/// What one client's dispatches used, span by span.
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
        for step in 1..=passed {
            if let Some(past) = self.at(self.latest + step) {
                *past = Duration::ZERO;
            }
        }
        self.latest = self.latest.max(span);
        if let Some(current) = self.at(span) {
            *current = current.saturating_add(used);
        }
        self.spans.iter().sum()
    }

    /// The span `span`'s time: always one, the remainder being below the
    /// array's length.
    fn at(&mut self, span: u64) -> Option<&mut Duration> {
        let index = usize::try_from(span % SPANS).ok()?;
        self.spans.get_mut(index)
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
}
