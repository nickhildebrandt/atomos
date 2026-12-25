// SPDX-License-Identifier: Apache-2.0

//! What each thread of a reactor counts: written by its thread alone,
//! read by anyone at any time -- the numbers a server's metrics and a
//! measurement read.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::severing::Cause;

/// The counts of one thread, each written by that thread alone: aligned
/// to two lines of the cache, so that no other thread's counts, allocated
/// beside them, share a line its writes would take from this thread.
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct Counts {
    held: AtomicU64,
    accepted: AtomicU64,
    refused_source: AtomicU64,
    refused_full: AtomicU64,
    requests: AtomicU64,
    turns: AtomicU64,
    unwaited: AtomicU64,
    events: AtomicU64,
    most_events: AtomicU64,
    expired: AtomicU64,
    spent: AtomicU64,
    refused_buffer: AtomicU64,
    refused_accept: AtomicU64,
    listener_shut: AtomicU64,
    severed: [AtomicU64; Cause::COUNT],
}

/// The counts of one thread as they were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// The connections the thread holds now.
    pub held: u64,
    /// The connections it accepted and served.
    pub accepted: u64,
    /// The connections it refused because their source held its bound.
    pub refused_source: u64,
    /// The connections it refused because it held its bound.
    pub refused_full: u64,
    /// The requests its connections' handlers said they served.
    pub requests: u64,
    /// The turns of its loop: one wait and what it handed out.
    pub turns: u64,
    /// The turns whose wait did not wait: a connection was to be served
    /// again at once, or one that waited for a block could have one.
    pub unwaited: u64,
    /// The events its loop handed out.
    pub events: u64,
    /// The most events one turn handed out.
    pub most_events: u64,
    /// The connections it closed at a deadline.
    pub expired: u64,
    /// The times a connection spent its turn's budget with more to do,
    /// and was served again at the next turn.
    pub spent: u64,
    /// The times a connection found no buffer in the thread's pool.
    pub refused_buffer: u64,
    /// The times its listener could not accept -- the process out of
    /// descriptors, above all -- and rested.
    pub refused_accept: u64,
    /// The times its listener was found shut for reading and left its
    /// loop: once, after which the thread accepts nothing more.
    pub listener_shut: u64,
    /// The connections it severed for a failure of theirs, by cause: each
    /// [`Cause`] at its [`Cause::place`].
    pub severed: [u64; Cause::COUNT],
}

impl Snapshot {
    /// The connections it severed for `cause`.
    #[must_use]
    pub const fn severed(&self, cause: Cause) -> u64 {
        self.severed[cause.place()]
    }

    /// The events a turn handed out, on the average: `0` before any turn.
    #[must_use]
    pub fn events_per_turn(&self) -> f64 {
        if self.turns == 0 {
            return 0.0;
        }
        // Counts this large are far past any run's.
        #[expect(
            clippy::cast_precision_loss,
            reason = "a ratio of counts, exact to 2^53"
        )]
        let ratio = self.events as f64 / self.turns as f64;
        ratio
    }
}

impl Counts {
    /// The counts as they are now.
    #[must_use]
    pub fn read(&self) -> Snapshot {
        // Ordering: Relaxed -- each count is read for its own value alone and publishes no other
        // data; a snapshot may mix counts of moments a turn apart, as metrics read at any time do.
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        Snapshot {
            held: read(&self.held),
            accepted: read(&self.accepted),
            refused_source: read(&self.refused_source),
            refused_full: read(&self.refused_full),
            requests: read(&self.requests),
            turns: read(&self.turns),
            unwaited: read(&self.unwaited),
            events: read(&self.events),
            most_events: read(&self.most_events),
            expired: read(&self.expired),
            spent: read(&self.spent),
            refused_buffer: read(&self.refused_buffer),
            refused_accept: read(&self.refused_accept),
            listener_shut: read(&self.listener_shut),
            severed: self.severed.each_ref().map(read),
        }
    }

    /// One more connection accepted and held.
    pub(crate) fn accepted(&self) {
        add(&self.accepted, 1);
        add(&self.held, 1);
    }

    /// A connection no longer held.
    pub(crate) fn closed(&self) {
        // Ordering: Relaxed -- a count read for its own value alone: the read-modify-write keeps
        // every change, and it publishes no other data.
        self.held.fetch_sub(1, Ordering::Relaxed);
    }

    /// A connection refused because its source holds its bound.
    pub(crate) fn refused_source(&self) {
        add(&self.refused_source, 1);
    }

    /// A connection refused because the thread holds its bound.
    pub(crate) fn refused_full(&self) {
        add(&self.refused_full, 1);
    }

    /// `count` more requests served.
    pub(crate) fn requests(&self, count: u64) {
        add(&self.requests, count);
    }

    /// One turn, which handed out `events` events, its wait not waiting
    /// where `unwaited` says.
    pub(crate) fn turn(&self, events: u64, unwaited: bool) {
        add(&self.turns, 1);
        add(&self.unwaited, u64::from(unwaited));
        add(&self.events, events);
        // Ordering: Relaxed -- a count read for its own value alone: the read-modify-write keeps
        // the largest, and it publishes no other data.
        self.most_events.fetch_max(events, Ordering::Relaxed);
    }

    /// A connection closed at its deadline.
    pub(crate) fn expired(&self) {
        add(&self.expired, 1);
    }

    /// A connection that spent its budget with more to do.
    pub(crate) fn spent(&self) {
        add(&self.spent, 1);
    }

    /// A connection that found no buffer.
    pub(crate) fn refused_buffer(&self) {
        add(&self.refused_buffer, 1);
    }

    /// A failure to accept, which rested the listener.
    pub(crate) fn refused_accept(&self) {
        add(&self.refused_accept, 1);
    }

    /// Its listener found shut for reading.
    pub(crate) fn listener_shut(&self) {
        add(&self.listener_shut, 1);
    }

    /// One more connection severed for `cause`: how many it severed for
    /// it now.
    pub(crate) fn severed(&self, cause: Cause) -> u64 {
        let counter = &self.severed[cause.place()];
        add(counter, 1);
        // Ordering: Relaxed -- the count was raised on this same thread, its own; only its value
        // is read.
        counter.load(Ordering::Relaxed)
    }
}

/// `count` added to `counter`: the thread's own count, which no other
/// writes -- a load and a store, rather than a locked add.
fn add(counter: &AtomicU64, count: u64) {
    // Ordering: Relaxed -- the thread's own count, which no other thread writes: its own load and
    // store keep every addition, and a reader elsewhere reads its value alone.
    counter.store(
        counter.load(Ordering::Relaxed).wrapping_add(count),
        Ordering::Relaxed,
    );
}

#[cfg(test)]
mod tests {
    use super::{Counts, Snapshot};
    use crate::severing::Cause;

    #[test]
    fn a_thread_s_counts_share_no_line_of_the_cache_with_another_s() {
        let threads: Vec<Counts> = (0..2).map(|_| Counts::default()).collect();
        assert_eq!(std::mem::align_of::<Counts>(), 128);
        let [one, other] =
            [&threads[0], &threads[1]].map(|counts| std::ptr::from_ref(counts).addr());
        assert!(other - one >= 128 && one % 128 == 0);
    }

    #[test]
    fn a_thread_s_counts_are_read_as_it_wrote_them() {
        let counts = Counts::default();
        assert_eq!(counts.read().events_per_turn().to_bits(), 0.0_f64.to_bits());
        counts.accepted();
        counts.accepted();
        counts.closed();
        counts.refused_source();
        counts.refused_full();
        counts.requests(5);
        counts.turn(3, false);
        counts.turn(1, true);
        counts.expired();
        counts.spent();
        counts.refused_buffer();
        counts.refused_accept();
        counts.listener_shut();
        assert_eq!(counts.severed(Cause::Read), 1);
        assert_eq!(counts.severed(Cause::Read), 2);
        assert_eq!(counts.severed(Cause::HungUp), 1);
        assert_eq!(
            counts.read(),
            Snapshot {
                held: 1,
                accepted: 2,
                refused_source: 1,
                refused_full: 1,
                requests: 5,
                turns: 2,
                unwaited: 1,
                events: 4,
                most_events: 3,
                expired: 1,
                spent: 1,
                refused_buffer: 1,
                refused_accept: 1,
                listener_shut: 1,
                severed: [0, 0, 0, 2, 0, 0, 0, 1],
            }
        );
        assert_eq!(counts.read().severed(Cause::Read), 2);
        assert_eq!(counts.read().events_per_turn().to_bits(), 2.0_f64.to_bits());
    }
}
