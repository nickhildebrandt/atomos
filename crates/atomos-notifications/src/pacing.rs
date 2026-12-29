// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! When the record is written: at most once in [`INTERVAL`], and a change
//! within [`INTERVAL`] of it -- the roadmap's M22.12, "persisted within
//! 1 s".
//!
//! Writing the whole record and syncing it and its directory at every
//! change made the disk's work a peer's to decide: one that sends
//! notifications in a loop had the daemon write without end. A change
//! now asks for a write at the later of now and a second after the last
//! one; changes until then are written with it. A burst costs two writes,
//! the first at once and the second a second later, whatever its length.
//!
//! A write that fails leaves what waited waiting: it is tried again an
//! interval later, and once more before the program ends, so that a disk
//! that was full and is freed loses nothing, and one that stays full is
//! asked once a second, not in a loop.
//!
//! The [`Pacer`] only decides; the program writes, and asks it how long it
//! may wait for the next message before a write is due. Its time is given
//! to it, so that its decisions are tested without a clock. What a pending
//! write means at the end -- `SIGTERM`, `SIGINT`, the bus gone -- is the
//! program's: it writes it before it ends.
//!
//! Between two looks at the pacer and the stop signals the program handles
//! [`TURN`] messages at the most ([`turn`]): a peer that sends without
//! pause holds back neither the write that is due nor the end that was
//! asked.

use std::time::{Duration, Instant};

/// The least time between two writes, and the most between a change and
/// its write.
pub const INTERVAL: Duration = Duration::from_secs(1);

/// The most messages the program handles before it looks at its pacer and
/// its stop signals again.
pub const TURN: usize = 64;

/// One turn of the program's loop: `step` -- which handles one message and
/// says whether there was one -- until there is none, or [`TURN`] times.
/// Whether the turn ended at its bound, more perhaps waiting.
///
/// # Errors
///
/// The first of `step`'s, which ends the turn.
pub fn turn<E>(mut step: impl FnMut() -> Result<bool, E>) -> Result<bool, E> {
    for _ in 0..TURN {
        if !step()? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// When the next write is due, from when the last was made and whether a
/// change waits for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pacer {
    /// When the record was last written.
    written: Option<Instant>,
    /// When the change waiting is to be written; `None` where none waits.
    due: Option<Instant>,
}

impl Pacer {
    /// The store changed at `now`: a write is due at the later of `now`
    /// and [`INTERVAL`] after the last write, where none is due already.
    pub fn changed(&mut self, now: Instant) {
        if self.due.is_none() {
            let earliest = self
                .written
                .and_then(|written| written.checked_add(INTERVAL))
                .unwrap_or(now);
            self.due = Some(earliest.max(now));
        }
    }

    /// Whether a change waits to be written.
    #[must_use]
    pub const fn pending(&self) -> bool {
        self.due.is_some()
    }

    /// Whether the write is due at `now`.
    #[must_use]
    pub fn due(&self, now: Instant) -> bool {
        self.due.is_some_and(|due| due <= now)
    }

    /// How long from `now` until the write is due: none where nothing
    /// waits, zero where it is due already.
    #[must_use]
    pub fn wait(&self, now: Instant) -> Option<Duration> {
        self.due.map(|due| due.saturating_duration_since(now))
    }

    /// The record was written at `now`: what waited is done, and the next
    /// write is [`INTERVAL`] away at the least.
    pub const fn written(&mut self, now: Instant) {
        self.written = Some(now);
        self.due = None;
    }

    /// A write tried at `now` failed: what waited waits still, and is due
    /// again [`INTERVAL`] later.
    pub fn failed(&mut self, now: Instant) {
        self.written(now);
        self.changed(now);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{INTERVAL, Pacer, TURN, turn};

    #[test]
    fn the_first_change_is_written_at_once() {
        let start = Instant::now();
        let mut pacer = Pacer::default();
        assert!(!pacer.pending());
        assert!(!pacer.due(start));
        assert_eq!(pacer.wait(start), None);
        pacer.changed(start);
        assert!(pacer.pending());
        assert!(pacer.due(start));
        assert_eq!(pacer.wait(start), Some(Duration::ZERO));
    }

    #[test]
    fn changes_within_a_second_of_a_write_wait_for_the_second_to_end() {
        let start = Instant::now();
        let mut pacer = Pacer::default();
        pacer.changed(start);
        pacer.written(start);
        assert!(!pacer.pending());
        let soon = start + INTERVAL * 3 / 10;
        pacer.changed(soon);
        // A later change keeps the write already due: it comes with it.
        pacer.changed(start + INTERVAL * 9 / 10);
        assert!(!pacer.due(soon));
        assert_eq!(pacer.wait(soon), Some(INTERVAL * 7 / 10));
        assert!(pacer.due(start + INTERVAL));
        // Past the wait: zero, not a wait backwards.
        assert_eq!(pacer.wait(start + 2 * INTERVAL), Some(Duration::ZERO));
    }

    #[test]
    fn a_failed_write_is_tried_again_an_interval_later() {
        let start = Instant::now();
        let mut pacer = Pacer::default();
        pacer.changed(start);
        pacer.failed(start);
        // Still waiting, so that the program's end writes it too.
        assert!(pacer.pending());
        assert!(!pacer.due(start + INTERVAL / 2));
        assert!(pacer.due(start + INTERVAL));
        pacer.written(start + INTERVAL);
        assert!(!pacer.pending());
    }

    #[test]
    fn a_turn_ends_when_nothing_is_left_or_at_its_bound() {
        let mut left = 3_u8;
        let ended = turn(|| -> Result<bool, ()> {
            let had = left > 0;
            left = left.saturating_sub(1);
            Ok(had)
        });
        assert_eq!((ended, left), (Ok(false), 0));
        // A peer that never stops sending: the turn stops at its bound.
        let mut handled = 0;
        let ended = turn(|| -> Result<bool, ()> {
            assert!(handled < TURN, "a turn handled more than {TURN}");
            handled += 1;
            Ok(true)
        });
        assert_eq!((ended, handled), (Ok(true), TURN));
        // A step's error ends it.
        let mut tried = 0;
        let ended = turn(|| {
            tried += 1;
            Err("the bus closed")
        });
        assert_eq!((ended, tried), (Err("the bus closed"), 1));
    }

    #[test]
    fn a_change_long_after_the_last_write_is_written_at_once() {
        let start = Instant::now();
        let mut pacer = Pacer::default();
        pacer.written(start);
        let later = start + 5 * INTERVAL;
        pacer.changed(later);
        assert!(pacer.due(later));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn writes_are_a_second_apart_and_no_change_waits_longer(
            gaps in proptest::collection::vec(0_u64..2_500, 1..200),
        ) {
            // A change after each gap, in milliseconds; the program writes
            // whenever a write is due, as its loop does at each wake.
            let start = Instant::now();
            let mut pacer = Pacer::default();
            let mut now = start;
            let mut writes: Vec<Instant> = Vec::new();
            let mut waiting: Option<Instant> = None;
            for gap in gaps {
                let next = now + Duration::from_millis(gap);
                // The loop wakes when the write is due, if before the change.
                if let Some(wait) = pacer.wait(now)
                    && now + wait <= next
                {
                    let at = now + wait;
                    prop_assert!(pacer.due(at));
                    pacer.written(at);
                    writes.push(at);
                    let changed = waiting.take().expect("a change waited");
                    prop_assert!(at.duration_since(changed) <= INTERVAL);
                }
                now = next;
                pacer.changed(now);
                waiting.get_or_insert(now);
            }
            for pair in writes.windows(2) {
                prop_assert!(pair[1].duration_since(pair[0]) >= INTERVAL);
            }
        }
    }
}
