// SPDX-License-Identifier: Apache-2.0

//! How many entries one line of a program's source may say: at most
//! [`BURST`] within [`INTERVAL`], the rest left out and counted, and the
//! count said once the interval is over -- with the next entry the program
//! says, from any line, as [`ENTRIES_LEFT_OUT`](crate::message::journal::ENTRIES_LEFT_OUT)
//! (decision 0256).
//!
//! The limit is the line's, not the program's: a program caught in a loop
//! that says the same failure a thousand times a second fills its share and
//! no more, and every other line of the same program goes on being heard.
//! journald's own limit, 10,000 entries in 30 seconds a service (the
//! journal module), is the program's whole, and drops whatever comes after
//! it, from any line; the line's limit is a tenth of it, so that one loop
//! never exhausts journald's on its own. An audit record -- a secret or a
//! credential handed out or kept, a record of who was given what -- is no
//! line's share and passes whole ([`crate::entry::Entry::audited`]): a
//! client that asks often must not turn what it was given into a count.

use std::collections::HashMap;
use std::panic::Location;
use std::time::{Duration, Instant};

/// How many entries one line says within [`INTERVAL`] before the rest are
/// left out.
pub const BURST: u32 = 1_000;

/// How long a line's count runs before it starts again.
pub const INTERVAL: Duration = Duration::from_secs(30);

/// A line's entries in the interval that runs.
#[derive(Debug, Clone, Copy)]
struct Count {
    /// The line.
    location: &'static Location<'static>,
    /// When the interval started.
    since: Instant,
    /// How many the line said in it.
    said: u32,
    /// How many it left out in it.
    left_out: u32,
}

/// What became of the lines of one program.
#[derive(Debug, Default)]
pub struct Limiter {
    /// Each line's count, by its place in the source.
    lines: HashMap<(&'static str, u32, u32), Count>,
}

/// A line's entries left out in an interval that is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftOut {
    /// The line that said them.
    pub location: &'static Location<'static>,
    /// How many.
    pub count: u32,
    /// How long the interval they were left out in was.
    pub within: Duration,
}

impl Limiter {
    /// Whether an entry `location` says at `now` is to be said; and, to be
    /// said before it, the count of every line whose interval is over with
    /// entries left out, in the order of their places.
    pub fn admit(
        &mut self,
        location: &'static Location<'static>,
        now: Instant,
    ) -> (bool, Vec<LeftOut>) {
        let mut ended = Vec::new();
        self.lines.retain(|_, count| {
            if now.duration_since(count.since) < INTERVAL {
                return true;
            }
            if count.left_out > 0 {
                ended.push(LeftOut {
                    location: count.location,
                    count: count.left_out,
                    within: INTERVAL,
                });
            }
            false
        });
        ended.sort_unstable_by_key(|left_out| {
            (
                left_out.location.file(),
                left_out.location.line(),
                left_out.location.column(),
            )
        });
        let count = self
            .lines
            .entry((location.file(), location.line(), location.column()))
            .or_insert(Count {
                location,
                since: now,
                said: 0,
                left_out: 0,
            });
        let admitted = count.said < BURST;
        if admitted {
            count.said += 1;
        } else {
            count.left_out += 1;
        }
        (admitted, ended)
    }

    /// How many entries the line at `file` and `line` said in the interval
    /// that runs, at any column: what a test of a `say` reads to know its
    /// entry was counted at its caller's line.
    #[cfg(test)]
    pub(crate) fn said_at(&self, file: &str, line: u32) -> u32 {
        self.lines
            .iter()
            .filter(|((at, number, _), _)| *at == file && *number == line)
            .map(|(_, count)| count.said)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use std::panic::Location;
    use std::time::{Duration, Instant};

    use super::{BURST, INTERVAL, LeftOut, Limiter};

    #[track_caller]
    fn here() -> &'static Location<'static> {
        Location::caller()
    }

    #[test]
    fn a_line_says_its_burst_then_is_left_out_and_counted_until_its_interval_ends() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let looping = here();
        for _ in 0..BURST {
            assert_eq!(limiter.admit(looping, start), (true, Vec::new()));
        }
        for _ in 0..7 {
            assert_eq!(
                limiter.admit(looping, start + INTERVAL / 30),
                (false, Vec::new())
            );
        }
        // Another line is heard while the first is left out.
        let other = here();
        assert_eq!(
            limiter.admit(other, start + INTERVAL / 15),
            (true, Vec::new())
        );
        // Once the interval is over, the next entry from any line comes after
        // the count of what was left out, and the line starts again.
        let (admitted, ended) = limiter.admit(other, start + INTERVAL);
        assert!(admitted);
        assert_eq!(
            ended,
            [LeftOut {
                location: looping,
                count: 7,
                within: INTERVAL
            }]
        );
        assert_eq!(limiter.admit(looping, start + INTERVAL), (true, Vec::new()));
    }

    #[test]
    fn an_interval_with_nothing_left_out_ends_without_a_word() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let line = here();
        assert_eq!(limiter.admit(line, start), (true, Vec::new()));
        assert_eq!(
            limiter.admit(line, start + INTERVAL * 2),
            (true, Vec::new())
        );
    }

    #[test]
    fn counts_that_end_together_are_said_in_the_order_of_their_places() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let first = here();
        let second = here();
        for line in [second, first] {
            for _ in 0..=BURST {
                let _ = limiter.admit(line, start);
            }
        }
        let (_, ended) = limiter.admit(here(), start + INTERVAL);
        let lines: Vec<u32> = ended
            .iter()
            .map(|left_out| left_out.location.line())
            .collect();
        assert_eq!(lines, [first.line(), second.line()]);
    }

    proptest::proptest! {
        #[test]
        fn every_entry_of_a_line_is_said_or_counted_once(
            gaps in proptest::collection::vec(0u64..2_000, 1..600),
        ) {
            let mut limiter = Limiter::default();
            let line = here();
            let mut now = Instant::now();
            let (mut said, mut counted) = (0u64, 0u64);
            for gap in &gaps {
                now += Duration::from_millis(*gap);
                let (admitted, ended) = limiter.admit(line, now);
                said += u64::from(admitted);
                counted += ended.iter().map(|left_out| u64::from(left_out.count)).sum::<u64>();
            }
            let (_, ended) = limiter.admit(here(), now + INTERVAL);
            counted += ended.iter().map(|left_out| u64::from(left_out.count)).sum::<u64>();
            proptest::prop_assert_eq!(said + counted, gaps.len() as u64);
        }
    }
}
