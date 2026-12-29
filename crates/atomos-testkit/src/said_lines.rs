// SPDX-License-Identifier: Apache-2.0

//! The lines a program a test started says, as a thread of the test's
//! hands them over a channel, searched for the first that matches.
//!
//! The search has one deadline, set once for the whole search and never
//! renewed by a line that does not match: a program that repeats a line
//! the test skips -- a run of failures said at its 1st, 2nd, 4th... --
//! would otherwise keep a test that waits for another line waiting for as
//! long as it repeats it, until the step's bound ended the test and named
//! it as a hang (measurement 0133, addendum of 2026-12-23).

use std::sync::mpsc::Receiver;
use std::time::Instant;

use crate::timeout::Deadline;

/// The first line of `said` that `matching` holds of, the lines before it
/// taken and dropped, by `until` -- a [`Deadline`] a
/// [`Timeout`](crate::timeout::Timeout) sets, once for the whole search.
///
/// `None` where no such line came by `until`, or where the sender ended
/// first. Past the deadline no line is taken, not even one waiting
/// already.
///
/// Its bound is a category, never a bare instant (CONTRIBUTING.md
/// §5d rule 35): this compiles,
///
/// ```
/// # use std::time::{Duration, Instant};
/// # use std::sync::mpsc::Receiver;
/// # use atomos_testkit::said_lines::first_matching;
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = |said: &Receiver<String>| first_matching(said, |_| true, Deadline::after(Timeout::Answer));
/// ```
///
/// and the same with a bare instant in its place does not:
///
/// ```compile_fail
/// # use std::time::{Duration, Instant};
/// # use std::sync::mpsc::Receiver;
/// # use atomos_testkit::said_lines::first_matching;
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = |said: &Receiver<String>| first_matching(said, |_| true, Instant::now());
/// ```
#[must_use]
pub fn first_matching(
    said: &Receiver<String>,
    matching: impl Fn(&str) -> bool,
    until: Deadline,
) -> Option<String> {
    first_matching_by(said, matching, until.instant())
}

/// [`first_matching`] by any instant: its tests show a deadline that has
/// passed and a short one, which no category is.
#[must_use]
pub(crate) fn first_matching_by(
    said: &Receiver<String>,
    matching: impl Fn(&str) -> bool,
    until: Instant,
) -> Option<String> {
    loop {
        let left = until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())?;
        let line = crate::waited::received_by(said, left).ok()?;
        if matching(&line) {
            return Some(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{first_matching, first_matching_by};
    use crate::timeout::{Deadline, Timeout};

    #[test]
    fn a_search_ends_at_its_deadline_while_lines_that_do_not_match_keep_coming() {
        // A sender that says a line the search skips, each as soon as the
        // last was taken, until the receiver is gone -- or, where the
        // search waited a line's while instead of the whole search's,
        // until [`Timeout::Answer`] has passed, and then says it stopped.
        let (lines, said) = mpsc::sync_channel(0);
        let stopped = Arc::new(AtomicBool::new(false));
        let sender = std::thread::spawn({
            let stopped = Arc::clone(&stopped);
            move || {
                let began = Instant::now();
                while began.elapsed() < Timeout::Answer.duration() {
                    if lines.send("<3>a failure, said again".to_owned()).is_err() {
                        return;
                    }
                }
                stopped.store(true, Ordering::SeqCst);
            }
        });
        let until = Instant::now() + Duration::from_millis(100);
        let found = first_matching_by(&said, |line| line.starts_with("<6>"), until);
        assert_eq!(found, None);
        assert!(
            !stopped.load(Ordering::SeqCst),
            "the search ended with the sender, not at its deadline"
        );
        drop(said);
        sender.join().expect("the sender ended");
    }

    #[test]
    fn the_first_line_that_matches_is_found_and_those_before_it_are_dropped() {
        let (lines, said) = mpsc::channel();
        for line in ["<3>one", "<3>two", "<6>three", "<6>four"] {
            lines.send(line.to_owned()).expect("sent");
        }
        let until = || Deadline::after(Timeout::Answer);
        let matching = |line: &str| line.starts_with("<6>");
        assert_eq!(
            first_matching(&said, matching, until()).as_deref(),
            Some("<6>three")
        );
        assert_eq!(
            first_matching(&said, matching, until()).as_deref(),
            Some("<6>four")
        );
        drop(lines);
        assert_eq!(first_matching(&said, matching, until()), None, "ended");
    }

    #[test]
    fn past_its_deadline_a_search_takes_no_line_not_even_one_waiting() {
        let (lines, said) = mpsc::channel();
        lines.send("<6>waiting".to_owned()).expect("sent");
        let passed = Instant::now();
        assert_eq!(first_matching_by(&said, |_| true, passed), None);
        assert_eq!(said.try_recv().as_deref(), Ok("<6>waiting"), "left");
    }
}
