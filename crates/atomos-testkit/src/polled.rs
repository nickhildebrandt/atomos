// SPDX-License-Identifier: Apache-2.0

//! A `poll(2)` bounded by a deadline that a signal does not cut short: the
//! kernel ends a `poll` with `EINTR` when a handler ran meanwhile -- it is
//! never restarted, whatever `SA_RESTART` says (`signal(7)`) -- which tells
//! nothing of what the wait waits for. The kit's event waits
//! ([`crate::processes::ended_within`], [`crate::watched::until`]) ask
//! again with the time left, as atomos-syscall's own forked tests do, and
//! so does every test's own wait on a descriptor: this is its one way
//! (§5d rule 44).

use std::time::Instant;

use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::timeout::Deadline;

/// What `poll` answered, asked with the time left until `deadline`, and
/// asked again with what is left where a signal ended it ([`Errno::INTR`]).
///
/// Its bound is a category, never a bare instant (CONTRIBUTING.md
/// §5d rule 35): this compiles,
///
/// ```
/// # use std::time::{Duration, Instant};
/// # use atomos_testkit::polled::within;
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = || within(Deadline::after(Timeout::Answer), |_| Ok(0));
/// ```
///
/// and the same with a bare instant in its place does not:
///
/// ```compile_fail
/// # use std::time::{Duration, Instant};
/// # use atomos_testkit::polled::within;
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = || within(Instant::now(), |_| Ok(0));
/// ```
///
/// # Errors
///
/// What `poll` answered but [`Errno::INTR`].
pub fn within<T>(
    deadline: Deadline,
    poll: impl FnMut(&Timespec) -> Result<T, Errno>,
) -> Result<T, Errno> {
    within_by(deadline.instant(), poll)
}

/// [`within`] by any instant: the kit's waits, whose deadlines their own
/// bounds set, and its tests, which show a deadline that has passed, which
/// no category is.
///
/// # Errors
///
/// As [`within`].
pub(crate) fn within_by<T>(
    deadline: Instant,
    mut poll: impl FnMut(&Timespec) -> Result<T, Errno>,
) -> Result<T, Errno> {
    loop {
        let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
        match poll(&left) {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;

    use super::{within, within_by};
    use crate::timeout::{Deadline, Timeout};

    /// The nanoseconds `left` says.
    fn nanoseconds(left: &Timespec) -> i128 {
        i128::from(left.tv_sec) * 1_000_000_000 + i128::from(left.tv_nsec)
    }

    /// Fault injection, oracle `signal(7)` (`poll` is never restarted): a
    /// poll a signal ends twice is asked again each time, with no more time
    /// than was left before, and its answer is the wait's.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_poll_a_signal_ends_is_asked_again_with_the_time_left() {
        let deadline = Deadline::after(Timeout::Answer);
        let mut asked: Vec<i128> = Vec::new();
        let answered = within(deadline, |left| {
            asked.push(nanoseconds(left));
            if asked.len() < 3 {
                Err(Errno::INTR)
            } else {
                Ok(1)
            }
        });
        assert_eq!(answered, Ok(1));
        assert_eq!(asked.len(), 3);
        assert!(asked.windows(2).all(|pair| pair[1] <= pair[0]), "{asked:?}");
        let bound = i128::try_from(Timeout::Answer.duration().as_nanos()).expect("small");
        assert!(asked.iter().all(|left| *left <= bound), "{asked:?}");
    }

    /// Equivalence partitioning of the answers: any but a signal's is the
    /// wait's at once, and a deadline that has passed leaves nothing.
    /// Verifies: STD-TEST-12
    #[test]
    fn any_other_answer_ends_the_wait_at_once() {
        let mut asked = 0;
        let answered: Result<usize, Errno> = within_by(Instant::now(), |left| {
            asked += 1;
            assert_eq!(nanoseconds(left), 0, "a deadline passed leaves no time");
            Err(Errno::NOMEM)
        });
        assert_eq!((answered, asked), (Err(Errno::NOMEM), 1));
        let mut asked = 0;
        let answered = within(Deadline::after(Timeout::Answer), |_| {
            asked += 1;
            Ok(0)
        });
        assert_eq!((answered, asked), (Ok(0), 1));
    }
}
