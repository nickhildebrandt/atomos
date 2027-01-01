// SPDX-License-Identifier: Apache-2.0

//! A `poll(2)` bounded by a deadline that a signal does not cut short: the
//! kernel ends a `poll` with `EINTR` when a handler ran meanwhile -- it is
//! never restarted, whatever `SA_RESTART` says (`signal(7)`) -- which tells
//! nothing of what the wait waits for. The kit's waits for a process's end
//! ([`crate::processes::ended_within`]) and for a file's openings
//! ([`crate::watched::Openings::reached`]) ask again with the time left, as
//! atomos-syscall's own forked tests do; its wait for the file system
//! ([`crate::watched::until`]) is the event loop's, which does so itself;
//! and so does every test's own wait on a descriptor: this is its one way
//! (§5d rule 44).

use std::time::Instant;

use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// What `poll` answered, asked with the time left until `deadline`, and
/// asked again with what is left where a signal ended it ([`Errno::INTR`]).
///
/// # Errors
///
/// What `poll` answered but [`Errno::INTR`].
pub fn within<T>(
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

    use super::within;
    use crate::timeout::Timeout;

    /// The nanoseconds `left` says.
    fn nanoseconds(left: &Timespec) -> i128 {
        i128::from(left.tv_sec) * 1_000_000_000 + i128::from(left.tv_nsec)
    }

    /// Fault injection, oracle `signal(7)` (`poll` is never restarted): a
    /// poll a signal ends twice is asked again each time, with no more time
    /// than was left before, and its answer is the wait's.
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn a_poll_a_signal_ends_is_asked_again_with_the_time_left() {
        let deadline = Instant::now() + Timeout::Answer.duration();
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
    ///
    /// Verifies: STD-TEST-12
    #[test]
    fn any_other_answer_ends_the_wait_at_once() {
        let mut asked = 0;
        let answered: Result<usize, Errno> = within(Instant::now(), |left| {
            asked += 1;
            assert_eq!(nanoseconds(left), 0, "a deadline passed leaves no time");
            Err(Errno::NOMEM)
        });
        assert_eq!((answered, asked), (Err(Errno::NOMEM), 1));
        let mut asked = 0;
        let answered = within(Instant::now() + Timeout::Answer.duration(), |_| {
            asked += 1;
            Ok(0)
        });
        assert_eq!((answered, asked), (Ok(0), 1));
    }
}
