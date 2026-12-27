// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `event::poll` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! Waiting until descriptors are ready: `poll(2)`, the one wait on
//! descriptors every program of atomos makes -- the runner's for a
//! program's end beside its pipes ([`crate::supervision`]), a process's
//! end on its pidfd ([`crate::process::ended_by`]), and atomos-syscall's
//! `event::poll`, which waits here (decision 0200, roadmap M0.294).

use std::marker::PhantomData;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::time::{Duration, Instant};

use crate::{Errno, raw};

/// One descriptor waited for, `struct pollfd`, borrowed for as long as the
/// value lives.
#[derive(Debug, Clone, Copy)]
pub struct PollFd<'a> {
    raw: libc::pollfd,
    descriptor: PhantomData<BorrowedFd<'a>>,
}

impl<'a> PollFd<'a> {
    /// `file` waited for until it is ready for `events`, `POLL*` bits.
    #[must_use]
    pub fn new(file: BorrowedFd<'a>, events: i16) -> Self {
        Self {
            raw: libc::pollfd {
                fd: file.as_raw_fd(),
                events,
                revents: 0,
            },
            descriptor: PhantomData,
        }
    }

    /// `file` waited for until it has something to read -- or its writer
    /// is gone, or the process it names has ended: `POLLIN`.
    #[must_use]
    pub fn readable(file: BorrowedFd<'a>) -> Self {
        Self::new(file, libc::POLLIN)
    }

    /// What it was ready for when [`poll`] returned, `POLL*` bits: none
    /// where it timed out.
    #[must_use]
    pub const fn revents(&self) -> i16 {
        self.raw.revents
    }
}

/// `poll(2)`: returns once one of `descriptors` is ready, or `timeout` has
/// passed -- never, for `None`; how many are. A length beyond what the
/// kernel's `timespec` holds, `i64::MAX` seconds, is waited as that.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal's handler ran
/// on this thread first.
pub fn poll(descriptors: &mut [PollFd<'_>], timeout: Option<Duration>) -> Result<usize, Errno> {
    let timeout = timeout.map(|timeout| libc::timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    });
    let mut asked: Vec<libc::pollfd> = descriptors
        .iter()
        .map(|descriptor| descriptor.raw)
        .collect();
    let ready = raw::event::ppoll(&mut asked, timeout.as_ref())?;
    for (descriptor, answered) in descriptors.iter_mut().zip(asked) {
        descriptor.raw.revents = answered.revents;
    }
    Ok(ready)
}

/// [`poll`] until `deadline` -- never, for `None` -- however many signals
/// come meanwhile: the kernel ends a `poll` with [`Errno::INTR`] when a
/// handler ran, and never restarts it, whatever `SA_RESTART` says
/// (`signal(7)`), which tells nothing of what is waited for; so it is
/// asked again with the time left, never with the whole bound again. How
/// many of `descriptors` are ready: nought where the deadline came first.
///
/// # Errors
///
/// What the kernel answered but [`Errno::INTR`].
pub fn poll_until(
    descriptors: &mut [PollFd<'_>],
    deadline: Option<Instant>,
) -> Result<usize, Errno> {
    asked_until(deadline, |left| poll(descriptors, left))
}

/// What `asked` answered, given the time left until `deadline` -- none for
/// no deadline -- and asked again with what is left where a signal ended
/// it ([`Errno::INTR`]).
fn asked_until(
    deadline: Option<Instant>,
    mut asked: impl FnMut(Option<Duration>) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    loop {
        let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        match asked(left) {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::asked_until;
    use crate::Errno;

    /// Verifies: REQ-CI-359. Technique: fault-injection. Oracle: specification.
    /// `signal(7)`: `poll` is never restarted, so a
    /// wait a signal ends twice is asked again each time, with no more time
    /// than was left before and never more than the bound, and its answer
    /// is the wait's.
    #[test]
    fn a_wait_a_signal_ends_is_asked_again_with_the_time_left() {
        let bound = Timeout::Answer.duration();
        let deadline = Instant::now() + bound;
        let mut asked = Vec::new();
        let answered = asked_until(Some(deadline), |left| {
            asked.push(left.expect("a deadline gives a bound"));
            if asked.len() < 3 {
                Err(Errno::INTR)
            } else {
                Ok(1)
            }
        });
        assert_eq!(answered, Ok(1));
        assert_eq!(asked.len(), 3);
        assert!(asked.windows(2).all(|pair| pair[1] <= pair[0]), "{asked:?}");
        assert!(asked.iter().all(|left| *left <= bound), "{asked:?}");
    }

    /// Verifies: REQ-CI-359. Technique: partition. Oracle: specification.
    /// The answers and the bounds: any answer
    /// but a signal's is the wait's at once, a deadline that has passed
    /// leaves no time, and no deadline is no bound.
    #[test]
    fn any_other_answer_ends_the_wait_at_once_and_no_deadline_is_no_bound() {
        let mut times = 0;
        let answered = asked_until(Some(Instant::now()), |left| {
            times += 1;
            assert_eq!(
                left,
                Some(std::time::Duration::ZERO),
                "a deadline passed leaves no time"
            );
            Err(Errno::BADF)
        });
        assert_eq!((answered, times), (Err(Errno::BADF), 1));
        let unbounded = asked_until(None, |left| {
            assert!(left.is_none(), "no deadline, no bound");
            Ok(2)
        });
        assert_eq!(unbounded, Ok(2));
    }
}
