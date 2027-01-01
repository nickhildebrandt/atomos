// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/event/poll_fd.rs`, `src/event/poll.rs`;
//! changed by atomos as the crate's `ATTRIBUTION.md` says file by file.
//!
//! Waiting until descriptors are ready: `poll(2)`, the one wrapper of the
//! call, and the one wait held to its timeout whatever signals come
//! ([`uninterrupted`]) -- beneath atomos-syscall, whose `event::poll` and
//! `event::epoll::wait` are its typed front and wait through it, and the
//! runner's own wait for a program's end beside its pipes
//! ([`crate::supervision`]) (decision 0200, roadmap M0.294).
//!
//! **A wait is held to its timeout, whatever signals come.** The kernel
//! ends a wait for descriptors with `EINTR` where a signal's handler ran
//! in the waiting thread, whatever `SA_RESTART` says (signal(7));
//! atomos-syscall's `event` module says when else it does. So
//! [`uninterrupted`] keeps the timeout by the monotonic clock from its
//! call, and a wait a signal interrupts is made again with what is left:
//! never sooner than its timeout, and later only by as long as the thread
//! was kept from running past it. No caller handles `EINTR` from it.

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

    /// What it was ready for when [`poll`] returned, `POLL*` bits: none
    /// where it timed out.
    #[must_use]
    pub const fn revents(&self) -> i16 {
        self.raw.revents
    }
}

/// `poll(2)`: returns once one of `descriptors` is ready, or once the
/// timeout `left` says is left after what has passed of the wait is over --
/// never, where it says `None`; how many are. A signal never ends the wait
/// sooner ([`uninterrupted`]).
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a timeout out of range;
/// never [`Errno::INTR`].
pub fn poll(
    descriptors: &mut [PollFd<'_>],
    left: impl Fn(Duration) -> Option<libc::timespec>,
) -> Result<usize, Errno> {
    let mut asked: Vec<libc::pollfd> = descriptors
        .iter()
        .map(|descriptor| descriptor.raw)
        .collect();
    let ready = uninterrupted(left, |timeout| raw::event::ppoll(&mut asked, timeout))?;
    for (descriptor, answered) in descriptors.iter_mut().zip(asked) {
        descriptor.raw.revents = answered.revents;
    }
    Ok(ready)
}

/// `wait` handed the timeout `left` says is left after what has passed of
/// the wait -- nothing, at the first call --, and handed it again each time
/// a signal ends it first (`EINTR`): the one place a wait for descriptors
/// is held to its timeout (the module's words), by the monotonic clock from
/// the first call. `left` says a wait without end by `None`, and hands one
/// that is no length on as it is, for the kernel to refuse.
///
/// # Errors
///
/// What `wait` answered other than [`Errno::INTR`].
pub fn uninterrupted<T>(
    left: impl Fn(Duration) -> Option<libc::timespec>,
    mut wait: impl FnMut(Option<&libc::timespec>) -> Result<T, Errno>,
) -> Result<T, Errno> {
    let started = Instant::now();
    loop {
        let timeout = left(started.elapsed());
        match wait(timeout.as_ref()) {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

/// `within` less what has `passed`, nought once it has, as the kernel
/// takes a length -- at most `i64::MAX` seconds, which no wait of atomos's
/// comes near: what a wait bounded by a [`Duration`] hands [`poll`] as
/// `left`.
#[must_use]
pub(crate) fn left_of(within: Duration, passed: Duration) -> libc::timespec {
    let left = within.saturating_sub(passed);
    libc::timespec {
        tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(left.subsec_nanos()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;
    use std::time::Duration;

    use super::{PollFd, left_of, poll};

    /// What is left of a wait is what was asked less what passed, nought
    /// once it passed, and the longest length the kernel takes past that.
    /// Technique: boundary. Oracle: the arithmetic of lengths.
    #[test]
    fn what_is_left_of_a_wait_is_what_was_asked_less_what_passed() {
        let left = left_of(Duration::new(3, 500), Duration::from_secs(1));
        assert_eq!((left.tv_sec, left.tv_nsec), (2, 500));
        let left = left_of(Duration::from_secs(1), Duration::from_secs(3));
        assert_eq!((left.tv_sec, left.tv_nsec), (0, 0));
        let left = left_of(Duration::MAX, Duration::ZERO);
        assert_eq!((left.tv_sec, left.tv_nsec), (i64::MAX, 999_999_999));
    }

    /// A descriptor with something to read is ready, and one without times
    /// out. Technique: partition. Oracle: poll(2).
    #[test]
    fn a_descriptor_with_something_to_read_is_ready_and_one_without_is_not() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let (quiet, _quiet_writer) = std::io::pipe().expect("a pipe");
        let mut asked = [
            PollFd::new(reader.as_fd(), libc::POLLIN),
            PollFd::new(quiet.as_fd(), libc::POLLIN),
        ];
        assert_eq!(
            poll(&mut asked, |passed| Some(left_of(Duration::ZERO, passed))),
            Ok(0)
        );
        assert_eq!(asked[0].revents(), 0);
        writer.write_all(b"x").expect("written");
        assert_eq!(poll(&mut asked, |_| None), Ok(1));
        assert_eq!(asked[0].revents(), libc::POLLIN);
        assert_eq!(asked[1].revents(), 0);
    }
}
