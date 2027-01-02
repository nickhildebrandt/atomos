// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/fd_readable_set.rs`; the macOS `select` variant
//! cut; `poll` only; its names, documentation and lints by atomos's rules.

use std::fmt;
use std::os::unix::prelude::*;
use std::time::Duration;

use libc::c_int;

/// How long a wait for a readable descriptor lasts.
#[derive(Debug, Clone, Copy)]
pub enum Timeout {
    /// At most this long.
    Duration(Duration),
    /// Until a descriptor is readable or a signal interrupts the wait.
    Forever,
}

impl Timeout {
    /// No wait at all: the descriptors are looked at once.
    pub const ZERO: Timeout = Timeout::Duration(Duration::ZERO);

    /// Convert to `poll`'s milliseconds, -1 for forever.
    fn as_poll_milliseconds(&self) -> c_int {
        match self {
            // Negative values mean wait forever in poll-speak.
            Timeout::Forever => -1,
            Timeout::Duration(duration) => {
                let Ok(milliseconds) = c_int::try_from(duration.as_millis()) else {
                    panic!(
                        "a bounded wait is shorter than poll's longest, c_int::MAX milliseconds"
                    );
                };
                milliseconds
            }
        }
    }
}

/// Returns `true` if the fd is or becomes readable within the given timeout.
/// This returns `false` if the waiting is interrupted by a signal.
#[must_use]
pub fn is_fd_readable(fd: i32, timeout: Timeout) -> bool {
    FdReadableSet::is_fd_readable(fd, timeout)
}

/// Returns whether an fd is readable.
#[must_use]
pub fn poll_fd_readable(fd: i32) -> bool {
    FdReadableSet::poll_fd_readable(fd)
}

/// A modest wrapper around `poll()`.
/// This allows accumulating a set of fds and then seeing if they are readable.
/// This only handles readability.
#[derive(Default)]
pub struct FdReadableSet {
    pollfds: Vec<libc::pollfd>,
}

impl fmt::Debug for FdReadableSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_list()
            .entries(self.pollfds.iter().map(|pollfd| pollfd.fd))
            .finish()
    }
}

impl FdReadableSet {
    /// Construct an empty set.
    #[must_use]
    pub fn new() -> FdReadableSet {
        FdReadableSet {
            pollfds: Vec::new(),
        }
    }

    /// Reset back to an empty set.
    pub fn clear(&mut self) {
        self.pollfds.clear();
    }

    /// Add an fd to the set. The fd is ignored if negative (for convenience). The fd is also
    /// ignored if it's already in the set.
    pub fn add(&mut self, fd: RawFd) {
        if fd < 0 {
            return;
        }
        let Err(position) = self.pollfds.binary_search_by_key(&fd, |pollfd| pollfd.fd) else {
            return;
        };

        self.pollfds.insert(
            position,
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
        );
    }

    /// Returns `true` if the given `fd` has input available to read or has been HUP'd.
    /// Returns `false` if `fd` is negative or was not found in the set.
    #[must_use]
    pub fn test(&self, fd: RawFd) -> bool {
        // If a pipe is widowed with no data, Linux sets POLLHUP but not POLLIN, so test for both.
        if let Ok(position) = self.pollfds.binary_search_by_key(&fd, |pollfd| pollfd.fd) {
            let pollfd = &self.pollfds[position];
            debug_assert_eq!(pollfd.fd, fd);
            return pollfd.revents & (libc::POLLIN | libc::POLLHUP) != 0;
        }
        false
    }

    fn do_poll(fds: &mut [libc::pollfd], timeout: Timeout) -> c_int {
        let Ok(count) = libc::nfds_t::try_from(fds.len()) else {
            panic!("a set holds fewer descriptors than poll's count can say");
        };
        unsafe { libc::poll(fds.as_mut_ptr(), count, timeout.as_poll_milliseconds()) }
    }

    /// Call `poll()`. Note this destructively modifies the set. Return the result of `poll()`.
    pub fn check_readable(&mut self, timeout: Timeout) -> c_int {
        if self.pollfds.is_empty() {
            return 0;
        }
        Self::do_poll(&mut self.pollfds, timeout)
    }

    /// Check if a single fd is readable, with a given timeout.
    /// Return `true` if `fd` is readable, `false` otherwise.
    #[must_use]
    pub fn is_fd_readable(fd: RawFd, timeout: Timeout) -> bool {
        if fd < 0 {
            return false;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = Self::do_poll(std::slice::from_mut(&mut pfd), timeout);
        ret > 0 && (pfd.revents & libc::POLLIN) != 0
    }

    /// Check if a single fd is readable, without blocking.
    /// Return true if readable, false if not.
    #[must_use]
    pub fn poll_fd_readable(fd: RawFd) -> bool {
        Self::is_fd_readable(fd, Timeout::ZERO)
    }
}
