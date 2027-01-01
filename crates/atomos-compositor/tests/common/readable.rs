// SPDX-License-Identifier: GPL-3.0-or-later

//! Descriptors waited for until one has something to read, as a test's
//! own turn waits on its sockets: `poll(2)` with the time left until the
//! test's bound, asked again with what is left where a signal ended it --
//! the kernel never restarts a `poll`, whatever `SA_RESTART` says
//! (`signal(7)`).

use std::os::fd::BorrowedFd;
use std::time::Instant;

use atomos_syscall::event::{PollFd, PollFlags, poll};

/// Waits until one of `descriptors` has something to read -- or its peer
/// hung up, which a read then says -- or `until` passed: whether one has.
///
/// # Panics
///
/// Where the wait itself fails, but for a signal.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn readable(descriptors: &[BorrowedFd<'_>], until: Instant) -> bool {
    let mut polled: Vec<PollFd<'_>> = descriptors
        .iter()
        .map(|descriptor| PollFd::new(descriptor, PollFlags::IN))
        .collect();
    atomos_testkit::polled::within(until, |left| poll(&mut polled, Some(left)))
        .unwrap_or_else(|error| panic!("polled: {}", atomos_error::said(&error)))
        > 0
}
