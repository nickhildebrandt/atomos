// SPDX-License-Identifier: GPL-3.0-or-later

//! The wait of a turn of a test's own on its sockets, as the compositor's
//! loop waits on its bus: for one of them to bring something, never a spin
//! that reads them again at once (§5d rule 44).

use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

/// Waits until one of `sockets` is readable -- the bus brought one of them
/// something -- or `left` passed, by the tests' one wait on their
/// descriptors ([`super::readable::readable`]). Each socket's connection
/// reads everything it holds at its turn, so that none waits unread.
pub(crate) fn readable(sockets: &[BorrowedFd<'_>], left: Duration) {
    let _ready = super::readable::readable(sockets, Instant::now() + left);
}
