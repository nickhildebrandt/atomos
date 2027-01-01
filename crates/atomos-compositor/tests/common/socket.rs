// SPDX-License-Identifier: GPL-3.0-or-later

//! The wait of a turn of a test's own on its sockets, as the compositor's
//! loop waits on its bus: for one of them to bring something, never a spin
//! that reads them again at once (§5d rule 44).

use std::os::fd::BorrowedFd;
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// Waits until one of `sockets` is readable -- the bus brought one of them
/// something -- or `left` passed. Each socket's connection reads everything
/// it holds at its turn, so that none waits unread.
pub(crate) fn readable(sockets: &[BorrowedFd<'_>], left: Duration) {
    let mut polled: Vec<PollFd<'_>> = sockets
        .iter()
        .map(|socket| PollFd::new(socket, PollFlags::IN))
        .collect();
    match atomos_syscall::event::poll(&mut polled, Some(&Timespec::from(left))) {
        // A signal ends the wait early: the turn after it waits again.
        Ok(_) => {}
        Err(error) if error == Errno::INTR => {}
        Err(error) => panic!("polled: {}", atomos_error::said(&error)),
    }
}
