// SPDX-License-Identifier: GPL-3.0-or-later

//! A frame's memory as the program makes one for a request, and a request
//! sent with memories beside it.

use std::fs::File;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::UnixDatagram;

use atomos_syscall::fs::{MemfdFlags, memfd_create};
use atomos_syscall::net::{SendFlags, sendmsg};

/// A memory file as the program makes a frame's: empty, open to sealing.
pub(crate) fn memory() -> File {
    File::from(
        memfd_create("frame", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
            .expect("a memory file"),
    )
}

/// `request` sent on `channel` with `memories` beside it: one, as the
/// program sends a request, or another count, as a breaker does.
pub(crate) fn asked(channel: &UnixDatagram, request: &[u8], memories: &[&File]) {
    let descriptors: Vec<BorrowedFd<'_>> = memories.iter().map(|memory| memory.as_fd()).collect();
    sendmsg(channel, request, &descriptors, SendFlags::NOSIGNAL).expect("the request");
}
