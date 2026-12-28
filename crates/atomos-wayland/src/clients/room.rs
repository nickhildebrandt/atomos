// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Room on a client's connection: whether what is sent it now is taken
//! without waiting, and a descriptor that is readable while a connection
//! awaited has room.
//!
//! `wayland-backend` 0.3.17 writes what is sent a client into a buffer of
//! 4 KiB (`DEFAULT_MAX_BUFFER_SIZE`), which it writes into the socket as
//! the socket takes it; a message that finds both full ends the client
//! (`E2BIG`). What is told in pieces, as the shell's state is
//! (`crate::shell`), is sent only where the connection has room: the
//! backend wrote everything it held -- a flush of the client ended whole --
//! and the socket polls writable, which for a Unix stream socket means at
//! most a quarter of its send buffer is unread by the peer (Linux's
//! `unix_writable`). Three quarters are free then, counted as the kernel
//! counts what it holds, its bookkeeping in; the room told is a quarter of
//! the send buffer the socket has, so that a piece of it goes into the
//! socket whole however the kernel's bookkeeping of the backend's 4 KiB
//! writes comes out, and whatever buffer the machine gives a socket
//! (`net.core.wmem_default`). A flush that fails other than for want of
//! room is a connection that takes nothing any more, whose peer shut its
//! reading or reset it: the client is ended, as the backend ends one whose
//! write fails, so that it is forgotten by the next dispatch instead of
//! awaited for room it never has.
//!
//! A connection becomes writable when its peer reads, which only the kernel
//! sees: each connection is watched by an epoll instance of its own from
//! its insertion on, for nothing while it is not awaited and for `EPOLLOUT`,
//! level-triggered, while it is, so that the instance's descriptor is
//! readable for as long as a connection awaited is writable -- a source of
//! the compositor's loop, which wakes it to send the next piece, and never
//! once a connection has nothing more to be sent or no room. libwayland
//! watches its clients so (`wl_event_source_fd_update`). A connection hung
//! up, or ended here and still writable, wakes the loop until a dispatch
//! forgets it ([`super::Clients::dispatch`]); the loop dispatches the
//! clients at this wake as at their sockets', since `wayland-backend`
//! drops a client it ended only in a dispatch that read something.

use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_syscall::event::epoll::{self, Event, EventFlags};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::sockopt::socket_send_buffer_size;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use wayland_server::DisplayHandle;
use wayland_server::backend::{ClientId, DisconnectReason};

/// The epoll instance the connections awaited are watched by.
#[derive(Debug)]
pub(super) struct Waker {
    epoll: OwnedFd,
}

impl Waker {
    /// An instance watching nothing.
    pub(super) fn new() -> Result<Self, Errno> {
        Ok(Self {
            epoll: epoll::create()?,
        })
    }

    /// `socket` watched, awaited for nothing yet.
    ///
    /// # Errors
    ///
    /// Where the kernel refused: no memory, or the user's epoll watches
    /// used up.
    pub(super) fn watch(&self, socket: &UnixStream) -> Result<(), Errno> {
        epoll::add(
            &self.epoll,
            socket,
            Event {
                flags: EventFlags::empty(),
                data: 0,
            },
        )
    }

    /// `socket`, watched, awaited for room or no longer: whether the
    /// kernel took the change. `EPOLL_CTL_MOD` fails only for a descriptor
    /// not watched (`ENOENT`) or flags it refuses (`EINVAL`), neither of
    /// which this is -- every connection is watched from its insertion to
    /// its end, which closes it -- and a change not taken is asked again
    /// the next turn.
    pub(super) fn awaited(&self, socket: &UnixStream, awaited: bool) -> bool {
        let flags = if awaited {
            EventFlags::OUT
        } else {
            EventFlags::empty()
        };
        epoll::modify(&self.epoll, socket, Event { flags, data: 0 }).is_ok()
    }

    /// The descriptor readable while a connection watched has room.
    pub(super) fn descriptor(&self) -> BorrowedFd<'_> {
        self.epoll.as_fd()
    }
}

/// The bytes the connection of the client `id`, whose socket `socket`
/// duplicates, takes now without waiting: a quarter of the socket's send
/// buffer where the backend writes all it holds for it and the socket polls
/// writable, asked without a wait; none otherwise. A flush that fails
/// other than for want of room ends the client. An answer the kernel
/// refuses -- of `poll` or of the buffer's size, neither of which fails
/// for a socket open -- is no room this turn, asked again the next.
pub(super) fn room(display: &DisplayHandle, id: &ClientId, socket: &UnixStream) -> usize {
    match display.backend_handle().flush(Some(id.clone())) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::WouldBlock => return 0,
        Err(_) => {
            display
                .backend_handle()
                .kill_client(id.clone(), DisconnectReason::ConnectionClosed);
            return 0;
        }
    }
    let mut asked = [PollFd::new(socket, PollFlags::OUT)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let writable =
        atomos_syscall::io::retry_on_intr(|| atomos_syscall::event::poll(&mut asked, Some(&now)))
            .is_ok_and(|_| asked[0].revents().contains(PollFlags::OUT));
    if writable {
        socket_send_buffer_size(socket).map_or(0, |size| size / 4)
    } else {
        0
    }
}
