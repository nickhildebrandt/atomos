// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Room on a client's connection: whether what is sent it now is taken
//! without waiting, and a descriptor that is readable while a connection
//! awaited has room.
//!
//! The server's side of the wire (`atomos_wayland_server`) queues what is
//! sent a client and writes it into the socket as the socket takes it, up
//! to its bound (`quota::OUTGOING_BYTES`), past which the client is ended.
//! What is told in pieces, as the shell's state is (`crate::shell`), is
//! sent only where the connection has room: the backend wrote everything it
//! held -- a flush of the client ended whole -- and the socket polls
//! writable, which for a Unix stream socket means at most a quarter of its
//! send buffer is unread by the peer (Linux's `unix_writable`). Three
//! quarters are free then, counted as the kernel counts what it holds, its
//! bookkeeping in; the room told is a quarter of the send buffer the socket
//! has, so that a piece of it goes into the socket whole however the
//! kernel's bookkeeping comes out, and whatever buffer the machine gives a
//! socket (`net.core.wmem_default`). A flush that fails other than for want
//! of room is a connection that takes nothing any more -- its peer shut its
//! reading or reset it, or the client was ended -- : the client is ended,
//! so that it is forgotten by the next dispatch instead of awaited for room
//! it never has. All but one that the kernel refused the descriptors it
//! carries, its user's count in flight past the compositor's limit
//! (`ETOOMANYREFS`, rulebook R22.64): no fault of the client's, which is
//! not ended, nor awaited for room its socket has but cannot use; what
//! waits for it goes at a flush after the count fell.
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
//! clients at this wake as at their sockets', and a dispatch forgets the
//! clients ended before it reads any.

use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_syscall::event::epoll::{self, Event, EventFlags};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::sockopt::socket_send_buffer_size;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_wayland_server::DisplayHandle;
use atomos_wayland_server::{ClientId, DisconnectReason};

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

    /// `socket`, watched, awaited for room (level-triggered), for its
    /// peer's reading while something waits for it ([`super::passing`]:
    /// by its edge, told once each time the peer's reading lets go of what
    /// it was sent), or for nothing: whether the kernel took the change,
    /// as the kernel takes a change of a descriptor watched:
    /// `EPOLL_CTL_MOD` fails only for a descriptor not watched (`ENOENT`) or
    /// flags it refuses (`EINVAL`), neither of which this is -- every
    /// connection is watched from its insertion to its end, which closes it
    /// -- and a change not taken is asked again the next turn. Room
    /// awaited stands above reading: a connection that has room is woken
    /// for until it has none.
    pub(super) fn watched(&self, socket: &UnixStream, awaited: bool, reading: bool) -> bool {
        let flags = if awaited {
            EventFlags::OUT
        } else if reading {
            EventFlags::OUT | EventFlags::EDGE
        } else {
            EventFlags::empty()
        };
        epoll::modify(&self.epoll, socket, Event { flags, data: 0 }).is_ok()
    }

    /// What the edges of the `watched` connections told taken, so that the
    /// instance's descriptor is not readable for them again: an edge stays
    /// on the instance's list of what is ready until a wait reports it.
    /// One wait with room for every connection watched reports each once;
    /// what is watched for room is told again by the next, as long as it
    /// has room. A wait that fails takes nothing, and is asked again by the
    /// next dispatch.
    pub(super) fn drained(&self, watched: usize) {
        let mut events = epoll::Events::with_capacity(watched.max(1));
        let look = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let _ = epoll::wait(&self.epoll, &mut events, Some(&look));
    }

    /// `socket` watched no more, as though the kernel had refused to
    /// watch it: a test's, so that a change of it fails (`ENOENT`).
    #[cfg(test)]
    pub(super) fn forget(&self, socket: &UnixStream) {
        let _ = epoll::delete(&self.epoll, socket);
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
/// other than for want of room ends the client -- but for the kernel's
/// refusal of the descriptors it carries, its user's count in flight past
/// the compositor's limit (`ETOOMANYREFS`, rulebook R22.64), no fault of
/// the client's: `None` then, the client not ended. An answer the kernel
/// refuses -- of `poll` or of the buffer's size, neither of which fails
/// for a socket open -- is no room this turn, asked again the next.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(super) fn room(display: &DisplayHandle, id: &ClientId, socket: &UnixStream) -> Option<usize> {
    match display.backend_handle().flush(Some(id)) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::WouldBlock => return Some(0),
        Err(error) if error.raw_os_error() == Some(Errno::TOOMANYREFS.raw_os_error()) => {
            return None;
        }
        Err(_) => {
            display
                .backend_handle()
                .kill_client(id, DisconnectReason::ConnectionClosed);
            return Some(0);
        }
    }
    let mut asked = [PollFd::new(socket, PollFlags::OUT)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let writable = atomos_syscall::event::poll(&mut asked, Some(&now))
        .is_ok_and(|_| asked[0].revents().contains(PollFlags::OUT));
    Some(if writable {
        socket_send_buffer_size(socket).map_or(0, |size| size / 4)
    } else {
        0
    })
}
