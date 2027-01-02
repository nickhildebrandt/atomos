// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Room on a client's connection: whether what is sent it now is taken
//! without waiting.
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
//! sees: each connection's socket is a source of the compositor's loop from
//! its insertion on (`super::sources`), watched for room to write too,
//! level-triggered, while it is awaited ([`super::Clients::await_room`]),
//! so that the loop wakes for as long as a connection awaited is writable,
//! to send the next piece, and never once a connection has nothing more to
//! be sent or no room. libwayland watches its clients so
//! (`wl_event_source_fd_update`). A connection hung up, or ended here and
//! still writable, wakes the loop until a dispatch forgets it
//! ([`super::Clients::dispatch`]), which forgets the clients ended before
//! it reads any.

use std::io::ErrorKind;
use std::os::unix::net::UnixStream;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::sockopt::socket_send_buffer_size;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_wayland_server::DisplayHandle;
use atomos_wayland_server::{ClientId, DisconnectReason};

/// The bytes the connection of the client `id`, whose socket `socket` is,
/// takes now without waiting: a quarter of the socket's send buffer where
/// the backend writes all it holds for it and the socket polls writable,
/// asked without a wait; none otherwise. A flush that fails other than for
/// want of room ends the client -- but for the kernel's refusal of the
/// descriptors it carries, its user's count in flight past the compositor's
/// limit (`ETOOMANYREFS`, rulebook R22.64), no fault of the client's:
/// `None` then, the client not ended. An answer the kernel refuses -- of
/// `poll` or of the buffer's size, neither of which fails for a socket open
/// -- is no room this turn, asked again the next.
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
