// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/socket.rs`; its bounds, its counted
//! descriptors and its calls through atomos-syscall are atomos's own.
//!
//! One client's connection: its socket, the bytes and descriptors read from
//! it and not yet taken by a request, and the events written for it and not
//! yet sent.
//!
//! Every queue of it is bounded. What it reads goes into a buffer of
//! [`INCOMING_BYTES`], which holds the longest message the wire carries,
//! so a message whose frame the wire allows always fits once the messages
//! before it are taken, and a read never finds the buffer full. The
//! descriptors that come beside the bytes wait, each counted in the
//! display's [`Descriptors`], until a request takes them; one past the
//! client's [`DESCRIPTORS`] is refused ([`Filled::PastBound`]). A receive
//! the kernel truncated (`MSG_CTRUNC`: the server's table of descriptors
//! was full, and the kernel closed what it could not install) is said, and
//! never served as if whole ([`Filled::Truncated`]). What is written for
//! the client grows to [`OUTGOING_BYTES`] and [`OUTGOING_DESCRIPTORS`]
//! beyond what its socket takes, as libwayland 1.23's buffer grows to its
//! bound; past it the connection is backlogged ([`Backlogged`]). Once all
//! of it was sent, the queue gives back what a burst grew it by.
//!
//! [`DESCRIPTORS`]: crate::bounds::DESCRIPTORS

use std::collections::VecDeque;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
use atomos_syscall_process::Errno;
use wayland_backend::protocol::{ArgumentType, Message};

use crate::ClientId;
use crate::bounds::{INCOMING_BYTES, OUTGOING_BYTES, OUTGOING_DESCRIPTORS};
use crate::ledger::{Descriptors, Kept};
use crate::wire::{self, Arguments, Malformed, Unwritable};

/// The most bytes one send hands the kernel: a page, as libwayland sends.
const SEND_BYTES: usize = 4096;

/// The bytes of queue an emptied connection keeps for the next turn's
/// events: about what a socket takes before its peer reads. A client sent
/// less each turn -- a shell component's 16 KiB pieces among them -- never
/// has its queue grown and given back again; what a burst grew it by past
/// this is given back once the burst was sent.
const KEPT_BYTES: usize = 64 * 1024;

/// The most descriptors one send hands the kernel beside its bytes:
/// libwayland's `MAX_FDS_OUT`, which its client reads at most at once.
const SEND_DESCRIPTORS: usize = 28;

/// What a read of the socket did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Filled {
    /// Bytes came, and the descriptors beside them were queued.
    Read,
    /// Nothing is there to read now.
    Empty,
    /// The client hung up, or its socket failed.
    Closed,
    /// Descriptors came past the client's bound: those past it were closed.
    PastBound,
    /// The kernel cut the descriptors that came: the server's table was
    /// full.
    Truncated,
}

/// The events queued for a client came past a bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backlogged {
    /// Past [`OUTGOING_BYTES`] or [`OUTGOING_DESCRIPTORS`], with what its
    /// socket would take sent.
    Unread,
    /// Past a bound, and its socket failed as what was queued was sent:
    /// the client hung up, and reads nothing more -- gone, not behind.
    Closed,
    /// The event cannot be written at all.
    Unwritable(Unwritable),
}

/// One client's connection.
#[derive(Debug)]
pub(crate) struct Connection {
    /// Its socket, shared with what watches it -- a loop's source -- rather
    /// than held twice.
    socket: Arc<UnixStream>,
    /// The bytes read and not yet taken: `incoming[start..end]`.
    incoming: Box<[u8; INCOMING_BYTES]>,
    start: usize,
    end: usize,
    /// The descriptors read and not yet taken by a request, in the order
    /// they came, each counted.
    queued: VecDeque<Kept<OwnedFd>>,
    /// The bytes written and not yet sent.
    outgoing: Vec<u8>,
    /// The descriptors written and not yet sent, in order.
    outgoing_descriptors: VecDeque<OwnedFd>,
}

impl Connection {
    /// The connection of `socket`, nothing read or written yet.
    pub(crate) fn new(socket: Arc<UnixStream>) -> Self {
        Self {
            socket,
            incoming: Box::new([0; INCOMING_BYTES]),
            start: 0,
            end: 0,
            queued: VecDeque::new(),
            outgoing: Vec::new(),
            outgoing_descriptors: VecDeque::new(),
        }
    }

    /// The bytes read and not yet taken.
    pub(crate) fn held(&self) -> &[u8] {
        self.incoming.get(self.start..self.end).unwrap_or_default()
    }

    /// The arguments of `signature` read from the frame of `length` bytes
    /// held first, its descriptors taken from those queued; the frame
    /// taken whether or not it was read.
    ///
    /// # Errors
    ///
    /// [`Malformed`] as [`wire::arguments`] says it.
    pub(crate) fn read(
        &mut self,
        length: usize,
        signature: &[ArgumentType],
    ) -> Result<Arguments<u32, Kept<OwnedFd>>, Malformed> {
        let end = self.start.saturating_add(length).min(self.end);
        let frame = self.incoming.get(self.start..end).unwrap_or_default();
        let queued = &mut self.queued;
        let read = wire::arguments(frame, signature, || queued.pop_front());
        self.start = end;
        read
    }

    /// How many descriptors are queued, not yet taken.
    pub(crate) fn queued_descriptors(&self) -> usize {
        self.queued.len()
    }

    /// Reads what the socket holds into the room after the bytes held, the
    /// descriptors beside it queued for `client` in `ledger`.
    pub(crate) fn fill(&mut self, ledger: &Descriptors, client: &ClientId) -> Filled {
        // What is held moves to the front: the room after it is the
        // buffer's rest, never none -- a held frame not yet whole is
        // shorter than the buffer.
        self.incoming.copy_within(self.start..self.end, 0);
        self.end -= self.start;
        self.start = 0;
        let room = self.incoming.get_mut(self.end..).unwrap_or_default();
        let received = retry_on_intr(|| recvmsg(&self.socket, room, RecvFlags::DONTWAIT));
        let received = match received {
            Ok(received) => received,
            Err(Errno::AGAIN) => return Filled::Empty,
            Err(_) => return Filled::Closed,
        };
        if received.descriptors_cut {
            return Filled::Truncated;
        }
        for descriptor in received.descriptors {
            match ledger.admit(client, descriptor) {
                Some(kept) => self.queued.push_back(kept),
                None => return Filled::PastBound,
            }
        }
        if received.length == 0 {
            return Filled::Closed;
        }
        self.end = self.end.saturating_add(received.length).min(INCOMING_BYTES);
        Filled::Read
    }

    /// `message` written after what is queued for the client; what the
    /// socket takes sent where the queue would come past a bound.
    ///
    /// # Errors
    ///
    /// [`Backlogged::Unread`] where the queue is past a bound with what
    /// the socket took sent; [`Backlogged::Closed`] where the socket failed
    /// as it was sent; [`Backlogged::Unwritable`] for a message that cannot
    /// be written.
    pub(crate) fn write(
        &mut self,
        message: &Message<u32, BorrowedFd<'_>>,
    ) -> Result<(), Backlogged> {
        let mut descriptors = Vec::new();
        wire::write(message, &mut self.outgoing, &mut descriptors)
            .map_err(Backlogged::Unwritable)?;
        self.outgoing_descriptors.extend(descriptors);
        if self.is_past_bound() {
            // The socket may take some: what it does not is the backlog.
            if let Err(errno) = self.flush()
                && errno != Errno::AGAIN
            {
                return Err(Backlogged::Closed);
            }
            if self.is_past_bound() {
                return Err(Backlogged::Unread);
            }
        }
        Ok(())
    }

    /// Whether what is queued for the client is past a bound.
    fn is_past_bound(&self) -> bool {
        self.outgoing.len() > OUTGOING_BYTES
            || self.outgoing_descriptors.len() > OUTGOING_DESCRIPTORS
    }

    /// How many bytes are queued for the client, not yet sent.
    pub(crate) fn unsent(&self) -> usize {
        self.outgoing.len()
    }

    /// How many descriptors are queued for the client, not yet sent.
    pub(crate) fn unsent_descriptors(&self) -> usize {
        self.outgoing_descriptors.len()
    }

    /// Sends what is queued for the client, as much as its socket takes.
    ///
    /// # Errors
    ///
    /// [`Errno::AGAIN`] where the socket took less than all of it; what the
    /// kernel answered where the socket failed.
    pub(crate) fn flush(&mut self) -> Result<(), Errno> {
        let mut sent = 0;
        let mut result = Ok(());
        while sent < self.outgoing.len() {
            let pending = self.outgoing.get(sent..).unwrap_or_default();
            let (bytes, count) = if self.outgoing_descriptors.len() > SEND_DESCRIPTORS {
                // More than a peer reads at once: one byte carries them,
                // as libwayland sends them, before the bytes that name
                // them.
                (pending.get(..1).unwrap_or_default(), SEND_DESCRIPTORS)
            } else {
                (
                    pending
                        .get(..SEND_BYTES.min(pending.len()))
                        .unwrap_or_default(),
                    self.outgoing_descriptors.len(),
                )
            };
            let descriptors: Vec<BorrowedFd<'_>> = self
                .outgoing_descriptors
                .iter()
                .take(count)
                .map(AsFd::as_fd)
                .collect();
            let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
            match retry_on_intr(|| sendmsg(&self.socket, bytes, &descriptors, flags)) {
                Ok(written) if written > 0 => {
                    sent += written;
                    drop(descriptors);
                    self.outgoing_descriptors.drain(..count);
                }
                // The socket failed, or took nothing -- which a stream never
                // answers, as it takes a byte of what it takes at all: what
                // it takes now is sent.
                ended => {
                    result = ended.map(drop);
                    break;
                }
            }
        }
        self.outgoing.drain(..sent);
        // A burst sent whole gives back what it grew the queue by past
        // what is kept for the next turns; below that, nothing is moved.
        if self.outgoing.is_empty() && self.outgoing.capacity() > KEPT_BYTES {
            self.outgoing.shrink_to(KEPT_BYTES);
        }
        result
    }

    /// The socket shut for reading alone: it reads its end at once, and so
    /// wakes whatever waits on it, while its peer only may send no more --
    /// it reads its own end once the socket is closed (`unix_shutdown`
    /// shuts the peer for sending alone).
    pub(crate) fn shut_reading(&self) {
        // A socket already shut, or whose peer is gone, is ended all the
        // same.
        let _shut = self.socket.shutdown(std::net::Shutdown::Read);
    }

    /// The client's socket: a test's, which looks at it as a loop would.
    #[cfg(test)]
    pub(crate) fn socket(&self) -> &UnixStream {
        &self.socket
    }
}

impl AsFd for Connection {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(test)]
mod tests;
