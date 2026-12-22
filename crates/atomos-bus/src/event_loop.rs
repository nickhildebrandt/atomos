// SPDX-License-Identifier: Apache-2.0

//! The bus's one thread: its listening socket and every connection's,
//! waited on together, the bytes and descriptors moved between them and
//! the [`Broker`].
//!
//! **One thread, on purpose.** The spec promises that a sender's messages
//! arrive in order, and GDBus drops a well-known name's new owner's signal
//! that arrives before the `NameOwnerChanged` that names it; one thread
//! makes that order the order the broker handles things in, with nothing
//! to lock. One core is ample: the session bus of a desktop counted 107
//! connections and spent 134 s of processor time in 10.6 days
//! (`research/dbus-broker.md` §2).
//!
//! **Fair.** Each round reads at most [`READ`] bytes from each connection
//! that has some, so that one sending without pause delays the others by
//! one read, not by all it sends.
//!
//! **Exhaustion is no end.** Where the bus has as many descriptors as it
//! may (`EMFILE`, `ENFILE`), it stops waiting on its listening socket and
//! tries again every [`RETRY`] -- by then a connection may have left, or
//! descriptors in flight been written --, and a connection whose process
//! descriptor cannot be had then is refused alone -- not the bus, as
//! `dbus-broker`'s CVE-2026-16730 ended it.
//!
//! **Every connection the broker ends is closed, and said.** The broker
//! ends a connection that breaks the protocol, one that leaves the bus's
//! own messages unread over its budget, and one that takes nothing of an
//! outbox over its budget for as long as the bus waits (decision 0240):
//! the loop asks the broker after each round how long until the next of
//! those may be, and waits no longer ([`Broker::expire`]). It closes each
//! socket as soon as the broker has ended it, and hands each ending, with
//! why, to whoever runs it -- the bus's program, which says it in the
//! journal.
//!
//! The thread waits with `poll(2)`, the one wait `atomos-syscall` offers
//! today; `epoll(7)`, whose cost does not grow with the connections, comes
//! with the adopted event loop's system calls (decision 0149), and the
//! loop moves to it then -- named in the roadmap's row.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use atomos_syscall::net::sockopt::{socket_peercred, socket_peergroups, socket_peerpidfd};
use atomos_syscall::net::{RecvFlags, SendFlags, accept, recvmsg, sendmsg};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::broker::{Broker, Credentials, Ending, PeerId};

/// How long the bus waits, out of descriptors, before it tries to accept
/// again.
pub const RETRY: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};

/// The most bytes read from one connection in one round.
pub const READ: usize = 64 * 1024;

/// Why the loop ended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The listening socket could not be made non-blocking, or accepting
    /// on it said it is no listening socket.
    #[error("the bus's listening socket failed")]
    Listener(#[source] Errno),
    /// Waiting failed.
    #[error("waiting on the bus's sockets failed")]
    Wait(#[source] Errno),
}

/// What a wait found ready.
#[derive(Debug)]
struct Ready {
    /// Whether the descriptor the loop is stopped by is.
    stopped: bool,
    /// Whether the listening socket has a connection waiting.
    listening: bool,
    /// Each connection that is, with what.
    peers: Vec<(PeerId, PollFlags)>,
}

/// The bus's thread: its listening socket, its connections' sockets and
/// its broker.
#[derive(Debug)]
pub struct EventLoop {
    listener: OwnedFd,
    broker: Broker,
    sockets: BTreeMap<PeerId, OwnedFd>,
    /// Whether the listening socket is waited on: not while the bus has as
    /// many descriptors as it may.
    accepting: bool,
    /// How long until an outbox over its budget may have stalled.
    deadline: Option<Duration>,
    buffer: Vec<u8>,
}

impl EventLoop {
    /// The loop of `broker`, accepting connections on `listener`.
    ///
    /// # Errors
    ///
    /// [`Error::Listener`] where the socket cannot be made non-blocking.
    pub fn new(listener: OwnedFd, broker: Broker) -> Result<Self, Error> {
        non_blocking(&listener).map_err(Error::Listener)?;
        Ok(Self {
            listener,
            broker,
            sockets: BTreeMap::new(),
            accepting: true,
            deadline: None,
            buffer: vec![0; READ],
        })
    }

    /// Its broker.
    #[must_use]
    pub const fn broker(&self) -> &Broker {
        &self.broker
    }

    /// The loop run until `stop` can be read or is hung up, each
    /// connection the broker ends handed to `ended` with why, once it is
    /// closed.
    ///
    /// # Errors
    ///
    /// [`Error`] where waiting or the listening socket fails: the bus
    /// cannot go on then.
    pub fn run(
        &mut self,
        stop: BorrowedFd<'_>,
        ended: &mut dyn FnMut(PeerId, &Ending),
    ) -> Result<(), Error> {
        loop {
            let ready = self.wait(stop)?;
            if ready.stopped {
                return Ok(());
            }
            if ready.listening || !self.accepting {
                self.accepting = true;
                self.accept()?;
            }
            for (peer, events) in ready.peers {
                if events.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERROR) {
                    self.read(peer);
                }
                self.reap(ended);
            }
            self.write();
            self.deadline = self.broker.expire(Instant::now());
            self.reap(ended);
        }
    }

    /// Every connection the broker ended closed, and handed to `ended`.
    fn reap(&mut self, ended: &mut dyn FnMut(PeerId, &Ending)) {
        for (peer, why) in self.broker.ended() {
            self.sockets.remove(&peer);
            ended(peer, &why);
        }
    }

    /// Waits until a socket is ready.
    fn wait(&self, stop: BorrowedFd<'_>) -> Result<Ready, Error> {
        let mut descriptors = vec![
            PollFd::new(&stop, PollFlags::IN),
            PollFd::new(
                &self.listener,
                if self.accepting {
                    PollFlags::IN
                } else {
                    PollFlags::empty()
                },
            ),
        ];
        let mut order = Vec::with_capacity(self.sockets.len());
        for (peer, socket) in &self.sockets {
            let mut wanted = PollFlags::IN;
            if self
                .broker
                .outbox_of(*peer)
                .is_some_and(|outbox| !outbox.is_empty())
            {
                wanted |= PollFlags::OUT;
            }
            descriptors.push(PollFd::new(socket, wanted));
            order.push(*peer);
        }
        let timeout = [
            (!self.accepting).then_some(RETRY),
            self.deadline.map(timespec),
        ]
        .into_iter()
        .flatten()
        .min();
        atomos_syscall::io::retry_on_intr(|| poll(&mut descriptors, timeout.as_ref()))
            .map_err(Error::Wait)?;
        Ok(Ready {
            stopped: !descriptors[0].revents().is_empty(),
            listening: descriptors[1].revents().contains(PollFlags::IN),
            peers: order
                .into_iter()
                .zip(&descriptors[2..])
                .filter(|(_, descriptor)| !descriptor.revents().is_empty())
                .map(|(peer, descriptor)| (peer, descriptor.revents()))
                .collect(),
        })
    }

    /// Every connection waiting accepted.
    ///
    /// # Errors
    ///
    /// [`Error::Listener`] where the listening socket is no listening
    /// socket ([`listener_broken`]).
    fn accept(&mut self) -> Result<(), Error> {
        loop {
            // A non-blocking accept is never interrupted (EINTR): it waits
            // for nothing.
            match accept(&self.listener) {
                Ok(socket) => self.connect(socket),
                Err(Errno::AGAIN) => return Ok(()),
                Err(errno) if listener_broken(errno) => return Err(Error::Listener(errno)),
                // Out of descriptors or memory, or one connection refused
                // -- by a security module, or gone before it was accepted:
                // the bus goes on, and tries again after [`RETRY`]. Not at
                // once: a connection refused before it left the queue would
                // be refused again, and the loop would spin.
                Err(_) => {
                    self.accepting = false;
                    return Ok(());
                }
            }
        }
    }

    /// `socket`, accepted, made a connection: who it is, as the kernel
    /// says it -- or closed, where the bus cannot tell.
    fn connect(&mut self, socket: OwnedFd) {
        let Some(credentials) = non_blocking(&socket)
            .ok()
            .and_then(|()| credentials(&socket))
        else {
            return;
        };
        let peer = self.broker.connect(credentials);
        self.sockets.insert(peer, socket);
    }

    /// What `peer` sent, one read of it, handed to the broker; its socket
    /// closed where it hung up or broke the protocol.
    ///
    /// The socket was said to be readable, and this thread alone reads it,
    /// so the read finds something (never `EAGAIN`), and being
    /// non-blocking, it is not interrupted (`EINTR`): an error is the
    /// socket's end.
    fn read(&mut self, peer: PeerId) {
        let received = self
            .sockets
            .get(&peer)
            .map(|socket| recvmsg(socket, &mut self.buffer, RecvFlags::DONTWAIT));
        let alive = match received {
            // A protocol broken ends the connection in the broker, which
            // names it among those it ended.
            Some(Ok(received)) if received.length > 0 && !received.descriptors_cut => {
                let _ = self.broker.receive(
                    peer,
                    &self.buffer[..received.length],
                    received.descriptors,
                );
                true
            }
            // Hung up, descriptors lost on the way, or the socket broke.
            _ => false,
        };
        if !alive {
            self.close(peer);
        }
    }

    /// As much as each connection's socket takes written to it; a socket
    /// that fails is closed.
    fn write(&mut self) {
        let peers: Vec<PeerId> = self.sockets.keys().copied().collect();
        for peer in peers {
            if !self.flush(peer) {
                self.close(peer);
            }
        }
    }

    /// As much of what waits for `peer` written as its socket takes:
    /// whether it is still connected.
    ///
    /// Every socket the loop holds is a connection the broker holds: the
    /// loop closes each one the broker ended before it writes.
    fn flush(&mut self, peer: PeerId) -> bool {
        self.flushed(peer).unwrap_or(true)
    }

    /// As [`EventLoop::flush`]: `None` for a connection of no socket.
    fn flushed(&mut self, peer: PeerId) -> Option<bool> {
        let socket = self.sockets.get(&peer)?;
        let outbox = self.broker.outbox(peer)?;
        while let Some(chunk) = outbox.chunk() {
            let fds: Vec<BorrowedFd<'_>> = chunk.fds.iter().map(AsFd::as_fd).collect();
            // Non-blocking, so never interrupted.
            match sendmsg(
                socket,
                chunk.bytes,
                &fds,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            ) {
                Ok(count) => outbox.written(count),
                Err(Errno::AGAIN) => return Some(true),
                Err(_) => return Some(false),
            }
        }
        Some(true)
    }

    /// `peer` gone: told to the broker, and its socket closed.
    fn close(&mut self, peer: PeerId) {
        self.broker.hang_up(peer);
        self.sockets.remove(&peer);
    }
}

/// Whether `errno` from `accept(2)` says the listening socket itself is
/// broken -- not open, no socket, or not listening -- which the bus cannot
/// go on from. Every other failure is one of the moment or of one
/// connection: descriptors or memory run out (`EMFILE`, `ENFILE`,
/// `ENOMEM`, `ENOBUFS`), a security module's refusal (`EPERM`, `EACCES`),
/// a connection gone before it was accepted (`ECONNABORTED`, `EPROTO`).
/// `dbus-daemon` goes on after a failed accept, too.
const fn listener_broken(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::BADF | Errno::INVAL | Errno::NOTSOCK | Errno::OPNOTSUPP
    )
}

/// `duration` as the kernel takes it, its seconds held to what a
/// `timespec` holds. The kernel ends a wait no earlier than it, and the
/// deadline was reckoned before the wait began: it is past when the wait
/// ends.
fn timespec(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(duration.subsec_nanos()),
    }
}

/// `socket` made non-blocking.
fn non_blocking(socket: &OwnedFd) -> Result<(), Errno> {
    let flags = fcntl_getfl(socket)?;
    fcntl_setfl(socket, flags | OFlags::NONBLOCK)
}

/// Who is at the other end of `socket`, as the kernel says: `None` where
/// it cannot say -- the peer gone already -- or the bus has no descriptor
/// left for the process's own, which refuses that connection alone.
fn credentials(socket: &OwnedFd) -> Option<Credentials> {
    let peer = socket_peercred(socket).ok()?;
    let pidfd = match socket_peerpidfd(socket) {
        Err(Errno::MFILE | Errno::NFILE) => return None,
        // A process gone, or a kernel without SO_PEERPIDFD: its number
        // alone is known then.
        answered => answered.ok(),
    };
    Some(Credentials {
        uid: peer.uid.as_raw(),
        gids: socket_peergroups(socket)
            .unwrap_or_default()
            .into_iter()
            .map(atomos_syscall::process::Gid::as_raw)
            .collect(),
        pid: peer
            .pid
            .and_then(|pid| u32::try_from(pid.as_raw_nonzero().get()).ok()),
        pidfd,
    })
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::listener_broken;

    #[test]
    fn only_a_broken_listener_ends_the_bus_and_no_failure_of_one_connection() {
        // The listening socket itself: not open, no socket, not listening.
        for broken in [Errno::BADF, Errno::NOTSOCK, Errno::INVAL, Errno::OPNOTSUPP] {
            assert!(listener_broken(broken), "{broken}");
        }
        // Of the moment, or of one connection: the bus goes on.
        for passing in [
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOMEM,
            Errno::NOBUFS,
            Errno::PERM,
            Errno::ACCESS,
            Errno::CONNABORTED,
            Errno::PROTO,
        ] {
            assert!(!listener_broken(passing), "{passing}");
        }
    }
}
