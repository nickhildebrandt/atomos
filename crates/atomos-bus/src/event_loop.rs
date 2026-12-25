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
//! **Fair.** Each round reads at most [`READ`] bytes from each open
//! connection that has some, so that one sending without pause delays the
//! others by one read, not by all it sends.
//!
//! **Exhaustion is no end.** Where the bus has as many descriptors as it
//! may (`EMFILE`, `ENFILE`), it stops waiting on its listening socket and
//! tries again every [`RETRY`] -- by then a connection may have left, or
//! descriptors in flight been written --, and a connection whose process
//! descriptor cannot be had then is refused alone -- not the bus, as
//! `dbus-broker`'s CVE-2026-16730 ended it.
//!
//! **A connection's end before what others sent after it, in one
//! round.** A connection that hung up is read to its end -- what it sent
//! before it closed is handled -- and closed before the round reads
//! anybody else's: where the close and a message another sent after it
//! are both ready in the same round, the message finds the names the close
//! released, as the order of the two in time says, not the order the loop
//! keeps its connections in (found by the desktop's tests on the test's
//! own bus, 2026-12-22: a service ended, and a request for its name, sent
//! after, was told the name was taken). Where they fall in two rounds the
//! message comes first: the close is not yet seen -- a process another
//! thread of the closing one forked holds its socket until its exec, or
//! `poll(2)` read the closing socket before the close and the other's
//! after its send -- and no bus can order what it has not seen.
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
use atomos_syscall::net::{RecvFlags, SendFlags, accept, recvmsg, sendmsg, shutdown_reading};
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
            // Each connection that hung up first, read to its end and
            // closed: a message another connection sent after the close
            // finds the bus as the close left it -- its names released --
            // whichever comes first in the connections' order.
            let (gone, open): (Vec<_>, Vec<_>) = ready
                .peers
                .into_iter()
                .partition(|(_, events)| events.intersects(PollFlags::HUP | PollFlags::ERROR));
            for (peer, _) in gone {
                self.drain(peer);
                self.reap(ended);
            }
            for (peer, events) in open {
                if events.contains(PollFlags::IN) {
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
    /// The socket was said to be readable, or is being let go
    /// ([`EventLoop::drain`]), and this thread alone reads it, so a read
    /// that finds nothing (`EAGAIN`) is of a connection that sends no more;
    /// being non-blocking, it is not interrupted (`EINTR`): an error is the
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
    /// that fails is let go ([`EventLoop::drain`]).
    fn write(&mut self) {
        let peers: Vec<PeerId> = self.sockets.keys().copied().collect();
        for peer in peers {
            if !self.flush(peer) {
                self.drain(peer);
            }
        }
    }

    /// `peer`, which hung up or whose socket refused a write -- its reading
    /// shut down then ([`EventLoop::flushed`]) --, read to its end and
    /// closed: what it sent before it went is handled. A client
    /// that sends a signal and exits at once -- `dbus-send` -- closes its
    /// socket while the bus still has its welcome to write; the write
    /// fails (`EPIPE`) in a round whose `poll(2)` came before the close,
    /// and closed there, the signal it sent was lost unread (found by
    /// `atomos-dbus`'s oracle of `dbus-send`, 2026-12-22). `dbus-daemon`
    /// reads a connection's last bytes before it lets it go too.
    fn drain(&mut self, peer: PeerId) {
        while self.sockets.contains_key(&peer) {
            self.read(peer);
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
    ///
    /// A socket that refuses a write has its reading shut down
    /// (`shutdown(2)`, `SHUT_RD`) before it is let go: no more is read from
    /// it than its peer has sent already. A client that shut its own reading
    /// -- the bus's write to it fails -- could otherwise keep the bus's one
    /// thread reading what it sends on, past the round's fairness bound; now
    /// its further writes fail (`EPIPE`), and what was queued, a socket's
    /// buffer at most, is read to its end. The call takes no descriptor of
    /// its own, and on a connected Unix socket the loop holds it has no
    /// failure to answer: only a descriptor that is no socket, or none, is
    /// refused.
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
                Err(_) => {
                    let _ = shutdown_reading(socket);
                    return Some(false);
                }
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
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::net::Shutdown;
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    use atomos_dbus::authentication::Guid;
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::BUS;
    use atomos_namespace::ReverseDomainName;
    use atomos_syscall_process::Errno;

    use super::{EventLoop, listener_broken};
    use crate::broker::{Broker, Limits, Monitoring, Options, Ownership, PeerId, Unlisted};

    /// The interface the listener hears the signals of: of no service's.
    const TEST: ReverseDomainName = atomos_namespace::name!("Test");

    /// The interface of a signal to the sender alone: of no service's.
    const OTHER: ReverseDomainName = atomos_namespace::name!("Test", "Other");

    /// A loop of a session bus, driven by the test's hand rather than by
    /// `poll(2)`: its listening socket in `directory`.
    fn driven(directory: &std::path::Path) -> EventLoop {
        let listener = UnixListener::bind(directory.join("bus")).expect("a listening socket");
        let broker = Broker::new(Options {
            guid: Guid::new([0x5a; 16]),
            machine_id: None,
            monitoring: Monitoring::Refused,
            ownership: Ownership {
                unlisted: Unlisted::Permitted,
                grants: BTreeMap::new(),
            },
            limits: Limits::default(),
            own_uid: atomos_syscall::process::getuid().as_raw(),
            own_pid: std::process::id(),
        });
        EventLoop::new(OwnedFd::from(listener), broker).expect("a loop")
    }

    /// A client of `driven`, authenticated and greeted (`Hello`), its
    /// connection read and the welcome written: its end, and its peer.
    fn joined(driven: &mut EventLoop) -> (UnixStream, PeerId) {
        let (bus, mut client) = UnixStream::pair().expect("a pair");
        driven.connect(OwnedFd::from(bus));
        let peer = *driven.sockets.keys().last().expect("connected");
        let uid = atomos_syscall::process::getuid().as_raw();
        let hex = hex::encode(uid.to_string());
        client
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\nBEGIN\r\n").as_bytes())
            .expect("authenticated");
        sent(&mut client, &bus_call("Hello", Vec::new()), 1);
        driven.read(peer);
        driven.write();
        (client, peer)
    }

    /// A call of the bus's `member` with `body`.
    fn bus_call(member: &str, body: Vec<atomos_dbus::value::Value>) -> Message {
        Message::method_call(atomos_dbus::specified::BUS_PATH, member)
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(body))
            .expect("a call")
    }

    /// `message` written on `client` with `serial`.
    fn sent(client: &mut UnixStream, message: &Message, serial: u32) {
        let bytes = message
            .encode(NonZeroU32::new(serial).expect("not nought"))
            .expect("encoded");
        client.write_all(&bytes).expect("written");
    }

    /// Every message the bus wrote `client` so far, its `OK` line passed
    /// over.
    fn received(client: &mut UnixStream) -> Vec<Message> {
        client.set_nonblocking(true).expect("non-blocking");
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 4096];
        while let Ok(count) = client.read(&mut chunk) {
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
        let start = bytes
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .expect("the OK line")
            + 2;
        let mut rest = &bytes[start..];
        let mut messages = Vec::new();
        while let Some(length) = Message::length(rest).expect("a length") {
            messages.push(Message::read(&rest[..length]).expect("a message"));
            rest = &rest[length..];
        }
        messages
    }

    #[test]
    fn what_a_client_sent_before_a_write_to_it_failed_is_handled() {
        // A listener of the signals of `de.ts13.atomos.Test`, and a sender to
        // whom the listener writes, so that the bus has something to write
        // it: the sender's signal, sent as it closes its socket, is still
        // unread when that write fails (EPIPE) -- as `dbus-send` closes
        // while the bus has its welcome to write.
        let directory = tempfile::tempdir().expect("a directory");
        let mut driven = driven(directory.path());
        let (mut listener, listening) = joined(&mut driven);
        sent(
            &mut listener,
            &bus_call(
                "AddMatch",
                vec!["type='signal',interface='de.ts13.atomos.Test'".into()],
            ),
            2,
        );
        driven.read(listening);
        driven.write();
        let (mut sender, sending) = joined(&mut driven);
        let to_sender = Message::signal("/a", OTHER, "Told")
            .and_then(|signal| signal.with_destination(&sending.unique_name()))
            .expect("a signal");
        sent(&mut listener, &to_sender, 3);
        driven.read(listening);
        let said = Message::signal("/a", TEST, "Said").expect("a signal");
        sent(&mut sender, &said, 2);
        drop(sender);
        driven.write();
        assert!(
            !driven.sockets.contains_key(&sending),
            "the sender is let go"
        );
        // The listener was written before the sender failed: what the
        // sender's last bytes queued for it goes in the next round, which
        // `poll(2)` wakes for the listener's outbox.
        assert!(
            driven
                .broker
                .outbox_of(listening)
                .is_some_and(|outbox| !outbox.is_empty()),
            "the signal waits for the listener"
        );
        driven.write();
        let heard: Vec<String> = received(&mut listener)
            .iter()
            .filter_map(|message| message.member().map(ToString::to_string))
            .collect();
        assert!(heard.iter().any(|member| member == "Said"), "{heard:?}");
    }

    #[test]
    fn a_connection_let_go_after_a_failed_write_sends_no_more_than_it_had_queued() {
        // A client that shut its own reading and sends on: the bus's write
        // to it fails, its reading is shut down there, its next write
        // fails, and what it queued before is still read and routed -- so
        // the bus's thread reads no more than a socket's buffer of it.
        let directory = tempfile::tempdir().expect("a directory");
        let mut driven = driven(directory.path());
        let (mut listener, listening) = joined(&mut driven);
        sent(
            &mut listener,
            &bus_call(
                "AddMatch",
                vec!["type='signal',interface='de.ts13.atomos.Test'".into()],
            ),
            2,
        );
        driven.read(listening);
        driven.write();
        let (mut sender, sending) = joined(&mut driven);
        let to_sender = Message::signal("/a", OTHER, "Told")
            .and_then(|signal| signal.with_destination(&sending.unique_name()))
            .expect("a signal");
        sent(&mut listener, &to_sender, 3);
        driven.read(listening);
        let said = Message::signal("/a", TEST, "Said").expect("a signal");
        sent(&mut sender, &said, 2);
        sender.shutdown(Shutdown::Read).expect("its reading shut");
        assert!(!driven.flush(sending), "the write to it fails");
        let more = said
            .encode(NonZeroU32::new(3).expect("not nought"))
            .expect("encoded");
        let refused = sender.write_all(&more).expect_err("no more is taken");
        assert_eq!(refused.kind(), std::io::ErrorKind::BrokenPipe);
        driven.drain(sending);
        assert!(!driven.sockets.contains_key(&sending), "let go");
        driven.write();
        let heard: Vec<String> = received(&mut listener)
            .iter()
            .filter_map(|message| message.member().map(ToString::to_string))
            .collect();
        assert_eq!(
            heard.iter().filter(|member| *member == "Said").count(),
            1,
            "{heard:?}"
        );
    }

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
