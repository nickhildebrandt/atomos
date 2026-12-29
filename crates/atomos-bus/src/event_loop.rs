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
//! **The bus never reads past its limit, and no user stops another's
//! reads.** The bus keeps a reserve of descriptors for itself
//! ([`crate::broker::RESERVED_DESCRIPTORS`]) and shares the rest out among
//! its users, each user that holds a connection keeping a reserve of its
//! own: a connection is accepted only where what is charged to the users
//! leaves room for its socket and pidfd and, for its user's first, its
//! user's reserve; and read only where what waits in it admits as many
//! descriptors as one read may bring, and its user's reserve or its user's
//! share of the rest does too ([`Broker::admits_read`]) -- a connection
//! that may not be read waits, its bytes in the kernel's buffer, and is not
//! waited on for them; whatever another user does, every user's connection
//! that holds its descriptors waiting is read. So the kernel never drops
//! what a sender passes for want of room (decision 0240, amended 2026-12-26
//! and 2026-12-28). A connection refused as it is accepted -- its user
//! holds as many connections as one user may, or the room holds no reserve
//! for it -- is closed and told to the supervisor, naming its user.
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
//! **Its supervisor.** The loop is run by a [`Supervisor`], which it
//! waits on beside the sockets and tells what concerns it: each connection
//! accepted, whose identity the supervisor settles
//! ([`Broker::identify`]) -- the connection's `Hello` waits until then,
//! and its socket is not read --, each connection ended, a call for the
//! policy to be compiled again ([`Broker::reload_asked`]) and every call
//! refused for access ([`Broker::refused`]). The bus's program is
//! supervised by its launcher, over the controller
//! ([`crate::program`]); a bus a test runs in its own process by
//! [`Local`], which judges each connection by the same function the
//! launcher does ([`crate::identity::judged`]).
//!
//! The thread waits with `poll(2)`, the one wait `atomos-syscall` offers
//! today; `epoll(7)`, whose cost does not grow with the connections, comes
//! with the adopted event loop's system calls (decision 0149), and the
//! loop moves to it then -- named in the roadmap's row.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_bus_policy::Groups;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::sockopt::{socket_peercred, socket_peergroups, socket_peerpidfd};
use atomos_syscall::net::{
    RecvFlags, SendFlags, Waiting, accept_from, recvmsg, sendmsg, shutdown_reading,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::broker::{Broker, Credentials, Ending, PeerId, Unadmitted};
use crate::identity::{self, Unidentified};

/// How long the bus waits, out of descriptors, before it tries to accept
/// again.
pub const RETRY: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};

/// The most bytes read from one connection in one round.
pub const READ: usize = 64 * 1024;

/// The most connections waiting for their verdict at once: while this
/// many wait, the listening socket is not waited on, and the next
/// connections wait in its queue. It bounds what the bus and its
/// supervisor have in flight to each other -- one report and one verdict
/// a connection, some 64 KiB in a socket's buffer at most, below the
/// 208 KiB the kernel gives one (`net.core.wmem_default`) -- so that
/// neither ever waits to write while the other does; and what a burst of
/// connections costs the supervisor at once.
pub const AWAITING: usize = 64;

/// Why the loop ended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Accepting on the listening socket said it is no listening socket.
    #[error("the bus's listening socket failed")]
    Listener(#[source] Errno),
    /// Waiting failed.
    #[error("waiting on the bus's sockets failed")]
    Wait(#[source] Errno),
}

/// Who runs a bus's loop: what the loop waits on beside its sockets, and
/// whom it tells what concerns the bus's policy and its journal.
pub trait Supervisor {
    /// The descriptor the loop waits on beside its sockets: once it is
    /// readable or hung up, [`Supervisor::readable`] is asked.
    fn descriptor(&self) -> BorrowedFd<'_>;

    /// Whether the supervisor holds what it read and has not handed over:
    /// the loop asks [`Supervisor::readable`] then without waiting.
    fn pending(&self) -> bool;

    /// The descriptor is readable or hung up: what it says handed to
    /// `broker` -- verdicts on connections, a policy compiled again.
    /// [`ControlFlow::Break`] ends the loop.
    fn readable(&mut self, broker: &mut Broker) -> ControlFlow<()>;

    /// `peer` accepted: who it is to be settled ([`Broker::identify`]),
    /// now or once its verdict comes.
    fn connected(&mut self, broker: &mut Broker, peer: PeerId);

    /// A call of `peer` refused for access, with what it was told
    /// ([`Broker::refused`]): told before `peer`'s end is, before the
    /// refusal is written to `peer`, and before the loop stops.
    fn refused(&mut self, peer: PeerId, why: &str);

    /// `peer`, ended by the bus for `why`, closed.
    fn ended(&mut self, peer: PeerId, why: &Ending);

    /// `peer` hung up, and is closed.
    fn left(&mut self, peer: PeerId);

    /// A connection refused as it was accepted, for `why` -- which names
    /// its user --, and closed: said in the journal.
    fn unadmitted(&mut self, why: &Unadmitted);

    /// A round handled, at `now`: what the bus asked since -- its policy
    /// compiled again ([`Broker::reload_asked`]) -- dealt with. How long
    /// until the supervisor is to be asked again at the latest: a
    /// verdict's deadline. A break ends the loop.
    fn handled(&mut self, broker: &mut Broker, now: Instant) -> ControlFlow<(), Option<Duration>>;
}

/// The supervisor of a bus a test runs in its own process: it judges each
/// connection as it is accepted, by the function the launcher judges it by
/// ([`identity::judged`]), compiles the bus's policy again as it was
/// made, and hands each connection the bus ends to `ended`. The loop stops
/// once `stop` is readable or hung up.
pub struct Local<'a> {
    stop: BorrowedFd<'a>,
    ended: &'a mut dyn FnMut(PeerId, &Ending),
    processes: PathBuf,
}

impl std::fmt::Debug for Local<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Local")
            .field("stop", &self.stop)
            .field("processes", &self.processes)
            .finish_non_exhaustive()
    }
}

impl<'a> Local<'a> {
    /// A supervisor stopped by `stop`, each ending handed to `ended`, its
    /// connections' processes read under `/proc`.
    #[must_use]
    pub fn new(stop: BorrowedFd<'a>, ended: &'a mut dyn FnMut(PeerId, &Ending)) -> Self {
        Self {
            stop,
            ended,
            processes: PathBuf::from("/proc"),
        }
    }
}

impl Supervisor for Local<'_> {
    fn descriptor(&self) -> BorrowedFd<'_> {
        self.stop
    }

    fn pending(&self) -> bool {
        false
    }

    fn readable(&mut self, _: &mut Broker) -> ControlFlow<()> {
        ControlFlow::Break(())
    }

    fn connected(&mut self, broker: &mut Broker, peer: PeerId) {
        let verdict = broker
            .credentials_of(peer)
            .map_or(Err(Unidentified::Unnamed), |credentials| {
                identity::judged(credentials, &self.processes)
            });
        broker.identify(peer, verdict);
    }

    // A test's bus has no journal: its refusals are its test's to see in
    // the answers.
    fn refused(&mut self, _: PeerId, _: &str) {}

    fn ended(&mut self, peer: PeerId, why: &Ending) {
        (self.ended)(peer, why);
    }

    fn left(&mut self, _: PeerId) {}

    // A test's bus has no journal: its refused connections are its test's
    // to see as closed.
    fn unadmitted(&mut self, _: &Unadmitted) {}

    fn handled(&mut self, broker: &mut Broker, _: Instant) -> ControlFlow<(), Option<Duration>> {
        if broker.reload_asked() {
            let options = broker.options().clone();
            broker.configure(options);
        }
        ControlFlow::Continue(None)
    }
}

/// What a wait found ready.
#[derive(Debug)]
struct Ready {
    /// Whether the supervisor's descriptor is.
    supervisor: bool,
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
    /// How long until the supervisor is to be asked again.
    supervised: Option<Duration>,
    /// The connections that hung up and were closed, until the supervisor
    /// is told.
    left: Vec<PeerId>,
    buffer: Vec<u8>,
}

impl EventLoop {
    /// The loop of `broker`, accepting connections on `listener`, which
    /// listens and does not block: made so by whoever hands it over, the
    /// launcher or systemd, never here -- the broker's filter refuses
    /// `fcntl` but to read a descriptor's own flags (decision 0139).
    #[must_use]
    pub fn new(listener: OwnedFd, broker: Broker) -> Self {
        Self {
            listener,
            broker,
            sockets: BTreeMap::new(),
            accepting: true,
            deadline: None,
            supervised: None,
            left: Vec::new(),
            buffer: vec![0; READ],
        }
    }

    /// Its broker.
    #[must_use]
    pub const fn broker(&self) -> &Broker {
        &self.broker
    }

    /// The loop run by `supervisor`, until it says to stop.
    ///
    /// # Errors
    ///
    /// [`Error`] where waiting or the listening socket fails: the bus
    /// cannot go on then.
    pub fn run(&mut self, supervisor: &mut dyn Supervisor) -> Result<(), Error> {
        while self.round(supervisor)?.is_continue() {}
        // What the supervisor's last commands made -- a held call refused
        // once its verdict came, a connection ended -- is told before the
        // bus stops, as in every other round.
        self.reap(supervisor);
        Ok(())
    }

    /// One round of the loop: a wait, and what it found handled. Whether
    /// the supervisor said to stop.
    ///
    /// # Errors
    ///
    /// As [`EventLoop::run`].
    fn round(&mut self, supervisor: &mut dyn Supervisor) -> Result<ControlFlow<()>, Error> {
        let pending = supervisor.pending();
        let ready = self.wait(supervisor.descriptor(), pending)?;
        if (ready.supervisor || pending) && supervisor.readable(&mut self.broker).is_break() {
            return Ok(ControlFlow::Break(()));
        }
        self.reap(supervisor);
        if ready.listening || !self.accepting {
            self.accepting = true;
            self.accept(supervisor)?;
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
            self.reap(supervisor);
        }
        for (peer, events) in open {
            if events.contains(PollFlags::IN) {
                self.read(peer);
            }
            self.reap(supervisor);
        }
        self.write();
        let now = Instant::now();
        self.deadline = self.broker.expire(now);
        self.reap(supervisor);
        match supervisor.handled(&mut self.broker, now) {
            ControlFlow::Break(()) => return Ok(ControlFlow::Break(())),
            ControlFlow::Continue(next) => self.supervised = next,
        }
        self.reap(supervisor);
        // What the supervisor's answers queued goes out before the next
        // wait, which wakes for an outbox only once it is not empty.
        self.write();
        Ok(ControlFlow::Continue(()))
    }

    /// Every connection the broker ended closed, and told the supervisor,
    /// as is every connection that hung up -- each after the calls the bus
    /// refused it, which the supervisor names it in while it still knows it.
    fn reap(&mut self, supervisor: &mut dyn Supervisor) {
        for (peer, why) in self.broker.refused() {
            supervisor.refused(peer, &why);
        }
        for (peer, why) in self.broker.ended() {
            self.sockets.remove(&peer);
            supervisor.ended(peer, &why);
        }
        for peer in std::mem::take(&mut self.left) {
            supervisor.left(peer);
        }
    }

    /// Waits until a socket is ready, or not at all where the supervisor
    /// has `pending` what it read: a connection held until who it is is
    /// settled, or that the broker does not admit a read of
    /// ([`Broker::admits_read`]), is waited on only for its end, and for
    /// room to write what waits for it; the listening socket not while
    /// [`AWAITING`] connections wait for their verdict.
    fn wait(&self, supervisor: BorrowedFd<'_>, pending: bool) -> Result<Ready, Error> {
        let mut descriptors = vec![
            PollFd::new(&supervisor, PollFlags::IN),
            PollFd::new(
                &self.listener,
                if self.accepting && self.broker.awaiting() < AWAITING {
                    PollFlags::IN
                } else {
                    PollFlags::empty()
                },
            ),
        ];
        let mut order = Vec::with_capacity(self.sockets.len());
        for (peer, socket) in &self.sockets {
            let mut wanted = if self.broker.is_held(*peer) || !self.broker.admits_read(*peer) {
                PollFlags::empty()
            } else {
                PollFlags::IN
            };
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
        // The kernel ends a wait no earlier than its timeout, and the
        // deadline was reckoned before the wait began: it is past when the
        // wait ends.
        let timeout = [
            pending.then_some(Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
            (!self.accepting).then_some(RETRY),
            self.deadline.map(Timespec::from),
            self.supervised.map(Timespec::from),
        ]
        .into_iter()
        .flatten()
        .min();
        poll(&mut descriptors, timeout.as_ref()).map_err(Error::Wait)?;
        Ok(Ready {
            supervisor: !descriptors[0].revents().is_empty(),
            listening: descriptors[1].revents().contains(PollFlags::IN),
            peers: order
                .into_iter()
                .zip(&descriptors[2..])
                .filter(|(_, descriptor)| !descriptor.revents().is_empty())
                .map(|(peer, descriptor)| (peer, descriptor.revents()))
                .collect(),
        })
    }

    /// Every connection waiting accepted, while fewer than [`AWAITING`]
    /// wait for their verdict.
    ///
    /// # Errors
    ///
    /// [`Error::Listener`] where the listening socket is no listening
    /// socket ([`listener_broken`]).
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 05-servingusers5's to move (decision 0381)"
    )]
    fn accept(&mut self, supervisor: &mut dyn Supervisor) -> Result<(), Error> {
        while self.broker.awaiting() < AWAITING {
            // A non-blocking accept is never interrupted (EINTR): it waits
            // for nothing.
            match accept_from(&self.listener, Waiting::Returns) {
                Ok((socket, _)) => self.connect(socket, supervisor),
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
        Ok(())
    }

    /// `socket`, accepted, made a connection: who it is, as the kernel
    /// says it -- or closed, where the bus cannot tell --, handed to the
    /// supervisor to settle who it is beyond that.
    fn connect(&mut self, socket: OwnedFd, supervisor: &mut dyn Supervisor) {
        let Some(credentials) = credentials(&socket) else {
            return;
        };
        match self.broker.connect(credentials) {
            Ok(peer) => {
                self.sockets.insert(peer, socket);
                supervisor.connected(&mut self.broker, peer);
            }
            // Refused alone: its socket closed as it goes out of scope.
            Err(why) => supervisor.unadmitted(&why),
        }
        self.reap(supervisor);
    }

    /// What `peer` sent, one read of it, handed to the broker, where the
    /// broker admits a read of it ([`Broker::admits_read`]); its socket
    /// closed where it hung up or broke the protocol. Whether it was read.
    ///
    /// The socket was said to be readable, or is being let go
    /// ([`EventLoop::drain`]), and this thread alone reads it, so a read
    /// that finds nothing (`EAGAIN`) is of a connection that sends no more;
    /// being non-blocking, it is not interrupted (`EINTR`): an error is the
    /// socket's end.
    fn read(&mut self, peer: PeerId) -> bool {
        if !self.broker.admits_read(peer) {
            return false;
        }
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
        true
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
    /// reads a connection's last bytes before it lets it go too -- where
    /// the broker admits a read of it: one it does not is let go with what
    /// it sent last unread.
    fn drain(&mut self, peer: PeerId) {
        while self.sockets.contains_key(&peer) {
            if !self.read(peer) {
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
        self.left.push(peer);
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

/// Who is at the other end of `socket`, as the kernel says: `None` where
/// it cannot say -- the peer gone already, or its groups unread, which no
/// policy of groups could judge -- or the bus has no descriptor left for
/// the process's own, which refuses that connection alone. Its groups are
/// its supplementary groups and its effective group, in order, each once,
/// as `dbus-daemon` counts a connection's groups.
fn credentials(socket: &OwnedFd) -> Option<Credentials> {
    let peer = socket_peercred(socket).ok()?;
    let pidfd = match socket_peerpidfd(socket) {
        Err(Errno::MFILE | Errno::NFILE) => return None,
        // A process gone, or a kernel without SO_PEERPIDFD: its number
        // alone is known then.
        answered => answered.ok().map(Rc::new),
    };
    let gids = Groups::of(
        socket_peergroups(socket)
            .ok()?
            .into_iter()
            .map(atomos_syscall::process::Gid::as_raw)
            .chain([peer.gid.as_raw()]),
    );
    Some(Credentials {
        uid: peer.uid.as_raw(),
        gids,
        pid: peer
            .pid
            .and_then(|pid| u32::try_from(pid.as_raw_nonzero().get()).ok()),
        pidfd,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::Shutdown;
    use std::num::NonZeroU32;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};

    use atomos_bus_policy::Scope;
    use atomos_dbus::authentication::Guid;
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::BUS;
    use atomos_namespace::ReverseDomainName;
    use atomos_syscall::net::{MAX_DESCRIPTORS, SendFlags, sendmsg};
    use atomos_syscall_process::Errno;

    use super::{AWAITING, EventLoop, listener_broken};
    use crate::broker::{Broker, CONNECTION_DESCRIPTORS, Limits, Monitoring, Options, PeerId};
    use crate::identity::Identity;

    /// The interface the listener hears the signals of: of no service's.
    const TEST: ReverseDomainName = atomos_namespace::name!("Test");

    /// The interface of a signal to the sender alone: of no service's.
    const OTHER: ReverseDomainName = atomos_namespace::name!("Test", "Other");

    /// A loop of a session bus, driven by the test's hand rather than by
    /// `poll(2)`: its listening socket in `directory`.
    fn driven(directory: &std::path::Path) -> EventLoop {
        bounded(directory, Limits::default(), crate::program::DESCRIPTORS)
    }

    /// As [`driven`], the bus held to `limits` and able to hold
    /// `descriptors`.
    fn bounded(directory: &std::path::Path, limits: Limits, descriptors: u64) -> EventLoop {
        let listener = UnixListener::bind(directory.join("bus")).expect("a listening socket");
        listener.set_nonblocking(true).expect("not blocking");
        let broker = Broker::new(
            Options {
                guid: Guid::new([0x5a; 16]),
                machine_id: None,
                monitoring: Monitoring::Refused,
                policy: atomos_bus_policy::Policy::of(Scope::Session),
                limits,
                activatable: std::collections::BTreeSet::new(),
                own_uid: atomos_syscall::process::getuid().as_raw(),
                own_pid: std::process::id(),
            },
            descriptors,
        );
        EventLoop::new(OwnedFd::from(listener), broker)
    }

    /// A client of `driven` connected: its end, the bus's accepted as the
    /// loop accepts one.
    fn connected(driven: &mut EventLoop) -> UnixStream {
        let (bus, client) = UnixStream::pair().expect("a pair");
        // Not blocking, as the loop accepts every socket it connects.
        bus.set_nonblocking(true).expect("not blocking");
        let (stop, _stopped) = UnixStream::pair().expect("a pair");
        let mut ended = |_: PeerId, _: &crate::broker::Ending| {};
        driven.connect(
            OwnedFd::from(bus),
            &mut super::Local::new(stop.as_fd(), &mut ended),
        );
        client
    }

    /// A client of `driven`, authenticated and greeted (`Hello`), its
    /// connection read and the welcome written: its end, and its peer.
    fn joined(driven: &mut EventLoop) -> (UnixStream, PeerId) {
        let mut client = connected(driven);
        let peer = *driven.sockets.keys().last().expect("connected");
        let uid = atomos_syscall::process::getuid().as_raw();
        let hex = hex::encode(uid.to_string());
        client
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\nBEGIN\r\n").as_bytes())
            .expect("authenticated");
        sent(&mut client, &bus_call("Hello", Vec::new()), 1);
        read(driven, peer);
        driven.write();
        (client, peer)
    }

    /// One read of `peer` by `driven`, against what the bus holds now.
    fn read(driven: &mut EventLoop, peer: PeerId) {
        driven.read(peer);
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

    /// A supervisor that judges nobody: each connection waits for its
    /// verdict until the test gives it.
    struct Unjudging(UnixStream);

    impl super::Supervisor for Unjudging {
        fn descriptor(&self) -> std::os::fd::BorrowedFd<'_> {
            self.0.as_fd()
        }

        fn pending(&self) -> bool {
            false
        }

        fn readable(&mut self, _: &mut Broker) -> std::ops::ControlFlow<()> {
            std::ops::ControlFlow::Break(())
        }

        fn connected(&mut self, _: &mut Broker, _: PeerId) {}

        fn refused(&mut self, _: PeerId, _: &str) {}

        fn ended(&mut self, _: PeerId, _: &crate::broker::Ending) {}

        fn left(&mut self, _: PeerId) {}

        fn unadmitted(&mut self, _: &crate::broker::Unadmitted) {}

        fn handled(
            &mut self,
            _: &mut Broker,
            _: std::time::Instant,
        ) -> std::ops::ControlFlow<(), Option<std::time::Duration>> {
            std::ops::ControlFlow::Continue(None)
        }
    }

    /// A supervisor that stops the bus after one round, and keeps what the
    /// loop tells it, in order: where its descriptor is readable, its one
    /// command is the verdict on `held`, read in the same batch as its end
    /// -- the launcher's last word before it ended --; where it is not, it
    /// says to stop once the round is handled.
    struct Stopping {
        descriptor: UnixStream,
        held: PeerId,
        told: Vec<String>,
    }

    impl super::Supervisor for Stopping {
        fn descriptor(&self) -> std::os::fd::BorrowedFd<'_> {
            self.descriptor.as_fd()
        }

        fn pending(&self) -> bool {
            false
        }

        fn readable(&mut self, broker: &mut Broker) -> std::ops::ControlFlow<()> {
            broker.identify(self.held, Ok(Identity { unit: None }));
            std::ops::ControlFlow::Break(())
        }

        fn connected(&mut self, _: &mut Broker, _: PeerId) {}

        fn refused(&mut self, peer: PeerId, why: &str) {
            self.told
                .push(format!("refused {}: {why}", peer.unique_name()));
        }

        fn ended(&mut self, peer: PeerId, _: &crate::broker::Ending) {
            self.told.push(format!("ended {}", peer.unique_name()));
        }

        fn left(&mut self, peer: PeerId) {
            self.told.push(format!("left {}", peer.unique_name()));
        }

        fn unadmitted(&mut self, why: &crate::broker::Unadmitted) {
            self.told.push(format!("unadmitted: {why}"));
        }

        fn handled(
            &mut self,
            _: &mut Broker,
            _: std::time::Instant,
        ) -> std::ops::ControlFlow<(), Option<std::time::Duration>> {
            std::ops::ControlFlow::Break(())
        }
    }

    /// Verifies: REQ-PERM-268. Technique: state-transition -- a call and
    /// the connection's end found in one wait, `IN` and `HUP` together.
    /// Oracle: specification.
    #[test]
    fn a_refusal_and_its_connection_s_end_in_one_round_are_told_in_that_order() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let mut driven = driven(directory.path());
        let mut options = driven.broker.options().clone();
        options.policy = atomos_bus_policy::Policy::of(Scope::System);
        driven.broker.configure(options);
        let (mut client, peer) = joined(&mut driven);
        let name = "de.ts13.atomos.Refused";
        sent(
            &mut client,
            &bus_call("RequestName", vec![name.into(), 0_u32.into()]),
            2,
        );
        drop(client);
        // The supervisor's descriptor has nothing to read: the one wait
        // finds the connection alone, its call and its end at once.
        let (descriptor, _launcher) = UnixStream::pair().expect("a pair");
        let mut stopping = Stopping {
            descriptor,
            held: peer,
            told: Vec::new(),
        };
        driven.run(&mut stopping).expect("stopped");
        let unique = peer.unique_name();
        let [refused, left] = stopping.told.as_slice() else {
            panic!("not a refusal and an end: {:?}", stopping.told);
        };
        assert!(
            refused.starts_with(&format!("refused {unique}: ")) && refused.contains(name),
            "{:?}",
            stopping.told
        );
        assert_eq!(left, &format!("left {unique}"), "{:?}", stopping.told);
    }

    /// Verifies: REQ-PERM-268. Technique: state-transition -- a call held
    /// until its connection's verdict, refused once the verdict comes, in
    /// the batch whose next word stops the bus. Oracle: specification.
    #[test]
    fn a_refusal_made_as_the_bus_stops_is_told_before_it_stops() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let mut driven = driven(directory.path());
        let mut options = driven.broker.options().clone();
        options.policy = atomos_bus_policy::Policy::of(Scope::System);
        driven.broker.configure(options);
        let (bus, mut client) = UnixStream::pair().expect("a pair");
        bus.set_nonblocking(true).expect("not blocking");
        let (unjudging, _launcher) = UnixStream::pair().expect("a pair");
        driven.connect(OwnedFd::from(bus), &mut Unjudging(unjudging));
        let held = *driven.sockets.keys().last().expect("connected");
        let uid = atomos_syscall::process::getuid().as_raw();
        let hex = hex::encode(uid.to_string());
        client
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\nBEGIN\r\n").as_bytes())
            .expect("authenticated");
        sent(&mut client, &bus_call("Hello", Vec::new()), 1);
        let name = "de.ts13.atomos.Refused";
        sent(
            &mut client,
            &bus_call("RequestName", vec![name.into(), 0_u32.into()]),
            2,
        );
        driven.read(held);
        assert!(driven.broker.is_held(held), "waits for its verdict");
        let (descriptor, mut launcher) = UnixStream::pair().expect("a pair");
        launcher.write_all(b"\0").expect("the launcher's word");
        let mut stopping = Stopping {
            descriptor,
            held,
            told: Vec::new(),
        };
        driven.run(&mut stopping).expect("stopped");
        let [told] = stopping.told.as_slice() else {
            panic!("not one refusal told: {:?}", stopping.told);
        };
        assert!(
            told.starts_with(&format!("refused {}: ", held.unique_name())) && told.contains(name),
            "{told}"
        );
    }

    /// Requirement: a test's bus judges each connection in its own process,
    /// and compiles its policy again as it was made (roadmap M22.37).
    /// Technique: state transition -- connected, judged, a reload asked
    /// and answered. Oracle: the D-Bus spec's `Hello`, dbus-daemon(1)'s
    /// `ReloadConfig`.
    #[test]
    fn a_test_s_bus_judges_its_connections_and_reloads_as_it_was_made() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let mut driven = driven(directory.path());
        let (stop, _stopped) = UnixStream::pair().expect("a pair");
        let mut ended = |_: PeerId, _: &crate::broker::Ending| {};
        let mut local = super::Local::new(stop.as_fd(), &mut ended);
        assert!(format!("{local:?}").starts_with("Local"));
        let (mut client, peer) = joined(&mut driven);
        assert_eq!(driven.broker.awaiting(), 0, "judged as it connected");
        let options = driven.broker.options().clone();
        sent(&mut client, &bus_call("ReloadConfig", Vec::new()), 2);
        read(&mut driven, peer);
        assert!(
            super::Supervisor::handled(&mut local, &mut driven.broker, std::time::Instant::now())
                .is_continue()
        );
        driven.write();
        let answered = received(&mut client);
        assert!(
            answered
                .iter()
                .any(|message| message.reply_serial().map(NonZeroU32::get) == Some(2)),
            "{answered:?}"
        );
        assert_eq!(
            driven.broker.options(),
            &options,
            "compiled again as it was made"
        );
        // A connection the broker does not know is judged as one with no
        // name, and passed over.
        super::Supervisor::connected(&mut local, &mut driven.broker, PeerId::new(99));
        assert!(!driven.broker.is_connected(PeerId::new(99)));
    }

    /// Requirement: at most [`AWAITING`] connections wait for their verdict
    /// at once; the next waits in the listening socket's queue until one
    /// is judged (roadmap M22.37); each is taken not blocking. Technique:
    /// boundary -- `AWAITING`, and one past it. Oracle: the constant, and
    /// fcntl(2)'s status flags.
    #[test]
    fn at_most_awaiting_connections_wait_for_their_verdict() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let mut driven = driven(directory.path());
        let mut unjudging = Unjudging(UnixStream::pair().expect("a pair").0);
        let clients: Vec<UnixStream> = (0..=AWAITING)
            .map(|_| UnixStream::connect(directory.path().join("bus")).expect("connected"))
            .collect();
        driven.accept(&mut unjudging).expect("accepted");
        assert_eq!(driven.sockets.len(), AWAITING);
        assert_eq!(driven.broker.awaiting(), AWAITING);
        // Each taken not blocking, by `accept4` itself: the broker's filter
        // refuses the `fcntl` that would make it so after (decision 0139).
        for socket in driven.sockets.values() {
            assert!(
                atomos_syscall::fs::fcntl_getfl(socket)
                    .expect("its status")
                    .contains(atomos_syscall::fs::OFlags::NONBLOCK)
            );
        }
        driven.accept(&mut unjudging).expect("accepted");
        assert_eq!(
            driven.sockets.len(),
            AWAITING,
            "the next waits in the queue"
        );
        let first = *driven.sockets.keys().next().expect("one");
        driven.broker.identify(first, Ok(Identity::default()));
        driven.accept(&mut unjudging).expect("accepted");
        assert_eq!(
            driven.sockets.len(),
            AWAITING + 1,
            "taken once one is judged"
        );
        assert_eq!(clients.len(), AWAITING + 1);
    }

    /// Requirement: a connection is read only while what waits in it
    /// admits one read more within `CONNECTION_DESCRIPTORS`, its bytes
    /// left in the kernel's buffer until then; hung up then, it is let go
    /// unread, and what it held with it (decision 0240, amended
    /// 2026-12-26: the review of block busquotas, finding 5). Technique:
    /// boundary -- two reads' descriptors waiting, a message's first bytes
    /// with each. Oracle: the bus's counts, and what the client is
    /// answered.
    #[test]
    fn a_connection_is_read_only_while_what_it_holds_admits_a_read() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let mut driven = driven(directory.path());
        let (mut client, peer) = joined(&mut driven);
        let _welcome = received(&mut client);
        let held = driven.broker.descriptors_held();
        let null = std::fs::File::open("/dev/null").expect("null");
        let batch = vec![null.as_fd(); MAX_DESCRIPTORS];
        for _ in 0..2 {
            assert!(driven.broker.admits_read(peer));
            sendmsg(&client, b"l", &batch, SendFlags::empty()).expect("sent");
            assert!(driven.read(peer));
        }
        assert_eq!(
            driven.broker.descriptors_held(),
            held + CONNECTION_DESCRIPTORS
        );
        // Held to it: not read, nothing answered.
        assert!(!driven.broker.admits_read(peer));
        sent(&mut client, &bus_call("GetId", Vec::new()), 2);
        assert!(!driven.read(peer));
        driven.write();
        let mut chunk = [0_u8; 512];
        assert_eq!(
            client.read(&mut chunk).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock)
        );
        // Hung up: let go unread, its descriptors with it.
        drop(client);
        driven.drain(peer);
        assert!(driven.sockets.is_empty());
        assert_eq!(driven.broker.descriptors_held(), 0);
    }

    /// Requirement: a connection beyond its user's cap is refused as it
    /// is accepted and closed, the bus going on (decision 0240, amended
    /// 2026-12-26). Technique: boundary -- the cap of one at its second,
    /// under either supervisor. Oracle: the closed sockets, and the
    /// sockets the loop holds.
    #[test]
    fn a_connection_beyond_its_user_s_cap_is_closed() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let mut driven = bounded(
            directory.path(),
            Limits {
                connections: 1,
                ..Limits::default()
            },
            crate::program::DESCRIPTORS,
        );
        let (_client, peer) = joined(&mut driven);
        let mut refused = connected(&mut driven);
        let mut chunk = [0_u8; 16];
        assert_eq!(refused.read(&mut chunk).expect("closed"), 0);
        // Alike under another supervisor.
        let (bus, mut refused) = UnixStream::pair().expect("a pair");
        bus.set_nonblocking(true).expect("not blocking");
        let (stop, _stopped) = UnixStream::pair().expect("a pair");
        driven.connect(OwnedFd::from(bus), &mut Unjudging(stop));
        assert_eq!(refused.read(&mut chunk).expect("closed"), 0);
        assert_eq!(driven.sockets.keys().copied().collect::<Vec<_>>(), [peer]);
    }

    #[test]
    fn what_a_client_sent_before_a_write_to_it_failed_is_handled() {
        // A listener of the signals of `de.ts13.atomos.Test`, and a sender to
        // whom the listener writes, so that the bus has something to write
        // it: the sender's signal, sent as it closes its socket, is still
        // unread when that write fails (EPIPE) -- as `dbus-send` closes
        // while the bus has its welcome to write.
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
        read(&mut driven, listening);
        driven.write();
        let (mut sender, sending) = joined(&mut driven);
        let to_sender = Message::signal("/a", OTHER, "Told")
            .and_then(|signal| signal.with_destination(&sending.unique_name()))
            .expect("a signal");
        sent(&mut listener, &to_sender, 3);
        read(&mut driven, listening);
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
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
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
        read(&mut driven, listening);
        driven.write();
        let (mut sender, sending) = joined(&mut driven);
        let to_sender = Message::signal("/a", OTHER, "Told")
            .and_then(|signal| signal.with_destination(&sending.unique_name()))
            .expect("a signal");
        sent(&mut listener, &to_sender, 3);
        read(&mut driven, listening);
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
