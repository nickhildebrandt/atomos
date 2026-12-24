// SPDX-License-Identifier: Apache-2.0

//! The service's socket (decision 0202): its connections accepted, their
//! calls read by [`crate::interface`] and answered from the policy, a
//! person's choice and a program's hold handed to it where [`MAY_CHANGE`]
//! admits the caller, and each new state sent to the subscribers.
//!
//! **Who may change the profile** (decision 0202 as amended on
//! 2026-12-23): root, and a process of the person in front of the machine
//! -- its session, as polkitd places it, in the foreground of a seat and
//! opened at the machine ([`atomos_peer::Rule::ActiveLocalSession`]) --,
//! as power-profiles-daemon's polkit actions allow the active session
//! (`allow_active=yes`, `allow_any=no`). The same person's SSH session, a
//! job of cron's and a process that ended since it connected may read and
//! not change. The rule is judged at each call that changes the profile,
//! not once at the connection: who is in front changes while a connection
//! lasts. Anyone may read: every connection is taken, judged by nothing
//! but the bounds below.
//!
//! **A hold lasts as long as its call.** `HoldProfile` is answered once
//! with `continues` when the hold is placed, and the call stays open: the
//! hold ends when its connection ends -- the program exited or crashed,
//! and nothing is left held for it, as a logind inhibitor's descriptor
//! ends with its holder -- or when a person's choice ends it, which its
//! call is told by its last reply.
//!
//! **One call at a time.** A connection's calls are answered in order;
//! while it holds a stream -- a subscription or a hold -- the next is not
//! read. A call that changes the policy is the round's last: every call
//! after it, of any connection, waits for the next round, and is answered
//! with the state the change made. A connection whose peer sends what is no call, a message longer
//! than [`LONGEST`], or descriptors, is ended.
//!
//! **Bounds.** At most [`CONNECTIONS`] connections at once and
//! [`PER_USER`] of one user's, [`CALLS`] calls of a connection read in a
//! round, and a subscriber more than [`QUEUE`] bytes behind is cut off,
//! never waited for.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixListener;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_json::Map;
use atomos_syscall::event::PollFlags;
use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::interface::{self, Called, DEFINITION, LONGEST, Request, State, refusal};
use crate::policy::{Hold, Policy};

/// Who may change the profile, in order: root, and the person in front of
/// the machine.
pub const MAY_CHANGE: [atomos_peer::Rule<'static>; 2] = [
    atomos_peer::Rule::User(0),
    atomos_peer::Rule::ActiveLocalSession,
];

/// The most connections held at once.
pub const CONNECTIONS: usize = 64;

/// The most connections of one user's held at once.
pub const PER_USER: usize = 16;

/// The most calls of one connection read in a round.
pub const CALLS: usize = 16;

/// How many bytes a subscriber may be behind before it is cut off.
pub const QUEUE: usize = 64 * 1024;

/// A stream a connection's last call holds open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    /// The state, at every change.
    Subscribed,
    /// A hold, placed.
    Holding,
}

/// One connection: its calls are answered for its user and its process,
/// whom only the kernel names ([`atomos_peer::Caller`], decision 0216): no
/// call is served of a connection whose caller was not named. The process
/// is held as long as the connection, so that each call that changes the
/// profile judges it anew.
#[derive(Debug)]
struct Caller {
    connection: Connection,
    peer: atomos_peer::Caller,
    stream: Option<Stream>,
}

impl Caller {
    /// Whether it may change the profile now ([`MAY_CHANGE`]), as the files
    /// under `roots` say; why not, where it may not.
    fn may_change(&self, roots: &atomos_peer::Roots) -> Result<(), atomos_peer::Refusal> {
        self.peer.admitted(roots, &MAY_CHANGE).map(drop)
    }

    /// Whether its next call may be read: no stream open, and what it was
    /// sent read but for [`QUEUE`] bytes -- one that calls and never reads
    /// its answers is read no further, until what it sends ahead ends it.
    fn idle(&self) -> bool {
        self.stream.is_none() && self.connection.queued() < QUEUE
    }

    /// `reply` queued, the last to its call unless `continues`.
    fn reply(&mut self, mut reply: Reply, continues: bool) {
        reply.continues = continues;
        self.connection.send(&reply.json(), Vec::new());
    }
}

/// The service interface's answer of the power service's.
fn info() -> Info {
    Info {
        vendor: "atomos".to_owned(),
        product: "atomos-power".to_owned(),
        version: atomos_version::STATED.to_owned(),
        url: env!("CARGO_PKG_REPOSITORY").to_owned(),
        interfaces: vec![DEFINITION],
    }
}

/// Why a connection could not be taken or went on no further.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// A connection could not be accepted.
    #[error("a connection could not be accepted")]
    Accept(#[source] io::Error),
    /// The connection failed.
    #[error("the connection failed")]
    Connection(#[from] atomos_varlink::connection::Error),
    /// The peer sent a reply where calls are answered.
    #[error("it sent a reply where calls are answered")]
    Reply,
    /// The kernel could not say who connected.
    #[error(transparent)]
    Caller(#[from] atomos_peer::Refusal),
}

/// The next connection `listener` has waiting, taken, and the caller on
/// its other end, as the kernel says it (`atomos-peer`, decision 0216):
/// the caller [`MAY_CHANGE`] judges; none where none waits.
fn taken(listener: &UnixListener) -> Result<Option<(atomos_peer::Caller, Connection)>, Error> {
    let stream = match listener.accept() {
        Ok((stream, _)) => stream,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(error) => return Err(Error::Accept(error)),
    };
    let connection = Connection::new(stream, LONGEST, Descriptors::Refused);
    let caller = atomos_peer::Caller::of(&connection)?;
    Ok(Some((caller, connection)))
}

/// What one round reads and changes besides the connection it reads.
struct Round<'a> {
    policy: &'a mut Policy,
    state: &'a State,
    roots: &'a atomos_peer::Roots,
    /// What the round's calls did to the policy.
    served: Served,
    /// The holds a choice ended, by their calls.
    ended: Vec<u64>,
    notes: &'a mut Vec<(Priority, String)>,
}

/// What came on connection `id`, read, and each call it may make now
/// answered; whether the connection is still open.
fn read(id: u64, caller: &mut Caller, round: &mut Round<'_>) -> Result<bool, Error> {
    let mut calls = 0;
    loop {
        if calls == CALLS || round.served.changed {
            return Ok(true);
        }
        if caller.idle()
            && let Some(received) = caller.connection.received()?
        {
            calls += 1;
            let Message::Call(call) = received.message else {
                return Err(Error::Reply);
            };
            match interface::called(&call) {
                Ok(incoming) => dispatch(id, caller, incoming, round),
                Err(failure) if call.oneway => round.notes.push((
                    Priority::Notice,
                    format!(
                        "a call of uid {} was refused: {}",
                        caller.peer.user().uid(),
                        said(&failure)
                    ),
                )),
                Err(failure) => caller.reply(failure.reply(), false),
            }
            continue;
        }
        match caller.connection.fill()? {
            Filled::Read => {}
            Filled::Waiting => return Ok(true),
            Filled::Ended => return Ok(false),
        }
    }
}

/// One call of connection `id`, answered.
fn dispatch(id: u64, caller: &mut Caller, incoming: Called, round: &mut Round<'_>) {
    let Called {
        request,
        more,
        oneway,
    } = incoming;
    let reply = match request {
        Request::Service(call) => info().answer(&call),
        Request::State => Some(round.state.wire()),
        Request::Subscribe => {
            if more {
                caller.stream = Some(Stream::Subscribed);
            }
            let mut reply = round.state.wire();
            reply.continues = more;
            Some(reply)
        }
        Request::SetProfile(_) | Request::HoldProfile { .. }
            if let Err(refusal) = caller.may_change(round.roots) =>
        {
            round.notes.push((
                Priority::Info,
                format!(
                    "a change of uid {} was refused: {}",
                    caller.peer.user().uid(),
                    said(&refusal)
                ),
            ));
            Some(Failure::PermissionDenied.reply())
        }
        Request::SetProfile(profile) => Some(match round.policy.choose(profile) {
            Err(refused) => refusal(refused),
            Ok(ended) => {
                round.served.changed = true;
                round.served.chose = true;
                round.ended.extend(ended);
                Reply::new(Map::new())
            }
        }),
        Request::HoldProfile {
            profile,
            application,
            reason,
        } => {
            let hold = Hold {
                profile,
                application,
                reason,
                uid: caller.peer.user().uid(),
            };
            Some(if let Err(refused) = round.policy.hold(id, hold) {
                refusal(refused)
            } else {
                round.served.changed = true;
                caller.stream = Some(Stream::Holding);
                let mut reply = Reply::new(Map::new());
                reply.continues = true;
                reply
            })
        }
    };
    if let Some(reply) = reply.filter(|_| !oneway) {
        let continues = reply.continues;
        caller.reply(reply, continues);
    }
}

/// What a round's calls did to the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Served {
    /// Whether a call changed it: a choice or a hold. No further call is
    /// read in the round, so that each is answered with every change
    /// before it.
    pub changed: bool,
    /// Whether a person chose a profile.
    pub chose: bool,
}

/// Why what systemd handed the service is not its socket.
#[derive(Debug, thiserror::Error)]
pub enum Handed {
    /// The kernel could not say what it is: `ENOTSOCK` for a descriptor of
    /// no socket, `EBADF` for none open.
    #[error("what it is could not be asked")]
    Asked(#[source] Errno),
    /// A socket, but no Unix stream socket that listens.
    #[error("it is no Unix stream socket that listens")]
    Other,
    /// It could not be made not to wait.
    #[error("it could not be made not to wait")]
    Waiting(#[source] io::Error),
}

/// The socket and its connections.
#[derive(Debug)]
pub struct Server {
    listener: UnixListener,
    callers: BTreeMap<u64, Caller>,
    next: u64,
    /// The connection read first in the next round: the one after the
    /// last that changed the policy, so that no connection's calls keep
    /// another's from being read.
    first: u64,
    /// The state last sent to the subscribers.
    published: Option<State>,
    /// What happened that the journal is to hear.
    notes: Vec<(Priority, String)>,
}

impl Server {
    /// The socket systemd listens on for the service and hands it,
    /// `socket`, taken: a Unix stream socket that listens, and nothing
    /// else. systemd binds it from `sockets.target` on and keeps it while
    /// the service is started again, so that a connection made while the
    /// service is not running waits for it rather than fails (roadmap
    /// M12.50, systemd.socket(5)); the service binds nothing itself. Who
    /// may connect is the socket unit's mode, 0666: anyone may read the
    /// state, and [`MAY_CHANGE`] who may change it.
    ///
    /// # Errors
    ///
    /// [`Handed`], where `socket` is not such a socket or cannot be made not
    /// to wait.
    pub fn handed(socket: OwnedFd) -> Result<Self, Handed> {
        let family = sockopt::socket_domain(&socket).map_err(Handed::Asked)?;
        let kind = sockopt::socket_type(&socket).map_err(Handed::Asked)?;
        let listens = sockopt::socket_is_listening(&socket).map_err(Handed::Asked)?;
        if family != AddressFamily::UNIX || kind != SocketType::STREAM || !listens {
            return Err(Handed::Other);
        }
        Self::listening(UnixListener::from(socket)).map_err(Handed::Waiting)
    }

    /// The socket `listener` listens on.
    ///
    /// # Errors
    ///
    /// Where it cannot be made not to wait.
    pub fn listening(listener: UnixListener) -> Result<Self, io::Error> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            callers: BTreeMap::new(),
            next: 0,
            first: 0,
            published: None,
            notes: Vec::new(),
        })
    }

    /// The descriptors to wait on, and for what: the socket for a
    /// connection, each connection for what it sends, and each with bytes
    /// queued for room to send them.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        let mut watched = vec![(self.listener.as_fd(), PollFlags::IN)];
        for caller in self.callers.values() {
            let mut events = PollFlags::IN;
            if caller.connection.queued() > 0 {
                events |= PollFlags::OUT;
            }
            watched.push((caller.connection.as_fd(), events));
        }
        watched
    }

    /// What happened that the journal is to hear, since the last call.
    pub fn notes(&mut self) -> Vec<(Priority, String)> {
        std::mem::take(&mut self.notes)
    }

    /// New connections taken, every call that came read and answered,
    /// choices and holds handed to `policy` where [`MAY_CHANGE`] admits
    /// their caller, as the files under `roots` say, and the holds of
    /// connections that ended released; what the calls did. `state` is
    /// what a call that reads it is told.
    pub fn serve(
        &mut self,
        policy: &mut Policy,
        state: &State,
        roots: &atomos_peer::Roots,
    ) -> Served {
        self.accept(roots);
        let mut round = Round {
            policy,
            state,
            roots,
            served: Served::default(),
            ended: Vec::new(),
            notes: &mut self.notes,
        };
        let mut gone = BTreeMap::new();
        // From the first of the round, around to the one before it.
        let (after, before): (Vec<_>, Vec<_>) = self
            .callers
            .iter_mut()
            .partition(|(id, _)| **id >= self.first);
        for (id, caller) in after.into_iter().chain(before) {
            match read(*id, caller, &mut round) {
                Ok(true) => {}
                Ok(false) => {
                    gone.insert(*id, None);
                }
                Err(error) => {
                    gone.insert(*id, Some(said(&error)));
                }
            }
            // A change ends the round: the next caller is read once the
            // state it would be told is the changed one.
            if round.served.changed {
                self.first = *id + 1;
                break;
            }
        }
        let (served, ended) = (round.served, round.ended);
        self.ended(&ended);
        for id in self.end(&gone) {
            policy.release(id);
        }
        served
    }

    /// The holds a choice ended, by their calls: each call told by its last
    /// reply.
    pub fn ended(&mut self, ended: &[u64]) {
        for (id, caller) in &mut self.callers {
            if ended.contains(id) {
                caller.stream = None;
                caller.reply(Reply::new(Map::new()), false);
            }
        }
    }

    /// Every connection waiting, taken: those past [`PER_USER`] of their
    /// user's, and those past [`CONNECTIONS`] together but of a caller
    /// [`MAY_CHANGE`] admits, as the files under `roots` say, are ended at
    /// once -- nobody else's connections keep the person from the
    /// machine's power.
    fn accept(&mut self, roots: &atomos_peer::Roots) {
        loop {
            let (peer, connection) = match taken(&self.listener) {
                Ok(Some(taken)) => taken,
                Ok(None) => return,
                Err(error) => {
                    self.notes.push((Priority::Error, said(&error)));
                    return;
                }
            };
            let user = peer.user();
            let uid = user.uid();
            let own = self
                .callers
                .values()
                .filter(|caller| caller.peer.user() == user)
                .count();
            if own >= PER_USER
                || (self.callers.len() >= CONNECTIONS && peer.admitted(roots, &MAY_CHANGE).is_err())
            {
                self.notes.push((
                    Priority::Warning,
                    format!(
                        "a connection of uid {uid} was ended at once: {} are held, {own} of them its user's",
                        self.callers.len()
                    ),
                ));
                continue;
            }
            self.next += 1;
            self.callers.insert(
                self.next,
                Caller {
                    connection,
                    peer,
                    stream: None,
                },
            );
        }
    }

    /// Whether a connection may make a call it has sent whole: the next
    /// round is then made at once, without waiting.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.callers
            .values()
            .any(|caller| caller.idle() && caller.connection.holds_message())
    }

    /// `state` sent to every subscriber, where it differs from the state
    /// last sent; a subscriber too far behind is cut off.
    pub fn publish(&mut self, state: &State) {
        if self.published.as_ref() == Some(state) {
            return;
        }
        self.published = Some(state.clone());
        let reply = state.wire();
        let length = reply.json().len();
        let mut behind = BTreeMap::new();
        for (id, caller) in &mut self.callers {
            if caller.stream != Some(Stream::Subscribed) {
                continue;
            }
            if caller.connection.queued() + length > QUEUE {
                behind.insert(
                    *id,
                    Some(format!("its subscriber was more than {QUEUE} bytes behind")),
                );
                continue;
            }
            caller.reply(reply.clone(), true);
        }
        self.end(&behind);
    }

    /// What is queued sent as far as each socket takes it; the holds of
    /// connections whose socket failed, which are ended.
    pub fn flush(&mut self) -> Vec<u64> {
        let failed = self
            .callers
            .iter_mut()
            .filter_map(|(id, caller)| {
                caller
                    .connection
                    .flush()
                    .err()
                    .map(|error| (*id, Some(said(&error))))
            })
            .collect();
        self.end(&failed)
    }

    /// The connections of `ended` ended, each said with why where it has
    /// one -- one whose peer hung up has nothing to say; those that held a
    /// profile.
    fn end(&mut self, ended: &BTreeMap<u64, Option<String>>) -> Vec<u64> {
        let (gone, kept): (BTreeMap<u64, Caller>, BTreeMap<u64, Caller>) =
            std::mem::take(&mut self.callers)
                .into_iter()
                .partition(|(id, _)| ended.contains_key(id));
        self.callers = kept;
        let mut holding = Vec::new();
        for (id, mut caller) in gone {
            // A peer that sent its call and closed its side is sent what
            // waits for it, as far as its socket takes it now.
            let _ = caller.connection.flush();
            if let Some(Some(why)) = ended.get(&id) {
                self.notes.push((
                    Priority::Notice,
                    format!(
                        "a connection of uid {} was ended: {why}",
                        caller.peer.user().uid()
                    ),
                ));
            }
            if caller.stream == Some(Stream::Holding) {
                holding.push(id);
            }
        }
        holding
    }
}
