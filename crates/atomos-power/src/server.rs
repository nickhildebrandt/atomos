// SPDX-License-Identifier: Apache-2.0

//! The service's socket (decision 0202): its connections, accepted on the
//! serving loop ([`atomos_serving::Serving`]) and held on the one form of
//! a Varlink service ([`atomos_varlink::server`]) -- which reads their
//! calls and answers the service interface --, each call read by
//! [`crate::interface`] and answered from the policy, a person's choice
//! and a program's hold handed to it where [`MAY_CHANGE`] admits the
//! caller, and each new state sent to the subscribers.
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
//! [`PER_USER`] of one user's -- and past the total, [`PER_USER`] more of
//! the callers [`MAY_CHANGE`] admits, so that nobody else's connections
//! keep the person from the machine's power ([`caps`]) --, [`CALLS`] calls
//! of a connection read in a round, and a subscriber more than [`QUEUE`]
//! bytes behind is cut off, never waited for; a connection with as much
//! queued is read no further until it drains.

use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};

use atomos_error::said;
use atomos_event_loop::LoopHandle;
use atomos_journal::Priority;
use atomos_json::Map;
use atomos_serving::{Caps, HighWater};
use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall_process::Errno;
use atomos_varlink::connection::Descriptors;
use atomos_varlink::message::Reply;
use atomos_varlink::server::{self, Answer, Bounds, Called, End, Handler};
use atomos_varlink::service::{Failure, Info};

use crate::interface::{self, DEFINITION, LONGEST, Request, State, refusal};
use crate::policy::{Hold, Policy};

/// Who may change the profile, in order: root, and the person in front of
/// the machine.
pub const MAY_CHANGE: [atomos_peer::Rule<'static>; 2] = [
    atomos_peer::Rule::User(0),
    atomos_peer::Rule::ActiveLocalSession,
];

/// The most connections held at once.
pub const CONNECTIONS: NonZeroU32 = match NonZeroU32::new(64) {
    Some(count) => count,
    None => panic!("a cap is more than none"),
};

/// The most connections of one user's held at once.
pub const PER_USER: NonZeroU32 = match NonZeroU32::new(16) {
    Some(count) => count,
    None => panic!("a cap is more than none"),
};

/// The most calls of one connection read in a round.
pub const CALLS: usize = 16;

/// How many bytes a subscriber may be behind before it is cut off.
pub const QUEUE: usize = 64 * 1024;

/// A connection with [`QUEUE`] bytes queued is read no further until it
/// drains below.
const HIGH_WATER: HighWater = HighWater::new(match NonZeroUsize::new(QUEUE) {
    Some(bytes) => bytes,
    None => panic!("a queue is more than none"),
});

/// The socket's caps: [`CONNECTIONS`] in all and [`PER_USER`] of one
/// user's, and [`PER_USER`] past the total for the callers [`MAY_CHANGE`]
/// admits.
#[must_use]
pub const fn caps() -> Caps {
    Caps::new(CONNECTIONS, PER_USER).with_reserve(PER_USER.get())
}

/// The rule of the reserve past the total, as the socket asks it of a
/// caller: whether the caller on the other end of a stream is one the
/// reserve is kept for -- one [`MAY_CHANGE`] admits, as the files under
/// `roots` say.
pub fn reserving(roots: atomos_peer::Roots) -> impl Fn(&UnixStream) -> bool + 'static {
    move |stream| {
        atomos_peer::Caller::of(stream)
            .is_ok_and(|caller| caller.admitted(&roots, &MAY_CHANGE).is_ok())
    }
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
}

/// The socket systemd listens on for the service and hands it, `socket`,
/// taken: a Unix stream socket that listens, and nothing else. systemd
/// binds it from `sockets.target` on and keeps it while the service is
/// started again, so that a connection made while the service is not
/// running waits for it rather than fails (roadmap M12.50,
/// systemd.socket(5)); the service binds nothing itself. Who may connect
/// is the socket unit's mode, 0666: anyone may read the state, and
/// [`MAY_CHANGE`] who may change it.
///
/// # Errors
///
/// [`Handed`], where `socket` is not such a socket.
pub fn handed(socket: OwnedFd) -> Result<UnixListener, Handed> {
    let family = sockopt::socket_domain(&socket).map_err(Handed::Asked)?;
    let kind = sockopt::socket_type(&socket).map_err(Handed::Asked)?;
    let listens = sockopt::socket_is_listening(&socket).map_err(Handed::Asked)?;
    if family != AddressFamily::UNIX || kind != SocketType::STREAM || !listens {
        return Err(Handed::Other);
    }
    Ok(UnixListener::from(socket))
}

/// What a call held open is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// A subscription: the state, at every change.
    Subscribed,
    /// A hold, placed.
    Holding,
}

/// Each connection's bounds: messages of at most [`LONGEST`] bytes,
/// [`CALLS`] calls read in a round, [`QUEUE`] bytes queued, and no
/// descriptor -- a peer that sends one is ended.
const BOUNDS: Bounds = Bounds {
    longest: LONGEST,
    calls: CALLS,
    queue: HIGH_WATER,
    descriptors: Descriptors::Refused,
};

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

impl Handler<Stream> for Round<'_> {
    /// A call read into what it asks and answered; one the interface
    /// refuses answered with the protocol's error -- or, where it wants no
    /// reply, said.
    fn called(&mut self, called: Called<'_>) -> Answer<Stream> {
        let Called {
            id, caller, call, ..
        } = called;
        match interface::called(&call) {
            Ok(incoming) => self.answer(id, caller, incoming.request),
            Err(failure) => {
                if call.oneway {
                    self.notes.push((
                        Priority::Notice,
                        format!(
                            "a call of uid {} was refused: {}",
                            caller.user().uid(),
                            said(&failure)
                        ),
                    ));
                }
                Answer::Reply(failure.into_reply().into())
            }
        }
    }

    /// A change ends the round: the next call is read once the state it
    /// would be told is the changed one.
    fn ends_round(&self) -> bool {
        self.served.changed
    }

    /// A connection ended: said where it has why, and its hold released.
    fn ended(&mut self, end: End<Stream>) {
        noted(self.notes, &end);
        if end.open == Some(Stream::Holding) {
            self.policy.release(end.id);
        }
    }
}

impl Round<'_> {
    /// `request` of connection `id`, whose caller is `caller`, answered.
    fn answer(
        &mut self,
        id: u64,
        caller: &atomos_peer::Caller,
        request: Request,
    ) -> Answer<Stream> {
        match request {
            Request::State => Answer::Reply(self.state.wire().into()),
            Request::Subscribe => Answer::Stream(self.state.wire().into(), Stream::Subscribed),
            Request::SetProfile(_) | Request::HoldProfile { .. }
                if let Err(refusal) = caller.admitted(self.roots, &MAY_CHANGE) =>
            {
                self.notes.push((
                    Priority::Info,
                    format!(
                        "a change of uid {} was refused: {}",
                        caller.user().uid(),
                        said(&refusal)
                    ),
                ));
                Answer::Reply(Failure::PermissionDenied.reply().into())
            }
            Request::SetProfile(profile) => Answer::Reply(
                match self.policy.choose(profile) {
                    Err(refused) => refusal(refused),
                    Ok(ended) => {
                        self.served.changed = true;
                        self.served.chose = true;
                        self.ended.extend(ended);
                        Reply::new(Map::new())
                    }
                }
                .into(),
            ),
            Request::HoldProfile {
                profile,
                application,
                reason,
            } => {
                let hold = Hold {
                    profile,
                    application,
                    reason,
                    uid: caller.user().uid(),
                };
                if let Err(refused) = self.policy.hold(id, hold) {
                    Answer::Reply(refusal(refused).into())
                } else {
                    self.served.changed = true;
                    Answer::Stream(Reply::new(Map::new()).into(), Stream::Holding)
                }
            }
        }
    }
}

/// `end` said where it has why -- one whose peer hung up has nothing to
/// say.
fn noted(notes: &mut Vec<(Priority, String)>, end: &End<Stream>) {
    if let Some(why) = &end.why {
        notes.push((
            Priority::Notice,
            format!(
                "a connection of uid {} was ended: {}",
                end.caller.user().uid(),
                said(why)
            ),
        ));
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

/// The socket's connections, held on the one form of a Varlink service
/// ([`atomos_varlink::server`]) on the loop whose data is `Data`, and what
/// the service last told its subscribers.
#[derive(Debug)]
pub struct Server<Data> {
    form: server::Server<Data, Stream>,
    /// The state last sent to the subscribers.
    published: Option<State>,
    /// What happened that the journal is to hear.
    notes: Vec<(Priority, String)>,
}

impl<Data: 'static> Server<Data> {
    /// No connection yet, on the loop of `handle`.
    #[must_use]
    pub fn new(handle: LoopHandle<Data>) -> Self {
        Self {
            form: server::Server::new(handle, info(), BOUNDS),
            published: None,
            notes: Vec::new(),
        }
    }

    /// The form the connections are held on, for the loop's callbacks to
    /// find in its data.
    pub fn form(&mut self) -> &mut server::Server<Data, Stream> {
        &mut self.form
    }

    /// A connection `held` by the socket admitted, its caller named by the
    /// kernel (`atomos-peer`, decision 0216) and its stream a source of the
    /// loop, whose callback finds the form in the loop's data by `form`.
    /// Said where it could not be: no call of it is served.
    pub fn admit(
        &mut self,
        held: atomos_serving::Connection,
        form: fn(&mut Data) -> &mut server::Server<Data, Stream>,
    ) {
        let admitted = self.form.admit(held, form);
        self.notes
            .extend(admitted.err().map(|error| (Priority::Error, said(&error))));
    }

    /// Every call that came read and answered, choices and holds handed to
    /// `policy` where [`MAY_CHANGE`] admits their caller, as the files
    /// under `roots` say, and the holds of connections that ended
    /// released; what the calls did. `state` is what a call that reads it
    /// is told.
    pub fn serve(
        &mut self,
        policy: &mut Policy,
        state: &State,
        roots: &atomos_peer::Roots,
    ) -> Served {
        let mut round = Round {
            policy,
            state,
            roots,
            served: Served::default(),
            ended: Vec::new(),
            notes: &mut self.notes,
        };
        self.form.serve(&mut round);
        let Round { served, ended, .. } = round;
        self.ended(&ended);
        served
    }

    /// The holds a choice ended, by their calls: each call told by its last
    /// reply.
    pub fn ended(&mut self, ended: &[u64]) {
        for id in ended {
            self.form.last(*id, Reply::new(Map::new()).into());
        }
    }

    /// Whether a connection may make a call it has sent whole: the next
    /// round is then made at once, without waiting.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.form.ready()
    }

    /// `state` sent to every subscriber, where it differs from the state
    /// last sent; a subscriber too far behind is cut off.
    pub fn publish(&mut self, state: &State) {
        if self.published.as_ref() == Some(state) {
            return;
        }
        self.published = Some(state.clone());
        let notes = &mut self.notes;
        self.form.publish(
            &state.wire(),
            |_, stream| *stream == Stream::Subscribed,
            |end| noted(notes, &end),
        );
    }

    /// What is queued sent as far as each socket takes it, and the loop's
    /// sources set as the connections now are; the holds of connections
    /// whose socket failed released from `policy`: whether one was.
    ///
    /// # Errors
    ///
    /// What the loop refused, which ends the service.
    pub fn flush(&mut self, policy: &mut Policy) -> Result<bool, atomos_event_loop::Error> {
        let mut released = false;
        let notes = &mut self.notes;
        self.form.flush(|end| {
            noted(notes, &end);
            released |= end.open == Some(Stream::Holding) && policy.release(end.id);
        })?;
        Ok(released)
    }

    /// What happened that the journal is to hear, since the last call.
    pub fn notes(&mut self) -> Vec<(Priority, String)> {
        std::mem::take(&mut self.notes)
    }
}
