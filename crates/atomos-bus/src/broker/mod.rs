// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus-broker`: `src/bus/name.c`; a name's owner replaced in one update and its signals
//! in that order, read and rewritten, no line translated, the routing around it atomos's own.
//!
//! The broker: the bus's connections, their names, their match rules and
//! the replies they owe, and every message routed -- without a socket of
//! its own. What a connection sent is handed in as bytes and descriptors
//! ([`Broker::receive`]); what is to be written to it waits in its
//! [`Outbox`]. The [event loop](crate::event_loop) moves both between the
//! broker and the sockets; a test, a transcript's replay and the fuzz
//! target hand bytes in directly.
//!
//! ## A message's way through the bus
//!
//! 1. **Read whole and checked.** The header is read by `atomos-dbus`,
//!    every field held to its grammar; the body is held to its signature
//!    in full, in place, before anything is forwarded. A message that
//!    breaks the protocol ends its sender's connection, as `dbus-daemon`
//!    and `dbus-broker` end it: a peer that sends one is not trusted with
//!    the next.
//! 2. **Its sender stitched in.** The bus writes the header anew, with the
//!    sender's unique name as `SENDER` -- whatever the sender wrote there
//!    -- and without the fields the spec does not name (the `HeaderFiltering`
//!    feature). The body goes on as the bytes it came in.
//! 3. **Routed.** To the bus itself (its driver), to the one connection its
//!    destination names, or, a signal without one, to every connection
//!    with a match rule for it. A reply goes on only where the call it
//!    answers waits for it ([`crate::replies`]).
//!
//! A sender's messages arrive in the order it sent them, and the bus's own
//! signals before what follows them: the broker is one thread, and its
//! queues are first in, first out -- the order GDBus relies on, which
//! drops a signal from a well-known name's new owner that comes before
//! the `NameOwnerChanged` that names it.

mod activation;
mod budget;
mod driver;
mod ledger;
mod outbox;
mod peer;
mod principal;
mod scope;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_bus_policy::{Decision, Groups, Principal as PolicyPrincipal};
use atomos_dbus::authentication::Server;
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::names::{BusName, ErrorName};
use atomos_dbus::specified::{self, BUS, BUS_PATH, NAME_HAS_NO_OWNER};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_syscall::net::MAX_DESCRIPTORS;

use crate::identity::{Identity, Unidentified};
use crate::matches::Rules;
use crate::names::{Change, Registry};
use crate::replies::Pending;
use activation::{Activations, Waiting};
use ledger::{Held, Ledger};
use outbox::{Charge, Cost, Frame, Progress};
use peer::{Arrived, Peer, State};
use principal::{Place, Principal};

pub use activation::{PATIENCE as ACTIVATION_PATIENCE, QUEUED as ACTIVATION_QUEUED};
pub use budget::{LONGEST_MATCH_RULE, Limits, Usage};
pub use ledger::CONNECTION_DESCRIPTORS;
pub use outbox::{Chunk, FRAME_COST, Outbox};
pub use peer::{Ending, Unadmitted, Violation};
pub use scope::{Instance, Monitoring, Options};

/// The descriptors the bus keeps for itself, out of every user's share
/// (decision 0240, amended 2026-12-26 and 2026-12-31): its own eight --
/// its three standard streams, its end of the controller and the copy of
/// it its loop watches, its listening socket, and its loop's epoll
/// instance and timer -- and what one read of the controller may bring,
/// as many as a message carries ([`MAX_DESCRIPTORS`]), which the
/// launcher, no user, sends. What connections take as they are accepted,
/// before their users are known -- a socket each, at most
/// [`crate::event_loop::AWAITING`] in one wake, and the pidfd of the one
/// being admitted -- fits in the room of that read: the bus never reads
/// its controller while it holds a connection accepted and not admitted,
/// and a connection accepted is counted in its user's share or closed
/// before the next one's pidfd is taken. The users share the rest
/// ([`Broker::descriptors_charged`]), so that what one user's connections
/// hold and pass never brings the bus to its limit, where the kernel drops
/// the descriptors a sender passes (`MSG_CTRUNC`) and the bus must end
/// that sender (decision 0228, "What exhaustion still costs").
pub const RESERVED_DESCRIPTORS: usize = 8 + MAX_DESCRIPTORS;

/// A connection's number on its bus, which its unique name, `:1.N`, says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(u64);

impl PeerId {
    /// The lowest there is.
    pub const MIN: Self = Self(0);

    /// The highest there is.
    pub const MAX: Self = Self(u64::MAX);

    /// The connection `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// Its number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Its unique name, `:1.N`.
    #[must_use]
    pub fn unique_name(self) -> String {
        format!(":1.{}", self.0)
    }

    /// The connection a unique name says: `:1.` and a number written
    /// without a leading nought.
    #[must_use]
    pub fn of(name: &str) -> Option<Self> {
        let digits = name.strip_prefix(":1.")?;
        if digits.is_empty()
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
        {
            return None;
        }
        digits.parse().ok().map(Self)
    }
}

/// Who is at the other end of a connection, as the socket said when it
/// connected: what `GetConnectionCredentials` answers.
#[derive(Debug)]
pub struct Credentials {
    /// Its user (`SO_PEERCRED`).
    pub uid: u32,
    /// Its groups (`SO_PEERGROUPS`, and its effective group), in order.
    pub gids: Groups,
    /// Its process, where the bus's PID namespace sees it.
    pub pid: Option<u32>,
    /// Its process's descriptor (`SO_PEERPIDFD`), which names the process
    /// itself and not a number another may take after it: shared with each
    /// frame and report that hands it on, never copied: the broker's
    /// filter refuses the `fcntl` a copy takes (decision 0139).
    pub pidfd: Option<Rc<OwnedFd>>,
}

/// The broker.
#[derive(Debug)]
pub struct Broker {
    options: Options,
    /// The descriptors its users share -- what its process may hold, less
    /// [`RESERVED_DESCRIPTORS`] -- and who holds them.
    ledger: Ledger,
    peers: BTreeMap<PeerId, Peer>,
    next: u64,
    names: Registry,
    rules: Rules,
    pending: Pending,
    /// The serial of the bus's own last message.
    serial: u32,
    /// The connections the bus is to end once what it handles now is
    /// handled, in order, each with why: none of them is sent anything
    /// more ([`Peer::is_ending`]).
    ending: VecDeque<(PeerId, Ending)>,
    /// The connections the bus ended, each with why, until asked
    /// ([`Broker::ended`]).
    ended: Vec<(PeerId, Ending)>,
    /// The `ReloadConfig` calls waiting for the bus's configuration to be
    /// compiled again ([`Broker::configure`]), each with its reply where
    /// its caller waits for one.
    reloads: Vec<(PeerId, Option<Message>)>,
    /// Whether a `ReloadConfig` asked for the configuration to be compiled
    /// again since the bus was last asked ([`Broker::reload_asked`]).
    reload_asked: bool,
    /// The calls refused `AccessDenied` since the bus was last asked
    /// ([`Broker::refused`]), each with its connection and what it was
    /// told: what the journal says.
    refusals: Vec<(PeerId, String)>,
    /// The connections something was queued for since the bus was last
    /// asked ([`Broker::queued`]): those its loop writes to.
    queued: BTreeSet<PeerId>,
    /// What waits for activatable names to be started.
    activations: Activations,
}

impl Broker {
    /// A bus of no connection, its process able to hold `descriptors`
    /// descriptors: its users share them, less [`RESERVED_DESCRIPTORS`].
    #[must_use]
    pub fn new(options: Options, descriptors: u64) -> Self {
        Self {
            options,
            ledger: Ledger::new(
                usize::try_from(descriptors)
                    .unwrap_or(usize::MAX)
                    .saturating_sub(RESERVED_DESCRIPTORS),
            ),
            peers: BTreeMap::new(),
            next: 1,
            names: Registry::new(),
            rules: Rules::new(),
            pending: Pending::new(),
            serial: 0,
            ending: VecDeque::new(),
            ended: Vec::new(),
            reloads: Vec::new(),
            reload_asked: false,
            refusals: Vec::new(),
            queued: BTreeSet::new(),
            activations: Activations::new(activation::QUEUED),
        }
    }

    /// A connection of `credentials` accepted: its number. Who it is
    /// beyond its credentials is not yet settled: it authenticates, and its
    /// first message, `Hello`, waits until its [`Identity`] is handed in
    /// ([`Broker::identify`]) -- so that no connection is told its name, or
    /// sends anything, before the bus knows whom it serves.
    ///
    /// # Errors
    ///
    /// [`Unadmitted`] where its user holds as many connections as one user
    /// may ([`Limits::connections`]), or where what it takes -- its socket,
    /// its process's pidfd and its reserve of [`CONNECTION_DESCRIPTORS`], a
    /// place of its own until its unit is settled -- passes its user's
    /// share of what the users share ([`Unadmitted::Share`]: no user takes
    /// every reserve), or the room what is charged to the bus's users
    /// leaves ([`Broker::descriptors_charged`]): no connection is accepted
    /// that could not be read. It is refused alone, as it was accepted, and
    /// the bus goes on. Its socket is to be closed.
    pub fn connect(&mut self, credentials: Credentials) -> Result<PeerId, Unadmitted> {
        let user = credentials.uid;
        let connections = self.ledger.connections(user);
        if connections >= self.options.limits.connections {
            return Err(Unadmitted::Connections { user, connections });
        }
        let taken = 1 + usize::from(credentials.pidfd.is_some());
        if !self.ledger.within_share(user, taken) {
            return Err(Unadmitted::Share {
                user,
                places: self.ledger.places(user),
                held: self.ledger.reserved_of(user),
                needed: Ledger::joining(taken),
                share: self.ledger.share_of(user),
            });
        }
        if !self.ledger.admits_connection(taken) {
            return Err(Unadmitted::Descriptors {
                user,
                needed: Ledger::joining(taken),
                charged: self.ledger.charged(),
                shared: self.ledger.capacity(),
            });
        }
        let id = PeerId(self.next);
        self.next += 1;
        let server = Server::new(self.options.guid, credentials.uid, true);
        let own = self.ledger.joined(
            &Principal {
                user,
                place: Place::Alone(id),
                connection: id,
            },
            taken,
        );
        self.peers
            .insert(id, Peer::new(id.unique_name(), credentials, server, own));
        Ok(id)
    }

    /// The descriptors the bus holds for its users, each once, counted as
    /// they come and go: never more than is charged to them
    /// ([`Broker::descriptors_charged`]).
    #[must_use]
    pub fn descriptors_held(&self) -> usize {
        self.ledger.total()
    }

    /// The descriptors charged to the bus's users (decision 0240's ledger):
    /// every connection's socket and pidfd, the reserve of every place that
    /// holds a connection -- a unit, or a connection of no unit --, and
    /// every user's part of what they share beyond those -- never more than
    /// they share ([`Broker::descriptors_shared`]).
    #[must_use]
    pub fn descriptors_charged(&self) -> usize {
        self.ledger.charged()
    }

    /// The descriptors the bus's users share: what its process may hold,
    /// less [`RESERVED_DESCRIPTORS`].
    #[must_use]
    pub const fn descriptors_shared(&self) -> usize {
        self.ledger.capacity()
    }

    /// The descriptors charged to `user` (decision 0240's ledger): its
    /// connections' sockets and pidfds, the reserve of each of its places
    /// that holds a connection, and its part of what the users share beyond
    /// those -- what waits in its connections but each place's holder, what
    /// is queued for them and what its messages hold that wait for a name's
    /// start.
    #[must_use]
    pub fn descriptors_of(&self, user: u32) -> usize {
        self.ledger.of(user)
    }

    /// The descriptors that came from `peer` that no message took yet,
    /// held in its place's reserve where it is its place's holder, else in
    /// its part of what the users share; `None` for a connection that is
    /// gone.
    #[must_use]
    pub fn descriptors_waiting(&self, peer: PeerId) -> Option<usize> {
        self.peers.get(&peer).map(Peer::waiting_fds)
    }

    /// Whether `peer` may be read: what waits in it admits one read more
    /// within [`CONNECTION_DESCRIPTORS`], and its place's reserve does --
    /// where it is the connection of its place, its unit or itself, that
    /// holds descriptors waiting, or none does -- or its part of what the
    /// users share (decision 0240's ledger). So whatever another unit does,
    /// of its own user or another's, as sender or as receiver, a connection
    /// of every place is always read, and the bus never reads past its
    /// limit, where the kernel drops the descriptors a sender passes.
    /// `false` for a connection that is gone.
    #[must_use]
    pub fn admits_read(&self, peer: PeerId) -> bool {
        self.peers.get(&peer).is_some_and(|connection| {
            self.ledger
                .admits_read(&connection.principal(peer), connection.waiting_fds())
        })
    }

    /// Who `peer` is, `verdict`, settled: its `Hello`, and what followed
    /// it, handled now -- or, where it has no identity, `peer` refused
    /// alone ([`Ending::Unidentified`], [`Broker::ended`]). A verdict on a
    /// connection that is gone, or settled already, is passed over.
    pub fn identify(&mut self, peer: PeerId, verdict: Result<Identity, Unidentified>) {
        let Some(connection) = self
            .peers
            .get_mut(&peer)
            .filter(|connection| !connection.is_identified())
        else {
            return;
        };
        match verdict {
            Ok(identity) => {
                let before = connection.principal(peer);
                connection.identified(identity);
                let after = connection.principal(peer);
                self.ledger.identified(&before, &after.place);
                if connection.waiting_fds() > 0 {
                    connection.count_waiting(self.ledger.waiting(&after));
                }
                if let Err(violation) = self.handle(peer, &[], Vec::new()) {
                    self.end(peer, Ending::Violation(violation));
                }
            }
            Err(why) => self.end(peer, Ending::Unidentified(why)),
        }
        self.settle();
    }

    /// Whether `peer` is held: authenticated, and waiting for who it is to
    /// be settled ([`Broker::identify`]). Its socket is read no further
    /// until then: what it sent waits in the kernel's buffer.
    #[must_use]
    pub fn is_held(&self, peer: PeerId) -> bool {
        self.peers.get(&peer).is_some_and(Peer::is_held)
    }

    /// How many connections wait for their verdict ([`Broker::identify`]).
    #[must_use]
    pub fn awaiting(&self) -> usize {
        self.peers
            .values()
            .filter(|connection| !connection.is_identified())
            .count()
    }

    /// What the bus was made with, its policy as last configured
    /// ([`Broker::configure`]).
    #[must_use]
    pub const fn options(&self) -> &Options {
        &self.options
    }

    /// Who `peer` is, as its socket said when it connected.
    #[must_use]
    pub fn credentials_of(&self, peer: PeerId) -> Option<&Credentials> {
        self.peers
            .get(&peer)
            .map(|connection| &connection.credentials)
    }

    /// The bus's policy -- who may monitor it, who may own which name and
    /// send and receive which message, each connection's budget and the
    /// names it may start -- as `options`, compiled again, say; its GUID,
    /// the machine's ID and its own user and process stay what they are.
    /// Every `ReloadConfig` waiting for it is answered: what a call meets
    /// from now on is the new policy. A name owned, a monitor or a rule is
    /// kept, as `dbus-daemon` keeps them over a reload.
    pub fn configure(&mut self, options: Options) {
        self.options.monitoring = options.monitoring;
        self.options.policy = options.policy;
        self.options.limits = options.limits;
        // A name no longer activatable whose start is under way keeps what
        // waits for it until its start ends: whoever started it says so.
        self.options.activatable = options.activatable;
        for (peer, reply) in std::mem::take(&mut self.reloads) {
            if let Some(reply) = reply {
                self.send(peer, Ok(reply));
            }
        }
        self.settle();
    }

    /// The bus's policy could not be compiled again, for `why`: the bus
    /// keeps the one it has, and every `ReloadConfig` waiting for it is
    /// refused (`org.freedesktop.DBus.Error.Failed`) with why, as
    /// `dbus-daemon` refuses a reload of a configuration it cannot read.
    pub fn unconfigured(&mut self, why: &str) {
        for (peer, reply) in std::mem::take(&mut self.reloads) {
            if let Some(reply) = reply
                && let Some(serial) = reply.reply_serial()
            {
                self.refuse_to(
                    peer,
                    serial,
                    Named::Coined(specified::FAILED),
                    &format!("the bus keeps the policy it has: {why}"),
                );
            }
        }
        self.settle();
    }

    /// Whether a `ReloadConfig` asked for the policy to be compiled again
    /// since the bus was last asked: whoever drives the broker compiles it
    /// and hands it in ([`Broker::configure`]), which answers the call.
    pub fn reload_asked(&mut self) -> bool {
        std::mem::take(&mut self.reload_asked)
    }

    /// The names to be started now -- each with something waiting for it:
    /// activatable, with no owner, and a message or a `StartServiceByName`
    /// for it come --, for whoever drives the broker to start and to answer
    /// each start, [`Broker::activation_started`] or
    /// [`Broker::activation_failed`]; a name is not asked again while its
    /// start is unanswered. The name's owner, once it comes, is handed what
    /// waited.
    pub fn activations_asked(&mut self) -> Vec<String> {
        self.activations.asked()
    }

    /// The start of `name` it asked ran to its end: what waits for the
    /// name waits on for its owner, within its patience.
    pub fn activation_started(&mut self, name: &str) {
        self.activations.answered(name);
    }

    /// The start of `name` it asked failed, as the error `error` saying
    /// `text`: every call and `StartServiceByName` that waited for it
    /// answered so -- a name the launcher coins as it is, one it relays as
    /// it came (decision 0319) --, every signal dropped. What began to wait
    /// after that start was asked waits on, and is asked for.
    pub fn activation_failed(&mut self, name: &str, error: &Failed, text: &str) {
        let named = match error {
            Failed::Coined(coined) => Named::Coined(*coined),
            Failed::Relayed(relayed) => Named::Relayed(relayed),
        };
        for waiting in self.activations.failed(name) {
            self.refuse_waiting(waiting, named, text);
        }
        self.settle();
    }

    /// The calls the bus refused `AccessDenied` since it was last asked,
    /// each with its connection and what it was told: to be said in the
    /// journal.
    pub fn refused(&mut self) -> Vec<(PeerId, String)> {
        std::mem::take(&mut self.refusals)
    }

    /// Whether `peer` is connected: not ended by the bus for breaking the
    /// protocol, nor hung up.
    #[must_use]
    pub fn is_connected(&self, peer: PeerId) -> bool {
        self.peers.contains_key(&peer)
    }

    /// The connections, in order.
    pub fn peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.peers.keys().copied()
    }

    /// What waits to be written to `peer`, to be written.
    pub fn outbox(&mut self, peer: PeerId) -> Option<&mut Outbox> {
        self.peers.get_mut(&peer).map(|peer| &mut peer.outbox)
    }

    /// The connections something was queued for since the bus was last
    /// asked, each once, in their order -- some of them gone since, or
    /// written to already: what its loop writes to, rather than every
    /// connection it holds at every wake.
    pub fn queued(&mut self) -> BTreeSet<PeerId> {
        std::mem::take(&mut self.queued)
    }

    /// What waits to be written to `peer`.
    #[must_use]
    pub fn outbox_of(&self, peer: PeerId) -> Option<&Outbox> {
        self.peers.get(&peer).map(|peer| &peer.outbox)
    }

    /// What `peer` holds of the bus, against its budget.
    #[must_use]
    pub fn usage(&self, peer: PeerId) -> Option<Usage> {
        self.peers.get(&peer).map(|connection| Usage {
            outbox_bytes: connection.outbox.bytes(),
            outbox_fds: connection.outbox.fds(),
            outbox_frames: connection.outbox.frames(),
            match_rules: self.rules.count(peer),
            pending_replies: self.pending.waiting(peer),
            names: self.names.held_by(peer),
        })
    }

    /// The connections the bus ended since it was last asked, each with
    /// why: to be closed, and said in the journal. Whoever drives the
    /// broker asks after each [`Broker::receive`], [`Broker::hang_up`] and
    /// [`Broker::expire`], as the event loop does; a connection ended so is
    /// no longer connected.
    pub fn ended(&mut self) -> Vec<(PeerId, Ending)> {
        std::mem::take(&mut self.ended)
    }

    /// `bytes` and `fds` that came from `peer`, every whole message among
    /// them handled.
    ///
    /// # Errors
    ///
    /// [`Violation`] where they break the protocol: the connection is
    /// ended then, as [`Broker::hang_up`] ends it, and is to be closed.
    /// What they make may end other connections, and this one, for not
    /// reading what they asked for: [`Broker::ended`] names them all.
    pub fn receive(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
        fds: Vec<OwnedFd>,
    ) -> Result<(), Violation> {
        let outcome = self.handle(peer, bytes, fds);
        if let Err(violation) = &outcome {
            self.end(peer, Ending::Violation(violation.clone()));
        }
        self.settle();
        outcome
    }

    /// The bytes and descriptors from `peer` taken, and what they make
    /// handled.
    fn handle(&mut self, peer: PeerId, bytes: &[u8], fds: Vec<OwnedFd>) -> Result<(), Violation> {
        let Some(connection) = self.peers.get_mut(&peer) else {
            return Ok(());
        };
        let principal = connection.principal(peer);
        if !fds.is_empty() {
            connection.count_waiting(self.ledger.waiting(&principal));
        }
        connection.take(bytes, fds)?;
        let handled = self.messages(peer);
        let waiting = self.peers.get(&peer).map_or(0, Peer::waiting_fds);
        self.ledger.settled(&principal, waiting);
        handled
    }

    /// The whole messages that came from `peer` handled, while it is not to
    /// be ended nor held.
    fn messages(&mut self, peer: PeerId) -> Result<(), Violation> {
        // A connection the bus is to end is read no further, nor one held
        // until who it is is settled.
        let longest = self.options.limits.longest_message;
        while !self.is_ending(peer)
            && !self.is_held(peer)
            && let Some((arrived, sender)) = self
                .peers
                .get_mut(&peer)
                .map(|connection| {
                    let arrived = connection.next(longest)?;
                    Ok(arrived.map(|arrived| (arrived, connection.principal(peer))))
                })
                .transpose()?
                .flatten()
        {
            match arrived {
                Arrived::Lines(lines) => self.deliver_lines(peer, lines),
                Arrived::Message(message) => self.dispatch(&sender, *message)?,
            }
        }
        Ok(())
    }

    /// Authentication `lines` to be written to `peer`.
    fn deliver_lines(&mut self, peer: PeerId, lines: Vec<u8>) {
        if !lines.is_empty() {
            self.post(peer, Frame::new(lines, Vec::new()), &Charge::Bus);
        }
    }

    /// Every connection's outbox looked at, at `now`: each that took nothing
    /// of an outbox over its budget for [`Limits::stall`] ended
    /// ([`Ending::Stalled`], [`Broker::ended`]); and every name's start,
    /// what waits for one past [`ACTIVATION_PATIENCE`] refused `TimedOut`
    /// -- counted from the first look after it began. How long until the
    /// next may be: whoever drives the broker looks again by then, as the
    /// event loop does -- `None` where no outbox is over its budget and no
    /// name is being started.
    pub fn expire(&mut self, now: Instant) -> Option<Duration> {
        let limits = self.options.limits;
        let (past, mut next) = self.activations.expire(now);
        for (name, waiting) in past {
            let text = format!(
                "the name {name} was not taken within {} s of its start",
                ACTIVATION_PATIENCE.as_secs()
            );
            for waiting in waiting {
                self.refuse_waiting(waiting, Named::Coined(specified::TIMED_OUT), &text);
            }
        }
        let mut stalled = Vec::new();
        for (peer, connection) in &mut self.peers {
            match connection.outbox.progress(now, &limits) {
                Progress::Fine => {}
                Progress::Behind(left) => next = Some(next.map_or(left, |next| next.min(left))),
                Progress::Stalled => stalled.push(*peer),
            }
        }
        for peer in stalled {
            self.end(peer, Ending::Stalled);
        }
        self.settle();
        next
    }

    /// `peer` hung up: its names released and handed on, its rules
    /// removed, the calls made to it answered with `NoReply`, its unique
    /// name said to be gone -- and every connection that saying ends, for
    /// not reading it, ended in turn ([`Broker::ended`]).
    pub fn hang_up(&mut self, peer: PeerId) {
        self.leave(peer);
        self.settle();
    }

    /// `peer` to be ended for `why` once what the bus handles now is
    /// handled, and sent nothing more until then. Each connection is ended
    /// once: [`Broker::post`] ends only one not yet to be ended, a
    /// connection that breaks the protocol is one its read had not ended,
    /// as a connection to be ended is read no further, and
    /// [`Broker::expire`] looks only at connections not to be ended, every
    /// one before it settled.
    fn end(&mut self, peer: PeerId, why: Ending) {
        self.peers
            .entry(peer)
            .and_modify(|connection| connection.ending = true);
        self.ending.push_back((peer, why));
    }

    /// Whether `peer` is to be ended.
    fn is_ending(&self, peer: PeerId) -> bool {
        self.peers.get(&peer).is_some_and(Peer::is_ending)
    }

    /// Every connection that is to be ended let go of, in turn, and named
    /// for [`Broker::ended`]: those that what each leaving says ends too
    /// among them.
    fn settle(&mut self) {
        while let Some((peer, why)) = self.ending.pop_front() {
            self.leave(peer);
            self.ended.push((peer, why));
        }
    }

    /// `peer` gone -- hung up, or ended by the bus: its names released and
    /// handed on, its rules removed, the calls made to it answered with
    /// `NoReply`, and its unique name said to be gone.
    fn leave(&mut self, peer: PeerId) {
        let Some(connection) = self.peers.remove(&peer) else {
            return;
        };
        self.activations.gone(peer);
        self.ledger.left(&connection.principal(peer));
        if !matches!(connection.state, State::Registered) {
            return;
        }
        self.rules.remove_all(peer);
        for (caller, serial) in self.pending.gone(peer) {
            self.refuse_to(
                caller,
                serial,
                Named::Coined(specified::NO_REPLY),
                "the connection called left the bus without replying",
            );
        }
        for change in self.names.release_all(peer) {
            self.announce(&change);
        }
        self.owner_changed(&connection.unique, &connection.unique, "");
    }

    /// `message` from `sender`, checked and routed: what it makes
    /// receivers hold charged to `sender`'s principal.
    fn dispatch(&mut self, sender: &Principal, message: Message) -> Result<(), Violation> {
        let peer = sender.connection;
        match self.peers.get(&peer).map(|connection| &connection.state) {
            Some(State::Monitor(_)) => return Err(Violation::Monitor),
            Some(State::Welcoming) if !is_hello(&message) => return Err(Violation::NoHello),
            _ => {}
        }
        message.check_body().map_err(Violation::Message)?;
        if matches!(message.kind(), Kind::MethodCall | Kind::Signal)
            && message.reply_serial().is_some()
        {
            return Err(Violation::ReplySerial);
        }
        let message = message
            .with_sender(&peer.unique_name())
            .map_err(Violation::Message)?;
        let charge = Charge::Sender(sender.clone());
        match message.destination().map(ToString::to_string) {
            Some(destination) if destination == BUS.word() => {
                self.watched(&message, &charge);
                if self.sent_to_the_bus(peer, &message) {
                    self.driver(sender, &message);
                }
            }
            // A call without a destination is the bus's to answer, and is
            // judged as a call to it.
            None if message.kind() == Kind::MethodCall => {
                self.watched(&message, &charge);
                if self.sent_to_the_bus(peer, &message) {
                    self.peer_interface(peer, &message);
                }
            }
            None if message.kind() == Kind::Signal => self.broadcast(sender, message),
            // A reply to nobody answers no call.
            None => self.watched(&message, &charge),
            Some(destination) => self.unicast(sender, &destination, message),
        }
        Ok(())
    }

    /// Whether `peer` may send `message`, a method call, to the bus itself
    /// by its policy ([`atomos_bus_policy`]); one it may not is refused
    /// `AccessDenied`.
    fn sent_to_the_bus(&mut self, peer: PeerId, message: &Message) -> bool {
        // A connection's `Hello` is no rule's to judge: before it the
        // connection has no name, and `dbus-daemon` judges nothing it sends
        // until it has one.
        let welcoming = self
            .peers
            .get(&peer)
            .is_some_and(|connection| matches!(connection.state, State::Welcoming));
        if message.kind() != Kind::MethodCall || welcoming {
            return true;
        }
        let Err(refused) = self.judged(Some(peer), None, message) else {
            return true;
        };
        self.refuse(
            peer,
            message,
            specified::ACCESS_DENIED,
            &atomos_error::said(&refused),
        );
        false
    }

    /// Whether `message` may go from `sender` -- `None` for the bus
    /// itself, whose own messages no rule of sending judges -- to
    /// `recipient` -- `None` for the bus itself, which receives what it is
    /// sent ([`Broker::judged_between`]; an owner to be started, which has
    /// no rules of receiving yet, is [`End::started`]).
    fn judged(
        &self,
        sender: Option<PeerId>,
        recipient: Option<PeerId>,
        message: &Message,
    ) -> Result<(), Error> {
        self.judged_between(&self.end_of(sender), &self.end_of(recipient), message)
    }

    /// The connection `peer` -- `None` for the bus itself -- as one end of
    /// a message the policy judges: what it holds, and who it is. Made
    /// once for a broadcast's sender, and once for each recipient.
    fn end_of(&self, peer: Option<PeerId>) -> End<'_> {
        let names = peer.map_or_else(|| vec![BUS.word()], |peer| self.names.held(peer).collect());
        let who = peer
            .and_then(|peer| self.peers.get(&peer))
            .map(|connection| {
                (
                    connection.unique.as_str(),
                    PolicyPrincipal {
                        uid: connection.credentials.uid,
                        groups: &connection.credentials.gids,
                    },
                )
            });
        End { peer, names, who }
    }

    /// Whether `message` may go from `sender` to `recipient`: the sender's
    /// rules of sending, then the recipient's of receiving
    /// ([`atomos_bus_policy`]); the refusal's text where either denies it,
    /// naming the connection, its principal, the message and the rule.
    fn judged_between(
        &self,
        sender: &End<'_>,
        recipient: &End<'_>,
        message: &Message,
    ) -> Result<(), Error> {
        let policy = &self.options.policy;
        if let Some(peer) = sender.peer {
            let (unique, principal) = sender.judged_as(peer)?;
            let decision = policy.send(principal, message, &recipient.names);
            if !decision.allows() {
                return Err(Error::denied(
                    unique,
                    principal,
                    "send",
                    message,
                    &format!("to {}", recipient.party()),
                    decision,
                ));
            }
        }
        if let Some(peer) = recipient.peer {
            let (unique, principal) = recipient.judged_as(peer)?;
            let decision = policy.receive(principal, message, &sender.names);
            if !decision.allows() {
                return Err(Error::denied(
                    unique,
                    principal,
                    "receive",
                    message,
                    &format!("from {}", sender.party()),
                    decision,
                ));
            }
        }
        Ok(())
    }

    /// A message to the connection `destination` names, from `sender`'s
    /// connection: a call or a signal charged to `sender`, a reply to the
    /// caller it answers ([`outbox`]); one to an activatable name nobody
    /// owns waits for its start, counted to `sender` too.
    fn unicast(&mut self, principal: &Principal, destination: &str, mut message: Message) {
        let peer = principal.connection;
        let charge = Charge::Sender(principal.clone());
        let sender = &charge;
        // Written before it is routed, so that a message too long to be
        // written leaves no reply waiting; its descriptors taken once it
        // goes, as routing reads how many it carries.
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        let Some(bytes) = message
            .encode(serial)
            .ok()
            .filter(|bytes| bytes.len() <= self.options.limits.longest_message)
        else {
            self.refuse(peer, &message, TOO_LONG.0, TOO_LONG.1);
            return;
        };
        let cost = Cost::of(bytes.len(), message.fds().len());
        if self.starts(destination, &message) {
            // The policy is asked before the name is asked to be started,
            // so that a sender it denies starts nothing: the activatable
            // name stands for its owner to be, which will hold that name
            // and no other. So `dbus-daemon` asks it: `bus_dispatch`
            // (bus/dispatch.c) hands a message to a name nobody owns to
            // `bus_activation_activate_service` (bus/activation.c), which
            // calls `bus_context_check_security_policy` (bus/bus.c) with no
            // recipient before it starts anything, and
            // `bus_client_policy_check_can_send` (bus/policy.c) meets a
            // `send_destination` with the message's destination where
            // there is no recipient yet. Rules of receiving wait for the
            // owner: the message is judged whole once it is handed to it
            // (`Broker::activated`, then `Broker::route`). `dbus-broker`
            // asks nothing before: `driver_forward_unicast`
            // (src/bus/driver.c) queues the message by
            // `activation_queue_message` (src/bus/activation.c), which asks
            // the start at once, and judges it by the sender's policy only
            // when the name is owned (`peer_queue_unicast` in
            // `driver_name_activated`) -- a denied sender would start the
            // unit.
            let judged = self.judged_between(
                &self.end_of(Some(peer)),
                &End::started(destination),
                &message,
            );
            if let Err(refused) = judged {
                self.watched(&message, sender);
                self.refuse(
                    peer,
                    &message,
                    specified::ACCESS_DENIED,
                    &atomos_error::said(&refused),
                );
                return;
            }
            self.await_activation(principal, destination, message, cost);
            return;
        }
        match self.route(principal, destination, &message, cost) {
            Ok(callee) => {
                let frame = self.carried(principal.user, bytes, message.take_fds());
                // A call or a signal with a `REPLY_SERIAL` ended its sender
                // before: one with it is a reply. A monitor is shown what
                // is delivered: a reply with no room, the bus's error in
                // its place.
                let reply = message.reply_serial();
                let charge = match reply {
                    Some(_) => Charge::Asked,
                    None => sender.clone(),
                };
                // What a reply lacks is asked before it is posted, which
                // changes it: its refusal says which room it had none in.
                let lacking =
                    reply.and_then(|_| self.lacks(callee, frame.cost(), &charge, frame.sender()));
                let delivered = self.deliver(callee, frame.clone(), &charge);
                if delivered {
                    self.watch(&message, &frame, sender);
                }
                if !delivered && let Some(serial) = reply {
                    let (name, text) = match lacking {
                        Some(Lack::Descriptors) => NO_ROOM_FOR_DESCRIPTORS,
                        _ => NO_ROOM,
                    };
                    self.refuse_to(callee, serial, Named::Coined(name), text);
                }
            }
            Err((name, text)) => {
                self.watched(&message, sender);
                self.refuse(peer, &message, name, &text);
            }
        }
    }

    /// The connection `message` from `principal`'s connection to
    /// `destination`, costing `cost`, goes to, or the error that refuses
    /// it: a destination nobody holds, descriptors to one that takes none,
    /// a call or a signal beyond the sender's share of the callee's outbox
    /// or of what the callee's user holds of the users' share by its user's
    /// doing ([`Broker::lacks`]), or what the waiting replies refuse.
    fn route(
        &mut self,
        principal: &Principal,
        destination: &str,
        message: &Message,
        cost: Cost,
    ) -> Result<PeerId, (ReverseDomainName, String)> {
        let refused = |(name, text): (ReverseDomainName, &str)| (name, text.to_owned());
        let peer = principal.connection;
        let callee = if destination.starts_with(':') {
            PeerId::of(destination)
                .filter(|id| self.peers.get(id).is_some_and(Peer::is_registered))
                .ok_or_else(|| refused((NAME_HAS_NO_OWNER, "the destination is not connected")))?
        } else {
            self.names.owner(destination).ok_or_else(|| {
                refused(if message.flags().contains(Flags::NO_AUTO_START) {
                    (
                        NAME_HAS_NO_OWNER,
                        "the name has no owner, and the message asks that none be started",
                    )
                } else {
                    (
                        specified::SERVICE_UNKNOWN,
                        "the name has no owner and is not activatable",
                    )
                })
            })?
        };
        // A call or a signal is judged by the policy before it costs
        // anything; a reply goes where its call waits for it, which the
        // bus judges itself (`Broker::expected`).
        if matches!(message.kind(), Kind::MethodCall | Kind::Signal) {
            self.judged(Some(peer), Some(callee), message)
                .map_err(|refused| (specified::ACCESS_DENIED, atomos_error::said(&refused)))?;
        }
        if message.unix_fds() > 0
            && !self
                .peers
                .get(&callee)
                .is_some_and(|callee| callee.unix_fds)
        {
            return Err(refused((
                specified::NOT_SUPPORTED,
                "the destination does not take descriptors",
            )));
        }
        // A call or a signal beyond the sender's share of the callee's
        // outbox is the sender's to be told of; a reply is the caller's
        // (`Broker::unicast`).
        if matches!(message.kind(), Kind::MethodCall | Kind::Signal) {
            match self.lacks(
                callee,
                cost,
                &Charge::Sender(principal.clone()),
                Some(principal.user),
            ) {
                Some(Lack::Outbox) => return Err(refused(FULL)),
                Some(Lack::Descriptors) => return Err(refused(DESCRIPTORS)),
                None => {}
            }
        }
        self.expected(peer, callee, message)
            .map_or(Ok(callee), |refusal| Err(refused(refusal)))
    }

    /// What of `message` from `peer` to `callee` the waiting replies
    /// refuse: a call of a serial that waits already, or a reply no call
    /// waits for -- forged, late or twice -- which is dropped.
    fn expected(
        &mut self,
        peer: PeerId,
        callee: PeerId,
        message: &Message,
    ) -> Option<(ReverseDomainName, &'static str)> {
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        if message.kind() == Kind::MethodCall
            && expects_reply(message)
            && self.pending.waiting(peer) >= self.options.limits.pending_replies
        {
            return Some(REPLIES);
        }
        let fine = match message.kind() {
            Kind::MethodCall => !expects_reply(message) || self.pending.wait(peer, serial, callee),
            Kind::Signal => true,
            Kind::MethodReturn | Kind::Error => message
                .reply_serial()
                .is_some_and(|serial| self.pending.answer(callee, serial, peer)),
        };
        (!fine).then_some(WAITING)
    }

    /// A signal from `peer` to every connection with a rule that matches
    /// it, that the policy lets it go to ([`Broker::judged`]: the sender's
    /// rules and each recipient's, so that a match rule never widens what
    /// a connection receives), and with room for it in `peer`'s share of
    /// its outbox: there being nobody to tell, a recipient beyond it is not
    /// sent it -- nor a recipient the policy keeps it from, as
    /// `dbus-daemon` passes it over unsaid: a broadcast's every denied
    /// recipient said would flood the journal.
    fn broadcast(&mut self, principal: &Principal, mut message: Message) {
        let peer = principal.connection;
        let charge = &Charge::Sender(principal.clone());
        let sender = peer.unique_name();
        let mut senders: Vec<&str> = vec![&sender];
        senders.extend(self.names.owned_by(peer));
        let mut recipients = self.rules.recipients(&message, &senders);
        let from = self.end_of(Some(peer));
        recipients.retain(|recipient| {
            self.judged_between(&from, &self.end_of(Some(*recipient)), &message)
                .is_ok()
        });
        // A signal too long to be written with its sender goes to nobody:
        // nobody waits for it.
        let Some(frame) = self.forwarded(principal.user, &mut message) else {
            return;
        };
        self.watch(&message, &frame, charge);
        for recipient in recipients {
            self.deliver(recipient, frame.clone(), charge);
        }
    }

    /// `message` written once, for every connection it goes to: its bytes
    /// and its descriptors. A message the bus checked, or made, writes, but
    /// for one its sender's name makes longer than a message may be.
    fn frame(message: &mut Message, serial: NonZeroU32) -> Option<Frame> {
        let bytes = message.encode(serial).ok()?;
        Some(Frame::new(
            bytes,
            message.take_fds().into_iter().map(Rc::new).collect(),
        ))
    }

    /// A message from a connection of `sender` written once: with the
    /// serial it came with -- none where its sender's name, written in,
    /// makes it longer than the bus takes ([`Limits::longest_message`]).
    /// The bus's own messages are its own to keep short.
    fn forwarded(&self, sender: u32, message: &mut Message) -> Option<Frame> {
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        let bytes = message
            .encode(serial)
            .ok()
            .filter(|bytes| bytes.len() <= self.options.limits.longest_message)?;
        Some(self.carried(sender, bytes, message.take_fds()))
    }

    /// `bytes` and the descriptors `fds` that came from a connection of
    /// `sender`, made a frame: its descriptors counted once in what the bus
    /// holds while any outbox holds the frame, and charged to each
    /// receiver as it is queued ([`Broker::post`]).
    fn carried(&self, sender: u32, bytes: Vec<u8>, fds: Vec<OwnedFd>) -> Frame {
        let frame = Frame::new(bytes, fds.into_iter().map(Rc::new).collect());
        match frame.fd_count() {
            0 => frame,
            count => frame.carried(Held::new(count, self.ledger.counted()), sender),
        }
    }

    /// What `peer`'s outbox lacks for a frame costing `cost`, charged to
    /// `charge`, whose descriptors are `sender`'s doing -- the receiver's
    /// own where the bus made it: room within the outbox's budget
    /// ([`Outbox::takes`]), or, for its descriptors, within the part of
    /// what the users share that `peer`'s user may hold by `sender`'s
    /// doing ([`ledger`]); nothing where it takes it, or where `peer` is
    /// gone.
    fn lacks(
        &self,
        peer: PeerId,
        cost: Cost,
        charge: &Charge,
        sender: Option<u32>,
    ) -> Option<Lack> {
        let receiver = self.peers.get(&peer)?;
        let principal = receiver.principal(peer);
        if !receiver.outbox.takes(cost, charge, &self.options.limits) {
            Some(Lack::Outbox)
        } else if cost.fds() > 0
            && !self
                .ledger
                .admits(&principal, sender.unwrap_or(principal.user), cost.fds())
        {
            Some(Lack::Descriptors)
        } else {
            None
        }
    }

    /// Whether `count` descriptors the bus keeps may be lent to `peer` in
    /// its answer to `peer`'s call: within what `peer`'s user may hold by
    /// its own doing ([`ledger`]). `false` for a connection that is gone.
    fn lends(&self, peer: PeerId, count: usize) -> bool {
        count == 0
            || self.peers.get(&peer).is_some_and(|caller| {
                let principal = caller.principal(peer);
                self.ledger.admits(&principal, principal.user, count)
            })
    }

    /// The descriptors of `frame`, queued for `peer`, whose doing they are
    /// `sender`'s -- the receiver's own where the bus made it --, charged
    /// to `peer`'s user ([`ledger`]): the frame as its outbox is to hold
    /// it.
    fn charged(&mut self, peer: PeerId, frame: Frame) -> Frame {
        match (frame.fd_count(), self.peers.get(&peer)) {
            (0, _) | (_, None) => frame,
            (count, Some(receiver)) => {
                let principal = receiver.principal(peer);
                let actor = frame.sender().unwrap_or(principal.user);
                let counts = self.ledger.charge(&principal, actor);
                frame.charged(Held::new(count, counts))
            }
        }
    }

    /// `frame` queued for `peer`, charged to `charge`, where it is
    /// registered and takes the frame's descriptors: whether it is.
    fn deliver(&mut self, peer: PeerId, frame: Frame, charge: &Charge) -> bool {
        self.peers.get(&peer).is_some_and(|recipient| {
            recipient.is_registered() && (frame.fd_count() == 0 || recipient.unix_fds)
        }) && self.post(peer, frame, charge)
    }

    /// `frame` queued for `peer`, charged to `charge`, where its outbox
    /// has room for it, and its part of what the users share for
    /// its descriptors ([`Broker::lacks`]): whether it is. A frame of a
    /// sender's or a reply that has none is the poster's to deal with; the
    /// bus's own message that has no room in the outbox ends `peer` --
    /// what it asked for, unread, as `dbus-broker` ends it, rather than
    /// left with a wrong picture of the bus. The bus's own frames that
    /// carry descriptors are its answers to `peer`'s own calls, which the
    /// bus asks of the ledger before it answers ([`Broker::lends`]), and
    /// monitors' copies. One to be ended takes nothing more.
    fn post(&mut self, peer: PeerId, frame: Frame, charge: &Charge) -> bool {
        if self.peers.get(&peer).is_none_or(Peer::is_ending) {
            return false;
        }
        match self.lacks(peer, frame.cost(), charge, frame.sender()) {
            None => {
                let frame = self.charged(peer, frame);
                let queued = self
                    .peers
                    .get_mut(&peer)
                    .map(|connection| connection.outbox.push(frame, charge))
                    .is_some();
                self.queued.extend(queued.then_some(peer));
                queued
            }
            Some(Lack::Outbox) if *charge == Charge::Bus => {
                self.end(peer, Ending::Unread);
                false
            }
            Some(_) => false,
        }
    }

    /// The bus's own refusal of `peer`'s `message`, the error `name` saying
    /// `text`: answered ([`Broker::answer_refused`]), and recorded where the
    /// bus denied it. A signal to one connection that the policy denies is
    /// answered too, as `dbus-daemon` answers it (measured on 1.16.6 by the
    /// differential tests).
    fn refuse(&mut self, peer: PeerId, message: &Message, name: ReverseDomainName, text: &str) {
        let denied = name == specified::ACCESS_DENIED;
        if denied {
            self.refusals.push((peer, text.to_owned()));
        }
        if denied && message.kind() == Kind::Signal {
            let serial = message.serial().unwrap_or(NonZeroU32::MIN);
            self.refuse_to(peer, serial, Named::Coined(name), text);
        } else {
            self.answer_refused(peer, message, Named::Coined(name), text);
        }
    }

    /// The error `name` saying `text`, from the bus, to `peer` for its
    /// method call `message` -- where it is one that waits for a reply.
    fn answer_refused(&mut self, peer: PeerId, message: &Message, name: Named<'_>, text: &str) {
        if message.kind() == Kind::MethodCall && expects_reply(message) {
            let serial = message.serial().unwrap_or(NonZeroU32::MIN);
            self.refuse_to(peer, serial, name, text);
        }
    }

    /// The error `name` saying `text`, from the bus, to `peer` for its call
    /// `serial`.
    fn refuse_to(&mut self, peer: PeerId, serial: NonZeroU32, name: Named<'_>, text: &str) {
        let destination = peer.unique_name();
        self.send(
            peer,
            match name {
                Named::Coined(name) => Message::error_to(&destination, serial, name, text),
                Named::Relayed(name) => {
                    Message::relaying_error_to(&destination, serial, name, text)
                }
            },
        );
    }

    /// `message` made by the bus, from the bus to `peer`: its sender and
    /// its serial the bus's. What the bus makes is made of names it holds
    /// to their grammars, so that it is always made.
    fn send(
        &mut self,
        peer: PeerId,
        message: Result<Message, atomos_dbus::message::Error>,
    ) -> Option<()> {
        self.send_sharing(peer, message, Vec::new())
    }

    /// A signal of the bus's, `member` with `body`, to `peer` alone, or to
    /// every connection with a rule for it where `peer` is `None`.
    fn signal(&mut self, peer: Option<PeerId>, member: &str, body: Vec<Value>) -> Option<()> {
        let made = Message::signal(BUS_PATH, BUS, member)
            .and_then(|signal| match peer {
                Some(peer) => signal.with_destination(&peer.unique_name()),
                None => Ok(signal),
            })
            .and_then(|signal| signal.with_body(body));
        if let Some(peer) = peer {
            // Held to the recipient's rules of receiving as every signal
            // is, and dropped where they deny it, as `dbus-daemon` drops
            // its own.
            let signal = made.ok()?;
            if self.judged(None, Some(peer), &signal).is_err() {
                return Some(());
            }
            return self.send(peer, Ok(signal));
        }
        let bus = BUS.word();
        let mut signal = made.and_then(|signal| signal.with_sender(bus)).ok()?;
        let mut recipients = self.rules.recipients(&signal, &[bus]);
        let from = self.end_of(None);
        recipients.retain(|recipient| {
            self.judged_between(&from, &self.end_of(Some(*recipient)), &signal)
                .is_ok()
        });
        let serial = self.next_serial();
        let frame = Self::frame(&mut signal, serial)?;
        self.watch(&signal, &frame, &Charge::Bus);
        for recipient in recipients {
            self.deliver(recipient, frame.clone(), &Charge::Bus);
        }
        Some(())
    }

    /// Whether `message` to `destination` is to wait for `destination`'s
    /// start: a call or a signal to a well-known name the bus may start,
    /// which nobody owns, that does not ask that none be started
    /// (`NO_AUTO_START`).
    ///
    /// A return or an error starts nothing: no call waits for a reply to a
    /// name nobody owns, and the bus drops every reply no call waits for
    /// (decision 0228, "The policy": the reply rules). `dbus-daemon` asks
    /// its send rules before such a start as for any message, a reply
    /// judged as one not requested (`bus_context_check_security_policy`
    /// in bus/bus.c leaves `requested_reply` false without a recipient,
    /// and `bus_client_policy_check_can_send` in bus/policy.c then skips
    /// every `send_requested_reply` allow, so `system.conf`'s defaults deny
    /// it before anything starts); `dbus-broker` hands a return or an
    /// error to `peer_queue_reply` alone (`driver_dispatch_internal` in
    /// src/bus/driver.c), never to an activation. Routed as a reply to a
    /// name nobody owns, it is dropped unanswered (`Broker::route`).
    fn starts(&self, destination: &str, message: &Message) -> bool {
        matches!(message.kind(), Kind::MethodCall | Kind::Signal)
            && !destination.starts_with(':')
            && self.options.activatable.contains(destination)
            && self.names.owner(destination).is_none()
            && !message.flags().contains(Flags::NO_AUTO_START)
    }

    /// `message` from `sender`'s connection to the activatable `name`,
    /// costing `cost`, put in `name`'s queue -- the name asked to be
    /// started where its queue begins --, or refused `LimitsExceeded`
    /// where its bounds do not take it, or its descriptors do not fit in
    /// what its sender's user may hold of what the users share by its own
    /// doing. It counts to `sender` while it waits: its share of the queue,
    /// of its budget, and its descriptors, once in what the bus holds and
    /// charged to its sender's user ([`activation`], [`ledger`]).
    fn await_activation(&mut self, sender: &Principal, name: &str, message: Message, cost: Cost) {
        let peer = sender.connection;
        let count = message.fds().len();
        if count > 0 && !self.ledger.admits(sender, sender.user, count) {
            self.watched(&message, &Charge::Sender(sender.clone()));
            self.refuse(peer, &message, DESCRIPTORS_WAITING.0, DESCRIPTORS_WAITING.1);
            return;
        }
        let held = (count > 0).then(|| {
            let mut counts = self.ledger.charge(sender, sender.user);
            counts.extend(self.ledger.counted());
            Held::new(count, counts)
        });
        let waiting = Waiting::Message {
            sender: sender.clone(),
            message,
            cost,
            held,
        };
        let limits = self.options.limits;
        if let Err(refused) = self.activations.wait(name, waiting, &limits)
            && let (full, Waiting::Message { message, .. }) = *refused
        {
            self.watched(&message, &Charge::Sender(sender.clone()));
            self.refuse(peer, &message, specified::LIMITS_EXCEEDED, &full.text(name));
        }
    }

    /// `name` owned: what waited for its start handed on -- each message
    /// to its owner, in the order it came, held to every rule a message
    /// is held to as it goes, and each `StartServiceByName` answered
    /// `DBUS_START_REPLY_SUCCESS`.
    fn activated(&mut self, name: &str) {
        for waiting in self.activations.owned(name) {
            match waiting {
                Waiting::Message {
                    sender,
                    message,
                    held,
                    ..
                } => {
                    self.unicast(&sender, name, message);
                    // Let go only once the frame it became holds its
                    // descriptors: never uncounted between.
                    drop(held);
                }
                Waiting::Request { sender, reply, .. } => {
                    if let Some(reply) = reply {
                        let started = vec![Value::Uint32(activation::STARTED)];
                        self.send(sender.connection, reply.with_body(started));
                    }
                }
            }
        }
    }

    /// `waiting`, for a name whose start failed, refused as the error
    /// `name` saying `text`, where its sender waits for an answer.
    fn refuse_waiting(&mut self, waiting: Waiting, name: Named<'_>, text: &str) {
        match waiting {
            // Answered, never recorded as the bus's own refusal: a start
            // refused `AccessDenied` refused the launcher, not the caller.
            Waiting::Message {
                sender, message, ..
            } => {
                let peer = sender.connection;
                self.watched(&message, &Charge::Sender(sender));
                self.answer_refused(peer, &message, name, text);
            }
            Waiting::Request {
                sender,
                serial,
                reply,
            } => {
                if reply.is_some() {
                    self.refuse_to(sender.connection, serial, name, text);
                }
            }
        }
    }

    /// A change of a name's owner said: `NameLost` to the owner it had,
    /// `NameOwnerChanged` to all who asked, `NameAcquired` to the new one
    /// -- in that order, as `dbus-broker` says them --, and what waited for
    /// the name's start handed to its new owner, as `dbus-broker` hands it
    /// before the owner's `RequestName` is answered.
    fn announce(&mut self, change: &Change) {
        let unique = |peer: Option<PeerId>| peer.map_or_else(String::new, PeerId::unique_name);
        if let Some(old) = change.old {
            self.signal(Some(old), "NameLost", vec![change.name.as_str().into()]);
        }
        self.owner_changed(&change.name, &unique(change.old), &unique(change.new));
        if let Some(new) = change.new {
            self.signal(Some(new), "NameAcquired", vec![change.name.as_str().into()]);
            if self.activations.is_starting(&change.name) {
                self.activated(&change.name);
            }
        }
    }

    /// `NameOwnerChanged` of `name`, from `old` to `new`.
    fn owner_changed(&mut self, name: &str, old: &str, new: &str) {
        self.signal(
            None,
            "NameOwnerChanged",
            vec![name.into(), old.into(), new.into()],
        );
    }

    /// The bus's next serial: never nought, and round again after the
    /// last.
    fn next_serial(&mut self) -> NonZeroU32 {
        self.serial = self.serial.checked_add(1).unwrap_or(1);
        NonZeroU32::new(self.serial).unwrap_or(NonZeroU32::MIN)
    }

    /// `message` from `sender`, which goes to no connection -- the bus
    /// answers it, or refuses it -- shown to every monitor whose rules
    /// match it, where it carries no descriptor: those go with the message,
    /// to nobody.
    fn watched(&mut self, message: &Message, sender: &Charge) {
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        if message.unix_fds() == 0
            && self.peers.values().any(Peer::is_monitor)
            && let Ok(bytes) = message.encode(serial)
        {
            self.watch(message, &Frame::new(bytes, Vec::new()), sender);
        }
    }

    /// `frame`, the bytes of `message`, shown to every monitor whose rules
    /// match it and that takes its descriptors -- a rule's `sender` held,
    /// as a broadcast's is, to every name the sender owns --, charged to
    /// `charge`, its sender's: a connection's copy, beyond its share, is
    /// not shown; the bus's own is, or ends a monitor that does not read
    /// it -- but for one whose descriptors are beyond the monitor's user's
    /// part of what the users share, which is not shown.
    fn watch(&mut self, message: &Message, frame: &Frame, charge: &Charge) {
        let sender = message.sender().map_or("", |name| &**name);
        let from = PeerId::of(sender);
        let owned: Vec<&str> =
            from.map_or_else(Vec::new, |peer| self.names.owned_by(peer).collect());
        let is_sender = |name: &BusName| **name == *sender || owned.contains(&&**name);
        let watching: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, monitor)| {
                if let State::Monitor(rules) = &monitor.state {
                    (rules.is_empty()
                        || rules
                            .iter()
                            .any(|rule| rule.matches_from(message, is_sender)))
                        && (frame.fd_count() == 0 || monitor.unix_fds)
                } else {
                    false
                }
            })
            .map(|(id, _)| *id)
            .collect();
        for monitor in watching {
            self.post(monitor, frame.clone(), charge);
        }
    }
}

/// Why a start of a name failed, as its launcher says it: an error's name
/// the launcher coins, fixed as the program is compiled, or one systemd
/// answered the start with, relayed as it was read off the wire (decision
/// 0319). The types say which is which: no coined name is an
/// [`ErrorName`] outside `atomos-dbus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failed {
    /// The launcher's own: the start could not be asked or ended other
    /// than done, or the name is not the launcher's to start.
    Coined(ReverseDomainName),
    /// systemd's, as it came.
    Relayed(ErrorName),
}

impl Failed {
    /// The error's name, as the wire carries it.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::Coined(name) => name.word(),
            Self::Relayed(name) => name,
        }
    }
}

/// An error's name the bus answers a call with: one it coins, fixed as the
/// program is compiled, or one it relays as it was read off the wire --
/// systemd's, which the launcher met starting a name (decision 0319).
#[derive(Debug, Clone, Copy)]
enum Named<'name> {
    /// The bus's own.
    Coined(ReverseDomainName),
    /// Another program's, as it came.
    Relayed(&'name ErrorName),
}

/// One end of a message the policy judges ([`Broker::end_of`]).
struct End<'a> {
    /// The connection; `None` for the bus itself, and for the owner an
    /// activatable name's start is to bring ([`End::started`]).
    peer: Option<PeerId>,
    /// The names it owns or waits for: `org.freedesktop.DBus` for the bus,
    /// the name to be started for its owner to be.
    names: Vec<&'a str>,
    /// Its unique name and its principal; `None` for the bus, for the
    /// owner to be, and for a connection the bus does not hold.
    who: Option<(&'a str, PolicyPrincipal<'a>)>,
}

impl<'a> End<'a> {
    /// The owner the start of the activatable `name` is to bring, as the
    /// recipient of a message that waits for it: it will hold `name` and
    /// no other, and has no rules of receiving yet (`dbus-daemon`'s
    /// recipient `NULL` with an activation entry,
    /// `bus_context_check_security_policy` in bus/bus.c).
    fn started(name: &'a str) -> Self {
        Self {
            peer: None,
            names: vec![name],
            who: None,
        }
    }

    /// Its unique name and its principal, `peer`'s: a connection the bus
    /// does not hold is judged by no rule, and so refused, never let
    /// through.
    fn judged_as(&self, peer: PeerId) -> Result<(&'a str, PolicyPrincipal<'a>), Error> {
        self.who.ok_or_else(|| Error::Unknown(peer.unique_name()))
    }

    /// How a refusal names it: its unique name and the names it holds; the
    /// bus by its name, and an owner to be by the name it is to own.
    fn party(&self) -> String {
        match self.peer {
            Some(peer) if !self.names.is_empty() => {
                format!("{} ({})", peer.unique_name(), self.names.join(", "))
            }
            Some(peer) => peer.unique_name(),
            None if self.names == [BUS.word()] => BUS.word().to_owned(),
            None => format!("{}, to be started", self.names.join(", ")),
        }
    }
}

/// Why the bus's policy refuses a message ([`atomos_bus_policy`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum Error {
    /// A connection's principal may not send it, or may not receive it:
    /// the connection, its principal, the act, the message, and the rule
    /// that denied it or that none allowed it, said whole.
    #[error("{0}")]
    Denied(String),
    /// A connection the bus does not hold, which no rule can judge.
    #[error("the connection {0} is none the bus holds")]
    Unknown(String),
}

impl Error {
    /// The refusal of `message` that `decision` denies the connection
    /// `unique` of `principal`, which would `act` it to or from `party`.
    fn denied(
        unique: &str,
        principal: PolicyPrincipal<'_>,
        act: &str,
        message: &Message,
        party: &str,
        decision: Decision<'_>,
    ) -> Self {
        // A call and a signal, the two judged, each have a member.
        let interface = message
            .interface()
            .map_or_else(String::new, |interface| format!("{interface}."));
        let member = message
            .member()
            .map_or_else(String::new, ToString::to_string);
        let what = format!("{} {interface}{member}", message.kind().word());
        let by = if decision.rule.is_some() {
            format!("by {decision}")
        } else {
            "as no rule allows it".to_owned()
        };
        Self::Denied(format!(
            "the connection {unique} of {principal} may not {act} the {what} {party}: the bus's \
             policy denies it, {by}"
        ))
    }
}

/// What a receiver lacks for a frame ([`Broker::lacks`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lack {
    /// Room in its outbox, within the sender's share of it.
    Outbox,
    /// Room for the frame's descriptors in what its user may hold by the
    /// sender's user's doing.
    Descriptors,
}

/// What a call of a serial that waits for its reply already is answered
/// with. A reply no call waits for is dropped: a reply is answered by
/// nothing.
const WAITING: (ReverseDomainName, &str) = (
    specified::ACCESS_DENIED,
    "a call of that serial waits for its reply already",
);

/// What a call is refused with beyond its sender's share of its callee's
/// outbox: the error `dbus-broker` refuses a unicast over its sender's
/// quota with ("Sending user's quota exceeded"). A signal so refused goes
/// to nobody, there being nobody to tell.
const FULL: (ReverseDomainName, &str) = (
    specified::LIMITS_EXCEEDED,
    "the sender's share of the destination's outbox is full: the destination has not read \
     what the sender sent it",
);

/// What a call is refused with where its descriptors are beyond what its
/// callee's user may hold by its sender's user's doing ([`ledger`]): the
/// callee's connections have not read what was sent them. A signal so
/// refused goes to nobody.
const DESCRIPTORS: (ReverseDomainName, &str) = (
    specified::LIMITS_EXCEEDED,
    "the sender's share of the descriptors the destination's user may hold is full: the \
     destination's connections have not read what was sent them",
);

/// What a call is answered with by the bus where its reply's descriptors
/// are beyond what the caller's user may hold by the replier's user's
/// doing ([`ledger`]).
const NO_ROOM_FOR_DESCRIPTORS: (ReverseDomainName, &str) = (
    specified::LIMITS_EXCEEDED,
    "the reply's descriptors have no room in what the caller's user may hold: the caller's \
     connections have not read what was sent them",
);

/// What a call is answered with by the bus where its reply has no room in
/// the caller's outbox: the caller holds a budget of replies unread.
const NO_ROOM: (ReverseDomainName, &str) = (
    specified::LIMITS_EXCEEDED,
    "the reply has no room in the caller's outbox: the caller has not read as many replies as \
     it may hold",
);

/// What a call is refused with where descriptors it would have the bus
/// hold for its sender -- its own, waiting for its callee's start, or a
/// process's pidfd its answer would lend -- are beyond what its sender's
/// user may hold by its own doing ([`ledger`]).
pub(super) const DESCRIPTORS_WAITING: (ReverseDomainName, &str) = (
    specified::LIMITS_EXCEEDED,
    "the sender's user holds its share of the descriptors the bus's users share: its \
     connections' messages wait to be read or written",
);

/// What a call is refused with by a caller that waits for as many replies
/// as its budget lets it.
const REPLIES: (ReverseDomainName, &str) = (
    specified::LIMITS_EXCEEDED,
    "the connection waits for as many replies as it may",
);

/// What a message is refused with that its sender's name, which the bus
/// writes into it, makes longer than a message may be.
const TOO_LONG: (ReverseDomainName, &str) = (
    specified::LIMITS_EXCEEDED,
    "the message is too long to be written with its sender's name",
);

/// Whether `message` is the `Hello` every connection begins with.
fn is_hello(message: &Message) -> bool {
    message.kind() == Kind::MethodCall
        && message
            .destination()
            .is_some_and(|name| **name == *BUS.word())
        && message.member().is_some_and(|member| **member == *"Hello")
        && message
            .interface()
            .is_none_or(|interface| **interface == *BUS.word())
}

/// Whether `message` waits for a reply.
fn expects_reply(message: &Message) -> bool {
    !message.flags().contains(Flags::NO_REPLY_EXPECTED)
}

#[cfg(test)]
mod tests;
