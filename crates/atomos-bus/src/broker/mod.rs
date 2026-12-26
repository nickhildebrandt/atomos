// SPDX-License-Identifier: Apache-2.0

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

mod budget;
mod driver;
mod outbox;
mod peer;
mod policy;
mod scope;

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_dbus::authentication::Server;
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::names::BusName;
use atomos_dbus::value::Value;

use crate::identity::{Identity, Unidentified};
use crate::matches::Rules;
use crate::names::{Change, Registry};
use crate::replies::Pending;
use outbox::{Charge, Cost, Frame, Progress};
use peer::{Arrived, Peer, State};

pub use budget::{LONGEST_MATCH_RULE, Limits, Usage};
pub use outbox::{Chunk, FRAME_COST, Outbox};
pub use peer::{Ending, Violation};
pub use policy::{Ownership, Unlisted};
pub use scope::{Instance, Monitoring, Options, Scope};

/// The bus's own name, and the sender of what it says.
pub const BUS_NAME: &str = "org.freedesktop.DBus";

/// The bus's own object.
pub const BUS_PATH: &str = "/org/freedesktop/DBus";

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
    /// Its groups (`SO_PEERGROUPS`).
    pub gids: Vec<u32>,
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
}

impl Broker {
    /// A bus of no connection.
    #[must_use]
    pub fn new(options: Options) -> Self {
        Self {
            options,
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
        }
    }

    /// A connection of `credentials` accepted: its number. Who it is
    /// beyond its credentials is not yet settled: it authenticates, and its
    /// first message, `Hello`, waits until its [`Identity`] is handed in
    /// ([`Broker::identify`]) -- so that no connection is told its name, or
    /// sends anything, before the bus knows whom it serves.
    pub fn connect(&mut self, credentials: Credentials) -> PeerId {
        let id = PeerId(self.next);
        self.next += 1;
        let server = Server::new(self.options.guid, credentials.uid, true);
        self.peers
            .insert(id, Peer::new(id.unique_name(), credentials, server));
        id
    }

    /// Who `peer` is, `verdict`, settled: its `Hello`, and what followed
    /// it, handled now -- or, where it has no identity, `peer` refused
    /// alone ([`Ending::Unidentified`], [`Broker::ended`]). A verdict on a
    /// connection that is gone, or settled already, is passed over.
    pub fn identify(&mut self, peer: PeerId, verdict: Result<Identity, Unidentified>) {
        let Some(connection) = self
            .peers
            .get_mut(&peer)
            .filter(|connection| connection.identity.is_none())
        else {
            return;
        };
        match verdict {
            Ok(identity) => {
                connection.identity = Some(identity);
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
            .filter(|connection| connection.identity.is_none())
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

    /// The bus's policy -- who may monitor it, who may own which name, and
    /// each connection's budget -- as `options`, compiled again, say; its
    /// GUID, the machine's ID and its own user and process stay what they
    /// are. Every `ReloadConfig` waiting for it is answered: what a call
    /// meets from now on is the new policy. A name owned, a monitor or a
    /// rule is kept, as `dbus-daemon` keeps them over a reload.
    pub fn configure(&mut self, options: Options) {
        self.options.monitoring = options.monitoring;
        self.options.ownership = options.ownership;
        self.options.limits = options.limits;
        for (peer, reply) in std::mem::take(&mut self.reloads) {
            if let Some(reply) = reply {
                self.send(peer, Ok(reply));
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
        connection.take(bytes, fds)?;
        // A connection the bus is to end is read no further, nor one held
        // until who it is is settled.
        while !self.is_ending(peer)
            && !self.is_held(peer)
            && let Some(arrived) = self
                .peers
                .get_mut(&peer)
                .map(Peer::next)
                .transpose()?
                .flatten()
        {
            match arrived {
                Arrived::Lines(lines) => self.deliver_lines(peer, lines),
                Arrived::Message(message) => self.dispatch(peer, *message)?,
            }
        }
        Ok(())
    }

    /// Authentication `lines` to be written to `peer`.
    fn deliver_lines(&mut self, peer: PeerId, lines: Vec<u8>) {
        if !lines.is_empty() {
            self.post(peer, Frame::new(lines, Vec::new()), Charge::Bus);
        }
    }

    /// Every connection's outbox looked at, at `now`: each that took nothing
    /// of an outbox over its budget for [`Limits::stall`] ended
    /// ([`Ending::Stalled`], [`Broker::ended`]). How long until the next
    /// may be: whoever drives the broker looks again by then, as the event
    /// loop does -- `None` where no outbox is over its budget.
    pub fn expire(&mut self, now: Instant) -> Option<Duration> {
        let limits = self.options.limits;
        let mut next: Option<Duration> = None;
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
        if !matches!(connection.state, State::Registered) {
            return;
        }
        self.rules.remove_all(peer);
        for (caller, serial) in self.pending.gone(peer) {
            self.refuse_to(
                caller,
                serial,
                "org.freedesktop.DBus.Error.NoReply",
                "the connection called left the bus without replying",
            );
        }
        for change in self.names.release_all(peer) {
            self.announce(&change);
        }
        self.owner_changed(&connection.unique, &connection.unique, "");
    }

    /// `message` from `peer`, checked and routed.
    fn dispatch(&mut self, peer: PeerId, message: Message) -> Result<(), Violation> {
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
        match message.destination().map(ToString::to_string) {
            Some(destination) if destination == BUS_NAME => {
                self.watched(&message);
                self.driver(peer, &message);
            }
            None if message.kind() == Kind::MethodCall => {
                self.watched(&message);
                self.peer_interface(peer, &message);
            }
            None if message.kind() == Kind::Signal => self.broadcast(peer, message),
            // A reply to nobody answers no call.
            None => self.watched(&message),
            Some(destination) => self.unicast(peer, &destination, message),
        }
        Ok(())
    }

    /// A message to the connection `destination` names, from `peer`: a
    /// call or a signal charged to `peer`, a reply to the caller it
    /// answers ([`outbox`]).
    fn unicast(&mut self, peer: PeerId, destination: &str, mut message: Message) {
        // Written before it is routed, so that a message too long to be
        // written leaves no reply waiting; its descriptors taken once it
        // goes, as routing reads how many it carries.
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        let Ok(bytes) = message.encode(serial) else {
            self.refuse(peer, &message, TOO_LONG.0, TOO_LONG.1);
            return;
        };
        let cost = Cost::of(bytes.len(), message.fds().len());
        match self.route(peer, destination, &message, cost) {
            Ok(callee) => {
                let frame =
                    Frame::new(bytes, message.take_fds().into_iter().map(Rc::new).collect());
                // A call or a signal with a `REPLY_SERIAL` ended its sender
                // before: one with it is a reply. A monitor is shown what
                // is delivered: a reply with no room, the bus's error in
                // its place.
                let reply = message.reply_serial();
                let charge = reply.map_or(Charge::Sender(peer), |_| Charge::Asked);
                let delivered = self.deliver(callee, frame.clone(), charge);
                if delivered {
                    self.watch(&message, &frame);
                }
                if !delivered && let Some(serial) = reply {
                    self.refuse_to(callee, serial, NO_ROOM.0, NO_ROOM.1);
                }
            }
            Err((name, text)) => {
                self.watched(&message);
                self.refuse(peer, &message, name, text);
            }
        }
    }

    /// The connection `message` from `peer` to `destination`, costing
    /// `cost`, goes to, or the error that refuses it: a destination nobody
    /// holds, descriptors to one that takes none, a call or a signal beyond
    /// `peer`'s share of the callee's outbox, or what the waiting replies
    /// refuse.
    fn route(
        &mut self,
        peer: PeerId,
        destination: &str,
        message: &Message,
        cost: Cost,
    ) -> Result<PeerId, (&'static str, &'static str)> {
        let callee = if destination.starts_with(':') {
            PeerId::of(destination)
                .filter(|id| self.peers.get(id).is_some_and(Peer::is_registered))
                .ok_or((
                    "org.freedesktop.DBus.Error.NameHasNoOwner",
                    "the destination is not connected",
                ))?
        } else {
            self.names.owner(destination).ok_or((
                "org.freedesktop.DBus.Error.ServiceUnknown",
                "the name has no owner and is not activatable",
            ))?
        };
        if message.unix_fds() > 0
            && !self
                .peers
                .get(&callee)
                .is_some_and(|callee| callee.unix_fds)
        {
            return Err((
                "org.freedesktop.DBus.Error.NotSupported",
                "the destination does not take descriptors",
            ));
        }
        // A call or a signal beyond the sender's share of the callee's
        // outbox is the sender's to be told of; a reply is the caller's
        // (`Broker::unicast`).
        if matches!(message.kind(), Kind::MethodCall | Kind::Signal)
            && !self.peers.get(&callee).is_some_and(|callee| {
                callee
                    .outbox
                    .takes(cost, Charge::Sender(peer), &self.options.limits)
            })
        {
            return Err(FULL);
        }
        self.expected(peer, callee, message).map_or(Ok(callee), Err)
    }

    /// What of `message` from `peer` to `callee` the waiting replies
    /// refuse: a call of a serial that waits already, or a reply no call
    /// waits for -- forged, late or twice -- which is dropped.
    fn expected(
        &mut self,
        peer: PeerId,
        callee: PeerId,
        message: &Message,
    ) -> Option<(&'static str, &'static str)> {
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
    /// it and room for it in `peer`'s share of its outbox: there being
    /// nobody to tell, a recipient beyond it is not sent it.
    fn broadcast(&mut self, peer: PeerId, mut message: Message) {
        let sender = peer.unique_name();
        let mut senders: Vec<&str> = vec![&sender];
        senders.extend(self.names.owned_by(peer));
        let recipients = self.rules.recipients(&message, &senders);
        // A signal too long to be written with its sender goes to nobody:
        // nobody waits for it.
        let Some(frame) = Self::forwarded(&mut message) else {
            return;
        };
        self.watch(&message, &frame);
        for recipient in recipients {
            self.deliver(recipient, frame.clone(), Charge::Sender(peer));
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

    /// A message from a connection written once: with the serial it came
    /// with.
    fn forwarded(message: &mut Message) -> Option<Frame> {
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        Self::frame(message, serial)
    }

    /// `frame` queued for `peer`, charged to `charge`, where it is
    /// registered and takes the frame's descriptors: whether it is.
    fn deliver(&mut self, peer: PeerId, frame: Frame, charge: Charge) -> bool {
        self.peers.get(&peer).is_some_and(|recipient| {
            recipient.is_registered() && (frame.fd_count() == 0 || recipient.unix_fds)
        }) && self.post(peer, frame, charge)
    }

    /// `frame` queued for `peer`, charged to `charge`, where its outbox
    /// has room for it ([`Outbox`]): whether it is. A frame of a sender's
    /// or a reply that has none is the poster's to deal with; the bus's
    /// own message that has none ends `peer` -- what it asked for, unread,
    /// as `dbus-broker` ends it, rather than left with a wrong picture of
    /// the bus. One to be ended takes nothing more.
    fn post(&mut self, peer: PeerId, frame: Frame, charge: Charge) -> bool {
        let limits = self.options.limits;
        let Some(outbox) = self
            .peers
            .get_mut(&peer)
            .filter(|connection| !connection.is_ending())
            .map(|connection| &mut connection.outbox)
        else {
            return false;
        };
        let fits = outbox.takes(frame.cost(), charge, &limits);
        if fits {
            outbox.push(frame, charge);
        } else if charge == Charge::Bus {
            self.end(peer, Ending::Unread);
        }
        fits
    }

    /// The error `name` saying `text`, from the bus, to `peer` for its
    /// method call `message` -- where it is one that waits for a reply.
    fn refuse(&mut self, peer: PeerId, message: &Message, name: &str, text: &str) {
        if name == ACCESS_DENIED {
            self.refusals.push((peer, text.to_owned()));
        }
        if message.kind() == Kind::MethodCall && expects_reply(message) {
            let serial = message.serial().unwrap_or(NonZeroU32::MIN);
            self.refuse_to(peer, serial, name, text);
        }
    }

    /// The error `name` saying `text`, from the bus, to `peer` for its call
    /// `serial`.
    fn refuse_to(&mut self, peer: PeerId, serial: NonZeroU32, name: &str, text: &str) {
        self.send(
            peer,
            Message::error_to(&peer.unique_name(), serial, name, text),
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
        let made = Message::signal(BUS_PATH, BUS_NAME, member)
            .and_then(|signal| match peer {
                Some(peer) => signal.with_destination(&peer.unique_name()),
                None => Ok(signal),
            })
            .and_then(|signal| signal.with_body(body));
        if let Some(peer) = peer {
            return self.send(peer, made);
        }
        let mut signal = made.and_then(|signal| signal.with_sender(BUS_NAME)).ok()?;
        let recipients = self.rules.recipients(&signal, &[BUS_NAME]);
        let serial = self.next_serial();
        let frame = Self::frame(&mut signal, serial)?;
        self.watch(&signal, &frame);
        for recipient in recipients {
            self.deliver(recipient, frame.clone(), Charge::Bus);
        }
        Some(())
    }

    /// A change of a name's owner said: `NameLost` to the owner it had,
    /// `NameOwnerChanged` to all who asked, `NameAcquired` to the new one
    /// -- in that order, as `dbus-broker` says them.
    fn announce(&mut self, change: &Change) {
        let unique = |peer: Option<PeerId>| peer.map_or_else(String::new, PeerId::unique_name);
        if let Some(old) = change.old {
            self.signal(Some(old), "NameLost", vec![change.name.as_str().into()]);
        }
        self.owner_changed(&change.name, &unique(change.old), &unique(change.new));
        if let Some(new) = change.new {
            self.signal(Some(new), "NameAcquired", vec![change.name.as_str().into()]);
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

    /// `message`, which goes to no connection -- the bus answers it, or
    /// refuses it -- shown to every monitor whose rules match it, where it
    /// carries no descriptor: those go with the message, to nobody.
    fn watched(&mut self, message: &Message) {
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        if message.unix_fds() == 0
            && self.peers.values().any(Peer::is_monitor)
            && let Ok(bytes) = message.encode(serial)
        {
            self.watch(message, &Frame::new(bytes, Vec::new()));
        }
    }

    /// `frame`, the bytes of `message`, shown to every monitor whose rules
    /// match it and that takes its descriptors -- a rule's `sender` held,
    /// as a broadcast's is, to every name the sender owns --, charged to
    /// its sender: a connection's copy, beyond its share, is not shown;
    /// the bus's own is, or ends a monitor that does not read it.
    fn watch(&mut self, message: &Message, frame: &Frame) {
        let sender = message.sender().map_or("", |name| &**name);
        let from = PeerId::of(sender);
        let charge = from.map_or(Charge::Bus, Charge::Sender);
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

/// The error a call is refused by that the bus's policy, or its rules,
/// do not let its sender make.
const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// What a call of a serial that waits for its reply already is answered
/// with. A reply no call waits for is dropped: a reply is answered by
/// nothing.
const WAITING: (&str, &str) = (
    ACCESS_DENIED,
    "a call of that serial waits for its reply already",
);

/// What a call is refused with beyond its sender's share of its callee's
/// outbox: the error `dbus-broker` refuses a unicast over its sender's
/// quota with ("Sending user's quota exceeded"). A signal so refused goes
/// to nobody, there being nobody to tell.
const FULL: (&str, &str) = (
    "org.freedesktop.DBus.Error.LimitsExceeded",
    "the sender's share of the destination's outbox is full: the destination has not read \
     what the sender sent it",
);

/// What a call is answered with by the bus where its reply has no room in
/// the caller's outbox: the caller holds a budget of replies unread.
const NO_ROOM: (&str, &str) = (
    "org.freedesktop.DBus.Error.LimitsExceeded",
    "the reply has no room in the caller's outbox: the caller has not read as many replies as \
     it may hold",
);

/// What a call is refused with by a caller that waits for as many replies
/// as its budget lets it.
const REPLIES: (&str, &str) = (
    "org.freedesktop.DBus.Error.LimitsExceeded",
    "the connection waits for as many replies as it may",
);

/// What a message is refused with that its sender's name, which the bus
/// writes into it, makes longer than a message may be.
const TOO_LONG: (&str, &str) = (
    "org.freedesktop.DBus.Error.LimitsExceeded",
    "the message is too long to be written with its sender's name",
);

/// Whether `message` is the `Hello` every connection begins with.
fn is_hello(message: &Message) -> bool {
    message.kind() == Kind::MethodCall
        && message
            .destination()
            .is_some_and(|name| **name == *BUS_NAME)
        && message.member().is_some_and(|member| **member == *"Hello")
        && message
            .interface()
            .is_none_or(|interface| **interface == *BUS_NAME)
}

/// Whether `message` waits for a reply.
fn expects_reply(message: &Message) -> bool {
    !message.flags().contains(Flags::NO_REPLY_EXPECTED)
}

#[cfg(test)]
mod tests {
    //! The broker driven without a socket: clients played by `atomos-dbus`'s
    //! own messages and authentication, their bytes handed in and what the
    //! bus writes them read back -- the spec's message bus, case by case.

    use std::collections::BTreeMap;
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;
    use std::rc::Rc;

    use atomos_dbus::authentication::{self, GREETING, Guid};
    use atomos_dbus::message::{Flags, Kind, Message};
    use atomos_dbus::value::Value;
    use atomos_syscall::net::MAX_DESCRIPTORS;
    use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};
    use proptest::prelude::*;

    use super::{
        BUS_NAME, BUS_PATH, Broker, Credentials, Ending, Limits, Monitoring, Options, Ownership,
        PeerId, Unlisted, Violation,
    };
    use crate::identity::{Identity, Unidentified};

    /// The bus's GUID in the tests.
    const GUID: Guid = Guid::new([0x5a; 16]);

    /// The machine's ID the tests' bus is told.
    const MACHINE: &str = "0123456789abcdef0123456789abcdef";

    /// The options of a bus that lets `monitoring` monitor it, told the
    /// machine's ID where `machine`.
    fn options(monitoring: Monitoring, machine: bool) -> Options {
        Options {
            guid: GUID,
            machine_id: machine.then(|| MACHINE.to_owned()),
            monitoring,
            ownership: Ownership {
                unlisted: Unlisted::Permitted,
                grants: std::collections::BTreeMap::new(),
            },
            limits: Limits::default(),
            own_uid: 0,
            own_pid: 1,
        }
    }

    /// What a connection of the user `uid` is, as a socket would say.
    fn credentials(uid: u32) -> Credentials {
        Credentials {
            uid,
            gids: vec![uid, 27],
            pid: Some(4000 + uid),
            pidfd: None,
        }
    }

    /// A client's side of a connection.
    #[derive(Debug, Default)]
    struct Client {
        authentication: authentication::Client,
        /// Whether it asked for no descriptors: its answers end with `OK`.
        plain: bool,
        authenticated: bool,
        unix_fds: bool,
        serial: u32,
        inbound: Vec<u8>,
        fds: Vec<OwnedFd>,
    }

    /// A bus and its clients.
    struct Bus {
        broker: Broker,
        clients: BTreeMap<PeerId, Client>,
    }

    impl Bus {
        /// A bus of no connection.
        fn new(monitoring: Monitoring) -> Self {
            Self::limited(monitoring, Limits::default())
        }

        /// A bus of no connection, each connection held to `limits`.
        fn limited(monitoring: Monitoring, limits: Limits) -> Self {
            Self {
                broker: Broker::new(Options {
                    limits,
                    ..options(monitoring, true)
                }),
                clients: BTreeMap::new(),
            }
        }

        /// A connection of `uid` accepted and authenticated, who it is not
        /// yet settled: held at its first message.
        fn held(&mut self, uid: u32) -> PeerId {
            let peer = self.broker.connect(credentials(uid));
            self.clients.insert(peer, Client::default());
            self.broker
                .receive(peer, GREETING, Vec::new())
                .expect("a greeting");
            assert!(self.take(peer).is_empty());
            peer
        }

        /// A connection of `credentials` accepted and judged as of no
        /// unit, as a bus a test runs judges one whose process is in none.
        fn connected(&mut self, credentials: Credentials) -> PeerId {
            let peer = self.broker.connect(credentials);
            self.broker.identify(peer, Ok(Identity::default()));
            peer
        }

        /// A connection of `uid`, its greeting sent as `greeting`, and the
        /// answers read.
        fn open_with(&mut self, uid: u32, greeting: &[u8]) -> PeerId {
            let peer = self.connected(credentials(uid));
            self.clients.insert(
                peer,
                Client {
                    plain: greeting != GREETING,
                    ..Client::default()
                },
            );
            self.broker
                .receive(peer, greeting, Vec::new())
                .expect("a greeting");
            assert!(self.take(peer).is_empty());
            peer
        }

        /// A connection of `uid`, authenticated, which agreed to pass
        /// descriptors and has not said `Hello`.
        fn open(&mut self, uid: u32) -> PeerId {
            self.open_with(uid, GREETING)
        }

        /// A connection of `uid` that said `Hello`, its welcome taken.
        fn join(&mut self, uid: u32) -> PeerId {
            let peer = self.open(uid);
            self.send(peer, bus_call("Hello", Vec::new()))
                .expect("Hello");
            let welcome = self.take(peer);
            assert_eq!(welcome.len(), 2, "{welcome:?}");
            assert_eq!(first_text(&welcome[0]), peer.unique_name());
            assert_eq!(member(&welcome[1]), "NameAcquired");
            peer
        }

        /// `message` sent by `peer` with its next serial: the serial.
        fn send(&mut self, peer: PeerId, mut message: Message) -> Result<NonZeroU32, Violation> {
            let client = self.clients.entry(peer).or_default();
            client.serial += 1;
            let serial = NonZeroU32::new(client.serial).expect("not nought");
            let bytes = message.encode(serial).expect("written");
            self.broker
                .receive(peer, &bytes, message.take_fds())
                .map(|()| serial)
        }

        /// Bytes sent by `peer` as they are.
        fn send_bytes(&mut self, peer: PeerId, bytes: &[u8]) -> Result<(), Violation> {
            self.broker.receive(peer, bytes, Vec::new())
        }

        /// What the bus wrote `peer` since last asked, read as messages.
        fn take(&mut self, peer: PeerId) -> Vec<Message> {
            let client = self.clients.entry(peer).or_default();
            if let Some(outbox) = self.broker.outbox(peer) {
                while let Some(chunk) = outbox.chunk() {
                    client.inbound.extend_from_slice(chunk.bytes);
                    for fd in chunk.fds {
                        client
                            .fds
                            .push(atomos_syscall::io::dup(fd).expect("a copy"));
                    }
                    let count = chunk.bytes.len();
                    outbox.written(count);
                }
            }
            if client.plain && !client.authenticated {
                let text = String::from_utf8_lossy(&client.inbound).into_owned();
                let end = text
                    .find("OK ")
                    .and_then(|start| text[start..].find("\r\n").map(|end| start + end + 2));
                if let Some(end) = end {
                    client.inbound.drain(..end);
                    client.authenticated = true;
                }
            }
            if !client.authenticated && !client.inbound.is_empty() {
                let bytes = std::mem::take(&mut client.inbound);
                if let Some(done) = client.authentication.receive(&bytes).expect("answers") {
                    client.authenticated = true;
                    client.unix_fds = done.unix_fds;
                    client.inbound = done.rest;
                }
            }
            let mut messages = Vec::new();
            while let Some(length) = Message::length(&client.inbound).expect("a length") {
                if client.inbound.len() < length {
                    break;
                }
                let mut message = Message::read(&client.inbound[..length]).expect("a message");
                client.inbound.drain(..length);
                let count = usize::try_from(message.unix_fds()).expect("small");
                message
                    .attach(client.fds.drain(..count).collect())
                    .expect("its descriptors");
                messages.push(message);
            }
            messages
        }

        /// `peer`'s call of the bus's `member` with `body`: the bus's answer.
        fn ask(&mut self, peer: PeerId, member: &str, body: Vec<Value>) -> Message {
            self.send(peer, bus_call(member, body)).expect("sent");
            let mut answers = self.take(peer);
            assert!(!answers.is_empty(), "no answer to {member}");
            answers.remove(answers.len() - 1)
        }
    }

    /// A call of the bus's `member` with `body`.
    fn bus_call(member: &str, body: Vec<Value>) -> Message {
        Message::method_call(BUS_PATH, member)
            .and_then(|call| call.with_interface(BUS_NAME))
            .and_then(|call| call.with_destination(BUS_NAME))
            .and_then(|call| call.with_body(body))
            .expect("a call")
    }

    /// A call of `member` of `interface` on the bus.
    fn bus_call_of(interface: &str, member: &str, body: Vec<Value>) -> Message {
        Message::method_call(BUS_PATH, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(BUS_NAME))
            .and_then(|call| call.with_body(body))
            .expect("a call")
    }

    /// A call of `member` on `/a` to `destination`.
    fn call_to(destination: &str, member: &str) -> Message {
        Message::method_call("/a", member)
            .and_then(|call| call.with_interface("org.example"))
            .and_then(|call| call.with_destination(destination))
            .expect("a call")
    }

    /// The signal `member` of `org.example` from `/a/b` with `body`.
    fn signal(member: &str, body: Vec<Value>) -> Message {
        Message::signal("/a/b", "org.example", member)
            .and_then(|signal| signal.with_body(body))
            .expect("a signal")
    }

    /// The first text of `message`'s body.
    fn first_text(message: &Message) -> String {
        message
            .body()
            .expect("a body")
            .first()
            .and_then(Value::string)
            .expect("a text")
            .to_owned()
    }

    /// `message`'s member.
    fn member(message: &Message) -> String {
        message
            .member()
            .map_or_else(String::new, ToString::to_string)
    }

    /// `message`'s error name.
    fn error(message: &Message) -> String {
        assert_eq!(message.kind(), Kind::Error, "{message:?}");
        message
            .error_name()
            .map_or_else(String::new, ToString::to_string)
    }

    /// The texts of `message`'s first argument, an array of them.
    fn texts(message: &Message) -> Vec<String> {
        message.body().expect("a body")[0]
            .array()
            .expect("an array")
            .items()
            .iter()
            .map(|item| item.string().expect("a text").to_owned())
            .collect()
    }

    /// The number `message` answers.
    fn number(message: &Message) -> u32 {
        message.body().expect("a body")[0]
            .uint32()
            .expect("a number")
    }

    #[test]
    fn a_connection_says_hello_and_is_told_its_unique_name() {
        let mut bus = Bus::new(Monitoring::Refused);
        let watcher = bus.join(1000);
        assert_eq!(watcher, PeerId::new(1));
        assert_eq!(watcher.unique_name(), ":1.1");
        bus.ask(
            watcher,
            "AddMatch",
            vec!["member='NameOwnerChanged'".into()],
        );
        let other = bus.join(1000);
        let changed = bus.take(watcher);
        assert_eq!(changed.len(), 1);
        assert_eq!(
            changed[0].body().expect("a body"),
            [":1.2".into(), "".into(), ":1.2".into()]
        );
        assert_eq!(
            changed[0].sender().map(ToString::to_string).as_deref(),
            Some(BUS_NAME)
        );
        // Hello again is refused, and so is any message before it.
        assert_eq!(
            error(&bus.ask(other, "Hello", Vec::new())),
            "org.freedesktop.DBus.Error.Failed"
        );
        let early = bus.open(1000);
        assert_eq!(
            bus.send(early, call_to(":1.1", "Get")).map(drop),
            Err(Violation::NoHello)
        );
        assert!(!bus.broker.is_connected(early));
        // Hello with arguments is refused, and the connection waits for one
        // without.
        let picky = bus.open(1000);
        assert_eq!(
            error(&bus.ask(picky, "Hello", vec!["x".into()])),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
        assert_eq!(bus.broker.peers().count(), 3);
    }

    #[test]
    fn authentication_that_breaks_its_rules_ends_the_connection() {
        let mut bus = Bus::new(Monitoring::Refused);
        let peer = bus.connected(credentials(1000));
        assert!(matches!(
            bus.send_bytes(peer, b"AUTH EXTERNAL\r\n"),
            Err(Violation::Authentication(_))
        ));
        assert!(!bus.broker.is_connected(peer));
        // Bytes for a connection that is gone are passed over.
        assert_eq!(bus.send_bytes(peer, b"\0"), Ok(()));
        assert!(bus.broker.outbox(peer).is_none());
        // Descriptors with authentication's lines: the first message takes
        // them, and it declares none.
        let other = bus.connected(credentials(1000));
        let null: OwnedFd = std::fs::File::open("/dev/null").expect("null").into();
        assert_eq!(bus.broker.receive(other, b"\0", vec![null]), Ok(()));
        let mut rest = GREETING[1..].to_vec();
        rest.extend(
            bus_call("Hello", Vec::new())
                .encode(NonZeroU32::MIN)
                .expect("written"),
        );
        assert_eq!(
            bus.broker.receive(other, &rest, Vec::new()),
            Err(Violation::Descriptors)
        );
    }

    #[test]
    fn what_breaks_the_protocol_ends_its_sender() {
        let mut bus = Bus::new(Monitoring::Refused);
        let a = bus.join(1000);
        // A frame that names no byte order.
        assert!(matches!(
            bus.send_bytes(a, &[b'x'; 16]),
            Err(Violation::Message(_))
        ));
        // A frame whose header breaks the rules.
        let b = bus.join(1000);
        let mut bytes = call_to(":1.1", "Get")
            .encode(NonZeroU32::MIN)
            .expect("written");
        bytes[3] = 2;
        assert!(matches!(
            bus.send_bytes(b, &bytes),
            Err(Violation::Message(_))
        ));
        // A body that breaks its signature.
        let c = bus.join(1000);
        let mut bytes = signal("Changed", vec![Value::Boolean(true)])
            .encode(NonZeroU32::MIN)
            .expect("written");
        let last = bytes.len() - 4;
        bytes[last] = 2;
        assert!(matches!(
            bus.send_bytes(c, &bytes),
            Err(Violation::Message(_))
        ));
        // Fewer descriptors than declared.
        let d = bus.join(1000);
        let call = call_to(":1.1", "Get")
            .with_body(vec![Value::UnixFd(0)])
            .expect("a call")
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]);
        let bytes = call.encode(NonZeroU32::MIN).expect("written");
        assert_eq!(bus.send_bytes(d, &bytes), Err(Violation::Descriptors));
        assert_eq!(bus.broker.peers().count(), 0);
        assert_eq!(
            [
                Violation::NoHello,
                Violation::ReplySerial,
                Violation::Monitor,
                Violation::Descriptors
            ]
            .map(|violation| violation.to_string()),
            [
                "its first message is not Hello",
                "a method call or a signal carries a REPLY_SERIAL",
                "a monitor sent a message",
                "it sent descriptors it did not agree to, other than as many as its message \
                 declares, or more than its messages carry",
            ]
        );
    }

    #[test]
    fn a_message_its_sender_s_name_makes_too_long_is_refused_and_owes_nothing() {
        let mut bus = Bus::new(Monitoring::Permitted);
        let asker = bus.join(1000);
        let callee = bus.join(1000);
        let watcher = bus.join(1000);
        bus.ask(watcher, "AddMatch", vec!["member='Long'".into()]);
        let monitor = bus.join(1000);
        bus.send(
            monitor,
            bus_call_of(
                "org.freedesktop.DBus.Monitoring",
                "BecomeMonitor",
                vec![
                    Value::Array(
                        atomos_dbus::value::Array::new(
                            atomos_dbus::signature::Type::String,
                            Vec::new(),
                        )
                        .expect("rules"),
                    ),
                    Value::Uint32(0),
                ],
            ),
        )
        .expect("sent");
        bus.take(monitor);
        // A message as long as a message may be, but for a little less than
        // the SENDER field the bus writes into it: its body two arrays of
        // bytes, the longest an array may be and the rest, lengthened by
        // hand.
        let longest = |message: Message| {
            let empty = || {
                Value::Array(
                    atomos_dbus::value::Array::new(atomos_dbus::signature::Type::Byte, Vec::new())
                        .expect("bytes"),
                )
            };
            let mut bytes = message
                .with_body(vec![empty(), empty()])
                .expect("a body")
                .encode(NonZeroU32::MIN)
                .expect("written");
            bytes.truncate(bytes.len() - 8);
            let first = atomos_dbus::marshalling::LONGEST_ARRAY;
            let second = atomos_dbus::marshalling::LONGEST_MESSAGE - 8 - bytes.len() - 8 - first;
            let length = |count: usize| u32::try_from(count).expect("small").to_le_bytes();
            bytes[4..8].copy_from_slice(&length(8 + first + second));
            for count in [first, second] {
                bytes.extend_from_slice(&length(count));
                bytes.resize(bytes.len() + count, 0);
            }
            bytes
        };
        let call = longest(call_to(":1.2", "Long"));
        assert_eq!(bus.send_bytes(asker, &call), Ok(()));
        assert_eq!(
            error(&bus.take(asker)[0]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
        // Nothing went to the callee, and no reply waits: one it makes up
        // is dropped.
        assert!(bus.take(callee).is_empty());
        let made_up =
            Message::error_to(":1.1", NonZeroU32::MIN, "org.example.Made", "up").expect("an error");
        bus.send(callee, made_up).expect("sent");
        assert!(bus.take(asker).is_empty());
        // A signal goes to nobody; a monitor sees neither.
        let long_signal = longest(signal("Long", Vec::new()));
        assert_eq!(bus.send_bytes(asker, &long_signal), Ok(()));
        assert!(bus.take(watcher).is_empty());
        assert!(
            bus.take(monitor)
                .iter()
                .all(|message| member(message) != "Long")
        );
    }

    /// The most descriptors the tests of this binary that pass many hold
    /// at once, side by side: three of them, each within [`PER_TEST`], and
    /// room for every other test's few.
    const BUDGET: u64 = 4096;

    /// The most descriptors one test that passes many holds at once.
    const PER_TEST: usize = 1024;

    /// `limit` with its soft limit raised to its hard one, for a test that
    /// holds `need` descriptors at once -- or why the budget cannot be
    /// kept.
    fn raised(limit: Rlimit, need: usize) -> Result<Rlimit, String> {
        if need > PER_TEST {
            return Err(format!(
                "a test holds {need} descriptors at once, more than the {PER_TEST} the budget \
                 gives one"
            ));
        }
        match limit.maximum {
            Some(hard) if hard < BUDGET => Err(format!(
                "the hard limit of open descriptors is {hard}, below the {BUDGET} the \
                 descriptor tests need side by side: raise it (ulimit -Hn)"
            )),
            hard => Ok(Rlimit {
                current: hard,
                maximum: hard,
            }),
        }
    }

    /// Room for a test that holds `need` descriptors at once, whatever the
    /// soft limit it was started with -- a gate over ssh runs with 1024 --
    /// and whatever other tests run beside it: the process's soft limit of
    /// open descriptors raised to its hard one.
    fn room_for(need: usize) {
        let limit = getrlimit(Resource::Nofile).expect("the limit");
        let wanted = raised(limit, need).unwrap_or_else(|why| panic!("{why}"));
        setrlimit(Resource::Nofile, wanted).expect("the soft limit raised");
    }

    #[test]
    fn the_descriptor_budget_raises_the_soft_limit_or_says_why_it_cannot() {
        let ssh = Rlimit {
            current: Some(1024),
            maximum: Some(524_288),
        };
        assert_eq!(
            raised(ssh, 2 * MAX_DESCRIPTORS + 1),
            Ok(Rlimit {
                current: Some(524_288),
                maximum: Some(524_288),
            })
        );
        let unlimited = Rlimit {
            current: Some(1024),
            maximum: None,
        };
        assert_eq!(
            raised(unlimited, 1),
            Ok(Rlimit {
                current: None,
                maximum: None,
            })
        );
        // A hard limit too low for the tests side by side, and a test over
        // its share: each said, never a test that fails later as EMFILE.
        let low = Rlimit {
            current: Some(1024),
            maximum: Some(2048),
        };
        assert_eq!(
            raised(low, 1),
            Err(
                "the hard limit of open descriptors is 2048, below the 4096 the descriptor tests \
                 need side by side: raise it (ulimit -Hn)"
                    .to_owned()
            )
        );
        assert_eq!(
            raised(ssh, PER_TEST + 1),
            Err(
                "a test holds 1025 descriptors at once, more than the 1024 the budget gives one"
                    .to_owned()
            )
        );
        // And the process's own: raised, kept so.
        room_for(1);
        let now = getrlimit(Resource::Nofile).expect("the limit");
        assert_eq!(now.current, now.maximum);
    }

    /// `count` descriptors, each of `/dev/null`.
    fn nulls(count: usize) -> Vec<OwnedFd> {
        (0..count)
            .map(|_| std::fs::File::open("/dev/null").expect("null").into())
            .collect()
    }

    /// A call of `member` to `destination` carrying `count` descriptors,
    /// and `padding` bytes after them, waiting for no reply: its bytes and
    /// its descriptors.
    fn call_with_fds(
        destination: &str,
        member: &str,
        count: usize,
        padding: usize,
    ) -> (Vec<u8>, Vec<OwnedFd>) {
        let bytes = Value::Array(
            atomos_dbus::value::Array::new(
                atomos_dbus::signature::Type::Byte,
                vec![Value::Byte(0); padding],
            )
            .expect("bytes"),
        );
        let mut call = call_to(destination, member)
            .with_body(vec![Value::UnixFd(0), bytes])
            .expect("a call")
            .with_flags(Flags::NO_REPLY_EXPECTED)
            .with_fds(nulls(count));
        let written = call.encode(NonZeroU32::MIN).expect("written");
        (written, call.take_fds())
    }

    #[test]
    fn more_descriptors_than_two_messages_carry_end_their_sender() {
        room_for(2 * MAX_DESCRIPTORS + 1);
        let mut bus = Bus::new(Monitoring::Refused);
        let taker = bus.join(1000);
        let flooder = bus.join(1000);
        // As many as a message not yet whole and the next carry, waiting
        // for their messages: taken.
        for _ in 0..2 {
            assert_eq!(
                bus.broker.receive(flooder, b"", nulls(MAX_DESCRIPTORS)),
                Ok(())
            );
        }
        // One more: the sender is ended before it holds more of the bus's
        // descriptors.
        assert_eq!(
            bus.broker.receive(flooder, b"", nulls(1)),
            Err(Violation::Descriptors)
        );
        assert!(!bus.broker.is_connected(flooder));
        assert!(bus.broker.is_connected(taker));
    }

    #[test]
    fn a_message_s_descriptors_are_judged_when_it_is_whole() {
        // 401 sent, and as many copies taken.
        room_for(2 * 401);
        // The taker's outbox holds both messages' descriptors at once:
        // within their sender's share, half the budget.
        let mut bus = Bus::limited(
            Monitoring::Refused,
            Limits {
                outbox_fds: 800,
                ..Limits::default()
            },
        );
        let taker = bus.join(1000);
        // BEGIN, Hello and a call carrying a descriptor in one read, as a
        // client may send them: the descriptor is the call's.
        let eager = bus.connected(credentials(1000));
        let mut bytes = GREETING.to_vec();
        bytes.extend(
            bus_call("Hello", Vec::new())
                .encode(NonZeroU32::MIN)
                .expect("written"),
        );
        let (call, fds) = call_with_fds(":1.1", "Eager", 1, 0);
        bytes.extend(call);
        assert_eq!(bus.broker.receive(eager, &bytes, fds), Ok(()));
        let arrived = bus.take(taker);
        assert_eq!(member(&arrived[0]), "Eager");
        assert_eq!(arrived[0].fds().len(), 1);
        // A long message whose descriptors came with its first bytes, and
        // the next's descriptors in the read that ends it: each takes its
        // own, though both wait at once for more than one message carries.
        let sender = bus.join(1000);
        let (first, first_fds) = call_with_fds(":1.1", "First", 200, 70_000);
        let (second, second_fds) = call_with_fds(":1.1", "Second", 200, 0);
        assert_eq!(
            bus.broker.receive(sender, &first[..65_536], first_fds),
            Ok(())
        );
        let mut rest = first[65_536..].to_vec();
        rest.extend(second);
        assert_eq!(bus.broker.receive(sender, &rest, second_fds), Ok(()));
        let arrived = bus.take(taker);
        assert_eq!(
            arrived
                .iter()
                .map(|message| (member(message), message.fds().len()))
                .collect::<Vec<_>>(),
            [("First".to_owned(), 200), ("Second".to_owned(), 200)]
        );
    }

    #[test]
    fn descriptors_other_than_a_message_declares_end_their_sender() {
        room_for(MAX_DESCRIPTORS + 4);
        let mut bus = Bus::new(Monitoring::Refused);
        bus.join(1000);
        // More than it declares.
        let more = bus.join(1000);
        let (call, _) = call_with_fds(":1.1", "More", 1, 0);
        assert_eq!(
            bus.broker.receive(more, &call, nulls(2)),
            Err(Violation::Descriptors)
        );
        // As many as it declares, but more than one message carries, in two
        // sends: no connection would be written it.
        let many = bus.join(1000);
        let (call, mut fds) = call_with_fds(":1.1", "Many", MAX_DESCRIPTORS + 1, 0);
        let rest = fds.split_off(MAX_DESCRIPTORS);
        assert_eq!(bus.broker.receive(many, &call[..8], fds), Ok(()));
        assert_eq!(
            bus.broker.receive(many, &call[8..], rest),
            Err(Violation::Descriptors)
        );
        // Any, on a connection that did not agree to pass them.
        let plain = bus.open_with(1000, b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n");
        bus.send(plain, bus_call("Hello", Vec::new()))
            .expect("Hello");
        let (call, fds) = call_with_fds(":1.1", "Plain", 1, 0);
        assert_eq!(
            bus.broker.receive(plain, &call, fds),
            Err(Violation::Descriptors)
        );
    }

    #[test]
    fn a_call_carrying_a_reply_serial_is_a_forgery_and_ends_its_sender() {
        let mut bus = Bus::new(Monitoring::Refused);
        let victim = bus.join(1000);
        let forger = bus.join(1000);
        // A signal whose header says it answers the victim's call 1: what a
        // client matching replies by serial alone would take for the answer.
        let raw = reply_serial_signal(&victim.unique_name());
        assert_eq!(bus.send_bytes(forger, &raw), Err(Violation::ReplySerial));
        assert!(bus.take(victim).is_empty());
    }

    /// A signal to `destination` carrying the header field `REPLY_SERIAL` 1, as
    /// a forger writes it.
    fn reply_serial_signal(destination: &str) -> Vec<u8> {
        // The header of a signal on /a of org.example's Changed, written by
        // hand: l, kind 4, no flag, version 1, no body, serial 1, then the
        // fields.
        let mut fields: Vec<u8> = Vec::new();
        let mut field = |code: u8, signature: u8, value: &[u8]| {
            while !fields.len().is_multiple_of(8) {
                fields.push(0);
            }
            fields.extend_from_slice(&[code, 1, signature, 0]);
            fields.extend_from_slice(value);
        };
        let text = |text: &str| {
            let mut bytes = u32::try_from(text.len())
                .expect("short")
                .to_le_bytes()
                .to_vec();
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(0);
            bytes
        };
        field(1, b'o', &text("/a"));
        field(2, b's', &text("org.example"));
        field(3, b's', &text("Changed"));
        field(5, b'u', &1_u32.to_le_bytes());
        field(6, b's', &text(destination));
        let mut bytes = vec![b'l', 4, 0, 1];
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(fields.len()).expect("short").to_le_bytes());
        bytes.extend_from_slice(&fields);
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        bytes
    }

    #[test]
    fn names_are_requested_queued_replaced_and_released_with_their_signals() {
        let mut bus = Bus::new(Monitoring::Refused);
        let watcher = bus.join(1000);
        bus.ask(
            watcher,
            "AddMatch",
            vec!["type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.example.Service'".into()],
        );
        let first = bus.join(1000);
        let second = bus.join(1000);
        // Requested: NameAcquired, before the answer, as dbus-broker says it.
        bus.send(
            first,
            bus_call(
                "RequestName",
                vec!["org.example.Service".into(), Value::Uint32(1)],
            ),
        )
        .expect("sent");
        let told = bus.take(first);
        assert_eq!(member(&told[0]), "NameAcquired");
        assert_eq!(number(&told[1]), 1);
        let changed = bus.take(watcher);
        assert_eq!(
            changed[0].body().expect("a body"),
            ["org.example.Service".into(), "".into(), ":1.2".into()]
        );
        // Queued, then taking it over: NameLost to the first.
        assert_eq!(
            number(&bus.ask(
                second,
                "RequestName",
                vec!["org.example.Service".into(), Value::Uint32(0)]
            )),
            2
        );
        assert_eq!(
            texts(&bus.ask(
                second,
                "ListQueuedOwners",
                vec!["org.example.Service".into()]
            )),
            [":1.2", ":1.3"]
        );
        bus.send(
            second,
            bus_call(
                "RequestName",
                vec!["org.example.Service".into(), Value::Uint32(2)],
            ),
        )
        .expect("sent");
        let told = bus.take(second);
        assert_eq!(member(&told[0]), "NameAcquired");
        assert_eq!(number(&told[1]), 1);
        let lost = bus.take(first);
        assert_eq!(member(&lost[0]), "NameLost");
        assert_eq!(
            bus.take(watcher)[0].body().expect("a body"),
            ["org.example.Service".into(), ":1.2".into(), ":1.3".into()]
        );
        assert_eq!(
            first_text(&bus.ask(first, "GetNameOwner", vec!["org.example.Service".into()])),
            ":1.3"
        );
        // Released: the next in the queue owns it.
        assert_eq!(
            number(&bus.ask(first, "ReleaseName", vec!["org.example.Missing".into()])),
            2
        );
        bus.send(
            second,
            bus_call("ReleaseName", vec!["org.example.Service".into()]),
        )
        .expect("sent");
        assert_eq!(number(&bus.take(second)[1]), 1);
        assert_eq!(member(&bus.take(first)[0]), "NameAcquired");
        assert_eq!(
            bus.take(watcher)[0].body().expect("a body"),
            ["org.example.Service".into(), ":1.3".into(), ":1.2".into()]
        );
        // A disconnect releases it.
        bus.broker.hang_up(first);
        let gone = bus.take(watcher);
        assert_eq!(
            gone[0].body().expect("a body"),
            ["org.example.Service".into(), ":1.2".into(), "".into()]
        );
        assert!(
            !bus.ask(watcher, "NameHasOwner", vec!["org.example.Service".into()])
                .body()
                .expect("a body")[0]
                .boolean()
                .expect("a truth")
        );
    }

    #[test]
    fn a_name_that_is_no_well_known_name_is_refused() {
        let mut bus = Bus::new(Monitoring::Refused);
        let peer = bus.join(1000);
        for name in [":1.9", "org.freedesktop.DBus", "no", "a..b"] {
            assert_eq!(
                error(&bus.ask(peer, "RequestName", vec![name.into(), Value::Uint32(0)])),
                "org.freedesktop.DBus.Error.InvalidArgs",
                "{name}"
            );
        }
        assert_eq!(
            error(&bus.ask(peer, "ReleaseName", vec![":1.1".into()])),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
        assert_eq!(
            error(&bus.ask(peer, "RequestName", vec!["a.b".into()])),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
    }

    #[test]
    fn a_call_is_routed_to_its_callee_and_its_reply_back_once() {
        let mut bus = Bus::new(Monitoring::Refused);
        let asker = bus.join(1000);
        let callee = bus.join(1001);
        let stranger = bus.join(1002);
        bus.ask(
            callee,
            "RequestName",
            vec!["org.example.Service".into(), Value::Uint32(0)],
        );
        bus.take(callee);
        // To the well-known name: the callee gets it, the sender stitched in.
        let serial = bus
            .send(
                asker,
                call_to("org.example.Service", "Get")
                    .with_sender(":1.99")
                    .expect("a forged sender"),
            )
            .expect("sent");
        let arrived = bus.take(callee);
        assert_eq!(arrived.len(), 1);
        assert_eq!(
            arrived[0].sender().map(ToString::to_string).as_deref(),
            Some(":1.1")
        );
        assert_eq!(arrived[0].serial(), Some(serial));
        // The same serial again, while the first waits, is refused.
        let mut again = call_to(":1.2", "Get");
        let bytes = again.encode(serial).expect("written");
        let _ = again.take_fds();
        bus.send_bytes(asker, &bytes).expect("sent");
        assert_eq!(
            error(&bus.take(asker)[0]),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        // A stranger's reply to it is dropped, the callee's goes through, and
        // a second is dropped.
        let reply = || {
            Message::method_return(&arrived[0])
                .and_then(|reply| reply.with_body(vec!["answer".into()]))
                .expect("a reply")
        };
        bus.send(stranger, reply()).expect("sent");
        assert!(bus.take(asker).is_empty());
        bus.send(callee, reply()).expect("sent");
        let answered = bus.take(asker);
        assert_eq!(first_text(&answered[0]), "answer");
        assert_eq!(answered[0].reply_serial(), Some(serial));
        bus.send(callee, reply()).expect("sent");
        assert!(bus.take(asker).is_empty());
        // A reply to nobody answers nothing.
        let mut nowhere = Message::method_return(&arrived[0]).expect("a reply");
        nowhere = nowhere.with_destination(":1.1").expect("named");
        bus.send(callee, nowhere).expect("sent");
        assert!(bus.take(asker).is_empty());
        // A call that waits for no reply is forwarded and owes none.
        bus.send(
            asker,
            call_to(":1.2", "Set").with_flags(Flags::NO_REPLY_EXPECTED),
        )
        .expect("sent");
        assert_eq!(bus.take(callee).len(), 1);
    }

    #[test]
    fn a_callee_that_leaves_owes_its_callers_no_reply() {
        let mut bus = Bus::new(Monitoring::Refused);
        let asker = bus.join(1000);
        let callee = bus.join(1000);
        let serial = bus.send(asker, call_to(":1.2", "Slow")).expect("sent");
        bus.take(callee);
        bus.broker.hang_up(callee);
        let answer = bus.take(asker);
        assert_eq!(error(&answer[0]), "org.freedesktop.DBus.Error.NoReply");
        assert_eq!(answer[0].reply_serial(), Some(serial));
        // A connection hung up twice is gone once.
        bus.broker.hang_up(callee);
    }

    #[test]
    fn a_destination_nobody_holds_is_refused_by_its_kind() {
        let mut bus = Bus::new(Monitoring::Refused);
        let caller = bus.join(1000);
        let unwelcomed = bus.open(1000);
        for (destination, expected) in [
            (":1.77", "org.freedesktop.DBus.Error.NameHasNoOwner"),
            (":1.x", "org.freedesktop.DBus.Error.NameHasNoOwner"),
            // A connection that has not said Hello is no destination.
            (
                &*unwelcomed.unique_name(),
                "org.freedesktop.DBus.Error.NameHasNoOwner",
            ),
            (
                "org.example.Nobody",
                "org.freedesktop.DBus.Error.ServiceUnknown",
            ),
        ] {
            bus.send(caller, call_to(destination, "Get")).expect("sent");
            assert_eq!(error(&bus.take(caller)[0]), expected, "{destination}");
        }
        // A signal to nobody is dropped.
        bus.send(
            caller,
            signal("Changed", Vec::new())
                .with_destination(":1.77")
                .expect("named"),
        )
        .expect("sent");
        assert!(bus.take(caller).is_empty());
    }

    #[test]
    fn descriptors_go_only_to_a_connection_that_takes_them() {
        let mut bus = Bus::new(Monitoring::Refused);
        let sender = bus.join(1000);
        let plain = bus.open_with(1000, b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n");
        bus.send(plain, bus_call("Hello", Vec::new()))
            .expect("Hello");
        bus.take(plain);
        let taker = bus.join(1000);
        let with_fd = |destination: &str| {
            call_to(destination, "Take")
                .with_body(vec![Value::UnixFd(0)])
                .expect("a call")
                .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()])
        };
        bus.send(sender, with_fd(&plain.unique_name()))
            .expect("sent");
        assert_eq!(
            error(&bus.take(sender)[0]),
            "org.freedesktop.DBus.Error.NotSupported"
        );
        bus.send(sender, with_fd(&taker.unique_name()))
            .expect("sent");
        let arrived = bus.take(taker);
        assert_eq!(arrived[0].fds().len(), 1);
        // A broadcast with a descriptor skips the connection that takes none.
        for peer in [plain, taker] {
            bus.ask(peer, "AddMatch", vec!["member='Fd'".into()]);
        }
        bus.send(
            sender,
            signal("Fd", vec![Value::UnixFd(0)])
                .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
        )
        .expect("sent");
        assert!(bus.take(plain).is_empty());
        assert_eq!(bus.take(taker)[0].fds().len(), 1);
        // The bus takes none.
        bus.send(
            sender,
            bus_call("GetId", vec![Value::UnixFd(0)])
                .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
        )
        .expect("sent");
        assert_eq!(
            error(&bus.take(sender)[0]),
            "org.freedesktop.DBus.Error.Failed"
        );
    }

    /// Verifies: REQ-PERM-113. Technique: partition. Oracle: specification (`AccessDenied`).
    #[test]
    fn a_broadcast_goes_to_every_matching_rule_and_a_well_known_sender_resolves() {
        let mut bus = Bus::new(Monitoring::Refused);
        let sender = bus.join(1000);
        bus.ask(
            sender,
            "RequestName",
            vec!["org.example.Service".into(), Value::Uint32(0)],
        );
        bus.take(sender);
        let by_name = bus.join(1000);
        let by_path = bus.join(1000);
        let by_argument = bus.join(1000);
        let nobody = bus.join(1000);
        bus.ask(
            by_name,
            "AddMatch",
            vec!["sender='org.example.Service'".into()],
        );
        bus.ask(by_path, "AddMatch", vec!["path_namespace='/a'".into()]);
        bus.ask(
            by_argument,
            "AddMatch",
            vec!["arg0namespace='org.example',arg1path='/x/'".into()],
        );
        bus.ask(nobody, "AddMatch", vec!["sender=':1.99'".into()]);
        bus.send(
            sender,
            signal("Changed", vec!["org.example.Thing".into(), "/x/y".into()]),
        )
        .expect("sent");
        for peer in [by_name, by_path, by_argument] {
            let arrived = bus.take(peer);
            assert_eq!(arrived.len(), 1, "{peer:?}");
            assert_eq!(member(&arrived[0]), "Changed");
        }
        assert!(bus.take(nobody).is_empty());
        // Removed, a rule matches no more; removed twice, it is not found.
        bus.ask(
            by_name,
            "RemoveMatch",
            vec!["sender='org.example.Service'".into()],
        );
        assert_eq!(
            error(&bus.ask(
                by_name,
                "RemoveMatch",
                vec!["sender='org.example.Service'".into()]
            )),
            "org.freedesktop.DBus.Error.MatchRuleNotFound"
        );
        bus.send(sender, signal("Changed", Vec::new()))
            .expect("sent");
        assert!(bus.take(by_name).is_empty());
        // A rule of no grammar, and eavesdropping, are refused.
        assert_eq!(
            error(&bus.ask(by_name, "AddMatch", vec!["colour='red'".into()])),
            "org.freedesktop.DBus.Error.MatchRuleInvalid"
        );
        assert_eq!(
            error(&bus.ask(by_name, "AddMatch", vec!["eavesdrop='true'".into()])),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
    }

    #[test]
    fn the_bus_lists_names_and_says_who_owns_them() {
        let mut bus = Bus::new(Monitoring::Refused);
        let a = bus.join(1000);
        let _ = bus.open(1000);
        bus.ask(
            a,
            "RequestName",
            vec!["org.example.Service".into(), Value::Uint32(0)],
        );
        bus.take(a);
        assert_eq!(
            texts(&bus.ask(a, "ListNames", Vec::new())),
            [BUS_NAME, ":1.1", "org.example.Service"]
        );
        assert_eq!(
            texts(&bus.ask(a, "ListActivatableNames", Vec::new())),
            [BUS_NAME]
        );
        assert_eq!(
            first_text(&bus.ask(a, "GetNameOwner", vec![BUS_NAME.into()])),
            BUS_NAME
        );
        assert_eq!(
            first_text(&bus.ask(a, "GetNameOwner", vec![":1.1".into()])),
            ":1.1"
        );
        assert_eq!(
            error(&bus.ask(a, "GetNameOwner", vec![":1.2".into()])),
            "org.freedesktop.DBus.Error.NameHasNoOwner"
        );
        assert_eq!(
            error(&bus.ask(a, "GetNameOwner", vec!["no".into()])),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
        assert_eq!(
            texts(&bus.ask(a, "ListQueuedOwners", vec![BUS_NAME.into()])),
            [BUS_NAME]
        );
        assert_eq!(
            texts(&bus.ask(a, "ListQueuedOwners", vec![":1.1".into()])),
            [":1.1"]
        );
        assert_eq!(
            error(&bus.ask(a, "ListQueuedOwners", vec!["org.example.None".into()])),
            "org.freedesktop.DBus.Error.NameHasNoOwner"
        );
        // An owned name is no more activatable than another, as neither
        // reference starts it: `ServiceUnknown`, and a word that is no name
        // refused as such.
        assert_eq!(
            error(&bus.ask(
                a,
                "StartServiceByName",
                vec!["org.example.Service".into(), Value::Uint32(0)]
            )),
            "org.freedesktop.DBus.Error.ServiceUnknown"
        );
        assert_eq!(
            error(&bus.ask(
                a,
                "StartServiceByName",
                vec!["not a name".into(), Value::Uint32(0)]
            )),
            "org.freedesktop.DBus.Error.ServiceUnknown"
        );
        assert_eq!(
            error(&bus.ask(
                a,
                "StartServiceByName",
                vec!["org.example.None".into(), Value::Uint32(0)]
            )),
            "org.freedesktop.DBus.Error.ServiceUnknown"
        );
        assert_eq!(
            first_text(&bus.ask(a, "GetId", Vec::new())),
            GUID.to_string()
        );
    }

    /// Verifies: REQ-PERM-114. Technique: partition. Oracle: specification (the credentials
    /// the connection was accepted with).
    #[test]
    fn credentials_are_the_socket_s_and_the_bus_s_own() {
        let mut bus = Bus::new(Monitoring::Refused);
        let a = bus.join(1000);
        assert_eq!(
            number(&bus.ask(a, "GetConnectionUnixUser", vec![":1.1".into()])),
            1000
        );
        assert_eq!(
            number(&bus.ask(a, "GetConnectionUnixUser", vec![BUS_NAME.into()])),
            0
        );
        assert_eq!(
            number(&bus.ask(a, "GetConnectionUnixProcessID", vec![":1.1".into()])),
            5000
        );
        assert_eq!(
            number(&bus.ask(a, "GetConnectionUnixProcessID", vec![BUS_NAME.into()])),
            1
        );
        assert_eq!(
            error(&bus.ask(a, "GetConnectionUnixUser", vec![":1.5".into()])),
            "org.freedesktop.DBus.Error.NameHasNoOwner"
        );
        let answer = bus.ask(a, "GetConnectionCredentials", vec![":1.1".into()]);
        let dictionary = answer.body().expect("a body")[0]
            .array()
            .expect("a dictionary")
            .clone();
        let entry = |key: &str| dictionary.entry(key).and_then(Value::variant).cloned();
        assert_eq!(entry("UnixUserID"), Some(Value::Uint32(1000)));
        assert_eq!(entry("ProcessID"), Some(Value::Uint32(5000)));
        assert_eq!(
            entry("UnixGroupIDs")
                .and_then(|groups| groups.array().map(|array| array.items().to_vec())),
            Some(vec![Value::Uint32(1000), Value::Uint32(27)])
        );
        assert_eq!(entry("ProcessFD"), None);
        let own = bus.ask(a, "GetConnectionCredentials", vec![BUS_NAME.into()]);
        assert_eq!(
            own.body().expect("a body")[0]
                .array()
                .expect("a dictionary")
                .items()
                .len(),
            2
        );
        for (method, expected) in [
            (
                "GetAdtAuditSessionData",
                "org.freedesktop.DBus.Error.AdtAuditDataUnknown",
            ),
            (
                "GetConnectionSELinuxSecurityContext",
                "org.freedesktop.DBus.Error.SELinuxSecurityContextUnknown",
            ),
        ] {
            assert_eq!(error(&bus.ask(a, method, vec![":1.1".into()])), expected);
            // A name nobody holds is said to be so first, as both references
            // say it.
            for nobody in [":1.9", "a.b"] {
                assert_eq!(
                    error(&bus.ask(a, method, vec![nobody.into()])),
                    "org.freedesktop.DBus.Error.NameHasNoOwner",
                    "{method} {nobody}"
                );
            }
        }
    }

    /// Verifies: REQ-PERM-114. Technique: partition. Oracle: specification (the pidfd the
    /// connection was accepted with, and no process number).
    #[test]
    fn a_process_s_descriptor_goes_to_who_takes_descriptors() {
        let mut bus = Bus::new(Monitoring::Refused);
        let own = atomos_syscall::process::pidfd_open(
            atomos_syscall::process::getpid().expect("ours"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("a pidfd");
        let peer = bus.connected(Credentials {
            uid: 1000,
            gids: Vec::new(),
            pid: None,
            pidfd: Some(Rc::new(own)),
        });
        bus.clients.insert(peer, Client::default());
        bus.send_bytes(peer, GREETING).expect("greeted");
        bus.take(peer);
        bus.send(peer, bus_call("Hello", Vec::new()))
            .expect("Hello");
        bus.take(peer);
        let answer = bus.ask(
            peer,
            "GetConnectionCredentials",
            vec![peer.unique_name().into()],
        );
        let dictionary = answer.body().expect("a body")[0]
            .array()
            .expect("a dictionary")
            .clone();
        assert_eq!(
            dictionary.entry("ProcessFD").and_then(Value::variant),
            Some(&Value::UnixFd(0))
        );
        assert_eq!(answer.fds().len(), 1);
        assert_eq!(dictionary.entry("ProcessID"), None);
        assert_eq!(
            error(&bus.ask(
                peer,
                "GetConnectionUnixProcessID",
                vec![peer.unique_name().into()]
            )),
            "org.freedesktop.DBus.Error.UnixProcessIdUnknown"
        );
    }

    #[test]
    fn a_call_to_the_bus_naming_no_interface_finds_the_one_with_its_member() {
        let mut bus = Bus::new(Monitoring::Refused);
        let unnamed = |member: &str, body: Vec<Value>| {
            Message::method_call(BUS_PATH, member)
                .and_then(|call| call.with_destination(BUS_NAME))
                .and_then(|call| call.with_body(body))
                .expect("a call")
        };
        let a = bus.open_with(1000, b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n");
        bus.send(a, unnamed("Hello", Vec::new())).expect("Hello");
        assert_eq!(first_text(&bus.take(a)[0]), ":1.1");
        for (member, body, answered) in [
            ("GetId", Vec::new(), GUID.to_string()),
            ("GetMachineId", Vec::new(), MACHINE.to_owned()),
            ("Introspect", Vec::new(), "<node>".to_owned()),
        ] {
            bus.send(a, unnamed(member, body)).expect("sent");
            let answer = bus.take(a).remove(0);
            assert!(first_text(&answer).contains(&answered), "{member}");
        }
        bus.send(a, unnamed("Ping", Vec::new())).expect("sent");
        assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
        bus.send(a, unnamed("GetAll", vec![BUS_NAME.into()]))
            .expect("sent");
        assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
        // Monitoring's, refused on this bus by who may monitor, not by its
        // interface.
        let rules = Value::Array(
            atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
                .expect("an array"),
        );
        bus.send(a, unnamed("BecomeMonitor", vec![rules, Value::Uint32(0)]))
            .expect("sent");
        assert_eq!(
            error(&bus.take(a)[0]),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        bus.send(a, unnamed("Frobnicate", Vec::new()))
            .expect("sent");
        assert_eq!(
            error(&bus.take(a)[0]),
            "org.freedesktop.DBus.Error.UnknownMethod"
        );
    }

    #[test]
    fn every_other_interface_of_the_bus_answers_as_the_spec_says() {
        let mut bus = Bus::new(Monitoring::Refused);
        let a = bus.join(1000);
        let introspection = bus.ask(a, "Introspect", Vec::new());
        assert_eq!(
            error(&introspection),
            "org.freedesktop.DBus.Error.UnknownMethod"
        );
        let introspection = {
            bus.send(
                a,
                bus_call_of(
                    "org.freedesktop.DBus.Introspectable",
                    "Introspect",
                    Vec::new(),
                ),
            )
            .expect("sent");
            bus.take(a).remove(0)
        };
        assert!(first_text(&introspection).contains("<interface name=\"org.freedesktop.DBus\">"));
        let ask = |bus: &mut Bus, interface: &str, member: &str, body: Vec<Value>| {
            bus.send(a, bus_call_of(interface, member, body))
                .expect("sent");
            bus.take(a).remove(0)
        };
        let properties = "org.freedesktop.DBus.Properties";
        let features = ask(
            &mut bus,
            properties,
            "Get",
            vec![BUS_NAME.into(), "Features".into()],
        );
        assert_eq!(
            features.body().expect("a body")[0]
                .variant()
                .and_then(Value::array)
                .map(|array| array.items().to_vec()),
            Some(vec![Value::from("HeaderFiltering")])
        );
        let all = ask(&mut bus, properties, "GetAll", vec![BUS_NAME.into()]);
        assert_eq!(
            all.body().expect("a body")[0]
                .array()
                .expect("a dictionary")
                .items()
                .len(),
            2
        );
        for (member, body, expected) in [
            (
                "Get",
                vec![BUS_NAME.into(), "Colour".into()],
                "org.freedesktop.DBus.Error.UnknownProperty",
            ),
            (
                "Get",
                vec!["org.other".into(), "Features".into()],
                "org.freedesktop.DBus.Error.UnknownInterface",
            ),
            (
                "Set",
                vec![
                    BUS_NAME.into(),
                    "Features".into(),
                    Value::Variant(Box::new(Value::Uint32(1))),
                ],
                "org.freedesktop.DBus.Error.PropertyReadOnly",
            ),
            (
                "Get",
                vec![BUS_NAME.into()],
                "org.freedesktop.DBus.Error.InvalidArgs",
            ),
            (
                "Reset",
                Vec::new(),
                "org.freedesktop.DBus.Error.UnknownMethod",
            ),
        ] {
            assert_eq!(
                error(&ask(&mut bus, properties, member, body)),
                expected,
                "{member}"
            );
        }
    }

    #[test]
    fn the_bus_is_every_connection_s_peer_and_refuses_what_it_lacks() {
        let mut bus = Bus::new(Monitoring::Refused);
        let a = bus.join(1000);
        let ask = |bus: &mut Bus, interface: &str, member: &str, body: Vec<Value>| {
            bus.send(a, bus_call_of(interface, member, body))
                .expect("sent");
            bus.take(a).remove(0)
        };
        let peer = "org.freedesktop.DBus.Peer";
        assert_eq!(
            ask(&mut bus, peer, "Ping", Vec::new()).kind(),
            Kind::MethodReturn
        );
        assert_eq!(
            first_text(&ask(&mut bus, peer, "GetMachineId", Vec::new())),
            MACHINE
        );
        assert_eq!(
            error(&ask(&mut bus, peer, "Poke", Vec::new())),
            "org.freedesktop.DBus.Error.UnknownMethod"
        );
        for (interface, member) in [
            ("org.freedesktop.DBus.Monitoring", "Watch"),
            ("org.freedesktop.DBus.Introspectable", "Look"),
        ] {
            assert_eq!(
                error(&ask(&mut bus, interface, member, Vec::new())),
                "org.freedesktop.DBus.Error.UnknownMethod"
            );
        }
        assert_eq!(
            error(&ask(&mut bus, "org.example", "Get", Vec::new())),
            "org.freedesktop.DBus.Error.UnknownInterface"
        );
        for (member, body, expected) in [
            (
                "UpdateActivationEnvironment",
                vec![Value::Array(
                    atomos_dbus::value::Array::dictionary(
                        atomos_dbus::signature::Type::String,
                        atomos_dbus::signature::Type::String,
                        Vec::new(),
                    )
                    .expect("a dictionary"),
                )],
                "org.freedesktop.DBus.Error.NotSupported",
            ),
            (
                "Frobnicate",
                Vec::new(),
                "org.freedesktop.DBus.Error.UnknownMethod",
            ),
        ] {
            let answer = bus.ask(a, member, body);
            assert_eq!(error(&answer), expected, "{member}");
        }
        // A call without a destination is one of the bus's Peer methods.
        let pathless = |interface: Option<&str>, member: &str| {
            let call = Message::method_call("/", member).expect("a call");
            match interface {
                Some(interface) => call.with_interface(interface).expect("named"),
                None => call,
            }
        };
        bus.send(a, pathless(None, "Ping")).expect("sent");
        assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
        bus.send(a, pathless(Some(peer), "Ping")).expect("sent");
        assert_eq!(bus.take(a)[0].kind(), Kind::MethodReturn);
        bus.send(a, pathless(Some("org.example"), "Ping"))
            .expect("sent");
        assert_eq!(
            error(&bus.take(a)[0]),
            "org.freedesktop.DBus.Error.UnknownMethod"
        );
        // A call that waits for no reply is answered by nothing; a signal to
        // the bus is passed over.
        bus.send(
            a,
            bus_call("GetId", Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED),
        )
        .expect("sent");
        bus.send(
            a,
            signal("Changed", Vec::new())
                .with_destination(BUS_NAME)
                .expect("named"),
        )
        .expect("sent");
        assert!(bus.take(a).is_empty());
    }

    #[test]
    fn a_bus_not_told_the_machine_s_id_says_so() {
        let mut blind = Bus {
            broker: Broker::new(options(Monitoring::Refused, false)),
            clients: BTreeMap::new(),
        };
        let b = blind.join(1000);
        blind
            .send(
                b,
                bus_call_of("org.freedesktop.DBus.Peer", "GetMachineId", Vec::new()),
            )
            .expect("sent");
        assert_eq!(
            error(&blind.take(b)[0]),
            "org.freedesktop.DBus.Error.Failed"
        );
    }

    #[test]
    fn a_monitor_sees_every_message_and_sends_none() {
        let mut bus = Bus::new(Monitoring::Permitted);
        let watched = bus.join(1000);
        let monitor = bus.join(1000);
        let callee = bus.join(1000);
        bus.ask(
            monitor,
            "RequestName",
            vec!["org.example.Monitor".into(), Value::Uint32(0)],
        );
        bus.take(monitor);
        let waiting = bus.send(monitor, call_to(":1.3", "Slow")).expect("sent");
        bus.take(callee);
        let _ = bus.send(callee, call_to(":1.2", "Ask")).expect("sent");
        bus.take(monitor);
        let rules = Value::Array(
            atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
                .expect("no rule"),
        );
        bus.send(
            monitor,
            bus_call_of(
                "org.freedesktop.DBus.Monitoring",
                "BecomeMonitor",
                vec![rules, Value::Uint32(0)],
            ),
        )
        .expect("sent");
        let told = bus.take(monitor);
        assert_eq!(told[0].kind(), Kind::MethodReturn);
        assert!(told.iter().any(|message| member(message) == "NameLost"));
        // Its call is forgotten; the call made to it is answered.
        assert_eq!(
            error(&bus.take(callee)[0]),
            "org.freedesktop.DBus.Error.NoReply"
        );
        let _ = waiting;
        // Every message is shown it: a call, and the bus's answer.
        bus.ask(watched, "GetId", Vec::new());
        let seen = bus.take(monitor);
        assert_eq!(seen.len(), 2);
        assert_eq!(member(&seen[0]), "GetId");
        assert_eq!(seen[1].kind(), Kind::MethodReturn);
        // A signal with a descriptor, and a refused call.
        bus.ask(callee, "AddMatch", vec!["member='Fd'".into()]);
        bus.take(monitor);
        bus.send(
            watched,
            signal("Fd", vec![Value::UnixFd(0)])
                .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
        )
        .expect("sent");
        assert_eq!(bus.take(monitor)[0].fds().len(), 1);
        bus.send(
            watched,
            call_to(":1.88", "Get")
                .with_body(vec![Value::UnixFd(0)])
                .expect("a call")
                .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]),
        )
        .expect("sent");
        // The call itself, with its descriptor, is shown nobody; the bus's
        // refusal is.
        let seen = bus.take(monitor);
        assert_eq!(seen.len(), 1);
        assert_eq!(error(&seen[0]), "org.freedesktop.DBus.Error.NameHasNoOwner");
        // It is no destination, and what it sends ends it.
        bus.send(watched, call_to(":1.2", "Get")).expect("sent");
        assert_eq!(
            error(&bus.take(watched)[0]),
            "org.freedesktop.DBus.Error.NameHasNoOwner"
        );
        bus.take(monitor);
        assert_eq!(
            bus.send(monitor, call_to(":1.1", "Get")).map(drop),
            Err(Violation::Monitor)
        );
        bus.broker.hang_up(monitor);
    }

    #[test]
    fn a_monitor_s_rule_for_a_well_known_sender_sees_its_owner() {
        let mut bus = Bus::new(Monitoring::Permitted);
        let owner = bus.join(1000);
        let stranger = bus.join(1000);
        bus.ask(owner, "RequestName", vec!["a.b".into(), Value::Uint32(0)]);
        let monitor = bus.join(1000);
        let rules = Value::Array(
            atomos_dbus::value::Array::new(
                atomos_dbus::signature::Type::String,
                vec![
                    "sender='a.b'".into(),
                    "sender='org.freedesktop.DBus'".into(),
                ],
            )
            .expect("rules"),
        );
        bus.send(
            monitor,
            bus_call_of(
                "org.freedesktop.DBus.Monitoring",
                "BecomeMonitor",
                vec![rules, Value::Uint32(0)],
            ),
        )
        .expect("sent");
        bus.take(monitor);
        bus.send(stranger, signal("Other", Vec::new()))
            .expect("sent");
        bus.send(owner, signal("Owned", Vec::new())).expect("sent");
        // The bus's own messages, by the bus's own name.
        bus.ask(stranger, "GetId", Vec::new());
        let seen = bus.take(monitor);
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(member(&seen[0]), "Owned");
        assert_eq!(seen[1].kind(), Kind::MethodReturn);
    }

    /// Verifies: REQ-PERM-112. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_monitor_s_rules_choose_what_it_sees_and_the_bus_chooses_who_monitors() {
        let rules = |texts: &[&str]| {
            Value::Array(
                atomos_dbus::value::Array::new(
                    atomos_dbus::signature::Type::String,
                    texts.iter().map(|text| Value::from(*text)).collect(),
                )
                .expect("rules"),
            )
        };
        let become_monitor = |rules: Value, flags: u32| {
            bus_call_of(
                "org.freedesktop.DBus.Monitoring",
                "BecomeMonitor",
                vec![rules, Value::Uint32(flags)],
            )
        };
        let mut bus = Bus::new(Monitoring::Superuser);
        let user = bus.join(1000);
        bus.send(user, become_monitor(rules(&[]), 0)).expect("sent");
        assert_eq!(
            error(&bus.take(user)[0]),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        let root = bus.join(0);
        bus.send(root, become_monitor(rules(&[]), 1)).expect("sent");
        assert_eq!(
            error(&bus.take(root)[0]),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
        bus.send(root, become_monitor(rules(&["colour='red'"]), 0))
            .expect("sent");
        assert_eq!(
            error(&bus.take(root)[0]),
            "org.freedesktop.DBus.Error.MatchRuleInvalid"
        );
        bus.send(root, become_monitor(rules(&["member='Wanted'"]), 0))
            .expect("sent");
        bus.take(root);
        bus.send(user, signal("Other", Vec::new())).expect("sent");
        bus.send(user, signal("Wanted", Vec::new())).expect("sent");
        let seen = bus.take(root);
        assert_eq!(seen.len(), 1);
        assert_eq!(member(&seen[0]), "Wanted");
        let mut closed = Bus::new(Monitoring::Refused);
        let root = closed.join(0);
        closed
            .send(root, become_monitor(rules(&[]), 0))
            .expect("sent");
        assert_eq!(
            error(&closed.take(root)[0]),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
    }

    #[test]
    fn a_unique_name_is_read_only_in_its_one_writing() {
        assert_eq!(PeerId::of(":1.42"), Some(PeerId::new(42)));
        assert_eq!(PeerId::new(42).get(), 42);
        for other in [
            ":1.",
            ":1.042",
            ":2.4",
            ":1.4a",
            "org.a",
            ":1.99999999999999999999",
        ] {
            assert_eq!(PeerId::of(other), None, "{other}");
        }
        assert!(PeerId::MIN < PeerId::MAX);
    }

    #[test]
    fn the_bus_s_serial_goes_round_past_its_last() {
        let mut broker = Broker::new(options(Monitoring::Refused, true));
        broker.serial = u32::MAX;
        assert_eq!(broker.next_serial(), NonZeroU32::MIN);
        assert_eq!(broker.next_serial().get(), 2);
    }

    #[test]
    fn a_greeting_in_pieces_is_answered_as_it_comes() {
        let mut bus = Bus::new(Monitoring::Refused);
        let peer = bus.connected(credentials(1000));
        bus.clients.insert(peer, Client::default());
        // Half a line: nothing to answer yet.
        bus.send_bytes(peer, b"\0AUTH EXTER").expect("taken");
        assert!(
            bus.broker
                .outbox_of(peer)
                .is_some_and(super::Outbox::is_empty)
        );
        bus.send_bytes(peer, b"NAL\r\nDATA\r\nNEGOTIATE_UNIX_FD\r\n")
            .expect("taken");
        // BEGIN alone, which is answered by nothing, and Hello after it.
        let mut hello = bus_call("Hello", Vec::new());
        let mut bytes = b"BEGIN\r\n".to_vec();
        bytes.extend(hello.encode(NonZeroU32::MIN).expect("written"));
        let _ = hello.take_fds();
        bus.send_bytes(peer, &bytes).expect("taken");
        let welcome = bus.take(peer);
        assert_eq!(first_text(&welcome[0]), peer.unique_name());
        // An outbox written to its end takes no more.
        let outbox = bus.broker.outbox(peer).expect("its outbox");
        assert!(outbox.chunk().is_none());
        outbox.written(1);
        assert!(outbox.is_empty());
    }

    #[test]
    fn a_signal_to_one_connection_reaches_it_alone_and_a_reply_to_nobody_is_dropped() {
        let mut bus = Bus::new(Monitoring::Refused);
        let sender = bus.join(1000);
        let receiver = bus.join(1000);
        let other = bus.join(1000);
        bus.ask(other, "AddMatch", vec!["member='Direct'".into()]);
        bus.send(
            sender,
            signal("Direct", Vec::new())
                .with_destination(&receiver.unique_name())
                .expect("named"),
        )
        .expect("sent");
        assert_eq!(member(&bus.take(receiver)[0]), "Direct");
        assert!(bus.take(other).is_empty());
        // A reply to nobody: no call waits for it, and nothing comes of it.
        let call = Message::read(
            &bus_call("GetId", Vec::new())
                .encode(NonZeroU32::MIN)
                .expect("written"),
        )
        .expect("read");
        let reply = Message::method_return(&call).expect("a reply");
        assert!(reply.destination().is_none());
        bus.send(sender, reply).expect("sent");
        assert!(bus.take(sender).is_empty());
    }

    /// A unit's identity, as the launcher's verdict names it.
    fn of_unit(unit: &str) -> Identity {
        Identity {
            unit: Some(atomos_peer::unit::Placement {
                slices: vec!["system.slice".to_owned()],
                unit: unit.to_owned(),
            }),
        }
    }

    #[test]
    fn a_hello_waits_until_who_it_is_is_settled_and_is_answered_then() {
        // Requirement: Hello's reply waits until the connection's identity
        // settles (research dbus-broker.md §4.1). Technique: state
        // transition. Oracle: the D-Bus Specification's Hello and its
        // NameAcquired, once and only then.
        let mut bus = Bus::new(Monitoring::Refused);
        let peer = bus.held(1000);
        assert!(bus.broker.is_held(peer));
        assert_eq!(bus.broker.awaiting(), 1);
        bus.send(peer, bus_call("Hello", Vec::new()))
            .expect("Hello");
        // A second message behind it waits too, in its order.
        bus.send(peer, bus_call("GetId", Vec::new()))
            .expect("GetId");
        assert!(bus.take(peer).is_empty(), "answered before it was judged");
        bus.broker
            .identify(peer, Ok(of_unit("atomos-example.service")));
        assert!(!bus.broker.is_held(peer));
        assert_eq!(bus.broker.awaiting(), 0);
        let answered = bus.take(peer);
        assert_eq!(
            answered.iter().map(member).collect::<Vec<_>>(),
            ["", "NameAcquired", ""],
            "{answered:?}"
        );
        assert_eq!(first_text(&answered[0]), peer.unique_name());
        assert_eq!(first_text(&answered[2]), GUID.to_string());
        // A second verdict, or one on a connection that is gone, is passed
        // over.
        bus.broker.identify(peer, Err(Unidentified::Late));
        bus.broker
            .identify(PeerId::new(99), Ok(Identity::default()));
        assert_eq!(bus.broker.ended(), []);
        assert!(bus.broker.is_connected(peer));
    }

    /// Requirement: authentication is not held, only the first message
    /// (§4.1). Technique: state transition. Oracle: the D-Bus spec's SASL.
    #[test]
    fn authentication_goes_on_while_who_it_is_is_judged() {
        // The connection authenticates beside its judgment: only its first
        // message waits.
        let mut bus = Bus::new(Monitoring::Refused);
        let peer = bus.broker.connect(credentials(1000));
        assert!(!bus.broker.is_held(peer), "authenticating, not held");
        bus.broker
            .receive(peer, b"\0AUTH EXTERNAL 31303030\r\n", Vec::new())
            .expect("authenticated");
        let lines = bus
            .broker
            .outbox(peer)
            .and_then(|outbox| outbox.chunk().map(|chunk| chunk.bytes.to_vec()));
        assert!(
            lines.is_some_and(|lines| lines.starts_with(b"OK ")),
            "authentication answered"
        );
    }

    #[test]
    fn a_connection_that_has_no_identity_is_refused_alone() {
        // Requirement: a connection that cannot be judged is refused, and
        // the bus serves the others (decision 0228, CVE-2026-16730's rule).
        // Technique: partition over the verdicts. Oracle: the endings the
        // bus names.
        let mut bus = Bus::new(Monitoring::Refused);
        let refused = bus.held(1000);
        let served = bus.held(1000);
        for peer in [refused, served] {
            bus.send(peer, bus_call("Hello", Vec::new()))
                .expect("Hello");
        }
        bus.broker.identify(refused, Err(Unidentified::Unnamed));
        assert_eq!(
            bus.broker.ended(),
            [(refused, Ending::Unidentified(Unidentified::Unnamed))]
        );
        assert!(!bus.broker.is_connected(refused));
        bus.broker.identify(served, Ok(Identity::default()));
        assert_eq!(bus.take(served).len(), 2, "the other is greeted");
        assert_eq!(
            Ending::Unidentified(Unidentified::Late).to_string(),
            "who it is could not be settled"
        );
    }

    /// Requirement: a held message is judged once read. Technique: state
    /// transition. Oracle: the spec's header, a broken one ending its sender.
    #[test]
    fn a_held_connection_s_broken_message_ends_it_once_it_is_judged() {
        let mut bus = Bus::new(Monitoring::Refused);
        let peer = bus.held(1000);
        bus.send_bytes(peer, &[b'l', 9, 9, 9, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
            .expect("held, not read");
        bus.broker.identify(peer, Ok(Identity::default()));
        assert!(
            matches!(bus.broker.ended().as_slice(), [(ended, Ending::Violation(_))] if *ended == peer),
            "ended for what it sent"
        );
    }

    #[test]
    fn a_reload_is_answered_once_the_policy_is_handed_in_and_the_next_request_meets_it() {
        // Requirement: ReloadConfig compiles the policy again and what the
        // next request meets is the new one (roadmap M22.37). Technique:
        // state transition. Oracle: dbus-daemon(1), "ReloadConfig";
        // decision 0240's AccessDenied.
        let mut bus = Bus::new(Monitoring::Refused);
        let peer = bus.join(1000);
        let serial = bus
            .send(peer, bus_call("ReloadConfig", Vec::new()))
            .expect("ReloadConfig");
        assert!(bus.take(peer).is_empty(), "answered before the policy came");
        assert!(bus.broker.reload_asked());
        assert!(!bus.broker.reload_asked(), "asked once");
        let quiet = bus_call("ReloadConfig", Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED);
        bus.send(peer, quiet).expect("ReloadConfig without a reply");
        bus.broker.configure(Options {
            ownership: Ownership {
                unlisted: Unlisted::Refused,
                grants: BTreeMap::new(),
            },
            monitoring: Monitoring::Superuser,
            ..options(Monitoring::Refused, false)
        });
        let answered = bus.take(peer);
        assert_eq!(
            answered.len(),
            1,
            "one answer, the quiet one none: {answered:?}"
        );
        assert_eq!(answered[0].reply_serial(), Some(serial));
        assert_eq!(bus.broker.options().monitoring, Monitoring::Superuser);
        assert_eq!(bus.broker.options().guid, GUID, "the bus's GUID stays");
        let refused = bus.ask(
            peer,
            "RequestName",
            vec!["org.atomos.Kept".into(), 0_u32.into()],
        );
        assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
        assert_eq!(
            bus.broker.refused(),
            [(peer, first_text(&refused))],
            "the refusal is said"
        );
        assert!(bus.broker.refused().is_empty(), "said once");
    }

    /// Requirement: `ReloadConfig` takes none and costs a pending reply.
    /// Technique: partition, boundary. Oracle: dbus-daemon(1), decision 0240.
    #[test]
    fn a_reload_with_arguments_or_over_the_budget_is_refused() {
        let mut bus = Bus::limited(
            Monitoring::Refused,
            Limits {
                pending_replies: 1,
                ..Limits::default()
            },
        );
        let peer = bus.join(1000);
        let wrong = bus.ask(peer, "ReloadConfig", vec!["x".into()]);
        assert_eq!(error(&wrong), "org.freedesktop.DBus.Error.InvalidArgs");
        bus.send(peer, bus_call("ReloadConfig", Vec::new()))
            .expect("ReloadConfig");
        let over = bus.ask(peer, "ReloadConfig", Vec::new());
        assert_eq!(error(&over), "org.freedesktop.DBus.Error.LimitsExceeded");
        bus.broker.configure(options(Monitoring::Refused, true));
        assert_eq!(bus.take(peer).len(), 1, "the one waiting answered");
    }

    /// What a step of the model of connections and verdicts does.
    #[derive(Debug, Clone)]
    enum Step {
        /// A connection made, authenticated.
        Connect,
        /// Connection `n` (modulo those made) says Hello.
        Hello(usize),
        /// Connection `n` is judged.
        Identify(usize),
        /// Connection `n` is judged to have no identity.
        Refuse(usize),
        /// Connection `n` hangs up.
        HangUp(usize),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            Just(Step::Connect),
            (0_usize..4).prop_map(Step::Hello),
            (0_usize..4).prop_map(Step::Identify),
            (0_usize..4).prop_map(Step::Refuse),
            (0_usize..4).prop_map(Step::HangUp),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// No Hello is answered before its connection's identity is
        /// settled, over any interleaving of connections, Hellos, verdicts
        /// and hang-ups; and once both came, it is answered exactly once
        /// (research §4.1). Technique: model-based, a brute-force model of
        /// each connection's state. Oracle: the model.
        #[test]
        fn no_hello_is_answered_before_its_connection_is_judged(
            steps in proptest::collection::vec(step(), 1..40)
        ) {
            #[derive(Clone, Copy, Default)]
            #[expect(clippy::struct_excessive_bools, reason = "the model is a connection's facts, each one known or not")]
            struct Model { said: bool, judged: bool, refused: bool, gone: bool, answered: bool, due: bool }
            let mut bus = Bus::new(Monitoring::Refused);
            let mut peers: Vec<(PeerId, Model)> = Vec::new();
            for step in steps {
                match step {
                    Step::Connect => peers.push((bus.held(1000), Model::default())),
                    Step::Hello(n) | Step::Identify(n) | Step::Refuse(n) | Step::HangUp(n)
                        if peers.is_empty() => { let _ = n; }
                    Step::Hello(n) => {
                        let count = peers.len();
                        let (peer, model) = &mut peers[n % count];
                        if !model.said && !model.gone && !model.refused {
                            bus.send(*peer, bus_call("Hello", Vec::new())).expect("held");
                            model.said = true;
                        }
                    }
                    Step::Identify(n) => {
                        let count = peers.len();
                        let (peer, model) = &mut peers[n % count];
                        bus.broker.identify(*peer, Ok(Identity::default()));
                        if !model.gone && !model.refused {
                            model.judged = true;
                        }
                    }
                    Step::Refuse(n) => {
                        let count = peers.len();
                        let (peer, model) = &mut peers[n % count];
                        bus.broker.identify(*peer, Err(Unidentified::Late));
                        if !model.gone && !model.judged {
                            model.refused = true;
                        }
                    }
                    Step::HangUp(n) => {
                        let count = peers.len();
                        let (peer, model) = &mut peers[n % count];
                        bus.broker.hang_up(*peer);
                        model.gone = true;
                    }
                }
                for (peer, model) in &mut peers {
                    let replies = bus
                        .take(*peer)
                        .iter()
                        .filter(|message| message.kind() == Kind::MethodReturn)
                        .count();
                    prop_assert!(replies == 0 || model.judged, "answered before judged");
                    prop_assert!(replies <= 1 && !(replies == 1 && model.answered));
                    model.answered |= replies == 1;
                    // Once said and judged while connected, the answer is due
                    // for good: a hang-up after it takes nothing back.
                    model.due |= model.said && model.judged && !model.gone && !model.refused;
                    prop_assert_eq!(model.answered, model.due);
                    prop_assert_eq!(bus.broker.is_connected(*peer), !model.gone && !model.refused);
                }
                bus.broker.ended();
            }
        }
    }
}
