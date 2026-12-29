// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus`: `bus/services.c`, `bus/bus.c`, `bus/dispatch.c`; the driver's answers and errors
//! read and rewritten, no line translated, and where `dbus-daemon` and `dbus-broker` differ the
//! choice and its reason said below.
//!
//! The bus's own object, `/org/freedesktop/DBus` of the connection
//! `org.freedesktop.DBus`: its interface of the same name ("Message Bus
//! Messages" of the D-Bus Specification 0.43), `Monitoring`, `Properties`,
//! `Introspectable` and `Peer`.
//!
//! Each method holds its arguments to its signature, and refuses what is
//! not its with the spec's error: `InvalidArgs` for arguments of another
//! shape or a name of no grammar, `NameHasNoOwner` for a connection that is
//! not there, `UnknownMethod` and `UnknownInterface` for what the bus does
//! not have -- the very error `xdg-desktop-portal` falls back on, where any
//! other breaks its look-up of an app -- and `AccessDenied` for what the
//! asker may not do. The answers follow `dbus-daemon` and
//! `dbus-broker` where they agree, and say where they do not:
//!
//! - `GetConnectionCredentials` says `ProcessFD` -- a descriptor of the
//!   process itself, which polkit 124 and later check a caller by instead
//!   of a number another process may take after it -- to a connection that
//!   takes descriptors.
//! - `AddMatch` refuses `eavesdrop='true'`: watching messages to others is
//!   `BecomeMonitor`'s, and that is whoever the bus lets monitor it
//!   ([`super::Monitoring`]).
//! - `StartServiceByName` of an activatable name ([`super::Options::activatable`],
//!   decision 0228, amended 2026-12-26) answers `ALREADY_RUNNING` where it
//!   is owned, and otherwise waits for its start as a message to it waits
//!   ([`super::activation`]): `SUCCESS` once its owner comes, the start's
//!   error where it fails. Every other name -- one owned and one that is
//!   no name among them -- is answered `ServiceUnknown`, as both
//!   references answer a name no service file names: they look for the
//!   name's activation before its owner, and read no name's syntax (the
//!   differential tests found the bus answering an owned name
//!   `ALREADY_RUNNING`, and one that is no name `InvalidArgs`,
//!   2026-12-22). Its flags are read and passed over, as both references
//!   pass them over.
//! - `UpdateActivationEnvironment` is refused `AccessDenied` on every bus:
//!   what a service is started with is its unit's, and a session's
//!   environment the typed list its units are written from (01-sessionunits
//!   item 4), which no caller changes -- where `dbus-daemon` lets the
//!   bus's own user and root set it for every service it starts.
//! - `ReloadConfig` asks whoever drives the broker -- its launcher, over
//!   the controller -- to compile the bus's policy again, and is answered
//!   once the new policy is handed in ([`Broker::configure`]), as
//!   `dbus-broker` answers it once its launcher has: a call made after the
//!   answer meets the new policy. A connection holds at most as many
//!   waiting as it may wait for replies ([`super::Limits::pending_replies`]).
//! - `RequestName` is held to the bus's policy's `own` rules
//!   ([`atomos_bus_policy`]), refused with `AccessDenied`, as `dbus-daemon`
//!   holds it to its configuration's; and `RequestName`,
//!   `AddMatch` and `BecomeMonitor` to the connection's budget
//!   ([`super::Limits`]), refused with `LimitsExceeded`, as both references
//!   refuse a name or a rule too many.

use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use atomos_bus_policy::{Groups, Principal as PolicyPrincipal};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::BusName;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{self, NAME_HAS_NO_OWNER};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;

use super::activation::Waiting;
use super::outbox::{Charge, Frame};
use super::peer::{Peer, State};
use super::principal::Principal;
use super::{Broker, LONGEST_MATCH_RULE, Monitoring, Named, PeerId};
use crate::names::Flags;

/// What the bus says of itself when introspected.
const INTROSPECTION: &str = include_str!("../../data/org.freedesktop.DBus.xml");

/// The bus's own name and interface: [`specified::BUS`]'s text, which the
/// dispatch matches what a call names against, as each below.
const BUS: &str = specified::BUS.word();

/// The bus's interface every peer has: [`specified::PEER`]'s text.
const PEER: &str = specified::PEER.word();

/// The bus's interface that says what it is, as text.
const INTROSPECTABLE: &str = specified::INTROSPECTABLE.word();

/// The bus's interface of its properties, as text.
const PROPERTIES: &str = specified::PROPERTIES.word();

/// The bus's interface a connection monitors it by, as text.
const MONITORING: &str = specified::MONITORING.word();

/// The interfaces the bus has besides its own, which its `Interfaces`
/// property lists.
const INTERFACES: [&str; 1] = [MONITORING];

/// What the bus does that a client may ask of it, which its `Features`
/// property lists: it writes every header anew, without a field the spec
/// does not name, and with the sender it knows.
const FEATURES: [&str; 1] = ["HeaderFiltering"];

/// A method's refusal: the error's name, and what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Refusal {
    name: ReverseDomainName,
    text: String,
}

impl Refusal {
    /// The refusal `name`, saying `text`.
    fn new(name: ReverseDomainName, text: impl Into<String>) -> Self {
        Self {
            name,
            text: text.into(),
        }
    }

    /// `InvalidArgs`, saying `text`.
    fn invalid(text: impl Into<String>) -> Self {
        Self::new(specified::INVALID_ARGS, text)
    }
}

/// What `StartServiceByName` answers for an activatable name that has an
/// owner: the specification's `DBUS_START_REPLY_ALREADY_RUNNING`.
const ALREADY_RUNNING: u32 = 2;

/// What a method answers: its reply's values and the descriptors they
/// index, or its refusal.
type Answer = Result<(Vec<Value>, Vec<Rc<OwnedFd>>), Refusal>;

/// A method's answer of `values` and no descriptor.
#[expect(
    clippy::unnecessary_wraps,
    reason = "every method answers an Answer, this one of values alone"
)]
fn values(values: Vec<Value>) -> Answer {
    Ok((values, Vec::new()))
}

/// The connection a name a method is asked about stands for.
#[derive(Debug, Clone, Copy)]
enum Owner<'a> {
    /// The bus itself.
    Bus,
    /// A connection, and what the bus holds of it.
    Peer(PeerId, &'a Peer),
}

impl Broker {
    /// The method call `call` of `sender`'s connection to the bus,
    /// answered.
    pub(super) fn driver(&mut self, sender: &Principal, call: &Message) {
        let peer = sender.connection;
        if call.kind() != Kind::MethodCall {
            // A signal or a reply to the bus: the bus calls nobody, and
            // hears how a start failed from whoever drives it
            // (`Broker::activation_failed`); systemd's `ActivationFailure`
            // on the system bus is 07-busimages1's.
            return;
        }
        let member = call.member().map_or("", |member| &**member);
        let interface = call
            .interface()
            .map_or_else(|| interface_of(member), |interface| &**interface);
        if member == "Hello" && interface == BUS {
            self.hello(peer, call);
            return;
        }
        if member == "ReloadConfig" && interface == BUS && call.unix_fds() == 0 {
            self.reload(peer, call);
            return;
        }
        if call.unix_fds() > 0 {
            self.answer(
                peer,
                call,
                Err(Refusal::new(
                    specified::FAILED,
                    "the bus takes no descriptors",
                )),
            );
            return;
        }
        if member == "StartServiceByName" && interface == BUS {
            self.start_service(sender, call);
            return;
        }
        let answer = match interface {
            BUS => self.bus_method(peer, call, member),
            MONITORING if member == "BecomeMonitor" => {
                self.become_monitor(peer, call);
                return;
            }
            PROPERTIES => property(call, member),
            INTROSPECTABLE if member == "Introspect" => {
                arguments(call, "").and_then(|()| values(vec![INTROSPECTION.into()]))
            }
            PEER => self.peer_method(call, member),
            MONITORING | INTROSPECTABLE => Err(unknown_method(member)),
            other => Err(Refusal::new(
                specified::UNKNOWN_INTERFACE,
                format!("the bus has no interface {other}"),
            )),
        };
        self.answer(peer, call, answer);
    }

    /// A method call of `peer` without a destination: one of the bus's
    /// `org.freedesktop.DBus.Peer`, as `dbus-broker` answers it, every
    /// connection being a peer of the bus.
    pub(super) fn peer_interface(&mut self, peer: PeerId, call: &Message) {
        let member = call.member().map_or("", |member| &**member);
        let answer = match call.interface().map(|interface| &**interface) {
            None | Some(PEER) => self.peer_method(call, member),
            Some(_) => Err(unknown_method(member)),
        };
        self.answer(peer, call, answer);
    }

    /// The bus's `message` to `peer`, as [`Broker::send`], with `fds` --
    /// descriptors the bus keeps -- shared with it, the message declaring
    /// them ([`Message::lending`]).
    pub(super) fn send_sharing(
        &mut self,
        peer: PeerId,
        message: Result<Message, atomos_dbus::message::Error>,
        fds: Vec<Rc<OwnedFd>>,
    ) -> Option<()> {
        let message = message.and_then(|message| message.with_sender(BUS));
        let mut message = message.ok()?;
        let serial = self.next_serial();
        let frame = if fds.is_empty() {
            Self::frame(&mut message, serial)?
        } else {
            message = message.lending(fds.len());
            Frame::new(message.encode(serial).ok()?, fds)
        };
        // The bus answers a connection that has not said Hello yet, too:
        // its Hello's refusal. A connection gone -- the owner a name was
        // lost by as it left -- is told nothing, and a monitor is shown it
        // either way: after the connection's copy is posted, so that a
        // monitor's copy charges nothing before the descriptors lent to
        // the connection are, as `answer` found they may be.
        let told = self
            .peers
            .get(&peer)
            .is_some_and(|recipient| !recipient.is_monitor());
        if told {
            self.post(peer, frame.clone(), &Charge::Bus);
        }
        self.watch(&message, &frame, &Charge::Bus);
        told.then_some(())
    }

    /// `answer` sent to `peer` for its call `call`, where it waits for one.
    fn answer(&mut self, peer: PeerId, call: &Message, answer: Answer) {
        match answer {
            // A descriptor lent is charged to the caller's user, by its own
            // doing, as long as its outbox holds it: beyond what that user
            // may hold, the call is refused.
            Ok((_, fds)) if super::expects_reply(call) && !self.lends(peer, fds.len()) => {
                let (name, text) = super::DESCRIPTORS_WAITING;
                self.refuse(peer, call, name, text);
            }
            Ok((body, fds)) => {
                if super::expects_reply(call) {
                    let reply =
                        Message::method_return(call).and_then(|reply| reply.with_body(body));
                    self.send_sharing(peer, reply, fds);
                }
            }
            Err(refusal) => self.refuse(peer, call, refusal.name, &refusal.text),
        }
    }

    /// `Hello`: the connection's unique name, then the bus's
    /// `NameOwnerChanged` and its `NameAcquired`, as `dbus-broker` says
    /// them after the reply -- the order of every change of owner.
    fn hello(&mut self, peer: PeerId, call: &Message) {
        let welcoming = self
            .peers
            .get_mut(&peer)
            .filter(|connection| matches!(connection.state, State::Welcoming));
        let refusal = match (welcoming, arguments(call, "")) {
            (None, _) => Refusal::new(specified::FAILED, "Hello was said already"),
            (Some(_), Err(refusal)) => refusal,
            (Some(connection), Ok(())) => {
                connection.state = State::Registered;
                self.welcome(peer, call);
                return;
            }
        };
        self.answer(peer, call, Err(refusal));
    }

    /// `ReloadConfig`: the policy to be compiled again, and the call
    /// answered once it is ([`Broker::configure`]).
    fn reload(&mut self, peer: PeerId, call: &Message) {
        let limit = self.options.limits.pending_replies;
        let waiting = self
            .reloads
            .iter()
            .filter(|(waiting, _)| *waiting == peer)
            .count();
        let refusal = match arguments(call, "") {
            Err(refusal) => refusal,
            Ok(()) if waiting >= limit => limits_exceeded(format!(
                "the connection waits for {limit} reloads of the configuration, as many as it may"
            )),
            Ok(()) => {
                let reply = super::expects_reply(call)
                    .then(|| Message::method_return(call).ok())
                    .flatten();
                self.reloads.push((peer, reply));
                self.reload_asked = true;
                return;
            }
        };
        self.answer(peer, call, Err(refusal));
    }

    /// `StartServiceByName`: `ALREADY_RUNNING` for an activatable name
    /// that has an owner; for one that has none, the call waits for its
    /// start, as a message to it waits ([`super::activation`]), answered
    /// `SUCCESS` once its owner comes; `ServiceUnknown` for any other name.
    /// What waits counts to `sender`, the principal that asked the start.
    fn start_service(&mut self, sender: &Principal, call: &Message) {
        let peer = sender.connection;
        let name = text(call, 0);
        let refusal = match arguments(call, "su") {
            Err(refusal) => refusal,
            Ok(()) if !self.options.activatable.contains(&name) => Refusal::new(
                specified::SERVICE_UNKNOWN,
                format!(
                    "the name {name:?} is not activatable: no service file of the bus names it"
                ),
            ),
            Ok(()) if self.names.owner(&name).is_some() => {
                self.answer(peer, call, values(vec![Value::Uint32(ALREADY_RUNNING)]));
                return;
            }
            Ok(()) => {
                let waiting = Waiting::Request {
                    sender: sender.clone(),
                    serial: call.serial().unwrap_or(NonZeroU32::MIN),
                    reply: super::expects_reply(call)
                        .then(|| Message::method_return(call).ok())
                        .flatten(),
                };
                let limits = self.options.limits;
                match self.activations.wait(&name, waiting, &limits) {
                    Ok(()) => return,
                    Err(refused) => limits_exceeded(refused.0.text(&name)),
                }
            }
        };
        self.answer(peer, call, Err(refusal));
    }

    /// `peer`, registered by its `Hello`, told its unique name.
    fn welcome(&mut self, peer: PeerId, call: &Message) {
        let unique = peer.unique_name();
        self.answer(peer, call, values(vec![unique.as_str().into()]));
        self.owner_changed(&unique, "", &unique);
        self.signal(Some(peer), "NameAcquired", vec![unique.as_str().into()]);
    }

    /// A method of the interface `org.freedesktop.DBus`: names and their
    /// owners here, the rest in [`Broker::connection_method`].
    fn bus_method(&mut self, peer: PeerId, call: &Message, member: &str) -> Answer {
        match member {
            "RequestName" => {
                arguments(call, "su")?;
                let name = well_known(text(call, 0))?;
                self.may_own(peer, &name)?;
                let flags = Flags::from_bits_truncate(number(call, 1));
                let (requested, change) = self.names.request(peer, &name, flags);
                if let Some(change) = change {
                    self.announce(&change);
                }
                values(vec![Value::Uint32(requested.code())])
            }
            "ReleaseName" => {
                arguments(call, "s")?;
                let name = well_known(text(call, 0))?;
                let (released, change) = self.names.release(peer, &name);
                if let Some(change) = change {
                    self.announce(&change);
                }
                values(vec![Value::Uint32(released.code())])
            }
            "UpdateActivationEnvironment" => {
                arguments(call, "a{ss}")?;
                Err(Refusal::new(
                    specified::ACCESS_DENIED,
                    "the bus's activation environment is no caller's to change: a service is \
                     started with what its unit says, a session's environment from the typed \
                     list its units are written by (decision 0228, amended 2026-12-26)",
                ))
            }
            "NameHasOwner" => {
                arguments(call, "s")?;
                let owned = self.owner(&text(call, 0))?.is_some();
                values(vec![Value::Boolean(owned)])
            }
            "ListNames" => {
                arguments(call, "")?;
                let mut names = vec![BUS.to_owned()];
                names.extend(
                    self.peers
                        .iter()
                        .filter(|(_, connection)| connection.is_registered())
                        .map(|(id, _)| id.unique_name()),
                );
                names.extend(self.names.owned().map(str::to_owned));
                values(vec![strings(names)])
            }
            "ListActivatableNames" => {
                arguments(call, "")?;
                let mut names = vec![BUS.to_owned()];
                names.extend(self.options.activatable.iter().cloned());
                values(vec![strings(names)])
            }
            "GetNameOwner" => {
                arguments(call, "s")?;
                let name = text(call, 0);
                let owner = match self.owner(&name)?.ok_or_else(|| no_owner(&name))? {
                    Owner::Bus => BUS.to_owned(),
                    Owner::Peer(owner, _) => owner.unique_name(),
                };
                values(vec![owner.into()])
            }
            "ListQueuedOwners" => {
                arguments(call, "s")?;
                let name = text(call, 0);
                let queue: Vec<String> = match self.owner(&name)?.ok_or_else(|| no_owner(&name))? {
                    Owner::Bus => vec![BUS.to_owned()],
                    Owner::Peer(owner, _) if name.starts_with(':') => vec![owner.unique_name()],
                    Owner::Peer(..) => self.names.queue(&name).map(PeerId::unique_name).collect(),
                };
                values(vec![strings(queue)])
            }
            other => self.connection_method(peer, call, other),
        }
    }

    /// A method of the interface `org.freedesktop.DBus` about a connection
    /// -- its match rules, who it is -- or the bus itself.
    fn connection_method(&mut self, peer: PeerId, call: &Message, member: &str) -> Answer {
        match member {
            "AddMatch" => {
                arguments(call, "s")?;
                let rule = rule(&text(call, 0))?;
                if rule.asks_to_eavesdrop() {
                    return Err(Refusal::new(
                        specified::ACCESS_DENIED,
                        "the bus lets nobody eavesdrop: monitoring is BecomeMonitor's",
                    ));
                }
                if self.rules.count(peer) >= self.options.limits.match_rules {
                    return Err(limits_exceeded(format!(
                        "the connection holds {} match rules, as many as it may",
                        self.options.limits.match_rules
                    )));
                }
                self.rules.add(peer, rule);
                values(Vec::new())
            }
            "RemoveMatch" => {
                arguments(call, "s")?;
                let rule = rule(&text(call, 0))?;
                if !self.rules.remove(peer, &rule) {
                    return Err(Refusal::new(
                        specified::MATCH_RULE_NOT_FOUND,
                        "the connection has no such match rule",
                    ));
                }
                values(Vec::new())
            }
            "GetConnectionUnixUser" => {
                arguments(call, "s")?;
                let own = self.options.own_uid;
                let uid =
                    self.credential(&text(call, 0), own, |credentials| Some(credentials.uid))?;
                values(vec![Value::Uint32(uid)])
            }
            "GetConnectionUnixProcessID" => {
                arguments(call, "s")?;
                let own = self.options.own_pid;
                let pid = self.credential(&text(call, 0), own, |credentials| credentials.pid)?;
                values(vec![Value::Uint32(pid)])
            }
            "GetConnectionCredentials" => {
                arguments(call, "s")?;
                self.credentials(peer, &text(call, 0))
            }
            "GetAdtAuditSessionData" => {
                arguments(call, "s")?;
                let name = text(call, 0);
                self.owner(&name)?.ok_or_else(|| no_owner(&name))?;
                Err(Refusal::new(
                    specified::ADT_AUDIT_DATA_UNKNOWN,
                    "the bus knows no Solaris audit data",
                ))
            }
            "GetConnectionSELinuxSecurityContext" => {
                arguments(call, "s")?;
                let name = text(call, 0);
                self.owner(&name)?.ok_or_else(|| no_owner(&name))?;
                Err(Refusal::new(
                    specified::SELINUX_SECURITY_CONTEXT_UNKNOWN,
                    "the bus knows no SELinux context",
                ))
            }
            "GetId" => {
                arguments(call, "")?;
                values(vec![self.options.guid.to_string().into()])
            }
            other => Err(unknown_method(other)),
        }
    }

    /// Whether `peer` may ask for `name`: one the bus's policy lets own
    /// it, and the names it holds fewer than its budget,
    /// or `name` among them already.
    ///
    /// # Errors
    ///
    /// `AccessDenied` for a name the policy keeps from its user,
    /// `LimitsExceeded` for a name too many.
    fn may_own(&self, peer: PeerId, name: &str) -> Result<(), Refusal> {
        let none = Groups::default();
        let (uid, groups) = self
            .peers
            .get(&peer)
            .map_or((u32::MAX, &none), |connection| {
                (connection.credentials.uid, &connection.credentials.gids)
            });
        let principal = PolicyPrincipal { uid, groups };
        let decision = self.options.policy.own(principal, name);
        if !decision.allows() {
            return Err(Refusal::new(
                specified::ACCESS_DENIED,
                format!(
                    "the connection {} of {principal} may not own the name {name}: the bus's \
                     policy denies it, by {decision}",
                    peer.unique_name()
                ),
            ));
        }
        let limit = self.options.limits.names;
        if !self.names.holds(peer, name) && self.names.held_by(peer) >= limit {
            return Err(limits_exceeded(format!(
                "the connection owns or waits for {limit} names, as many as it may"
            )));
        }
        Ok(())
    }

    /// The connection `name` stands for: the bus, a connection, or none.
    ///
    /// # Errors
    ///
    /// `InvalidArgs` for a name of no grammar.
    fn owner(&self, name: &str) -> Result<Option<Owner<'_>>, Refusal> {
        BusName::read(name).map_err(|_| Refusal::invalid(format!("{name:?} is no bus name")))?;
        if name == BUS {
            return Ok(Some(Owner::Bus));
        }
        let peer = if name.starts_with(':') {
            PeerId::of(name)
        } else {
            self.names.owner(name)
        };
        Ok(peer.and_then(|peer| {
            self.peers
                .get(&peer)
                .filter(|connection| connection.is_registered())
                .map(|connection| Owner::Peer(peer, connection))
        }))
    }

    /// A credential of the connection `name` stands for: `own` of the bus,
    /// `of` of a connection.
    ///
    /// # Errors
    ///
    /// `InvalidArgs` for a name of no grammar, `NameHasNoOwner` for one of
    /// nobody, and `Failed` for a credential the bus does not know.
    fn credential(
        &self,
        name: &str,
        own: u32,
        of: impl Fn(&super::Credentials) -> Option<u32>,
    ) -> Result<u32, Refusal> {
        let known = match self.owner(name)?.ok_or_else(|| no_owner(name))? {
            Owner::Bus => Some(own),
            Owner::Peer(_, connection) => of(&connection.credentials),
        };
        known.ok_or_else(|| {
            Refusal::new(
                specified::UNIX_PROCESS_ID_UNKNOWN,
                format!("the bus does not know that of {name}"),
            )
        })
    }

    /// `GetConnectionCredentials` of `name`, asked by `asker`.
    fn credentials(&self, asker: PeerId, name: &str) -> Answer {
        let mut entries: Vec<(Value, Value)> = Vec::new();
        let mut fds = Vec::new();
        let mut entry = |key: &str, value: Value| {
            entries.push((key.into(), Value::Variant(Box::new(value))));
        };
        match self.owner(name)?.ok_or_else(|| no_owner(name))? {
            Owner::Bus => {
                entry("UnixUserID", Value::Uint32(self.options.own_uid));
                entry("ProcessID", Value::Uint32(self.options.own_pid));
            }
            Owner::Peer(_, connection) => {
                let takes_fds = self.peers.get(&asker).is_some_and(|asker| asker.unix_fds);
                let credentials = &connection.credentials;
                entry("UnixUserID", Value::Uint32(credentials.uid));
                let groups = credentials
                    .gids
                    .as_slice()
                    .iter()
                    .copied()
                    .map(Value::Uint32)
                    .collect();
                entry(
                    "UnixGroupIDs",
                    Array::new(Type::Uint32, groups).map_or(Value::Uint32(0), Value::from),
                );
                if let Some(pid) = credentials.pid {
                    entry("ProcessID", Value::Uint32(pid));
                }
                // The descriptor is the bus's to keep, and shared with the
                // answer, never copied: the write hands the asker the
                // kernel's copy, which stays open after the bus has let
                // its own go ([`super::outbox`]).
                if let Some(pidfd) = credentials.pidfd.as_ref().filter(|_| takes_fds) {
                    entry("ProcessFD", Value::UnixFd(0));
                    fds.push(Rc::clone(pidfd));
                }
            }
        }
        let dictionary = Array::dictionary(Type::String, Type::Variant, entries)
            .map_or(Value::Uint32(0), Value::from);
        Ok((vec![dictionary], fds))
    }

    /// A method of `org.freedesktop.DBus.Peer`.
    fn peer_method(&self, call: &Message, member: &str) -> Answer {
        match member {
            "Ping" => arguments(call, "").and_then(|()| values(Vec::new())),
            "GetMachineId" => {
                arguments(call, "")?;
                let id = self.options.machine_id.clone().ok_or_else(|| {
                    Refusal::new(specified::FAILED, "the bus was not told the machine's ID")
                })?;
                values(vec![id.into()])
            }
            other => Err(unknown_method(other)),
        }
    }

    /// `BecomeMonitor`: `peer` watches the bus from now on, where the bus
    /// lets it -- its reply first, then its names and rules let go, its
    /// calls answered, and its unique name said to be gone, as `dbus-daemon`
    /// says a monitor leaves the bus.
    fn become_monitor(&mut self, peer: PeerId, call: &Message) {
        let rules = arguments(call, "asu").and_then(|()| self.monitor_rules(peer, call));
        let rules = match rules {
            Ok(rules) => rules,
            Err(refusal) => {
                self.answer(peer, call, Err(refusal));
                return;
            }
        };
        self.answer(peer, call, values(Vec::new()));
        let unique = peer.unique_name();
        self.rules.remove_all(peer);
        for (caller, serial) in self.pending.gone(peer) {
            self.refuse_to(
                caller,
                serial,
                Named::Coined(specified::NO_REPLY),
                "the connection called became a monitor without replying",
            );
        }
        for change in self.names.release_all(peer) {
            self.announce(&change);
        }
        self.signal(Some(peer), "NameLost", vec![unique.as_str().into()]);
        self.peers
            .entry(peer)
            .and_modify(|connection| connection.state = State::Monitor(rules));
        self.owner_changed(&unique, &unique, "");
    }

    /// The rules `BecomeMonitor` asks to watch by, where the bus lets
    /// `peer` monitor it.
    fn monitor_rules(&self, peer: PeerId, call: &Message) -> Result<Vec<MatchRule>, Refusal> {
        let uid = self
            .peers
            .get(&peer)
            .map(|connection| connection.credentials.uid);
        let allowed = match self.options.monitoring {
            Monitoring::Refused => false,
            Monitoring::Superuser => uid == Some(0),
            Monitoring::Permitted => true,
        };
        if !allowed {
            return Err(Refusal::new(
                specified::ACCESS_DENIED,
                "this bus lets this connection not monitor it",
            ));
        }
        if number(call, 1) != 0 {
            return Err(Refusal::invalid("BecomeMonitor takes no flags"));
        }
        let body = call.body().unwrap_or_default();
        let texts = body
            .first()
            .and_then(Value::array)
            .map_or(&[][..], Array::items);
        let limit = self.options.limits.match_rules;
        if texts.len() > limit {
            return Err(limits_exceeded(format!(
                "a monitor may watch by {limit} match rules, not {}",
                texts.len()
            )));
        }
        texts
            .iter()
            .map(|text| rule(text.string().unwrap_or_default()))
            .collect()
    }
}

/// A method of `org.freedesktop.DBus.Properties` on the bus.
fn property(call: &Message, member: &str) -> Answer {
    let (signature, interface) = match member {
        "Get" => ("ss", text(call, 0)),
        "GetAll" => ("s", text(call, 0)),
        "Set" => ("ssv", text(call, 0)),
        other => return Err(unknown_method(other)),
    };
    arguments(call, signature)?;
    let properties = [
        ("Features", strings(FEATURES.map(str::to_owned).to_vec())),
        (
            "Interfaces",
            strings(INTERFACES.map(str::to_owned).to_vec()),
        ),
    ];
    if interface != BUS {
        return Err(Refusal::new(
            specified::UNKNOWN_INTERFACE,
            format!("the bus has no properties of {interface}"),
        ));
    }
    if member == "GetAll" {
        let entries = properties
            .into_iter()
            .map(|(name, value)| (name.into(), Value::Variant(Box::new(value))))
            .collect();
        let dictionary = Array::dictionary(Type::String, Type::Variant, entries)
            .map_or(Value::Uint32(0), Value::from);
        return values(vec![dictionary]);
    }
    let wanted = text(call, 1);
    let Some((_, value)) = properties.into_iter().find(|(name, _)| *name == wanted) else {
        return Err(Refusal::new(
            specified::UNKNOWN_PROPERTY,
            format!("the bus has no property {wanted}"),
        ));
    };
    if member == "Set" {
        return Err(Refusal::new(
            specified::PROPERTY_READ_ONLY,
            format!("the property {wanted} is read-only"),
        ));
    }
    values(vec![Value::Variant(Box::new(value))])
}

/// The bus's interface that has `member`, for a call that names none: the
/// spec makes a call's interface optional, and both references look for
/// the member in each of the bus's interfaces. No member is two
/// interfaces'.
fn interface_of(member: &str) -> &'static str {
    match member {
        "Ping" | "GetMachineId" => PEER,
        "Introspect" => INTROSPECTABLE,
        "Get" | "GetAll" | "Set" => PROPERTIES,
        "BecomeMonitor" => MONITORING,
        _ => BUS,
    }
}

/// `call`'s arguments held to `signature`.
///
/// # Errors
///
/// `InvalidArgs` for arguments of another signature.
fn arguments(call: &Message, signature: &str) -> Result<(), Refusal> {
    if call.signature().as_ref() == signature {
        return Ok(());
    }
    Err(Refusal::invalid(format!(
        "the arguments are of the signature {:?}, not {signature:?}",
        call.signature().as_ref()
    )))
}

/// The text argument `index` of `call`, whose signature was held already.
fn text(call: &Message, index: usize) -> String {
    call.body()
        .ok()
        .and_then(|body| body.get(index).and_then(Value::string).map(str::to_owned))
        .unwrap_or_default()
}

/// The number argument `index` of `call`, whose signature was held
/// already.
fn number(call: &Message, index: usize) -> u32 {
    call.body()
        .ok()
        .and_then(|body| body.get(index).and_then(Value::uint32))
        .unwrap_or_default()
}

/// `name`, held to be a well-known name a connection may own.
///
/// # Errors
///
/// `InvalidArgs` for a name of no grammar, a unique name, or the bus's
/// own.
fn well_known(name: String) -> Result<String, Refusal> {
    let read =
        BusName::read(&name).map_err(|_| Refusal::invalid(format!("{name:?} is no bus name")))?;
    if read.is_unique() {
        return Err(Refusal::invalid(format!(
            "{name} is a unique name, the bus's to give"
        )));
    }
    if name == BUS {
        return Err(Refusal::invalid(format!("{name} is the bus's own")));
    }
    Ok(name)
}

/// The match rule `text`.
///
/// # Errors
///
/// `LimitsExceeded` for a text longer than [`LONGEST_MATCH_RULE`], as
/// `dbus-daemon` refuses it; `MatchRuleInvalid`, saying why, for one that
/// is no rule.
fn rule(text: &str) -> Result<MatchRule, Refusal> {
    if text.len() > LONGEST_MATCH_RULE {
        return Err(limits_exceeded(format!(
            "the match rule is {} bytes long, and one may be {LONGEST_MATCH_RULE}",
            text.len()
        )));
    }
    MatchRule::read(text)
        .map_err(|error| Refusal::new(specified::MATCH_RULE_INVALID, atomos_error::said(&error)))
}

/// `LimitsExceeded`, saying `text`.
fn limits_exceeded(text: String) -> Refusal {
    Refusal::new(specified::LIMITS_EXCEEDED, text)
}

/// `NameHasNoOwner` for `name`.
fn no_owner(name: &str) -> Refusal {
    Refusal::new(NAME_HAS_NO_OWNER, format!("the name {name} has no owner"))
}

/// `UnknownMethod` for `member`.
fn unknown_method(member: &str) -> Refusal {
    Refusal::new(
        specified::UNKNOWN_METHOD,
        format!("the bus has no method {member}"),
    )
}

/// An array of `items`, each a text.
fn strings(items: Vec<String>) -> Value {
    let items = items.into_iter().map(Value::from).collect();
    Array::new(Type::String, items).map_or(Value::Uint32(0), Value::from)
}
