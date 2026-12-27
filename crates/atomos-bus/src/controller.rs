// SPDX-License-Identifier: Apache-2.0

//! The controller: what the bus's launcher and its broker say to each
//! other over the socket pair the launcher starts the broker with (roadmap
//! M22.37), as `dbus-broker-launch` and `dbus-broker` speak over theirs.
//!
//! **D-Bus messages, on `atomos-dbus`'s codec, peer to peer.** The pair is
//! a D-Bus connection without a bus between its ends
//! (`atomos_dbus::peer_to_peer`): the launcher's end authenticates the
//! broker's as any server does, and each says what it has to say as a
//! signal of [`INTERFACE`] on [`PATH`]. No second format: the codec every
//! atomos process speaks, read and checked in full, its descriptors -- the
//! listening socket, a connection's pidfd -- passed with the message that
//! names them.
//!
//! **One closed set, versioned.** [`Command`] is every message the
//! launcher sends, [`Report`] every one the broker sends; anything else --
//! another interface, member or signature -- is refused by its reader
//! ([`Error`]), and the end that reads it ends: the two are one program,
//! shipped together, and a message neither writes is a fault. The
//! interface's name carries its version, `2`; a change to the set is a new
//! interface, never a message read two ways.
//!
//! | Message | From | Says |
//! |---|---|---|
//! | `Start(h, s, s, POLICY)` | launcher | the listening socket, the GUID's 32 hexadecimal digits, the machine's ID (`""` for none) and the policy; sent once, first |
//! | `Configure(POLICY)` | launcher | the policy compiled again ([`Broker::configure`](crate::broker::Broker::configure)) |
//! | `Identified(t, a(ass))` | launcher | a connection's identity: its unit's slices and name, or none |
//! | `Unidentified(t, s)` | launcher | a connection that has none, and why |
//! | `ActivationStarted(s)` | launcher | an activatable name's start ran to its end: the name is its unit's to take |
//! | `ActivationFailed(s, s, b, s)` | launcher | an activatable name's start failed: the name, the error what waited for it is answered with, whether that error is systemd's relayed (true) or the launcher's own ([`COINED`], false), and its text |
//! | `Connected(t, u, h)` | broker | a connection accepted: its number, its user and its process's pidfd, to be judged |
//! | `ReloadAsked()` | broker | a `ReloadConfig` asked for the policy to be compiled again |
//! | `ActivationAsked(s)` | broker | an activatable name nobody owns is waited for: to be started |
//!
//! `POLICY` is `(sb a{sau} (tttttttt) as)`: who may monitor the bus
//! (`refused`, `superuser`, `permitted`), whether a name the policy does
//! not list is permitted, the names listed with the users that may own
//! each, the bus's budgets -- each connection's outbox's bytes and
//! descriptors, its match rules, its pending replies, its names, how many
//! milliseconds it may stall, then the connections one user may hold and
//! the longest message the bus takes --, and the names the bus may start
//! (interface version 2, decision 0240 amended 2026-12-26, and decision
//! 0228 amended 2026-12-26: the last three are new, and the activation's
//! three messages; version 1 had neither).
//!
//! **Nothing in flight fills a socket.** The broker asks a name's start
//! only while no earlier start of it is unanswered, and the launcher
//! answers every start it is asked, started or failed: at most one ask and
//! one answer a name are in flight, of at most `atomos_dbus::service::MOST`
//! names. What the kernel charges a socket's buffer for each message
//! ([`charged`]) -- the data rounded up by the allocator and the kernel's
//! own heads, some 2.3 KiB for the longest of them ([`LONGEST_REPORT`]) --
//! keeps every start in flight within half the 208 KiB a socket's buffer
//! holds by default (`net.core.wmem_default`); the broker's reports in
//! flight, every connection awaiting its verdict among them
//! (`crate::event_loop::AWAITING`), stay below the whole of it, so that
//! neither end waits to write while the other does.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::rc::Rc;
use std::time::Duration;

use atomos_bus_policy::{Ownership, Unlisted};
use atomos_dbus::authentication::Guid;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ErrorName;
use atomos_dbus::service;
use atomos_dbus::signature::Type;
use atomos_dbus::specified;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_peer::unit::Placement;

use crate::broker::{Failed, Instance, Limits, Monitoring, Options, PeerId};
use crate::identity::Identity;

/// The controller's interface, its version in its name.
pub const INTERFACE: atomos_namespace::ReverseDomainName =
    atomos_namespace::name!("Bus", "Controller2");

/// The object every controller message is a signal of.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Bus", "Controller");

/// The longest `ActivationAsked`, `ActivationStarted` or
/// `ActivationFailed`, with its header, in bytes: a name of at most 255
/// bytes, an error's name of as many and a text the launcher cuts to
/// [`LONGEST_TEXT`] bytes.
pub const LONGEST_REPORT: usize = 1376;

/// The errors the launcher coins as a start fails, the one names an
/// `ActivationFailed` carries that are not relayed: the name not the
/// launcher's to start, the start not asked or ended other than done, and
/// its owner not come in time.
pub const COINED: [ReverseDomainName; 3] = [
    specified::SERVICE_UNKNOWN,
    specified::SPAWN_FAILED,
    specified::TIMED_OUT,
];

/// The longest text of an `ActivationFailed`, in bytes: what the launcher
/// says beyond is cut at a character's end.
pub const LONGEST_TEXT: usize = 640;

/// The default buffer of a socket, `net.core.wmem_default`: 212 992 bytes.
const SOCKET_BUFFER: usize = 212_992;

/// What the kernel charges a socket's buffer for a message of `length`
/// bytes sent on a stream socket of the local family: the data and the
/// shared information beside it, which the allocator rounds up to a power
/// of two, and the buffer's head -- `SKB_TRUESIZE` of Linux 6.12 on
/// x86-64, `struct skb_shared_info` 320 bytes and `struct sk_buff` 256 as
/// aligned.
#[must_use]
pub const fn charged(length: usize) -> usize {
    (length + 320).next_power_of_two() + 256
}

// Every name's start asked, and every one answered, at once takes at most
// half a socket's buffer either way.
const _: () = assert!(service::MOST * charged(LONGEST_REPORT) <= SOCKET_BUFFER / 2);

/// What the launcher compiles and the broker is held to: who may monitor
/// the bus, who may own which name, and each connection's budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Who may monitor the bus.
    pub monitoring: Monitoring,
    /// Who may own which name.
    pub ownership: Ownership,
    /// What each connection may hold of the bus.
    pub limits: Limits,
    /// The names the bus may start, `atomos_dbus::service::MOST` at most.
    pub activatable: BTreeSet<String>,
}

impl Policy {
    /// The policy `options` hold.
    #[must_use]
    pub fn of(options: &Options) -> Self {
        Self {
            monitoring: options.monitoring,
            ownership: options.ownership.clone(),
            limits: options.limits,
            activatable: options.activatable.clone(),
        }
    }

    /// The options of the bus `instance` under this policy.
    #[must_use]
    pub fn options(self, instance: Instance) -> Options {
        Options {
            guid: instance.guid,
            machine_id: instance.machine_id,
            monitoring: self.monitoring,
            ownership: self.ownership,
            limits: self.limits,
            activatable: self.activatable,
            own_uid: instance.own_uid,
            own_pid: instance.own_pid,
        }
    }

    /// `options` held to this policy instead of theirs.
    #[must_use]
    pub fn applied(self, options: Options) -> Options {
        Options {
            monitoring: self.monitoring,
            ownership: self.ownership,
            limits: self.limits,
            activatable: self.activatable,
            ..options
        }
    }
}

/// What the launcher tells the broker.
#[derive(Debug)]
pub enum Command {
    /// The bus to serve: sent once, first.
    Start {
        /// The listening socket.
        listener: OwnedFd,
        /// The bus's GUID.
        guid: Guid,
        /// The machine's ID, where it is known.
        machine_id: Option<String>,
        /// The policy.
        policy: Policy,
    },
    /// The policy, compiled again.
    Configure(Policy),
    /// Who a connection is.
    Identified {
        /// The connection.
        peer: PeerId,
        /// Its identity.
        identity: Identity,
    },
    /// A connection that has no identity, and why: it is refused.
    Unidentified {
        /// The connection.
        peer: PeerId,
        /// Why, as the launcher's judgment said it.
        why: String,
    },
    /// An activatable name's start ran to its end: what waits for it
    /// waits on for its owner.
    ActivationStarted {
        /// The name.
        name: String,
    },
    /// An activatable name's start failed: what waited for it answered
    /// with the error `error` saying `text`.
    ActivationFailed {
        /// The name.
        name: String,
        /// The error's name: the launcher's own, one of [`COINED`], or
        /// systemd's as the launcher read it, read off the controller's
        /// wire by D-Bus's grammar of one and relayed as it came (decision
        /// 0319).
        error: Failed,
        /// What it says.
        text: String,
    },
}

/// What the broker tells the launcher.
#[derive(Debug)]
pub enum Report {
    /// A connection accepted, to be judged.
    Connected {
        /// The connection.
        peer: PeerId,
        /// Its user, as its socket said.
        uid: u32,
        /// Its process's pidfd, shared with the broker's own credentials
        /// of the connection: lent to the send that reports it, never
        /// copied (the broker's filter refuses the `fcntl` a copy takes,
        /// decision 0139).
        pidfd: Rc<OwnedFd>,
    },
    /// A `ReloadConfig` asked for the policy to be compiled again.
    ReloadAsked,
    /// An activatable name nobody owns is waited for: to be started.
    ActivationAsked {
        /// The name.
        name: String,
    },
}

/// A controller message that is none of the set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A message that is not a signal of the controller's interface and
    /// object.
    #[error("the message is no signal of {INTERFACE} on {PATH}")]
    Foreign,
    /// A member the set does not have, from the end that sent it.
    #[error("{0} is no member the controller's set has from that end")]
    Member(String),
    /// A member's arguments other than its signature says, or a value out
    /// of its range.
    #[error("{0}'s arguments are not the controller's")]
    Arguments(&'static str),
    /// A message the controller's codec could not make or read.
    #[error("the message could not be made or read")]
    Message(#[source] atomos_dbus::message::Error),
    /// A value the codec could not make.
    #[error("a value of the message could not be made")]
    Value(#[source] atomos_dbus::value::Error),
}

impl Command {
    /// The message that says it.
    ///
    /// # Errors
    ///
    /// [`Error::Message`] where a name in it breaks its grammar.
    pub fn message(self) -> Result<Message, Error> {
        let (member, body, fds) = match self {
            Self::Start {
                listener,
                guid,
                machine_id,
                policy,
            } => (
                "Start",
                vec![
                    Value::UnixFd(0),
                    guid.to_string().into(),
                    machine_id.unwrap_or_default().into(),
                    policy_value(&policy)?,
                ],
                vec![listener],
            ),
            Self::Configure(policy) => ("Configure", vec![policy_value(&policy)?], Vec::new()),
            Self::Identified { peer, identity } => (
                "Identified",
                vec![peer.get().into(), placement_value(identity.unit.as_ref())?],
                Vec::new(),
            ),
            Self::Unidentified { peer, why } => (
                "Unidentified",
                vec![peer.get().into(), why.into()],
                Vec::new(),
            ),
            Self::ActivationStarted { name } => {
                ("ActivationStarted", vec![name.into()], Vec::new())
            }
            Self::ActivationFailed { name, error, text } => (
                "ActivationFailed",
                vec![
                    name.into(),
                    error.word().into(),
                    Value::Boolean(matches!(error, Failed::Relayed(_))),
                    text.into(),
                ],
                Vec::new(),
            ),
        };
        signal(member, body, fds)
    }

    /// The command `message` says.
    ///
    /// # Errors
    ///
    /// [`Error`] for a message that is none of the launcher's -- an
    /// `ActivationFailed` whose error is no error's name among them.
    #[expect(
        clippy::disallowed_methods,
        reason = "the error's name an `ActivationFailed` carries is read off the controller's wire, \
                  the launcher's relayed (decision 0319)"
    )]
    pub fn read(mut message: Message) -> Result<Self, Error> {
        let member = member(&message)?;
        let mut fds = message.take_fds();
        let body = message.body().map_err(Error::Message)?;
        match (member.as_str(), body) {
            (
                "Start",
                [
                    Value::UnixFd(0),
                    Value::String(guid),
                    Value::String(machine),
                    policy,
                ],
            ) if fds.len() == 1 => {
                let guid = Guid::read(guid).map_err(|_| Error::Arguments("Start"))?;
                let policy = read_policy(policy).ok_or(Error::Arguments("Start"))?;
                Ok(Self::Start {
                    listener: fds.remove(0),
                    guid,
                    machine_id: (!machine.is_empty()).then(|| machine.clone()),
                    policy,
                })
            }
            ("Configure", [policy]) if fds.is_empty() => read_policy(policy)
                .map(Self::Configure)
                .ok_or(Error::Arguments("Configure")),
            ("Identified", [Value::Uint64(peer), unit]) if fds.is_empty() => {
                let identity = read_identity(unit).ok_or(Error::Arguments("Identified"))?;
                Ok(Self::Identified {
                    peer: PeerId::new(*peer),
                    identity,
                })
            }
            ("Unidentified", [Value::Uint64(peer), Value::String(why)]) if fds.is_empty() => {
                Ok(Self::Unidentified {
                    peer: PeerId::new(*peer),
                    why: why.clone(),
                })
            }
            ("ActivationStarted", [Value::String(name)]) if fds.is_empty() => {
                Ok(Self::ActivationStarted { name: name.clone() })
            }
            (
                "ActivationFailed",
                [
                    Value::String(name),
                    Value::String(error),
                    Value::Boolean(relayed),
                    Value::String(text),
                ],
            ) if fds.is_empty() => {
                let error = if *relayed {
                    ErrorName::read(error).map(Failed::Relayed).ok()
                } else {
                    COINED
                        .into_iter()
                        .find(|coined| coined.word() == error)
                        .map(Failed::Coined)
                }
                .ok_or(Error::Arguments("ActivationFailed"))?;
                Ok(Self::ActivationFailed {
                    name: name.clone(),
                    error,
                    text: text.clone(),
                })
            }
            ("Start", _) => Err(Error::Arguments("Start")),
            ("Configure", _) => Err(Error::Arguments("Configure")),
            ("Identified", _) => Err(Error::Arguments("Identified")),
            ("Unidentified", _) => Err(Error::Arguments("Unidentified")),
            ("ActivationStarted", _) => Err(Error::Arguments("ActivationStarted")),
            ("ActivationFailed", _) => Err(Error::Arguments("ActivationFailed")),
            _ => Err(Error::Member(member)),
        }
    }
}

impl Report {
    /// The message that says it, declaring the descriptors it lends
    /// ([`Report::fds`]) and carrying none.
    ///
    /// # Errors
    ///
    /// [`Error::Message`] where it cannot be made.
    pub fn message(&self) -> Result<Message, Error> {
        match self {
            Self::Connected { peer, uid, .. } => signal(
                "Connected",
                vec![peer.get().into(), (*uid).into(), Value::UnixFd(0)],
                Vec::new(),
            )
            .map(|signal| signal.lending(1)),
            Self::ReloadAsked => signal("ReloadAsked", Vec::new(), Vec::new()),
            Self::ActivationAsked { name } => {
                signal("ActivationAsked", vec![name.as_str().into()], Vec::new())
            }
        }
    }

    /// The descriptors its message lends, in the order its `h` values
    /// index them: what the send borrows
    /// (`PeerConnection::send_lending`).
    #[must_use]
    pub fn fds(&self) -> Vec<BorrowedFd<'_>> {
        match self {
            Self::Connected { pidfd, .. } => vec![pidfd.as_fd()],
            Self::ReloadAsked | Self::ActivationAsked { .. } => Vec::new(),
        }
    }

    /// The report `message` says.
    ///
    /// # Errors
    ///
    /// [`Error`] for a message that is none of the broker's.
    pub fn read(mut message: Message) -> Result<Self, Error> {
        let member = member(&message)?;
        let mut fds = message.take_fds();
        let body = message.body().map_err(Error::Message)?;
        match (member.as_str(), body) {
            ("Connected", [Value::Uint64(peer), Value::Uint32(uid), Value::UnixFd(0)])
                if fds.len() == 1 =>
            {
                Ok(Self::Connected {
                    peer: PeerId::new(*peer),
                    uid: *uid,
                    pidfd: Rc::new(fds.remove(0)),
                })
            }
            ("ReloadAsked", []) if fds.is_empty() => Ok(Self::ReloadAsked),
            ("ActivationAsked", [Value::String(name)]) if fds.is_empty() => {
                Ok(Self::ActivationAsked { name: name.clone() })
            }
            ("Connected", _) => Err(Error::Arguments("Connected")),
            ("ReloadAsked", _) => Err(Error::Arguments("ReloadAsked")),
            ("ActivationAsked", _) => Err(Error::Arguments("ActivationAsked")),
            _ => Err(Error::Member(member)),
        }
    }
}

/// The member of `message`, a signal of the controller's: a signal has a
/// member by the codec's reading of it.
fn member(message: &Message) -> Result<String, Error> {
    let ours = message.kind() == Kind::Signal
        && message
            .interface()
            .is_some_and(|name| **name == *INTERFACE.word())
        && message.path().is_some_and(|path| **path == *PATH);
    message
        .member()
        .filter(|_| ours)
        .map(ToString::to_string)
        .ok_or(Error::Foreign)
}

/// The signal `member` of the controller's, with `body` and `fds`.
fn signal(member: &str, body: Vec<Value>, fds: Vec<OwnedFd>) -> Result<Message, Error> {
    Message::signal(PATH, INTERFACE, member)
        .and_then(|signal| signal.with_body(body))
        .map(|signal| signal.with_fds(fds))
        .map_err(Error::Message)
}

/// The words monitoring is said by, in order.
const MONITORING: [(Monitoring, &str); 3] = [
    (Monitoring::Refused, "refused"),
    (Monitoring::Superuser, "superuser"),
    (Monitoring::Permitted, "permitted"),
];

/// `policy` as a value of `POLICY`.
fn policy_value(policy: &Policy) -> Result<Value, Error> {
    let monitoring = MONITORING
        .iter()
        .find(|(monitoring, _)| *monitoring == policy.monitoring)
        .map_or("refused", |(_, word)| word);
    let grants = policy
        .ownership
        .grants
        .iter()
        .map(|(name, users)| {
            let users: Vec<Value> = users.iter().copied().map(Value::from).collect();
            Array::new(Type::Uint32, users).map(|users| (Value::from(name.as_str()), users.into()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::Value)?;
    let limits = &policy.limits;
    let budget = Value::Struct(
        [
            limits.outbox_bytes,
            limits.outbox_fds,
            limits.match_rules,
            limits.pending_replies,
            limits.names,
        ]
        .into_iter()
        .map(|count| Value::Uint64(u64::try_from(count).unwrap_or(u64::MAX)))
        .chain([Value::Uint64(
            u64::try_from(limits.stall.as_millis()).unwrap_or(u64::MAX),
        )])
        .chain(
            [limits.connections, limits.longest_message]
                .into_iter()
                .map(|count| Value::Uint64(u64::try_from(count).unwrap_or(u64::MAX))),
        )
        .collect(),
    );
    let grants = Array::dictionary(Type::String, Type::Array(Box::new(Type::Uint32)), grants)
        .map_err(Error::Value)?;
    let names = policy
        .activatable
        .iter()
        .map(|name| Value::from(name.as_str()))
        .collect();
    let activatable = Array::new(Type::String, names).map_err(Error::Value)?;
    Ok(Value::Struct(vec![
        monitoring.into(),
        (policy.ownership.unlisted == Unlisted::Permitted).into(),
        grants.into(),
        budget,
        activatable.into(),
    ]))
}

/// A value of `POLICY` read: `None` for any other.
fn read_policy(value: &Value) -> Option<Policy> {
    let [monitoring, unlisted, grants, budget, activatable] = value.fields()? else {
        return None;
    };
    let activatable: BTreeSet<String> = array(activatable)?
        .items()
        .iter()
        .map(|name| name.string().map(ToOwned::to_owned))
        .collect::<Option<_>>()?;
    if activatable.len() > service::MOST {
        return None;
    }
    let monitoring = MONITORING
        .iter()
        .find(|(_, word)| Some(*word) == monitoring.string())
        .map(|(monitoring, _)| *monitoring)?;
    let permitted = boolean(unlisted)?;
    let mut listed = BTreeMap::new();
    for entry in array(grants)?.items() {
        let Value::DictEntry(entry) = entry else {
            return None;
        };
        let (name, users) = &**entry;
        let users: Option<BTreeSet<u32>> = array(users)?.items().iter().map(uint32).collect();
        listed.insert(name.string()?.to_owned(), users?);
    }
    let counts: Option<Vec<u64>> = budget.fields()?.iter().map(uint64).collect();
    let [
        outbox_bytes,
        outbox_fds,
        match_rules,
        pending_replies,
        names,
        stall,
        connections,
        longest_message,
    ] = counts?[..]
    else {
        return None;
    };
    let size = |count: u64| usize::try_from(count).ok();
    Some(Policy {
        monitoring,
        ownership: Ownership {
            unlisted: if permitted {
                Unlisted::Permitted
            } else {
                Unlisted::Refused
            },
            grants: listed,
        },
        limits: Limits {
            outbox_bytes: size(outbox_bytes)?,
            outbox_fds: size(outbox_fds)?,
            match_rules: size(match_rules)?,
            pending_replies: size(pending_replies)?,
            names: size(names)?,
            stall: Duration::from_millis(stall),
            connections: size(connections)?,
            longest_message: size(longest_message)?,
        },
        activatable,
    })
}

/// `value`'s truth, where it is a boolean.
const fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Boolean(truth) => Some(*truth),
        _ => None,
    }
}

/// `value`'s number, where it is a `u`.
const fn uint32(value: &Value) -> Option<u32> {
    match value {
        Value::Uint32(number) => Some(*number),
        _ => None,
    }
}

/// `value`'s number, where it is a `t`.
const fn uint64(value: &Value) -> Option<u64> {
    match value {
        Value::Uint64(number) => Some(*number),
        _ => None,
    }
}

/// `value`'s array, where it is one.
const fn array(value: &Value) -> Option<&Array> {
    match value {
        Value::Array(array) => Some(array),
        _ => None,
    }
}

/// A unit's placement, or none, as `a(ass)`: an array of one or none.
fn placement_value(unit: Option<&Placement>) -> Result<Value, Error> {
    let element = Type::Struct(vec![Type::Array(Box::new(Type::String)), Type::String]);
    let items = unit
        .into_iter()
        .map(|placement| {
            let slices: Vec<Value> = placement
                .slices
                .iter()
                .map(|slice| Value::from(slice.as_str()))
                .collect();
            Array::new(Type::String, slices)
                .map(|slices| Value::Struct(vec![slices.into(), placement.unit.as_str().into()]))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::Value)?;
    Array::new(element, items)
        .map(Value::from)
        .map_err(Error::Value)
}

/// An identity read from its unit, a value of `a(ass)` with no unit or
/// one: `None` for no such value or more than one unit.
fn read_identity(value: &Value) -> Option<Identity> {
    match array(value)?.items() {
        [] => Some(Identity { unit: None }),
        [unit] => {
            let [slices, Value::String(name)] = unit.fields()? else {
                return None;
            };
            let slices = array(slices)?.items().iter();
            let slices: Option<Vec<String>> = slices
                .map(|slice| slice.string().map(ToOwned::to_owned))
                .collect();
            Some(Identity {
                unit: Some(Placement {
                    slices: slices?,
                    unit: name.clone(),
                }),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_bus_policy::{Ownership, Scope, Unlisted};
    use atomos_dbus::authentication::Guid;
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ErrorName;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_peer::unit::Placement;
    use proptest::prelude::*;

    use super::{Command, Error, INTERFACE, PATH, Policy, Report};
    use crate::broker::{Failed, Instance, Limits, Monitoring, Options, PeerId};
    use crate::identity::Identity;

    /// A descriptor to pass: one end of a pair.
    fn descriptor() -> OwnedFd {
        OwnedFd::from(std::os::unix::net::UnixStream::pair().expect("a pair").0)
    }

    /// `message` as the other end reads it: written, read back whole, and
    /// its descriptors attached.
    fn carried(mut message: Message) -> Message {
        let bytes = message.encode(NonZeroU32::MIN).expect("written");
        let fds = message.take_fds();
        let mut read = Message::read(&bytes).expect("read");
        read.attach(fds).expect("attached");
        read
    }

    /// A policy with something in every part of it.
    fn policy() -> Policy {
        Policy {
            monitoring: Monitoring::Superuser,
            ownership: Ownership {
                unlisted: Unlisted::Refused,
                grants: BTreeMap::from([
                    (
                        "org.freedesktop.NetworkManager".to_owned(),
                        BTreeSet::from([0]),
                    ),
                    ("org.atomos.Two".to_owned(), BTreeSet::from([0, 1000])),
                ]),
            },
            limits: Limits {
                outbox_fds: 3,
                ..Limits::session()
            },
            activatable: BTreeSet::from([
                "ca.desrt.dconf".to_owned(),
                "org.gtk.GLib.PACRunner".to_owned(),
            ]),
        }
    }

    #[test]
    fn every_command_is_read_as_it_was_written() {
        // Requirement: one closed set on the codec (roadmap M22.37).
        // Technique: round trip. Oracle: the command written.
        let Command::Start {
            guid,
            machine_id,
            policy: started,
            ..
        } = Command::read(carried(
            Command::Start {
                listener: descriptor(),
                guid: Guid::new([9; 16]),
                machine_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
                policy: policy(),
            }
            .message()
            .expect("Start"),
        ))
        .expect("read")
        else {
            panic!("not Start")
        };
        assert_eq!(guid, Guid::new([9; 16]));
        assert_eq!(
            machine_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(started, policy());
        let Command::Start { machine_id, .. } = Command::read(carried(
            Command::Start {
                listener: descriptor(),
                guid: Guid::new([9; 16]),
                machine_id: None,
                policy: policy(),
            }
            .message()
            .expect("Start"),
        ))
        .expect("read") else {
            panic!("not Start")
        };
        assert_eq!(machine_id, None, "no machine's ID is none");
        assert!(matches!(
            Command::read(carried(Command::Configure(policy()).message().expect("Configure"))),
            Ok(Command::Configure(configured)) if configured == policy()
        ));
        for identity in [
            Identity::default(),
            Identity {
                unit: Some(Placement {
                    slices: vec!["user.slice".to_owned(), "user-1000.slice".to_owned()],
                    unit: "session-2.scope".to_owned(),
                }),
            },
        ] {
            let read = Command::read(carried(
                Command::Identified {
                    peer: PeerId::new(7),
                    identity: identity.clone(),
                }
                .message()
                .expect("Identified"),
            ));
            assert!(
                matches!(&read, Ok(Command::Identified { peer, identity: read }) if *peer == PeerId::new(7) && *read == identity),
                "{read:?}"
            );
        }
        assert!(matches!(
            Command::read(carried(
                Command::Unidentified {
                    peer: PeerId::new(8),
                    why: "gone".to_owned()
                }
                .message()
                .expect("Unidentified")
            )),
            Ok(Command::Unidentified { peer, why }) if peer == PeerId::new(8) && why == "gone"
        ));
    }

    /// Requirement: the launcher's answers to a start are read as written
    /// (decision 0228, amended 2026-12-26). Technique: round trip, each
    /// member. Oracle: the command written.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test plays an error's name the launcher read off systemd's wire (decision 0319)"
    )]
    fn every_answer_to_a_start_is_read_as_it_was_written() {
        assert!(matches!(
            Command::read(carried(
                Command::ActivationStarted {
                    name: "ca.desrt.dconf".to_owned(),
                }
                .message()
                .expect("ActivationStarted")
            )),
            Ok(Command::ActivationStarted { name }) if name == "ca.desrt.dconf"
        ));
        assert!(matches!(
            Command::read(carried(
                Command::ActivationFailed {
                    name: "ca.desrt.dconf".to_owned(),
                    error: Failed::Relayed(
                        ErrorName::read("org.freedesktop.systemd1.NoSuchUnit").expect("a name")
                    ),
                    text: "Unit dconf@1000.service not found.".to_owned(),
                }
                .message()
                .expect("ActivationFailed")
            )),
            Ok(Command::ActivationFailed { name, error: Failed::Relayed(error), text })
                if name == "ca.desrt.dconf"
                    && error == "org.freedesktop.systemd1.NoSuchUnit"
                    && text == "Unit dconf@1000.service not found."
        ));
        // Each name the launcher coins reads back as its own, never as a
        // relayed one.
        for coined in super::COINED {
            assert!(matches!(
                Command::read(carried(
                    Command::ActivationFailed {
                        name: "ca.desrt.dconf".to_owned(),
                        error: Failed::Coined(coined),
                        text: "it failed".to_owned(),
                    }
                    .message()
                    .expect("ActivationFailed")
                )),
                Ok(Command::ActivationFailed { error: Failed::Coined(read), .. }) if read == coined
            ));
        }
    }

    /// Requirement: the broker's reports are read as written, descriptor
    /// and all (roadmap M22.37). Technique: partition, each member.
    /// Oracle: the writer's own message.
    #[test]
    fn every_report_is_read_as_it_was_written() {
        let report = Report::Connected {
            peer: PeerId::new(3),
            uid: 1000,
            pidfd: Rc::new(descriptor()),
        };
        let message = report.message().expect("Connected");
        assert_eq!((message.unix_fds(), message.fds().len()), (1, 0), "lent");
        // What the write hands over: the kernel's copy of the lent one.
        let lent: Vec<OwnedFd> = report
            .fds()
            .into_iter()
            .map(|fd| fd.try_clone_to_owned().expect("a copy"))
            .collect();
        let read = Report::read(carried(message.with_fds(lent)));
        assert!(
            matches!(read, Ok(Report::Connected { peer, uid: 1000, .. }) if peer == PeerId::new(3))
        );
        assert!(matches!(
            Report::read(carried(Report::ReloadAsked.message().expect("ReloadAsked"))),
            Ok(Report::ReloadAsked)
        ));
        let asked = Report::ActivationAsked {
            name: "ca.desrt.dconf".to_owned(),
        };
        assert!(asked.fds().is_empty());
        assert!(matches!(
            Report::read(carried(asked.message().expect("ActivationAsked"))),
            Ok(Report::ActivationAsked { name }) if name == "ca.desrt.dconf"
        ));
    }

    /// A signal of the controller's `member` with `body` and `fds`.
    fn ours(member: &str, body: Vec<Value>, fds: usize) -> Message {
        carried(
            Message::signal(PATH, INTERFACE, member)
                .and_then(|signal| signal.with_body(body))
                .map(|signal| signal.with_fds((0..fds).map(|_| descriptor()).collect()))
                .expect("a signal"),
        )
    }

    #[test]
    fn a_message_of_no_part_of_the_set_is_refused_by_its_reader() {
        // Requirement: anything but the set is refused (one closed set).
        // Technique: partition over what a message may be. Oracle: the
        // set's table in the module's documentation.
        for foreign in [
            Message::signal("/elsewhere", INTERFACE, "Start").expect("a signal"),
            // The former version's interface is no part of the set.
            Message::signal(PATH, atomos_namespace::name!("Bus", "Controller1"), "Start")
                .expect("a signal"),
            Message::method_call(PATH, "Start")
                .and_then(|call| call.with_interface(INTERFACE))
                .expect("a call"),
        ] {
            assert_eq!(
                Command::read(carried(foreign)).map(|_| ()),
                Err(Error::Foreign)
            );
        }
        assert_eq!(
            Command::read(ours("Connected", Vec::new(), 0)).map(|_| ()),
            Err(Error::Member("Connected".to_owned())),
            "the broker's member from the launcher"
        );
        assert_eq!(
            Report::read(ours("Start", Vec::new(), 0)).map(|_| ()),
            Err(Error::Member("Start".to_owned())),
            "the launcher's member from the broker"
        );
        for member in [
            "Start",
            "Configure",
            "Identified",
            "Unidentified",
            "ActivationStarted",
            "ActivationFailed",
        ] {
            assert_eq!(
                Command::read(ours(member, vec![Value::Uint32(1)], 0)).map(|_| ()),
                Err(Error::Arguments(match member {
                    "Start" => "Start",
                    "Configure" => "Configure",
                    "Identified" => "Identified",
                    "Unidentified" => "Unidentified",
                    "ActivationStarted" => "ActivationStarted",
                    _ => "ActivationFailed",
                })),
                "{member}"
            );
        }
        for member in ["Connected", "ReloadAsked", "ActivationAsked"] {
            assert_eq!(
                Report::read(ours(member, vec![Value::Uint32(1)], 1)).map(|_| ()),
                Err(Error::Arguments(match member {
                    "Connected" => "Connected",
                    "ReloadAsked" => "ReloadAsked",
                    _ => "ActivationAsked",
                })),
                "{member}"
            );
        }
        // A failure whose relayed error is no error's name, and one said
        // to be the launcher's own that the launcher does not coin: the
        // broker could not answer by either.
        for (name, relayed) in [
            ("no error", true),
            ("org.freedesktop.systemd1.NoSuchUnit", false),
        ] {
            assert_eq!(
                Command::read(ours(
                    "ActivationFailed",
                    vec![
                        "o.A".into(),
                        name.into(),
                        Value::Boolean(relayed),
                        "why".into()
                    ],
                    0
                ))
                .map(|_| ()),
                Err(Error::Arguments("ActivationFailed")),
                "{name}"
            );
        }
        // A GUID that is none, and a policy of another shape.
        let start = |guid: &str, policy: Value| {
            Command::read(ours(
                "Start",
                vec![Value::UnixFd(0), guid.into(), "".into(), policy],
                1,
            ))
            .map(|_| ())
        };
        assert_eq!(
            start("not a guid", Value::Boolean(true)),
            Err(Error::Arguments("Start"))
        );
        assert_eq!(
            start(&Guid::new([1; 16]).to_string(), Value::Boolean(true)),
            Err(Error::Arguments("Start"))
        );
        assert_eq!(
            Command::read(ours(
                "Identified",
                vec![Value::Uint64(1), Value::Boolean(true)],
                0
            ))
            .map(|_| ()),
            Err(Error::Arguments("Identified"))
        );
    }

    /// Requirement: a command of the set whose arguments are of another
    /// shape is refused, part by part (one closed set). Technique:
    /// partition, each part of `POLICY` and of a unit made wrong once.
    /// Oracle: the signatures in the module's documentation.
    #[test]
    fn a_command_whose_arguments_are_of_another_shape_is_refused() {
        let Ok(Value::Struct(good)) = super::policy_value(&policy()) else {
            panic!("a policy is a struct")
        };
        let with = |index: usize, part: Value| {
            let mut fields = good.clone();
            fields[index] = part;
            Value::Struct(fields)
        };
        let array = |element: Type, items: Vec<Value>| {
            Value::from(Array::new(element, items).expect("an array"))
        };
        let users = |element: Type, items: Vec<Value>| {
            Array::dictionary(
                Type::String,
                Type::Array(Box::new(element.clone())),
                vec![("x".into(), array(element, items))],
            )
            .map(Value::from)
            .expect("a dictionary")
        };
        let numbered = Array::dictionary(
            Type::Uint32,
            Type::Array(Box::new(Type::Uint32)),
            vec![(1_u32.into(), array(Type::Uint32, vec![2_u32.into()]))],
        )
        .map(Value::from)
        .expect("a dictionary");
        let unnested =
            Array::dictionary(Type::String, Type::Uint32, vec![("x".into(), 1_u32.into())])
                .map(Value::from)
                .expect("a dictionary");
        for wrong in [
            Value::Struct(good[..3].to_vec()),
            with(0, "nobody".into()),
            with(1, 1_u32.into()),
            with(2, 1_u32.into()),
            with(2, array(Type::String, vec!["x".into()])),
            with(2, unnested),
            with(2, users(Type::String, vec!["y".into()])),
            with(2, numbered),
            with(3, 1_u32.into()),
            with(3, Value::Struct(vec![Value::Uint64(1); 5])),
            with(3, Value::Struct(vec!["x".into(); 6])),
            with(4, 1_u32.into()),
            with(4, array(Type::Uint32, vec![1_u32.into()])),
            with(
                4,
                array(
                    Type::String,
                    (0..=atomos_dbus::service::MOST)
                        .map(|index| format!("o.N{index}").into())
                        .collect(),
                ),
            ),
        ] {
            assert_eq!(
                Command::read(ours("Configure", vec![wrong.clone()], 0)).map(|_| ()),
                Err(Error::Arguments("Configure")),
                "{wrong:?}"
            );
        }
        assert_eq!(
            Command::read(ours("Configure", Vec::new(), 0)).map(|_| ()),
            Err(Error::Arguments("Configure"))
        );
        let unit = |fields: Vec<Value>| Value::Struct(fields);
        let slices = || array(Type::String, vec!["system.slice".into()]);
        for units in [
            array(
                Type::Struct(vec![Type::String, Type::String]),
                vec![unit(vec!["a".into(), "b".into()])],
            ),
            array(
                Type::Struct(vec![Type::Array(Box::new(Type::String)), Type::Uint32]),
                vec![unit(vec![slices(), 1_u32.into()])],
            ),
            array(
                Type::Struct(vec![Type::Array(Box::new(Type::Uint32)), Type::String]),
                vec![unit(vec![
                    array(Type::Uint32, vec![1_u32.into()]),
                    "b".into(),
                ])],
            ),
            array(
                Type::Struct(vec![Type::Array(Box::new(Type::String)), Type::String]),
                vec![
                    unit(vec![slices(), "a.service".into()]),
                    unit(vec![slices(), "b.service".into()]),
                ],
            ),
        ] {
            assert_eq!(
                Command::read(ours("Identified", vec![Value::Uint64(1), units.clone()], 0))
                    .map(|_| ()),
                Err(Error::Arguments("Identified")),
                "{units:?}"
            );
        }
    }

    /// Requirement: what is in flight between the bus's two processes
    /// never fills the controller's socket (the module's documentation;
    /// decision 0228's amendment of 2026-12-26). Technique: boundary value
    /// analysis, the longest name, error and text, every start and every
    /// connection awaiting its verdict in flight at once. Oracle: the
    /// kernel's charge of a message ([`super::charged`]) against the
    /// default buffer of a socket, 212 992 bytes.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test plays an error's name of the longest the launcher may relay (decision 0319)"
    )]
    fn what_is_in_flight_stays_below_a_socket_s_buffer() {
        let written = |message: Result<Message, super::Error>| {
            message
                .and_then(|message| {
                    message
                        .encode(NonZeroU32::MAX)
                        .map_err(super::Error::Message)
                })
                .expect("written")
                .len()
        };
        let element = |letter: char| format!("{letter}{}", "a".repeat(62));
        let longest_name = [element('a'), element('b'), element('c'), element('d')].join(".");
        assert_eq!(longest_name.len(), 255);
        let failed = written(
            Command::ActivationFailed {
                name: longest_name.clone(),
                error: Failed::Relayed(ErrorName::read(&longest_name).expect("an error's name")),
                text: "x".repeat(super::LONGEST_TEXT),
            }
            .message(),
        );
        let started = written(
            Command::ActivationStarted {
                name: longest_name.clone(),
            }
            .message(),
        );
        let asked = written(Report::ActivationAsked { name: longest_name }.message());
        for length in [failed, started, asked] {
            assert!(length <= super::LONGEST_REPORT, "{length}");
        }
        // The kernel's charge, at the allocator's steps.
        assert_eq!(super::charged(1), 512 + 256);
        assert_eq!(super::charged(super::LONGEST_REPORT), 2048 + 256);
        // From the broker: every connection's report awaiting its verdict,
        // every name's start asked and one reload, at once.
        let (pidfd, _) = UnixStream::pair().expect("a pair");
        let connected = written(
            Report::Connected {
                peer: PeerId::new(u64::MAX),
                uid: u32::MAX,
                pidfd: Rc::new(OwnedFd::from(pidfd)),
            }
            .message(),
        );
        let reload = written(Report::ReloadAsked.message());
        let from_broker = crate::event_loop::AWAITING * super::charged(connected)
            + atomos_dbus::service::MOST * super::charged(asked)
            + super::charged(reload);
        assert!(from_broker < super::SOCKET_BUFFER, "{from_broker}");
        // From the launcher: every start answered at once within half.
        let answered = atomos_dbus::service::MOST * super::charged(failed.max(started));
        assert!(answered <= super::SOCKET_BUFFER / 2, "{answered}");
    }

    /// Requirement: every refusal says its cause (§5d rule 22). Technique:
    /// partition, one of each variant. Oracle: the text.
    #[test]
    fn every_refusal_says_why() {
        for (error, said) in [
            (
                Error::Foreign,
                "the message is no signal of de.ts13.atomos.Bus.Controller2 on \
                 /de/ts13/atomos/Bus/Controller",
            ),
            (
                Error::Member("X".to_owned()),
                "X is no member the controller's set has from that end",
            ),
            (
                Error::Arguments("Start"),
                "Start's arguments are not the controller's",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }

    /// Requirement: a policy carries the options' policy whole, and leaves
    /// the instance alone. Technique: round trip. Oracle: the options.
    #[test]
    fn a_policy_is_the_options_it_was_taken_from_and_held_to() {
        let options = Options::of(
            Scope::System,
            Instance {
                guid: Guid::new([2; 16]),
                machine_id: None,
                own_uid: 102,
                own_pid: 7,
            },
        );
        let taken = Policy::of(&options);
        assert_eq!(taken.monitoring, Monitoring::Superuser);
        assert_eq!(
            taken.options(Instance {
                guid: options.guid,
                machine_id: None,
                own_uid: 102,
                own_pid: 7,
            }),
            options
        );
        let applied = policy().applied(options.clone());
        assert_eq!(applied.ownership, policy().ownership);
        assert_eq!((applied.guid, applied.own_uid), (options.guid, 102));
        assert_eq!(applied.monitoring, Monitoring::Superuser);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Any policy is read back as it was written. Technique: property,
        /// round trip. Oracle: the policy written.
        #[test]
        fn any_policy_is_read_back_as_written(
            monitoring in prop_oneof![
                Just(Monitoring::Refused),
                Just(Monitoring::Superuser),
                Just(Monitoring::Permitted),
            ],
            permitted in any::<bool>(),
            grants in proptest::collection::btree_map(
                "[a-z]{1,8}\\.[a-z]{1,8}",
                proptest::collection::btree_set(any::<u32>(), 0..4),
                0..6,
            ),
            counts in proptest::array::uniform7(any::<u32>()),
            stall in any::<u32>(),
            activatable in proptest::collection::btree_set("[a-z]{1,8}\\.[A-Z][a-z]{0,8}", 0..atomos_dbus::service::MOST),
        ) {
            let policy = Policy {
                monitoring,
                ownership: Ownership {
                    unlisted: if permitted { Unlisted::Permitted } else { Unlisted::Refused },
                    grants,
                },
                limits: Limits {
                    outbox_bytes: counts[0] as usize,
                    outbox_fds: counts[1] as usize,
                    match_rules: counts[2] as usize,
                    pending_replies: counts[3] as usize,
                    names: counts[4] as usize,
                    stall: Duration::from_millis(u64::from(stall)),
                    connections: counts[5] as usize,
                    longest_message: counts[6] as usize,
                },
                activatable,
            };
            let read = Command::read(carried(Command::Configure(policy.clone()).message().expect("written")));
            prop_assert!(matches!(read, Ok(Command::Configure(read)) if read == policy));
        }
    }
}
