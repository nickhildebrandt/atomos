// SPDX-License-Identifier: Apache-2.0

//! The session manager's objects driven by any sequence of messages from
//! the session bus's callers (codequality-r16-4; decision 0209): what each
//! message asks, `atomos_session_manager::interface::handled`, and what
//! the service makes of it, `holding::Holding::heard` -- the service's own
//! holding, giving back and letting go of the inhibitions at the session's
//! bounds, logind's inhibitors kept for them and the messages it sends --,
//! logind standing in, holding each inhibitor it grants until the service
//! drops it, or refusing it as the input says.
//!
//! The input is a run of records. A record's first byte names its sender
//! -- its low four bits one of nine connections, so that together they
//! can fill the session's bound, or none above, as a message the bus
//! stamped no sender on (where such a record leaves, the first
//! connection leaves) -- and, in its high four bits taken modulo 9,
//! what it sends: a message of its own bytes (their length in the next
//! two bytes, little-endian, as many as there are left), `Inhibit` --
//! its flags a byte, the identifier's length twice the next byte and the
//! reason's eight times the one after, so that both bounds are passed,
//! and one more than the low six bits of the byte after that say, up to 64,
//! so that a connection's bound and the session's are reached, logind
//! refusing them where its high bit is set --, `Uninhibit` of the held
//! inhibition the next byte counts to, or of a cookie none holds where its
//! high bit is set, `IsInhibited` of the next byte's flags,
//! `GetInhibitors`, `Introspect` of the manager or of the held inhibition
//! the next byte counts to, a property's `Get` or `GetAll` as the next
//! byte says, a call of the session's end or of the machine's actions --
//! `Logout` with the next byte's mode, `Shutdown`, `Reboot`, `Suspend`,
//! `CanShutdown`, `CanReboot` or `CanSuspend` --, or the bus's word that
//! the sender left. The bus's word read among a record's own bytes is
//! heard as the service hears it.
//!
//! After every message it asserts what the service must hold whatever it
//! is sent: every call is answered -- at once, or by what it asks, whose
//! answer the rest of the service makes -- and nothing else is, the answer
//! to the call it follows, and nothing to send fails to be made (a failure
//! would end the service); every answer and signal written and read back,
//! its body held to its signature; no connection holds more than its
//! bound and the session no more than its own, no identifier and no reason
//! past theirs, every cookie other than 0, a refusal exactly where the
//! bounds and what is held call for one, in the words of that one;
//! an inhibition held for its sender alone, given back only by its holder,
//! and everything a connection held -- and nothing of another's -- let go
//! when it leaves; one `InhibitorAdded` or `InhibitorRemoved` for each
//! inhibition held or let go, then `PropertiesChanged` with what is held
//! off where it changed, and nothing else; logind holding an inhibitor
//! for each inhibition it has a counterpart for and did not refuse, for
//! no inhibition let go, and none once the service ends; what the
//! inhibitions hold off together what `InhibitedActions` answers, to `Get`
//! and to `GetAll`, and `IsInhibited` says; and the paths `GetInhibitors`
//! lists those of the cookies held, each once.
//!
//! Checksums: none.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::rc::Rc;

use atomos_dbus::connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::owner;
use atomos_dbus::specified::{BUS, BUS_PATH, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_journal::Recording;
use atomos_namespace::ReverseDomainName;
use atomos_session_manager::holding::{Heard, Holding, Logind, Rest};
use atomos_session_manager::inhibition::{Flags, Held, Limits, Refusal};
use atomos_session_manager::interface::{self, Handled, INHIBITOR_PREFIX, INTERFACE, NAME, PATH};

/// The connections that send, by a record's low four bits: nine, each
/// holding at most [`Limits::SESSION`]'s 32, so that together they pass
/// the session's 256.
const SENDERS: [&str; 9] = [
    ":1.1", ":1.2", ":1.3", ":1.4", ":1.5", ":1.6", ":1.7", ":1.8", ":1.9",
];

/// `message` written and read back as the wire carries it, its body held
/// to its signature: what the service reads, and what it sends.
fn carried(message: &Message) -> Message {
    let serial = NonZeroU32::MIN;
    let bytes = message
        .encode(serial)
        .expect("a message the service reads or makes is written");
    let read = Message::read(&bytes).expect("what is written reads");
    read.check_body().expect("a body holds to its signature");
    read
}

/// A call of `member` on `path`, of `interface` where one is named, from
/// `sender` where one is, with `body`, as the bus hands it on; none where
/// no such message can be made.
fn call(
    path: &str,
    interface: Option<ReverseDomainName>,
    member: &str,
    sender: Option<&str>,
    body: Vec<Value>,
) -> Option<Message> {
    let mut message = Message::method_call(path, member).ok()?;
    if let Some(interface) = interface {
        message = message.with_interface(interface).ok()?;
    }
    if let Some(sender) = sender {
        message = message.with_sender(sender).ok()?;
    }
    Some(carried(&message.with_body(body).ok()?))
}

/// The bus's word that `sender` left it.
fn left(sender: &str) -> Message {
    let signal = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
        .and_then(|signal| signal.with_sender(BUS.word()))
        .and_then(|signal| signal.with_body(vec![sender.into(), sender.into(), "".into()]))
        .expect("the bus's word");
    carried(&signal)
}

/// The cookie of the held inhibition `index` counts to, or none held.
fn counted_to(held: &Held, index: u8) -> u32 {
    let cookies: Vec<u32> = held.iter().map(|(cookie, _)| cookie).collect();
    if index & 0x80 != 0 || cookies.is_empty() {
        return u32::from(index).wrapping_mul(0x0101_0101) | 0x8000_0000;
    }
    cookies[usize::from(index) % cookies.len()]
}

/// What one record does.
struct Record<'a> {
    /// The messages it sends.
    messages: Vec<Message>,
    /// The records after it.
    rest: &'a [u8],
    /// Its sender, where it leaves the bus.
    leaving: Option<&'a str>,
    /// Whether logind refuses the inhibitors it asks for.
    refusing: bool,
}

/// The first record of `data`; `None` at the end of the input.
fn record<'a>(data: &'a [u8], held: &Held) -> Option<Record<'a>> {
    let (&first, mut rest) = data.split_first()?;
    let sender = SENDERS.get(usize::from(first & 0x0F)).copied();
    let mut next = || {
        let (&byte, after) = rest.split_first()?;
        rest = after;
        Some(byte)
    };
    let manager = |member: &str, body: Vec<Value>| -> Vec<Message> {
        call(PATH, Some(NAME), member, sender, body)
            .into_iter()
            .collect()
    };
    let mut refusing = false;
    let messages: Vec<Message> = match (first >> 4) % 9 {
        0 => {
            let low = next()?;
            let high = next()?;
            let length = usize::from(u16::from_le_bytes([low, high])).min(rest.len());
            let (bytes, after) = rest.split_at(length);
            rest = after;
            Message::read(bytes).into_iter().collect()
        }
        1 => {
            let flags = u32::from(next()?);
            let identifier = "a".repeat(usize::from(next()?) * 2);
            let reason = "r".repeat(usize::from(next()?) * 8);
            let times = next()?;
            refusing = times & 0x80 != 0;
            let times = usize::from(times & 0x3F) + 1;
            let body = vec![
                identifier.as_str().into(),
                0_u32.into(),
                reason.as_str().into(),
                flags.into(),
            ];
            (0..times)
                .flat_map(|_| manager("Inhibit", body.clone()))
                .collect()
        }
        2 => {
            let cookie = counted_to(held, next()?);
            manager("Uninhibit", vec![cookie.into()])
        }
        3 => manager("IsInhibited", vec![u32::from(next()?).into()]),
        4 => manager("GetInhibitors", Vec::new()),
        5 => {
            let index = next()?;
            let path = if index == 0 {
                PATH.to_owned()
            } else {
                format!("{INHIBITOR_PREFIX}{}", counted_to(held, index))
            };
            call(&path, None, "Introspect", sender, Vec::new())
                .into_iter()
                .collect()
        }
        6 => {
            let which = next()?;
            let body = if which & 1 == 0 {
                vec![INTERFACE.into()]
            } else {
                vec![INTERFACE.into(), "InhibitedActions".into()]
            };
            let member = if which & 1 == 0 { "GetAll" } else { "Get" };
            call(PATH, Some(PROPERTIES), member, sender, body)
                .into_iter()
                .collect()
        }
        7 => {
            let which = next()?;
            match which % 7 {
                0 => manager("Logout", vec![u32::from(which >> 3).into()]),
                1 => manager("Shutdown", Vec::new()),
                2 => manager("Reboot", Vec::new()),
                3 => manager("Suspend", Vec::new()),
                4 => manager("CanShutdown", Vec::new()),
                5 => manager("CanReboot", Vec::new()),
                _ => manager("CanSuspend", Vec::new()),
            }
        }
        _ => {
            return Some(Record {
                messages: Vec::new(),
                rest,
                leaving: sender.or(Some(SENDERS[0])),
                refusing,
            });
        }
    };
    Some(Record {
        messages,
        rest,
        leaving: None,
        refusing,
    })
}

/// logind, standing in: the inhibitors it holds, by their numbers, while
/// the service keeps them; refusing each while `refusing`.
#[derive(Default)]
struct Stand {
    /// The inhibitors held.
    holds: Rc<RefCell<BTreeSet<u64>>>,
    /// The inhibitors given so far.
    given: u64,
    /// Whether it refuses.
    refusing: bool,
}

/// An inhibitor of [`Stand`]'s: let go of as it is dropped, as logind
/// lets go of its inhibitor as its descriptor closes.
#[derive(Debug)]
struct Kept {
    /// Its number.
    number: u64,
    /// The inhibitors its logind holds.
    holds: Rc<RefCell<BTreeSet<u64>>>,
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.holds.borrow_mut().remove(&self.number);
    }
}

impl Logind for Stand {
    type Inhibitor = Kept;

    fn inhibit(&mut self, _: &str, _: &str, _: &str) -> Result<Kept, connection::Error> {
        if self.refusing {
            return Err(connection::Error::Unexpected { method: "Inhibit" });
        }
        self.given += 1;
        self.holds.borrow_mut().insert(self.given);
        Ok(Kept {
            number: self.given,
            holds: Rc::clone(&self.holds),
        })
    }
}

/// The bounds held after every message: no connection past its own, the
/// session not past its, no identifier and no reason past theirs, no
/// cookie 0, what is held off together what each inhibition holds; and
/// logind holding an inhibitor for held inhibitions alone, one for each
/// the session keeps one for.
fn bounded(holding: &Holding<Kept>, logind: &Stand) {
    let held = holding.held();
    let limits = Limits::SESSION;
    let mut count = 0;
    let mut together = Flags::NONE;
    let mut holders: BTreeMap<&str, usize> = BTreeMap::new();
    for (cookie, inhibition) in held.iter() {
        count += 1;
        assert_ne!(cookie, 0);
        assert!(inhibition.application.len() <= limits.identifier);
        assert!(inhibition.reason.len() <= limits.reason);
        *holders.entry(inhibition.holder.as_str()).or_default() += 1;
        together = together.union(inhibition.flags);
    }
    assert!(count <= limits.per_session, "{count} in the session");
    for (holder, held_by) in holders {
        assert!(held_by <= limits.per_holder, "{held_by} held by {holder}");
    }
    assert_eq!(held.inhibited(), together);
    for flag in Flags::ALL {
        assert_eq!(held.inhibits(flag), together.meets(flag));
    }
    for cookie in holding.forwarded() {
        assert!(held.get(cookie).is_some(), "logind holds {cookie}, let go");
    }
    assert_eq!(
        logind.holds.borrow().len(),
        holding.forwarded().count(),
        "logind holds what the session does not know of"
    );
}

/// The answer `message`, the reply to `call`, holding what `held` holds
/// where it says it.
fn answered(call: &Message, message: &Message, held: &Held) {
    let answer = carried(message);
    assert!(matches!(answer.kind(), Kind::MethodReturn | Kind::Error));
    assert_eq!(answer.reply_serial(), call.serial());
    if answer.kind() != Kind::MethodReturn {
        return;
    }
    let body = answer.body().expect("a body read");
    match call.member().map(|member| -> &str { member }) {
        Some("GetInhibitors") => {
            let [Value::Array(paths)] = body else {
                panic!("GetInhibitors answers its paths");
            };
            let listed: BTreeSet<u32> = paths
                .items()
                .iter()
                .map(|path| {
                    path.string_or_path()
                        .and_then(interface::cookie_of)
                        .expect("each path an inhibition's")
                })
                .collect();
            assert_eq!(listed.len(), paths.items().len(), "each listed once");
            let cookies: BTreeSet<u32> = held.iter().map(|(cookie, _)| cookie).collect();
            assert_eq!(listed, cookies);
        }
        Some("Get") => {
            let [Value::Variant(actions)] = body else {
                panic!("Get answers a variant");
            };
            assert_eq!(actions.uint32(), Some(held.inhibited().bits()));
        }
        Some("GetAll") => {
            let [Value::Array(properties)] = body else {
                panic!("GetAll answers a dictionary");
            };
            assert_eq!(actions_of(properties), Some(held.inhibited().bits()));
        }
        Some("IsInhibited") => {
            let asked = call
                .body()
                .ok()
                .and_then(|body| body.first()?.uint32())
                .and_then(Flags::of)
                .expect("answered only for flags that name something");
            assert_eq!(
                body.first().and_then(Value::boolean),
                Some(held.inhibits(asked))
            );
        }
        _ => {}
    }
}

/// What `InhibitedActions` holds in `properties`, a dictionary of the
/// interface's properties.
fn actions_of(properties: &Array) -> Option<u32> {
    properties
        .entry("InhibitedActions")
        .and_then(Value::variant)
        .and_then(Value::uint32)
}

/// What a call asked of the inhibitions, as it stood before it was heard.
enum Asked {
    /// An inhibition.
    Inhibit {
        /// For whom.
        holder: String,
        /// Whether logind has a counterpart for what it holds off.
        forwards: bool,
        /// The refusal the bounds call for, in the order they are judged:
        /// none where it is to be held.
        refusal: Option<Refusal>,
    },
    /// An inhibition given back.
    Uninhibit {
        /// Its cookie.
        cookie: u32,
        /// Who gives it back.
        holder: String,
        /// The refusal the inhibitions held call for: none where it is to
        /// be given back.
        refusal: Option<Refusal>,
    },
    /// Nothing of the inhibitions.
    Other,
}

/// The cookies of the inhibitions `signals` add or remove, by `member`, as
/// each signal's path names them.
fn signalled(signals: &[Message], member: &str) -> BTreeSet<u32> {
    signals
        .iter()
        .filter(|signal| signal.member().map(|named| -> &str { named }) == Some(member))
        .map(|signal| {
            let body = signal.body().expect("a body read");
            body.first()
                .and_then(Value::string_or_path)
                .and_then(interface::cookie_of)
                .expect("an inhibition's path")
        })
        .collect()
}

/// What `held` holds, by its cookies, with each one's holder.
fn holders(held: &Held) -> BTreeMap<u32, String> {
    held.iter()
        .map(|(cookie, inhibition)| (cookie, inhibition.holder.clone()))
        .collect()
}

/// What `handled` asks of the inhibitions, `before` being what is held,
/// and the refusal that calls for, worked out from the bounds and what is
/// held alone.
fn asked_of(handled: &Handled, before: &BTreeMap<u32, String>) -> Asked {
    let limits = Limits::SESSION;
    match handled {
        Handled::Inhibit(inhibition) => {
            let by_holder = before
                .values()
                .filter(|holder| **holder == inhibition.holder)
                .count();
            let refusal = if inhibition.application.len() > limits.identifier {
                Some(Refusal::Identifier(limits.identifier))
            } else if inhibition.reason.len() > limits.reason {
                Some(Refusal::Reason(limits.reason))
            } else if before.len() >= limits.per_session {
                Some(Refusal::Session(before.len()))
            } else if by_holder >= limits.per_holder {
                Some(Refusal::Holder(by_holder))
            } else {
                None
            };
            Asked::Inhibit {
                holder: inhibition.holder.clone(),
                forwards: inhibition.flags.logind().is_some(),
                refusal,
            }
        }
        Handled::Uninhibit { cookie, holder } => Asked::Uninhibit {
            cookie: *cookie,
            holder: holder.clone(),
            refusal: match before.get(cookie) {
                None => Some(Refusal::Unknown(*cookie)),
                Some(held_by) if held_by != holder => Some(Refusal::NotTheHolder(*cookie)),
                Some(_) => None,
            },
        },
        _ => Asked::Other,
    }
}

/// `message`, from the session bus, heard as the service hears it --
/// `interface::handled`, then `Holding::heard` over `logind` -- and what
/// it sent and everything held after it.
fn heard(message: &Message, holding: &mut Holding<Kept>, logind: &mut Stand) {
    let handled = interface::handled(message, holding.held())
        .expect("an answer to anything read is made: a failure would end the service");
    let is_call = message.kind() == Kind::MethodCall;
    let before = holders(holding.held());
    let flags_before = holding.held().inhibited();
    let asked = asked_of(&handled, &before);
    let mut journal = Recording::default();
    let heard = holding
        .heard(message, handled, logind, &mut journal)
        .expect("what is sent is made: a failure would end the service");
    let after = holders(holding.held());
    let signals = match heard {
        Heard::Rest(rest) => {
            assert_eq!(before, after, "the rest of the service holds nothing");
            match rest {
                Rest::Signal => {
                    assert!(!is_call, "a call unanswered");
                    assert!(owner::left(message).is_none(), "a leaving unheard");
                }
                Rest::Answer(answer) => {
                    assert!(is_call);
                    answered(message, &answer, holding.held());
                }
                Rest::End(..) | Rest::Can(_) | Rest::Suspend => assert!(is_call),
            }
            bounded(holding, logind);
            return;
        }
        Heard::Inhibitions { sent, left } => {
            for message in &sent {
                carried(message);
            }
            if let Some(name) = left {
                assert!(!is_call);
                let named = owner::left(message).map(|name| AsRef::<str>::as_ref(&name).to_owned());
                assert_eq!(named.as_deref(), Some(name.as_str()));
                assert!(matches!(asked, Asked::Other));
                assert!(after.values().all(|holder| *holder != name), "all let go");
                for (cookie, holder) in &before {
                    assert!(
                        after.contains_key(cookie) || *holder == name,
                        "another's let go"
                    );
                }
                sent
            } else {
                assert!(is_call, "the bus's word taken for a call");
                let mut signals = sent;
                let answer = signals.pop().expect("a call answered");
                answered(message, &answer, holding.held());
                held_as_asked(&asked, (&before, &after), &answer, holding, logind);
                signals
            }
        }
    };
    said_as_held((&before, &after), flags_before, holding.held(), &signals);
    bounded(holding, logind);
}

/// The signals a message made, what was held `before` and `after` it:
/// each inhibition added or removed, then what is held off together where
/// it changed from `flags_before`, and nothing else.
fn said_as_held(
    (before, after): (&BTreeMap<u32, String>, &BTreeMap<u32, String>),
    flags_before: Flags,
    held: &Held,
    signals: &[Message],
) {
    let now = held.inhibited();
    let each = if now == flags_before {
        signals
    } else {
        let (changed, each) = signals.split_last().expect("the change said");
        assert_eq!(
            changed.member().map(|member| -> &str { member }),
            Some("PropertiesChanged")
        );
        let body = changed.body().expect("a body read");
        let actions = match body {
            [_, Value::Array(properties), _] => actions_of(properties),
            _ => None,
        };
        assert_eq!(actions, Some(now.bits()));
        each
    };
    let added: BTreeSet<u32> = after
        .keys()
        .filter(|cookie| !before.contains_key(cookie))
        .copied()
        .collect();
    let removed: BTreeSet<u32> = before
        .keys()
        .filter(|cookie| !after.contains_key(cookie))
        .copied()
        .collect();
    assert_eq!(signalled(each, "InhibitorAdded"), added);
    assert_eq!(signalled(each, "InhibitorRemoved"), removed);
    assert_eq!(each.len(), added.len() + removed.len(), "nothing else said");
}

/// What an `Inhibit` or `Uninhibit` made of what is held, `before` to
/// `after`, with `answer`: refused exactly as the bounds and what was held
/// call for, with that refusal's words, and nothing changed then; else
/// held for its sender, answered with its own cookie, and forwarded to
/// logind where logind has a counterpart and did not refuse; or given back
/// by its holder.
fn held_as_asked(
    asked: &Asked,
    (before, after): (&BTreeMap<u32, String>, &BTreeMap<u32, String>),
    answer: &Message,
    holding: &Holding<Kept>,
    logind: &Stand,
) {
    let refusal = match asked {
        Asked::Inhibit { refusal, .. } | Asked::Uninhibit { refusal, .. } => refusal.as_ref(),
        Asked::Other => {
            assert_eq!(before, after, "held by a call that asks nothing of it");
            return;
        }
    };
    if let Some(refusal) = refusal {
        assert_eq!(answer.kind(), Kind::Error, "{refusal} not refused");
        let said = answer
            .body()
            .ok()
            .and_then(|body| body.first()?.string().map(str::to_owned));
        assert_eq!(
            said,
            Some(refusal.to_string()),
            "refused for another reason"
        );
        assert_eq!(before, after, "a refusal changed what is held");
        return;
    }
    assert_eq!(
        answer.kind(),
        Kind::MethodReturn,
        "refused within the bounds"
    );
    match asked {
        Asked::Inhibit {
            holder, forwards, ..
        } => {
            let added: Vec<(&u32, &String)> = after
                .iter()
                .filter(|(cookie, _)| !before.contains_key(cookie))
                .collect();
            assert_eq!(after.len(), before.len() + 1, "none let go");
            let [(cookie, held_by)] = added.as_slice() else {
                panic!("one inhibition held for one call");
            };
            assert_eq!(*held_by, holder, "held for its sender");
            let given = answer.body().ok().and_then(|body| body.first()?.uint32());
            assert_eq!(given, Some(**cookie), "answered with its own cookie");
            let at_logind = holding.forwarded().any(|forwarded| forwarded == **cookie);
            assert_eq!(at_logind, *forwards && !logind.refusing);
        }
        Asked::Uninhibit { cookie, holder, .. } => {
            assert_eq!(before.get(cookie), Some(holder), "given back by another");
            assert!(!after.contains_key(cookie));
            assert_eq!(after.len() + 1, before.len(), "another let go");
        }
        Asked::Other => {}
    }
}

/// One run: the records, one after another, against one session.
fn exercise(data: &[u8]) {
    let mut holding: Holding<Kept> = Holding::new(Limits::SESSION);
    let mut logind = Stand::default();
    let mut rest = data;
    while let Some(record) = record(rest, holding.held()) {
        rest = record.rest;
        logind.refusing = record.refusing;
        for message in &record.messages {
            heard(message, &mut holding, &mut logind);
        }
        if let Some(sender) = record.leaving {
            heard(&left(sender), &mut holding, &mut logind);
        }
    }
    drop(holding);
    assert!(
        logind.holds.borrow().is_empty(),
        "logind let go of all as the service ended"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
