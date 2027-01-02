// SPDX-License-Identifier: Apache-2.0

//! Verifies: R18.2. Technique: syntax. Oracle: invariant.
//!
//! What the session manager and those who ask it read of each other
//! (decision 0209, D-20261229-0227; §7: every parser boundary): the first
//! byte chooses what is read, the rest is a body in D-Bus's marshalling,
//! little-endian. GNOME's `Inhibit` (`susu`) and Session1's `End` (`ss`),
//! from anyone on the session bus, are read or refused, and one read is
//! read again as the same from the call it makes; what the machine can do
//! (`(sss)(sss)(sss)`), the inhibitions held (`a(usssasas)`) and the
//! end-session question (`usau`), from whoever holds the session manager's
//! name, are read or refused whole, and one read is read again as the same
//! from what it writes; and an answer to `Inhibit` or `IsInhibited`, of
//! whatever one value a variant holds, is read as the cookie or the truth
//! it says where it is of the method's type and refused otherwise.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_dbus::marshalling::{Endianness, decode};
use atomos_dbus::message::Message;
use atomos_dbus::signature::Signature;
use atomos_dbus::value::Value;
use atomos_session_manager_interface::Flags;
use atomos_session_manager_interface::gnome::{self, Inhibit};
use atomos_session_manager_interface::session::{
    self, Abilities, EndAsked, read_end, read_inhibitions,
};

/// What each side reads.
const SIGNATURES: [&str; 6] = ["susu", "ss", "(sss)(sss)(sss)", "a(usssasas)", "usau", "v"];

/// The answer of `body` to `asked`, as the bus hands it on.
fn answered(asked: &Message, body: Vec<Value>) -> Option<Message> {
    let sent = asked
        .encode(NonZeroU32::MIN)
        .and_then(|bytes| Message::read(&bytes))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let answer = Message::method_return(&sent)
        .and_then(|answer| answer.with_body(body))
        .ok()?;
    let bytes = answer.encode(NonZeroU32::MIN).ok()?;
    Message::read(&bytes).ok()
}

/// One run: the body read as what the first byte names.
fn exercise(data: &[u8]) {
    let Some((&side, body)) = data.split_first() else {
        return;
    };
    let chosen = usize::from(side) % SIGNATURES.len();
    let Ok(signature) = Signature::read(SIGNATURES[chosen]) else {
        return;
    };
    let Ok(values) = decode(body, signature.types(), Endianness::Little, 0) else {
        return;
    };
    let made = |made: Result<Message, atomos_dbus::message::Error>| {
        made.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    match chosen {
        0 => {
            let Ok(read) = Inhibit::read(&values) else {
                return;
            };
            let call = made(read.call());
            assert_eq!(Inhibit::read(call.body().unwrap_or_default()), Ok(read));
        }
        1 => {
            let Ok((kind, mode)) = read_end(&values) else {
                return;
            };
            let call = made(session::end(kind, mode));
            assert_eq!(read_end(call.body().unwrap_or_default()), Ok((kind, mode)));
        }
        2 => {
            let asked = made(session::abilities());
            let Some(answer) = answered(&asked, values) else {
                return;
            };
            let Ok(read) = Abilities::read(&answer) else {
                return;
            };
            let again = answered(&asked, read.values());
            assert_eq!(again.map(|again| Abilities::read(&again)), Some(Ok(read)));
        }
        3 => {
            let Some(listed) = values.first() else {
                return;
            };
            let Ok(read) = read_inhibitions(listed) else {
                return;
            };
            let again = session::inhibitions(&read)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(read_inhibitions(&again.into()), Ok(read));
        }
        4 => {
            let Ok(read) = EndAsked::read(&values) else {
                return;
            };
            let signal = read
                .signal(":1.2")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(EndAsked::read(signal.body().unwrap_or_default()), Ok(read));
        }
        _ => {
            let Some(inner) = values.first().and_then(Value::variant) else {
                return;
            };
            let asked = made(gnome::is_inhibited(Flags::SUSPEND));
            let Some(answer) = answered(&asked, vec![inner.clone()]) else {
                return;
            };
            let (cookie, inhibited) = (gnome::cookie(&answer), gnome::inhibited(&answer));
            match inner {
                Value::Uint32(read) => assert_eq!(cookie, Ok(*read)),
                _ => assert!(cookie.is_err(), "{inner:?} read as {cookie:?}"),
            }
            match inner {
                Value::Boolean(read) => assert_eq!(inhibited, Ok(*read)),
                _ => assert!(inhibited.is_err(), "{inner:?} read as {inhibited:?}"),
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
