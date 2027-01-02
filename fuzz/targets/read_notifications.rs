// SPDX-License-Identifier: Apache-2.0

//! Verifies: R18.2. Technique: syntax. Oracle: invariant.
//!
//! What the notification daemon and the shell read of each other (the
//! Desktop Notifications Specification 1.2, roadmap M22.12; §7: every
//! parser boundary): the first byte chooses what is read, the rest is a
//! body in D-Bus's marshalling, little-endian. A `Notify` (`susssasa{sv}i`),
//! from anyone on the session bus, is read with its hints, and one read is
//! read again as the same notification from the call it makes; the list
//! the daemon answers the shell's `List` with (`a(usssssyxbasas)`) is read
//! or refused whole, and one read is read again as the same list; a state
//! (`bu`) is read as it is written; and an answer to `Notify`, of whatever
//! one value a variant holds, is read as the id it says where it is a `u`
//! and refused otherwise.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_dbus::marshalling::{Endianness, decode};
use atomos_dbus::message::Message;
use atomos_dbus::signature::Signature;
use atomos_dbus::value::Value;
use atomos_notifications_interface::freedesktop::{self, Notify};
use atomos_notifications_interface::shell::{self, State};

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
    let signature = match side % 4 {
        0 => "susssasa{sv}i",
        1 => "a(usssssyxbasas)",
        2 => "bu",
        _ => "v",
    };
    let Ok(signature) = Signature::read(signature) else {
        return;
    };
    let Ok(values) = decode(body, signature.types(), Endianness::Little, 0) else {
        return;
    };
    match side % 4 {
        0 => {
            let Ok(read) = Notify::read(&values) else {
                return;
            };
            let call = read
                .call()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(Notify::read(call.body().unwrap_or_default()), Ok(read));
        }
        1 => {
            let asked = shell::call(&shell::LIST, Vec::new())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let Some(answer) = answered(&asked, values) else {
                return;
            };
            let Ok(read) = shell::read_list(&answer) else {
                return;
            };
            let listed = shell::listed(&read)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let again = answered(&asked, vec![listed.into()]);
            assert_eq!(again.map(|again| shell::read_list(&again)), Some(Ok(read)));
        }
        2 => {
            let Ok(read) = State::read(&values) else {
                return;
            };
            assert_eq!(State::read(&read.values()), Ok(read));
        }
        _ => {
            let Some(inner) = values.first().and_then(Value::variant) else {
                return;
            };
            let asked = Notify::default()
                .call()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let Some(answer) = answered(&asked, vec![inner.clone()]) else {
                return;
            };
            let read = freedesktop::notified(&answer);
            match inner {
                Value::Uint32(id) => assert_eq!(read, Ok(*id)),
                _ => assert!(read.is_err(), "{inner:?} read as {read:?}"),
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
