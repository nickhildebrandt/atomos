// SPDX-License-Identifier: Apache-2.0

//! Verifies: R18.2. Technique: syntax. Oracle: invariant.
//!
//! What the settings daemon publishes, as its readers read it (decision
//! 0215; §7: every parser boundary): the first byte chooses what is read,
//! the rest is a body in D-Bus's marshalling, little-endian. An answer to
//! `GetAll` of the object of power or of the sound (`a{sv}`), from whoever
//! holds the daemon's name, is read or refused whole, and one read is read
//! again as the same values from what it publishes; a write of a sound's
//! property (`v`), from anyone on the session bus, asks a change or none,
//! and one asked is asked again as the same change; and an answer to a
//! step of the brightness, of whatever one value a variant holds, is read
//! as the level it says where it is an `i` and refused otherwise.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_dbus::marshalling::{Endianness, decode};
use atomos_dbus::message::Message;
use atomos_dbus::signature::Signature;
use atomos_dbus::value::Value;
use atomos_settingsd_interface::percent;
use atomos_settingsd_interface::power::{self, Power, Step};
use atomos_settingsd_interface::sound::{self, Change, Sound};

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
    let signature = if side % 4 >= 2 { "v" } else { "a{sv}" };
    let Ok(signature) = Signature::read(signature) else {
        return;
    };
    let Ok(values) = decode(body, signature.types(), Endianness::Little, 0) else {
        return;
    };
    match side % 4 {
        0 => {
            let asked =
                power::get_all().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let Some(answer) = answered(&asked, values) else {
                return;
            };
            let Ok(read) = Power::read(&answer) else {
                return;
            };
            let again = answered(&asked, vec![read.all().into()]);
            assert_eq!(again.map(|again| Power::read(&again)), Some(Ok(read)));
        }
        1 => {
            let asked =
                sound::get_all().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let Some(answer) = answered(&asked, values) else {
                return;
            };
            let Ok(read) = Sound::read(&answer) else {
                return;
            };
            let again = answered(&asked, vec![read.all().into()]);
            assert_eq!(again.map(|again| Sound::read(&again)), Some(Ok(read)));
        }
        2 => {
            let property = sound::PROPERTIES[usize::from(side / 4) % sound::PROPERTIES.len()];
            let Some(value) = values.first().and_then(Value::variant) else {
                return;
            };
            let Ok(change) = Change::of(property, value) else {
                return;
            };
            assert_eq!(Change::of(change.property(), &change.value()), Ok(change));
        }
        _ => {
            let Some(inner) = values.first().and_then(Value::variant) else {
                return;
            };
            let asked = power::step(Step::Up)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let Some(answer) = answered(&asked, vec![inner.clone()]) else {
                return;
            };
            let read = power::stepped(&answer);
            match inner {
                Value::Int32(level) => assert_eq!(read, Ok(percent(*level))),
                _ => assert!(read.is_err(), "{inner:?} read as {read:?}"),
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
