// SPDX-License-Identifier: Apache-2.0

//! A D-Bus message as atomos-dbus reads it (decision 0150; §7: every parser
//! boundary): what a bus, or any peer of a connection, sends. Any bytes are
//! read or refused, never a panic; and a message read is whole -- its
//! length the bytes' -- its body read or refused when asked for, and one
//! whose body reads, written again with its serial it is a message
//! that reads, whose writing is the same bytes again (the header fields no
//! version names, and the flags none does, left out the first time), and
//! written in the other byte order and read, it is written as the same
//! bytes in its own. A client's reading (`read_any`) is the broker's but
//! for a message of a type no version names, which it passes over rather
//! than refuses. A call read is answered by an object served from its
//! description (`served::answer`) -- returned, refused or kept by the
//! program, never a panic --, and answered once where it waits for a reply.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_dbus::description::{Access, Argument, Interface, Method, Object, Property, Signal};
use atomos_dbus::marshalling::Endianness;
use atomos_dbus::message::{self, Flags, Kind, Message, Read};
use atomos_dbus::served::{self, Implementation, Outcome};
use atomos_dbus::value::Value;
use atomos_namespace::name;

/// The interface the object answers by.
const DESCRIBED: Interface = Interface::new(
    name!("Fuzzed"),
    &[
        Method::new(
            "Echo",
            &[Argument::new("said", "a{sv}")],
            &[Argument::new("said", "a{sv}")],
        ),
        Method::new("Later", &[Argument::new("when", "t")], &[]),
    ],
    &[Signal::new("Said", &[Argument::new("what", "s")])],
    &[
        Property::new("Count", "u", Access::ReadWrite),
        Property::new("Name", "s", Access::Read),
        Property::new("Secret", "s", Access::Write),
    ],
);

/// The object's program: it echoes, keeps `Later` to answer, and takes
/// any count.
struct Program;

impl Implementation for Program {
    fn call(&mut self, _: &'static Interface, method: &'static Method, call: &Message) -> Outcome {
        match (method.name(), call.body()) {
            ("Echo", Ok(body)) => Outcome::Returned(body.to_vec()),
            _ => Outcome::Later,
        }
    }

    fn property(&self, _: &'static Interface, property: &'static Property) -> Value {
        match property.name() {
            "Count" => Value::Uint32(1),
            _ => Value::from("fuzzed"),
        }
    }

    fn set(
        &mut self,
        _: &'static Interface,
        _: &'static Property,
        _: Value,
    ) -> Result<(), served::Failure> {
        Ok(())
    }
}

/// One run: the bytes as one message.
fn exercise(data: &[u8]) {
    let length = Message::length(data);
    let any = Message::read_any(data);
    let read = Message::read(data);
    match (&read, &any) {
        (Ok(message), Ok(Read::Message(same))) => {
            let serial = message.serial().unwrap_or(NonZeroU32::MIN);
            assert_eq!(
                (message.kind(), message.flags(), message.encode(serial).ok()),
                (same.kind(), same.flags(), same.encode(serial).ok()),
                "the client reads a message as the broker does"
            );
        }
        (Err(message::Error::UnknownKind { code }), Ok(Read::Unknown { code: passed, .. })) => {
            assert_eq!(code, passed);
            assert!(*code > 4, "a type 0 is refused by both");
        }
        (Err(_), Err(_)) => {}
        _ => panic!("the client's reading differs from the broker's: {read:?} {any:?}"),
    }
    let Ok(message) = read else {
        return;
    };
    answered(&message);
    assert_eq!(
        length.ok().flatten(),
        Some(data.len()),
        "a message read is whole"
    );
    let serial = message.serial().unwrap_or(NonZeroU32::MIN);
    // Its body is read when it is asked for: one that breaks the rules is
    // refused then, and the message is not written again.
    if message.body().is_err() {
        assert!(
            message.encode(serial).is_err(),
            "a body refused is not written"
        );
        return;
    }
    let written = message.encode(serial).expect("a message read is written");
    let again = Message::read(&written).expect("a message written reads");
    assert_eq!(again.encode(serial).expect("written again"), written);
    let other = match message.endianness() {
        Endianness::Little => Endianness::Big,
        Endianness::Big => Endianness::Little,
    };
    let turned = message
        .with_endianness(other)
        .encode(serial)
        .expect("written in the other order");
    let back = Message::read(&turned).expect("read in the other order");
    assert_eq!(back.endianness(), other);
    assert_eq!(
        back.with_endianness(again.endianness())
            .encode(serial)
            .expect("written in its own order"),
        written
    );
}

/// `message`, where it is a call, answered by the described object at
/// `/a`, with `/a/b` served below it.
fn answered(message: &Message) {
    if message.kind() != Kind::MethodCall {
        return;
    }
    let object = Object::new(&[&DESCRIBED]).expect("described");
    let Ok(answered) = served::answer(&object, &["b"], message, &mut Program) else {
        return;
    };
    if message.flags().contains(Flags::NO_REPLY_EXPECTED) {
        assert!(answered.reply.is_none(), "no reply where none is expected");
    }
    if let Some(reply) = answered.reply {
        assert_eq!(reply.reply_serial(), message.serial());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
