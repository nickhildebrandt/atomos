// SPDX-License-Identifier: Apache-2.0

//! A D-Bus message as atomos-dbus reads it (decision 0150; §7: every parser
//! boundary): what a bus, or any peer of a connection, sends. Any bytes are
//! read or refused, never a panic; and a message read is whole -- its
//! length the bytes' -- its body read or refused when asked for, and one
//! whose body reads, written again with its serial it is a message
//! that reads, whose writing is the same bytes again (the header fields no
//! version names, and the flags none does, left out the first time), and
//! written in the other byte order and read, it is written as the same
//! bytes in its own.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_dbus::marshalling::Endianness;
use atomos_dbus::message::Message;

/// One run: the bytes as one message.
fn exercise(data: &[u8]) {
    let length = Message::length(data);
    let Ok(message) = Message::read(data) else {
        return;
    };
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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_dbus_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
