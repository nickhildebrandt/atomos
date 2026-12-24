// SPDX-License-Identifier: Apache-2.0

//! A PipeWire message as atomos-pipewire reads it off the daemon's socket
//! (decision 0332; §7: every parser boundary): its header, its payload and
//! its footer, and the event it is to each interface. Any bytes are read
//! or refused, never a panic; a message read is written, and what is
//! written reads as a message that is written as the very same bytes, its
//! object, opcode, sequence, descriptors and registry generation the
//! first's -- a footer's other parts, which reading passes over, left
//! out; and its payload, as an event of each interface, is one or refused.

use atomos_pipewire::message;
use atomos_pipewire::protocol::{Event, Interface};

/// One run: the bytes as one message.
fn exercise(data: &[u8]) {
    let Ok(message) = message::read(data) else {
        return;
    };
    let written = message.encode().expect("a message read is written");
    let again = message::read(&written).expect("a message written reads");
    assert_eq!(
        (again.id, again.opcode, again.sequence, again.descriptors),
        (
            message.id,
            message.opcode,
            message.sequence,
            message.descriptors
        ),
        "its header"
    );
    assert_eq!(again.footer, message.footer, "its footer");
    assert_eq!(
        again.encode().expect("written again"),
        written,
        "the same bytes"
    );
    for interface in Interface::ALL {
        // Read or refused: a refusal ends the connection, an event is
        // handed on.
        drop(Event::of(interface, message.id, &message));
    }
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
        eprintln!("read_pipewire_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
