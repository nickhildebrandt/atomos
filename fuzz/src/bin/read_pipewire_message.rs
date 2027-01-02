// SPDX-License-Identifier: Apache-2.0

//! PipeWire's messages as atomos-pipewire reads them off the daemon's
//! socket (decision 0332; §7: every parser boundary), one after another,
//! and the sound they say (REQ-PIPEWIRE-17). The input is records, each a
//! kind byte, a length of two bytes, little-endian, and that many bytes:
//!
//! - a kind of 0 modulo 4: the bytes as one message -- its header, its
//!   payload and its footer read or refused, never a panic; a message read
//!   is written, and what is written reads as a message that is written as
//!   the very same bytes, its object, opcode, sequence, descriptors and
//!   registry generation the first's (a footer's other parts, which reading
//!   passes over, left out) -- and its payload, as each interface's event,
//!   taken by one sound graph that the whole input feeds, each parameter
//!   the graph asks for enumerated under the next sequence, from 1;
//! - 1: the registry's sync done (`Graph::registered`);
//! - 2: a sync posted where the graph wants one, under the next sequence;
//! - 3: the `Done` of the sequence its first four bytes say, little-endian,
//!   or of the last sync posted where it has fewer.
//!
//! After each record the graph says the sound it holds, without a panic:
//! so the input drives a global seen, its information, the enumerations it
//! asks, their values and their end at a sync -- cards, routes and
//! profiles whose values the daemon chose -- as a connection does.
//!
//! Checksums: none.

use atomos_pipewire::message;
use atomos_pipewire::protocol::{Event, Interface};
use atomos_pipewire::sound::{Ask, Graph};

/// The message `bytes` read, written and read again: the same.
fn message(bytes: &[u8]) -> Option<message::Message> {
    let message = message::read(bytes).ok()?;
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
    Some(message)
}

/// One run: the records, in order, through one graph.
fn exercise(data: &[u8]) {
    let mut graph = Graph::new();
    let mut next: i32 = 1;
    let mut synced = None;
    let mut rest = data;
    while let [kind, low, high, after @ ..] = rest {
        let length = usize::from(u16::from_le_bytes([*low, *high])).min(after.len());
        let (bytes, more) = after.split_at(length);
        rest = more;
        match kind % 4 {
            0 => {
                let Some(message) = message(bytes) else {
                    continue;
                };
                // Read or refused: a refusal ends the connection, an event
                // is handed on.
                for interface in Interface::ALL {
                    let Ok(event) = Event::of(interface, message.id, &message) else {
                        continue;
                    };
                    for ask in graph.take(&event) {
                        if let Ask::Enumerate { object, id } = ask {
                            graph.enumerating(next, object, id);
                            next = next.wrapping_add(1);
                        }
                    }
                }
            }
            1 => graph.registered(),
            2 => {
                if graph.wants_sync() {
                    graph.syncing(next);
                    synced = Some(next);
                    next = next.wrapping_add(1);
                }
            }
            _ => {
                let sequence = match bytes {
                    [a, b, c, d, ..] => Some(i32::from_le_bytes([*a, *b, *c, *d])),
                    _ => synced,
                };
                // Its sync done: none waits any more.
                if sequence.is_some_and(|sequence| graph.synced(sequence)) {
                    synced = None;
                }
            }
        }
        drop(graph.sound());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
