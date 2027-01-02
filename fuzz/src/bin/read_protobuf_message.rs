// SPDX-License-Identifier: Apache-2.0

//! Protocol buffers' wire format as `atomos-protobuf` reads it for every
//! caller (decision 0384; REQ-FORMAT-252, REQ-FORMAT-253): a message read
//! field by field, each field asked as every type an accessor gives, a
//! length-delimited run read again as a message within it to a bound --
//! and every message read whole written again by the wire's own writer and
//! read back to the same fields. The bytes are whatever a peer sent: the
//! telemetry receiver's answer, and the kubelet's messages once the gRPC
//! component stands.
//!
//! Checksums: none.

use atomos_protobuf::{Fields, put_delimited, put_fixed64, put_varint_field};

/// How deep a run is read again as a message within a message: deeper than
/// any message atomos reads nests.
const DEPTH: usize = 8;

/// A field as the wire's writer writes it again.
#[derive(Debug, PartialEq, Eq)]
enum Written {
    /// A varint's value.
    Varint(u64),
    /// Eight fixed bytes, as the number they are.
    Fixed64(u64),
    /// A length-delimited run's bytes.
    Delimited(Vec<u8>),
    /// Four fixed bytes, which the wire reads past and nothing writes.
    Fixed32,
}

/// The fields of `message`, each run read again as a message while `depth`
/// lasts; `None` where the message is refused.
fn fields_of(mut message: Fields<'_>, depth: usize) -> Option<Vec<(u32, Written)>> {
    let mut read = Vec::new();
    loop {
        match message.next_field() {
            Ok(Some(field)) => {
                let written = if let Ok(value) = field.varint() {
                    Written::Varint(value)
                } else if let Ok(value) = field.fixed64() {
                    Written::Fixed64(value)
                } else if let Ok(run) = field.bytes() {
                    let _ = field.text("the run as text").map(|text| text.len());
                    if let Some(inner) = field
                        .message("the run as a message")
                        .ok()
                        .filter(|_| depth > 0)
                    {
                        let _ = fields_of(inner, depth - 1);
                    }
                    Written::Delimited(run)
                } else {
                    Written::Fixed32
                };
                read.push((field.number(), written));
            }
            Ok(None) => return Some(read),
            Err(refused) => {
                let _ = refused.to_string();
                return None;
            }
        }
    }
}

/// One run: the bytes as a message, and a message read whole written again
/// and read back to the same fields.
fn exercise(data: &[u8]) {
    let Some(read) = fields_of(Fields::of(data, "the message"), DEPTH) else {
        return;
    };
    let mut again = Vec::new();
    for (number, written) in &read {
        match written {
            Written::Varint(value) => put_varint_field(&mut again, *number, *value),
            Written::Fixed64(value) => put_fixed64(&mut again, *number, *value),
            Written::Delimited(run) => put_delimited(&mut again, *number, run),
            Written::Fixed32 => return,
        }
    }
    assert_eq!(
        fields_of(Fields::of(&again, "the message written again"), 0),
        Some(read),
        "a message written again reads back to the same fields"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
