// SPDX-License-Identifier: Apache-2.0

//! An export of OpenTelemetry's logs as a test's receiver reads what the
//! shipper sent (roadmap M7.5): protocol buffers' varints, lengths, fixed
//! fields and strings, every length held to what remains -- and the request
//! once read, written again. The bytes are whatever came over the wire.
//!
//! Checksums: none.

use atomos_node::otlp::{Record, request};

/// One run: the bytes as the body of a request.
fn exercise(data: &[u8]) {
    match request::read(data) {
        Ok(request) => {
            let _ = (request.written(), request.written_len());
            let _ = request
                .records
                .iter()
                .map(Record::written_len)
                .sum::<usize>();
        }
        Err(unreadable) => {
            let _ = unreadable.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
