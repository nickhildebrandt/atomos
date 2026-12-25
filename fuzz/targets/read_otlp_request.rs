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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_otlp_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
