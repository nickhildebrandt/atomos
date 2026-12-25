// SPDX-License-Identifier: Apache-2.0

//! A receiver's answer to an export of OpenTelemetry's logs as the shipper
//! reads it (roadmap M7.5): the records it rejected and why, in protocol
//! buffers. The bytes are whatever the receiver -- or whoever stands in its
//! place -- sent back.
//!
//! Checksums: none.

use atomos_node::otlp::answer;

/// One run: the bytes as the body of an answer.
fn exercise(data: &[u8]) {
    match answer::read(data) {
        Ok(answer) => {
            let _ = (answer.rejected_log_records, answer.error_message.len());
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
        eprintln!("read_otlp_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
