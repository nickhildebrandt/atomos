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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
