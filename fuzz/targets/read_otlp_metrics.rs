// SPDX-License-Identifier: Apache-2.0

//! Technique: property. Oracle: invariant -- no input panics or hangs the
//! reader, and what it reads is written to bytes it reads as the same.
//! An export of OpenTelemetry's metrics as a test's receiver reads what the
//! shipper sent (roadmap M7.2): protocol buffers' varints, lengths, fixed
//! fields, doubles and strings, every length held to what remains -- and
//! the request once read, written again and read back. The bytes are
//! whatever came over the wire.
//!
//! Checksums: none.

use atomos_node::otlp::metrics::{self, Metric};

/// One run: the bytes as the body of a request.
fn exercise(data: &[u8]) {
    match metrics::read(data) {
        Ok(request) => {
            let written = request.written();
            assert_eq!(written.len(), request.written_len(), "the length counted");
            assert_eq!(
                metrics::read(&written),
                Ok(request.clone()),
                "the request written reads back as itself"
            );
            let _ = request
                .resources
                .iter()
                .flat_map(|resource| &resource.metrics)
                .map(Metric::written_len)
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
