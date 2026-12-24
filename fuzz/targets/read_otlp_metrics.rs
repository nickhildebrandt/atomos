// SPDX-License-Identifier: Apache-2.0

//! Technique: property. Oracle: invariant -- no input panics or hangs the
//! reader, and what it reads is written to bytes it reads as the same.
//! An export of OpenTelemetry's metrics as a test's receiver reads what the
//! shipper sent (roadmap M7.2): protocol buffers' varints, lengths, fixed
//! fields, doubles and strings, every length held to what remains -- and
//! the request once read, written again and read back. The bytes are
//! whatever came over the wire.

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
        eprintln!("read_otlp_metrics: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
