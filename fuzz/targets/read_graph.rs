// SPDX-License-Identifier: Apache-2.0

//! Any text, as `atomos-graph` reads a graph's canonical form (roadmap
//! M3.108): never a panic, and whatever is read is written back as exactly
//! the bytes it was read from, so that a digest of the bytes names one
//! graph. A seed is a graph of a group, its members and texts the form
//! escapes.
//!
//! Checksums: none.

use atomos_graph::Graph;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(graph) = Graph::<String, String>::read(text) {
        assert_eq!(
            graph.canonical(),
            text,
            "a text read that is not its own canonical form"
        );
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
        eprintln!("read_graph: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
