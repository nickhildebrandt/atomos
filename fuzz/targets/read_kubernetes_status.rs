// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-KUBERNETES-2. Technique: fuzz. Oracle: invariant.
//!
//! A refusal of Kubernetes' API server, its `Status`, read by the one
//! reader of it (`atomos_kubernetes::status::read`, §7: every parser
//! boundary). Whatever the bytes are, the reader refuses them or reads a
//! refusal with an HTTP status -- never a crash.

use atomos_kubernetes::status;

/// One run: read the refusal, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(read) = status::read(data) {
        assert!((100..600).contains(&read.code));
        assert!(read.to_string().starts_with("HTTP "));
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
        eprintln!("read_kubernetes_status: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
