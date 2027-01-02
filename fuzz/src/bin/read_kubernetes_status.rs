// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-KUBERNETES-2. Technique: fuzz. Oracle: invariant.
//!
//! A refusal of Kubernetes' API server, its `Status`, read by the one
//! reader of it (`atomos_kubernetes::status::read`, decision 0389; §7:
//! every parser boundary). Whatever the bytes are, the reader refuses
//! them or reads a refusal with an HTTP status -- never a crash.
//!
//! Checksums: none.

use atomos_kubernetes::status;

/// One run: read the refusal, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(read) = status::read(data) {
        assert!((100..600).contains(&read.code));
        assert!(read.to_string().starts_with("HTTP "));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
