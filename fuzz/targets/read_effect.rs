// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-RESOURCE-17. Technique: fuzz. Oracle: invariant.
//!
//! Any text, as `atomos-composition` reads an effect outside the build
//! (decision 0275 point 10): a publication or a request with its method,
//! URL, body, expected status, idempotency key and authentication. Never a
//! panic, and whatever is read is written back as exactly the bytes it was
//! read from. A seed is a request with a structured body and a
//! publication.
//!
//! Checksums: none.

use atomos_composition::Effect;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(effect) = Effect::read(text) {
        assert_eq!(
            effect.canonical(),
            text,
            "an effect read that is not its own canonical form"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
