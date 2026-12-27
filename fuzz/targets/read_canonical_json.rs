// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-json's canonical reader reads a value in RFC 8785's
//! canonical form (decision 0314 §4: the form a release document's digest
//! and signature are taken of). Whatever the bytes hold, the reading ends
//! in a value or in a refusal naming its cause, never in a panic; and
//! whatever it accepts is exactly the canonical text of the value it
//! returns, byte for byte -- so that two texts read as one value are one
//! text, and a digest of what was read is a digest of what is written.
//!
//! Checksums: none.

use atomos_json::Value;

/// One run: the input read in the canonical form, and what is read
/// written back in it.
fn exercise(data: &[u8]) {
    match atomos_json::canonical::from_slice::<Value>(data) {
        Ok(value) => {
            let written = atomos_json::canonical::to_vec(&value).expect("a value read is written");
            assert_eq!(
                written, data,
                "what is accepted is the canonical text of its value"
            );
        }
        Err(refusal) => {
            let _ = refusal.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
