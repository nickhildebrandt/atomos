// SPDX-License-Identifier: Apache-2.0

//! An update's manifest as the writer reads it (decision 0067, §7: every
//! parser boundary): bytes a push hands over from the network, read
//! before a signature is checked over them. Whatever they are, the reader
//! refuses them or reads a manifest that starts with its statement and has
//! one signature at least -- never a crash, and never a size it would let
//! past a slot's -- and what it read, written out again as the writer keeps
//! it on the ESP, reads back the same.
//!
//! Checksums: none.

use atomos_update::manifest::{Part, read};

/// One run: read the manifest, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(signed) = read(data) {
        let manifest = &signed.manifest;
        for part in Part::ALL {
            assert!(manifest.held(part).bytes <= part.largest());
        }
        assert!(data.starts_with(manifest.statement().as_bytes()));
        assert!(!signed.signatures.is_empty());
        // Written out again as the writer keeps it beside its UKI (decision
        // 0078): read back as the same manifest and signatures.
        let kept = read(signed.text().as_bytes());
        assert!(kept.as_ref().is_ok_and(|kept| {
            kept.manifest == *manifest
                && kept.signatures.len() == signed.signatures.len()
                && kept.text() == signed.text()
        }));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
