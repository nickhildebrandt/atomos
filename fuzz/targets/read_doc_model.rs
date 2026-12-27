// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DOCUMENT-1. Technique: fuzz. Oracle: invariant.
//! The release document's model as `atomos-doc-model` reads `model.json`
//! (decision 0314): any bytes end in a model or a refusal, never in a
//! panic; whatever is read is the model's own canonical JSON (RFC 8785),
//! so a model read writes back the very bytes it was read from, and its
//! design digest is taken.
//!
//! Checksums: none.

/// One run: the bytes read as a model, and a model read written back.
fn exercise(data: &[u8]) {
    if let Ok(document) = atomos_doc_model::read(data) {
        let written = document.canonical();
        assert_eq!(
            written.as_ref().map(String::as_bytes).ok(),
            Some(data),
            "a model is written back as it was read: {written:?}"
        );
        assert!(
            document.design_digest().is_ok(),
            "a model read has a design digest"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
