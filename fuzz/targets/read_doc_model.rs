// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DOCUMENT-1. Technique: fuzz. Oracle: invariant.
//! The release document's model as `atomos-doc-model` reads `model.json`
//! (decision 0314): any bytes end in a model or a refusal, never in a
//! panic; whatever is read is canonical JSON (RFC 8785), so a model read
//! writes back the very bytes it was read from; and any bytes the JSON
//! reader takes are written back as they were read.
//!
//! Checksums: none.

/// One run: the bytes read as canonical JSON and as a model, each written
/// back.
fn exercise(data: &[u8]) {
    if let Ok(value) = atomos_doc_model::json::read(data) {
        assert_eq!(
            atomos_doc_model::json::write(&value).as_bytes(),
            data,
            "canonical JSON is written back as it was read"
        );
    }
    if let Ok(document) = atomos_doc_model::read(data) {
        assert_eq!(
            document.canonical().as_bytes(),
            data,
            "a model is written back as it was read"
        );
        let _ = document.design_digest();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
