// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DOCUMENT-1. Technique: fuzz. Oracle: invariant.
//! The release document's model as `atomos-doc-model` reads `model.json`
//! (decision 0314): any bytes end in a model or a refusal, never in a
//! panic; whatever is read is canonical JSON (RFC 8785), so a model read
//! writes back the very bytes it was read from; and any bytes the JSON
//! reader takes are written back as they were read.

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
        eprintln!("read_doc_model: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
