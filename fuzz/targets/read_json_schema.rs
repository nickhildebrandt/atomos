// SPDX-License-Identifier: Apache-2.0

//! A JSON schema as `atomos-cyclonedx` reads it, and a document as it holds
//! one to a schema (§7: every parser boundary; decision 0119). Whatever the
//! input is, the reader ends in a schema or a refusal, and a check in its
//! violations or in the budget it may spend -- never in a panic, and never
//! in a loop: a schema that applies itself in place is refused, and a
//! check that would grow with the power of a document's depth stops.
//!
//! Checksums: none.

use std::sync::OnceLock;

/// CycloneDX's schema as published, read once.
fn published() -> &'static atomos_cyclonedx::Schema {
    static PUBLISHED: OnceLock<atomos_cyclonedx::Schema> = OnceLock::new();
    PUBLISHED.get_or_init(|| {
        atomos_cyclonedx::published().unwrap_or_else(|_| {
            panic!(
                "CycloneDX's schema as published does not read; atomos-cyclonedx's tests say why"
            )
        })
    })
}

/// One run: the input read as a schema and held to itself, and held to
/// CycloneDX's schema as a bill of materials.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(document) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    if let Ok(schema) = atomos_cyclonedx::read(text, &[]) {
        let _ = schema.violations(&document);
    }
    let _ = published().violations(&document);
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    let _ = published();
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
        eprintln!("read_json_schema: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
