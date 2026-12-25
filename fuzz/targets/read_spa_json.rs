// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-326. Technique: property. Oracle: invariant.
//!
//! SPA's JSON as `atomos_plugin_registries::spa_json::read` reads it, as
//! PipeWire 1.6.12's tokenizer reads a configuration file -- the text of
//! PipeWire's and WirePlumber's configuration the build reads (roadmap
//! M15.63). Whatever the bytes hold, the reading ends in the file's object
//! or in a refusal at a line and column of the text, never in a panic, and
//! every value read lies within the bytes, inside its container.
//!
//! Checksums: none.

/// One run: the input read as SPA's JSON.
/// Whether `value` and everything in it lie within `inside`.
fn within(
    value: &atomos_plugin_registries::spa_json::Value,
    inside: &std::ops::Range<usize>,
) -> bool {
    use atomos_plugin_registries::spa_json::Form;
    value.at.start >= inside.start
        && value.at.end <= inside.end
        && match &value.form {
            Form::Object(members) => members
                .iter()
                .all(|member| within(&member.value, &value.at)),
            Form::Array(values) => values.iter().all(|inner| within(inner, &value.at)),
            Form::String(_) | Form::Word(_) => true,
        }
}

fn exercise(data: &[u8]) {
    let lines = data.split(|byte| *byte == b'\n').count();
    match atomos_plugin_registries::spa_json::read(data) {
        Ok(file) => {
            for member in file.members().unwrap_or_default() {
                assert!(within(&member.value, &(0..data.len())));
            }
        }
        Err(error) => {
            assert!(error.line >= 1 && error.line <= lines);
            assert!(error.column >= 1);
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
