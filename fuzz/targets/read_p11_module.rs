// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-334. Technique: property. Oracle: invariant.
//!
//! A p11-kit module's configuration as `atomos_plugin_registries::p11::read`
//! reads it, as p11-kit 0.26.6 reads a `.module` file -- the library the
//! build draws a slot for (roadmap M15.63). Whatever the bytes hold, the
//! reading ends in the module or in a refusal at a line of the text, never
//! in a panic: a library named is never empty, and a module whose absence
//! is borne is no critical one.

/// One run: the input read as a p11-kit module's configuration.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines = text.split('\n').count();
    match atomos_plugin_registries::p11::read(text) {
        Ok(module) => {
            assert!(
                module
                    .library
                    .as_deref()
                    .is_none_or(|library| !library.is_empty())
            );
            assert_eq!(module.absence_borne(), !module.critical);
        }
        Err(error) => {
            assert!(error.line >= 1 && error.line <= lines);
            let _ = error.to_string();
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_p11_module: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
