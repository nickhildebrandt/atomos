// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-332. Technique: property. Oracle: invariant.
//!
//! PipeWire's configuration as `atomos_plugin_registries::pipewire::read`
//! reads it, as PipeWire 1.6.12 reads `context.spa-libs` and
//! `context.modules` -- each SPA library and module the build draws a slot
//! for (roadmap M15.63). Whatever the bytes hold, the reading ends in the
//! libraries and modules or in a refusal, never in a panic: every library
//! and module a name below its directory.

/// One run: the input read as PipeWire's configuration.
fn exercise(data: &[u8]) {
    match atomos_plugin_registries::pipewire::read(data) {
        Ok(configuration) => {
            for library in &configuration.libraries {
                assert!(!library.name.is_empty() && !library.name.starts_with('/'));
                assert!(!library.name.contains("../"));
            }
            for module in &configuration.modules {
                assert!(!module.name.is_empty() && !module.name.starts_with('/'));
                assert!(!module.name.contains("../"));
                assert!(module.file().ends_with(".so"));
            }
        }
        Err(error) => {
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
        eprintln!("read_pipewire_configuration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
