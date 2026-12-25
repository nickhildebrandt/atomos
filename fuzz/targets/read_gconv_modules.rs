// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-331. Technique: property. Oracle: invariant.
//!
//! A list of glibc's converters as `atomos_plugin_registries::gconv::read`
//! reads it, as glibc 2.44 reads `gconv-modules` -- each module the build
//! draws a slot for (roadmap M15.63). Whatever the bytes hold, the reading
//! ends in the aliases and modules or in a refusal at a line of the text,
//! never in a panic: every name in capitals, every cost from 1, every
//! module's file ending in `.so`, no alias or conversion twice.

/// One run: the input read as glibc's converters.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines = text.split_inclusive('\n').count().max(1);
    match atomos_plugin_registries::gconv::read(text) {
        Ok(modules) => {
            for (at, alias) in modules.aliases.iter().enumerate() {
                assert_eq!(alias.name, alias.name.to_ascii_uppercase());
                assert!(
                    modules.aliases[..at]
                        .iter()
                        .all(|before| before.name != alias.name)
                );
            }
            for (at, module) in modules.modules.iter().enumerate() {
                assert!(module.cost >= 1);
                assert!(module.file().ends_with(".so"));
                assert!(
                    modules.modules[..at]
                        .iter()
                        .all(|before| (&before.from, &before.to) != (&module.from, &module.to))
                );
            }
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
        eprintln!("read_gconv_modules: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
