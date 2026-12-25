// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-333. Technique: property. Oracle: invariant.
//!
//! WirePlumber's configuration as
//! `atomos_plugin_registries::wireplumber::read` reads it under its profile
//! `main`, as WirePlumber 0.5.21 reads `wireplumber.conf` -- each module and
//! PipeWire module its components load, which the build draws a slot for
//! (roadmap M15.63). Whatever the bytes hold, the reading ends in the
//! components the profile loads or in a refusal, never in a panic: every
//! module of a component named, WirePlumber's own as `lib<name>.so`, and a
//! module of a component WirePlumber goes on without borne.
//!
//! Checksums: none.

/// One run: the input read as WirePlumber's configuration.
fn exercise(data: &[u8]) {
    use atomos_plugin_registries::wireplumber::{self, Kind};
    match wireplumber::read(data, "main") {
        Ok(configuration) => {
            for module in &configuration.modules {
                assert!(!module.name.is_empty());
            }
            for component in &configuration.components {
                match &component.kind {
                    Kind::Module(file) => {
                        assert!(file.starts_with("lib") && file.ends_with(".so"));
                        assert!(!file.contains('/'));
                    }
                    Kind::PipewireModule(name) | Kind::Script(name) => assert!(!name.is_empty()),
                    Kind::Virtual => {}
                }
                if !component.required {
                    assert!(component.modules.iter().all(|module| module.absence_borne));
                }
            }
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
