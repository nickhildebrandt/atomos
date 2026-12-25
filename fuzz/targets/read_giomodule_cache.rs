// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-328. Technique: property. Oracle: invariant.
//!
//! GIO's cache of modules as `atomos_plugin_registries::gio::read` reads
//! it, as GLib 2.90.3 reads `giomodule.cache` -- each extension point's
//! slot the build makes the module's package a member of (roadmap M15.63).
//! Whatever the bytes hold, the reading ends in the modules or in a refusal,
//! never in a panic: each module a module's file name, once, with its
//! extension points.
//!
//! Checksums: none.

/// One run: the input read as GIO's cache of modules.
fn exercise(data: &[u8]) {
    use atomos_plugin_registries::gio;
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match gio::read(text) {
        Ok(modules) => {
            for (at, module) in modules.iter().enumerate() {
                assert!(gio::a_module(&module.file));
                assert!(
                    modules[..at]
                        .iter()
                        .all(|before| before.file != module.file)
                );
                assert!(
                    module
                        .extension_points
                        .iter()
                        .all(|point| !point.is_empty())
                );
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
