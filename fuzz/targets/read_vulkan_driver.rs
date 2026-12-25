// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-327. Technique: property. Oracle: invariant.
//!
//! A Vulkan driver's manifest as
//! `atomos_plugin_registries::vulkan::driver::read` reads it, as the Vulkan
//! loader 1.4.372 reads a file of `icd.d` -- the library the build draws a
//! slot for (roadmap M15.63). Whatever the bytes hold, the reading ends in
//! the driver or in a refusal, never in a panic, and never in a driver
//! without a library or a version.
//!
//! Checksums: none.

/// One run: the input read as a Vulkan driver's manifest.
fn exercise(data: &[u8]) {
    match atomos_plugin_registries::vulkan::driver::read(data) {
        Ok(driver) => {
            assert!(!driver.library.is_empty());
            assert!(!driver.api_version.is_empty());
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
