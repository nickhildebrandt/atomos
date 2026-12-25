// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-327. Technique: property. Oracle: invariant.
//!
//! An EGL vendor's manifest as `atomos_plugin_registries::egl::read` reads
//! it, as libglvnd 1.7.1 reads a file of `egl_vendor.d` -- the library the
//! build draws a slot for (roadmap M15.63). Whatever the bytes hold, the
//! reading ends in the vendor's library or in a refusal, never in a panic,
//! and never in a vendor without a library.
//!
//! Checksums: none.

/// One run: the input read as an EGL vendor's manifest.
fn exercise(data: &[u8]) {
    match atomos_plugin_registries::egl::read(data) {
        Ok(vendor) => assert!(!vendor.library.is_empty()),
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
