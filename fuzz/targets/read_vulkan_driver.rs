// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-327. Technique: property. Oracle: invariant.
//!
//! A Vulkan driver's manifest as
//! `atomos_plugin_registries::vulkan::driver::read` reads it, as the Vulkan
//! loader 1.4.372 reads a file of `icd.d` -- the library the build draws a
//! slot for (roadmap M15.63). Whatever the bytes hold, the reading ends in
//! the driver or in a refusal, never in a panic, and never in a driver
//! without a library or a version.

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
        eprintln!("read_vulkan_driver: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
