// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-327. Technique: property. Oracle: invariant.
//!
//! A Vulkan layer's manifest as
//! `atomos_plugin_registries::vulkan::layer::read` reads it, as the Vulkan
//! loader 1.4.372 reads a file of `implicit_layer.d` or `explicit_layer.d`,
//! the input's first byte saying which -- each layer's library the build
//! draws a slot for (roadmap M15.63). Whatever the bytes hold, the reading
//! ends in the layers or in a refusal, never in a panic: each layer named,
//! once, its name no longer than the loader prints, with a library.

/// One run: the input read as a Vulkan layer's manifest.
fn exercise(data: &[u8]) {
    use atomos_plugin_registries::vulkan::layer::{self, Directory, LONGEST};
    let Some((first, text)) = data.split_first() else {
        return;
    };
    let directory = if first % 2 == 0 {
        Directory::Implicit
    } else {
        Directory::Explicit
    };
    match layer::read(text, directory) {
        Ok(layers) => {
            for (at, read) in layers.iter().enumerate() {
                assert!(!read.name.is_empty() && read.name.len() <= LONGEST);
                assert!(!read.library.is_empty());
                assert!(layers[..at].iter().all(|before| before.name != read.name));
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
        eprintln!("read_vulkan_layers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
