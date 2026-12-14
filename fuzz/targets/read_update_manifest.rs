// SPDX-License-Identifier: Apache-2.0

//! An update's manifest as the writer reads it (decision 0067, §7: every
//! parser boundary): bytes the fetcher hands over from the network, read
//! before a signature is checked over them. Whatever they are, the reader
//! refuses them or reads a manifest that starts with its statement and has
//! one signature at least -- never a crash, and never a size it would let
//! past a slot's.

use atomos_update::manifest::{Part, read};

/// One run: read the manifest, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(signed) = read(data) {
        let manifest = &signed.manifest;
        for part in Part::ALL {
            assert!(manifest.held(part).bytes <= part.largest());
        }
        assert!(data.starts_with(manifest.statement().as_bytes()));
        assert!(!signed.signatures.is_empty());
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
        eprintln!("read_update_manifest: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
