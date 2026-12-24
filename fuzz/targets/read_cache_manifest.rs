// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-6, REQ-BUILD-8. Technique: property. Oracle: invariant.
//!
//! An artefact's manifest in the base's one store, and a record of the output
//! index, as a build reads them (roadmap M15.123): any bytes read or refused; a
//! manifest read is its one form -- written again it is the very bytes it was
//! read from -- and named by them; a record read is written as itself; and a
//! compressed entry's frame, inflated to exactly what it says it holds or not
//! at all. Written by atomos, read from a store a pull-through copy filled from
//! the origin, or anybody who can write the cache.

use atomos_cache::content::manifest::Manifest;
use atomos_cache::content::outputs;

/// One run: the bytes as a manifest, as a record of the index, and as a
/// compressed entry -- the length it says it holds, then its frame.
fn exercise(data: &[u8]) {
    if let Ok(manifest) = Manifest::read(data) {
        // One form: what reads is written as the very bytes it was read
        // from, so one manifest has one name.
        assert_eq!(manifest.encode(), data);
        assert_eq!(Manifest::read(&manifest.encode()).ok(), Some(manifest));
    }
    if let Some((namespace, key, output)) = outputs::decode(data) {
        assert_eq!(outputs::encode(namespace, &key, &output), data);
    }
    if let Some((holds, frame)) = data.split_first_chunk::<8>() {
        // A small bound, so that a run spends its time on frames, not on
        // memory a header asks for.
        let holds = u64::from_le_bytes(*holds) % (1 << 20);
        if let Some(bytes) = atomos_cache::content::inflated(frame, holds) {
            assert_eq!(bytes.len() as u64, holds);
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
        eprintln!("read_cache_manifest: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
