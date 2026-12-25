// SPDX-License-Identifier: Apache-2.0

//! What a registry answers when it is asked for an image: an index or a
//! manifest, from a server somebody else runs (§7: every parser boundary).
//!
//! The first byte chooses the media type the answer claims to be — the
//! registry's own header, which is as much its word as the body is — and the
//! rest is the body. An index is then asked for this machine's entry, because
//! that is the next thing a pull does with one.
//!
//! Checksums: none.

use atomos_oci::manifest::{self, Document};

/// What an answer can claim to be: the four a pull accepts, and one it does not.
const MEDIA_TYPES: &[&str] = &[
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "text/html",
];

/// One run: read the answer, and pick from an index as a pull would.
fn exercise(data: &[u8]) {
    let Some((&which, body)) = data.split_first() else {
        return;
    };
    let claimed = MEDIA_TYPES[usize::from(which) % MEDIA_TYPES.len()];
    if let Ok(Document::Index(index)) = manifest::read(claimed, body) {
        let _ = index.for_this_machine();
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
        eprintln!("read_registry_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
