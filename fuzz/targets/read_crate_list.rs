// SPDX-License-Identifier: Apache-2.0

//! The list of the crates a program is built from, as `atomos build` reads
//! it beside each program it lays into an image (§7: every parser
//! boundary): each line a crate's name, version, SHA-256 and scope. A list
//! lies wherever a program is handed from: the reading ends in the crates
//! or in a message, never in a panic.
//!
//! Checksums: none.

/// One run: the bytes, read as a list where they are text.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = atomos_engine::sbom::crates::read(text);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
