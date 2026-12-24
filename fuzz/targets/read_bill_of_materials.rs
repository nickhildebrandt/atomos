// SPDX-License-Identifier: Apache-2.0

//! An image's bill of materials as `atomos scan` reads it (§7: every parser
//! boundary): CycloneDX's JSON, each component's package URL and its
//! ancestors, and the source packages a scan matches, found in it. A bill
//! is handed over by whoever built the image: the reading ends in a bill or
//! in a message, never in a panic.

/// One run: the bill, read; the source packages it holds; and the bytes as
/// one package URL.
fn exercise(data: &[u8]) {
    if let Ok(bill) = atomos_scan::bill::read(data) {
        let _ = atomos_scan::matching::subjects(&bill);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = atomos_scan::purl::read(text);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
