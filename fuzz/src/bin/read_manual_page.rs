// SPDX-License-Identifier: Apache-2.0

//! What the test daemon reads of a page of the atomos Manual on a desktop
//! session's machine (§7: every parser boundary): the references a browser
//! follows from it and the search index it names. The page is the machine's
//! file, which anything may have changed; the reading ends in what it loads
//! or in an error.
//!
//! Checksums: none.

use atomos_testd::manual;

/// One run: the bytes as the page, which a browser reads as UTF-8.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = manual::read(text);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
