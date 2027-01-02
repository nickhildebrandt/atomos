// SPDX-License-Identifier: Apache-2.0

//! A suite's release file, once its signature has been checked (decision
//! 0024), as the build reads the date of a suite and the hashes of the
//! indices it lists (§7: every parser boundary; decision 0273): one
//! paragraph, its `Date` and `Valid-Until`, and each line of its `SHA256`.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! release file as Debian writes one, shortened, and one cut short.
//!
//! Checksums: the suite's OpenPGP signature, which the archive's key
//! checks before the release file is read; the reader behind it called
//! directly, `read`.

use atomos_debian::release;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(release) = release::read(text) else {
        return;
    };
    for listed in &release.sha256 {
        assert!(
            release.listed(listed.path).is_some(),
            "a file listed that is not found by its path"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
