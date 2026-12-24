// SPDX-License-Identifier: Apache-2.0

//! The workspace's `Cargo.lock`, as the build of the image programs reads
//! it for the crates it fetches (§7: every parser boundary): every line one
//! cargo writes, and every package from crates.io, by name, version and
//! checksum.
//!
//! The reader answers or refuses, never panics, and stops; every crate it
//! answers has a name and a version that make one folder and one address --
//! no separator, no `..` -- and a checksum of sixty-four digits. A seed is
//! this workspace's own lock file, cut short, and one with a crate from a
//! git repository.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(crates) = atomos_engine::programs::vendored::read(text) else {
        return;
    };
    for locked in crates {
        let folder = locked.folder();
        assert!(
            !folder.contains('/') && !locked.name.contains("..") && !locked.version.contains('/'),
            "a crate whose folder or address leaves its place"
        );
        assert!(locked.checksum.len() == 64, "a checksum that is none");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
