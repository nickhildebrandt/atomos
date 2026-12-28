// SPDX-License-Identifier: Apache-2.0

//! The manifest of who each path of a tree written for the sandbox belongs
//! to, as its inside reads it to apply it (`atomos_engine::sandbox::Manifest`):
//! one entry a path -- the path a length of eight bytes, little-endian, and
//! as many bytes, the owner's user and group, a byte saying whether a mode
//! is told and four bytes of it, and the attributes counted, each name and
//! value such a field. Written by the sandbox's outside and read by its
//! inside -- the two halves of the sandbox -- from a file in the build's
//! work directory.
//!
//! Checksums: none.

use atomos_engine::sandbox::Manifest;

/// One run: the bytes as a manifest, read or refused; one read is written
/// as the very bytes it was read from, which read as the same manifest
/// again.
fn exercise(data: &[u8]) {
    if let Ok(manifest) = Manifest::read(data) {
        let written = manifest.written();
        assert_eq!(written, data, "one writing of each manifest");
        assert_eq!(Manifest::read(&written).ok().as_ref(), Some(&manifest));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
