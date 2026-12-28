// SPDX-License-Identifier: Apache-2.0

//! The record of what was staged for the tree the sandbox keeps from one
//! run to the next, as its inside reads it (`atomos_engine::sandbox::Staged`):
//! the paths gone from the image, and the hard links to make, each count
//! and each path a length of eight bytes, little-endian, and as many bytes.
//! Written by the sandbox's outside and read by its inside -- the two
//! halves of the sandbox -- from a file in the build's work directory.
//!
//! Checksums: none.

use atomos_engine::sandbox::Staged;

/// One run: the bytes as a record, read or refused; one read is written as
/// the very bytes it was read from, which read as the same record again.
fn exercise(data: &[u8]) {
    if let Ok(staged) = Staged::read(data) {
        let written = staged.written();
        assert_eq!(written, data, "one writing of each record");
        assert_eq!(Staged::read(&written).ok().as_ref(), Some(&staged));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
