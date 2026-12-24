// SPDX-License-Identifier: Apache-2.0

//! A `Content-Range` as the fetch scheduler reads it from an archive's
//! answer to a part of a file (§7: every parser boundary; PF-3): the server
//! may send anything, and the reading ends in a range whose first byte is
//! not past its last and whose size, where it names one, holds it -- or in
//! an error.
//!
//! Checksums: none.

use atomos_oci::fetch::range;

/// One run: the bytes as the header's value.
fn exercise(data: &[u8]) {
    if let Ok(value) = std::str::from_utf8(data)
        && let Ok(read) = range::read(value)
    {
        assert!(read.first <= read.last, "{value:?}");
        if let Some(size) = read.size {
            assert!(read.last < size, "{value:?}");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
