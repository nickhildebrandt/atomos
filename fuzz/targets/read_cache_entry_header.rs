// SPDX-License-Identifier: Apache-2.0

//! The header of an entry of atomos's cache, as every look at an entry
//! reads it from the entry's first bytes: `atomos-cache` and a line feed
//! and the payload's length, or `atomos-cache-zstd` and a line feed, the
//! length of its Zstandard frame and the length the frame holds, each
//! eight bytes little-endian; read, or refused as no entry's or as an
//! entry's cut short. Written by atomos, read from a directory anybody who
//! can write the cache can write to.
//!
//! Checksums: none.

use atomos_cache::header;

/// One run: the bytes as an entry's first bytes.
fn exercise(data: &[u8]) {
    match header::read(data) {
        Ok(found) => {
            // What reads is what is written: the very bytes it was read
            // from, the payload after them, and it reads back as itself.
            let written = found.written();
            assert!(data.starts_with(&written));
            assert_eq!(written.len() as u64, found.start());
            assert_eq!(header::read(&written).ok(), Some(found));
        }
        Err(header::Error::Cut) => {
            // Cut short: a header's beginning, which the lengths it lacks
            // make whole.
            let longest = header::Header::Compressed { frame: 0, holds: 0 }
                .written()
                .len();
            let mut whole = data.to_vec();
            whole.resize(longest, 0);
            assert!(header::read(&whole).is_ok());
        }
        Err(header::Error::Foreign) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
