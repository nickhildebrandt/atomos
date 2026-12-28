// SPDX-License-Identifier: Apache-2.0

//! A lease of atomos's cache as a collection reads it: the line that says
//! what the holding build's root is anchored at -- a record's path in
//! hexadecimal, or a name -- and the line that names the project whose
//! machines its command builds, in hexadecimal, each where it has one and
//! each ended by its line break -- or refused, a line it cannot read or one
//! cut short before its line break among it, and then the lease names
//! nothing. Written by atomos, read from a directory anybody who can write
//! the cache can write to.
//!
//! Checksums: none.

use atomos_cache::lease;

/// One run: the bytes as a lease's file.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // What reads is written as text no longer than it was read from -- the
    // same lines, hexadecimal in its lower case -- and reads back as itself.
    let Ok(holder) = lease::read(text) else {
        return;
    };
    let written = holder.written();
    assert_eq!(written.len(), text.len());
    assert_eq!(lease::read(&written), Ok(holder));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
