// SPDX-License-Identifier: Apache-2.0

//! What `atomos-lease-names` told the resolver, as it reads it back from its
//! state directory at its next start (§7: every parser boundary, decision
//! 0076): the names held, the aliases answered and the refusals said, a line
//! each, read whole or refused at a line. A file that reads, written again
//! by the one writer, reads as the same.
//!
//! Checksums: none.

use atomos_lease_names::told::{read, written};

/// One run: the bytes as the file of what was told.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(told) = read(text) else {
        return;
    };
    let again = written(&told);
    assert_eq!(
        read(&again).as_ref(),
        Ok(&told),
        "{told:?} written as {again:?}"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
