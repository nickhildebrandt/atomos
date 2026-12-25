// SPDX-License-Identifier: Apache-2.0

//! A network's file of lease names as `atomos-lease-names` reads it (§7:
//! every parser boundary, decision 0076): the network, its domain, the
//! labels refused, the names taken, the machines of the project reserved
//! their names and their aliases -- read whole or refused at a line. A file
//! that reads, written again by the one writer, reads as the same names.
//!
//! Checksums: none.

use atomos_lease_names_definition::{read, written};

/// One run: the bytes as a file of names.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(names) = read(text) else {
        return;
    };
    let again = written(&names);
    assert_eq!(
        read(&again).as_ref(),
        Ok(&names),
        "{names:?} written as {again:?}"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
