// SPDX-License-Identifier: Apache-2.0

//! What `atomos-lease-names` told the resolver, as it reads it back from its
//! state directory at its next start (§7: every parser boundary, decision
//! 0076): the names held, the aliases answered and the refusals said, a line
//! each, read whole or refused at a line. A file that reads, written again
//! by the one writer, reads as the same.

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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_lease_names_told: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
