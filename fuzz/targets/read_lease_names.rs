// SPDX-License-Identifier: Apache-2.0

//! A network's file of lease names as `atomos-lease-names` reads it (§7:
//! every parser boundary, decision 0076): the network, its domain, the
//! labels refused, the names taken, the machines of the project reserved
//! their names and their aliases -- read whole or refused at a line. A file
//! that reads, written again by the one writer, reads as the same names.

use atomos_lease_names::names::{read, written};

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
        eprintln!("read_lease_names: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
