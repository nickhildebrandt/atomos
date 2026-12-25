// SPDX-License-Identifier: Apache-2.0

//! OVMF's variable store, read as `atomos test` and the acceptance tests'
//! harness read Debian's before they enrol a project's certificate in it
//! (§7: every parser boundary; roadmap M0.47). Whatever the bytes, the
//! reading ends in a store or in a message, never in a panic -- and a store
//! read is written back as the very bytes it was read from, and enrolled,
//! reads again.
//!
//! Checksums: the 16-bit sum to nought of the firmware volume's header.

/// One run: the store, written back and enrolled.
fn exercise(data: &[u8]) {
    let Ok(mut store) = atomos_qemu::variables::read(data) else {
        return;
    };
    assert!(
        store.bytes() == data,
        "a store read is not written back as it was read"
    );
    if store.enrol(b"a certificate", &[b"another"]).is_ok() {
        let written = store.bytes();
        let again = atomos_qemu::variables::read(&written)
            .unwrap_or_else(|why| panic!("an enrolled store does not read again: {why}"));
        assert!(
            again.bytes() == written,
            "an enrolled store is not written back as it was read"
        );
    }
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
        eprintln!("read_variables: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
