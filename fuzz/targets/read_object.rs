// SPDX-License-Identifier: Apache-2.0

//! A loose object, inflated, as the build script of atomos-version reads a
//! commit kept loose (decision 0068): its kind, its length, its bytes.

/// One run.
fn exercise(data: &[u8]) {
    if let Ok((kind, bytes)) = atomos_revision::object::read(data) {
        let _ = atomos_revision::object::id(kind, bytes);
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
        eprintln!("read_object: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
