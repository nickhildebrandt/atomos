// SPDX-License-Identifier: Apache-2.0

//! References as Git keeps them in files, as the build script of
//! atomos-version follows `HEAD` to a commit (decision 0068): a reference's
//! file, symbolic or naming an object, and `packed-refs`.

/// One run.
fn exercise(data: &[u8]) {
    let _ = atomos_revision::refs::Target::read(data);
    if let Ok(packed) = atomos_revision::refs::Packed::read(data) {
        let _ = packed.get("refs/heads/main");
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
        eprintln!("read_refs: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
