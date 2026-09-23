// SPDX-License-Identifier: Apache-2.0

//! The configuration file, fed bytes nobody wrote.
//!
//! This is the whole of level one and level two: parse, validate each
//! declaration, then check the file against itself. Everything the target
//! reaches is pure — no filesystem, no clock, no network — so a crash here is
//! always reproducible from the input alone.
//!
//! A rejected file is the expected outcome for almost every input and is not a
//! finding. What counts is a panic, an abort or a hang — and those come from
//! files that get far enough to build part of the model and then trip over it.
//!
//! The proptest properties in `atomos-config` reach the same surface from the
//! other side: a generator that mostly produces *valid* files. This one goes
//! deep into the rejection paths, that one into the acceptance paths.

/// One run. Deliberately not inlined into the AFL entry point, so that the
/// interesting half of this file compiles and runs under ordinary cargo.
fn exercise(data: &[u8]) {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let _ = atomos_config::parse("fuzz.yaml", source);
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, the target reads one input from stdin and exits. That is not a
/// fallback: it is how a crash found by AFL gets reproduced, under a debugger
/// and without the fuzzer in the way.
///
///     cargo run --manifest-path fuzz/Cargo.toml --bin parse_config < crash
///
/// It also means the target is compiled by every ordinary build, so it cannot
/// quietly rot into something that no longer builds while the fuzz stage is
/// skipping for want of the tool.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("parse_config: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
