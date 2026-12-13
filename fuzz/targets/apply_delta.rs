// SPDX-License-Identifier: Apache-2.0

//! A pack's delta applied to its base, as the build script of
//! atomos-version makes a packed commit (decision 0068): the input's first
//! byte says how much of what follows is the base, the rest is the delta --
//! its lengths, its copies and its insertions.

/// One run.
fn exercise(data: &[u8]) {
    let Some((&split, rest)) = data.split_first() else {
        return;
    };
    let (base, delta) = rest.split_at(usize::from(split).min(rest.len()));
    // The reader's own budget: what a delta says it makes is believed only
    // as far as that, and a result is never longer than it says.
    if let Ok(made) = atomos_revision::delta::apply(base, delta, atomos_revision::store::BUDGET) {
        assert!(made.len() <= atomos_revision::store::BUDGET, "a result past the budget");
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
        eprintln!("apply_delta: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
