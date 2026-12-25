// SPDX-License-Identifier: Apache-2.0

//! What the router's continuous jobs leave in their results directory, as
//! `cargo xtask continuous import` reads it (decision 0059): the input's
//! first byte picks the reader -- a list of cargo-mutants' mutants, a
//! run's `outcomes.json`, a run directory's name, the fuzzing job's record
//! of its campaigns -- and the rest is read by it. The router's VM writes
//! them, and anyone with its account could. Whatever they are, each is
//! refused or read; a mutant read is named as it was written, and a
//! campaign read is written as a line that reads as itself.
//!
//! Checksums: none.

use atomos_ci::continuous::{campaigns, mutants, outcomes, runs};

/// One run: read the input by the reader its first byte picks.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match pick % 4 {
        0 => {
            if let Ok(read) = mutants::read(&text) {
                for mutant in &read {
                    let again = mutants::read(&mutant.name()).expect("a name reads");
                    assert_eq!(
                        again,
                        std::slice::from_ref(mutant),
                        "{mutant:?} names itself"
                    );
                }
            }
        }
        1 => {
            let _ = outcomes::read(&text);
        }
        2 => {
            if let Ok(name) = runs::read(&text) {
                assert!(!name.revision().is_empty());
                assert!(!name.said().is_empty());
            }
        }
        _ => {
            if let Ok(read) = campaigns::read(&text) {
                for campaign in &read {
                    assert_eq!(
                        campaigns::read(&campaign.line()).expect("a line reads"),
                        std::slice::from_ref(campaign)
                    );
                }
            }
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_mutation_results: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
