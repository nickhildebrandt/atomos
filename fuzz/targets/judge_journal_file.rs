// SPDX-License-Identifier: Apache-2.0

//! A journal file judged as `atomos journal verify` judges it (decision
//! 0095): its header read, every object walked and checked, every tag's
//! HMAC computed under its epoch's key, the entry arrays and the data hash
//! table followed -- with the key the tests' journals were sealed with, so
//! that a seed sealed with it reaches every check behind the seal. Each
//! input is judged twice: as it is, and with every tag sealed again over
//! what it holds now (`atomos_testkit::sealed::Resealer`), so that a byte
//! the fuzzer changed under a seal reaches the checks behind it rather than
//! stopping at the tag. The two verdicts are then held to each other as
//! two files of one copy are: the sealed span of each boot and its markers,
//! whether a file with no seal holds entries inside it, and whether one
//! beside it lacks the marker of its side. The verifier keeps nothing of
//! one file for the next -- it is judged through a shared reference -- so a
//! crash reproduces from its input alone. The file is whatever whoever was
//! root on the machine wrote.

use std::path::Path;

use atomos_testkit::sealed::Resealer;
use atomos_vault::sealing::{SealedSpans, Verdict, VerificationKey, Verifier};

/// The key `journalctl --setup-keys` printed for the tests' journals,
/// which seals nothing else.
const KEY: &str = include_str!("../../crates/atomos-testkit/data/journal/verification-key");

/// A verifier of the tests' key, its master key derived once as the
/// command derives it once for every file of a journal, and the resealer
/// of the same key.
fn made() -> (Verifier, Resealer) {
    let key = VerificationKey::read(KEY).unwrap_or_else(|malformed| {
        eprintln!("judge_journal_file: the tests' key is no key: {malformed}");
        std::process::exit(3);
    });
    let verifier = key.verifier().unwrap_or_else(|underived| {
        eprintln!("judge_journal_file: {underived}");
        std::process::exit(3);
    });
    let resealer = Resealer::new(KEY).unwrap_or_else(|| {
        eprintln!("judge_journal_file: the tests' key gives no resealer");
        std::process::exit(3);
    });
    (verifier, resealer)
}

/// One run: the bytes as a file put away, as they are and sealed again,
/// and the two verdicts held to each other as files of one copy.
fn exercise((verifier, resealer): &(Verifier, Resealer), data: &[u8]) {
    let judged = |bytes: &[u8]| verifier.judged(Path::new("system@fuzzed.journal"), bytes);
    let mut verdicts = vec![judged(data)];
    if let Some(resealed) = resealer.resealed(data) {
        verdicts.push(judged(&resealed));
    }
    let spans = SealedSpans::of(&verdicts);
    for verdict in &verdicts {
        match verdict {
            Verdict::Unverified(unverified) => {
                let _ = unverified.to_string();
            }
            Verdict::Plain(proof) => {
                let _ = spans.paused(proof);
                let _ = spans.unmarked(proof);
            }
            _ => {}
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    let made = made();
    afl::fuzz!(|data: &[u8]| {
        exercise(&made, data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("judge_journal_file: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&made(), &data);
}
