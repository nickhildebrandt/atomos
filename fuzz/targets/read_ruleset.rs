// SPDX-License-Identifier: Apache-2.0

//! The firewall's ruleset as `atomos-ruleset` reads it for the proof before
//! the version (§7: every parser boundary; decision 0309): nftables'
//! language, the part the `firewall` module writes, read to data or refused
//! at a line of the text; and what reads, made ready to evaluate or refused
//! as unmodelled, then evaluated over every packet where it has few rules --
//! what arrives and what the machine sends.
//! Every rule read is a line of the text and its text is the text's own;
//! every class the evaluation gives a fate holds a packet.

use atomos_ruleset::evaluation::{Evaluation, Included, Load};
use atomos_ruleset::rules::{self, Error};
use atomos_ruleset::space::Boundaries;

/// The most rules an input is evaluated with: each test of a set filled at
/// run time or a limit doubles the paths, and a fuzzer's run is to stay
/// well under a second.
const EVALUATED: usize = 8;

/// One run: the bytes as a ruleset's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines = text.lines().count().max(1);
    let ruleset = match rules::read(text) {
        Ok(ruleset) => ruleset,
        Err(
            Error::Unterminated { line }
            | Error::Unexpected { line, .. }
            | Error::Unmodelled { line, .. }
            | Error::Value { line, .. }
            | Error::Twice { line, .. },
        ) => {
            assert!(
                (1..=lines + 1).contains(&line),
                "a refusal at line {line} of {lines}"
            );
            return;
        }
        Err(Error::Ended { .. }) => return,
    };
    let mut count = 0;
    for chain in ruleset.tables.iter().flat_map(|table| &table.chains) {
        for rule in &chain.rules {
            assert!(
                (1..=lines).contains(&rule.line),
                "a rule at line {}",
                rule.line
            );
            assert!(text.contains(&rule.text), "{:?} is the text's", rule.text);
            count += 1;
        }
    }
    let Ok(evaluation) = Evaluation::new(
        &ruleset,
        &[] as &[(&str, Included<'_>)],
        &Boundaries::default(),
    ) else {
        return;
    };
    if count > EVALUATED {
        return;
    }
    for load in [Load::Any, Load::Within] {
        let everything = evaluation.space().everything();
        for outcome in evaluation
            .arriving(&everything, load)
            .into_iter()
            .chain(evaluation.sending(&everything, load))
        {
            assert!(!outcome.class.is_empty(), "a fate of no packet");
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
        eprintln!("read_ruleset: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
