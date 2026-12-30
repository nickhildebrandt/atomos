// SPDX-License-Identifier: Apache-2.0

//! The firewall's ruleset as `atomos-ruleset` reads it for the proof before
//! the version (§7: every parser boundary; decision 0309): nftables'
//! language, the part the `firewall` module writes, read to data or refused
//! at a line of the text; and what reads, made ready to evaluate or refused
//! as unmodelled -- each set of interfaces it does not fix bounded, as the
//! IPv6 boundary's is, to its elements and the links joined at run time --
//! then evaluated over every packet where it has few rules -- what arrives
//! and what the machine sends.
//! Every rule read is a line of the text and its text is the text's own;
//! every class the evaluation gives a fate holds a packet.
//!
//! Checksums: none.

use atomos_ruleset::evaluation::{Additions, Evaluation, Included, Load};
use atomos_ruleset::rules::{self, Error, Key};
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
    let bounded: Vec<(&str, Additions)> = ruleset
        .tables
        .iter()
        .flat_map(|table| &table.sets)
        .filter(|set| set.key == Key::Interface && !set.constant)
        .map(|set| (set.name.as_str(), Additions::Joined(Vec::new())))
        .collect();
    let Ok(evaluation) = Evaluation::new(
        &ruleset,
        &[] as &[(&str, Included<'_>)],
        &bounded,
        &Boundaries::default(),
    ) else {
        return;
    };
    if count > EVALUATED {
        return;
    }
    for load in [Load::Any, Load::Within] {
        let everything = evaluation.space().everything();
        // A class of the evaluation's own space is never refused.
        let arriving = evaluation
            .arriving(&everything, load)
            .expect("the evaluation takes a class of its own space");
        let sending = evaluation
            .sending(&everything, load)
            .expect("the evaluation takes a class of its own space");
        for outcome in arriving.into_iter().chain(sending) {
            assert!(!outcome.class.is_empty(), "a fate of no packet");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
