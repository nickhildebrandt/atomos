// SPDX-License-Identifier: Apache-2.0

//! The firewall's ruleset as `atomos-ruleset`'s tests write it (§7: every
//! parser boundary; decision 0309 as amended 2026-12-30): nftables'
//! language, the part the value is shown in, read to the value or refused
//! at a line of the text; and what reads, made ready to evaluate or refused
//! as unmodelled -- each set of interfaces it does not fix bounded, as the
//! IPv6 boundary's is, to its elements and the links joined at run time --
//! then evaluated over every packet where it has few rules -- what arrives
//! and what the machine sends. Every rule read is a line of the text; what
//! reads is shown as text that reads back to it; every class the
//! evaluation gives a fate holds a packet. What follows a NUL byte is a
//! file of run time's elements the ruleset's sets are filled with
//! (`ExplainPacket` reads each as it stands): read into the sets the
//! ruleset declares, or refused at a line of its own; every element an
//! interval of its set's numbers, every set it fills one it names.
//!
//! Checksums: none.

use std::collections::BTreeMap;

use atomos_ruleset::evaluation::{Additions, Evaluation, Load};
use atomos_ruleset::rules::{self, Error, Key};
use atomos_ruleset::space::Boundaries;

/// The most rules an input is evaluated with: each test of a set filled at
/// run time or a limit doubles the paths, and a fuzzer's run is to stay
/// well under a second.
const EVALUATED: usize = 8;

/// One run: the bytes as a ruleset's text, and after a NUL byte a file of
/// run time's elements.
fn exercise(data: &[u8]) {
    let Ok(whole) = std::str::from_utf8(data) else {
        return;
    };
    let (text, filling) = whole.split_once('\0').unwrap_or((whole, ""));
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
            count += 1;
        }
    }
    filled(&ruleset, filling);
    // What a person is shown of what reads reads back to it, as it is
    // shown again (rules::shown): the text of no value is lost or added to.
    let shown = ruleset.to_string();
    let again = rules::read(&shown).unwrap_or_else(|error| panic!("{shown}: {error}"));
    assert_eq!(again.to_string(), shown);
    let bounded: Vec<(&str, Additions)> = ruleset
        .tables
        .iter()
        .flat_map(|table| &table.sets)
        .filter(|set| set.key == Key::Interface && !set.constant)
        .map(|set| (set.name.as_str(), Additions::Joined(Vec::new())))
        .collect();
    let Ok(evaluation) = Evaluation::new(&ruleset, &bounded, &Boundaries::default()) else {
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

/// `filling` read as a file of run time's elements into the sets `ruleset`
/// declares: refused at one of its lines, or each set it names filled with
/// intervals of numbers in their order.
fn filled(ruleset: &rules::Ruleset, filling: &str) {
    let lines = filling.lines().count().max(1);
    let mut held = BTreeMap::new();
    match rules::elements(filling, ruleset, &mut held) {
        Ok(named) => {
            for (set, elements) in &held {
                assert!(named.contains(set), "{set:?} filled and not named");
                for element in elements {
                    assert!(element.first <= element.last, "{element:?} of {set:?}");
                }
            }
        }
        Err(
            Error::Unterminated { line }
            | Error::Unexpected { line, .. }
            | Error::Unmodelled { line, .. }
            | Error::Value { line, .. }
            | Error::Twice { line, .. },
        ) => assert!(
            (1..=lines + 1).contains(&line),
            "a refusal at line {line} of {lines}"
        ),
        Err(Error::Ended { .. }) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
