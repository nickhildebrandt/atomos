// SPDX-License-Identifier: Apache-2.0

//! §9 and §7a rule 14: **a fix names its fault** (class P). A commit whose
//! type is `fix` carries `Fault-type`, `Trigger`, `Fault-class`,
//! `Found-by` and `Should-find`, each once, and `Impact` but for a fault
//! of the tests and the CI alone, each a word of
//! [`crate::faults`]' vocabulary ([`faulted`]); where its finder acts later
//! than the kind that should have found it, the fault escaped, and
//! `Escape: ESC-<n>` names the ledger's entry the same commit adds,
//! classified in the same words ([`escaped`]); a commit of another type
//! names no fault. The stage judges the commits its base does not hold, so
//! every fix that lands after the rule carries them; `develop`'s history
//! before it is not read. A rule binds what is written after it
//! ([`binds`]): a commit first written before [`SINCE`] -- its author date,
//! which a rebase, a cherry-pick and an amend keep, and a message the hook
//! is handed today's -- is judged by the rules it was written under, so a train that moves its older fixes onto
//! a line holding the rule is not red by the move alone.
//!
//! Everything here is pure: the CI's driver asks git for the message, the
//! trailers `git interpret-trailers --parse --no-divider` reads from it,
//! and the ledger's texts on each side of the change.

use crate::Day;
use crate::commits::Verdict;
use crate::escapes;
use crate::faults::{
    self, Classification, FaultClass, Impact, Kind, Trigger, Typed, Unknown, Word,
};

/// The trailer of a fix's fault's type and qualifier, `<type>, <qualifier>`.
pub(crate) const FAULT_TYPE: &str = "Fault-type";

/// The trailer of a fix's fault's trigger.
pub(crate) const TRIGGER: &str = "Trigger";

/// The trailer of a fix's fault's impact, where it touched a quality of the
/// product.
pub(crate) const IMPACT: &str = "Impact";

/// The trailer of a fix's fault's class.
pub(crate) const FAULT_CLASS: &str = "Fault-class";

/// The trailer of what found a fix's fault.
pub(crate) const FOUND_BY: &str = "Found-by";

/// The trailer of the kind that should have found a fix's fault.
pub(crate) const SHOULD_FIND: &str = "Should-find";

/// The trailer of an escaped fault's entry of the ledger, which the fix adds.
pub(crate) const ESCAPE: &str = "Escape";

/// The trailers a fix carries, each once, beside [`IMPACT`] where its fault
/// touched a quality of the product and [`ESCAPE`] where it escaped.
const FAULT: [&str; 5] = [FAULT_TYPE, TRIGGER, FAULT_CLASS, FOUND_BY, SHOULD_FIND];

/// The type of a commit that mends a fault.
const FIX: &str = "fix";

/// The first day a commit is held to the rule, `YYYY-MM-DD` of the
/// author's date: a day the trains were told of before it (the
/// coordinator, 2026-12-30), so that a fix written on an older tree, which
/// knew no rule, never goes red for a rule it could not know.
pub const SINCE: &str = "2027-01-01";

/// Whether the rule binds a commit first written on `written`, its
/// author's day -- for a message the hook is handed, today: one written on
/// [`SINCE`] or after, and one whose day is not known, a date Git gives in
/// no form the calendar reads, which is held, never let pass.
#[must_use]
pub fn binds(written: Option<Day>) -> bool {
    match (written, Day::written(SINCE)) {
        (Some(written), Some(since)) => written >= since,
        _ => true,
    }
}

/// Whether `trailers`, git's reading of a message's closing block, give an
/// `Escape`: the one test of it, for the driver that reads the ledger only
/// then and for every reader beside.
#[must_use]
pub fn names_escape(trailers: &str) -> bool {
    !values(trailers, ESCAPE).is_empty()
}

/// Each value `trailers` gives `key`, in git's order: what follows `Key:`
/// on a line of git's reading of the closing block, trimmed.
fn values<'t>(trailers: &'t str, key: &str) -> Vec<&'t str> {
    trailers
        .split('\n')
        .filter_map(|line| line.split_once(':'))
        .filter(|(named, _)| *named == key)
        .map(|(_, value)| value.trim())
        .collect()
}

/// The type a message's subject begins with: what stands before its scope,
/// its `!` or its `:`.
fn kind_of(message: &str) -> &str {
    let subject = message.split('\n').next().unwrap_or_default();
    subject.split(['(', '!', ':']).next().unwrap_or_default()
}

/// How a trailer of a fault is written, for a finding that asks for it.
fn form(key: &str) -> String {
    let value = match key {
        FAULT_TYPE => "<type>, <qualifier>",
        TRIGGER => "<trigger>",
        IMPACT => "<impact>",
        FAULT_CLASS => "<class>",
        FOUND_BY | SHOULD_FIND => "<kind>",
        _ => "ESC-<n>",
    };
    format!("{key}: {value}")
}

/// The first value of `key` in `trailers`, read by `reader`; a verdict where
/// it does not read.
fn read_one<T>(
    trailers: &str,
    key: &str,
    reader: fn(&str) -> Result<T, Unknown>,
    verdicts: &mut Vec<Verdict>,
) -> Option<T> {
    let value = values(trailers, key).first().copied()?;
    reader(value)
        .map_err(|unknown| {
            verdicts.push(Verdict::new(
                format!(
                    "{key}: {} (\u{a7}9; \u{a7}7a rule 14)",
                    atomos_error::said(&unknown)
                ),
                None,
                format!(
                    "write it as {}, the {} a word of docs/escapes.md's vocabulary",
                    form(key),
                    unknown.attribute
                ),
            ));
        })
        .ok()
}

/// The fault a fix's `trailers` classify, where each of its trailers reads.
#[must_use]
pub fn classification(trailers: &str) -> Option<Classification> {
    classified(trailers, &mut Vec::new())
}

/// The fault `trailers` classify, where each reads; a verdict in `verdicts`
/// for each that does not.
fn classified(trailers: &str, verdicts: &mut Vec<Verdict>) -> Option<Classification> {
    let typed = read_one(trailers, FAULT_TYPE, Typed::read, verdicts);
    let trigger = read_one(trailers, TRIGGER, faults::read::<Trigger>, verdicts);
    let impact = values(trailers, IMPACT)
        .first()
        .map(|_| read_one(trailers, IMPACT, faults::read::<Impact>, verdicts));
    let class = read_one(trailers, FAULT_CLASS, faults::read::<FaultClass>, verdicts);
    let found_by = read_one(trailers, FOUND_BY, faults::read::<Kind>, verdicts);
    let should_find = read_one(trailers, SHOULD_FIND, faults::read::<Kind>, verdicts);
    if let Some(kind) = should_find.filter(|kind| !kind.may_be_expected()) {
        verdicts.push(Verdict::new(
            format!(
                "{SHOULD_FIND}: \"{}\" finds what a kind let through, and is no kind that should \
                 have found it (\u{a7}9; \u{a7}7a rule 14)",
                kind.word()
            ),
            None,
            "name the kind of test or check that should have found it, a kind of \
             docs/escapes.md's table whose Should find is yes",
        ));
    }
    Some(Classification {
        typed: typed?,
        trigger: trigger?,
        impact: impact.map_or(Some(None), |read| read.map(Some))?,
        class: class?,
        found_by: found_by?,
        should_find: should_find.filter(|kind| kind.may_be_expected())?,
    })
}

/// Every verdict on the trailers of a fault (§9; §7a rule 14): a fix
/// carries `Fault-type`, `Trigger`, `Fault-class`, `Found-by` and
/// `Should-find`, each once and a word of the vocabulary, its `Impact`
/// once but for a fault of the tests and the CI alone, which has none, and,
/// exactly where its finder acts later than the kind
/// that should have found it, an `Escape` naming an entry's id; a commit of
/// another type carries none of them. `message` is as git gives it,
/// `trailers` what `git interpret-trailers --parse --no-divider` reads from
/// it.
///
/// Holds: REQ-CI-6123, REQ-CI-6124; class P -- the trailers state the
/// fault's classification, in the words the ledger holds.
#[must_use]
pub fn faulted(message: &str, trailers: &str) -> Vec<Verdict> {
    let named: Vec<&str> = FAULT
        .iter()
        .chain([&IMPACT, &ESCAPE])
        .copied()
        .filter(|key| !values(trailers, key).is_empty())
        .collect();
    let mut verdicts = Vec::new();
    if kind_of(message) != FIX {
        if !named.is_empty() {
            verdicts.push(Verdict::new(
                format!(
                    "carries the trailers of a fault, {}, and is no fix (\u{a7}9)",
                    named.join(", ")
                ),
                None,
                "name a fault in the trailers of the fix that mends it, and in no other commit",
            ));
        }
        return verdicts;
    }
    let missing: Vec<&str> = FAULT
        .iter()
        .copied()
        .filter(|key| !named.contains(key))
        .collect();
    if !missing.is_empty() {
        verdicts.push(Verdict::new(
            format!(
                "a fix names its fault in its trailers, and these are missing: {} (\u{a7}9; \
                 \u{a7}7a rule 14)",
                missing.join(", ")
            ),
            Some(format!(
                "write:    {}",
                missing
                    .iter()
                    .map(|key| form(key))
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
            "add them to the closing trailer block, each a word of docs/escapes.md's vocabulary",
        ));
    }
    for key in &named {
        let given = values(trailers, key).len();
        if given > 1 {
            verdicts.push(Verdict::new(
                format!("gives {key} {given} times: a fault has one (\u{a7}9; \u{a7}7a rule 14)"),
                None,
                format!("keep one {key} trailer"),
            ));
        }
    }
    let escape = values(trailers, ESCAPE).first().copied();
    if let Some(id) = escape.filter(|id| !escapes::is_id(id)) {
        verdicts.push(Verdict::new(
            format!(
                "{ESCAPE}: \"{id}\" is no entry's id of the ledger (\u{a7}9; \u{a7}7a rule 14)"
            ),
            None,
            format!("write it as {}", form(ESCAPE)),
        ));
    }
    if let Some(classification) = classified(trailers, &mut verdicts) {
        verdicts.extend(impact_said(classification));
        verdicts.extend(escape_said(classification, escape));
    }
    verdicts
}

/// The verdict on a fix's impact where it is not as its class asks: one
/// where the fault is the tests' and the CI's alone, none for another.
fn impact_said(classification: Classification) -> Option<Verdict> {
    if classification.impact_is_due() {
        return None;
    }
    let class = classification.class.word();
    Some(match classification.impact {
        Some(impact) => Verdict::new(
            format!(
                "{IMPACT}: {}, but a fault of the class {class} is the tests' and the CI's alone, \
                 and touches no quality of the product (\u{a7}9; \u{a7}7a rule 14)",
                impact.word()
            ),
            None,
            format!("take the {IMPACT} trailer away, or name the fault's class as it is"),
        ),
        None => Verdict::new(
            format!(
                "a fix of a fault of the class {class} names no {IMPACT}: the quality of the \
                 product it touched (\u{a7}9; \u{a7}7a rule 14)"
            ),
            Some(format!("write:    {}", form(IMPACT))),
            "add it, a key of CONTRIBUTING \u{a7}7a rule 13's table",
        ),
    })
}

/// The verdict on a fix's `escape` where its fault is `classification`: a
/// later finder without one, or one where the finder acts no later.
fn escape_said(classification: Classification, escape: Option<&str>) -> Option<Verdict> {
    let (found, should) = (classification.found_by, classification.should_find);
    let places = format!(
        "found by {} at {}, {} {} at {}",
        found.word(),
        found.place().word(),
        if classification.is_escape() {
            "later than"
        } else {
            "no later than"
        },
        should.word(),
        should.place().word()
    );
    match (classification.is_escape(), escape) {
        (true, None) => Some(Verdict::new(
            format!(
                "{places}, which should have found it: the fault escaped, and the fix names no \
                 {ESCAPE} (\u{a7}7a rule 14)"
            ),
            None,
            format!(
                "add its entry to docs/escapes.md in this commit and name it: {}",
                form(ESCAPE)
            ),
        )),
        (false, Some(id)) => Some(Verdict::new(
            format!(
                "names {ESCAPE}: {id}, but was {places}, which should have found it: no escape \
                 (\u{a7}7a rule 14)"
            ),
            None,
            format!("take the {ESCAPE} trailer away, or name the kinds as they were"),
        )),
        _ => None,
    }
}

/// Every verdict on the entry a fix's `Escape` trailer names (§7a rule 14):
/// an entry the ledger holds after the change and did not before it, which
/// classifies the fault as the trailers do. `before` and `after` are the
/// ledger's texts on each side of the change, empty where it is not there.
/// Nothing where the trailers name no entry's id: [`faulted`] says that.
///
/// Holds: REQ-CI-6124; class P -- the escape's entry is the fix's own.
#[must_use]
pub fn escaped(trailers: &str, before: &str, after: &str) -> Vec<Verdict> {
    let Some(id) = values(trailers, ESCAPE)
        .first()
        .copied()
        .filter(|id| escapes::is_id(id))
    else {
        return Vec::new();
    };
    let ledger = escapes::LEDGER;
    let entries = escapes::escapes(after);
    let Some(entry) = entries.get(id) else {
        return vec![Verdict::new(
            format!(
                "names {ESCAPE}: {id}, which {ledger} does not hold after it (\u{a7}7a rule 14)"
            ),
            None,
            format!("add the entry {id} to {ledger} in this commit, the fix that mends it"),
        )];
    };
    if escapes::escapes(before).contains_key(id) {
        return vec![Verdict::new(
            format!(
                "names {ESCAPE}: {id}, an entry {ledger} held before it: an escape's entry is \
                 added by the fix that mends it (\u{a7}7a rule 14)"
            ),
            None,
            format!("add a new entry to {ledger} in this commit, its id counted up, and name it"),
        )];
    }
    let Some(said) = classification(trailers) else {
        return Vec::new();
    };
    let Some(entry) = entry else {
        return vec![Verdict::new(
            format!(
                "names {ESCAPE}: {id}, whose entry does not read in the words of a fault \
                 (\u{a7}7a rule 14)"
            ),
            None,
            "write the entry as rule C-ESCAPES-2 says, in docs/escapes.md's vocabulary",
        )];
    };
    let differing = differences(*entry, said);
    if differing.is_empty() {
        return Vec::new();
    }
    vec![Verdict::new(
        format!(
            "its entry {id} classifies the fault otherwise than its trailers (\u{a7}7a rule 14)"
        ),
        Some(format!("differing: {}", differing.join("; "))),
        "classify the fault once, the same in the entry and in the trailers",
    )]
}

/// Each attribute in which the entry's `entry` and the trailers' `said`
/// differ: its name, the entry's word and the trailers'.
fn differences(entry: Classification, said: Classification) -> Vec<String> {
    let impact = |impact: Option<Impact>| impact.map_or("--", Impact::word);
    [
        (FAULT_TYPE, entry.typed.to_string(), said.typed.to_string()),
        (
            TRIGGER,
            entry.trigger.word().to_owned(),
            said.trigger.word().to_owned(),
        ),
        (
            IMPACT,
            impact(entry.impact).to_owned(),
            impact(said.impact).to_owned(),
        ),
        (
            FAULT_CLASS,
            entry.class.word().to_owned(),
            said.class.word().to_owned(),
        ),
        (
            FOUND_BY,
            entry.found_by.word().to_owned(),
            said.found_by.word().to_owned(),
        ),
        (
            SHOULD_FIND,
            entry.should_find.word().to_owned(),
            said.should_find.word().to_owned(),
        ),
    ]
    .into_iter()
    .filter(|(_, written, named)| written != named)
    .map(|(key, written, named)| format!("{key} {named}, the entry {written}"))
    .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{binds, classification, escaped, faulted, names_escape};
    use crate::Day;
    use crate::commits::{TRAILERS, Verdict};
    use crate::escapes;
    use crate::faults::{Kind, Word};

    /// The closing block of a fix: its fault's trailers as git reads
    /// them, `found_by` and `should_find` its kinds.
    fn block(found_by: &str, should_find: &str) -> String {
        format!(
            "Fault-type: timing, incorrect\nTrigger: workload\nImpact: reliability\n\
             Fault-class: race\nFound-by: {found_by}\nShould-find: {should_find}\n"
        )
    }

    /// The findings of `verdicts`.
    fn said(verdicts: Vec<Verdict>) -> Vec<String> {
        verdicts
            .into_iter()
            .map(|verdict| verdict.finding)
            .collect()
    }

    /// The ledger's entries' table of one entry, `id`, classified as
    /// [`block`] says with `found_by` and `should_find`.
    fn ledger(id: &str, found_by: &str, should_find: &str) -> String {
        format!(
            "## The entries\n\n| {} |\n|{}\n| {id} | a | b | c | timing, incorrect | workload | \
             reliability | race | {found_by} | {should_find} | major: REQ-CI-1 | seen in \
             0123456789ab; mended by M0.1 | flaky | d | added: flakes by M0.1; red: `t` on \
             0123456789ab |\n",
            escapes::ENTRIES.join(" | "),
            " --- |".repeat(escapes::ENTRIES.len())
        )
    }

    /// Verifies: REQ-CI-6124. Technique: partition -- an `Escape` given,
    /// a key that only begins with its name, its name in a value, none.
    /// Oracle: specification (§9): a trailer is its key before the colon,
    /// as git reads it.
    #[test]
    fn an_escape_is_named_by_its_key_alone() {
        assert!(names_escape("Found-by: owner\nEscape: ESC-2\n"));
        assert!(names_escape("Escape:ESC-2"));
        assert!(!names_escape("Escaped: ESC-2\n"));
        assert!(!names_escape("Found-by: Escape: ESC-2\n"));
        assert!(!names_escape(""));
    }

    /// Verifies: REQ-CI-6123. Technique: decision-table -- the class
    /// `test-and-ci` or another, an impact said or not. Oracle:
    /// specification (§9; §7a rule 14).
    #[test]
    fn a_fix_names_an_impact_but_for_a_fault_of_the_tests_alone() {
        let no_impact = block("unit", "unit").replace("Impact: reliability\n", "");
        let verdicts = faulted("fix: x", &no_impact);
        assert_eq!(
            said(verdicts.clone()),
            [
                "a fix of a fault of the class race names no Impact: the quality of the \
                 product it touched (\u{a7}9; \u{a7}7a rule 14)"
            ]
        );
        assert_eq!(
            verdicts[0].note.as_deref(),
            Some("write:    Impact: <impact>")
        );
        let tests_alone = no_impact.replace("Fault-class: race", "Fault-class: test-and-ci");
        assert_eq!(said(faulted("fix: x", &tests_alone)), Vec::<String>::new());
        assert_eq!(
            said(faulted(
                "fix: x",
                &block("unit", "unit").replace("Fault-class: race", "Fault-class: test-and-ci")
            )),
            [
                "Impact: reliability, but a fault of the class test-and-ci is the tests' and \
                 the CI's alone, and touches no quality of the product (\u{a7}9; \u{a7}7a rule \
                 14)"
            ]
        );
    }

    /// Verifies: REQ-CI-6123. Technique: decision-table -- a fix with
    /// every trailer, with none, with one given twice, with a word of
    /// no attribute; a commit of another type with and without them.
    /// Oracle: specification (§9; §7a rule 14).
    #[test]
    fn a_fix_names_its_fault_in_the_vocabulary_and_another_commit_names_none() {
        assert_eq!(
            said(faulted("fix: x\n\nWhy.", &block("unit", "unit"))),
            Vec::<String>::new()
        );
        let without = faulted("fix(ci)!: x\n\nWhy.", "Languages-Dropped: a de\n");
        assert_eq!(without.len(), 1);
        assert_eq!(
            without[0].finding,
            "a fix names its fault in its trailers, and these are missing: Fault-type, \
             Trigger, Fault-class, Found-by, Should-find (\u{a7}9; \u{a7}7a rule 14)"
        );
        assert_eq!(
            without[0].note.as_deref(),
            Some(
                "write:    Fault-type: <type>, <qualifier>; Trigger: <trigger>; \
                 Fault-class: <class>; Found-by: <kind>; Should-find: <kind>"
            )
        );
        // A subject of another form than `fix: `: a scope and a `!`
        // are a fix still; a fixup and a revert are none.
        assert_eq!(
            said(faulted("fix(ci)!: x", &block("unit", "unit"))),
            Vec::<String>::new()
        );
        for other in ["fixup! fix: x", "revert: fix: x", "refix: x"] {
            assert_eq!(said(faulted(other, "")), Vec::<String>::new(), "{other}");
        }
        let twice = format!(
            "{}Found-by: review\nImpact: security\n",
            block("unit", "unit")
        );
        assert_eq!(
            said(faulted("fix: x", &twice)),
            [
                "gives Found-by 2 times: a fault has one (\u{a7}9; \u{a7}7a rule 14)",
                "gives Impact 2 times: a fault has one (\u{a7}9; \u{a7}7a rule 14)"
            ]
        );
        let unknown = block("laptop", "unit")
            .replace("timing, incorrect", "timing incorrect")
            .replace("Trigger: workload", "Trigger: load")
            .replace("Impact: reliability", "Impact: speed")
            .replace("Fault-class: race", "Fault-class: bug");
        let verdicts = faulted("fix: x", &unknown);
        assert_eq!(
            said(verdicts.clone()),
            [
                "Fault-type: \"timing incorrect\" is no type and qualifier of the vocabulary \
                 (one of: <type>, <qualifier>; a type one of function, assignment, \
                 interface, checking, timing, build, documentation, algorithm, a qualifier \
                 one of missing, incorrect) (\u{a7}9; \u{a7}7a rule 14)",
                "Trigger: \"load\" is no trigger of the vocabulary (one of: \
                 design-conformance, logic-flow, lateral-compatibility, concurrency, \
                 internal-document, language-dependency, side-effects, rare-situation, \
                 simple-path, complex-path, function-coverage, variation, sequencing, \
                 function-interaction, workload, recovery, restart, hardware-configuration, \
                 software-configuration, normal-mode) (\u{a7}9; \u{a7}7a rule 14)",
                "Impact: \"speed\" is no impact of the vocabulary (one of: functional, \
                 performance.time-behaviour, performance.capacity, \
                 performance.resource-utilisation, compatibility, interaction, reliability, \
                 security, maintainability, flexibility, safety, integrity, concurrency, \
                 endurance, localisation, reproducibility) (\u{a7}9; \u{a7}7a rule 14)",
                "Fault-class: \"bug\" is no class of the vocabulary (one of: race, \
                 environment, resource, parse, security-policy, distributed-protocol, \
                 performance, logic, integration, test-and-ci) (\u{a7}9; \u{a7}7a rule 14)",
                "Found-by: \"laptop\" is no kind of the vocabulary (one of: static, unit, \
                 integration, golden, property, fault-injection, model, coverage, breaker, \
                 acceptance, review, flakes, oracle, fuzz, mutation, endurance, update, \
                 budget, advisory, stage-3, chance-red, later-block, audit, hardware, owner, \
                 field) (\u{a7}9; \u{a7}7a rule 14)",
            ]
        );
        assert_eq!(
            verdicts[1].action,
            "write it as Trigger: <trigger>, the trigger a word of docs/escapes.md's \
             vocabulary"
        );
        assert_eq!(classification(&unknown), None);
        assert_eq!(
            said(faulted("fix: x", &block("owner", "audit"))),
            [
                "Should-find: \"audit\" finds what a kind let through, and is no kind that \
                 should have found it (\u{a7}9; \u{a7}7a rule 14)"
            ]
        );
        assert_eq!(said(faulted("feat: x\n\nWhy.", "")), Vec::<String>::new());
        assert_eq!(
            said(faulted(
                "docs: x\n\nWhy.",
                "Found-by: review\nEscape: ESC-1\nLanguages-Dropped: a de\n"
            )),
            ["carries the trailers of a fault, Found-by, Escape, and is no fix (\u{a7}9)"]
        );
        // A subject of no type is no fix: its form is judged elsewhere.
        assert_eq!(said(faulted("fixes: x", "")), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6124. Technique: decision-table -- a finder
    /// later or no later than its should-find, with an `Escape` and
    /// without, and one that names no entry's id. Oracle:
    /// specification (§7a rule 14).
    #[test]
    fn a_later_finder_names_its_escape_and_no_other_fix_does() {
        assert_eq!(
            said(faulted("fix: x", &block("chance-red", "unit"))),
            [
                "found by chance-red at develop, later than unit at block, which should have \
                 found it: the fault escaped, and the fix names no Escape (\u{a7}7a rule 14)"
            ]
        );
        let escaped_block = format!("{}Escape: ESC-11\n", block("chance-red", "unit"));
        assert_eq!(
            said(faulted("fix: x", &escaped_block)),
            Vec::<String>::new()
        );
        assert_eq!(
            said(faulted(
                "fix: x",
                &format!("{}Escape: ESC-11\n", block("chance-red", "fuzz"))
            )),
            [
                "names Escape: ESC-11, but was found by chance-red at develop, no later than \
                 fuzz at develop, which should have found it: no escape (\u{a7}7a rule 14)"
            ]
        );
        assert_eq!(
            said(faulted(
                "fix: x",
                &format!("{escaped_block}Escape: ESC-12\n")
            )),
            ["gives Escape 2 times: a fault has one (\u{a7}9; \u{a7}7a rule 14)"]
        );
        assert_eq!(
            said(faulted(
                "fix: x",
                &format!("{}Escape: 11\n", block("chance-red", "unit"))
            )),
            ["Escape: \"11\" is no entry's id of the ledger (\u{a7}9; \u{a7}7a rule 14)"]
        );
    }

    /// Verifies: REQ-CI-6124. Technique: decision-table -- the entry
    /// added by the change and classified alike; not in the ledger
    /// after it; in the ledger before it; classified otherwise; not
    /// reading. Oracle: specification (§7a rule 14).
    #[test]
    fn an_escape_names_the_entry_its_commit_adds_classified_alike() {
        let trailers = format!("{}Escape: ESC-11\n", block("chance-red", "unit"));
        let after = ledger("ESC-11", "chance-red", "unit");
        assert_eq!(said(escaped(&trailers, "", &after)), Vec::<String>::new());
        assert_eq!(
            said(escaped(
                &trailers,
                &ledger("ESC-10", "owner", "unit"),
                &after
            )),
            Vec::<String>::new()
        );
        assert_eq!(
            said(escaped(
                &trailers,
                "",
                &ledger("ESC-10", "chance-red", "unit")
            )),
            [
                "names Escape: ESC-11, which docs/escapes.md does not hold after it (\u{a7}7a \
                 rule 14)"
            ]
        );
        assert_eq!(
            said(escaped(&trailers, &after, &after)),
            [
                "names Escape: ESC-11, an entry docs/escapes.md held before it: an escape's \
                 entry is added by the fix that mends it (\u{a7}7a rule 14)"
            ]
        );
        let otherwise = escaped(&trailers, "", &ledger("ESC-11", "hardware", "acceptance"));
        assert_eq!(
            said(otherwise.clone()),
            [
                "its entry ESC-11 classifies the fault otherwise than its trailers (\u{a7}7a rule 14)"
            ]
        );
        assert_eq!(
            otherwise[0].note.as_deref(),
            Some(
                "differing: Found-by chance-red, the entry hardware; Should-find unit, the \
                 entry acceptance"
            )
        );
        let other_words = after
            .replace("| reliability |", "| -- |")
            .replace(
                "timing, incorrect | workload",
                "checking, missing | restart",
            )
            .replace("| race |", "| logic |");
        assert_eq!(
            escaped(&trailers, "", &other_words)[0].note.as_deref(),
            Some(
                "differing: Fault-type timing, incorrect, the entry checking, missing; \
                 Trigger workload, the entry restart; Impact reliability, the entry --; \
                 Fault-class race, the entry logic"
            )
        );
        assert_eq!(
            said(escaped(
                &trailers,
                "",
                &after.replace("| race |", "| bug |")
            )),
            [
                "names Escape: ESC-11, whose entry does not read in the words of a fault \
                 (\u{a7}7a rule 14)"
            ]
        );
        // No entry's id named, or trailers that do not read: nothing
        // here, faulted says it.
        assert_eq!(
            said(escaped(&block("chance-red", "unit"), "", &after)),
            Vec::<String>::new()
        );
        assert_eq!(
            said(escaped(
                &trailers.replace("Fault-class: race", "Fault-class: bug"),
                "",
                &after
            )),
            Vec::<String>::new()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6124. Technique: property. Oracle: relation.
        /// Any two kinds a fix names: it is told of a missing `Escape`
        /// exactly where its finder acts later than the kind that should
        /// have found it, and never asked one where a kind that finds
        /// only what another let through is named to have found it.
        #[test]
        fn a_fix_is_asked_its_escape_exactly_where_its_finder_acts_later(
            found in proptest::sample::select(Kind::ALL),
            should in proptest::sample::select(Kind::ALL),
        ) {
            let verdicts = said(faulted("fix: x", &block(found.word(), should.word())));
            let asked = verdicts.iter().any(|finding| finding.contains("names no Escape"));
            prop_assert_eq!(
                asked,
                should.may_be_expected() && found.place() > should.place(),
                "{:?}",
                verdicts
            );
            prop_assert_eq!(verdicts.is_empty(), should.may_be_expected() && !asked);
            prop_assert!(TRAILERS.contains(&"Escape"));
        }
    }

    /// Verifies: REQ-CI-6123. Technique: boundary -- the day before the
    /// rule's first, its first, the one after, and no day. Oracle:
    /// specification (a rule binds what is written after it).
    #[test]
    fn the_rule_binds_a_commit_written_from_its_first_day_and_one_of_no_day() {
        let day = |text| Some(Day::written(text).expect("a day"));
        assert!(!binds(day("2026-12-31")), "written before the rule");
        assert!(binds(day("2027-01-01")), "its first day");
        assert!(binds(day("2027-01-02")), "after it");
        assert!(binds(None), "a day not known is held");
    }
}
