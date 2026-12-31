// SPDX-License-Identifier: Apache-2.0

//! [Measurement 0578](../../../docs/measurements/0578-the-fault-table-coded-twice.md)
//! held to its data: the study qualityconcept's table of the 468 faults
//! mended on `develop` from 2026-12-10 to 2026-12-28, the fifty of its fix
//! commits drawn by seed and coded a second time in the escape ledger's
//! words, the agreement of the two codings, and the faults since
//! 2026-12-13 that escaped by §7a rule 14's list and by the ledger's
//! definition of places, against what the ledger holds.
//!
//! The study's words are read into the ledger's (`atomos_conformance::
//! faults`) by one table each ([`class_of`], [`kind_of`]); a word the study
//! has and the vocabulary lacks is said where it is read.

use std::collections::BTreeSet;

use atomos_ci::digest;
use atomos_conformance::escapes;
use atomos_conformance::faults::{self, FaultClass, Impact, Kind, Trigger, Typed, Word};
use atomos_statistics::Agreement;

/// The study's table, as its strand D wrote it.
const TABLE: &str =
    include_str!("../../../docs/measurements/0578-the-fault-table-coded-twice/faults.tsv");

/// The fifty fixes coded a second time, blind, from the commits alone.
const RECODED: &str =
    include_str!("../../../docs/measurements/0578-the-fault-table-coded-twice/recoded.tsv");

/// The faults escaped by the ledger's places that it does not hold and
/// no lane has read yet.
const UNREAD: &str =
    include_str!("../../../docs/measurements/0578-the-fault-table-coded-twice/unread.tsv");

/// The escape ledger.
const LEDGER: &str = include_str!("../../../docs/escapes.md");

/// The seed the fifty were drawn by: each commit's place is the SHA-256
/// of `<seed>:<hash>`.
const SEED: &str = "20261231";

/// How many fixes were coded a second time.
const DRAWN: usize = 50;

/// The entries of the ledger this record read, as measurement 0578 names
/// them: the entries other blocks write -- after ESC-48, or at a number
/// below it the backfill left to another block -- are no part of its
/// figures.
const READ: [&str; 36] = [
    "ESC-1", "ESC-2", "ESC-3", "ESC-4", "ESC-5", "ESC-6", "ESC-7", "ESC-10", "ESC-11", "ESC-14",
    "ESC-17", "ESC-18", "ESC-23", "ESC-26", "ESC-27", "ESC-28", "ESC-29", "ESC-30", "ESC-31",
    "ESC-32", "ESC-33", "ESC-34", "ESC-35", "ESC-36", "ESC-37", "ESC-38", "ESC-39", "ESC-40",
    "ESC-41", "ESC-42", "ESC-43", "ESC-44", "ESC-45", "ESC-46", "ESC-47", "ESC-48",
];

/// The first day of the window rule 14's backfill counts.
const SINCE: &str = "2026-12-13";

/// A row of the study's table, its columns as it names them.
struct Fault<'t> {
    /// The fix commit, or the id of a fault without one.
    hash: &'t str,
    /// The day it was mended.
    date: &'t str,
    /// Its class, in the study's words.
    class: &'t str,
    /// Where the fault was: product, test, both, ci, docs, unknown.
    subject: &'t str,
    /// What found it, in the study's words.
    finder: &'t str,
    /// What should have, in the study's words.
    should: &'t str,
}

/// The study's rows.
fn table() -> Vec<Fault<'static>> {
    TABLE
        .lines()
        .skip(1)
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), 10, "{line}");
            Fault {
                hash: cells[0],
                date: cells[1],
                class: cells[3],
                subject: cells[4],
                finder: cells[5],
                should: cells[6],
            }
        })
        .collect()
}

/// The study's class in the ledger's words: a fault of the tests or the
/// CI themselves is the class `test-and-ci` whatever its kind, as the
/// vocabulary has it; the study's `build` and `ui`, which the vocabulary
/// lacks, are `integration` and `logic`; `none` is no fault.
fn class_of(class: &str, subject: &str) -> Option<FaultClass> {
    if matches!(subject, "test" | "ci") {
        return Some(FaultClass::TestAndCi);
    }
    let word = match class {
        "env" => "environment",
        "security" => "security-policy",
        "perf" => "performance",
        "build" => "integration",
        "ui" => "logic",
        "test" | "ci" => "test-and-ci",
        "none" => return None,
        other => other,
    };
    Some(FaultClass::from_word(word).unwrap_or_else(|| panic!("the class {class}")))
}

/// The study's kind -- a finder or what should have found -- in the
/// ledger's words: a QEMU test is an acceptance test, a flake a red by
/// chance after the landing, a measurement after the landing a reading of
/// what landed, the laptop its hardware tests, a performance gate a
/// budget, fault injection, an upgrade and the long run the vocabulary's
/// words for them; `unknown`, `n/a` and `none` say no kind.
fn kind_of(kind: &str) -> Option<Kind> {
    let word = match kind {
        "unknown" | "n/a" | "none" => return None,
        "qemu" => "acceptance",
        "flake" => "chance-red",
        "stage3" => "stage-3",
        "measurement" => "audit",
        "laptop" => "hardware",
        "perfgate" => "budget",
        "faultinj" => "fault-injection",
        "upgrade" => "update",
        "longrun" => "endurance",
        other => other,
    };
    Some(Kind::from_word(word).unwrap_or_else(|| panic!("the kind {kind}")))
}

/// Whether a fault found by `found_by` that `should_find` should have
/// found escaped, by the ledger's places; none where either is no kind.
fn escaped(found_by: Option<Kind>, should_find: Option<Kind>) -> Option<bool> {
    Some(found_by?.place() > should_find?.place())
}

/// A label for a kappa's column: the word, or what stands where none is.
fn said<T: Word>(value: Option<T>, none: &'static str) -> &'static str {
    value.map_or(none, Word::word)
}

/// The second coding's rows: hash, class, finder and what should have
/// found it, each a word of the ledger's vocabulary or what stands where
/// none is; its type, trigger and impact are read as the ledger's too.
fn recoded() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    recoded_of(RECODED)
}

/// The rows of a second coding written as `text`, read as [`recoded`]
/// reads the record's.
fn recoded_of(text: &str) -> Vec<(&str, &str, &str, &str)> {
    text.lines()
        .skip(1)
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), 10, "{line}");
            let (class, found_by, should_find) = (cells[4], cells[5], cells[6]);
            Typed::read(cells[1])
                .unwrap_or_else(|unknown| panic!("{}", atomos_error::said(&unknown)));
            faults::read::<Trigger>(cells[2])
                .unwrap_or_else(|unknown| panic!("{}", atomos_error::said(&unknown)));
            assert!(
                cells[3] == "--" || faults::read::<Impact>(cells[3]).is_ok(),
                "the impact {}",
                cells[3]
            );
            assert!(
                class == "none" || FaultClass::from_word(class).is_some(),
                "the class {class}"
            );
            for kind in [found_by, should_find] {
                assert!(
                    matches!(kind, "unknown" | "n/a") || Kind::from_word(kind).is_some(),
                    "the kind {kind}"
                );
            }
            (cells[0], class, found_by, should_find)
        })
        .collect()
}

/// What the entries of `ledger` this record read hold: their ids -- the
/// study's faults without a commit are the ledger's own -- and the commits
/// that mended them; the entries not in `READ`, which other blocks write,
/// are left out, so that an entry of one of the unread moves no figure of
/// the record.
fn held_by_the_record(ledger: &str) -> BTreeSet<String> {
    let read = |id: &String| READ.contains(&id.as_str());
    let entries = escapes::escapes(ledger).into_keys().filter(|id| read(id));
    let mends = escapes::mended(ledger)
        .into_iter()
        .filter(|(id, _)| read(id))
        .flat_map(|(_, mends)| mends);
    entries.chain(mends).collect()
}

/// Whether `held` holds the fault `hash`: an id whole, a commit by either
/// hash's prefix of the other.
fn holds(held: &BTreeSet<String>, hash: &str) -> bool {
    held.iter().any(|mend| {
        if escapes::is_id(mend) || escapes::is_id(hash) {
            mend == hash
        } else {
            mend.starts_with(hash) || hash.starts_with(mend.as_str())
        }
    })
}

/// Kappa and its standard error, each to three places.
fn figures(pairs: &[(&str, &str)]) -> (usize, String, String, String) {
    let agreement = Agreement::of(pairs).expect("items");
    (
        agreement.items(),
        format!("{:.3}", agreement.observed()),
        format!("{:.3}", agreement.kappa().expect("a kappa")),
        format!("{:.3}", agreement.standard_error().expect("an error")),
    )
}

/// Verifies: M0.711. Technique: exhaustive -- every commit of the
/// study's table ranked by its seed's digest. Oracle: specification
/// (measurement 0578, "The sample"): the fifty coded again are the first
/// fifty so drawn, in that order, none of the faults without a commit.
#[test]
fn the_fifty_coded_again_are_the_first_fifty_the_seed_draws() {
    let mut commits: Vec<(String, &str)> = table()
        .iter()
        .filter(|fault| fault.hash.len() == 11 && fault.hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|fault| {
            (
                digest::of_bytes(format!("{SEED}:{}", fault.hash).as_bytes()),
                fault.hash,
            )
        })
        .collect();
    assert_eq!(commits.len(), 445);
    commits.sort();
    let drawn: Vec<&str> = commits.iter().take(DRAWN).map(|(_, hash)| *hash).collect();
    let coded: Vec<&str> = recoded().iter().map(|(hash, ..)| *hash).collect();
    assert_eq!(coded, drawn);
}

/// Verifies: M0.711. Technique: exhaustive -- each column of the
/// fifty, and the escape both codings make of their kinds. Oracle:
/// specification (measurement 0578, "The agreement"): the figures the
/// record states.
#[test]
fn the_two_codings_agree_as_the_record_states() {
    let study: Vec<Fault<'static>> = table();
    let first = |hash: &str| {
        study
            .iter()
            .find(|fault| fault.hash == hash)
            .unwrap_or_else(|| panic!("{hash} in the study's table"))
    };
    let mut class = Vec::new();
    let mut found_by = Vec::new();
    let mut known = Vec::new();
    let mut should_find = Vec::new();
    let mut escape = Vec::new();
    for (hash, its_class, its_finder, its_should) in recoded() {
        let fault = first(hash);
        class.push((
            said(class_of(fault.class, fault.subject), "none"),
            its_class,
        ));
        let (finder, should) = (kind_of(fault.finder), kind_of(fault.should));
        found_by.push((said(finder, "unknown"), its_finder));
        if finder.is_some() && its_finder != "unknown" {
            known.push((said(finder, "unknown"), its_finder));
        }
        should_find.push((said(should, "n/a"), its_should));
        let (again, again_should) = (Kind::from_word(its_finder), Kind::from_word(its_should));
        let verdict = |escaped: Option<bool>| match escaped {
            Some(true) => "escaped",
            Some(false) => "in time",
            None => "unknown",
        };
        escape.push((
            verdict(escaped(finder, should)),
            verdict(escaped(again, again_should)),
        ));
    }
    let figures_of = |pairs: &[(&str, &str)]| {
        let (items, observed, kappa, spread) = figures(pairs);
        format!("{items} items, {observed} agreed, kappa {kappa} +- {spread}")
    };
    assert_eq!(
        [
            figures_of(&class),
            figures_of(&found_by),
            figures_of(&known),
            figures_of(&should_find),
            figures_of(&escape),
        ],
        [
            "50 items, 0.740 agreed, kappa 0.690 +- 0.074",
            "50 items, 0.540 agreed, kappa 0.354 +- 0.099",
            "16 items, 0.562 agreed, kappa 0.507 +- 0.140",
            "50 items, 0.540 agreed, kappa 0.492 +- 0.078",
            "50 items, 0.540 agreed, kappa 0.248 +- 0.115",
        ]
    );
}

/// Verifies: M0.711. Technique: exhaustive -- every fault of the
/// study's table since 2026-12-13. Oracle: specification (measurement
/// 0578, "The escapes since 2026-12-13"; §7a rule 14 and the ledger's
/// places): rule 14's list of finders gives 34 product faults, the
/// ledger's places 109 faults escaped of the 260 whose finder and
/// should-find are known, and the ledger holds every one of the 34 but the
/// five read and judged no escape.
#[test]
fn the_escapes_since_the_thirteenth_are_counted_and_the_ledger_holds_rule_14_s() {
    let study = table();
    let window: Vec<&Fault<'_>> = study.iter().filter(|fault| fault.date >= SINCE).collect();
    let listed: Vec<&str> = window
        .iter()
        .filter(|fault| {
            matches!(fault.finder, "stage3" | "laptop" | "owner")
                && matches!(fault.subject, "product" | "both")
        })
        .map(|fault| fault.hash)
        .collect();
    let by_places: Vec<&str> = window
        .iter()
        .filter(|fault| escaped(kind_of(fault.finder), kind_of(fault.should)) == Some(true))
        .map(|fault| fault.hash)
        .collect();
    let unjudged = window
        .iter()
        .filter(|fault| escaped(kind_of(fault.finder), kind_of(fault.should)).is_none())
        .count();
    let held = held_by_the_record(LEDGER);
    let is_held = |hash: &&str| holds(&held, hash);
    let unheld: Vec<&str> = listed
        .iter()
        .copied()
        .filter(|hash| !is_held(hash))
        .collect();
    assert_eq!(
        (window.len(), listed.len(), by_places.len(), unjudged),
        (451, 34, 109, 191)
    );
    // Rule 14's list holds five faults the ledger does not, each read from
    // its commit and judged no escape (measurement 0578, "The backfill"):
    // the pointer plane's power, which the laptop's hardware tests alone
    // could show and found; an example's build and a guard test, both found
    // before their blocks landed; the owner's change of a design the owner
    // proposed, which mended no fault; and the lock's compatibility path,
    // which decision 0082 ruled out.
    assert_eq!(
        unheld,
        [
            "bceb85f7326",
            "b12a7db5617",
            "aaf97c71dfc",
            "8978a9a6da0",
            "2f676f3fe99"
        ]
    );
    let remainder: Vec<&str> = by_places
        .iter()
        .copied()
        .filter(|hash| !is_held(hash))
        .collect();
    assert_eq!(remainder.len(), 81);
    // Four of them are among the five above; the rest are unread, each
    // named in the record's list for the lane that reads them.
    let unread: Vec<&str> = remainder
        .iter()
        .copied()
        .filter(|hash| !unheld.contains(hash))
        .collect();
    let listed_unread: Vec<&str> = UNREAD
        .lines()
        .skip(1)
        .map(|line| line.split('\t').next().unwrap_or_default())
        .collect();
    assert_eq!(unread.len(), 77);
    assert_eq!(unread, listed_unread);
}

/// The entry ESC-48 of `ledger` and a copy of it as `id`, mended by `hash`
/// where ESC-48 is mended by d3aca3df14f -- and so the copy's own mend, or
/// the case proves nothing: a copy still mended by d3aca3df14f would pass
/// whether or not the record leaves its id out.
fn copy_of_the_last(ledger: &str, id: &str, hash: &str) -> (String, String) {
    let last = ledger
        .lines()
        .find(|line| line.starts_with("| ESC-48 |"))
        .expect("the record's last entry");
    let copy = last
        .replacen("| ESC-48 |", &format!("| {id} |"), 1)
        .replacen("mended by d3aca3df14f", &format!("mended by {hash}"), 1);
    let mended = escapes::mended(&ledger.replacen(last, &format!("{last}\n{copy}"), 1))
        .remove(id)
        .unwrap_or_default();
    assert!(
        mended.iter().any(|mend| mend == hash) && !mended.iter().any(|mend| mend == "d3aca3df14f"),
        "the copy {id} of ESC-48 is mended by {hash}, not by ESC-48's d3aca3df14f: {mended:?}"
    );
    (last.to_owned(), copy)
}

/// Asserts that entries other blocks write into `ledger` for one of the
/// unread -- ESC-49, after the last the record read, and ESC-24, a number
/// below it the record did not read, whether or not `ledger` already holds
/// an entry of that id -- move nothing the record holds.
fn entries_of_other_blocks_move_nothing(ledger: &str) {
    assert!(
        !READ.contains(&"ESC-24") && !READ.contains(&"ESC-49"),
        "ESC-24 and ESC-49 are numbers the record did not read"
    );
    let (last, later) = copy_of_the_last(ledger, "ESC-49", "22a7c6a8f5b");
    let (_, between) = copy_of_the_last(ledger, "ESC-24", "2fe55602642");
    let grown = ledger.replacen(&last, &format!("{last}\n{later}"), 1);
    let filled = ledger.replacen(&last, &format!("{between}\n{last}"), 1);
    assert!(holds(&held_by_the_record(ledger), "d3aca3df14f"));
    assert!(!holds(&held_by_the_record(&grown), "22a7c6a8f5b"));
    assert!(!holds(&held_by_the_record(&filled), "2fe55602642"));
    assert!(!holds(&held_by_the_record(&filled), "ESC-24"));
    assert_eq!(held_by_the_record(&grown), held_by_the_record(ledger));
    assert_eq!(held_by_the_record(&filled), held_by_the_record(ledger));
}

/// Verifies: M0.711. Technique: partition -- an entry another block
/// writes for one of the unread, after the last the record read and at a
/// number below it the record did not read, beside the ledger this record
/// read and beside that ledger once another block has written its own
/// entry at that number. Oracle: specification (measurement 0578, "The
/// escapes since 2026-12-13": its figures are of the 36 entries it names,
/// and an entry another block writes at one of the numbers between them,
/// or after ESC-48, moves none of them).
#[test]
fn an_entry_written_after_the_record_moves_none_of_its_figures() {
    entries_of_other_blocks_move_nothing(LEDGER);
    let (last, theirs) = copy_of_the_last(LEDGER, "ESC-24", "6ceb06a14c1");
    let landed = LEDGER.replacen(&last, &format!("{theirs}\n{last}"), 1);
    assert!(!holds(&held_by_the_record(&landed), "6ceb06a14c1"));
    assert_eq!(held_by_the_record(&landed), held_by_the_record(LEDGER));
    entries_of_other_blocks_move_nothing(&landed);
}

/// Verifies: M0.711. Technique: partition -- a second coding's row whose
/// type and qualifier, trigger or impact is no word of the vocabulary.
/// Oracle: specification (the brief's item 3: every column in the
/// vocabulary of `atomos_conformance::faults`).
#[test]
fn a_second_coding_out_of_the_vocabulary_is_refused() {
    let header = "hash\ttype\ttrigger\timpact\tclass\tfound_by\tshould_find\tsubject\t\
                  sure\twhy\n";
    let row = |typed: &str, trigger: &str, impact: &str| {
        format!(
            "{header}0123456789a\t{typed}\t{trigger}\t{impact}\trace\tunit\tunit\tproduct\t\
             high\ta\n"
        )
    };
    assert_eq!(
        recoded_of(&row("checking, missing", "workload", "--")),
        [("0123456789a", "race", "unit", "unit")]
    );
    for wrong in [
        row("checking, misssing", "workload", "--"),
        row("checking", "workload", "--"),
        row("checking, missing", "luck", "--"),
        row("checking, missing", "workload", "speed"),
    ] {
        let read = std::panic::catch_unwind(|| recoded_of(&wrong).len());
        assert!(read.is_err(), "{wrong}");
    }
}
