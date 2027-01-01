// SPDX-License-Identifier: Apache-2.0

//! The rules of the escape ledger's words and entries, by their breakers,
//! passers and the forms each cell is read in.

use proptest::prelude::*;

use super::{
    BOOK_PAGE, Basis, CONTRIBUTING, Clause, ENTRIES, ENTRIES_RULE, Error, LEDGER, LEVELS, PAGE,
    ROADMAP, RULE_13, Red, Seen, WORDS, WORDS_RULE, added, differences_in, escape_classes, escapes,
    graded, is_commit, is_difference, is_id, level_of_path, mended, parenthesised, red, seen,
};
use crate::faults::{
    Classification, EscapeClass, FaultClass, FaultType, Impact, Kind, Qualifier, Remedy, Trigger,
    Typed, Word,
};
use crate::specification;
use crate::{Rule, Tree};

/// The entries' table of `rows`, each a row's cells after its id.
fn ledger(rows: &[(&str, &str)]) -> String {
    let mut text = format!(
        "## The entries\n\n| {} |\n|{}\n",
        ENTRIES.join(" | "),
        " --- |".repeat(ENTRIES.len())
    );
    text.extend(
        rows.iter()
            .map(|(id, cells)| format!("| {id} | a | b | c | {cells} |\n")),
    );
    text
}

/// What `rule` finds in a tree of `files`, each finding as its line and
/// its message.
fn found(rule: &Rule, files: &[(&str, &str)]) -> Vec<(usize, String)> {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(*path, text.as_bytes());
    }
    (rule.check)(&tree)
        .into_iter()
        .map(|finding| {
            assert_eq!(finding.rule, rule.id);
            (finding.line, finding.message)
        })
        .collect()
}

/// The messages of what `rule` finds in a tree of `files`.
fn messages(rule: &Rule, files: &[(&str, &str)]) -> Vec<String> {
    found(rule, files)
        .into_iter()
        .map(|(_, message)| message)
        .collect()
}

/// Verifies: REQ-CI-6125. Technique: partition -- one breaker a kind
/// of finding. Oracle: specification.
#[test]
fn every_breaker_of_the_words_is_found_for_what_it_breaks() {
    let said: Vec<Vec<String>> = WORDS_RULE
        .breakers
        .all()
        .iter()
        .map(|case| {
            (WORDS_RULE.check)(&case.tree())
                .into_iter()
                .map(|finding| finding.message)
                .collect()
        })
        .collect();
    // No table at all: a finding for each of the eight tables of the
    // words and one for the escapes by month.
    assert_eq!(said[0].len(), 9, "{:?}", said[0]);
    assert_eq!(
        said[0][8],
        "the ledger has no table of the escapes by month, whose header is | Month | Escapes \
         | no requirement | unverified requirement | missing partition | weak oracle | \
         environment not modelled | flaky | gate not run |"
    );
    assert!(said[0][0].starts_with(
        "the ledger has no table of the types, whose header begins \"Type\": list each word \
         of atomos_conformance::faults, in its order: function, assignment, "
    ));
    assert!(
        said[1].iter().any(|message| message.starts_with(
            "the table of the kinds lists smoke, and atomos_conformance::faults static, unit, "
        ) && message.ends_with(
            ": missing static, unit, integration, golden, property, fault-injection, model, \
             coverage, breaker, acceptance, review, flakes, oracle, fuzz, mutation, \
             endurance, update, budget, advisory, stage-3, chance-red, later-block, audit, \
             hardware, owner, field, not of the code smoke; one list, in the code's order"
        )),
        "{:?}",
        said[1]
    );
    assert_eq!(
        said[2],
        ["rule 13's keys are functional, beauty, and the impacts of \
             atomos_conformance::faults functional, performance.time-behaviour, \
             performance.capacity, performance.resource-utilisation, compatibility, \
             interaction, reliability, security, maintainability, flexibility, safety, \
             integrity, concurrency, endurance, localisation, reproducibility: a fault's \
             impact is a quality of rule 13's, one list -- change both together"]
    );
    assert_eq!(
        said[3],
        [
            "the escape ledger is missing: every escaped fault is an entry of it, in the \
             words of a fault (\u{a7}7a rule 14)"
        ]
    );
    assert_eq!(
        said[4].last().map(String::as_str),
        Some(
            "the escapes by month's header is not | Month | Escapes | no requirement | \
             unverified requirement | missing partition | weak oracle | environment not \
             modelled | flaky | gate not run |, with its separator row: a column for each \
             escape class of atomos_conformance::faults, in its order"
        )
    );
}

/// Verifies: REQ-CI-6125. Technique: partition -- a column the code
/// decides, each changed: a class's remedy, a kind's place, whether a
/// kind should find; and a word moved out of the code's order. Oracle:
/// specification.
#[test]
fn a_column_the_code_decides_is_held_to_what_it_decides() {
    let check = |ledger: &str| messages(&WORDS_RULE, &[(LEDGER, ledger), (CONTRIBUTING, RULE_13)]);
    assert_eq!(check(WORDS), Vec::<String>::new());
    assert_eq!(
        check(&WORDS.replace("| `parse` | a | `fuzz` |", "| `parse` | a | `property` |")),
        [
            "the class parse's remedy by default is fuzz, as atomos_conformance::faults \
             decides it; the ledger says \"property\""
        ]
    );
    assert_eq!(
        check(&WORDS.replace(
            "| `budget` | `develop` | yes | a |",
            "| `budget` | `block` | no | a |"
        )),
        [
            "the kind budget's place is develop, as atomos_conformance::faults decides it; \
             the ledger says \"block\"",
            "the kind budget's should find is yes, as atomos_conformance::faults decides \
             it; the ledger says \"no\""
        ]
    );
    let reordered = WORDS.replace(
        "| `missing` | a |\n| `incorrect` | a |",
        "| `incorrect` | a |\n| `missing` | a |",
    );
    assert_eq!(
        check(&reordered),
        ["the table of the qualifiers lists incorrect, missing, and \
             atomos_conformance::faults missing, incorrect: missing none, not of the code \
             none; one list, in the code's order"]
    );
    // A row that lacks a column the code decides says nothing there.
    let short = WORDS.replace("| `logic` | a | `property` |", "| `logic` | a |");
    assert_eq!(
        check(&short),
        [
            "the class logic's remedy by default is property, as atomos_conformance::faults \
             decides it; the ledger says nothing"
        ]
    );
}

/// Verifies: REQ-CI-6125. Technique: exhaustive. Oracle: specification.
/// The impacts are rule 13's keys of CONTRIBUTING as committed, in its
/// order, and the ledger's tables of the words the code's, as
/// committed.
#[test]
fn the_repository_s_ledger_and_rule_13_hold_the_code_s_words() {
    let contributing = include_str!("../../../../CONTRIBUTING.md");
    let committed = include_str!("../../../../docs/escapes.md");
    assert_eq!(
        messages(
            &WORDS_RULE,
            &[(LEDGER, committed), (CONTRIBUTING, contributing)]
        ),
        Vec::<String>::new()
    );
}

/// What the rule of the entries finds in each of its breakers: each
/// finding's line and message.
fn breakers_said() -> Vec<Vec<(usize, String)>> {
    ENTRIES_RULE
        .breakers
        .all()
        .iter()
        .map(|case| {
            (ENTRIES_RULE.check)(&case.tree())
                .into_iter()
                .map(|finding| (finding.line, finding.message))
                .collect()
        })
        .collect()
}

/// Verifies: REQ-CI-6125. Technique: partition -- one breaker a kind
/// of finding. Oracle: specification.
#[test]
fn every_breaker_of_the_entries_is_found_for_what_it_breaks() {
    let said = breakers_said();
    assert_eq!(
        said[0],
        [(
            5,
            "ESC-1: what it added: \"unit\" names a test of the instance, no remedy of its \
             class (\u{a7}7a rule 8): name the generator or construction that reaches every \
             fault of the class -- one of: property, fault-injection, model, breaker, \
             flakes, fuzz, endurance, update, budget, hardware, decision-table, simulator, \
             construction -- and tell the instance's test after \" -- \", as its seed"
                .to_owned()
        )]
    );
    assert_eq!(
        said[1],
        [(
            5,
            "ESC-1: what it added: \"the test that failed, marked\" is no clause of what it \
             added: write \"added: <remedies> by <rows>\" or \"open: <remedies> by <rows>\", \
             what else it says after \" -- \""
                .to_owned()
        )]
    );
    assert_eq!(
        said[2],
        [(
            5,
            "ESC-1: found by unit at block, no later than unit at block, which should have \
             found it: a fault found where it should be is no escape (\u{a7}7a rule 14)"
                .to_owned()
        )]
    );
    assert_eq!(
        said[5],
        [
            (
                5,
                "ESC-1: a fault of the class race names no impact: a fault of the tests and \
                 the CI alone touches no quality of the product, every other one a key of \
                 rule 13's"
                    .to_owned()
            ),
            (
                5,
                "ESC-1: \"flaky (d (e)\" names no escape class (one of: no requirement, \
                 unverified requirement, missing partition, weak oracle, environment not \
                 modelled, flaky, gate not run), each perhaps followed by why in parentheses, \
                 \"; \" between them"
                    .to_owned()
            ),
            (
                5,
                "ESC-1: what it added is open by M0.3, a row done: write what landed as \
                 \"added:\", or name the row that carries what is still open"
                    .to_owned()
            ),
        ]
    );
    assert_eq!(
        said[8],
        [(
            0,
            format!(
                "the ledger has no table of its entries, whose header is | {} |",
                ENTRIES.join(" | ")
            )
        )]
    );
}

/// Verifies: REQ-CI-6125. Technique: partition -- a remedy that runs
/// the whole product said of no class; the escapes by month with a
/// month of no entry, a count of another, a month given twice, a month
/// of entries without its row, and an entry whose found names no day.
/// Oracle: specification (the coordinator, 2026-12-28 13:37; the review
/// of faulttrailers, finding 2): the counts are the entries'.
#[test]
fn a_remedy_names_its_class_and_the_months_count_the_entries() {
    let said = breakers_said();
    assert_eq!(
        said[6],
        [(
            5,
            "ESC-1: what it added: \"hardware\" runs the whole product, and said of no class \
             it is the run that found the fault again: write \"hardware (<the class it \
             reaches beyond its instance>)\""
                .to_owned()
        )]
    );
    let said: Vec<(usize, &str)> = said[7]
        .iter()
        .map(|(line, message)| (*line, message.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            (
                6,
                "ESC-2: its found does not begin with its day, YYYY-MM-DD, by whose month \
                 the escapes by month count it"
            ),
            (13, "2026-11: no entry was found in it: take its row away"),
            (
                14,
                "2026-12: the entries count | 2026-12 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 0 |, and \
                 the row says | 2026-12 | 2 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |"
            ),
            (
                15,
                "2026-12 is given twice: the escapes by month have one row a month"
            ),
            (
                11,
                "2027-01: the entries found in it have no row of the escapes by month: \
                 write | 2027-01 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |"
            ),
        ]
    );
}

/// Verifies: REQ-CI-6125. Technique: partition -- an entry whose every
/// classifying cell names no word, and one given twice beside a row
/// short of cells. Oracle: specification.
#[test]
fn every_cell_of_an_entry_that_does_not_read_is_found() {
    let said = breakers_said();
    let unread: Vec<&str> = said[3]
        .iter()
        .map(|(_, message)| message.as_str())
        .collect();
    assert_eq!(
        unread,
        [
            "\"ESC-01\" is no entry's id: ESC- and a number, without a leading nought",
            "ESC-01: its type: \"protocol\" is no type of the vocabulary (one of: function, \
             assignment, interface, checking, timing, build, documentation, algorithm)",
            "ESC-01: its trigger: \"luck\" is no trigger of the vocabulary (one of: \
             design-conformance, logic-flow, lateral-compatibility, concurrency, \
             internal-document, language-dependency, side-effects, rare-situation, \
             simple-path, complex-path, function-coverage, variation, sequencing, \
             function-interaction, workload, recovery, restart, hardware-configuration, \
             software-configuration, normal-mode)",
            "ESC-01: its impact: \"speed\" is no impact of the vocabulary (one of: \
             functional, performance.time-behaviour, performance.capacity, \
             performance.resource-utilisation, compatibility, interaction, reliability, \
             security, maintainability, flexibility, safety, integrity, concurrency, \
             endurance, localisation, reproducibility), or -- for none",
            "ESC-01: its class: \"bug\" is no class of the vocabulary (one of: race, \
             environment, resource, parse, security-policy, distributed-protocol, \
             performance, logic, integration, test-and-ci)",
            "ESC-01: its found by: \"laptop\" is no kind of the vocabulary (one of: static, \
             unit, integration, golden, property, fault-injection, model, coverage, breaker, \
             acceptance, review, flakes, oracle, fuzz, mutation, endurance, update, budget, \
             advisory, stage-3, chance-red, later-block, audit, hardware, owner, field)",
            "ESC-01: its should find: \"hope\" is no kind of the vocabulary (one of: static, \
             unit, integration, golden, property, fault-injection, model, coverage, breaker, \
             acceptance, review, flakes, oracle, fuzz, mutation, endurance, update, budget, \
             advisory, stage-3, chance-red, later-block, audit, hardware, owner, field)",
            "ESC-01: its level: \"grave\" is no level: write \"<critical, major or minor>: \
             <the requirements the defect violated>\", or, where none asked for the \
             behaviour, \"<level>: no requirement, <the path of the code mended>\"",
            "ESC-01: where it was seen: \"the laptop\" is no seen-in: write \"<what it was \
             seen in, a commit named>; mended by <commits or roadmap rows>\" or \"...; not \
             mended yet, by <rows>\", and \"not recorded (<why>)\" where no commit was kept",
            "ESC-01: \"bad luck\" names no escape class (one of: no requirement, unverified \
             requirement, missing partition, weak oracle, environment not modelled, flaky, \
             gate not run), each perhaps followed by why in parentheses, \"; \" between them",
            "ESC-01: what it added says nothing of its regression's red: write \"red: \
             `<test>` on <the mend's parent>\", \"red: `<test>` not run on <the mend's \
             parent> (<why>) by <rows>\", \"red: no test (<why>) by <rows>\" or \"red: not \
             runnable by a lane (<why>)\"",
            "ESC-01: what it added names \"M9.9\", no row of the roadmap: name the row of \
             the block that carries the remedy",
        ]
    );
    assert_eq!(
        said[4],
        [
            (
                6,
                "ESC-1 is given twice: an id is never given twice".to_owned()
            ),
            (7, "ESC-2: has 3 cells, the entries' header 15".to_owned()),
        ]
    );
}

/// Verifies: REQ-CI-6125. Technique: partition -- a should-find that
/// finds only what a kind let through, a header of other columns, no
/// ledger. Oracle: specification.
#[test]
fn an_entry_names_a_kind_that_should_have_found_it_under_the_entries_header() {
    let check = |text: &str| {
        found(
            &ENTRIES_RULE,
            &[
                (LEDGER, text),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
            ],
        )
    };
    assert_eq!(
        check(&ledger(&[(
            "ESC-1",
            "timing, incorrect | workload | reliability | race | field | owner | critical: \
             REQ-CI-1 | seen in 0123456789ab; mended by M0.3 | flaky | e | open: flakes by \
             M0.1; red: not runnable by a lane (a claim)"
        )])),
        [(
            5,
            "ESC-1: \"owner\" found what a kind let through, and is no kind that should have \
             found it: name the kind of test or check that should have"
                .to_owned()
        )]
    );
    let other = ledger(&[]).replace("| Added |", "| Remedy |");
    assert_eq!(
        check(&other),
        [(
            3,
            format!(
                "the entries' header is not | {} |, with its separator row",
                ENTRIES.join(" | ")
            )
        )]
    );
    assert_eq!(
        messages(&ENTRIES_RULE, &[(atomos_roadmap::PATH, ROADMAP)]),
        [
            "the escape ledger is missing: every escaped fault is an entry of it, in the \
             words of a fault (\u{a7}7a rule 14)"
        ]
    );
}

/// Verifies: REQ-CI-6125. Technique: partition -- clauses added and
/// open, several remedies and rows, prose after them, a remedy that is
/// no word, a clause without its rows. Oracle: specification.
#[test]
fn what_an_entry_added_is_read_as_its_typed_clauses() {
    assert_eq!(
        added("added: property, fuzz by M0.1; open: simulator by M0.2, M0.3 -- a; b -- c")
            .map(|added| added.clauses),
        Ok(vec![
            Clause {
                open: false,
                remedies: vec![
                    Remedy::Generator(Kind::Property),
                    Remedy::Generator(Kind::Fuzz)
                ],
                rows: vec!["M0.1"]
            },
            Clause {
                open: true,
                remedies: vec![Remedy::Simulator],
                rows: vec!["M0.2", "M0.3"]
            },
        ])
    );
    assert_eq!(
        added("open: hope by M0.1"),
        Err(Error::NoRemedy("hope".to_owned()))
    );
    assert_eq!(
        added("added: property"),
        Err(Error::NoRows("added: property".to_owned()))
    );
    // The red is a clause of its own, its separators inside its
    // parentheses separating nothing.
    let read =
        added("added: flakes by M0.1; red: no test (a; b) by M0.2; red: `t` on 0123456789 -- c")
            .expect("clauses");
    assert_eq!(read.clauses.len(), 1);
    assert_eq!(
        read.reds,
        [
            Red::NoTest(vec!["M0.2"]),
            Red::Shown {
                tests: vec!["t"],
                commit: "0123456789"
            }
        ]
    );
    assert_eq!(added("red: maybe"), Err(Error::NoRed("maybe".to_owned())));
}

/// Verifies: REQ-CI-6125. Technique: partition -- each remedy that runs
/// the whole product with its class, without, with an empty one; a
/// remedy of a generator with a reach; separators inside a reach; a
/// reach not closed. Oracle: specification (the coordinator, 2026-12-28
/// 13:37): such a remedy is admitted only where it says the class it
/// reaches beyond its instance.
#[test]
fn a_remedy_that_runs_the_whole_product_is_read_only_with_its_class() {
    for remedy in [Kind::Hardware, Kind::Endurance, Kind::Update] {
        let word = remedy.word();
        assert_eq!(
            added(&format!("open: {word} by M0.1")),
            Err(Error::NoReach(Remedy::Generator(remedy)))
        );
        assert_eq!(
            added(&format!("open: {word} () by M0.1")),
            Err(Error::NoReach(Remedy::Generator(remedy)))
        );
        assert_eq!(
            added(&format!(
                "open: {word} (every app's start; cold, warm by turns) by M0.1"
            ))
            .map(|added| added.clauses),
            Ok(vec![Clause {
                open: true,
                remedies: vec![Remedy::Generator(remedy)],
                rows: vec!["M0.1"]
            }])
        );
    }
    assert_eq!(
        added("added: property (every sequence of keys), budget by M0.1, M0.2; open: fuzz by M0.3")
            .map(|added| added.clauses),
        Ok(vec![
            Clause {
                open: false,
                remedies: vec![
                    Remedy::Generator(Kind::Property),
                    Remedy::Generator(Kind::Budget)
                ],
                rows: vec!["M0.1", "M0.2"]
            },
            Clause {
                open: true,
                remedies: vec![Remedy::Generator(Kind::Fuzz)],
                rows: vec!["M0.3"]
            },
        ])
    );
    assert_eq!(
        added("open: hardware (every frame by M0.1").map(|added| added.clauses),
        Err(Error::Unpaired(
            "open: hardware (every frame by M0.1".to_owned()
        ))
    );
    assert_eq!(
        added("open: hardware (every frame) x by M0.1").map(|added| added.clauses),
        Err(Error::NoRemedy("hardware (every frame) x".to_owned()))
    );
}

/// Verifies: REQ-CI-6125. Technique: partition -- one class, several,
/// a reason holding the separator, a phrase of no class. Oracle:
/// specification.
#[test]
fn an_entry_s_escape_classes_are_read_past_their_reasons() {
    assert_eq!(escape_classes("flaky"), Ok(vec![EscapeClass::Flaky]));
    assert_eq!(
        escape_classes("no requirement (a; b); weak oracle (c (d))"),
        Ok(vec![EscapeClass::NoRequirement, EscapeClass::WeakOracle])
    );
    assert_eq!(
        escape_classes("weak oracle; nobody looked"),
        Err(Error::NoEscapeClass("nobody looked".to_owned()))
    );
    // Parentheses that do not pair could hide a part: the whole is
    // refused.
    for unpaired in ["flaky (x; nonsense", "flaky) (x"] {
        assert_eq!(
            escape_classes(unpaired),
            Err(Error::NoEscapeClass(unpaired.to_owned()))
        );
    }
    assert!(is_id("ESC-10"));
    for id in ["ESC-", "ESC-0", "ESC-01", "ESC-1a", "esc-1", "ESC1"] {
        assert!(!is_id(id), "{id}");
    }
}

/// Verifies: REQ-CI-6124. Technique: partition -- a row that reads, one
/// that does not, a ledger without entries. Oracle: specification.
#[test]
fn the_reader_gives_each_entry_s_classification_by_its_id() {
    let text = ledger(&[
        (
            "ESC-3",
            "interface, missing | hardware-configuration | reliability | environment | \
             hardware | acceptance | major: REQ-CI-2 | seen in 0123456789ab; mended by M0.1 \
             | environment not modelled (TE-1) | e | added: simulator by M0.1; red: not \
             runnable by a lane (a claim)",
        ),
        (
            "ESC-4",
            "interface | workload | -- | race | owner | unit | a | b | flaky | e | open: flakes \
             by M0.1",
        ),
    ]);
    let read = escapes(&text);
    assert_eq!(read.len(), 2);
    assert_eq!(
        read["ESC-3"],
        Some(Classification {
            typed: Typed {
                fault_type: FaultType::Interface,
                qualifier: Qualifier::Missing,
            },
            trigger: Trigger::HardwareConfiguration,
            impact: Some(Impact::Reliability),
            class: FaultClass::Environment,
            found_by: Kind::Hardware,
            should_find: Kind::Acceptance,
        })
    );
    assert_eq!(read["ESC-4"], None);
    assert!(escapes("# no entries\n").is_empty());
    // What mended each: ESC-3's seen-in reads, ESC-4's does not.
    assert_eq!(
        mended(&text).into_iter().collect::<Vec<_>>(),
        [("ESC-3".to_owned(), vec!["M0.1".to_owned()])]
    );
    assert!(mended("# no entries\n").is_empty());
}

/// Verifies: REQ-CI-6233. Technique: partition -- one breaker a kind
/// of finding of what an entry states of its incident and of the test
/// environments' differences. Oracle: specification (ISO/IEC/IEEE
/// 29119-3:2021 section 8.11; 29119-2:2021 section 8.3.4.2 c).
#[test]
fn every_breaker_of_an_entry_s_incident_and_the_differences_is_found() {
    let said = breakers_said();
    let messages = |index: usize| -> Vec<(usize, &str)> {
        said[index]
            .iter()
            .map(|(line, message)| (*line, message.as_str()))
            .collect()
    };
    assert_eq!(
        messages(9),
        [
            (
                5,
                "ESC-1: its level is major, and the book levels REQ-CI-1, the highest of the \
                 requirements it names, critical: an escape's level is its requirement's"
            ),
            (
                5,
                "ESC-1: where it was seen: \"on the laptop; mended by M0.3\" is no seen-in: \
                 write \"<what it was seen in, a commit named>; mended by <commits or roadmap \
                 rows>\" or \"...; not mended yet, by <rows>\", and \"not recorded (<why>)\" \
                 where no commit was kept"
            ),
            (
                5,
                "ESC-1: what it added says its regression's red 2 times: once, every test in it"
            ),
        ]
    );
    assert_eq!(
        messages(10),
        [
            (
                9,
                "ESC-1: its environment not modelled names no difference: name in its \
                 parentheses the TE-<n> of each difference of the test environments it fell \
                 through"
            ),
            (
                10,
                "ESC-2: its level rests on the path crates/a/, and its escape classes do not \
                 say no requirement: name the requirements the defect violated"
            ),
            (
                10,
                "ESC-2: its environment not modelled names TE-9, no row of the test \
                 environments' differences"
            ),
        ]
    );
    assert_eq!(
        messages(11),
        [
            (
                4,
                "TE-1 is given twice: a difference's id is never given twice"
            ),
            (
                5,
                "\"TE-02\" is no difference's id: TE- and a number, without a leading nought"
            ),
            (
                6,
                "TE-3: says nothing of what covers it: name the claim or test on hardware, \
                 or `uncovered`"
            ),
            (
                0,
                "the ledger has no table of its entries, whose header is | ID | Found | \
                 Symptom | Root cause | Type | Trigger | Impact | Class | Found by | Should \
                 find | Level | Seen in | Escape class | Would have caught it | Added |"
            ),
        ]
    );
}

/// Verifies: REQ-CI-6233. Technique: partition -- a red without its
/// test's name or its commit, differences under another header, a
/// difference short of cells. Oracle: specification.
#[test]
fn a_red_and_a_difference_out_of_their_forms_are_found() {
    let said = breakers_said();
    let messages = |index: usize| -> Vec<(usize, &str)> {
        said[index]
            .iter()
            .map(|(line, message)| (*line, message.as_str()))
            .collect()
    };
    let no_red = "is no red: write \"red: `<test>`, ... on <the commit it was red on>\", \
                  \"red: `<test>`, ... not run on <the mend's parent> (<why>) by <rows>\", \
                  \"red: no test (<why>) by <rows>\" or \"red: not runnable by a lane (<why>)\"";
    assert_eq!(
        said[12],
        [
            (5, format!("ESC-1: what it added: \"`a_test`\" {no_red}")),
            (
                6,
                format!("ESC-2: what it added: \"on 0123456789ab\" {no_red}")
            ),
        ]
    );
    let no_entries = format!(
        "the ledger has no table of its entries, whose header is | {} |",
        ENTRIES.join(" | ")
    );
    assert_eq!(
        messages(13),
        [
            (
                1,
                "the test environments' differences' header is not | Difference | What \
                 differs | Tested on | Runs on | What it can hide | Covered by |, with its \
                 separator row"
            ),
            (0, no_entries.as_str()),
        ]
    );
    assert_eq!(
        messages(14),
        [
            (3, "TE-2: has 5 cells, the differences' header 6"),
            (0, no_entries.as_str()),
        ]
    );
}

/// Verifies: REQ-CI-6233. Technique: boundary -- a mend by a row not done;
/// a red not run and a red of no test of faults found on the first day
/// after the backfill, refused, and of faults found on its last day,
/// passed. Oracle: specification (the coordinator's rulings of 2026-12-31
/// on ledgerbackfill: ruling 1 for a red not run, ruling 2 for a red of no
/// test).
#[test]
fn a_mend_not_landed_and_a_red_left_unshown_after_the_backfill_are_found() {
    let said = breakers_said();
    assert_eq!(
        said[15],
        [
            (
                5,
                "ESC-1: mended by M0.1, a row not done: write \"not mended yet, by M0.1\", or \
                 name what mended it"
                    .to_owned()
            ),
            (
                6,
                "ESC-2: found on 2027-01-01, from 2027-01-01 on, and its regression's red not \
                 run: write the test against what its parent has, run it there and write \
                 \"red: `<test>` on <the mend's parent>\""
                    .to_owned()
            ),
            (
                7,
                "ESC-3: found on 2027-01-01, from 2027-01-01 on, and its regression's red of no \
                 test: write the test against what its parent has, run it there and write \
                 \"red: `<test>` on <the mend's parent>\""
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: REQ-CI-6233. Technique: partition -- a level by a
/// requirement the book lacks, by a path no row holds, by a path the
/// table levels otherwise, by requirements where none was asked; a mend
/// neither a commit nor a row; a mend not landed by a row done and by none;
/// a red of no test by a row done; no remedy beside the red; an environment
/// not modelled in a ledger of no differences. Oracle: specification.
#[test]
fn an_entry_s_level_seen_in_and_red_are_held_to_the_book_and_the_roadmap() {
    let classified = "interface, missing | hardware-configuration | functional | environment \
                      | hardware | acceptance";
    let text = ledger(&[
        (
            "ESC-1",
            &format!(
                "{classified} | critical: REQ-CI-9 | seen in 0123456789ab; mended by M9.9 | \
                 missing partition | e | added: simulator by M0.1; red: no test (a) by M0.3"
            ),
        ),
        (
            "ESC-2",
            &format!(
                "{classified} | major: no requirement, crates/z/ | seen in 0123456789ab; \
                 mended by 0123456789ab | no requirement | e | red: `t` on 0123456789ab"
            ),
        ),
        (
            "ESC-3",
            &format!(
                "{classified} | minor: no requirement, crates/a/src/b.rs | not recorded (a); \
                 mended by M0.3 | no requirement | e | added: simulator by M0.1; red: not \
                 runnable by a lane (a claim)"
            ),
        ),
        (
            "ESC-4",
            &format!(
                "{classified} | critical: REQ-CI-1 | seen in 0123456789ab; mended by M0.3 | \
                 no requirement; environment not modelled (TE-1) | e | added: simulator by \
                 M0.1; red: not runnable by a lane (a claim)"
            ),
        ),
        (
            "ESC-5",
            &format!(
                "{classified} | critical: REQ-CI-1 | seen in 0123456789ab; not mended yet, by \
                 M0.3, M9.9 | missing partition | e | added: simulator by M0.1; red: `t` not run \
                 on 0123456789ab (a QEMU test) by M0.2"
            ),
        ),
    ]);
    let said = messages(
        &ENTRIES_RULE,
        &[
            (LEDGER, &text),
            (atomos_roadmap::PATH, ROADMAP),
            (BOOK_PAGE, PAGE),
            (specification::README, LEVELS),
        ],
    );
    assert_eq!(
        said,
        [
            "ESC-1: its level names REQ-CI-9, no requirement of the book",
            "ESC-1: mended by \"M9.9\", neither a commit nor a row of the roadmap",
            "ESC-1: its regression's red is carried by M0.3, a row done: write the red it \
             showed, \"on\" its commit, or name the row that carries it still",
            "ESC-2: its level rests on crates/z/, which no row of the table of levels holds",
            "ESC-2: what it added names no remedy: write \"added: <remedies> by <rows>\" or \
             \"open: <remedies> by <rows>\"",
            "ESC-3: its level is minor, and the table of levels gives crates/a/src/b.rs \
             critical",
            "ESC-4: its escape classes say no requirement, and its level names \
             requirements: write \"<level>: no requirement, <the path of the code mended>\"",
            "ESC-4: its environment not modelled needs the ledger's table of the test \
             environments' differences, whose header is | Difference | What differs | \
             Tested on | Runs on | What it can hide | Covered by |",
            "ESC-5: not mended yet, by M0.3, a row done: name what mended it, or the row \
             that carries its mend still",
            "ESC-5: not mended yet, by \"M9.9\", no row of the roadmap: name the row that \
             carries its mend",
        ]
    );
}

/// Verifies: REQ-CI-6233. Technique: partition -- each form of a
/// level and a seen-in, and the words beside each that are none. Oracle:
/// specification.
#[test]
fn a_level_a_seen_in_and_a_red_are_read_in_their_forms() {
    assert_eq!(
        graded("critical: REQ-CI-1, R22.9"),
        Ok(("critical", Basis::Requirements(vec!["REQ-CI-1", "R22.9"])))
    );
    assert_eq!(
        graded("minor: no requirement, crates/a/"),
        Ok(("minor", Basis::Path("crates/a/")))
    );
    for wrong in [
        "grave: REQ-CI-1",
        "major: anything",
        "major: no requirement, ",
        "major: no requirement, a path",
        "major",
    ] {
        assert_eq!(
            graded(wrong),
            Err(Error::NoLevel(wrong.to_owned())),
            "{wrong}"
        );
    }
    assert_eq!(
        seen("pin 3 (a; b), 0123456789ab; mended by 0123456789ab, M0.1"),
        Ok(Seen {
            place: "pin 3 (a; b), 0123456789ab",
            landed: true,
            mended: vec!["0123456789ab", "M0.1"]
        })
    );
    assert_eq!(
        seen("not recorded (the round kept none; QA's); not mended yet, by M0.1"),
        Ok(Seen {
            place: "not recorded (the round kept none; QA's)",
            landed: false,
            mended: vec!["M0.1"]
        })
    );
    for wrong in [
        "not recorded (); mended by M0.1",
        "not recorded (a) b); mended by M0.1",
        "the laptop; mended by M0.1",
        "0123456789ab",
        "0123456789ab; mended by ",
        "0123456789ab; mended at M0.1",
        "seen (0123456789ab; mended by M0.1",
    ] {
        assert_eq!(seen(wrong), Err(Error::NoSeen(wrong.to_owned())), "{wrong}");
    }
}

/// Verifies: REQ-CI-6233. Technique: partition -- each of a red's four
/// forms, a why that quotes names of its own, and the words beside each
/// that are none; a commit's length at its two bounds and past them.
/// Oracle: specification.
#[test]
fn a_red_is_read_in_its_four_forms() {
    assert_eq!(
        red("`a`, `b_c` on abcdef0123456789"),
        Ok(Red::Shown {
            tests: vec!["a", "b_c"],
            commit: "abcdef0123456789"
        })
    );
    assert_eq!(
        red("`a` not run on 0123456789 (a QEMU test (the laptop's)) by M0.1, M0.2"),
        Ok(Red::NotRun {
            tests: vec!["a"],
            commit: "0123456789",
            rows: vec!["M0.1", "M0.2"]
        })
    );
    assert_eq!(
        red("`a`, `b` not run on 0123456789 (a QEMU test; `c` does not build there) by M0.1"),
        Ok(Red::NotRun {
            tests: vec!["a", "b"],
            commit: "0123456789",
            rows: vec!["M0.1"]
        })
    );
    assert_eq!(
        red("not runnable by a lane (a claim of the laptop (QA's))"),
        Ok(Red::NotRunnable)
    );
    assert_eq!(
        red("no test (none; the fix added none) by M0.1, M0.2"),
        Ok(Red::NoTest(vec!["M0.1", "M0.2"]))
    );
    for wrong in [
        "`a` on 012345678",
        "`a`on 0123456789",
        "`` on 0123456789",
        "a on 0123456789",
        "`a` and `b` on 0123456789",
        "`a`",
        "on 0123456789",
        "`a` not run on 0123456789",
        "`a`, b on 0123456789",
        "`a` not run on 0123456789 by M0.1",
        "`a` not run on 0123456789 () by M0.1",
        "`a` not run on 0123456789 (a) by ",
        "`a` not run on 0123456789 (a by M0.1",
        "`a` not run on 012345678 (a) by M0.1",
        "`a` at 0123456789",
        "no test (a)",
        "no test () by M0.1",
        "no test (a) by ",
        "no test ((a) by M0.1",
        "not runnable by a lane ()",
        "not runnable by a lane (a) junk)",
        "not runnable by a lane",
    ] {
        assert_eq!(red(wrong), Err(Error::NoRed(wrong.to_owned())), "{wrong}");
    }
    assert!(is_commit("0123456789") && is_commit(&"a".repeat(40)));
    for wrong in ["012345678", &"a".repeat(41), "0123456789ABC", "0123456789g"] {
        assert!(!is_commit(wrong), "{wrong}");
    }
}

/// Verifies: REQ-CI-6233. Technique: partition -- a file's own row, a
/// directory's nearer than the crate's, the crate's, another crate whose
/// name begins alike, a file's name that begins like a row's file.
/// Oracle: specification (§7a rule 10: the longest path that holds a
/// file decides its level).
#[test]
fn a_path_takes_the_level_of_the_longest_row_that_holds_it() {
    let levels = [
        ("crates/a/", "major"),
        ("crates/a/src/b.rs", "critical"),
        ("crates/a/src/c/", "minor"),
    ];
    for (path, level) in [
        ("crates/a/src/b.rs", Some("critical")),
        ("crates/a/src/c/d.rs", Some("minor")),
        ("crates/a/src/e.rs", Some("major")),
        ("crates/ab/src/lib.rs", None),
        ("crates/a/src/b.rsx", Some("major")),
    ] {
        assert_eq!(level_of_path(&levels, path), level, "{path}");
    }
    assert_eq!(
        differences_in("TE-1: a GPU; TE-12, (TE-3) TE-01 xTE-2 TE- TE-4a"),
        ["TE-1", "TE-12", "TE-3"]
    );
    for (text, is) in [
        ("TE-1", true),
        ("TE-10", true),
        ("TE-", false),
        ("TE-0", false),
        ("TE-1a", false),
        ("te-1", false),
    ] {
        assert_eq!(is_difference(text), is, "{text}");
    }
    for (text, is) in [
        ("(a)", true),
        ("(a (b); c)", true),
        ("()", false),
        ("(a) (b)", false),
        ("(a", false),
        ("a)", false),
        ("((a)", false),
        ("(a))", false),
        (" (a)", false),
    ] {
        assert_eq!(parenthesised(text), is, "{text}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-6125. Technique: property. Oracle: relation.
    /// Any entry written in the vocabulary's words is read back as the
    /// classification it writes, and the rule passes it exactly where
    /// its finder acts later than the kind that should have, its impact
    /// is as due, and a remedy that runs the whole product says the
    /// class it reaches.
    #[test]
    fn any_entry_in_the_words_reads_back_and_is_judged_by_its_places(
        typed in proptest::sample::select(FaultType::ALL),
        qualifier in proptest::sample::select(Qualifier::ALL),
        trigger in proptest::sample::select(Trigger::ALL),
        impact in proptest::option::of(proptest::sample::select(Impact::ALL)),
        class in proptest::sample::select(FaultClass::ALL),
        found_by in proptest::sample::select(Kind::ALL),
        should_find in proptest::sample::select(Kind::ALL),
        remedy in proptest::sample::select(Remedy::ALL),
        reached in any::<bool>(),
    ) {
        let remedy_written = if reached {
            format!("{} (every part of the class)", remedy.word())
        } else {
            remedy.word().to_owned()
        };
        let cells = format!(
            "{}, {} | {} | {} | {} | {} | {} | critical: REQ-CI-1 | seen in 0123456789ab; \
             mended by M0.3 | missing partition | e | added: {} by M0.2; red: `t` on \
             0123456789ab",
            typed.word(),
            qualifier.word(),
            trigger.word(),
            impact.map_or("--", Impact::word),
            class.word(),
            found_by.word(),
            should_find.word(),
            remedy_written,
        );
        let text = ledger(&[("ESC-7", &cells)]);
        let classification = Classification {
            typed: Typed { fault_type: typed, qualifier },
            trigger,
            impact,
            class,
            found_by,
            should_find,
        };
        prop_assert_eq!(escapes(&text).get("ESC-7").copied(), Some(Some(classification)));
        let said = found(
            &ENTRIES_RULE,
            &[(LEDGER, &text), (atomos_roadmap::PATH, ROADMAP), (BOOK_PAGE, PAGE)],
        );
        prop_assert_eq!(
            said.is_empty(),
            should_find.may_be_expected()
                && classification.is_escape()
                && classification.impact_is_due()
                && (reached || !remedy.needs_reach()),
            "{:?}",
            said
        );
    }

    /// Verifies: REQ-CI-6233. Technique: property. Oracle: relation.
    /// Any entry whose level, seen-in and red are written in their forms
    /// passes exactly where its level is the one its requirements or its
    /// path have, and its mends are read back as its seen-in writes them,
    /// none where it is not mended yet.
    #[test]
    fn any_level_seen_in_and_red_in_their_forms_pass_where_the_level_is_due(
        level in proptest::sample::select(specification::pages::LEVELS.to_vec()),
        basis in 0..5_usize,
        recorded in any::<bool>(),
        landed in any::<bool>(),
        form in 0..4_usize,
    ) {
        let (rests_on, due, class) = [
            ("REQ-CI-1", "critical", "missing partition"),
            ("REQ-CI-2", "major", "missing partition"),
            ("REQ-CI-2, REQ-CI-1", "critical", "weak oracle (a); missing partition"),
            ("no requirement, crates/a/src/b.rs", "critical", "no requirement (b)"),
            ("no requirement, crates/a/src/c.rs", "major", "no requirement"),
        ][basis];
        let seen_in = if recorded { "pin 3, 0123456789ab" } else { "not recorded (none kept)" };
        let (mends, mend) = if landed {
            ("mended by 0123456789ab, M0.3", vec!["0123456789ab".to_owned(), "M0.3".to_owned()])
        } else {
            ("not mended yet, by M0.1", Vec::new())
        };
        let its_red = [
            "`t`, `u` on 0123456789ab",
            "`t` not run on 0123456789ab (a QEMU test) by M0.2",
            "no test (none; it was a claim) by M0.1, M0.2",
            "not runnable by a lane (the laptop's lid)",
        ][form];
        let cells = format!(
            "interface, missing | hardware-configuration | functional | environment | hardware \
             | acceptance | {level}: {rests_on} | {seen_in}; {mends} | {class} | e | added: \
             simulator by M0.1; red: {its_red}"
        );
        let text = ledger(&[("ESC-7", &cells)]);
        let said = found(
            &ENTRIES_RULE,
            &[
                (LEDGER, &text),
                (atomos_roadmap::PATH, ROADMAP),
                (BOOK_PAGE, PAGE),
                (specification::README, LEVELS),
            ],
        );
        prop_assert_eq!(said.is_empty(), level == due, "{:?}", said);
        let read = mended(&text);
        prop_assert_eq!(read.get("ESC-7"), landed.then_some(&mend));
    }
}
