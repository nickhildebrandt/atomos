// SPDX-License-Identifier: Apache-2.0

//! The tests of the regions' judging: an export of llvm-cov's read, the
//! regions the lines cannot see, and both scopes at their partitions and
//! boundaries, each against CONTRIBUTING section 7a rule 11 as the
//! oracle.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_conformance::Tree;
use atomos_conformance::coverage::{Lists, REGIONS};
use atomos_conformance::specification::Levels;
use proptest::prelude::*;

use super::{Higher, Rates, Regions, Span, Unread, counted, judged, read, uncovered, unseen};
use crate::coverage::{Measured, Said, Scope};

/// The root the tests' exports name their files under.
const ROOT: &str = "/work/tree";

/// The file of the recorded export.
const TOY: &str = "crates/toy/src/lib.rs";

/// An export cargo-llvm-cov 0.9.1 wrote (`cargo llvm-cov --json`, LLVM's
/// export 3.1.0, on atomos-build15, 2026-12-31) of this crate's one
/// test, its path moved under [`ROOT`], its files' segments and totals
/// left out:
///
/// ```text
///  1 pub fn parse(text: &str) -> Result<u8, std::num::ParseIntError> {
///  2     let value: u8 = text.trim().parse()?;
///  3     Ok(value)
///  4 }
///  5
///  6 pub fn both(first: bool, second: bool) -> bool {
///  7     first && second
///  8 }
///  9
/// 10 pub fn generic<T: Default + PartialEq>(value: T) -> bool {
/// 11     value == T::default()
/// 12 }
/// 13
/// 14 pub fn never() -> u8 {
/// 15     3
/// 16 }
/// ...
/// 21     fn parses() {
/// 22         assert_eq!(super::parse("7"), Ok(7));
/// 23         assert!(!super::both(false, true));
/// 24         assert!(super::generic(0u8));
/// 25         assert!(!super::generic(1u32));
/// 26     }
/// ```
///
/// The `?`'s error (2:40) and `&& second` (7:14) never run on lines that
/// run; `never` runs nowhere; `generic` has two instances.
const RECORDED: &str = r#"
{"data": [{"files": [], "functions": [
  {"count": 1, "name": "_RNvNtCsk40iw3seowX_3toy5testss_6parses",
   "filenames": ["/work/tree/crates/toy/src/lib.rs"],
   "regions": [[21,5,21,16,1,0,0,0],[22,9,22,19,1,0,0,0],[22,20,22,37,1,0,0,0],[22,39,22,44,1,0,0,0],
    [23,9,23,16,1,0,0,0],[23,17,23,42,1,0,0,0],[23,18,23,29,1,0,0,0],[24,9,24,16,1,0,0,0],
    [24,17,24,36,1,0,0,0],[25,9,25,16,1,0,0,0],[25,17,25,38,1,0,0,0],[26,5,26,6,1,0,0,0]]},
  {"count": 1, "name": "_RNvCsk40iw3seowX_3toy4both",
   "filenames": ["/work/tree/crates/toy/src/lib.rs"],
   "regions": [[6,1,6,47,1,0,0,0],[7,5,7,10,1,0,0,0],[7,14,7,20,0,0,0,0],[8,1,8,2,1,0,0,0]]},
  {"count": 1, "name": "_RNvCsk40iw3seowX_3toy5parse",
   "filenames": ["/work/tree/crates/toy/src/lib.rs"],
   "regions": [[1,1,1,64,1,0,0,0],[2,21,2,40,1,0,0,0],[2,40,2,41,0,0,0,0],[3,5,3,14,1,0,0,0],
    [4,1,4,2,1,0,0,0]]},
  {"count": 1, "name": "_RINvCsk40iw3seowX_3toy7generichEB2_",
   "filenames": ["/work/tree/crates/toy/src/lib.rs"],
   "regions": [[10,1,10,57,1,0,0,0],[11,5,11,26,1,0,0,0],[12,1,12,2,1,0,0,0]]},
  {"count": 1, "name": "_RINvCsk40iw3seowX_3toy7genericmEB2_",
   "filenames": ["/work/tree/crates/toy/src/lib.rs"],
   "regions": [[10,1,10,57,1,0,0,0],[11,5,11,26,1,0,0,0],[12,1,12,2,1,0,0,0]]},
  {"count": 0, "name": "_RNvCsk40iw3seowX_3toy5never",
   "filenames": ["/work/tree/crates/toy/src/lib.rs"],
   "regions": [[14,1,14,21,0,0,0,0],[15,5,15,6,0,0,0,0],[16,1,16,2,0,0,0,0]]}
]}], "type": "llvm.coverage.json.export", "version": "3.1.0"}
"#;

/// The lines the recorded test's lcov export says of [`TOY`] outside its
/// test module, which the line measure leaves out: each reached but
/// `never`'s.
fn toy_lines() -> BTreeMap<usize, bool> {
    [1, 2, 3, 4, 6, 7, 8, 10, 11, 12, 14, 15, 16]
        .into_iter()
        .map(|line| (line, line < 14))
        .collect()
}

/// A span from its four numbers.
fn span(line: usize, column: usize, end_line: usize, end_column: usize) -> Span {
    Span {
        line,
        column,
        end_line,
        end_column,
    }
}

/// A table of levels rating `path` `level`.
fn levels(path: &str, level: &str) -> Levels {
    let mut book = Tree::new();
    book.insert(
        Levels::PATH,
        format!("| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n| {path} | {level} | Q-1 | x |\n"),
    );
    Levels::read(&book)
}

/// The regions of the recorded export.
fn recorded() -> Regions {
    read(RECORDED.as_bytes(), Path::new(ROOT), "export.json").expect("the recorded export reads")
}

/// What `said` fails, each a text.
fn failures(said: &[Said]) -> Vec<&str> {
    said.iter()
        .filter_map(|word| match word {
            Said::Fail(text) => Some(text.as_str()),
            Said::Note(_) => None,
        })
        .collect()
}

/// What `said` notes, each a text.
fn notes(said: &[Said]) -> Vec<&str> {
    said.iter()
        .filter_map(|word| match word {
            Said::Note(text) => Some(text.as_str()),
            Said::Fail(_) => None,
        })
        .collect()
}

/// Verifies: REQ-CI-425. Technique: scenario over a recorded export --
/// a `?` whose error no test takes, a short-circuit operand never
/// evaluated, a function never called, a generic function of two
/// instances, a test's own function. Oracle: the recorded crate's source
/// and its one test, read by hand: which piece of code the test runs.
#[test]
fn a_recorded_export_reads_as_each_region_and_whether_it_ran() {
    let regions = recorded();
    assert_eq!(regions.keys().collect::<Vec<_>>(), [TOY]);
    let toy = &regions[TOY];
    let unrun: Vec<Span> = toy
        .iter()
        .filter(|(_, run)| !**run)
        .map(|(span, _)| *span)
        .collect();
    assert_eq!(
        unrun,
        [
            span(2, 40, 2, 41),
            span(7, 14, 7, 20),
            span(14, 1, 14, 21),
            span(15, 5, 15, 6),
            span(16, 1, 16, 2)
        ]
    );
    // Each region once, whatever instances its function has: 12 of the
    // test, 4 of `both`, 5 of `parse`, 3 of `generic`'s two, 3 of `never`.
    assert_eq!(toy.len(), 27);
    assert_eq!(toy.get(&span(11, 5, 11, 26)), Some(&true));
}

/// Verifies: REQ-CI-425. Technique: metamorphic -- one instance of the
/// generic function made to run none of its regions, then the other: a
/// region any instance ran stays run; both unrun, it is unrun. Oracle:
/// llvm-cov's region a piece of source, run where any instance ran it.
#[test]
fn a_region_is_run_where_any_instance_of_its_function_ran_it() {
    let first = "\"_RINvCsk40iw3seowX_3toy7generichEB2_\",\n   \"filenames\": [\"/work/tree/crates/toy/src/lib.rs\"],\n   \"regions\": [[10,1,10,57,1,0,0,0],[11,5,11,26,1,0,0,0],[12,1,12,2,1,0,0,0]]";
    let second = first.replace("generichEB2_", "genericmEB2_");
    let unrun = |name: &str| {
        first
            .replace("generichEB2_", name)
            .replace(",1,0,0,0]", ",0,0,0,0]")
    };
    assert!(RECORDED.contains(first) && RECORDED.contains(&second));
    let once = RECORDED.replace(first, &unrun("generichEB2_"));
    let read_once = read(once.as_bytes(), Path::new(ROOT), "x").expect("reads");
    assert_eq!(read_once, recorded());
    let twice = once.replace(&second, &unrun("genericmEB2_"));
    let read_twice = read(twice.as_bytes(), Path::new(ROOT), "x").expect("reads");
    assert_eq!(read_twice[TOY].get(&span(11, 5, 11, 26)), Some(&false));
}

/// Verifies: REQ-CI-425. Technique: partition of what an export may hold
/// beside its code regions -- a region of another kind, a file outside the
/// root, a count below zero (the export's clamp, at it, above it and one
/// below it), another kind of document, functions that are no list, no
/// JSON. Oracle:
/// llvm-cov's export format (a region `[line, column, end line, end
/// column, count, file, expanded file, kind]`, kind 0 a code region) and
/// the lcov reader's rule for a count below zero.
#[test]
fn only_code_regions_under_the_root_count_and_a_count_below_zero_is_none() {
    let export = |functions: &str, kind: &str| {
        format!("{{\"data\": [{{\"functions\": [{functions}]}}], \"type\": \"{kind}\"}}")
    };
    let function = |file: &str, regions: &str| {
        format!("{{\"filenames\": [\"{file}\"], \"regions\": [{regions}], \"name\": \"f\"}}")
    };
    let inside = "/work/tree/crates/a/src/x.rs";
    let text = export(
        &[
            function(
                inside,
                "[1,1,1,9,0,0,0,0],[2,1,2,9,0,0,0,3],[3,1,3,9,0,0,0,2]",
            ),
            function(
                inside,
                "[4,1,4,9,9223372036854775807,0,0,0],[5,1,5,9,7,0,0,0],\
                 [7,1,7,9,9223372036854775808,0,0,0],[8,1,8,9,9223372036854775806,0,0,0]",
            ),
            function("/elsewhere/crates/a/src/x.rs", "[1,1,1,9,1,0,0,0]"),
            function(inside, "[6,1,6,9,0,1,0,0]"),
        ]
        .join(","),
        "llvm.coverage.json.export",
    );
    let regions = read(text.as_bytes(), Path::new(ROOT), "x").expect("reads");
    let file: Vec<(Span, bool)> = regions["crates/a/src/x.rs"]
        .iter()
        .map(|(span, run)| (*span, *run))
        .collect();
    assert_eq!(
        file,
        [
            (span(1, 1, 1, 9), false),
            (span(4, 1, 4, 9), false),
            (span(5, 1, 5, 9), true),
            (span(7, 1, 7, 9), false),
            (span(8, 1, 8, 9), true)
        ]
    );
    assert_eq!(regions.len(), 1);
    assert!(matches!(
        read(export("", "llvm.other").as_bytes(), Path::new(ROOT), "x"),
        Err(Unread::Kind { name }) if name == "x"
    ));
    let unparsed = read(&b"{\"data\": 1}"[..], Path::new(ROOT), "y").expect_err("no export");
    let said = atomos_error::said(&unparsed);
    assert!(
        said.starts_with("the region export y is no export of llvm-cov's that reads: "),
        "{said}"
    );
    assert!(read(&b"[1,2"[..], Path::new(ROOT), "z").is_err());
    // Functions that are no list: no export's form.
    let functions = read(
        export("", "llvm.coverage.json.export")
            .replace("\"functions\": []", "\"functions\": 1")
            .as_bytes(),
        Path::new(ROOT),
        "w",
    )
    .expect_err("no list of functions");
    assert!(matches!(functions, Unread::Unparsed { name, .. } if name == "w"));
}

/// Verifies: REQ-CI-425. Technique: partition of the recorded regions by
/// their file's level and by whether their lines run. Oracle: section 7a
/// rule 11 -- every region of critical code; every line of major code,
/// whose regions no rule holds -- and the line measure's own reach: an
/// unrun region on a line no test reaches is that line's.
#[test]
fn a_question_mark_never_taken_fails_at_critical_and_passes_at_major() {
    let regions = recorded();
    let measured: Measured = [(TOY.to_owned(), toy_lines())].into();
    let critical = unseen(&regions, &measured, &levels(TOY, "critical"));
    assert_eq!(
        critical,
        [(
            TOY.to_owned(),
            [span(2, 40, 2, 41), span(7, 14, 7, 20)].into()
        )]
        .into()
    );
    assert_eq!(
        unseen(&regions, &measured, &levels(TOY, "major")),
        BTreeMap::new()
    );
    assert_eq!(
        unseen(&regions, &measured, &levels(TOY, "minor")),
        BTreeMap::new()
    );
    assert_eq!(
        unseen(&regions, &measured, &Levels::default()),
        BTreeMap::new()
    );
    // A file the line measure does not hold -- generated, or no crate's
    // own source -- has no regions held.
    assert_eq!(
        unseen(&regions, &Measured::new(), &levels(TOY, "critical")),
        BTreeMap::new()
    );
    // A region over two lines whose second no test reaches is its line's;
    // over two reached lines, the region's; one that begins on test code,
    // a line the measure leaves out, none.
    let mut spread = Regions::new();
    spread.insert(
        TOY.to_owned(),
        [
            (span(3, 9, 4, 2), false),
            (span(12, 1, 14, 3), false),
            (span(20, 1, 20, 9), false),
        ]
        .into(),
    );
    assert_eq!(
        unseen(&spread, &measured, &levels("crates/toy/", "critical"))[TOY],
        [span(3, 9, 4, 2)].into()
    );
}

/// Verifies: REQ-CI-425. Technique: decision-table, exhaustive, each
/// condition shown to decide alone (MC/DC, a pair per condition). Oracle:
/// specification -- section 7a rule 11 and the line measure's reach: a
/// region is held where no test ran it, its file is measured and critical,
/// its first line is measured and reached, and no measured line of the
/// rest of its span is unreached.
#[test]
fn a_region_is_held_exactly_where_every_condition_of_the_rule_holds() {
    use atomos_testkit::decision_table::{Condition, judge};
    const RUN: [&str; 2] = ["no", "yes"];
    const FIRST: [&str; 3] = ["reached", "unreached", "unmeasured"];
    const REST: [&str; 3] = ["reached", "unreached", "unmeasured"];
    const LEVEL: [&str; 4] = ["critical", "major", "minor", "none"];
    const MEASURED: [&str; 2] = ["yes", "no"];
    let conditions = [
        Condition {
            name: "run",
            levels: &RUN,
        },
        Condition {
            name: "first line",
            levels: &FIRST,
        },
        Condition {
            name: "rest of the span",
            levels: &REST,
        },
        Condition {
            name: "level",
            levels: &LEVEL,
        },
        Condition {
            name: "file measured",
            levels: &MEASURED,
        },
    ];
    let region = span(3, 5, 4, 2);
    let line = |state: usize| match state {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    };
    let judged = judge(
        &conditions,
        |rule: &[usize]| {
            let mut regions = Regions::new();
            regions.insert(TOY.to_owned(), [(region, rule[0] == 1)].into());
            let lines: BTreeMap<usize, bool> = [(3, line(rule[1])), (4, line(rule[2]))]
                .into_iter()
                .filter_map(|(number, reached)| Some((number, reached?)))
                .collect();
            let measured: Measured = if rule[4] == 0 {
                [(TOY.to_owned(), lines)].into()
            } else {
                Measured::new()
            };
            let level = match LEVEL[rule[3]] {
                "none" => Levels::default(),
                word => levels(TOY, word),
            };
            unseen(&regions, &measured, &level).contains_key(TOY)
        },
        |rule: &[usize]| {
            RUN[rule[0]] == "no"
                && FIRST[rule[1]] == "reached"
                && REST[rule[2]] != "unreached"
                && LEVEL[rule[3]] == "critical"
                && MEASURED[rule[4]] == "yes"
        },
    )
    .expect("the verdict agrees with the rule on every rule");
    assert_eq!(judged.rules(), 144);
    let pairs = judged.pairs().expect("each condition decides alone");
    assert_eq!(pairs.len(), conditions.len());
}

/// The lists with `rows` of the regions' list.
fn lists(rows: &[(&str, u64)]) -> Lists {
    Lists {
        regions: rows
            .iter()
            .map(|(path, regions)| ((*path).to_owned(), *regions))
            .collect(),
        ..Lists::default()
    }
}

/// Verifies: REQ-CI-425. Technique: boundary values of a change's own
/// regions -- none of its lines holding one, a line holding one, a line
/// holding one at major -- and a row of the list, which grants nothing to
/// a change. Oracle: section 7a rule 11 and decision 0358: a landing is
/// judged by its own lines alone, and no row of a list grants them.
#[test]
fn a_change_fails_each_region_of_its_own_critical_lines_no_test_runs() {
    let regions = recorded();
    let measured: Measured = [(TOY.to_owned(), toy_lines())].into();
    let held = unseen(&regions, &measured, &levels(TOY, "critical"));
    let change = |lines: &[usize]| {
        Scope::Change(
            [(
                TOY.to_owned(),
                lines.iter().copied().collect::<BTreeSet<_>>(),
            )]
            .into(),
        )
    };
    let granted = lists(&[(TOY, 2)]);
    let none = judged(
        &held,
        &BTreeSet::new(),
        &measured,
        &levels(TOY, "critical"),
        &granted,
        &change(&[3, 11]),
    );
    assert_eq!(failures(&none), Vec::<&str>::new());
    assert_eq!(
        notes(&none),
        [format!(
            "the change's own regions of critical code judged (\u{a7}7a rule 11): 0 unrun that \
             the lines cannot see; the whole tree's rows of {REGIONS} are judged after the landing"
        )]
    );
    let one = judged(
        &held,
        &BTreeSet::new(),
        &measured,
        &levels(TOY, "critical"),
        &granted,
        &change(&[2]),
    );
    assert_eq!(
        failures(&one),
        [format!(
            "{TOY} is critical, and regions the change adds or alters no test runs, on lines that \
             run: 2:40-2:41: run each -- an operand, an arm, a `?`'s error (\u{a7}7a rule 11) -- a \
             row of {REGIONS} is no grant"
        )]
    );
    let both = judged(
        &held,
        &BTreeSet::new(),
        &measured,
        &levels(TOY, "critical"),
        &granted,
        &change(&[2, 7]),
    );
    assert!(
        failures(&both)[0].contains("2:40-2:41, 7:14-7:20"),
        "{both:?}"
    );
    let major = unseen(&regions, &measured, &levels(TOY, "major"));
    let at_major = judged(
        &major,
        &BTreeSet::new(),
        &measured,
        &levels(TOY, "major"),
        &granted,
        &change(&[2, 7]),
    );
    assert_eq!(failures(&at_major), Vec::<&str>::new());
}

/// Verifies: REQ-CI-425. Technique: boundary values of a file's row
/// against its unrun regions -- one fewer, as many, one more, none -- and
/// partition of a row's file: critical and measured, not measured, not
/// critical. Oracle: section 7a rule 11 and the list's rule, a figure
/// that only falls: a loss fails, a gain is said to be written down.
#[test]
fn the_whole_tree_holds_each_critical_file_to_its_row() {
    let regions = recorded();
    let measured: Measured = [
        (TOY.to_owned(), toy_lines()),
        ("crates/toy/src/other.rs".to_owned(), BTreeMap::new()),
    ]
    .into();
    let level = levels("crates/toy/src/", "critical");
    let held = unseen(&regions, &measured, &level);
    assert_eq!(counted(&held), [(TOY.to_owned(), 2)].into());
    let at = |rows: &[(&str, u64)]| {
        judged(
            &held,
            &BTreeSet::new(),
            &measured,
            &level,
            &lists(rows),
            &Scope::Whole,
        )
    };
    let loss = |allowed: u64| {
        format!(
            "{TOY} is critical, and has 2 regions no test runs on lines that run, {allowed} \
             allowed (2:40-2:41, 7:14-7:20): run them -- a loss of the whole tree (\u{a7}7a rule \
             11)"
        )
    };
    assert_eq!(failures(&at(&[])), [loss(0)]);
    assert_eq!(failures(&at(&[(TOY, 1)])), [loss(1)]);
    assert_eq!(failures(&at(&[(TOY, 2)])), Vec::<&str>::new());
    let gained = at(&[(TOY, 3)]);
    assert_eq!(failures(&gained), Vec::<&str>::new());
    assert_eq!(
        notes(&gained)[0],
        format!("{TOY} has 2 unrun regions on lines that run, {REGIONS} allows 3: lower it")
    );
    assert_eq!(
        notes(&gained)[1],
        format!(
            "1 of 2 critical files run in every region the lines cannot see; 2 such regions \
             unrun in all, 1 file(s) on {REGIONS}; 0 the export does not cover"
        )
    );
    let strays = at(&[(TOY, 2), ("crates/toy/src/gone.rs", 1)]);
    assert_eq!(
        failures(&strays),
        [format!(
            "the row of crates/toy/src/gone.rs in {REGIONS} is no file the run measured: take it \
             out"
        )]
    );
    let major = judged(
        &held,
        &BTreeSet::new(),
        &measured,
        &levels(TOY, "critical"),
        &lists(&[(TOY, 2), ("crates/toy/src/other.rs", 1)]),
        &Scope::Whole,
    );
    assert_eq!(
        failures(&major),
        [format!(
            "the row of crates/toy/src/other.rs in {REGIONS} is of a file the specification does \
             not rate critical: take it out -- the lines hold it"
        )]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CI-425. Technique: property over generated regions
    /// and lines of a critical file. Oracle: section 7a rule 11 read as
    /// a predicate -- a region is held exactly where no test ran it,
    /// its first line is measured, and no measured line of its span is
    /// unreached; and the change's failures are exactly those held
    /// regions that begin on its lines.
    #[test]
    fn a_region_is_held_exactly_where_the_rule_says(
        lines in proptest::collection::btree_map(1usize..30, any::<bool>(), 0..30),
        spans in proptest::collection::vec((1usize..30, 0usize..3, any::<bool>()), 0..20),
        own in proptest::collection::btree_set(1usize..30, 0..10),
    ) {
        let file = "crates/a/src/x.rs";
        let mut regions = Regions::new();
        let mut wanted = BTreeSet::new();
        for (index, (line, more, run)) in spans.iter().enumerate() {
            let region = span(*line, index + 1, line + more, 1);
            regions.entry(file.to_owned()).or_default().insert(region, *run);
            let measured_first = lines.contains_key(line);
            let reached = lines.range(*line..=line + more).all(|(_, reached)| *reached);
            if !run && measured_first && reached {
                wanted.insert(region);
            }
        }
        let measured: Measured = [(file.to_owned(), lines.clone())].into();
        let level = levels(file, "critical");
        let held = unseen(&regions, &measured, &level);
        prop_assert_eq!(held.get(file).cloned().unwrap_or_default(), wanted.clone());
        let said = judged(
            &held,
            &BTreeSet::new(),
            &measured,
            &level,
            &Lists::default(),
            &Scope::Change([(file.to_owned(), own.clone())].into()),
        );
        let failing = wanted.iter().filter(|region| own.contains(&region.line)).count();
        prop_assert_eq!(failures(&said).len(), usize::from(failing > 0));
        let counted = format!(": {failing} unrun");
        prop_assert!(notes(&said)[0].contains(&counted), "{:?}", said);
    }
}

/// Verifies: REQ-CI-425. Technique: boundary values of what an export
/// covers -- every critical file, all but one, none -- and partition of a
/// measured file it does not cover: critical with lines, critical with no
/// line, major; judged in the whole tree and in a change that touches it
/// or not. Oracle: section 7a rule 11: every region of critical code; a
/// file whose regions the export does not hold is not shown run, and
/// fails rather than passing unread.
#[test]
fn a_critical_file_the_export_does_not_cover_fails_where_it_is_judged() {
    let other = "crates/toy/src/other.rs";
    let measured: Measured = [
        (TOY.to_owned(), toy_lines()),
        (other.to_owned(), [(1, true)].into()),
        ("crates/toy/src/empty.rs".to_owned(), BTreeMap::new()),
        ("crates/major/src/lib.rs".to_owned(), [(1, true)].into()),
    ]
    .into();
    let level = levels("crates/toy/src/", "critical");
    // Every file covered: none.
    let mut all = recorded();
    all.insert(other.to_owned(), [(span(1, 1, 1, 9), true)].into());
    assert_eq!(uncovered(&all, &measured, &level), BTreeSet::new());
    // All but one: that one.
    let regions = recorded();
    let one = uncovered(&regions, &measured, &level);
    assert_eq!(one, [other.to_owned()].into());
    // None covered: every critical file with lines; an empty map of a
    // file is no cover either.
    let mut emptied = Regions::new();
    emptied.insert(TOY.to_owned(), BTreeMap::new());
    assert_eq!(
        uncovered(&emptied, &measured, &level),
        [other.to_owned(), TOY.to_owned()].into()
    );
    assert_eq!(
        uncovered(&Regions::new(), &measured, &level),
        [other.to_owned(), TOY.to_owned()].into()
    );
    let held = unseen(&regions, &measured, &level);
    let fails = format!(
        "{other} is critical, and the run measured its lines, but the region export holds no \
         region of it: the export does not cover it -- hand the export of this run, of this \
         checkout, of every crate (\u{a7}7a rule 11)"
    );
    let whole = judged(
        &held,
        &one,
        &measured,
        &level,
        &lists(&[(TOY, 2)]),
        &Scope::Whole,
    );
    assert_eq!(failures(&whole), [fails.as_str()]);
    assert!(
        notes(&whole).last().is_some_and(|note| note
            .starts_with("1 of 3 critical files run in every region")
            && note.ends_with("; 1 the export does not cover")),
        "{whole:?}"
    );
    let change = |path: &str| {
        Scope::Change(
            [(
                path.to_owned(),
                [1].into_iter().collect::<BTreeSet<usize>>(),
            )]
            .into(),
        )
    };
    let touched = judged(
        &held,
        &one,
        &measured,
        &level,
        &Lists::default(),
        &change(other),
    );
    assert_eq!(failures(&touched), [fails.as_str()]);
    let untouched = judged(
        &held,
        &one,
        &measured,
        &level,
        &Lists::default(),
        &change(TOY),
    );
    assert_eq!(failures(&untouched), Vec::<&str>::new());
}

/// Verifies: REQ-CI-425. Technique: decision-table over a file's level at
/// the change's base and in the change -- critical, major, unrated -- and
/// a change with no base. Oracle: section 7a rule 11 with the lists' rule
/// that a change grants itself nothing: a change's file is held at the
/// higher of the two levels, so a file the change demotes from critical
/// is still held to every region.
#[test]
fn a_change_that_demotes_a_file_is_held_at_its_base_s_level() {
    let regions = recorded();
    let measured: Measured = [(TOY.to_owned(), toy_lines())].into();
    let critical = levels(TOY, "critical");
    let major = levels(TOY, "major");
    let none = Levels::default();
    for (now, base, held) in [
        (&major, Some(&critical), true),
        (&none, Some(&critical), true),
        (&critical, Some(&major), true),
        (&critical, None, true),
        (&major, Some(&major), false),
        (&major, None, false),
        (&none, Some(&none), false),
    ] {
        let rated = Higher {
            now,
            base,
            moved: None,
        };
        assert_eq!(
            unseen(&regions, &measured, &rated).contains_key(TOY),
            held,
            "{:?} {:?}",
            now.of(TOY),
            base.map(|base| base.of(TOY))
        );
        assert_eq!(
            rated.level_of(TOY),
            now.of(TOY).max(base.and_then(|base| base.of(TOY)))
        );
    }
}

/// Verifies: REQ-CI-425. Technique: decision-table over a moved file's
/// level at its old path at the base -- critical by a directory's row,
/// major -- against its new path's, with the move known or not. Oracle:
/// section 7a rule 11 with the rule that a change grants itself nothing:
/// a level follows the file across a move, so a file moved out of
/// critical code is held to every region.
#[test]
fn a_moved_file_is_held_at_its_old_path_s_level() {
    let regions = recorded();
    let measured: Measured = [(TOY.to_owned(), toy_lines())].into();
    let old = "crates/vault/src/deep/lib.rs";
    let base_critical = levels("crates/vault/src/deep/", "critical");
    let base_major = levels("crates/vault/src/deep/", "major");
    let now = levels("crates/toy/", "major");
    let moved: BTreeMap<String, String> = [(TOY.to_owned(), old.to_owned())].into();
    for (base, known, held) in [
        (&base_critical, true, true),
        (&base_critical, false, false),
        (&base_major, true, false),
    ] {
        let rated = Higher {
            now: &now,
            base: Some(base),
            moved: known.then_some(&moved),
        };
        assert_eq!(
            unseen(&regions, &measured, &rated).contains_key(TOY),
            held,
            "{:?} {known}",
            base.of(old)
        );
    }
}
