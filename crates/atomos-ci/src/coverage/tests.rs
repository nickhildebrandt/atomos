// SPDX-License-Identifier: Apache-2.0

//! The tests of the coverage's judging: an export read, what a run
//! measured, and the two scopes at their partitions, each against
//! CONTRIBUTING §7 and decision 0358 as the oracle.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use atomos_conformance::Tree;
use atomos_conformance::coverage::{Excepted, Gap, Lists, Machine};

use super::lcov;
use super::{
    Asked, Measured, Ran, Said, Scope, excused, is_measured, judged, measured, reached, scope_asked,
};

/// The root the tests' exports name their files under.
const ROOT: &str = "/work/tree";

/// A file of the tests, `x.rs`.
const X: &str = "crates/a/src/x.rs";

/// Another, `y.rs`.
const Y: &str = "crates/a/src/y.rs";

/// The lines `lines` as a set.
fn set(lines: &[usize]) -> BTreeSet<usize> {
    lines.iter().copied().collect()
}

/// A measurement of `files`, each its lines and whether each was reached.
fn measurement(files: &[(&str, &[(usize, bool)])]) -> Measured {
    files
        .iter()
        .map(|(path, lines)| ((*path).to_owned(), lines.iter().copied().collect()))
        .collect()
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

/// The judging of `measured` against `lists` in `scope`, the tree a
/// directory of files `files` holds, what ran `ran`.
fn judged_in(
    measured: &Measured,
    lists: &Lists,
    ran: Ran,
    scope: &Scope,
    files: &[&str],
) -> Vec<Said> {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    for file in files {
        let path = directory.path().join(file);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, "fn a() {}\n").expect("written");
    }
    judged(measured, lists, &[], directory.path(), ran, scope)
}

/// The change's own lines: `lines` of each file.
fn own(files: &[(&str, &[usize])]) -> Scope {
    Scope::Change(
        files
            .iter()
            .map(|(path, lines)| ((*path).to_owned(), set(lines)))
            .collect(),
    )
}

/// Verifies: REQ-CI-778. Technique: equivalence partitioning over a line's
/// two dimensions -- the change's own or another's, and covered, not, or
/// granted (an exception of the whole file, one of its lines, the machines'
/// list where no machine ran, and the same list where the machines ran,
/// which grants nothing). Oracle: specification -- decision 0358: every
/// line the change adds or alters is covered or granted, and a row the
/// change did not touch stops nothing.
#[test]
fn a_landing_judges_the_change_s_own_lines_covered_or_granted_and_nothing_else() {
    // x.rs: line 1 covered, 2 and 3 not; y.rs: line 1 not.
    let run = measurement(&[
        (X, &[(1, true), (2, false), (3, false)]),
        (Y, &[(1, false)]),
    ]);
    // A row of the gaps that no longer matches: another's, and no grant.
    let mut lists = Lists::default();
    lists.gaps.insert(
        Y.to_owned(),
        Gap {
            lines: 7,
            varies: false,
            kept: Vec::new(),
        },
    );
    let files = [X, Y];
    // Own and covered: passes; another's lines short, and a row that does
    // not match its file, stop nothing.
    let said = judged_in(&run, &lists, Ran::Host, &own(&[(X, &[1])]), &files);
    assert_eq!(failures(&said), Vec::<&str>::new());
    assert_eq!(
        notes(&said),
        [
            "the change's own lines judged (decision 0358): 1 measured in 1 file(s), 1 covered, 0 \
          granted by an exception or the machines' list; the whole tree's rows are judged after \
          the landing"
        ]
    );
    // Own and not covered: fails, by its lines; a gap's row is no grant,
    // and one the change touches, short by fewer, is said, not failed.
    let said = judged_in(
        &run,
        &lists,
        Ran::Host,
        &own(&[(X, &[1, 2, 3]), (Y, &[1])]),
        &files,
    );
    assert_eq!(
        failures(&said),
        [
            "crates/a/src/x.rs has lines the change adds or alters that no test reaches: 2-3: \
             cover them -- a row of the gaps is no grant, and an exception is the owner's \
             (decision 0358)",
            "crates/a/src/y.rs has lines the change adds or alters that no test reaches: 1: cover \
             them -- a row of the gaps is no grant, and an exception is the owner's (decision \
             0358)",
        ]
    );
    assert_eq!(
        notes(&said)[0],
        "crates/a/src/y.rs has 1 uncovered lines, the list allows 7: the change touches it; the \
         after-landing tier's run lowers it after the landing (decision 0358)"
    );
    // A line the run does not measure -- a comment, a file of no crate's
    // source -- is no line to cover.
    let said = judged_in(
        &run,
        &lists,
        Ran::Host,
        &own(&[(X, &[9]), ("crates/a/tests/t.rs", &[1])]),
        &files,
    );
    assert_eq!(failures(&said), Vec::<&str>::new());
    // Granted: the whole file excepted, or the lines its exception names.
    let mut excepted = lists.clone();
    excepted.exceptions.insert(X.to_owned(), Excepted::File);
    let said = judged_in(&run, &excepted, Ran::Host, &own(&[(X, &[2, 3])]), &files);
    assert_eq!(failures(&said), Vec::<&str>::new());
    assert!(notes(&said)[0].contains("2 measured in 1 file(s), 0 covered, 2 granted"));
    excepted
        .exceptions
        .insert(X.to_owned(), Excepted::Lines(set(&[2])));
    let said = judged_in(&run, &excepted, Ran::Host, &own(&[(X, &[2, 3])]), &files);
    assert_eq!(failures(&said).len(), 1);
    assert!(failures(&said)[0].contains("no test reaches: 3: "));
    // The machines' list grants where no machine ran, and nothing where
    // they did: their lines are then measured.
    let mut machines = lists.clone();
    machines.machines.insert(
        X.to_owned(),
        Machine {
            lines: 2,
            varies: false,
            named: None,
        },
    );
    let said = judged_in(&run, &machines, Ran::Host, &own(&[(X, &[2, 3])]), &files);
    assert_eq!(failures(&said), Vec::<&str>::new());
    let said = judged_in(
        &run,
        &machines,
        Ran::Machines,
        &own(&[(X, &[2, 3])]),
        &files,
    );
    assert_eq!(failures(&said).len(), 1);
}

/// Verifies: REQ-CI-778. Technique: partition -- a measure of no file, a
/// source of the change no program held, a row of the gaps the change
/// touches short by fewer than it allows (a file a test reaches by its
/// timing among them), and one it does not touch. Oracle: specification
/// -- decision 0358: a change is judged by what was measured of it; a gap
/// row stops no landing, and one it touches is said, to be lowered after
/// the after-landing tier's run.
#[test]
fn a_landing_says_the_rows_it_touches_and_names_what_no_measure_held() {
    let run = measurement(&[(X, &[(1, true), (2, false)]), (Y, &[(1, false)])]);
    let files = [X, Y];
    let said = judged_in(
        &Measured::new(),
        &Lists::default(),
        Ran::Host,
        &own(&[(X, &[1])]),
        &files,
    );
    assert_eq!(
        failures(&said),
        [
            "the measure names no file of the crates: nothing was measured, and no line of the \
             change judged"
        ]
    );
    let said = judged_in(
        &run,
        &Lists::default(),
        Ran::Host,
        &own(&[
            (X, &[1]),
            ("crates/b/src/new.rs", &[1]),
            ("crates/b/tests/t.rs", &[1]),
        ]),
        &files,
    );
    assert_eq!(failures(&said), Vec::<&str>::new());
    assert_eq!(
        notes(&said)[0],
        "the change's sources no program the run measured holds, whose lines no measure judges: \
         crates/b/src/new.rs"
    );
    let gap = |lines: u64, varies: bool| Gap {
        lines,
        varies,
        kept: Vec::new(),
    };
    let mut lists = Lists::default();
    lists.gaps.insert(X.to_owned(), gap(3, false));
    lists.gaps.insert(Y.to_owned(), gap(3, false));
    let said = judged_in(&run, &lists, Ran::Host, &own(&[(X, &[1])]), &files);
    assert_eq!(failures(&said), Vec::<&str>::new());
    let lower = "crates/a/src/x.rs has 1 uncovered lines, the list allows 3: the change touches \
                 it; the after-landing tier's run lowers it after the landing (decision 0358)";
    assert_eq!(notes(&said)[0], lower);
    // Where it varies, or the machines ran too: nothing to lower here.
    for (varies, ran) in [(true, Ran::Host), (false, Ran::Machines)] {
        lists.gaps.insert(X.to_owned(), gap(3, varies));
        let said = judged_in(&run, &lists, ran, &own(&[(X, &[1])]), &files);
        assert_eq!(failures(&said), Vec::<&str>::new());
        assert!(!notes(&said).contains(&lower), "{varies} {ran:?}");
    }
}

/// Verifies: REQ-CI-779. Technique: decision table over the whole tree's
/// rows -- a gap short by more (a loss), by fewer (lowered, said where it
/// varies), a file on no list, a gap of no file measured, an exception
/// covered whole, one of lines a test reaches, a machine's file covered
/// whole without a machine, and with the machines short by more, by fewer
/// and by as many. Oracle: specification -- CONTRIBUTING §7's lists, as
/// `ci/coverage.py` judged them before (its fixed cases ported).
#[test]
fn the_whole_tree_holds_every_file_to_its_row_and_every_row_to_its_file() {
    let gap = |lines: u64, varies: bool| Gap {
        lines,
        varies,
        kept: Vec::new(),
    };
    let run = measurement(&[(X, &[(1, true), (2, false), (3, true)]), (Y, &[(1, true)])]);
    let files = [X, Y];
    let mut lists = Lists::default();
    // On no list: a loss.
    let said = judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files);
    assert_eq!(
        failures(&said),
        [
            "crates/a/src/x.rs has 1 uncovered lines, and is on no list (lines 2): cover them -- \
          a loss of the whole tree, which gets an owner and is mended within a day (decision \
          0358)"
        ]
    );
    assert_eq!(
        notes(&said),
        [
            "1 of 2 files covered whole; 1 lines short in all, 0 file(s) on the list of gaps, 0 \
          excepted, 0 only machines reach (excepted here)"
        ]
    );
    // Its gap's row, short by as many: passes; by more: a loss; by fewer:
    // lowered, but said where it varies.
    lists.gaps.insert(X.to_owned(), gap(1, false));
    assert_eq!(
        failures(&judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files)),
        Vec::<&str>::new()
    );
    lists.gaps.insert(X.to_owned(), gap(0, false));
    assert_eq!(
        failures(&judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files)),
        [
            "crates/a/src/x.rs has 1 uncovered lines, 0 allowed (lines 2): cover them -- a loss \
          of the whole tree, which gets an owner and is mended within a day (decision 0358)"
        ]
    );
    // Fewer, with the machines too: said, for the host's run to lower.
    lists.gaps.insert(X.to_owned(), gap(2, false));
    let said = judged_in(&run, &lists, Ran::Machines, &Scope::Whole, &files);
    assert!(notes(&said).contains(
        &"crates/a/src/x.rs has 1 uncovered lines, the list allows 2: lower it where the host's \
          tests reach as many"
    ));
    // Fewer: a gain, said, to be lowered by the next change to the file.
    for varies in [false, true] {
        lists.gaps.insert(X.to_owned(), gap(2, varies));
        let said = judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files);
        assert_eq!(failures(&said), Vec::<&str>::new());
        assert!(
            notes(&said)
                .contains(&"crates/a/src/x.rs has 1 uncovered lines, the list allows 2: lower it")
        );
    }
    // A gap of a file no program measured.
    lists
        .gaps
        .insert("crates/a/src/gone.rs".to_owned(), gap(1, false));
    assert!(
        failures(&judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files))
            .contains(&"the gap crates/a/src/gone.rs is no file the run measured: take it out")
    );
}

/// Verifies: REQ-CI-779. Technique: decision table over the exceptions'
/// and the machines' rows in the whole tree -- an exception covered whole,
/// one of lines a test reaches, one short outside its lines, a machine's
/// file covered whole without a machine, and with the machines short by
/// more, by fewer and by as many. Oracle: specification -- CONTRIBUTING
/// §7's lists.
#[test]
fn the_whole_tree_holds_every_grant_to_its_file() {
    let run = measurement(&[(X, &[(1, true), (2, false), (3, true)]), (Y, &[(1, true)])]);
    let files = [X, Y];
    // An exception covered whole, or of lines a test reaches.
    let mut lists = Lists::default();
    lists.exceptions.insert(Y.to_owned(), Excepted::File);
    lists
        .exceptions
        .insert(X.to_owned(), Excepted::Lines(set(&[2, 3])));
    assert_eq!(
        failures(&judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files)),
        [
            "the exception crates/a/src/x.rs names lines a test reaches: 3: narrow it",
            "the exception crates/a/src/y.rs is covered whole: take it off the list",
        ]
    );
    // Of the lines short alone: it holds.
    lists
        .exceptions
        .insert(X.to_owned(), Excepted::Lines(set(&[2])));
    assert!(
        !failures(&judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files))
            .iter()
            .any(|said| said.starts_with("crates/a/src/x.rs")
                || said.contains("exception crates/a/src/x.rs"))
    );
    lists
        .exceptions
        .insert(X.to_owned(), Excepted::Lines(set(&[1])));
    assert!(
        failures(&judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files)).contains(
            &"crates/a/src/x.rs has uncovered lines its exception does not name: 2: cover them"
        )
    );
    assert!(
        failures(&judged_in(
            &run,
            &lists,
            Ran::Machines,
            &Scope::Whole,
            &files
        ))
        .contains(
            &"the exception crates/a/src/y.rs is covered whole with the machines' tests: move it \
              to ci/coverage-machines.tsv with the tests that reach it"
        )
    );
}

/// A gap of `lines`, neither varying nor kept.
fn gap_of(lines: u64) -> Gap {
    Gap {
        lines,
        varies: false,
        kept: Vec::new(),
    }
}

/// A row of the machines' list that names `lines`, its figure 0 (Q-708).
fn machine_s_named_row(lines: &[usize]) -> Machine {
    Machine {
        lines: 0,
        varies: false,
        named: Some(set(lines)),
    }
}

/// x.rs measured on the host -- line 1 covered, 2, 3 and 4 not -- and lists
/// with a row of the machines' list naming 3 and 4 beside a gap of 1.
fn named_beside_a_gap() -> (Measured, Lists) {
    let host = measurement(&[(X, &[(1, true), (2, false), (3, false), (4, false)])]);
    let mut lists = Lists::default();
    lists
        .machines
        .insert(X.to_owned(), machine_s_named_row(&[3, 4]));
    lists.gaps.insert(X.to_owned(), gap_of(1));
    (host, lists)
}

/// Verifies: REQ-CI-779. Technique: decision table over a row of the
/// machines' list that names its lines beside its file's gap in the whole
/// tree (Q-708) -- the two together where only the host ran, the gap short
/// by more than the lines outside the row, a gap that still allows the
/// named lines, the row with no gap, a whole row beside a gap and a named
/// one beside an exception. Oracle: specification -- CONTRIBUTING §7's
/// machines' list as Q-708 narrows it (the coordinator, 2026-12-29).
#[test]
fn a_machine_s_row_of_named_lines_stands_beside_its_gap_which_counts_the_rest() {
    let (host, mut lists) = named_beside_a_gap();
    let files = [X, Y];
    // Together, the gap the line outside the row: nothing said of x.rs.
    let said = judged_in(&host, &lists, Ran::Host, &Scope::Whole, &files);
    assert!(
        !failures(&said).iter().any(|said| said.contains(X)),
        "{said:?}"
    );
    // The gap short by more than it allows: its own lines named alone.
    lists.gaps.insert(X.to_owned(), gap_of(0));
    assert!(
        failures(&judged_in(&host, &lists, Ran::Host, &Scope::Whole, &files)).contains(
            &"crates/a/src/x.rs has 1 uncovered lines, 0 allowed (lines 2): cover them -- a \
              loss of the whole tree, which gets an owner and is mended within a day (decision \
              0358)"
        )
    );
    // A gap that still allows the named lines counts them twice.
    lists.gaps.insert(X.to_owned(), gap_of(3));
    assert_eq!(
        failures(&judged_in(&host, &lists, Ran::Host, &Scope::Whole, &files)),
        [
            "the gap crates/a/src/x.rs allows 3 uncovered lines, 2 the machines' list names \
             among them: lower it to 1, the lines outside its row"
        ]
    );
    // With no gap, every line outside the row is held as before.
    lists.gaps.clear();
    assert!(
        failures(&judged_in(&host, &lists, Ran::Host, &Scope::Whole, &files)).contains(
            &"crates/a/src/x.rs has uncovered lines its row of the machines' list does not \
              name: 2: cover them"
        )
    );
    // A whole row stays a list of its own; a named one beside an exception.
    lists
        .exceptions
        .insert(X.to_owned(), Excepted::Lines(set(&[2])));
    lists.gaps.insert(Y.to_owned(), gap_of(1));
    lists.machines.insert(
        Y.to_owned(),
        Machine {
            lines: 1,
            varies: false,
            named: None,
        },
    );
    let failed = judged_in(&host, &lists, Ran::Host, &Scope::Whole, &files);
    for expected in [
        "crates/a/src/x.rs is on the exceptions and on the machines' list: a file is on one list",
        "crates/a/src/y.rs is on the gaps and on the machines' list: a file is on one list",
    ] {
        assert!(
            failures(&failed).contains(&expected),
            "{expected} not in {failed:?}"
        );
    }
}

/// Verifies: REQ-CI-779. Technique: decision table over a row of the
/// machines' list that names its lines (Q-708) -- a landing's line it names
/// and one it does not, a named line the host's tests reach, and where the
/// machines ran, a named line they ran and one they did not. Oracle:
/// specification -- CONTRIBUTING §7's machines' list as Q-708 narrows it
/// (the coordinator, 2026-12-29).
#[test]
fn a_machine_s_named_lines_are_granted_below_the_release_tier_and_run_in_it() {
    let (host, mut lists) = named_beside_a_gap();
    let files = [X, Y];
    // A landing's line the row names is granted; the gap grants none.
    assert_eq!(
        failures(&judged_in(
            &host,
            &lists,
            Ran::Host,
            &own(&[(X, &[2, 3])]),
            &files
        )),
        [
            "crates/a/src/x.rs has lines the change adds or alters that no test reaches: 2: cover \
             them -- a row of the gaps is no grant, and an exception is the owner's (decision \
             0358)"
        ]
    );
    // A named line the host's tests reach needs no machine.
    lists
        .machines
        .insert(X.to_owned(), machine_s_named_row(&[1, 3, 4]));
    assert_eq!(
        failures(&judged_in(&host, &lists, Ran::Host, &Scope::Whole, &files)),
        [
            "the machines' list names lines of crates/a/src/x.rs the host's tests reach: 1: \
             narrow its row"
        ]
    );
    // Where the machines ran, each named line is run; one not run fails by
    // its number.
    lists
        .machines
        .insert(X.to_owned(), machine_s_named_row(&[3, 4]));
    let ran = measurement(&[(X, &[(1, true), (2, false), (3, true), (4, true)])]);
    assert!(
        !failures(&judged_in(
            &ran,
            &lists,
            Ran::Machines,
            &Scope::Whole,
            &files
        ))
        .iter()
        .any(|said| said.contains(X))
    );
    let unrun = measurement(&[(X, &[(1, true), (2, false), (3, true), (4, false)])]);
    assert!(
        failures(&judged_in(
            &unrun,
            &lists,
            Ran::Machines,
            &Scope::Whole,
            &files
        ))
        .contains(
            &"crates/a/src/x.rs: its machines' tests did not run lines its row names: 4: run \
              them, or take them off its row"
        )
    );
}

/// Verifies: REQ-CI-779. Technique: decision table over the machines'
/// rows in the whole tree -- a file covered whole without a machine, and
/// with the machines short by more, by fewer and by as many, and a row of
/// no file measured. Oracle: specification -- CONTRIBUTING §7's lists.
#[test]
fn the_whole_tree_holds_every_machine_s_row_to_its_file() {
    let run = measurement(&[(X, &[(1, true), (2, false), (3, true)]), (Y, &[(1, true)])]);
    let files = [X, Y];
    // The machines' list: covered whole without a machine; with them,
    // short by more, by fewer, by as many.
    let machine = |lines: u64, varies: bool| Machine {
        lines,
        varies,
        named: None,
    };
    let mut lists = Lists::default();
    lists.machines.insert(Y.to_owned(), machine(0, false));
    lists.machines.insert(X.to_owned(), machine(1, false));
    let said = judged_in(&run, &lists, Ran::Host, &Scope::Whole, &files);
    assert_eq!(
        failures(&said),
        [
            "crates/a/src/y.rs is covered whole without a machine: take it off ci/coverage-machines.tsv"
        ]
    );
    let said = judged_in(&run, &lists, Ran::Machines, &Scope::Whole, &files);
    assert_eq!(failures(&said), Vec::<&str>::new());
    assert!(notes(&said).contains(
        &"crates/a/src/x.rs has the 1 uncovered lines with the machines' tests the list allows \
          (lines 2)"
    ));
    // Covered whole with the machines, the row allowing more: lowered.
    let mut whole = lists.clone();
    whole.machines.insert(Y.to_owned(), machine(1, false));
    assert!(
        failures(&judged_in(
            &run,
            &whole,
            Ran::Machines,
            &Scope::Whole,
            &files
        ))
        .contains(
            &"crates/a/src/y.rs has 0 uncovered lines with the machines' tests, the list allows \
              1: lower it"
        )
    );
    lists.machines.insert(X.to_owned(), machine(0, false));
    assert_eq!(
        failures(&judged_in(
            &run,
            &lists,
            Ran::Machines,
            &Scope::Whole,
            &files
        )),
        [
            "crates/a/src/x.rs has 1 uncovered lines with the machines' tests, 0 allowed (lines 2): \
          cover them"
        ]
    );
    lists.machines.insert(X.to_owned(), machine(2, false));
    assert_eq!(
        failures(&judged_in(
            &run,
            &lists,
            Ran::Machines,
            &Scope::Whole,
            &files
        )),
        [
            "crates/a/src/x.rs has 1 uncovered lines with the machines' tests, the list allows 2 \
          (lines 2): lower it"
        ]
    );
    lists.machines.insert(X.to_owned(), machine(2, true));
    assert_eq!(
        failures(&judged_in(
            &run,
            &lists,
            Ran::Machines,
            &Scope::Whole,
            &files
        )),
        Vec::<&str>::new()
    );
    lists
        .machines
        .insert("crates/a/src/unmeasured.rs".to_owned(), machine(1, false));
    let said = judged_in(
        &run,
        &lists,
        Ran::Host,
        &Scope::Whole,
        &[X, Y, "crates/a/src/unmeasured.rs"],
    );
    assert!(failures(&said).contains(
        &"the machines' list names crates/a/src/unmeasured.rs, which no program the run measured \
          holds"
    ));
}

/// Verifies: REQ-CI-778. Technique: partition -- what no measurement
/// moves, said in either scope: a row that did not read, the core on a
/// list, a file on two lists, rows of files the tree does not hold.
/// Oracle: specification -- CONTRIBUTING §7: the core is on no list, a file
/// on one.
#[test]
fn what_the_lists_say_of_themselves_is_judged_in_either_scope() {
    let run = measurement(&[(X, &[(1, true)])]);
    let mut lists = Lists::default();
    lists.core.insert(X.to_owned());
    lists.gaps.insert(
        X.to_owned(),
        Gap {
            lines: 0,
            varies: false,
            kept: Vec::new(),
        },
    );
    lists.exceptions.insert(X.to_owned(), Excepted::File);
    lists
        .exceptions
        .insert("crates/a/src/gone.rs".to_owned(), Excepted::File);
    lists.machines.insert(
        "crates/a/src/away.rs".to_owned(),
        Machine {
            lines: 1,
            varies: false,
            named: None,
        },
    );
    for scope in [Scope::Whole, own(&[])] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join(X);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(&path, "fn a() {}\n").expect("written");
        let said = judged(
            &run,
            &lists,
            &["ci/coverage-gaps.tsv:3: says nothing".to_owned()],
            directory.path(),
            Ran::Host,
            &scope,
        );
        let failed = failures(&said);
        for expected in [
            "ci/coverage-gaps.tsv:3: says nothing",
            "the core path crates/a/src/x.rs is listed short of 100 %: the core is covered whole",
            "crates/a/src/x.rs is on the gaps and on the exceptions: a file is on one list",
            "the exception crates/a/src/gone.rs is no file",
            "the machines' list names crates/a/src/away.rs, which is no file",
        ] {
            assert!(failed.contains(&expected), "{expected} not in {failed:?}");
        }
    }
}

/// Verifies: REQ-CI-778. Technique: partition over an export's lines -- a
/// file under the root and one outside it, a count, a count with LLVM's
/// checksum after it, one below zero, a line out of the form, a line
/// after its record ended. Oracle: specification -- the lcov format as
/// LLVM writes it.
#[test]
fn an_export_is_read_by_its_records_and_a_count_below_zero_is_said() {
    let text = format!(
        "SF:{ROOT}/{X}\nDA:1,1\nDA:2,0,abc\nDA:3,{}\nDA:four,1\nend_of_record\nDA:9,1\n\
         SF:/elsewhere/{Y}\nDA:1,1\nend_of_record\n",
        u64::MAX
    );
    let export = lcov::read(&text, Path::new(ROOT), "/tmp/run/host.info");
    assert_eq!(export.name, "host.info");
    assert_eq!(
        export.files,
        [(X.to_owned(), [(1, 1), (2, 0), (3, 0)].into_iter().collect())].into()
    );
    assert_eq!(export.below_zero, [(X.to_owned(), 3)]);
    assert!(export.functions.is_empty());
    // A name with no file's name in it is said as it is.
    assert_eq!(lcov::read("", Path::new(ROOT), "..").name, "..");
}

/// Verifies: M0.614 (the per-test function map places each
/// function its profile names). Technique: partition over a function's
/// record -- lcov's first form, its second with the last line, a name
/// with a comma, a file outside the root, a line out of the form. Oracle:
/// specification -- the lcov format's `FN` record as LLVM writes it.
#[test]
fn an_export_s_functions_are_read_by_their_names_with_their_files_and_first_lines() {
    let text = format!(
        "SF:{ROOT}/{X}\nFN:3,_RNvCs1_1a1f\nFN:7,9,_RNvCs1_1a1g\nFN:11,a.rs;f,g\nFN:x,h\nFN:5\n\
         end_of_record\nSF:/elsewhere/{Y}\nFN:1,outside\nend_of_record\n"
    );
    let export = lcov::read(&text, Path::new(ROOT), "functions.info");
    assert_eq!(
        export.functions,
        [
            ("_RNvCs1_1a1f".to_owned(), (X.to_owned(), 3)),
            ("_RNvCs1_1a1g".to_owned(), (X.to_owned(), 7)),
            ("a.rs;f,g".to_owned(), (X.to_owned(), 11)),
        ]
        .into()
    );
}

/// Verifies: REQ-CI-778. Technique: partition -- the host's export says
/// which lines are measured, another only marks those reached; a crate's
/// source measured, generated code and a test's file not; test code left
/// out. Oracle: specification -- CONTRIBUTING §7 and decision 0358.
#[test]
fn the_host_s_export_says_which_lines_count_and_another_only_marks_them_reached() {
    let root = Path::new(ROOT);
    let host = lcov::read(
        &format!(
            "SF:{ROOT}/{X}\nDA:1,0\nDA:2,0\nDA:3,0\nDA:5,0\nend_of_record\n\
             SF:{ROOT}/crates/atomos-wayland-protocols/src/generated/a.rs\nDA:1,0\nend_of_record\n\
             SF:{ROOT}/crates/a/tests/t.rs\nDA:1,0\nend_of_record\n"
        ),
        root,
        "host.info",
    );
    let machines = lcov::read(
        &format!(
            "SF:{ROOT}/{X}\nDA:2,4\nDA:9,1\nend_of_record\nSF:{ROOT}/{Y}\nDA:1,1\nend_of_record\n"
        ),
        root,
        "machines.info",
    );
    let mut tree = Tree::new();
    tree.insert(X, "fn a() {\n    b();\n}\n#[cfg(test)]\nfn c() {}\n");
    let mut said = Vec::new();
    let read = measured(&[host, machines], &tree, root, &mut said);
    assert!(said.is_empty(), "{said:?}");
    assert_eq!(
        read,
        measurement(&[(X, &[(1, false), (2, true), (3, false)])])
    );
    assert!(is_measured(X));
    assert!(!is_measured(
        "crates/atomos-wayland-protocols/src/generated/a.rs"
    ));
    assert!(!is_measured(
        "crates/atomos-web-protocol/src/generated/codec.rs"
    ));
    assert!(!is_measured("crates/a/tests/t.rs"));
    assert!(!is_measured("crates/a/build.rs"));
    // A count below zero, and a file that is no Rust, said.
    let below = lcov::read(
        &format!("SF:{ROOT}/{X}\nDA:1,{}\nend_of_record\n", u64::MAX),
        root,
        "b.info",
    );
    let mut broken = Tree::new();
    broken.insert(X, "fn a( {");
    let mut said = Vec::new();
    let read = measured(&[below], &broken, root, &mut said);
    assert_eq!(read, measurement(&[(X, &[(1, false)])]));
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said.iter()
            .any(|word| word.to_string().contains("reads below zero in b.info"))
    );
    assert!(
        said.iter()
            .any(|word| word.to_string().contains("is no Rust the coverage reads"))
    );
    assert_eq!(
        measured(&[], &Tree::new(), root, &mut said),
        BTreeMap::new()
    );
    // A file the index does not hold yet is read where it lies.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let lies = directory.path().join(Y);
    std::fs::create_dir_all(lies.parent().expect("a parent")).expect("made");
    std::fs::write(&lies, "fn y() {}\n").expect("written");
    let unstaged = lcov::read(
        &format!("SF:{}\nDA:1,1\nend_of_record\n", lies.display()),
        directory.path(),
        "u.info",
    );
    let mut said = Vec::new();
    let read = measured(&[unstaged], &Tree::new(), directory.path(), &mut said);
    assert_eq!(read, measurement(&[(Y, &[(1, true)])]));
    assert_eq!(said.len(), 0, "{said:?}");
}

/// Verifies: REQ-CI-778. Technique: equivalence partitioning over where a
/// crate lies -- in `crates/` itself, in its domain's folder -- and over
/// what is no crate's source: a file outside its `src/`, a domain's own
/// file, a directory. Oracle: specification -- CONTRIBUTING §7, each
/// crate's own source measured wherever the repository's move lays the
/// crate (roadmap M3.82).
#[test]
fn a_crate_s_source_is_measured_wherever_its_domain_lays_it() {
    let root = Path::new(ROOT);
    let placed = "crates/foundation/atomos-b/src/v.rs";
    let host = lcov::read(
        &format!(
            "SF:{ROOT}/{X}\nDA:1,1\nend_of_record\nSF:{ROOT}/{placed}\nDA:1,1\nend_of_record\n\
             SF:{ROOT}/crates/foundation/atomos-c/tests/t.rs\nDA:1,0\nend_of_record\n\
             SF:{ROOT}/crates/foundation/src/w.rs\nDA:1,0\nend_of_record\n"
        ),
        root,
        "host.info",
    );
    let mut tree = Tree::new();
    tree.insert(X, "fn a() {}\n");
    tree.insert(placed, "fn e() {}\n");
    let mut said = Vec::new();
    let read = measured(&[host], &tree, root, &mut said);
    assert!(said.is_empty(), "{said:?}");
    assert_eq!(
        read,
        measurement(&[(placed, &[(1, true)]), (X, &[(1, true)])])
    );
    assert!(is_measured(placed));
    assert!(is_measured(
        "crates/desktop/apps/files/atomos-files/src/main.rs"
    ));
    assert!(!is_measured("crates/foundation/atomos-c/tests/t.rs"));
    assert!(!is_measured("crates/foundation/src/w.rs"));
    assert!(!is_measured("crates/a/src/"));
    assert!(!is_measured("docs/a/src/x.rs"));
}

/// Verifies: REQ-CI-778. Technique: equivalence partitioning over a
/// `tests.rs`'s parent -- a `mod.rs`, a leaf named as its folder and the
/// crate root declaring `#[cfg(test)] mod tests;`, one declaring it only in
/// a comment, and one declaring `mod tests;` with no test's `cfg`. Oracle:
/// specification -- CONTRIBUTING §7: a module's unit tests in a file of
/// their own are test code, and a `tests.rs` the product takes is measured
/// (roadmap M3.83).
#[test]
fn a_module_s_unit_tests_in_a_file_of_their_own_are_not_measured() {
    let root = Path::new(ROOT);
    let files = [
        (
            "crates/a/src/lib.rs",
            "// #[cfg(test)] mod tests;\nmod b;\nmod c;\nmod d;\nfn a() {}\n",
        ),
        ("crates/a/src/tests.rs", "fn b() {}\n"),
        (
            "crates/a/src/b/mod.rs",
            "fn c() {}\n\n#[cfg(test)]\nmod tests;\n",
        ),
        ("crates/a/src/b/tests.rs", "fn d() {}\n"),
        ("crates/a/src/c.rs", "#[cfg(test)]\nmod tests;\n"),
        ("crates/a/src/c/tests.rs", "fn e() {}\n"),
        ("crates/a/src/d/mod.rs", "mod tests;\n"),
        ("crates/a/src/d/tests.rs", "fn f() {}\n"),
    ];
    let mut tree = Tree::new();
    let mut export = String::new();
    for (path, text) in files {
        tree.insert(path, text);
        let _ = write!(export, "SF:{ROOT}/{path}\nDA:1,0\nend_of_record\n");
    }
    let mut said = Vec::new();
    let read = measured(
        &[lcov::read(&export, root, "host.info")],
        &tree,
        root,
        &mut said,
    );
    assert!(said.is_empty(), "{said:?}");
    // A file of test code whole counts no line.
    for whole in ["crates/a/src/b/tests.rs", "crates/a/src/c/tests.rs"] {
        assert!(read.get(whole).is_none_or(BTreeMap::is_empty), "{read:?}");
    }
    assert!(read["crates/a/src/tests.rs"].contains_key(&1), "{read:?}");
    assert!(read["crates/a/src/d/tests.rs"].contains_key(&1), "{read:?}");
}

/// Verifies: REQ-CI-638. Technique: decision table over a line a left-out
/// pass reached -- one no export reached, one an export reached already,
/// one the measurement does not count, a file it does not hold -- and two
/// passes reaching one line. Oracle: specification -- the coordinator's
/// ruling of 2026-12-24: the lines only a left-out pass reached are no gap
/// while its row lives, and are said by their row.
#[test]
fn a_line_only_a_left_out_pass_reached_is_said_by_its_row_and_no_gap() {
    let root = Path::new(ROOT);
    let mut run = measurement(&[
        (X, &[(1, true), (2, false), (3, false)]),
        (Y, &[(1, false)]),
    ]);
    let pass = |text: &str, name: &str| lcov::read(text, root, name);
    let old = pass(
        &format!(
            "SF:{ROOT}/{X}\nDA:1,3\nDA:2,1\nDA:9,1\nend_of_record\nSF:{ROOT}/crates/a/src/z.rs\n\
             DA:1,1\nend_of_record\nSF:{ROOT}/{Y}\nDA:1,1\nend_of_record\n"
        ),
        "left-1",
    );
    let kept = pass(&format!("SF:{ROOT}/{Y}\nDA:1,2\nend_of_record\n"), "left-2");
    let said = excused(
        &mut run,
        &[
            ("test a/lib/a/old".to_owned(), old),
            ("test a/lib/a/kept".to_owned(), kept),
        ],
    );
    assert_eq!(
        run,
        measurement(&[(X, &[(1, true), (2, true), (3, false)]), (Y, &[(1, true)])])
    );
    assert_eq!(
        notes(&said),
        [
            "crates/a/src/x.rs: lines 2 reached only by the tests ci/obsolete.tsv leaves out by \
             its row test a/lib/a/old: no gap while the row lives",
            "crates/a/src/y.rs: lines 1 reached only by the tests ci/obsolete.tsv leaves out by \
             its row test a/lib/a/kept: no gap while the row lives",
            "crates/a/src/y.rs: lines 1 reached only by the tests ci/obsolete.tsv leaves out by \
             its row test a/lib/a/old: no gap while the row lives",
        ]
    );
    assert_eq!(
        reached(&run)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "NOTE\treached crates/a/src/x.rs: 2 of 3",
            "NOTE\treached crates/a/src/y.rs: 1 of 1"
        ]
    );
}

/// Verifies: REQ-CI-778. Technique: decision table -- the scope named, and
/// else the tier. Oracle: specification -- decision 0358: a landing (the
/// feature tier) judges its own lines, the whole tree is judged elsewhere.
#[test]
fn the_scope_is_the_one_named_or_else_the_tier_s() {
    assert_eq!(
        scope_asked(Some("change"), Some("release")).ok(),
        Some(Asked::Change)
    );
    assert_eq!(
        scope_asked(Some("whole"), Some("feature")).ok(),
        Some(Asked::Whole)
    );
    assert_eq!(scope_asked(None, Some("feature")).ok(), Some(Asked::Change));
    assert_eq!(scope_asked(None, Some("release")).ok(), Some(Asked::Whole));
    assert_eq!(scope_asked(None, None).ok(), Some(Asked::Whole));
    assert!(scope_asked(Some("all"), None).is_err());
    assert_eq!(Said::Fail("a".to_owned()).to_string(), "FAIL\ta");
    assert_eq!(Said::Note("b".to_owned()).to_string(), "NOTE\tb");
}

/// A repository in `directory`: a commit of a crate's file, its core and
/// the coverage's lists, then a line added to the file and staged, and an
/// export of the host's tests that reach the file's first line and the
/// core: the repository, its base, and the export.
fn repository(directory: &Path) -> (std::path::PathBuf, String, String) {
    let made = directory.join("repository");
    let git = |arguments: &[&str]| -> String {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(&made)
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "atomos@invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "atomos@invalid")
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    };
    let write = |path: &str, text: &str| {
        let path = made.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    };
    write(X, "fn a() {}\nfn b() {}\n");
    write("crates/a/src/core.rs", "fn k() {}\n");
    write(
        "ci/coverage-gaps.tsv",
        "# kind: exceptions\n# columns:\tpath\t#lines\t[varies:]\t[open:]\n",
    );
    write(
        "ci/coverage-exceptions.tsv",
        "# kind: exceptions\n# columns:\tpath\t[lines:]\twhy\n",
    );
    write(
        "ci/coverage-machines.tsv",
        "# kind: data\n# columns:\tpath\ttests\t#lines\twhy\t[varies:]\n",
    );
    let core = "# kind: data\n# columns:\tpath\twhy\n";
    write(
        "ci/core-paths.tsv",
        &format!("{core}crates/a/src/core.rs\tthe test's core\n"),
    );
    atomos_testkit::repository::made(&made, &[]);
    git(&["add", "--all"]);
    git(&["commit", "-q", "-m", "base"]);
    let base = git(&["rev-parse", "HEAD"]);
    write(X, "fn a() {}\nfn b() {}\nfn c() {}\n");
    git(&["add", "--all"]);
    let root = crate::repository::root(&made).expect("its root");
    let export = directory.join("host.info");
    std::fs::write(
        &export,
        format!(
            "SF:{}\nDA:1,1\nDA:2,0\nDA:3,0\nend_of_record\nSF:{}\nDA:1,1\nend_of_record\n",
            root.join(X).display(),
            root.join("crates/a/src/core.rs").display()
        ),
    )
    .expect("written");
    let exports = export.display().to_string();
    (made, base, exports)
}

/// The variables of a run that asks for `scope`, the gaps `gaps`, against
/// `base`.
fn asked(
    scope: &'static str,
    gaps: Option<&'static str>,
    base: &str,
) -> impl Fn(&str) -> Option<String> + use<> {
    let base = base.to_owned();
    move |name: &str| match name {
        super::SCOPE => Some(scope.to_owned()),
        crate::base::VARIABLE => Some(base.clone()),
        super::WRITE => gaps.map(ToOwned::to_owned),
        _ => None,
    }
}

/// What [`asked`] asks, and each file's lines reached said too, as the
/// move's rehearsal asks it ([`super::REACHED`]).
fn asked_reached(scope: &'static str, base: &str) -> impl Fn(&str) -> Option<String> + use<> {
    let asked = asked(scope, None, base);
    move |name: &str| {
        if name == super::REACHED {
            Some("1".to_owned())
        } else {
            asked(name)
        }
    }
}

/// Verifies: REQ-CI-778, REQ-CI-779. Technique: scenario over a repository
/// -- a commit, then a line added that no test reaches -- judged by the
/// driver as a landing and as the whole tree, and the gaps written. Oracle:
/// specification -- decision 0358: the landing fails the change's own line
/// alone, the whole tree fails the file on no list.
#[test]
fn the_driver_judges_a_repository_s_exports_as_asked() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, base, exports) = repository(directory.path());
    let landing =
        super::judged_here(&exports, "host", &made, &asked("change", None, &base)).expect("judged");
    assert_eq!(
        failures(&landing),
        [
            "crates/a/src/x.rs has lines the change adds or alters that no test reaches: 3: cover \
             them -- a row of the gaps is no grant, and an exception is the owner's (decision \
             0358)"
        ]
    );
    let whole =
        super::judged_here(&exports, "host", &made, &asked("whole", None, &base)).expect("judged");
    assert!(
        failures(&whole)[0]
            .starts_with("crates/a/src/x.rs has 2 uncovered lines, and is on no list")
    );
    // The gaps written from it: the whole tree then holds.
    let written = super::judged_here(
        &exports,
        "host",
        &made,
        &asked("whole", Some("write"), &base),
    )
    .expect("judged");
    assert_eq!(failures(&written), Vec::<&str>::new());
    let gaps = std::fs::read_to_string(made.join("ci/coverage-gaps.tsv")).expect("written");
    assert!(gaps.ends_with("crates/a/src/x.rs\t2\n"), "{gaps}");
}

/// Verifies: REQ-CI-654, REQ-CI-778. Technique: boundary, a change with
/// nothing before it. Oracle: specification -- the one resolver's order
/// (a clean HEAD on develop is judged from its parent; a first commit has
/// none), and every line of a first commit is the change's own.
#[test]
fn a_change_with_nothing_before_it_is_judged_as_the_whole_tree() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, _, exports) = repository(directory.path());
    // The repository's one commit, on develop, with its change in it and
    // nothing staged: the resolver finds no commit before the change.
    for arguments in [
        &["commit", "-q", "--amend", "--no-edit"][..],
        &["branch", "-q", "-M", "develop"][..],
    ] {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(&made)
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "atomos@invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "atomos@invalid")
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    }
    let first =
        super::judged_here(&exports, "host", &made, &asked("change", None, "")).expect("judged");
    assert!(
        failures(&first)[0]
            .starts_with("crates/a/src/x.rs has 2 uncovered lines, and is on no list"),
        "{:?}",
        failures(&first)
    );
}

/// Verifies: REQ-CI-638, REQ-CI-778. Technique: scenario over a
/// repository -- the driver asked each file's lines said, and handed the
/// left-out tests' passes: one reaching the line no test reaches, a line
/// of the list that names no export, one that names no row, and a list or
/// an export that is not there. Oracle: specification -- the coordinator's ruling of
/// 2026-12-24 (a line only a left-out pass reached is no gap while its row
/// lives) and roadmap M3.82's check V9 (the lines reached said by file).
#[test]
fn the_driver_says_what_it_reached_and_joins_the_left_out_passes() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, base, exports) = repository(directory.path());
    let said = super::judged_here(&exports, "host", &made, &asked_reached("whole", &base))
        .expect("judged");
    let noted = notes(&said);
    assert!(
        noted.contains(&"reached crates/a/src/x.rs: 1 of 3"),
        "{said:?}"
    );
    assert!(
        noted.contains(&"reached crates/a/src/core.rs: 1 of 1"),
        "{said:?}"
    );
    let root = crate::repository::root(&made).expect("its root");
    let pass = directory.path().join("left-1.info");
    std::fs::write(
        &pass,
        format!("SF:{}\nDA:3,1\nend_of_record\n", root.join(X).display()),
    )
    .expect("written");
    let list = directory.path().join("passes.tsv");
    std::fs::write(
        &list,
        format!(
            "no row\n\t{}\ntest a/lib/a/old\t{}\n",
            pass.display(),
            pass.display()
        ),
    )
    .expect("written");
    let handed = |list: String| {
        let base = base.clone();
        move |name: &str| match name {
            super::SCOPE => Some("change".to_owned()),
            crate::base::VARIABLE => Some(base.clone()),
            super::LEFT_OUT => Some(list.clone()),
            _ => None,
        }
    };
    let landing = super::judged_here(&exports, "host", &made, &handed(list.display().to_string()))
        .expect("judged");
    assert_eq!(failures(&landing), Vec::<&str>::new());
    assert!(notes(&landing).contains(
        &"crates/a/src/x.rs: lines 3 reached only by the tests ci/obsolete.tsv leaves out by its \
          row test a/lib/a/old: no gap while the row lives"
    ));
    let gone = super::judged_here(&exports, "host", &made, &handed("/nowhere.tsv".to_owned()))
        .expect_err("refused");
    assert!(
        atomos_error::said(&gone).starts_with(
            "the list of the passes of the tests ci/obsolete.tsv leaves out, /nowhere.tsv, could \
             not be read"
        ),
        "{gone:?}"
    );
    std::fs::write(&list, "test a/lib/a/old\t/nowhere.info\n").expect("written");
    let unread = super::judged_here(&exports, "host", &made, &handed(list.display().to_string()))
        .expect_err("refused");
    assert!(
        atomos_error::said(&unread).starts_with("the export /nowhere.info could not be read"),
        "{unread:?}"
    );
}

/// Verifies: REQ-CI-778. Technique: scenario -- an edit not added to the
/// index, and a module of tests not yet tracked that it declares, a
/// helper of no test's attribute, test code by that declaration alone.
/// Oracle:
/// specification -- decision 0358: a change's lines are judged as the
/// build compiled them, the files as they lie, so that a test's own lines
/// are no lines to cover.
#[test]
fn the_test_code_is_read_as_the_files_lie() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, base, _) = repository(directory.path());
    std::fs::write(
        made.join(X),
        "fn a() {}\nfn b() {}\nfn c() {}\n#[cfg(test)]\nmod tests;\n",
    )
    .expect("written");
    let tests = made.join("crates/a/src/x/tests.rs");
    std::fs::create_dir_all(tests.parent().expect("a parent")).expect("made");
    std::fs::write(&tests, "fn helper() -> u8 {\n    7\n}\n").expect("written");
    let root = crate::repository::root(&made).expect("its root");
    let export = directory.path().join("unstaged.info");
    std::fs::write(
        &export,
        format!(
            "SF:{}\nDA:1,1\nDA:2,0\nDA:3,0\nend_of_record\nSF:{}\nDA:1,0\nDA:2,0\nDA:3,0\n\
             end_of_record\nSF:{}\nDA:1,1\nend_of_record\n",
            root.join(X).display(),
            tests.display(),
            root.join("crates/a/src/core.rs").display()
        ),
    )
    .expect("written");
    let landing = super::judged_here(
        &export.display().to_string(),
        "host",
        &made,
        &asked("change", None, &base),
    )
    .expect("judged");
    assert_eq!(
        failures(&landing),
        [
            "crates/a/src/x.rs has lines the change adds or alters that no test reaches: 3: cover \
             them -- a row of the gaps is no grant, and an exception is the owner's (decision \
             0358)"
        ]
    );
}

/// Verifies: REQ-CI-779. Technique: error guessing -- the driver misused,
/// a list empty or gone, its command line wrong. Oracle: specification --
/// decision 0358: a list that cannot be read, or a core of nothing, fails
/// either scope; a misuse judges nothing.
#[test]
fn the_driver_refuses_what_it_cannot_judge() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, base, exports) = repository(directory.path());
    let core = "# kind: data\n# columns:\tpath\twhy\n";
    // Misused, or a list gone.
    let refused = |ran: &str, exports: &str, scope| {
        atomos_error::said(
            &super::judged_here(exports, ran, &made, &asked(scope, Some("write"), &base))
                .expect_err("refused"),
        )
    };
    assert!(refused("machines", &exports, "whole").starts_with("the gaps are written"));
    assert!(refused("elsewhere", &exports, "whole").starts_with("what ran is"));
    assert!(refused("host", "/nowhere.info", "whole").starts_with("the export /nowhere.info"));
    assert!(refused("host", &exports, "some").contains("names no scope"));
    std::fs::write(made.join("ci/core-paths.tsv"), core).expect("written");
    let empty =
        super::judged_here(&exports, "host", &made, &asked("change", None, &base)).expect("judged");
    assert!(
        failures(&empty).contains(
            &"ci/core-paths.tsv names no file: a core of nothing would pass at 100 % (§7)"
        ),
        "{empty:?}"
    );
    std::fs::remove_file(made.join("ci/core-paths.tsv")).expect("removed");
    let gone =
        super::judged_here(&exports, "host", &made, &asked("change", None, &base)).expect("judged");
    assert!(
        failures(&gone)
            .iter()
            .any(|said| said.starts_with("ci/core-paths.tsv could not be read")),
        "{gone:?}"
    );
    // Gaps that cannot be written.
    let gaps = made.join("ci/coverage-gaps.tsv");
    std::fs::remove_file(&gaps).expect("removed");
    std::fs::create_dir(&gaps).expect("made");
    assert!(
        refused("host", &exports, "whole")
            .starts_with(&format!("{} could not be written: ", gaps.display()))
    );
    // The command line: misused, and an answer said either way.
    let (output, kept) = atomos_output::Output::kept(false);
    assert_eq!(
        crate::task::dispatch(
            ["cargo xtask", "__coverage"]
                .map(std::ffi::OsString::from)
                .to_vec(),
            &output
        ),
        std::process::ExitCode::from(crate::task::USAGE)
    );
    assert!(
        kept.status()
            .contains("cargo xtask: missing exports operand"),
        "{}",
        kept.status()
    );
    assert_eq!(
        crate::task::dispatch(
            ["cargo xtask", "__coverage", "a", "elsewhere"]
                .map(std::ffi::OsString::from)
                .to_vec(),
            &output
        ),
        std::process::ExitCode::FAILURE
    );
    assert!(
        kept.status()
            .contains("error: what ran is `host` or `machines`, not \"elsewhere\"\n"),
        "{}",
        kept.status()
    );
    assert_eq!(
        super::answered(Ok(Vec::new()), &output),
        std::process::ExitCode::SUCCESS
    );
}

/// Verifies: decision 0358 point 2 as the `after-landing` tier runs it (the study
/// landingdesign's tier P). Technique: state transition over a repository's
/// list -- a row above its measure, a row at it, a row of a file covered
/// whole, a row of a file the measure did not name, a file short and on
/// no list -- and boundary of the run's directory (none, a change's scope).
/// Oracle: specification -- a row only falls, to the measure; a loss is
/// failed with its file named and never written; the checkout is not
/// written, the lowered list lies in the run's directory.
#[test]
fn the_after_landing_tier_lowers_the_gaps_into_its_run_and_fails_a_loss() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, base, exports) = repository(directory.path());
    let run = directory.path().join("run");
    std::fs::create_dir(&run).expect("the run's directory");
    let header = "# kind: exceptions\n# columns:\tpath\t#lines\t[varies:]\t[open:]\n";
    let listed =
        format!("{header}crates/a/src/core.rs\t1\ncrates/a/src/gone.rs\t4\ncrates/a/src/x.rs\t5\n");
    std::fs::write(made.join("ci/coverage-gaps.tsv"), &listed).expect("written");
    let lowering = |run: Option<String>, scope: &'static str| {
        let base = base.clone();
        move |name: &str| match name {
            super::SCOPE => Some(scope.to_owned()),
            crate::base::VARIABLE => Some(base.clone()),
            super::WRITE => Some("lower".to_owned()),
            crate::inputs::RUN => run.clone(),
            _ => None,
        }
    };
    let said = super::judged_here(
        &exports,
        "host",
        &made,
        &lowering(Some(run.display().to_string()), "whole"),
    )
    .expect("judged");
    // The committed list is judged: the row of a file gone fails, as
    // before; the row above its measure is said.
    assert!(
        failures(&said)
            .contains(&"the gap crates/a/src/gone.rs is no file the run measured: take it out"),
        "{said:?}"
    );
    let lowered = std::fs::read_to_string(run.join(super::LOWERED)).expect("lowered");
    assert!(
        lowered.ends_with("crates/a/src/gone.rs\t4\ncrates/a/src/x.rs\t2\n"),
        "{lowered}"
    );
    assert!(
        notes(&said).iter().any(|note| note.starts_with(
            "the gaps lowered from this measure, 10 lines allowed before and 6 after, written to"
        )),
        "{said:?}"
    );
    // Nothing written into the checkout.
    assert_eq!(
        std::fs::read_to_string(made.join("ci/coverage-gaps.tsv")).expect("read"),
        listed
    );
    // A loss: the file short of more lines than its row allows fails,
    // named, and its row is not raised.
    let short = format!("{header}crates/a/src/x.rs\t1\n");
    std::fs::write(made.join("ci/coverage-gaps.tsv"), &short).expect("written");
    let lost = super::judged_here(
        &exports,
        "host",
        &made,
        &lowering(Some(run.display().to_string()), "whole"),
    )
    .expect("judged");
    assert!(
        failures(&lost)
            .iter()
            .any(|said| said.starts_with("crates/a/src/x.rs has 2 uncovered lines, 1 allowed")),
        "{lost:?}"
    );
    let lowered = std::fs::read_to_string(run.join(super::LOWERED)).expect("lowered");
    assert!(lowered.ends_with("crates/a/src/x.rs\t1\n"), "{lowered}");
    // Refused: no run's directory, or a change's scope.
    for (run, scope) in [(None, "whole"), (Some(run.display().to_string()), "change")] {
        let refused = super::judged_here(&exports, "host", &made, &lowering(run, scope))
            .expect_err("refused");
        assert!(
            atomos_error::said(&refused).starts_with("the gaps are lowered from a whole measure"),
            "{refused:?}"
        );
    }
    // A run's directory that is a file: the lowered list cannot be written.
    let file = directory.path().join("a file");
    std::fs::write(&file, "").expect("written");
    let unwritten = super::judged_here(
        &exports,
        "host",
        &made,
        &lowering(Some(file.display().to_string()), "whole"),
    )
    .expect_err("unwritten");
    assert!(
        atomos_error::said(&unwritten).contains("a file"),
        "{unwritten:?}"
    );
}

/// Verifies: decision 0358 point 2. Technique: equivalence partitions of a
/// row against its measure (above, at, below -- a loss --, covered whole,
/// unmeasured, varying) and of a file on no list. Oracle: specification --
/// a row only ever falls; nothing is added.
#[test]
fn a_lowered_list_only_ever_falls() {
    let gap = |lines: u64, varies: bool| Gap {
        lines,
        varies,
        kept: if varies {
            vec!["varies: its timing".to_owned()]
        } else {
            Vec::new()
        },
    };
    let lists = Lists {
        gaps: BTreeMap::from([
            (X.to_owned(), gap(5, false)),
            (Y.to_owned(), gap(3, false)),
            ("crates/a/src/z.rs".to_owned(), gap(2, false)),
            ("crates/a/src/w.rs".to_owned(), gap(4, false)),
            ("crates/a/src/v.rs".to_owned(), gap(1, true)),
        ]),
        ..Lists::default()
    };
    let uncovered = BTreeMap::from([
        (X.to_owned(), 2),
        (Y.to_owned(), 3),
        ("crates/a/src/z.rs".to_owned(), 7),
        ("crates/a/src/w.rs".to_owned(), 0),
        ("crates/a/src/v.rs".to_owned(), 0),
        ("crates/a/src/new.rs".to_owned(), 9),
    ]);
    let text = super::lowered_gaps(&uncovered, &lists);
    let rows: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(
        rows,
        [
            "crates/a/src/v.rs\t1\tvaries: its timing",
            "crates/a/src/x.rs\t2",
            "crates/a/src/y.rs\t3",
            "crates/a/src/z.rs\t2"
        ]
    );
}

/// The repository of [`repository`] in `directory`, its file rated
/// critical, every line of it reached and a region of its third line, the
/// change's own, run by no test: the repository, its base, the lcov export
/// and the region export.
fn critical_repository(
    directory: &Path,
) -> (std::path::PathBuf, String, String, std::path::PathBuf) {
    let (made, base, _) = repository(directory);
    let root = crate::repository::root(&made).expect("its root");
    let readme = made.join(atomos_conformance::specification::Levels::PATH);
    std::fs::create_dir_all(readme.parent().expect("a parent")).expect("made");
    std::fs::write(
        &readme,
        "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/a/src/x.rs | critical | Q-1 | x |\n",
    )
    .expect("written");
    // Every line of x.rs reached, the third, the change's own, among them;
    // the third's second region run by no test.
    let lcov = directory.join("host.info");
    std::fs::write(
        &lcov,
        format!(
            "SF:{}\nDA:1,1\nDA:2,1\nDA:3,1\nend_of_record\nSF:{}\nDA:1,1\nend_of_record\n",
            root.join(X).display(),
            root.join("crates/a/src/core.rs").display()
        ),
    )
    .expect("written");
    let export = directory.join("regions.json");
    std::fs::write(
        &export,
        format!(
            "{{\"data\": [{{\"functions\": [{{\"name\": \"c\", \"filenames\": [\"{}\"], \
             \"regions\": [[3,1,3,10,1,0,0,0],[3,4,3,8,0,0,0,0]]}}]}}], \
             \"type\": \"llvm.coverage.json.export\", \"version\": \"3.1.0\"}}",
            root.join(X).display()
        ),
    )
    .expect("written");
    (made, base, lcov.display().to_string(), export)
}

/// Verifies: REQ-CI-425. Technique: scenario over a repository -- its
/// file rated critical, a region on a line that runs that no test runs,
/// judged by the driver with the run's region export handed as a landing,
/// as the whole tree with no list, its header alone and the list written
/// (and one that cannot be), and with no export, an unreadable and a
/// missing one. Oracle: section 7a rule 11 and decision 0358: a landing
/// fails its own region and reads no list, the whole tree a critical file
/// on no row, and the written list then holds; no export, no region
/// judged.
#[test]
fn the_driver_judges_the_regions_of_critical_code_where_an_export_is_handed() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, base, exports, export) = critical_repository(directory.path());
    let handing = |scope: &'static str, gaps: Option<&'static str>| {
        let asked = asked(scope, gaps, &base);
        let export = export.display().to_string();
        move |name: &str| {
            if name == super::regions::EXPORT {
                Some(export.clone())
            } else {
                asked(name)
            }
        }
    };
    let region_failures = |said: &[Said]| -> Vec<String> {
        failures(said)
            .into_iter()
            .filter(|text| text.contains("region"))
            .map(ToOwned::to_owned)
            .collect()
    };
    // A landing: its own region fails, and the regions' list, which grants
    // a change nothing, is not read -- the tree holds none yet.
    let list = made.join("ci/coverage-regions.tsv");
    let landing =
        super::judged_here(&exports, "host", &made, &handing("change", None)).expect("judged");
    assert_eq!(
        failures(&landing)
            .into_iter()
            .filter(|text| text.contains("region"))
            .collect::<Vec<_>>(),
        [format!(
            "{X} is critical, and regions the change adds or alters no test runs, on lines that \
             run: 3:4-3:8: run each -- an operand, an arm, a `?`'s error (\u{a7}7a rule 11) -- a \
             row of ci/coverage-regions.tsv is no grant"
        )]
    );
    // The whole tree with no list: its absence said, and the file on no
    // row a loss; with its header alone, the loss alone.
    let whole =
        super::judged_here(&exports, "host", &made, &handing("whole", None)).expect("judged");
    assert!(
        failures(&whole)
            .iter()
            .any(|text| text.starts_with("ci/coverage-regions.tsv could not be read")),
        "{whole:?}"
    );
    assert_eq!(region_failures(&whole).len(), 2, "{whole:?}");
    std::fs::write(
        &list,
        atomos_conformance::coverage::written_regions(&BTreeMap::new()),
    )
    .expect("written");
    let unlisted =
        super::judged_here(&exports, "host", &made, &handing("whole", None)).expect("judged");
    assert_eq!(region_failures(&unlisted).len(), 1, "{unlisted:?}");
    // A list that cannot be written ends the writing, naming it.
    std::fs::remove_file(&list).expect("removed");
    std::fs::create_dir(&list).expect("made");
    let unwritten = super::judged_here(&exports, "host", &made, &handing("whole", Some("write")));
    assert!(
        matches!(&unwritten, Err(super::Error::Gaps { path, .. }) if path.ends_with("ci/coverage-regions.tsv")),
        "{unwritten:?}"
    );
    std::fs::remove_dir(&list).expect("removed");
    let written = super::judged_here(&exports, "host", &made, &handing("whole", Some("write")))
        .expect("judged");
    assert_eq!(failures(&written), Vec::<&str>::new());
    let written_list = std::fs::read_to_string(&list).expect("written");
    assert!(
        written_list.ends_with(&format!("{X}\t1\n")),
        "{written_list}"
    );
    assert!(
        written_list.contains("# kind: exceptions\n"),
        "{written_list}"
    );
    let held =
        super::judged_here(&exports, "host", &made, &handing("whole", None)).expect("judged");
    assert_eq!(failures(&held), Vec::<&str>::new());
    // No export handed: no region judged, whatever the list says.
    let unhanded =
        super::judged_here(&exports, "host", &made, &asked("change", None, &base)).expect("judged");
    assert_eq!(region_failures(&unhanded), Vec::<String>::new());
    // An export that does not read ends the judging, naming it.
    std::fs::write(&export, "[").expect("written");
    let unread = super::judged_here(&exports, "host", &made, &handing("change", None));
    assert!(matches!(unread, Err(super::Error::Regions(_))));
    std::fs::remove_file(&export).expect("removed");
    let gone = super::judged_here(&exports, "host", &made, &handing("change", None));
    assert!(matches!(gone, Err(super::Error::Export { .. })));
}

/// Verifies: REQ-CI-425. Technique: scenario over a repository -- its
/// base rating a file critical, the change rating it major and altering
/// the line of a region no test runs -- judged by the driver as a
/// landing, against the base the scope resolves. Oracle: section 7a rule
/// 11 and the rule that a change grants itself nothing: the landing is
/// held at the higher of its base's level and its own, so the demoted
/// file's region still fails.
#[test]
fn a_landing_that_demotes_a_critical_file_is_held_to_its_regions() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, _, exports, export) = critical_repository(directory.path());
    let git = |arguments: &[&str]| git_in(&made, arguments);
    // The base: the file critical, its third line as it is.
    git(&["add", "--all"]);
    git(&["commit", "-q", "-m", "levelled"]);
    let base = git(&["rev-parse", "HEAD"]);
    // The change: the file rated major, its third line altered.
    std::fs::write(
        made.join(atomos_conformance::specification::Levels::PATH),
        "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/a/src/x.rs | major | Q-1 | x |\n",
    )
    .expect("written");
    std::fs::write(made.join(X), "fn a() {}\nfn b() {}\nfn c() { }\n").expect("written");
    git(&["add", "--all"]);
    let asked = asked("change", None, &base);
    let export = export.display().to_string();
    let handing = move |name: &str| {
        if name == super::regions::EXPORT {
            Some(export.clone())
        } else {
            asked(name)
        }
    };
    let landing = super::judged_here(&exports, "host", &made, &handing).expect("judged");
    assert!(
        failures(&landing)
            .iter()
            .any(|text| text.starts_with(&format!(
                "{X} is critical, and regions the change adds or alters no test runs, on lines \
             that run: 3:4-3:8"
            ))),
        "{landing:?}"
    );
}

/// Git asked in the repository `made`, which must agree: what it said.
fn git_in(made: &Path, arguments: &[&str]) -> String {
    let said = crate::process::Program::new("git")
        .args(arguments)
        .current_dir(made)
        .env("GIT_AUTHOR_NAME", "atomos")
        .env("GIT_AUTHOR_EMAIL", "atomos@invalid")
        .env("GIT_COMMITTER_NAME", "atomos")
        .env("GIT_COMMITTER_EMAIL", "atomos@invalid")
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("git ran");
    assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    String::from_utf8_lossy(&said.output).trim().to_owned()
}

/// Verifies: REQ-CI-425. Technique: scenario over a repository -- its
/// base rating a directory critical, the change moving a file of it into
/// a major crate, the table of levels untouched, and altering the line of
/// a region no test runs -- judged by the driver as a landing. Oracle:
/// section 7a rule 11 and the rule that a change grants itself nothing: a
/// level follows the file across a move, so the moved file's region
/// fails.
#[test]
fn a_landing_that_moves_a_critical_file_into_a_major_crate_is_held_to_its_regions() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, _, _) = repository(directory.path());
    let root = crate::repository::root(&made).expect("its root");
    let git = |arguments: &[&str]| git_in(&made, arguments);
    let write = |path: &str, text: &str| {
        let path = made.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    };
    let (old, new) = ("crates/a/src/deep/k.rs", "crates/b/src/k.rs");
    write(
        atomos_conformance::specification::Levels::PATH,
        "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/a/ | major | Q-1 | x |\n\
         | crates/a/src/deep/ | critical | Q-1 | x |\n\
         | crates/b/ | major | Q-1 | x |\n",
    );
    write(old, "fn a() {}\nfn b() {}\nfn c() {}\nfn d() {}\n");
    git(&["add", "--all"]);
    git(&["commit", "-q", "-m", "levelled"]);
    let base = git(&["rev-parse", "HEAD"]);
    // The change: the file moved into crate b, its third line altered.
    std::fs::create_dir_all(made.join("crates/b/src")).expect("made");
    git(&["mv", old, new]);
    write(new, "fn a() {}\nfn b() {}\nfn c() { }\nfn d() {}\n");
    git(&["add", "--all"]);
    let lcov = directory.path().join("moved.info");
    std::fs::write(
        &lcov,
        format!(
            "SF:{}\nDA:1,1\nDA:2,1\nDA:3,1\nDA:4,1\nend_of_record\nSF:{}\nDA:1,1\nend_of_record\n",
            root.join(new).display(),
            root.join("crates/a/src/core.rs").display()
        ),
    )
    .expect("written");
    let export = directory.path().join("moved.json");
    std::fs::write(
        &export,
        format!(
            "{{\"data\": [{{\"functions\": [{{\"name\": \"c\", \"filenames\": [\"{}\"], \
             \"regions\": [[3,1,3,10,1,0,0,0],[3,4,3,8,0,0,0,0]]}}]}}], \
             \"type\": \"llvm.coverage.json.export\", \"version\": \"3.1.0\"}}",
            root.join(new).display()
        ),
    )
    .expect("written");
    let asked = asked("change", None, &base);
    let export = export.display().to_string();
    let handing = move |name: &str| {
        if name == super::regions::EXPORT {
            Some(export.clone())
        } else {
            asked(name)
        }
    };
    let lcov = lcov.display().to_string();
    let landing = super::judged_here(&lcov, "host", &made, &handing).expect("judged");
    assert!(
        failures(&landing)
            .iter()
            .any(|text| text.starts_with(&format!(
                "{new} is critical, and regions the change adds or alters no test runs, on lines \
             that run: 3:4-3:8"
            ))),
        "{landing:?}"
    );
}

/// Verifies: REQ-CI-425. Technique: boundary of a change's base -- a
/// repository with nothing committed, no base named -- with a region
/// export handed. Oracle: decision 0358 (nothing before the change: every
/// line is the change's own, the whole tree judged) and section 7a rule
/// 11: with no base there is no base's table of levels, and the regions
/// are judged as the whole tree's.
#[test]
fn a_change_with_nothing_before_it_judges_its_regions_as_the_whole_tree() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let made = directory.path().join("unborn");
    std::fs::create_dir_all(made.join("crates/a/src")).expect("made");
    atomos_testkit::repository::made(&made, &[]);
    std::fs::write(made.join(X), "fn a() {}\n").expect("written");
    let root = crate::repository::root(&made).expect("its root");
    let lcov = directory.path().join("unborn.info");
    std::fs::write(
        &lcov,
        format!("SF:{}\nDA:1,1\nend_of_record\n", root.join(X).display()),
    )
    .expect("written");
    let export = directory.path().join("unborn.json");
    std::fs::write(
        &export,
        format!(
            "{{\"data\": [{{\"functions\": [{{\"name\": \"a\", \"filenames\": [\"{}\"], \
             \"regions\": [[1,1,1,10,1,0,0,0]]}}]}}], \
             \"type\": \"llvm.coverage.json.export\", \"version\": \"3.1.0\"}}",
            root.join(X).display()
        ),
    )
    .expect("written");
    let asked = asked("change", None, "");
    let export = export.display().to_string();
    let handing = move |name: &str| {
        if name == super::regions::EXPORT {
            Some(export.clone())
        } else {
            asked(name)
        }
    };
    let lcov = lcov.display().to_string();
    let said = super::judged_here(&lcov, "host", &made, &handing).expect("judged");
    let notes = notes(&said);
    assert!(
        notes.iter().any(|note| note
            .starts_with("0 of 0 critical files run in every region the lines cannot see")),
        "{said:?}"
    );
    assert!(
        !notes
            .iter()
            .any(|note| note.starts_with("the change's own regions")),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-425. Technique: error path -- a base whose table of
/// levels stands beneath a symbolic link, the change's own beneath a
/// directory, the change judged by its lines and by its regions.
/// Oracle: section 7a rule 11 and the repository's reading: a base's
/// table the rules cannot read grants no level, so the run fails as the
/// repository unread rather than judging the change by no table.
#[test]
fn a_base_whose_table_of_levels_cannot_be_read_fails_the_regions_run() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let made = directory.path().join("linked");
    std::fs::create_dir_all(made.join("crates/a/src")).expect("made");
    std::fs::create_dir_all(made.join("elsewhere")).expect("made");
    atomos_testkit::repository::made(&made, &[]);
    std::fs::write(made.join("elsewhere/README.md"), "# The specification\n").expect("written");
    std::fs::create_dir_all(made.join("docs")).expect("made");
    std::os::unix::fs::symlink("../elsewhere", made.join("docs/specification")).expect("linked");
    std::fs::write(made.join(X), "fn a() {}\n").expect("written");
    git_in(&made, &["add", "--all"]);
    git_in(&made, &["commit", "-q", "-m", "linked"]);
    let base = git_in(&made, &["rev-parse", "HEAD"]);
    // The change: the link made a directory of its own, as the working
    // tree is read.
    git_in(&made, &["rm", "-q", "docs/specification"]);
    std::fs::create_dir_all(made.join("docs/specification")).expect("made");
    std::fs::write(
        made.join("docs/specification/README.md"),
        "# The specification\n",
    )
    .expect("written");
    git_in(&made, &["add", "--all"]);
    let root = crate::repository::root(&made).expect("its root");
    let lcov = directory.path().join("linked.info");
    std::fs::write(
        &lcov,
        format!("SF:{}\nDA:1,1\nend_of_record\n", root.join(X).display()),
    )
    .expect("written");
    let export = directory.path().join("linked.json");
    std::fs::write(
        &export,
        format!(
            "{{\"data\": [{{\"functions\": [{{\"name\": \"a\", \"filenames\": [\"{}\"], \
             \"regions\": [[1,1,1,10,1,0,0,0]]}}]}}], \
             \"type\": \"llvm.coverage.json.export\", \"version\": \"3.1.0\"}}",
            root.join(X).display()
        ),
    )
    .expect("written");
    let lines_only = asked("change", None, &base);
    let lcov = lcov.display().to_string();
    // The lines alone read no table: the run judges.
    assert!(super::judged_here(&lcov, "host", &made, &lines_only).is_ok());
    let export = export.display().to_string();
    let handing = move |name: &str| {
        if name == super::regions::EXPORT {
            Some(export.clone())
        } else {
            lines_only(name)
        }
    };
    let said = super::judged_here(&lcov, "host", &made, &handing);
    assert!(
        matches!(
            said,
            Err(super::Error::Repository(crate::repository::Error::Linked(ref links)))
                if links == &["docs/specification".to_owned()]
        ),
        "{said:?}"
    );
}
