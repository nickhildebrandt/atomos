// SPDX-License-Identifier: Apache-2.0

//! The tests of the flakes driver: apart from it so that each file stays
//! within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_conformance::lists::debt::Debt;
use atomos_conformance::lists::identity::TestIdentity;
use atomos_conformance::obsolete::inventory::{Edited, Inventory};
use atomos_conformance::quarantine::{Captured, Entry, signature};
use atomos_conformance::{Day, Tree};
use atomos_syscall_process::control_group::Hierarchy;

use super::bound::{Bound, Listed};
use super::groups;
use super::rounds::{self, Failure, Pressure, Unit};
use super::{
    CHANGE_BUDGET, CHANGE_ROUNDS, Error, KEPT, RELEASE_BUDGET, Scope, Setting, Weekly, asked,
    below_floor, concluded, git, held, honoured, judged, kept_added, kept_count, listed, measured,
    narrowed, programs, pruned, repeated, repeating, said, scope, scoped, selection, stale,
    starving, units, whole_runs, workspace,
};
use crate::deadline::FLAKES_ROUNDS;
use crate::model::Tier;
use crate::run::Outcome;
use crate::touched::Package;

/// A unit of crate `krate`, target `target`.
fn unit(krate: &str, target: &str) -> Unit {
    Unit {
        program: PathBuf::from(format!("/t/{krate}-{target}")),
        directory: PathBuf::from(format!("/w/crates/{krate}")),
        krate: krate.to_owned(),
        target: target.to_owned(),
        tests: None,
    }
}

/// Verifies: REQ-CI-655. Technique: equivalence partitioning over
/// cargo's messages. Oracle: cargo's documented JSON messages -- a
/// test profile's artifact with an executable is a program, named by
/// its crate's directory and `<kind>/<name>`; anything else, a line
/// that is no JSON among them, is passed over; each program once.
#[test]
fn the_programs_cargo_built_are_read_from_its_messages() {
    let artifact = |kind: &str, name: &str, test: bool, executable: &str| {
        format!(
            "{{\"reason\":\"compiler-artifact\",\"manifest_path\":\"/w/crates/atomos-a/Cargo.toml\",\
             \"target\":{{\"kind\":[\"{kind}\"],\"name\":\"{name}\"}},\"profile\":{{\"test\":{test}}},\
             \"executable\":{executable}}}\n"
        )
    };
    let messages = [
        artifact("lib", "atomos_a", true, "\"/t/atomos_a-1\""),
        artifact("test", "window", true, "\"/t/window-2\""),
        artifact("test", "window", true, "\"/t/window-2\""),
        artifact("lib", "atomos_a", false, "\"/t/libatomos_a.rlib\""),
        artifact("bin", "tool", true, "null"),
        "{\"reason\":\"build-finished\",\"success\":true}\n".to_owned(),
        "not JSON\n".to_owned(),
    ]
    .concat();
    assert_eq!(
        units(&messages),
        [
            Unit {
                program: PathBuf::from("/t/atomos_a-1"),
                directory: PathBuf::from("/w/crates/atomos-a"),
                krate: "atomos-a".to_owned(),
                target: "lib/atomos_a".to_owned(),
                tests: None,
            },
            Unit {
                program: PathBuf::from("/t/window-2"),
                directory: PathBuf::from("/w/crates/atomos-a"),
                krate: "atomos-a".to_owned(),
                target: "test/window".to_owned(),
                tests: None,
            },
        ]
    );
}

/// The scope of a change's tests: each program by its crate and its
/// target, with what of it the change adds or edits.
fn tests_of(programs: &[(&str, &str, Option<&[&str]>)]) -> Scope {
    Scope::Tests(edits_of(programs))
}

/// What a change edits of `programs`, each its crate, its target and
/// the tests it names, or none where it runs whole.
fn edits_of(programs: &[(&str, &str, Option<&[&str]>)]) -> BTreeMap<(String, String), Edited> {
    programs
        .iter()
        .map(|(krate, target, names)| {
            let what = names.map_or(Edited::Whole, |names| {
                Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect())
            });
            (((*krate).to_owned(), (*target).to_owned()), what)
        })
        .collect()
}

/// Verifies: REQ-CI-655, REQ-CI-6110. Technique: partition over the
/// scopes. Oracle: the affected stage's selection -- the workspace
/// less the crates out of scope, for a change's those that hold none
/// of its tests, `--lib` only where a crate of the scope has a library.
#[test]
fn the_scope_is_selected_as_the_affected_stage_selects_it() {
    for place in ["", "foundation/", "desktop/apps/clocks/"] {
        selected_in(place);
    }
}

/// [`the_scope_is_selected_as_the_affected_stage_selects_it`] with the
/// crates in `place`, a path under `crates/` ending with its `/`, or flat:
/// a crate's library found where the workspace lays the crate.
fn selected_in(place: &str) {
    let root = tempfile::tempdir().expect("a directory");
    let library = format!("crates/{place}atomos-a/src/lib.rs");
    std::fs::create_dir_all(root.path().join(&library).parent().expect("a parent")).expect("made");
    std::fs::write(root.path().join(&library), "").expect("written");
    let all = ["atomos-a", "atomos-cli", "atomos-z"].map(|name| Package {
        name: name.to_owned(),
        directory: format!("crates/{place}{name}"),
    });
    assert_eq!(
        selection(root.path(), &Scope::Every, &all),
        ["--workspace", "--lib", "--bins", "--tests"]
    );
    assert_eq!(
        selection(
            root.path(),
            &tests_of(&[
                ("atomos-a", "lib/atomos_a", Some(&["tests::new"])),
                ("atomos-a", "test/window", None)
            ]),
            &all
        ),
        [
            "--workspace",
            "--exclude",
            "atomos-cli",
            "--exclude",
            "atomos-z",
            "--lib",
            "--bins",
            "--tests"
        ]
    );
    assert_eq!(
        selection(
            root.path(),
            &Scope::Crates(vec!["atomos-a".to_owned()]),
            &all
        ),
        selection(
            root.path(),
            &tests_of(&[("atomos-a", "test/window", None)]),
            &all
        )
    );
    assert_eq!(
        selection(
            root.path(),
            &tests_of(&[("atomos-cli", "bin/atomos", Some(&["tests::new"]))]),
            &all
        ),
        [
            "--workspace",
            "--exclude",
            "atomos-a",
            "--exclude",
            "atomos-z",
            "--bins",
            "--tests"
        ]
    );
}

/// Verifies: REQ-CI-655. Technique: partition over where a crate lies:
/// flat, in a domain and in a component. Oracle: the crates are the
/// workspace's members as its manifests lay them, by their packages'
/// names in order, each with its directory; a directory of `crates/` the
/// workspace does not name is none, and manifests that cannot be read
/// are said.
#[test]
fn the_workspace_s_crates_are_its_members_wherever_they_lie() {
    let root = tempfile::tempdir().expect("a directory");
    assert!(matches!(
        workspace(root.path()),
        Err(super::Error::Members(_))
    ));
    let write = |path: &str, text: &str| {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    };
    let members = [
        ("atomos-c", "crates/desktop/apps/clocks/atomos-c"),
        ("atomos-b", "crates/foundation/atomos-b"),
        ("atomos-a", "crates/atomos-a"),
    ];
    let named: Vec<String> = members
        .iter()
        .map(|(_, directory)| format!("\"{directory}\""))
        .collect();
    write(
        "Cargo.toml",
        &format!("[workspace]\nmembers = [{}]\n", named.join(", ")),
    );
    for (name, directory) in members {
        write(
            &format!("{directory}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\n"),
        );
    }
    write("crates/notes/Cargo.toml", "[package]\nname = \"notes\"\n");
    assert_eq!(
        workspace(root.path()).ok().map(|crates| {
            crates
                .into_iter()
                .map(|package| (package.name, package.directory))
                .collect::<Vec<_>>()
        }),
        Some(
            [
                ("atomos-a", "crates/atomos-a"),
                ("atomos-b", "crates/foundation/atomos-b"),
                ("atomos-c", "crates/desktop/apps/clocks/atomos-c"),
            ]
            .map(|(name, directory)| (name.to_owned(), directory.to_owned()))
            .to_vec()
        )
    );
}

/// Verifies: REQ-CI-659. Technique: partition over the list's rows.
/// Oracle: specification -- a whole program its crate does not build,
/// and a test its program does not list, are found; a crate out of
/// the scope is not asked; a listing that fails is said.
#[test]
fn a_row_the_programs_do_not_bear_out_is_found() {
    let units = [
        unit("atomos-a", "lib/atomos_a"),
        unit("atomos-a", "test/whole"),
        unit("atomos-b", "test/grant"),
    ];
    let mut bound = Listed::new();
    bound.insert(
        ("atomos-a".to_owned(), "test/whole".to_owned()),
        Bound::Whole,
    );
    bound.insert(
        ("atomos-a".to_owned(), "test/gone".to_owned()),
        Bound::Whole,
    );
    bound.insert(
        ("atomos-a".to_owned(), "lib/atomos_a".to_owned()),
        Bound::Tests(vec!["kept".to_owned(), "gone".to_owned()]),
    );
    bound.insert(
        ("atomos-a".to_owned(), "test/unbuilt".to_owned()),
        Bound::Tests(vec!["one".to_owned()]),
    );
    bound.insert(
        ("atomos-b".to_owned(), "test/grant".to_owned()),
        Bound::Tests(vec!["x".to_owned()]),
    );
    bound.insert(
        ("atomos-c".to_owned(), "test/away".to_owned()),
        Bound::Whole,
    );
    let mut listing = |unit: &Unit| {
        if unit.krate == "atomos-b" {
            Err("it ended with status 101".to_owned())
        } else {
            Ok(BTreeSet::from(["kept".to_owned()]))
        }
    };
    assert_eq!(
        stale(&units, &bound, &mut listing),
        [
            "ci/machine-bound.tsv names atomos-a lib/atomos_a gone, which the program does not list: take it off",
            "ci/machine-bound.tsv names atomos-a test/gone, which the crate does not build: take it off",
            "atomos-b test/grant could not list its tests: it ended with status 101",
        ]
    );
}

/// Verifies: REQ-CI-566. Technique: boundary over the runs kept.
/// Oracle: specification -- room is left for one more of the last
/// five, the oldest go first, and nothing but a run's logs.
#[test]
fn the_logs_of_the_last_five_runs_are_kept() {
    let logs = tempfile::tempdir().expect("a directory");
    let names = [
        "20261220T000000Z",
        "20261221T000000Z",
        "20261222T000000Z",
        "20261223T000000Z",
        "20261224T000000Z",
        "20261225T000000Z",
        "notes",
    ];
    for name in names {
        std::fs::create_dir(logs.path().join(name)).expect("made");
    }
    pruned(logs.path());
    let mut left: Vec<String> = std::fs::read_dir(logs.path())
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    left.sort();
    assert_eq!(left.len(), KEPT);
    assert_eq!(
        left,
        [
            "20261222T000000Z",
            "20261223T000000Z",
            "20261224T000000Z",
            "20261225T000000Z",
            "notes"
        ]
    );
    pruned(Path::new("/nonexistent/atomos-flakes"));
}

/// Verifies: REQ-CI-617. Technique: decision table over a row without
/// and a row with a network of the program's own. Oracle:
/// specification -- every program the rounds start is handed what
/// ci/obsolete.tsv leaves out, as the driver hands it, after its own
/// words: its thread count, and the tests only the machine's network
/// serves skipped where the row gives it a network of its own.
#[test]
fn every_program_of_the_rounds_is_handed_what_ci_obsolete_leaves_out() {
    let handed = |name: &str| {
        (name == crate::obsolete::VARIABLE).then(|| "--skip\nplanted::old\n".to_owned())
    };
    let left_out = asked(Tier::Feature, &handed).expect("asked").left_out;
    assert_eq!(left_out, ["--skip", "planted::old"]);
    let units = window();
    let mut bound = Listed::new();
    bound.insert(
        ("atomos-a".to_owned(), "test/window".to_owned()),
        Bound::Tests(vec!["bound".to_owned()]),
    );
    let setting = Setting {
        left_out,
        ..judging_setting(&units, Path::new("/out"), bound)
    };
    let words = |row: usize| rounds::words(&setting, &units[0], &super::conditions::ROWS[row]);
    assert_eq!(
        words(1),
        (
            ["--test-threads=1", "--skip", "planted::old"]
                .map(str::to_owned)
                .to_vec(),
            false,
            false
        )
    );
    let (given, own_network, without_bound) = words(5);
    assert!(own_network && without_bound);
    assert!(
        given.ends_with(&["--skip", "bound", "--skip", "planted::old"].map(str::to_owned)),
        "{given:?}"
    );
}

/// Verifies: REQ-CI-655. Technique: decision table over the tier and
/// the variables. Oracle: specification -- the release tier's 42
/// rounds within five hours, any other's twelve within twenty minutes,
/// what a variable asks in their place, and a variable that asks
/// nothing a count refused.
#[test]
fn a_run_s_rounds_and_budget_are_its_tier_s_unless_asked() {
    let none = |_: &str| None;
    let release = asked(Tier::Release, &none).expect("asked");
    assert_eq!(
        (release.rows.len(), release.rounds, release.budget),
        (12, FLAKES_ROUNDS, RELEASE_BUDGET)
    );
    assert_eq!((release.seed, release.programs), (None, None));
    assert!(!release.rows_named);
    let two = |name: &str| (name == "ATOMOS_FLAKES_ROWS").then(|| "7,2".to_owned());
    let named = asked(Tier::Release, &two).expect("asked");
    assert_eq!((named.rows, named.rows_named), (vec![7, 2], true));
    let change = asked(Tier::Feature, &none).expect("asked");
    assert_eq!(
        (change.rounds, change.budget),
        (CHANGE_ROUNDS, CHANGE_BUDGET)
    );
    let three = |name: &str| (name == "ATOMOS_FLAKES_ROUNDS").then(|| " 3 ".to_owned());
    assert_eq!(asked(Tier::Commit, &three).expect("asked").rounds, 3);
    let none_at_all = |name: &str| (name == "ATOMOS_FLAKES_ROUNDS").then(|| "0".to_owned());
    assert_eq!(
        asked(Tier::Feature, &none_at_all).map_err(|error| atomos_error::said(&error)),
        Err("ATOMOS_FLAKES_ROUNDS is \"0\", no count of rounds".to_owned())
    );
    let thirteenth = |name: &str| (name == "ATOMOS_FLAKES_ROWS").then(|| "13".to_owned());
    assert!(matches!(
        asked(Tier::Feature, &thirteenth),
        Err(Error::Row(_))
    ));
}

/// Verifies: REQ-CI-657, REQ-CI-655. Technique: decision table over
/// the variables a run gives. Oracle: specification -- the seed a run
/// said is drawn from again, a blank one is none, and the programs
/// named are each a crate and a target, a word that is none refused.
#[test]
fn a_failure_s_run_is_asked_again_by_its_seed_and_programs() {
    let given = |seed: &'static str, programs: &'static str| {
        move |name: &str| match name {
            "ATOMOS_FLAKES_SEED" => Some(seed.to_owned()),
            "ATOMOS_FLAKES_PROGRAMS" => Some(programs.to_owned()),
            _ => None,
        }
    };
    let again = asked(
        Tier::Release,
        &given(" c7294a49/20261224T150846Z\n", "atomos-camera test/window"),
    )
    .expect("asked");
    assert_eq!(again.seed.as_deref(), Some("c7294a49/20261224T150846Z"));
    assert_eq!(
        again.programs,
        Some(vec![("atomos-camera".to_owned(), "test/window".to_owned())])
    );
    let blank = asked(Tier::Release, &given(" ", "")).expect("asked");
    assert_eq!((blank.seed, blank.programs), (None, None));
    assert_eq!(
        programs(Some("atomos-a lib/atomos_a, atomos-b  test/x ")).ok(),
        Some(Some(vec![
            ("atomos-a".to_owned(), "lib/atomos_a".to_owned()),
            ("atomos-b".to_owned(), "test/x".to_owned())
        ]))
    );
    for wrong in [
        "atomos-a",
        "atomos-a window",
        "atomos-a test/x extra",
        "atomos-a lib/a,",
    ] {
        assert!(
            matches!(programs(Some(wrong)), Err(Error::Programs { .. })),
            "{wrong}"
        );
    }
    let units = vec![unit("atomos-a", "lib/atomos_a"), unit("atomos-b", "test/x")];
    let named = [("atomos-b".to_owned(), "test/x".to_owned())];
    assert_eq!(
        narrowed(units.clone(), Some(&named)).ok(),
        Some(vec![unit("atomos-b", "test/x")])
    );
    assert_eq!(narrowed(units.clone(), None).ok(), Some(units.clone()));
    let missing = [("atomos-c".to_owned(), "test/y".to_owned())];
    assert_eq!(
        narrowed(units, Some(&missing)).map_err(|error| atomos_error::said(&error)),
        Err(
            "ATOMOS_FLAKES_PROGRAMS names atomos-c test/y, which the scope does not build"
                .to_owned()
        )
    );
}

/// The site and message of the cases' failure.
const SITE: &str = "crates/atomos-a/tests/window.rs:10:5";

/// A row of the quarantine holding `test` of atomos-a's `window` for
/// `cause`, entered on the 23rd until the 30th.
fn entry(test: &str, cause: &str) -> Entry {
    Entry {
        line: 3,
        test: TestIdentity::of(&format!("atomos-a/test/window/{test}")).expect("an identity"),
        signature: cause.to_owned(),
        failed: 3,
        runs: 42,
        condition: "the flakes stage's row 2".to_owned(),
        captured: Captured {
            commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            failed: "a.log".to_owned(),
            passed: "b.log".to_owned(),
        },
        owner: "00-windowflakes".to_owned(),
        entered: Day::written("2026-12-23").expect("a day"),
        debt: Debt {
            until: Day::written("2026-12-30").expect("a day"),
            row: "M0.180".to_owned(),
            granted: None,
        },
    }
}

/// A failure of program 0 in `round`: of `test`, of `cause`, or the
/// program's own where none is named.
fn failure(test: Option<&str>, round: u32, cause: Option<&str>) -> Failure {
    Failure {
        unit: 0,
        test: test.map(str::to_owned),
        why: test.is_none().then(|| "ended by signal 9".to_owned()),
        cause: cause.map(str::to_owned),
        round,
        row: 1,
        pressure: Pressure::default(),
        log: PathBuf::from("/out/round-01/a.log"),
        drawn: None,
    }
}

/// The one program of the cases, its file as cargo builds it, and the
/// setting of rounds that ran it, `bound` its machine-bound rows.
fn judging_setting<'a>(units: &'a [Unit], out: &Path, bound: Listed) -> Setting<'a> {
    Setting {
        units,
        rounds: 7,
        rows: (1..=11).collect(),
        jobs: 1,
        unmeasured: Duration::from_hours(1),
        floor: Duration::from_hours(1),
        budget: CHANGE_BUDGET,
        seed: "judged".to_owned(),
        out: out.to_path_buf(),
        bound,
        enter: PathBuf::from("/bin/false"),
        starving: None,
        processors: 1,
        kept: Vec::new(),
        left_out: Vec::new(),
        placed: Vec::new(),
        told: crate::admission::Told::new(),
        temporaries: BTreeMap::new(),
    }
}

/// The program of the cases: atomos-a's `window`, as cargo builds it.
fn window() -> [Unit; 1] {
    [Unit {
        program: PathBuf::from("/t/window-0123abcd"),
        ..unit("atomos-a", "test/window")
    }]
}

/// Verifies: REQ-CI-781. Technique: partition -- a row whose proof ran
/// on a commit of the base's history, and one whose proof ran beside
/// it. Oracle: specification -- decision 0358: a run honours only the
/// rows admitted, and says each it passes over.
#[test]
fn the_rows_a_run_honours_are_the_admitted_and_each_other_is_said() {
    let proven = tempfile::tempdir().expect("a directory of the test's own");
    crate::verdict::program::tests::held_with_proof(proven.path(), true);
    let mut said = Vec::new();
    let entries = honoured(proven.path(), Some("HEAD~1"), &mut |line| {
        said.push(line.to_owned());
    });
    assert_eq!(entries.len(), 1, "{said:?}");
    assert_eq!(entries[0].test.test, "closes");
    assert_eq!(said, Vec::<String>::new());
    let beside = tempfile::tempdir().expect("a directory of the test's own");
    crate::verdict::program::tests::held_with_proof(beside.path(), false);
    let entries = honoured(beside.path(), Some("HEAD~1"), &mut |line| {
        said.push(line.to_owned());
    });
    assert_eq!(entries, Vec::<Entry>::new());
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("flakes: ")
            && said[0].contains("which is no commit of the base's history"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-456, REQ-CI-655, REQ-CI-6230. Technique: decision
/// table over the runs failed, the cause, the row's day, a test the
/// network's row left out and the program's own failure. Oracle:
/// specification -- a test the quarantine holds that failed in some of its
/// program's runs, of its row's cause alone, its line aside, is held and
/// named with its row, past its last day too, then said to hold the
/// landings that change its crate (decision 0424 point 5: no run judges
/// the day); one that failed in every run it ran in -- the runs that left
/// it out not counted -- of another cause, a test no row names and a
/// program's own failure stay failures.
#[test]
fn a_quarantined_test_failing_in_some_runs_is_held_and_no_other() {
    let units = window();
    let mut bound = Listed::new();
    bound.insert(
        ("atomos-a".to_owned(), "test/window".to_owned()),
        Bound::Tests(vec!["bound".to_owned()]),
    );
    let setting = judging_setting(&units, Path::new("/out"), bound);
    let cause = signature(SITE, "boom");
    let moved = signature("crates/atomos-a/tests/window.rs:12:5", "boom");
    let other = signature(SITE, "another");
    let rows = [
        entry("flaky", &cause),
        entry("broken", &cause),
        entry("caused", &cause),
        entry("bound", &cause),
    ];
    let failures = vec![
        failure(Some("flaky"), 2, Some(&cause)),
        failure(Some("flaky"), 9, Some(&moved)),
        failure(Some("broken"), 1, Some(&cause)),
        failure(Some("broken"), 2, Some(&cause)),
        failure(Some("broken"), 3, Some(&cause)),
        failure(Some("bound"), 1, Some(&cause)),
        failure(Some("bound"), 3, Some(&cause)),
        failure(Some("caused"), 3, Some(&other)),
        failure(Some("unlisted"), 4, Some(&cause)),
        failure(None, 5, None),
    ];
    let today = Day::written("2026-12-24").expect("a day");
    // Two runs: the flaky one failed in each.
    let twice = rounds::Ran {
        failures: failures.clone(),
        runs: vec![2],
        without_bound: vec![0],
        ..rounds::Ran::default()
    };
    let (lines, others) = held(&setting, &twice, &rows, today);
    assert_eq!(lines, Vec::<String>::new());
    assert_eq!(others, failures);
    // Three runs, the bound test left out of one: it failed in each
    // of the two it ran in.
    let thrice = rounds::Ran {
        runs: vec![3],
        without_bound: vec![1],
        ..twice
    };
    let (lines, others) = held(&setting, &thrice, &rows, today);
    assert_eq!(
        lines,
        [
            "flakes: atomos-a test/window flaky: failed in 2 of its 3 runs; in quarantine until 2026-12-30, mended by M0.180 (00-windowflakes)"
        ]
    );
    assert_eq!(others, failures[2..]);
    let past = Day::written("2026-12-31").expect("a day");
    let (lines, others) = held(&setting, &thrice, &rows, past);
    assert_eq!(
        lines,
        [
            "flakes: atomos-a test/window flaky: failed in 2 of its 3 runs; in quarantine, past \
             its last day 2026-12-30: it holds the landings that change atomos-a, mended by \
             M0.180 (00-windowflakes)"
        ]
    );
    assert_eq!(others, failures[2..]);
    // A program that ran in no round holds nothing.
    let never = rounds::Ran {
        runs: Vec::new(),
        without_bound: Vec::new(),
        ..thrice
    };
    assert_eq!(held(&setting, &never, &rows, today).1, failures);
}

/// Verifies: REQ-CI-456, REQ-CI-677, REQ-CI-655. Technique: decision
/// table over what the rounds came to. Oracle: specification -- a
/// failure no row holds fails the job, a held one alone quarantines it
/// (the run's exit 2), a budget that ended the rounds passes it and
/// says the rounds and runs it made -- quarantined beside a held one,
/// a failure in a round before still a failure -- and rounds run whole
/// with nothing failed pass it; the numbers are said every time.
#[test]
fn the_job_is_judged_by_what_its_rounds_came_to() {
    let units = window();
    let setting = judging_setting(&units, Path::new("/out"), Listed::new());
    let cause = signature(SITE, "boom");
    let rows = [entry("flaky", &cause)];
    let today = Day::written("2026-12-24").expect("a day");
    let young = Weekly {
        runs: vec![7],
        judged_from: Some(today.plus(3)),
    };
    let run = Path::new("target/ci/r1");
    let judge = |ran: &rounds::Ran| {
        let mut lines = Vec::new();
        let outcome = judged(ran, &setting, (&rows, today), (&young, run), &mut |line| {
            lines.push(line.to_owned());
        });
        (outcome, lines)
    };
    let whole = rounds::Ran {
        whole: 7,
        runs: vec![7],
        without_bound: vec![0],
        ..rounds::Ran::default()
    };
    let (outcome, lines) = judge(&whole);
    assert_eq!(outcome, Outcome::Passed);
    assert_eq!(
        lines,
        [
            "flakes: 7 of 7 round(s) of 1 programs within 20 min: each program ran 7 to 7 times, which rules out a failure rate above 43 % for a program that never failed (the rule of three, 95 %)",
            "flakes: over the last 7 days each program ran at least 7 times, which rules out a failure rate above 43 % for a program that never failed (the rule of three, 95 %); the floor of 7 runs is judged from 2026-12-27, once the kept count spans the 7 days",
        ]
    );
    let flaky = rounds::Ran {
        failures: vec![failure(Some("flaky"), 2, Some(&cause))],
        ..whole.clone()
    };
    let (outcome, lines) = judge(&flaky);
    let quarantined = "flakes: atomos-a test/window flaky: failed in 1 of its 7 runs; in quarantine until 2026-12-30, mended by M0.180 (00-windowflakes)";
    assert_eq!(
        outcome,
        Outcome::Quarantined {
            tests: vec![quarantined.to_owned()],
            skips: Vec::new(),
        }
    );
    assert_eq!(lines[0], format!("  QUARANTINED  {quarantined}"));
    let failed = rounds::Ran {
        failures: vec![
            failure(Some("flaky"), 2, Some(&cause)),
            // Starved under row 7: its windows' seed said with it.
            Failure {
                row: 7,
                drawn: Some("judged/7.1".to_owned()),
                ..failure(Some("other"), 3, Some(&cause))
            },
        ],
        ..whole.clone()
    };
    let (outcome, lines) = judge(&failed);
    assert_eq!(
        outcome,
        Outcome::Failed("flakes: 1 test(s) or program(s) failed in some rounds".to_owned())
    );
    assert!(
        lines[1].starts_with("  FAIL  flakes: atomos-a test/window other\tin 1 of 7 rounds: 3 ("),
        "{lines:#?}"
    );
    assert!(
        lines[1].contains(&format!("\tits cause: {cause}\tits log: ")),
        "{lines:#?}"
    );
    assert!(
        lines[1].contains("; its windows drawn from \"judged/7.1\")"),
        "{lines:#?}"
    );
    // Ended by the budget in the fourth round, its program started:
    // four rounds ran, and the job passes but for the held test.
    let cut = rounds::Ran {
        whole: 3,
        cut: Some((4, 1)),
        runs: vec![4],
        ..flaky.clone()
    };
    let (outcome, lines) = judge(&cut);
    assert_eq!(
        outcome,
        Outcome::Quarantined {
            tests: vec![quarantined.replace("of its 7", "of its 4")],
            skips: Vec::new(),
        }
    );
    assert!(
        lines[1].starts_with(
            "flakes: 4 of 7 round(s) of 1 programs within 20 min, the budget spent after 1 of round 4's programs: each program ran 4 to 4 times, which rules out a failure rate above 75 %"
        ),
        "{lines:#?}"
    );
    let (outcome, _) = judge(&rounds::Ran {
        failures: Vec::new(),
        ..cut.clone()
    });
    assert_eq!(outcome, Outcome::Passed);
}

/// Verifies: REQ-CI-677, REQ-CI-6110. Technique: partition of the
/// programs by whether a change's tests are handed them by name --
/// all named, named beside whole. Oracle: specification -- only a
/// program's whole runs are counted: the run's line names how often
/// the change's tests ran and rules out no failure rate for their
/// programs, a whole program's runs are said with the rate they rule
/// out, and the kept count is given the whole programs' runs alone.
#[test]
fn only_a_program_s_whole_runs_count() {
    let named = Unit {
        tests: Some(vec!["tests::one".to_owned(), "tests::two".to_owned()]),
        ..window()[0].clone()
    };
    let whole = unit("atomos-b", "test/whole");
    let today = Day::written("2026-12-24").expect("a day");
    let weekly = Weekly {
        runs: vec![0, 7],
        judged_from: None,
    };
    let ran = rounds::Ran {
        whole: 7,
        runs: vec![7, 6],
        ..rounds::Ran::default()
    };
    let only_named = [named.clone()];
    let lines = measured(
        &judging_setting(&only_named, Path::new("/out"), Listed::new()),
        &ran,
        &weekly,
        today,
    );
    assert_eq!(
        lines[0],
        "7 of 7 round(s) of 1 programs within 20 min: the 2 test(s) the change adds or edits, of 1 program(s), each ran 7 to 7 times, alone: no run of their programs, which rules out no failure rate for one"
    );
    let both = [named, whole];
    let lines = measured(
        &judging_setting(&both, Path::new("/out"), Listed::new()),
        &ran,
        &weekly,
        today,
    );
    assert_eq!(
        lines[0],
        "7 of 7 round(s) of 2 programs within 20 min: each of the 1 program(s) run whole ran 6 to 6 times, which rules out a failure rate above 50 % for a program that never failed (the rule of three, 95 %); the 2 test(s) the change adds or edits, of 1 program(s), each ran 7 to 7 times, alone: no run of their programs, which rules out no failure rate for one"
    );
    assert_eq!(
        whole_runs(&both, &[vec![3, 4], vec![2, 4]]),
        [vec![0, 0], vec![2, 4]]
    );
}

/// Verifies: REQ-CI-677, REQ-CI-655. Technique: boundary over a budget
/// spent before a round began. Oracle: specification -- the rounds
/// that ran are counted and a failure in them still fails the job; a
/// run that started no program passes, saying its programs start the
/// next run.
#[test]
fn a_budget_spent_before_a_round_says_what_ran_and_what_waits() {
    let units = window();
    let setting = judging_setting(&units, Path::new("/out"), Listed::new());
    let cause = signature(SITE, "boom");
    let today = Day::written("2026-12-24").expect("a day");
    let young = Weekly {
        runs: vec![3],
        judged_from: Some(today.plus(3)),
    };
    let run = Path::new("target/ci/r1");
    let judge = |ran: &rounds::Ran| {
        let mut lines = Vec::new();
        let outcome = judged(ran, &setting, (&[], today), (&young, run), &mut |line| {
            lines.push(line.to_owned());
        });
        (outcome, lines)
    };
    // Spent before the fourth round began: three ran, the program's
    // failure in the third said as of three; a program never run is
    // said to start the next run.
    let unbegun = rounds::Ran {
        whole: 3,
        cut: Some((4, 0)),
        runs: vec![3],
        failures: vec![failure(Some("other"), 3, Some(&cause))],
        ..rounds::Ran::default()
    };
    let (outcome, lines) = judge(&unbegun);
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
    assert!(lines[0].contains("\tin 1 of 3 rounds: "), "{lines:#?}");
    assert_eq!(
        lines[2],
        "  -> cargo xtask test --record target/ci/r1 --only other --program test/window --condition 1"
    );
    assert!(
        lines[3].contains(
            ", the budget spent before round 4 began: each program ran 3 to 3 times, which rules out no failure rate"
        ),
        "{lines:#?}"
    );
    // The budget ended them: the rows that had no round are named, the
    // figure a change's rows over its budget are said by, never a raised
    // bound.
    assert_eq!(
        lines.last().map(String::as_str),
        Some(
            "flakes: 8 of 11 rows had no round: rows 4 5 6 7 8 9 10 11; the rounds did not fit the budget of 20 min"
        )
    );
    let none = rounds::Ran {
        cut: Some((1, 0)),
        runs: vec![0],
        ..rounds::Ran::default()
    };
    let (outcome, lines) = judge(&none);
    assert_eq!(outcome, Outcome::Passed);
    assert!(
        lines[0].ends_with("; 1 program(s) did not run, and start the next run"),
        "{lines:#?}"
    );
    // No program ran: no row had a round.
    assert_eq!(
        lines.last().map(String::as_str),
        Some(
            "flakes: 11 of 11 rows had no round: rows 1 2 3 4 5 6 7 8 9 10 11; the rounds did not fit the budget of 20 min"
        )
    );
    // Every row had its round before the budget ended the next: none is
    // said.
    assert_eq!(
        super::cut_said(&setting, 11),
        "the rounds did not fit the budget of 20 min, every row had its round"
    );
}

/// Verifies: REQ-CI-677. Technique: boundary over a program's runs of
/// the week and the kept count's age. Oracle: specification -- once the
/// count spans the seven days, a program run fewer than seven times
/// over them fails the job, named with its runs; before, none is judged.
#[test]
fn a_program_below_the_floor_fails_once_the_count_spans_the_week() {
    let units = [unit("atomos-a", "test/a"), unit("atomos-b", "lib/b")];
    let today = Day::written("2026-12-24").expect("a day");
    let weekly = Weekly {
        runs: vec![7, 6],
        judged_from: Some(today),
    };
    // A change's run is not judged by the floor.
    assert_eq!(
        below_floor(
            &units,
            &Weekly {
                judged_from: None,
                ..weekly.clone()
            },
            today
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        below_floor(&units, &weekly, today),
        ["flakes: atomos-b lib/b: ran 6 times over the last 7 days, fewer than the floor of 7"]
    );
    assert_eq!(
        below_floor(&units, &weekly, today.plus(-1)),
        Vec::<String>::new()
    );
    let setting = judging_setting(&units, Path::new("/out"), Listed::new());
    let whole = rounds::Ran {
        whole: 7,
        runs: vec![7, 6],
        without_bound: vec![0, 0],
        ..rounds::Ran::default()
    };
    let mut lines = Vec::new();
    let outcome = judged(
        &whole,
        &setting,
        (&[], today),
        (&weekly, Path::new("target/ci/r1")),
        &mut |line| {
            lines.push(line.to_owned());
        },
    );
    assert_eq!(
        outcome,
        Outcome::Failed(
            "flakes: 1 program(s) ran fewer than 7 times over the last 7 days".to_owned()
        )
    );
    assert_eq!(
        lines.last().map(String::as_str),
        Some(
            "  FAIL  flakes: atomos-b lib/b: ran 6 times over the last 7 days, fewer than the floor of 7"
        )
    );
    assert!(
        !lines[1].contains("is judged "),
        "the floor judged today: {lines:#?}"
    );
    let mut lines = Vec::new();
    let change = Weekly {
        judged_from: None,
        ..weekly
    };
    let outcome = judged(
        &whole,
        &setting,
        (&[], today),
        (&change, Path::new("target/ci/r1")),
        &mut |line| {
            lines.push(line.to_owned());
        },
    );
    assert_eq!(outcome, Outcome::Passed);
    assert!(
        lines[1].ends_with("; the floor of 7 runs is judged in a run over every crate's programs"),
        "{lines:#?}"
    );
}

/// Verifies: REQ-CI-677. Technique: fault injection over the kept
/// count's file. Oracle: specification -- none is a count begun today,
/// one written is read back, and one that cannot be read, is out of its
/// form or cannot be written is an error that names it.
#[test]
fn the_kept_count_is_read_and_written_whole() {
    let root = tempfile::tempdir().expect("a directory");
    let today = Day::written("2026-12-25").expect("a day");
    let path = root.path().join(super::record::FILE);
    let begun = kept_count(&path, today).expect("begun");
    assert_eq!(begun, super::record::Record::begun(today));
    let units = [unit("atomos-a", "test/a")];
    let added = kept_added(&path, &units, &[vec![1; 12]], today).expect("added");
    assert_eq!(kept_count(&path, today).ok(), Some(added.clone()));
    // A second run adds to what the first wrote, read again.
    let again = kept_added(&path, &units, &[vec![1; 12]], today).expect("added");
    assert_eq!(again.counts(&units, today), [vec![2; 12]]);
    let mut left: Vec<String> = std::fs::read_dir(root.path())
        .expect("read")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["runs.tsv", "runs.tsv.lock"]);
    std::fs::write(&path, "a line\n").expect("written");
    assert!(matches!(kept_count(&path, today), Err(Error::Record(_))));
    assert!(matches!(
        kept_added(&path, &units, &[vec![1; 12]], today),
        Err(Error::Record(_))
    ));
    assert!(matches!(
        kept_count(root.path(), today),
        Err(Error::Read { .. })
    ));
    assert_eq!(
        kept_added(
            &root.path().join("none/runs.tsv"),
            &units,
            &[vec![1; 12]],
            today
        )
        .map_err(|error| atomos_error::said(&error))
        .err()
        .map(|said| said.starts_with("the flakes stage's kept count ")),
        Some(true)
    );
}

/// Verifies: REQ-CI-657. Technique: partition over the rows asked and
/// where the job runs. Oracle: specification -- the starved row's
/// groups are laid only where a row asked starves, and a job outside a
/// delegated scope is refused then; a job among a person's apps is
/// refused whatever the rows.
#[test]
fn the_groups_are_laid_only_where_a_row_starves() {
    let manager = "user.slice/user-1000.slice/user@1000.service";
    let placed = |slice: &str| {
        let root = tempfile::tempdir().expect("a directory");
        let hierarchy = Hierarchy {
            mount: root.path().join("cgroup"),
            processes: root.path().join("proc"),
        };
        let group = format!("{manager}/{slice}/run-p41-i42.scope");
        std::fs::create_dir_all(hierarchy.mount.join(&group)).expect("made");
        std::fs::write(
            hierarchy.mount.join(&group).join("cgroup.controllers"),
            "memory pids\n",
        )
        .expect("written");
        std::fs::create_dir_all(hierarchy.processes.join("41")).expect("made");
        std::fs::write(
            hierarchy.processes.join("41/cgroup"),
            format!("0::/{group}\n"),
        )
        .expect("written");
        (root, hierarchy)
    };
    let (_kept, run) = placed("atomos.slice/atomos-l.slice");
    assert_eq!(starving(&[1, 2, 6], &run, 41).ok(), Some(None));
    assert!(matches!(
        starving(&[1, 7], &run, 41),
        Err(groups::Error::Undelegated { .. })
    ));
    let (_kept, apps) = placed("app.slice");
    assert!(matches!(
        starving(&[1, 2, 6], &apps, 41),
        Err(groups::Error::AmongApps { .. })
    ));
}

/// Verifies: REQ-CI-655. Technique: decision table over what the work
/// came to. Oracle: specification -- an outcome stands, the run's end
/// cancels the job, and an error fails it, said whole.
#[test]
fn the_job_s_outcome_is_what_its_work_came_to() {
    let mut said = Vec::new();
    let mut say = |line: &str| said.push(line.to_owned());
    assert_eq!(concluded(Ok(Outcome::Passed), &mut say), Outcome::Passed);
    assert_eq!(
        concluded(Err(Error::Ran(rounds::Error::Interrupted(15))), &mut say),
        Outcome::Cancelled
    );
    let baseless = crate::base::Baseless::Unknown("main".to_owned());
    let remedy = baseless.remedy();
    let failed = concluded(Err(Error::Baseless(baseless)), &mut say);
    let why = "flakes: the change has no base to compare with: ATOMOS_AFFECTED_BASE names main, \
               which is no commit of the repository";
    assert_eq!(failed, Outcome::Failed(why.to_owned()));
    assert_eq!(
        said,
        [
            format!("  FAIL  {why}"),
            format!("        \u{2192} {remedy}")
        ]
    );
}

/// Verifies: REQ-CI-654. Technique: partition over what the
/// quarantine's reader answered. Oracle: specification -- the rows
/// read are honoured; where a reason kept them all from the run, none
/// is, and the reason is said.
#[test]
fn the_quarantine_honours_its_rows_or_says_why_it_honours_none() {
    let mut said = Vec::new();
    let read = super::honoured_of(Ok((Vec::new(), Vec::new())), &mut |line: &str| {
        said.push(line.to_owned());
    });
    assert!(read.is_empty() && said.is_empty());
    let baseless = crate::base::Baseless::Undeveloped;
    let why = baseless.reported();
    let read = super::honoured_of(Err(baseless.into()), &mut |line: &str| {
        said.push(line.to_owned());
    });
    assert_eq!(read, Vec::new());
    assert_eq!(
        said,
        [format!(
            "flakes: the quarantine honoured no row, each failure judged strictly: {why}"
        )]
    );
}

/// Verifies: REQ-CI-6121. Technique: partition -- a program asked to
/// list its tests handed the loader's path, and handed none where its
/// caller has one of its own. Oracle: specification -- the listing is
/// handed what every program the stage starts is handed, and never the
/// caller's path: a program that finds its libraries only on the path
/// lists its tests, as under `cargo test`.
#[test]
fn a_program_asked_for_its_tests_is_handed_what_every_program_is() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("lists");
    atomos_testkit::executable::write(
        &program,
        "#!/bin/sh
[ \"${LD_LIBRARY_PATH-}\" = /t/linked ] && echo 'found: test'
exit 0
",
        0o755,
    );
    let unit = Unit {
        program,
        directory: directory.path().to_owned(),
        krate: "atomos-a".to_owned(),
        target: "test/a".to_owned(),
        tests: None,
    };
    let handed = [(
        crate::admission::LIBRARY_PATH,
        std::ffi::OsString::from("/t/linked"),
    )];
    assert_eq!(
        listed(&unit, &handed, &crate::admission::Told::new()).expect("listed"),
        BTreeSet::from(["found".to_owned()])
    );
    assert_eq!(
        listed(&unit, &[], &crate::admission::Told::new()).expect("listed"),
        BTreeSet::new()
    );
}

/// Verifies: REQ-CI-656, REQ-CI-659. Technique: fault injection, a
/// program that cannot start and one that refuses. Oracle: the error
/// names what was asked and why it could not answer.
#[test]
fn a_question_that_cannot_be_answered_is_named() {
    assert!(matches!(
        git(Path::new("/nonexistent/atomos"), &["status"]),
        Err(Error::Git { .. })
    ));
    // Git started, and refused what it was asked: a command it has not.
    let refused = git(Path::new("/"), &["atomos-no-such-command"]);
    assert!(
        matches!(
            &refused,
            Err(Error::Refused { arguments, status: 1, said })
                if arguments == "atomos-no-such-command" && !said.is_empty()
        ),
        "{refused:?}"
    );
    let missing = Unit {
        program: PathBuf::from("/nonexistent/atomos-test"),
        directory: PathBuf::from("/"),
        krate: "atomos-a".to_owned(),
        target: "test/a".to_owned(),
        tests: None,
    };
    assert!(matches!(
        listed(&missing, &[], &crate::admission::Told::new()),
        Err(Error::Listing { .. })
    ));
    let refusing = Unit {
        program: PathBuf::from("/bin/false"),
        ..missing
    };
    assert_eq!(
        listed(&refusing, &[], &crate::admission::Told::new())
            .map_err(|error| atomos_error::said(&error)),
        Err("/bin/false ended with status 1 asked for its tests".to_owned())
    );
}

/// Verifies: REQ-CI-6110. Technique: equivalence partitioning over a
/// program cargo built -- of a change's tests by name, of a change
/// whose trials are not all named, of none of them -- a program of
/// the scope cargo did not build, and every crate's scope. Oracle:
/// specification -- a change's scope runs only the programs that hold
/// its tests, each handed them by name or run whole, each said with how
/// many; one not built is said, never passed over; every crate's scope
/// runs every program whole.
#[test]
fn a_change_s_scope_runs_the_programs_of_its_tests_handing_them_their_names() {
    let built = vec![
        unit("atomos-a", "lib/atomos_a"),
        unit("atomos-a", "test/window"),
        unit("atomos-a", "test/other"),
        unit("atomos-b", "test/x"),
    ];
    let scope = tests_of(&[
        (
            "atomos-a",
            "lib/atomos_a",
            Some(&["tests::one", "tests::two"]),
        ),
        ("atomos-a", "test/window", None),
        ("atomos-c", "test/gone", Some(&["z"])),
        ("atomos-c", "test/table", None),
    ]);
    let heard = |scope: &Scope| {
        let mut said = Vec::new();
        let kept = scoped(built.clone(), scope, &mut |line| said.push(line.to_owned()));
        (kept, said)
    };
    let (kept, said) = heard(&scope);
    assert_eq!(
        kept,
        [
            Unit {
                tests: Some(vec!["tests::one".to_owned(), "tests::two".to_owned()]),
                ..unit("atomos-a", "lib/atomos_a")
            },
            unit("atomos-a", "test/window"),
        ]
    );
    assert_eq!(
        said,
        [
            "flakes: atomos-a lib/atomos_a: 2 of its tests repeated: tests::one tests::two",
            "flakes: atomos-a test/window: every test repeated: its trials are not all named by a literal, and its files changed",
            "flakes: atomos-c test/gone: 1 test(s) added or edited, but cargo built no such program: not repeated",
            "flakes: atomos-c test/table: its files changed, but cargo built no such program: not repeated",
        ]
    );
    let (every, none) = heard(&Scope::Every);
    assert_eq!(every, built);
    assert_eq!(none, Vec::<String>::new());
}

/// Verifies: REQ-CI-6110. Technique: partition of a scope by the
/// programs it hands tests by name and those it runs whole. Oracle:
/// specification -- the scope's line says the tests named and of how
/// many programs, and how many programs run whole, each where there
/// are any.
#[test]
fn a_scope_says_what_it_repeats_by_name_and_whole() {
    let said = |programs: &[(&str, &str, Option<&[&str]>)]| repeating(&edits_of(programs));
    assert_eq!(
        said(&[("atomos-a", "lib/atomos_a", Some(&["one", "two"]))]),
        "2 test(s) of 1 program(s)"
    );
    assert_eq!(
        said(&[("atomos-a", "test/window", None)]),
        "every test of 1 program(s) whose trials are not all named"
    );
    assert_eq!(
        said(&[
            ("atomos-a", "lib/atomos_a", Some(&["one"])),
            ("atomos-a", "test/window", None),
        ]),
        "1 test(s) of 1 program(s), and every test of 1 program(s) whose trials are not all named"
    );
}

/// Verifies: REQ-CI-6110, REQ-CI-617. Technique: decision table over a
/// program handed its tests by name or run whole, under a row without
/// and a row with a network of its own. Oracle: specification --
/// libtest's and the test harness's `--exact` and filters: a program
/// of a change's tests is handed them by their full names after
/// `--exact`, beside its thread count, the machine-bound tests skipped
/// where its row gives it a network of its own, and what ci/obsolete.tsv
/// leaves out; a program run whole is handed no name.
#[test]
fn a_program_of_a_change_s_tests_is_handed_them_by_name_with_exact() {
    let named = [Unit {
        tests: Some(vec!["tests::one".to_owned(), "bound".to_owned()]),
        ..window()[0].clone()
    }];
    let mut bound = Listed::new();
    bound.insert(
        ("atomos-a".to_owned(), "test/window".to_owned()),
        Bound::Tests(vec!["bound".to_owned()]),
    );
    let setting = Setting {
        left_out: vec!["--skip".to_owned(), "planted::old".to_owned()],
        ..judging_setting(&named, Path::new("/out"), bound)
    };
    let words =
        |of: &Unit, row: usize| rounds::words(&setting, of, &super::conditions::ROWS[row]).0;
    assert_eq!(
        words(&named[0], 1),
        [
            "--test-threads=1",
            "--exact",
            "tests::one",
            "bound",
            "--skip",
            "planted::old"
        ]
        .map(str::to_owned)
    );
    let networked = words(&named[0], 5);
    assert!(
        networked.ends_with(
            &[
                "--exact",
                "tests::one",
                "bound",
                "--skip",
                "bound",
                "--skip",
                "planted::old"
            ]
            .map(str::to_owned)
        ),
        "{networked:?}"
    );
    assert_eq!(
        words(&window()[0], 1),
        ["--test-threads=1", "--skip", "planted::old"].map(str::to_owned)
    );
}

/// The inventory of the files `files`.
fn inventory(files: &[(&str, &str)]) -> Inventory {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(*path, *text);
    }
    Inventory::read(&tree)
}

/// Verifies: REQ-CI-6110. Technique: equivalence partitioning over a
/// test a change adds -- run by default, `#[ignore]`d, a trial of
/// `Test::ignored` -- and a program left none. Oracle: specification
/// -- the tests repeated are those added or edited that a round runs,
/// by their programs as cargo names them; one `#[ignore]`d is none of
/// them, nor is a program left none.
#[test]
fn the_tests_repeated_are_those_added_or_edited_that_a_round_runs() {
    let base = inventory(&[("crates/atomos-a/src/lib.rs", "#[test]\nfn kept() {}\n")]);
    let tree = inventory(&[
        (
            "crates/atomos-a/src/lib.rs",
            "#[test]\nfn kept() {}\n#[test]\nfn added() {}\n\
             #[test]\n#[ignore = \"an oracle\"]\nfn consulted() {}\n",
        ),
        (
            "crates/atomos-a/tests/oracle.rs",
            "#[test]\n#[ignore]\nfn only_ignored() {}\n",
        ),
        (
            "crates/atomos-a/tests/window.rs",
            "fn main() {\n    run(vec![\n        Test::new(\"drawn\", drawn),\n        \
             Test::ignored(\"measured\", \"a measurement\", measured),\n    ]);\n}\n\
             fn drawn() {}\nfn measured() {}\n",
        ),
    ]);
    let tests =
        |names: &[&str]| Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect());
    assert_eq!(
        repeated(&tree, &base),
        BTreeMap::from([
            (
                ("atomos-a".to_owned(), "lib/atomos_a".to_owned()),
                tests(&["added"])
            ),
            (
                ("atomos-a".to_owned(), "test/window".to_owned()),
                tests(&["drawn"])
            ),
        ])
    );
    assert_eq!(repeated(&tree, &tree), BTreeMap::new());
}

/// Verifies: REQ-CI-6110, REQ-CI-655. Technique: scenario over a
/// repository of the test's own, its crates laid flat and as the move
/// lays them, in a domain and in a component -- a test edited in a commit
/// since the base, one added in a file not tracked yet, one edited in its
/// documentation alone, a crate changed in a comment alone, a change of
/// no crate's, no change, and manifests that cannot be read. Oracle:
/// specification -- stage 2's scope is the tests the change adds or
/// edits, read from the working tree against the base, wherever the
/// workspace's manifests lay their crates; a change of no test repeats
/// nothing, said by name; the release tier's scope is every crate's.
#[test]
fn a_change_s_scope_is_the_tests_it_adds_or_edits() {
    for place in ["", "foundation/", "desktop/apps/clocks/"] {
        scoped_in(place);
    }
}

/// Runs git with `arguments` in the repository at `root`, as the test's
/// own committer, signing nothing; it is to succeed.
fn git_in(root: &Path, arguments: &[&str]) {
    let said = atomos_testkit::run::Run::new("git")
        .args([
            "-c",
            "user.name=tests",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(arguments)
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git {arguments:?}: {said:?}");
}

/// `text` written to `path` of the tree at `root`, its directories made.
fn written(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
    std::fs::write(path, text).expect("written");
}

/// The repository [`a_change_s_scope_is_the_tests_it_adds_or_edits`]
/// reads, its crates `atomos-a` and `atomos-b` in `place`, a path under
/// `crates/` ending with its `/`, or flat: the base, a commit that edits a
/// test of `atomos-a`, and a test added in a file not tracked yet. The
/// directory, and the two crates' directories.
fn scoped_repository(place: &str) -> (tempfile::TempDir, String, String) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let write = |path: &str, text: &str| written(root, path, text);
    let a = format!("crates/{place}atomos-a");
    let b = format!("crates/{place}atomos-b");
    write(
        "Cargo.toml",
        &format!("[workspace]\nmembers = [\"{a}\", \"{b}\"]\n"),
    );
    write(
        &format!("{a}/Cargo.toml"),
        "[package]\nname = \"atomos-a\"\n",
    );
    write(
        &format!("{b}/Cargo.toml"),
        "[package]\nname = \"atomos-b\"\n",
    );
    write(
        &format!("{a}/src/lib.rs"),
        "mod fresh;\n/// Old.\n#[test]\nfn documented() {}\n#[test]\nfn edited() { assert!(true); }\n",
    );
    write(&format!("{b}/src/lib.rs"), "#[test]\nfn untouched() {}\n");
    atomos_testkit::repository::made(root, &["-b", "work"]);
    git_in(root, &["add", "-A"]);
    git_in(root, &["commit", "-q", "-m", "the base"]);
    write(
        &format!("{a}/src/lib.rs"),
        "mod fresh;\n/// New.\n#[test]\nfn documented() {}\n#[test]\nfn edited() { assert!(false); }\n",
    );
    git_in(root, &["commit", "-q", "-a", "-m", "an edit"]);
    write(&format!("{a}/src/fresh.rs"), "#[test]\nfn added() {}\n");
    (directory, a, b)
}

/// [`a_change_s_scope_is_the_tests_it_adds_or_edits`] with the crates in
/// `place`, a path under `crates/` ending with its `/`, or flat.
fn scoped_in(place: &str) {
    let (directory, a, b) = scoped_repository(place);
    let root = directory.path();
    let write = |path: &str, text: &str| written(root, path, text);
    let program = ("atomos-a".to_owned(), "lib/atomos_a".to_owned());
    let tests =
        |names: &[&str]| Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect());
    let commit = |name: &str| super::git(root, &["rev-parse", name]).expect("a commit");
    assert_eq!(
        scope(root, Tier::Feature, Some("HEAD~1")).map_err(|error| atomos_error::said(&error)),
        Ok((
            Scope::Tests(BTreeMap::from([(
                program.clone(),
                tests(&["edited", "fresh::added"])
            )])),
            format!(
                "the tests added or edited since the base ({}, HEAD~1 as ATOMOS_AFFECTED_BASE \
                 names it): 2 test(s) of 1 program(s)",
                commit("HEAD~1").trim()
            )
        )),
        "{place}"
    );
    assert_eq!(
        scope(root, Tier::Commit, Some("HEAD"))
            .ok()
            .map(|(scope, _)| scope),
        Some(Scope::Tests(BTreeMap::from([(
            program,
            tests(&["fresh::added"])
        )])))
    );
    assert_eq!(
        scope(root, Tier::Release, Some("HEAD"))
            .ok()
            .map(|(scope, _)| scope),
        Some(Scope::Every)
    );
    std::fs::remove_file(root.join(format!("{a}/src/fresh.rs"))).expect("removed");
    write(
        &format!("{b}/src/lib.rs"),
        "// A note.\n#[test]\nfn untouched() {}\n",
    );
    assert_eq!(
        scope(root, Tier::Feature, Some("HEAD")).map_err(|error| atomos_error::said(&error)),
        Ok((
            Scope::Nothing,
            format!(
                "no test is added or edited since the base ({}, HEAD as ATOMOS_AFFECTED_BASE \
                 names it): stage 3 repeats every test",
                commit("HEAD").trim()
            )
        ))
    );
    git_in(root, &["checkout", "-q", "--", &b]);
    write("docs/note.md", "A page of no crate's.\n");
    assert_eq!(
        scope(root, Tier::Feature, Some("HEAD")).map_err(|error| atomos_error::said(&error)),
        Ok((
            Scope::Nothing,
            format!(
                "nothing changed since the base ({}, HEAD as ATOMOS_AFFECTED_BASE names it) is \
                 a crate's own: stage 3 repeats every test",
                commit("HEAD").trim()
            )
        ))
    );
    write("Cargo.toml", "[workspace\n");
    assert!(matches!(
        scope(root, Tier::Feature, Some("HEAD")),
        Err(super::Error::Members(_))
    ));
}

/// Verifies: REQ-CI-605, REQ-CI-655. Technique: scenario -- the rounds
/// failed a test, and the run is read as `cargo xtask test --record` reads it.
/// Oracle: specification -- the run keeps the program's start as the
/// rounds made it and the failed round's log apart from the runner's,
/// so the rerun under a row finds the test in its program and no other
/// judging of the run takes that start for the runner's; a run without
/// a failed test keeps nothing, and a failed round's log gone is said.
#[test]
fn a_failed_test_s_program_is_kept_for_its_rerun() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let run = root.path().join("target/ci/r1");
    std::fs::create_dir_all(&run).expect("made");
    let units = window();
    let mut setting = judging_setting(&units, root.path(), Listed::new());
    setting.left_out = vec!["--skip".to_owned(), "gone".to_owned()];
    super::kept_for_rerun(&run, &setting, &[failure(None, 1, None)]).expect("kept");
    assert!(!run.join(super::KEPT_FOR_RERUN).exists());
    let log = root.path().join("round-02.log");
    std::fs::write(
        &log,
        "running 2 tests\ntest first ... FAILED\ntest second ... ok\n",
    )
    .expect("written");
    let failures = [
        Failure {
            log: log.clone(),
            ..failure(Some("first"), 2, None)
        },
        Failure {
            log: root.path().join("round-05.log"),
            ..failure(Some("first"), 5, None)
        },
    ];
    super::kept_for_rerun(&run, &setting, &failures).expect("kept");
    // Apart from what the run's other judging reads: the runner's
    // starts and the jobs' logs know nothing of the rounds' start.
    assert!(crate::verdict::starts(&run).is_empty());
    assert!(matches!(
        crate::verdict::rerun::start_of(&run, root.path(), "first", (None, None)),
        Err(crate::verdict::rerun::Unfound::NoTest { .. })
    ));
    let kept = run.join(super::KEPT_FOR_RERUN);
    let start = crate::verdict::rerun::start_of(
        &run,
        root.path(),
        "first",
        (Some("test/window"), Some(&kept)),
    )
    .map_err(|error| atomos_error::said(&error))
    .expect("found");
    assert_eq!(start.program, "/t/window-0123abcd");
    assert_eq!(start.arguments, ["--skip", "gone"]);
    assert_eq!(start.directory, "/w/crates/atomos-a");
    assert_eq!(
        start.environment.get("CARGO_PKG_NAME").map(String::as_str),
        Some("atomos-a")
    );
    assert_eq!(
        start
            .environment
            .get("CARGO_MANIFEST_DIR")
            .map(String::as_str),
        Some("/w/crates/atomos-a")
    );
    // The first failed round's log alone, which is there.
    assert!(matches!(
        super::kept_for_rerun(&run, &setting, &[failures[1].clone()]),
        Err(Error::Read { .. })
    ));
    // A run's directory that cannot be written to is said.
    assert!(matches!(
        super::kept_for_rerun(&log, &setting, &failures),
        Err(Error::Made { .. })
    ));
}

/// Verifies: REQ-CI-605, REQ-CI-655. Technique: decision table over a
/// failure's row and test. Oracle: specification -- each failed test
/// is named with its round's row and conditions, and once with the
/// rerun of its first failure under that row, with the seed the row
/// drew from where it draws; a program's own failure names no rerun.
#[test]
fn a_failure_names_its_row_and_its_rerun_under_it() {
    let units = window();
    let failures = [
        Failure {
            row: 11,
            drawn: Some("s/11.1/atomos-a test/window".to_owned()),
            ..failure(Some("other"), 11, None)
        },
        Failure {
            row: 10,
            ..failure(Some("other"), 21, None)
        },
        Failure {
            row: 8,
            ..failure(Some("first"), 8, None)
        },
        // Starved in its eighteenth round, the seventh row's second
        // visit: run again as the stage's rounds of that row alone.
        Failure {
            row: 7,
            drawn: Some("judged/7.2/atomos-a test/window".to_owned()),
            ..failure(Some("starved"), 18, None)
        },
        failure(None, 3, None),
    ];
    let out = tempfile::tempdir().expect("a directory of the test's own");
    let setting = judging_setting(&units, out.path(), Listed::new());
    assert_eq!(
        super::again(&setting, &failures, Path::new("target/ci/r1")),
        [
            "cargo xtask test --record target/ci/r1 --only first --program test/window --condition 8",
            "cargo xtask test --record target/ci/r1 --only other --program test/window --condition 11 --seed 's/11.1/atomos-a test/window'",
            "ATOMOS_FLAKES_SEED='judged' ATOMOS_FLAKES_ROWS=7 ATOMOS_FLAKES_ROUNDS=2 ATOMOS_FLAKES_PROGRAMS='atomos-a test/window' cargo xtask test flakes",
        ]
    );
    let lines = said(&units, &failures, 21);
    let other = lines
        .iter()
        .find(|line| line.starts_with("flakes: atomos-a test/window other\t"))
        .expect("its line");
    assert!(
        other.contains("in 2 of 21 rounds: 11 (row 11: threads as processors, UTC, umask 022, the buses of its own")
            && other.contains("; its buses' delays drawn from \"s/11.1/atomos-a test/window\")")
            && other.contains("; 21 (row 10: threads as processors, UTC, umask 022, a soft limit of 1,024 open files;"),
        "{other}"
    );
}
