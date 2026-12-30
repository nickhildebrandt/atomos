// SPDX-License-Identifier: Apache-2.0

//! The effect stage run as two parts (`atomos_ci::run::execute` with an
//! opening), on a repository of the test's own whose effect stage is a
//! shell script of the test's that writes its part's division as the
//! driver's `__parts select` writes it, and the tests it ran as `__parts
//! ran` writes them: each run's events open with what the run is, hold its
//! division and what it ran before its job's end and close with its tree
//! read again, and the one verdict over both runs passes them -- and fails
//! either alone. The stage enters an image its test built into the run's
//! directory, as the acceptance tests do (decision 0318): each run's events
//! name it, and the verdict holds both parts' images to one build of what
//! they share.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicI32;

use atomos_ci::deadline;
use atomos_ci::evidence::{Evidence, Opening};
use atomos_ci::machine::Machine;
use atomos_ci::model::Stage;
use atomos_ci::partition::{self, Ran, Times};
use atomos_ci::plan::{self, Asked, GIB};
use atomos_ci::run::{Outcome, Setting, execute};
use atomos_concordance::{Build, Carried, Identity, Kind};
use atomos_output::Output;
use atomos_task_grammar::partition::Part;
use atomos_testkit::run::Run;

/// The effect stage: what its part is told and where its division goes
/// said back, and the division and the tests it ran the test hands it
/// written there -- with a line that is no division's after them where the
/// test asks for one -- and the image the test hands it entered into the
/// run's directory as a build enters it.
const LEGACY: &str = r#"#!/bin/bash
[ "$1" = effect ] || exit 3
echo "part $ATOMOS_CI_PART"
printf '%s\n%s\n' "$ATOMOS_FIXTURE_DIVISION" "$ATOMOS_FIXTURE_RAN" >>"$ATOMOS_CI_DIVISION"
[ -z "$ATOMOS_FIXTURE_GARBLED" ] || printf 'garbled\n' >>"$ATOMOS_CI_DIVISION"
mkdir -p "$ATOMOS_CI_RUN/concordance"
printf '%s' "$ATOMOS_FIXTURE_IMAGE" >"$ATOMOS_CI_RUN/concordance/part$ATOMOS_FIXTURE_PART.json"
exit 0
"#;

/// What the image a part's test builds carries: the program
/// `atomos-pools` of the bytes `sha256`.
fn image(sha256: &str) -> Carried {
    Carried {
        image: "gw".to_owned(),
        things: vec![(
            Identity::Laid {
                thing: "atomos-pools".to_owned(),
                kind: Kind::Program,
                path: None,
                atomos: "0.1.0".to_owned(),
                commit: Some("0123456789".to_owned()),
            },
            Build {
                sha256: sha256.to_owned(),
                origin: None,
            },
        )],
        unverified: Vec::new(),
    }
}

/// A repository with the stage above, staged, and the name Git gives its
/// tree.
fn effect_repository() -> (tempfile::TempDir, PathBuf, String) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::write(root.join("ci/legacy.sh"), LEGACY).expect("written");
    atomos_testkit::repository::made(&root, &[]);
    let said = Run::new("git")
        .args(["add", "ci/legacy.sh"])
        .current_dir(&root)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git add: {said:?}");
    let tree = Run::new("git")
        .args(["write-tree"])
        .current_dir(&root)
        .output()
        .expect("git ran");
    assert!(tree.status.success(), "{tree:?}");
    let tree = String::from_utf8_lossy(&tree.stdout).trim().to_owned();
    (directory, root, tree)
}

/// Part `part` of the effect stage run in `run` on the machine
/// `build<part>`, its division of `t/q`'s tests a, b and c by their times
/// written by the stage, a garbled line after it where `garbled`, the image
/// `built` entered: the run's events.
fn part_ran(
    root: &Path,
    tree: &str,
    run: &Path,
    part: Part,
    garbled: bool,
    built: &Carried,
) -> String {
    let plan = plan::plan(
        &Asked {
            stages: vec![Stage::Effect],
            part: Some(part),
            ..Asked::default()
        },
        &Machine {
            cores: 2,
            memory: 16 * GIB,
            key: format!("build{}", part.index()),
        },
        atomos_ci::inputs::Inputs::default(),
    );
    let times = Times::read(
        "# kind: data\n# columns:\ttarget\ttest\tseconds\nt/q\ta\t9\nt/q\tb\t7\nt/q\tc\t5\n",
    )
    .expect("times");
    let listed = ["a", "b", "c"].map(str::to_owned);
    let (answer, divided) = partition::selected(part, "t/q", &listed, &times).expect("divided");
    let line = divided.line().expect("a line");
    let ran = Ran {
        target: "t/q".to_owned(),
        tests: answer.lines().map(str::to_owned).collect(),
    };
    let mut environment = vec![
        ("ATOMOS_CI_PART".to_owned(), part.to_string()),
        ("ATOMOS_FIXTURE_DIVISION".to_owned(), line),
        ("ATOMOS_FIXTURE_RAN".to_owned(), ran.line().expect("a line")),
        ("ATOMOS_CI_RUN".to_owned(), run.display().to_string()),
        ("ATOMOS_FIXTURE_IMAGE".to_owned(), built.summary()),
        ("ATOMOS_FIXTURE_PART".to_owned(), part.index().to_string()),
    ];
    if garbled {
        environment.push(("ATOMOS_FIXTURE_GARBLED".to_owned(), "1".to_owned()));
    }
    let opening = Opening::of(
        &plan,
        tree,
        Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
    );
    let jobserver_place = tempfile::tempdir().expect("a directory of the test's own");
    let jobserver = atomos_syscall_process::jobserver::Server::new_in(jobserver_place.path(), 2)
        .expect("a jobserver");
    let ran = execute(
        &plan,
        &Setting {
            root,
            driver: Path::new("/nonexistent/atomos-xtask"),
            directory: run,
            environment: &environment,
            jobserver: &jobserver,
            output: &Output::kept(false).0,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going: false,
            deadline: &|job| {
                deadline::of_job(job.stage, "release", &[], &deadline::Work::default())
            },
            opening: &opening,
            record: None,
            sysroot: None,
            repeat_via: None,
        },
    )
    .expect("the run");
    assert_eq!(
        ran.done
            .iter()
            .map(|done| &done.outcome)
            .collect::<Vec<_>>(),
        [&Outcome::Passed]
    );
    // The status the run exits with ends its events, as the driver's task
    // writes it once the run is summarised: 0, its one job passed.
    atomos_ci::evidence::exited(run, 0).expect("its status written");
    std::fs::read_to_string(run.join("events.jsonl")).expect("its events")
}

/// The event of each line of `events`, by its `event` field.
fn kinds(events: &str) -> Vec<String> {
    events
        .lines()
        .map(|line| {
            atomos_json::from_str::<atomos_json::Value>(line).expect("a line of JSON")["event"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

// Requirement: M0.306 and decision 0424 point 1, a part's run opens its
// events with what it is, as every run does,
// writes its job's division and the tests it ran into them before the
// job's end, names the images its tests entered and closes them with its
// tree read again, and the stage is told its part. Technique: state, a run
// followed through. Oracle: the events' order and fields, the brief's
// evidence.
#[test]
fn a_part_s_events_open_with_what_it_is_and_hold_its_division() {
    let (directory, root, tree) = effect_repository();
    let part = Part::new(1, 2).expect("a part");
    let events = part_ran(
        &root,
        &tree,
        &directory.path().join("run"),
        part,
        false,
        &image("01"),
    );
    assert_eq!(
        kinds(&events),
        [
            "opened", "started", "divided", "ran", "ended", "carried", "closed", "exited"
        ]
    );
    let lines: Vec<atomos_json::Value> = events
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
        .collect();
    assert_eq!(lines[0]["part"], 1);
    assert_eq!(lines[0]["of"], 2);
    assert_eq!(lines[0]["tree"], tree.as_str());
    assert_eq!(lines[0]["machine"]["key"], "build1");
    assert_eq!(lines[0]["jobs"], atomos_json::json!(["effect/legacy"]));
    assert_eq!(lines[2]["job"], "effect/legacy");
    assert_eq!(lines[2]["target"], "t/q");
    assert_eq!(lines[2]["parts"], atomos_json::json!([["a"], ["b", "c"]]));
    assert_eq!(lines[3]["job"], "effect/legacy");
    assert_eq!(lines[3]["ran"], atomos_json::json!(["a"]));
    assert_eq!(
        lines[5],
        atomos_json::json!({"event": "carried", "images": ["part1"]})
    );
    assert_eq!(
        lines[6],
        atomos_json::json!({"event": "closed", "tree": tree})
    );
    let log = std::fs::read_to_string(directory.path().join("run/effect-legacy.log"))
        .expect("the job's log");
    assert!(log.contains("part 1/2\n"), "{log}");
}

// Requirement: M0.306, the stage is passed only when the evidence of all
// parts says so, and a missing part is a red. Technique: state over the
// parts run -- both, one alone, one whose division is garbled. Oracle: the
// verdict's status, the CI's exit codes.
#[test]
fn the_verdict_over_both_parts_runs_is_one_exit_code() {
    let (directory, root, tree) = effect_repository();
    let evidence = |name: &str, part: usize, garbled: bool| {
        let run = directory.path().join(name);
        let events = part_ran(
            &root,
            &tree,
            &run,
            Part::new(part, 2).expect("a part"),
            garbled,
            &image("01"),
        );
        Evidence {
            place: name.to_owned(),
            events,
            entered: atomos_ci::evidence::at(&run)
                .expect("the run's evidence")
                .entered,
        }
    };
    let first = evidence("first", 1, false);
    let second = evidence("second", 2, false);
    let both = partition::judged(&[first.clone(), second], &tree);
    assert_eq!(both.reds, Vec::<String>::new());
    assert_eq!(both.status(), 0);
    let alone = partition::judged(std::slice::from_ref(&first), &tree);
    assert_eq!(
        alone.reds,
        ["part 2 of 2 has no run: a missing part is a red"]
    );
    assert_eq!(alone.status(), 1);
    let garbled = partition::judged(&[first, evidence("garbled", 2, true)], &tree);
    assert_eq!(garbled.reds, ["garbled: line 5 divides no target"]);
    assert_eq!(garbled.status(), 1);
}

/// Verifies: REQ-BUILD-757. Technique: scenario. Oracle: specification.
///
/// Two parts' runs, each on its own machine, whose tests entered an image
/// of one program: one build of it passes; a planted second build fails
/// the stage, naming the program, each build and the part and machine whose
/// image carries it; a part whose record did not come home with its events
/// is no pass.
#[test]
fn the_parts_images_are_held_to_one_build_across_their_machines() {
    let (directory, root, tree) = effect_repository();
    let ran = |name: &str, part: usize, sha256: &str| {
        let run = directory.path().join(name);
        part_ran(
            &root,
            &tree,
            &run,
            Part::new(part, 2).expect("a part"),
            false,
            &image(sha256),
        );
        atomos_ci::evidence::at(&run).expect("the run's evidence")
    };
    let first = ran("first", 1, "01");
    let one = partition::judged(&[first.clone(), ran("second", 2, "01")], &tree);
    assert_eq!(one.reds, Vec::<String>::new());
    assert_eq!(
        one.said.last().map(String::as_str),
        Some(
            "the images: 2 image(s) of 2 run(s) carry 1 thing(s), each of one build (decision \
             0318)"
        )
    );
    let planted = partition::judged(&[first.clone(), ran("planted", 2, "02")], &tree);
    assert_eq!(
        planted.reds,
        [
            "the program atomos-pools of atomos 0.1.0 (0123456789) is more than one build where \
             the parts share it: 01 in part 1 of 2 on build1 (1 image(s)); 02 in part 2 of 2 on \
             build2 (1 image(s))"
        ]
    );
    assert_eq!(planted.status(), 1);
    // The second part's events as they came home, its record left behind.
    let mut lost = ran("lost", 2, "01");
    std::fs::remove_dir_all(directory.path().join("lost/concordance")).expect("removed");
    lost.entered = atomos_ci::evidence::at(&directory.path().join("lost"))
        .expect("the run's events")
        .entered;
    let place = lost.place.clone();
    let red = partition::judged(&[first, lost], &tree);
    assert_eq!(
        red.reds,
        [format!(
            "{place}: 1 of the 1 image(s) its events name are not beside them in concordance/, \
             the first part2: its record is not whole"
        )]
    );
    assert_eq!(red.status(), 1);
}
