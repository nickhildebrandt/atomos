// SPDX-License-Identifier: Apache-2.0

//! The landing's verdict over runs of a tree, judged over runs written as
//! the driver writes their events: every refusal with a run that breaks it,
//! beside runs that pass.

use std::collections::BTreeMap;

use super::{ENDS, Landing, NARROWING};
use crate::evidence::{Closing, Evidence, Opening, Verdict, exited_line, said};
use crate::machine::Machine;
use crate::task::{CLASSIFIED, INCOMPLETE};

/// The tree every run of these tests ran, but where one says otherwise.
const TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// The commit every landing of these tests lands onto, develop's.
const ONTO: &str = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";

/// A commit before [`ONTO`] in develop's history.
const EARLIER: &str = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";

/// The verdict over `runs` of a landing of `tree` onto [`ONTO`], in a
/// history where [`EARLIER`] is before it.
fn judged(runs: &[Evidence], tree: &str) -> Verdict {
    super::judged(
        runs,
        &Landing {
            tree,
            onto: ONTO,
            before: &|base| base == ONTO || base == EARLIER,
            coverage: &|_| Ok(Vec::new()),
        },
    )
}

/// A build VM: 64 cores and 256 GiB.
fn machine() -> Machine {
    Machine {
        cores: 64,
        memory: 256 * crate::plan::GIB,
        key: "build3".to_owned(),
    }
}

/// The jobs the feature tier plans on `machine`, as `--plan --tier
/// feature` says them.
fn planned(machine: &Machine) -> Vec<String> {
    crate::plan::plan(
        &crate::plan::Asked {
            tier: Some(super::TIER),
            ..crate::plan::Asked::default()
        },
        machine,
        crate::inputs::Inputs::default(),
    )
    .jobs
    .iter()
    .map(crate::plan::Job::id)
    .collect()
}

/// What a whole run of the feature tier on [`machine`] opens with, on
/// [`TREE`].
fn whole() -> Opening {
    Opening {
        tree: TREE.to_owned(),
        tier: "feature".to_owned(),
        whole: true,
        part: None,
        of: None,
        revision: Some("c1".to_owned()),
        machine: machine(),
        strict: false,
        jobs: planned(&machine()),
        planned: planned(&machine()),
        arguments: Vec::new(),
        inputs: BTreeMap::new(),
        base: Some(ONTO.to_owned()),
    }
}

/// What a run of the feature tier's stages `stages` opens with: `--tier
/// feature <stages>`, its jobs those of the stages in the tier's plan.
fn stages(stages: &[&str]) -> Opening {
    Opening {
        whole: false,
        jobs: planned(&machine())
            .into_iter()
            .filter(|job| {
                stages
                    .iter()
                    .any(|stage| job.starts_with(&format!("{stage}/")))
            })
            .collect(),
        ..whole()
    }
}

/// The evidence at `place` of a run that opened with `opening`, ended each
/// of its jobs as `ending` says -- passed, where it says nothing -- closed
/// on `closing` and exited `exit`.
fn ran(
    place: &str,
    opening: &Opening,
    ending: &dyn Fn(&str) -> Option<String>,
    closing: &Closing,
    exit: u8,
) -> Evidence {
    let mut lines = vec![opening.line().expect("a line")];
    for job in &opening.jobs {
        lines.push(format!(r#"{{"event":"started","job":"{job}"}}"#));
        lines.push(format!(
            r#"{{"event":"ended","job":"{job}",{}}}"#,
            ending(job).unwrap_or_else(|| r#""outcome":"passed""#.to_owned())
        ));
    }
    lines.push(closing.line().expect("a line"));
    lines.push(exited_line(exit).expect("a line"));
    Evidence {
        place: place.to_owned(),
        events: lines.join("\n") + "\n",
    }
}

/// A run at `place` that opened with `opening` and whose every job passed,
/// closed on its tree.
fn passed(place: &str, opening: &Opening) -> Evidence {
    ran(
        place,
        opening,
        &|_| None,
        &Closing::Tree(opening.tree.clone()),
        0,
    )
}

fn reds(verdict: &Verdict) -> Vec<&str> {
    verdict.reds.iter().map(String::as_str).collect()
}

/// The feature tier's plan, held to its stages, as `--plan --tier
/// feature` says them: every one the tier runs, each job named by it.
fn stage_words() -> Vec<&'static str> {
    crate::model::Stage::ALL
        .into_iter()
        .filter(|stage| stage.runs_in(super::TIER))
        .map(crate::model::Stage::word)
        .collect()
}

// Requirement: decision 0424 point 1, runs prove a tree for the landing's
// tier where they ran that tree in the feature tier and their ended jobs
// cover its plan: one whole run, or runs of the tier's stages that
// together are its plan. Technique: the passing cases. Oracle: status 0, a
// line a run, and the end line.
#[test]
fn a_whole_run_or_runs_of_stages_that_together_are_the_plan_prove_the_tree() {
    let one = judged(&[passed("run", &whole())], TREE);
    assert_eq!(reds(&one), Vec::<&str>::new());
    assert_eq!(one.status(), 0);
    assert_eq!(
        one.said,
        [format!(
            "run: the whole tier, the feature tier, on build3 (64 cores, 256 GiB), the tree {TREE}"
        )]
    );
    assert!(
        said(&one, &ENDS).ends_with("the runs prove the tree for the feature tier: it lands\n")
    );
    let words = stage_words();
    let (first, second) = words.split_at(words.len() / 2);
    let halves = judged(
        &[
            passed("one", &stages(first)),
            passed("two", &stages(second)),
        ],
        TREE,
    );
    assert_eq!(reds(&halves), Vec::<&str>::new());
    assert_eq!(halves.status(), 0);
    assert!(
        halves.said[0].starts_with("one: commit/messages "),
        "{halves:?}"
    );
    // A job two runs both passed agrees with itself.
    let twice = judged(
        &[passed("run", &whole()), passed("again", &stages(first))],
        TREE,
    );
    assert_eq!(twice.status(), 0, "{twice:?}");
}

// Requirement: decision 0424 point 1, a job of the tier's plan that no
// run ended is missing from the proof, and named; on another machine the
// plan is that machine's. Technique: boundary on the union -- one stage
// short of the plan, no run at all. Oracle: the job named with the machine
// whose plan holds it.
#[test]
fn a_job_missing_from_the_union_of_the_runs_is_a_red() {
    let words = stage_words();
    let short = judged(&[passed("run", &stages(&words[1..]))], TREE);
    assert_eq!(
        reds(&short),
        [
            "commit/messages: the feature tier's plan on build3 holds it, and no run of the tree \
             in the tier ended it: it is missing from the proof"
        ]
    );
    assert_eq!(short.status(), 1);
    assert!(
        said(&short, &ENDS)
            .ends_with("the runs do not prove the tree for the feature tier: it does not land\n")
    );
    let laptop = Machine {
        cores: 8,
        memory: 16 * crate::plan::GIB,
        key: "laptop".to_owned(),
    };
    let elsewhere = Opening {
        machine: laptop,
        ..stages(&words[1..])
    };
    let both = judged(
        &[
            passed("run", &stages(&words[1..])),
            passed("there", &elsewhere),
        ],
        TREE,
    );
    assert_eq!(
        reds(&both),
        [
            "commit/messages: the feature tier's plan on build3, laptop holds it, and no run of \
             the tree in the tier ended it: it is missing from the proof"
        ]
    );
    let none = judged(&[], TREE);
    assert_eq!(
        reds(&none),
        ["no run opened its events: nothing proves the tree"]
    );
}

// Requirement: decision 0424 point 1, a run of another tree, a run of the
// commit tier -- stages named without --tier -- and a whole run whose jobs
// are not the tier's plan prove nothing, and the jobs only they ended stay
// missing. Technique: partition, one field of a run changed at a time.
// Oracle: each named with its run.
#[test]
fn a_run_of_another_tree_or_tier_or_plan_is_a_red() {
    let other = Opening {
        tree: "0000000000000000000000000000000000000000".to_owned(),
        ..whole()
    };
    let verdict = judged(&[passed("run", &other)], TREE);
    assert_eq!(
        reds(&verdict),
        [
            format!(
                "run: it ran the tree 0000000000000000000000000000000000000000, not {TREE}: a run \
                 of another tree proves nothing of it"
            )
            .as_str(),
            "no run of the tree in the feature tier stands among the runs: nothing proves it"
        ]
    );
    let commit = Opening {
        tier: "commit".to_owned(),
        whole: false,
        ..whole()
    };
    let verdict = judged(&[passed("named", &commit), passed("run", &whole())], TREE);
    assert_eq!(
        reds(&verdict),
        [
            "named: a run of the commit tier, where a landing is proven by the feature tier's \
             alone: stages named without --tier are the commit tier's",
        ]
    );
    let fewer = Opening {
        jobs: whole().jobs[1..].to_vec(),
        ..whole()
    };
    let verdict = judged(&[passed("run", &fewer)], TREE);
    assert_eq!(
        verdict.reds[0],
        "run: a whole run of the feature tier whose jobs are not the tier's plan on its machine"
    );
    // It proves none of the jobs it ended: nothing proves the tree.
    assert_eq!(
        verdict.reds[1..],
        ["no run of the tree in the feature tier stands among the runs: nothing proves it"]
    );
}

// Requirement: decision 0424 point 1, every run closes on the tree it
// opened on: a tree changed during a run is a red, as is a run cut short.
// Technique: partition over the closing. Oracle: the run named with both
// trees.
#[test]
fn a_tree_changed_during_a_run_is_a_red() {
    let changed = ran(
        "run",
        &whole(),
        &|_| None,
        &Closing::Tree("1111111111111111111111111111111111111111".to_owned()),
        0,
    );
    assert_eq!(
        reds(&judged(&[changed], TREE)),
        [format!(
            "run: its tree was {TREE} at its start and 1111111111111111111111111111111111111111 at \
             its end: it ran a tree that changed beneath it"
        )]
    );
}

// Requirement: decision 0424 point 4, a failure lands only where its run
// classified it, each named: 2; an unclassified failure, or a skip, is a
// red. Technique: decision table over a job's end -- quarantined with its
// tests, failed, skipped. Oracle: status 2 with the failure named, else 1
// with the red named.
#[test]
fn a_classified_failure_gives_two_and_an_unclassified_one_or_a_skip_fails() {
    let ending = |outcome: &'static str| {
        move |job: &str| (job == "affected/legacy").then(|| outcome.to_owned())
    };
    let held = judged(
        &[ran(
            "run",
            &whole(),
            &ending(r#""outcome":"quarantined","classified":["atomos-a t: failed 2 of 5 runs"]"#),
            &Closing::Tree(TREE.to_owned()),
            CLASSIFIED,
        )],
        TREE,
    );
    assert_eq!(reds(&held), Vec::<&str>::new());
    assert_eq!(
        held.classified,
        ["run: affected/legacy: atomos-a t: failed 2 of 5 runs"]
    );
    assert_eq!(held.status(), CLASSIFIED);
    assert!(said(&held, &ENDS).ends_with(
        "classified: run: affected/legacy: atomos-a t: failed 2 of 5 runs\nthe runs prove the \
         tree for the feature tier, every failure classified as said above: it lands\n"
    ));
    let failed = judged(
        &[ran(
            "run",
            &whole(),
            &ending(r#""outcome":"failed","why":"it ended with status 1""#),
            &Closing::Tree(TREE.to_owned()),
            1,
        )],
        TREE,
    );
    assert_eq!(
        reds(&failed),
        [
            "run: the run exited 1: it failed as a whole, as its summary says",
            "run: affected/legacy failed: it ended with status 1"
        ]
    );
    assert_eq!(failed.status(), 1);
    let skipped = judged(
        &[ran(
            "run",
            &whole(),
            &ending(r#""outcome":"skipped","skips":["no vale"]"#),
            &Closing::Tree(TREE.to_owned()),
            INCOMPLETE,
        )],
        TREE,
    );
    assert_eq!(
        reds(&skipped),
        [
            "run: affected/legacy skipped: no vale: a check that did not run proves nothing of the tree"
        ]
    );
    assert_eq!((skipped.skips.len(), skipped.status()), (0, 1));
}

// Requirement: decision 0424 points 1 and 4, a job two runs of the tree
// ran must be accepted by both or by neither: a pass beside a failure its
// run classified agrees, as either lands; a pass beside a failure, or a
// classified failure beside a skip, disagrees, and proves neither.
// Technique: pairs of ends of one job -- passed and classified, passed and
// failed, classified and skipped. Oracle: status 2 for the first; the job
// named with each run's outcome for the others.
#[test]
fn two_runs_of_one_job_agree_where_both_land_it_or_neither() {
    let affected = |place: &str, ending: &'static str, exit: u8| {
        ran(
            place,
            &stages(&["affected"]),
            &|_| Some(ending.to_owned()),
            &Closing::Tree(TREE.to_owned()),
            exit,
        )
    };
    let classified = r#""outcome":"quarantined","classified":["atomos-a t"]"#;
    let verdict = judged(
        &[
            passed("run", &whole()),
            affected("held", classified, CLASSIFIED),
        ],
        TREE,
    );
    assert_eq!(reds(&verdict), Vec::<&str>::new());
    assert_eq!(verdict.status(), CLASSIFIED);
    assert_eq!(verdict.classified, ["held: affected/legacy: atomos-a t"]);
    let verdict = judged(
        &[
            passed("run", &whole()),
            affected("red", r#""outcome":"failed","why":"status 1""#, 1),
        ],
        TREE,
    );
    assert_eq!(
        reds(&verdict),
        [
            "red: the run exited 1: it failed as a whole, as its summary says",
            "red: affected/legacy failed: status 1",
            "affected/legacy: its runs disagree: passed in run, failed in red"
        ]
    );
    let verdict = judged(
        &[
            passed("run", &whole()),
            affected("held", classified, CLASSIFIED),
            affected(
                "short",
                r#""outcome":"skipped","skips":["no vale"]"#,
                INCOMPLETE,
            ),
        ],
        TREE,
    );
    assert_eq!(
        reds(&verdict),
        [
            "short: affected/legacy skipped: no vale: a check that did not run proves nothing of \
             the tree",
            "affected/legacy: its runs disagree: passed in run, quarantined in held, skipped in \
             short"
        ]
    );
    // A job a run never ended is no end to agree with: the run is cut
    // short, said once.
    let mut cut = affected("cut", r#""outcome":"passed""#, 0);
    cut.events = cut
        .events
        .lines()
        .filter(|line| !line.contains(r#""event":"ended""#))
        .fold(String::new(), |mut events, line| {
            events.push_str(line);
            events.push('\n');
            events
        });
    assert_eq!(
        reds(&judged(&[passed("run", &whole()), cut], TREE)),
        ["cut: affected/legacy started and never ended: the run was cut short"]
    );
    // A failure classified unnamed is no accepted end.
    let verdict = judged(
        &[
            passed("run", &whole()),
            affected("unnamed", r#""outcome":"quarantined""#, CLASSIFIED),
        ],
        TREE,
    );
    assert!(
        reds(&verdict)
            .contains(&"affected/legacy: its runs disagree: passed in run, quarantined in unnamed"),
        "{verdict:?}"
    );
}

// Requirement: decision 0424 point 1 and roadmap M0.306, runs that are
// parts of a stage prove it only as one division, each part once.
// Technique: state -- one part of two beside a whole run. Oracle: the part
// missing named.
#[test]
fn parts_among_the_runs_are_one_division_of_their_stage() {
    let part = Opening {
        whole: false,
        part: Some(1),
        of: Some(2),
        jobs: vec!["effect/legacy".to_owned()],
        ..whole()
    };
    let mut events = passed("part", &part).events;
    events.insert_str(
        events.find("\n{\"event\":\"ended\"").expect("an end"),
        "\n{\"event\":\"divided\",\"job\":\"effect/legacy\",\"part\":1,\"of\":2,\"target\":\"t/q\",\
         \"parts\":[[\"a\"],[\"b\"]]}\n{\"event\":\"ran\",\"job\":\"effect/legacy\",\"target\":\
         \"t/q\",\"ran\":[\"a\"]}",
    );
    let verdict = judged(
        &[
            passed("run", &whole()),
            Evidence {
                place: "part".to_owned(),
                events,
            },
        ],
        TREE,
    );
    assert_eq!(
        reds(&verdict),
        ["part 2 of 2 has no run: a missing part is a red"]
    );
}

// Requirement: decision 0424 point 1, a run that failed as a whole -- by
// its times, a second run of a slow stage, a case its property tests kept
// that could not be read -- proves nothing, whatever its jobs say; and a
// run whose events never said its status was cut short. Technique: state,
// every job passed, the run's exit varied. Oracle: the run named with its
// status, and 0 for each status a landing takes.
#[test]
fn a_run_that_failed_as_a_whole_or_never_said_its_exit_is_a_red() {
    let exiting = |exit: u8| {
        judged(
            &[ran(
                "run",
                &whole(),
                &|_| None,
                &Closing::Tree(TREE.to_owned()),
                exit,
            )],
            TREE,
        )
    };
    for exit in [0, CLASSIFIED, INCOMPLETE] {
        assert_eq!(reds(&exiting(exit)), Vec::<&str>::new(), "{exit}");
    }
    for exit in [1, 130, 143] {
        assert_eq!(
            reds(&exiting(exit)),
            [format!(
                "run: the run exited {exit}: it failed as a whole, as its summary says"
            )]
        );
    }
    let mut cut = passed("run", &whole());
    cut.events = cut
        .events
        .lines()
        .filter(|line| !line.contains("\"exited\""))
        .fold(String::new(), |mut events, line| {
            events.push_str(line);
            events.push('\n');
            events
        });
    assert_eq!(
        reds(&judged(&[cut], TREE)),
        ["run: its events end without the status the run exited with: the run was cut short"]
    );
}

// Requirement: decision 0424 point 1, a run told what to look at, or handed
// an input that makes a check do less, proves nothing of the tree; an input
// that narrows nothing does not stand in its way. Technique: partition over
// the opening's arguments and inputs. Oracle: the run named with what
// narrowed it; 0 for the base the affected stage compares with.
#[test]
fn a_narrowed_run_is_a_red() {
    let told = Opening {
        arguments: vec!["HEAD~1..HEAD".to_owned()],
        ..whole()
    };
    let verdict = judged(&[passed("run", &told), passed("whole", &whole())], TREE);
    assert_eq!(
        reds(&verdict),
        [
            "run: its stage was handed `HEAD~1..HEAD`: a check told what to look at proves \
             nothing of the whole tree"
        ]
    );
    for name in NARROWING {
        assert!(
            crate::inputs::INPUTS
                .iter()
                .any(|input| input.name == *name),
            "{name} is no input"
        );
        let narrowed = Opening {
            inputs: BTreeMap::from([((*name).to_owned(), "1".to_owned())]),
            ..whole()
        };
        let verdict = judged(&[passed("run", &narrowed), passed("whole", &whole())], TREE);
        assert_eq!(
            reds(&verdict),
            [format!(
                "run: it was handed {name}=1, which can make a check do less than the tier's: a \
                 narrowed run proves nothing of the tree"
            )]
        );
    }
    let based = Opening {
        inputs: BTreeMap::from([(
            "ATOMOS_AFFECTED_BASE".to_owned(),
            "8e9f68344f17bf9045b5397537f20d42dc0d240e".to_owned(),
        )]),
        ..whole()
    };
    assert_eq!(judged(&[passed("run", &based)], TREE).status(), 0);
}

// Requirement: decision 0424 points 1 and 3, the plan a landing holds the
// runs to is the tier's as the tree's own driver makes it, which the runs
// record, never the plan of the build that judges: a tree that adds a job
// is proven by its own whole run, and runs of one tree on one machine that
// record two plans prove nothing of it. Technique: state -- the recorded
// plan one job longer; two runs recording different plans. Oracle: 0, and
// the second run named.
#[test]
fn the_plan_held_to_is_the_one_the_runs_record() {
    let mut longer = planned(&machine());
    longer.push("added/job".to_owned());
    let grown = Opening {
        jobs: longer.clone(),
        planned: longer,
        ..whole()
    };
    let verdict = judged(&[passed("run", &grown)], TREE);
    assert_eq!(reds(&verdict), Vec::<&str>::new());
    let stage = Opening {
        whole: false,
        jobs: vec!["commit/messages".to_owned()],
        ..grown
    };
    let verdict = judged(&[passed("run", &whole()), passed("other", &stage)], TREE);
    assert_eq!(
        reds(&verdict),
        [
            "other: it records another plan of the feature tier on build3 than run does: runs of \
             one tree by one driver plan alike"
        ]
    );
}

// Requirement: decision 0424 point 1, one run counts once: a run named
// twice is a red; and the parts of a stage are no two runs of one job,
// whose ends may differ. Technique: the same evidence twice; two parts of
// the effect stage, one passed and one classified. Oracle: the run named;
// status 2 for the parts, no disagreement said.
#[test]
fn a_run_named_twice_is_a_red_and_parts_are_no_reruns() {
    let verdict = judged(&[passed("run", &whole()), passed("run", &whole())], TREE);
    assert_eq!(reds(&verdict), ["run: named twice: one run counts once"]);
    let part = |index: usize, ending: Option<&'static str>, exit: u8| {
        part_of_two(&part_opening(index), ending, exit)
    };
    let verdict = judged(
        &[
            passed("run", &whole()),
            part(1, None, 0),
            part(
                2,
                Some(r#""outcome":"quarantined","classified":["atomos-a t"]"#),
                CLASSIFIED,
            ),
        ],
        TREE,
    );
    assert_eq!(reds(&verdict), Vec::<&str>::new());
    assert_eq!(verdict.status(), CLASSIFIED);
}

/// What part `index` of two of the effect stage opens with, beside
/// [`whole`].
fn part_opening(index: usize) -> Opening {
    Opening {
        whole: false,
        part: Some(index),
        of: Some(2),
        jobs: vec!["effect/legacy".to_owned()],
        ..whole()
    }
}

/// A run of the part `opening` names of the effect stage's two, which
/// divided `t/q` into `a` | `b` and ran its share, closed on its own tree,
/// its job ended as `ending` says -- passed, where it says nothing -- and
/// exited `exit`.
fn part_of_two(opening: &Opening, ending: Option<&'static str>, exit: u8) -> Evidence {
    let (index, _) = opening.parted().expect("a part");
    let mut run = ran(
        &format!("part{index}"),
        opening,
        &|_| ending.map(str::to_owned),
        &Closing::Tree(opening.tree.clone()),
        exit,
    );
    run.events.insert_str(
        run.events.find("\n{\"event\":\"ended\"").expect("an end"),
        &format!(
            "\n{{\"event\":\"divided\",\"job\":\"effect/legacy\",\"part\":{index},\"of\":2,\
             \"target\":\"t/q\",\"parts\":[[\"a\"],[\"b\"]]}}\n{{\"event\":\"ran\",\"job\":\
             \"effect/legacy\",\"target\":\"t/q\",\"ran\":[\"{}\"]}}",
            ["a", "b"][index - 1]
        ),
    );
    run
}

// Requirement: decision 0424 point 1 and roadmap M0.306, a part of a stage
// on another tree, or of the commit tier, proves nothing: the landing
// names it, and the division of its stage names it beside the part it
// differs from. Technique: partition, one field of the second part changed
// at a time. Oracle: the exact reds, the landing's and the division's.
#[test]
fn a_part_of_another_tree_or_of_the_commit_tier_is_a_red() {
    let first = part_of_two(&part_opening(1), None, 0);
    let both = |second: &Opening| {
        reds(&judged(
            &[
                passed("run", &whole()),
                first.clone(),
                part_of_two(second, None, 0),
            ],
            TREE,
        ))
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>()
    };
    assert_eq!(both(&part_opening(2)), Vec::<String>::new());
    let elsewhere = Opening {
        tree: "0000000000000000000000000000000000000000".to_owned(),
        ..part_opening(2)
    };
    assert_eq!(
        both(&elsewhere),
        [
            format!(
                "part2: it ran the tree 0000000000000000000000000000000000000000, not {TREE}: a \
                 run of another tree proves nothing of it"
            ),
            format!(
                "part2: its tree is 0000000000000000000000000000000000000000, where part1's is \
                 {TREE}"
            ),
        ]
    );
    let commit = Opening {
        tier: "commit".to_owned(),
        ..part_opening(2)
    };
    assert_eq!(
        both(&commit),
        [
            "part2: a run of the commit tier, where a landing is proven by the feature tier's \
             alone: stages named without --tier are the commit tier's",
            "part2: its tier is commit, where part1's is feature",
        ]
    );
}

// Requirement: decision 0424 point 1 (the coordinator's ruling of
// 2026-12-28 on the review's finding 1), every run judged its change
// against the commit the tree lands onto, or one before it: a run that
// names no base, or one the landing brings -- a checkout without develop
// judges its last commit alone -- proves nothing. Technique: partition
// over the base -- the commit landed onto, one before it, one after it,
// none. Oracle: 0 for the first two, the run named with its base else.
#[test]
fn a_run_judged_against_a_base_the_landing_brings_is_a_red() {
    let on = |base: Option<&str>| {
        judged(
            &[passed(
                "run",
                &Opening {
                    base: base.map(str::to_owned),
                    ..whole()
                },
            )],
            TREE,
        )
    };
    assert_eq!(on(Some(ONTO)).status(), 0);
    assert_eq!(on(Some(EARLIER)).status(), 0);
    let last = "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a";
    assert_eq!(
        reds(&on(Some(last)))[0],
        format!(
            "run: it judged the change against {last}, which is neither {ONTO}, the commit the \
             tree lands onto, nor one before it: it judged less than the landing brings"
        )
    );
    assert_eq!(
        reds(&on(None))[0],
        "run: it names no commit its checks judged the change against: what it judged of the \
         landing is unknown"
    );
    // It proves none of the jobs it ended.
    assert_eq!(
        reds(&on(None))[1..],
        ["no run of the tree in the feature tier stands among the runs: nothing proves it"]
    );
}

/// Git asked in `directory`, `arguments`, and what it said, trimmed.
fn git(directory: &std::path::Path, arguments: &[&str]) -> String {
    let said = crate::process::Program::new("git")
        .args(arguments)
        .current_dir(directory)
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("git ran");
    assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    String::from_utf8_lossy(&said.output).trim().to_owned()
}

/// The run `evidence` written where a gate brings it home, under `under`:
/// `<under>/<place>/events.jsonl`; its directory's name.
fn written(under: &std::path::Path, evidence: &Evidence) -> String {
    let place = under.join(&evidence.place);
    std::fs::create_dir_all(&place).expect("made");
    std::fs::write(place.join("events.jsonl"), &evidence.events).expect("written");
    place.display().to_string()
}

// Requirement: decision 0424 point 1, `land-verdict <tree> <onto>
// <run>...` is asked in the repository whose history holds the commit the
// tree lands onto, and gives one exit code: 0 proven, 2 every failure
// classified, 1 not proven -- a place that holds no run, a commit landed
// onto the repository does not hold, a directory that is no repository --
// and 3 asked wrongly. Technique: state over what is handed and where it
// is asked. Oracle: the decision's codes.
#[test]
fn the_verdict_is_asked_in_the_repository_the_tree_lands_in() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    atomos_testkit::repository::made(&repository, &[]);
    git(
        &repository,
        &[
            "-c",
            "user.name=the test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--no-verify",
            "--allow-empty",
            "-m",
            "develop",
        ],
    );
    let onto = git(&repository, &["rev-parse", "HEAD"]);
    let on = Opening {
        base: Some(onto.clone()),
        ..whole()
    };
    let runs = directory.path().join("runs");
    let green = written(&runs, &passed("green", &on));
    let held = written(
        &runs,
        &ran(
            "held",
            &on,
            &|job| {
                (job == "affected/legacy")
                    .then(|| r#""outcome":"quarantined","classified":["atomos-a t"]"#.to_owned())
            },
            &Closing::Tree(TREE.to_owned()),
            CLASSIFIED,
        ),
    );
    let (output, _kept) = atomos_output::Output::kept(false);
    let asked = |here: &std::path::Path, words: &[&str]| {
        super::said_in(
            here,
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
            &output,
        )
    };
    assert_eq!(asked(&repository, &[TREE, &onto, &green]), 0);
    assert_eq!(asked(&repository, &[TREE, &onto, &held]), CLASSIFIED);
    // A place that holds no run.
    let nowhere = directory.path().join("nowhere").display().to_string();
    assert_eq!(asked(&repository, &[TREE, &onto, &green, &nowhere]), 1);
    // A commit landed onto the repository does not hold: no base is held
    // to it.
    let other = "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b";
    assert_eq!(asked(&repository, &[TREE, other, &green]), 1);
    // Asked outside any repository.
    assert_eq!(asked(&runs, &[TREE, &onto, &green]), 1);
    // Asked wrongly.
    for words in [
        &[][..],
        &[TREE],
        &[TREE, &onto],
        &["HEAD^{tree}", &onto, &green],
        &[TREE, "develop", &green],
    ] {
        assert_eq!(asked(&repository, words), crate::task::USAGE, "{words:?}");
    }
    assert_eq!(
        super::main(&[], &output),
        std::process::ExitCode::from(crate::task::USAGE)
    );
    assert_eq!(
        format!(
            "{:?}",
            Landing {
                tree: TREE,
                onto: ONTO,
                before: &|_| true,
                coverage: &|_| Ok(Vec::new()),
            }
        ),
        format!("Landing {{ tree: \"{TREE}\", onto: \"{ONTO}\", .. }}")
    );
}

// Requirement: REQ-CI-6167, the parts' coverage is judged in the
// repository the verdict is asked in, and where none is, or the judge
// cannot judge, the verdict says why. Technique: error guessing -- no
// repository, and a directory that is none. Oracle: the reasons said.
#[test]
fn the_parts_coverage_unjudged_says_why() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let measures = super::Measures {
        base: ONTO.to_owned(),
        exports: Vec::new(),
        left_out: Vec::new(),
    };
    let why = |root: Option<&std::path::Path>| {
        atomos_error::said(&super::coverage_in(root, TREE, &measures).expect_err("unjudged"))
    };
    assert_eq!(why(None), "the repository could not be read");
    let unnamed = why(Some(directory.path()));
    assert!(
        unnamed.starts_with("the checkout's tree could not be named"),
        "{unnamed}"
    );
}

/// Runs of parts of the tier's whole run (decision 0424 point 2, roadmap
/// M0.606).
mod parts {
    use std::path::Path;

    use super::super::{EXPORT, LEFT_OUT, Landing, MEASURED, Measures};
    use super::{ONTO, TREE, git, machine, planned, reds, whole, written};
    use crate::evidence::{Closing, Evidence, Opening, Verdict, exited_line};

    /// What part `part` of `of` of the tier's whole run opens with.
    fn opening(part: usize, of: usize) -> Opening {
        Opening {
            part: Some(part),
            of: Some(of),
            jobs: crate::plan::of_part(&planned(&machine()), part),
            ..whole()
        }
    }

    /// The events at `place` of part `part` of `of`: every job passed, and
    /// each job that divides its tests -- an archive job none -- dividing
    /// its one batch, `a` | `b`, and running its share of it.
    fn part(place: &Path, part: usize, of: usize, opened: &Opening) -> Evidence {
        let mut lines = vec![opened.line().expect("a line")];
        for job in &opened.jobs {
            lines.push(format!(r#"{{"event":"started","job":"{job}"}}"#));
            let (stage, name) = job.split_once('/').expect("a job's id");
            // An archive job builds and divides nothing.
            if name != crate::plan::ARCHIVE && crate::plan::divides(stage.parse().expect("a stage"))
            {
                let mut parts = vec!["[]"; of];
                parts[0] = r#"["a"]"#;
                if of > 1 {
                    parts[1] = r#"["b"]"#;
                }
                let ran = parts[part - 1];
                lines.push(format!(
                    r#"{{"event":"divided","job":"{job}","part":{part},"of":{of},"target":"{stage}/1","parts":[{}]}}"#,
                    parts.join(",")
                ));
                lines.push(format!(
                    r#"{{"event":"ran","job":"{job}","target":"{stage}/1","ran":{ran}}}"#
                ));
            }
            lines.push(format!(
                r#"{{"event":"ended","job":"{job}","outcome":"passed"}}"#
            ));
        }
        lines.push(Closing::Tree(TREE.to_owned()).line().expect("a line"));
        lines.push(exited_line(0).expect("a line"));
        Evidence {
            place: place.display().to_string(),
            events: lines.join("\n") + "\n",
        }
    }

    /// A run's directory below `root`, named `name`, holding a measure of
    /// its coverage where `measured`, with one pass of a left-out test.
    fn directory(root: &Path, name: &str, measured: bool) -> std::path::PathBuf {
        let place = root.join(name);
        let kept = place.join(MEASURED);
        std::fs::create_dir_all(&kept).expect("the run's directory");
        if measured {
            std::fs::write(kept.join(EXPORT), "").expect("an export");
            std::fs::write(kept.join("1.lcov"), "").expect("a pass");
            std::fs::write(kept.join(LEFT_OUT), "test a/lib/a/old\t1.lcov\n").expect("passes");
        }
        place
    }

    /// The verdict over `runs`, the coverage judged by `coverage`.
    fn judged(
        runs: &[Evidence],
        coverage: &dyn Fn(&Measures) -> Result<Vec<String>, String>,
    ) -> Verdict {
        super::super::judged(
            runs,
            &Landing {
                tree: TREE,
                onto: ONTO,
                before: &|base| base == ONTO,
                coverage,
            },
        )
    }

    // Requirement: REQ-CI-6165, the parts of the tier's whole run prove
    // the tree together: the first ran every job of the tier's plan, the
    // others the jobs that divide their tests, each part once, and the
    // change's lines judged over every part's measure together, each part's
    // export and passes handed to the judge, part 1 first. Technique: state,
    // two parts. Oracle: the verdict's status, and the measures the judge
    // was handed.
    #[test]
    fn the_parts_of_the_tier_prove_the_tree_together() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let first = directory(root.path(), "one", true);
        let second = directory(root.path(), "two", true);
        let handed = std::cell::RefCell::new(None);
        let verdict = judged(
            &[
                part(&second, 2, 2, &opening(2, 2)),
                part(&first, 1, 2, &opening(1, 2)),
            ],
            &|measures| {
                handed.replace(Some(measures.clone()));
                Ok(vec!["NOTE\tevery line of the change is covered".to_owned()])
            },
        );
        assert_eq!(verdict.status(), 0, "{:?}", verdict.reds);
        assert!(
            verdict
                .said
                .contains(&"coverage: every line of the change is covered".to_owned()),
            "{:?}",
            verdict.said
        );
        let kept = |place: &Path, file: &str| place.join(MEASURED).join(file);
        assert_eq!(
            handed.into_inner(),
            Some(Measures {
                base: ONTO.to_owned(),
                exports: vec![kept(&first, EXPORT), kept(&second, EXPORT)],
                left_out: vec![
                    ("test a/lib/a/old".to_owned(), kept(&first, "1.lcov")),
                    ("test a/lib/a/old".to_owned(), kept(&second, "1.lcov")),
                ],
            })
        );
    }

    // Requirement: REQ-CI-6165, a part missing makes the verdict refuse;
    // so does a part after the first that ran a job that does not divide,
    // and a part that kept no measure of its coverage. Technique: error
    // guessing, a breaker each. Oracle: the red named.
    #[test]
    fn a_part_missing_or_out_of_its_plan_is_a_red() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let first = directory(root.path(), "one", true);
        let second = directory(root.path(), "two", true);
        let unmeasured = directory(root.path(), "three", false);
        let none: &dyn Fn(&Measures) -> Result<Vec<String>, String> = &|_| Ok(Vec::new());
        let alone = judged(&[part(&first, 1, 2, &opening(1, 2))], none);
        assert_eq!(alone.status(), 1);
        assert!(
            reds(&alone).contains(&"part 2 of 2 has no run: a missing part is a red"),
            "{:?}",
            alone.reds
        );
        // A second part that ran the whole plan: not its part's jobs.
        let overreaching = Opening {
            jobs: planned(&machine()),
            ..opening(2, 2)
        };
        let over = judged(
            &[
                part(&first, 1, 2, &opening(1, 2)),
                part(&second, 2, 2, &overreaching),
            ],
            none,
        );
        assert!(
            over.reds.iter().any(|red| red.ends_with(
                "a whole run of the feature tier whose jobs are not the tier's plan on its \
                 machine for part 2 of 2: every job in the first, the jobs that divide their \
                 tests in the others"
            )),
            "{:?}",
            over.reds
        );
        let unkept = judged(
            &[
                part(&first, 1, 2, &opening(1, 2)),
                part(&unmeasured, 2, 2, &opening(2, 2)),
            ],
            none,
        );
        assert_eq!(
            reds(&unkept),
            vec![format!(
                "{}: part 2 of 2 holds no measure of its coverage (coverage/measured.lcov): the \
                 lines of the change are judged over every part's",
                unmeasured.display()
            )]
        );
    }

    // Requirement: REQ-CI-6167, the verdict asked judges the parts'
    // coverage together in the repository it is asked in. Technique:
    // scenario through the verdict as asked, in a repository whose tree
    // is not the parts'. Oracle: status 1, the judge's refusal a red.
    #[test]
    fn the_verdict_asked_judges_the_parts_coverage_in_its_repository() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let repository = root.path().join("repository");
        std::fs::create_dir_all(&repository).expect("made");
        git(&repository, &["init", "-q"]);
        git(
            &repository,
            &[
                "-c",
                "user.name=the test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--no-verify",
                "--allow-empty",
                "-m",
                "develop",
            ],
        );
        let onto = git(&repository, &["rev-parse", "HEAD"]);
        let mut words = vec![TREE.to_owned(), onto];
        for (index, name) in [(1, "one"), (2, "two")] {
            let place = directory(root.path(), name, true);
            words.push(written(
                root.path(),
                &part(&place, index, 2, &opening(index, 2)),
            ));
        }
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(super::super::said_in(&repository, &words, &output), 1);
        let said = kept.answered();
        assert!(
            said.contains("coverage: the parts' measures could not be judged together: "),
            "{said}"
        );
    }

    // Requirement: REQ-CI-6167, a part's list of the left-out tests'
    // passes is a row and the export in its directory a line, and read.
    // Technique: error guessing -- a line without its export, one naming a
    // file outside the directory, a list that is a directory. Oracle: the
    // red names the run, the list and the line.
    #[test]
    fn a_part_s_list_of_passes_out_of_its_form_or_unread_is_a_red() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let first = directory(root.path(), "one", true);
        let second = directory(root.path(), "two", true);
        let none: &dyn Fn(&Measures) -> Result<Vec<String>, String> = &|_| Ok(Vec::new());
        let list = second.join(MEASURED).join(LEFT_OUT);
        let runs = || {
            [
                part(&first, 1, 2, &opening(1, 2)),
                part(&second, 2, 2, &opening(2, 2)),
            ]
        };
        std::fs::write(
            &list,
            "test a/lib/a/old
program a/test/b	../1.lcov
",
        )
        .expect("written");
        let formless = judged(&runs(), none);
        assert_eq!(
            reds(&formless),
            [
                format!(
                    "{}: a line of coverage/left-out.tsv is no row and the export in its \
                     directory: \"test a/lib/a/old\"",
                    second.display()
                ),
                format!(
                    "{}: a line of coverage/left-out.tsv is no row and the export in its \
                     directory: \"program a/test/b\\t../1.lcov\"",
                    second.display()
                ),
            ]
        );
        std::fs::remove_file(&list).expect("removed");
        std::fs::create_dir(&list).expect("a directory in its place");
        let unread = judged(&runs(), none);
        assert!(
            unread.reds.iter().any(|red| red.starts_with(&format!(
                "{}: coverage/left-out.tsv could not be read: ",
                second.display()
            ))),
            "{:?}",
            unread.reds
        );
    }

    // Requirement: REQ-CI-6167, what the judge fails of the parts' measures
    // together fails the verdict, a judge that could not judge does, and
    // parts of several bases are judged by none. Technique: partition by
    // the judge's answer. Oracle: the reds named.
    #[test]
    fn the_judge_of_the_parts_coverage_fails_the_verdict_where_it_fails() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let first = directory(root.path(), "one", true);
        let second = directory(root.path(), "two", true);
        let runs = [
            part(&first, 1, 2, &opening(1, 2)),
            part(&second, 2, 2, &opening(2, 2)),
        ];
        let failed = judged(&runs, &|_| {
            Ok(vec![
                "FAIL\tcrates/a/src/lib.rs: line 3 uncovered".to_owned(),
                "a line of no word".to_owned(),
            ])
        });
        assert_eq!(
            reds(&failed),
            vec![
                "coverage: crates/a/src/lib.rs: line 3 uncovered",
                "coverage: the judge said a line that is neither FAIL nor NOTE: \"a line of no \
                 word\"",
            ]
        );
        let unjudged = judged(
            &runs,
            &|_| Err("the checkout holds another tree".to_owned()),
        );
        assert_eq!(
            reds(&unjudged),
            vec![
                "coverage: the parts' measures could not be judged together: the checkout holds \
                 another tree"
            ]
        );
        let elsewhere = Opening {
            base: Some(super::EARLIER.to_owned()),
            ..opening(2, 2)
        };
        let based = super::super::judged(
            &[
                part(&first, 1, 2, &opening(1, 2)),
                part(&second, 2, 2, &elsewhere),
            ],
            &Landing {
                tree: TREE,
                onto: ONTO,
                before: &|_| true,
                coverage: &|_| panic!("judged over several bases"),
            },
        );
        assert_eq!(
            reds(&based),
            vec![
                "the parts judged their change against several bases, or none: their coverage is \
                 judged over one change"
            ]
        );
    }
}
