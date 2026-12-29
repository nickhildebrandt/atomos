// SPDX-License-Identifier: Apache-2.0

//! The one verdict over the runs of a stage's parts ([`judged`]): every
//! part of one division of one tree ran, and every job of each passed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;

use atomos_output::Output;

use crate::evidence::{self, Ends, Evidence, Opening, Read, Verdict};

/// The verdict over `runs`, the evidence of a stage's parts, each read
/// from a run of its own ([`Verdict::status`]):
///
/// - every run opened, closed on the tree it opened on, and ended every job
///   it planned, passed -- or skipped, or failed by classified failures
///   alone, said ([`evidence::each_judged`]);
/// - every run ran the tree `tree`, the tree of the checkout the verdict
///   judges;
/// - the parts' own ([`parts_judged`]).
#[must_use]
pub fn judged(runs: &[Evidence], tree: &str) -> Verdict {
    let mut verdict = Verdict::default();
    let read: Vec<Read> = runs
        .iter()
        .map(|run| evidence::read(run, &mut verdict.reds))
        .collect();
    let opened = evidence::each_judged(&read, &mut verdict);
    for (run, opening) in &opened {
        if opening.tree != tree {
            verdict.reds.push(format!(
                "{}: it ran the tree {}, where the checkout judged holds {tree}",
                run.place, opening.tree
            ));
        }
    }
    parts_judged(&opened, &mut verdict);
    verdict
}

/// What the runs `opened` must be to make one stage of parts, pushed onto
/// `verdict`:
///
/// - each run names its part, and the runs name every part of one count
///   once: a part missing, twice or of another count is a red;
/// - every run ran one tree of one revision in one tier, strict or not
///   alike;
/// - every run divided the same targets alike, and ran its own part of
///   each, its share and nothing beside it: the parts' tests, put
///   together, are one division of the tests, each in one part;
/// - a strict run fails on a skip, as each part would have.
pub fn parts_judged(opened: &[(&Read, &Opening)], verdict: &mut Verdict) {
    let mut parted: Vec<(&Read, &Opening, (usize, usize))> = Vec::new();
    for (run, opening) in opened {
        match opening.parted() {
            Some(part) => parted.push((run, opening, part)),
            None => verdict.reds.push(format!(
                "{}: its events name no part: a run of the whole stage, or of none",
                run.place
            )),
        }
    }
    let Some(&(first_run, first, (_, count))) = parted.first() else {
        verdict.reds.push("no run names a part".to_owned());
        return;
    };
    // One tree, one revision, one tier, one count.
    for (run, opening, (part, of)) in &parted {
        for (what, theirs, ours) in [
            ("tree", Some(&opening.tree), Some(&first.tree)),
            (
                "revision",
                opening.revision.as_ref(),
                first.revision.as_ref(),
            ),
            ("tier", Some(&opening.tier), Some(&first.tier)),
        ] {
            if theirs != ours {
                verdict.reds.push(format!(
                    "{}: its {what} is {}, where {}'s is {}",
                    run.place,
                    theirs.map_or("none", String::as_str),
                    first_run.place,
                    ours.map_or("none", String::as_str)
                ));
            }
        }
        if *of != count {
            verdict.reds.push(format!(
                "{}: part {part} of {of}, where {} names {count} parts",
                run.place, first_run.place
            ));
        }
        if opening.strict != first.strict {
            verdict.reds.push(format!(
                "{}: strict {}, where {} was strict {}",
                run.place, opening.strict, first_run.place, first.strict
            ));
        }
    }
    // Every part once.
    let mut by_part: BTreeMap<usize, Vec<&Read>> = BTreeMap::new();
    for (run, _, (part, _)) in &parted {
        by_part.entry(*part).or_default().push(run);
    }
    for index in 1..=count {
        match by_part.get(&index).map(Vec::as_slice) {
            None | Some([]) => verdict.reds.push(format!(
                "part {index} of {count} has no run: a missing part is a red"
            )),
            Some([_]) => {}
            Some(twice) => verdict.reds.push(format!(
                "part {index} of {count} has {} runs: {}",
                twice.len(),
                twice
                    .iter()
                    .map(|run| run.place.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
    for (index, runs) in &by_part {
        if *index == 0 || *index > count {
            for run in runs {
                verdict
                    .reds
                    .push(format!("{}: part {index} is none of {count}", run.place));
            }
        }
    }
    divisions_judged(first_run, &parted, count, verdict);
    counts_judged(&parted, verdict);
    // A strict run fails on any skip, as each part would have.
    if first.strict && !verdict.skips.is_empty() {
        verdict
            .reds
            .push("the parts ran strict, and a strict run fails on what it skipped".to_owned());
    }
}

/// Each step that must find tests judged over every part's count of it
/// ([`crate::partition::Counted`]): one whose parts together found no
/// test is a red, as the step run whole fails on finding none -- each part
/// alone only notes that its share found none.
fn counts_judged(parted: &[(&Read, &Opening, (usize, usize))], verdict: &mut Verdict) {
    let mut found: BTreeMap<&(String, String), u64> = BTreeMap::new();
    for (run, _, _) in parted {
        for (step, tests) in &run.counted {
            *found.entry(step).or_default() += tests;
        }
    }
    for ((job, step), _) in found.into_iter().filter(|(_, tests)| *tests == 0) {
        verdict.reds.push(format!(
            "{job}: {step} found no test in any part: a step that must find tests is judged over \
             every part's"
        ));
    }
}

/// Every run's divisions judged: the same targets divided alike, and the
/// parts' tests together one division of them.
fn divisions_judged(
    first: &Read,
    parted: &[(&Read, &Opening, (usize, usize))],
    count: usize,
    verdict: &mut Verdict,
) {
    let targets: BTreeSet<&String> = first.divisions.keys().collect();
    for (run, opening, (part, of)) in parted {
        if run.divisions.is_empty() {
            verdict.reds.push(format!(
                "{}: it divided no target: its stage ran no part",
                run.place
            ));
        }
        ran_judged(run, *part, verdict);
        let theirs: BTreeSet<&String> = run.divisions.keys().collect();
        if theirs != targets {
            verdict.reds.push(format!(
                "{}: divided {theirs:?}, where {} divided {targets:?}",
                run.place, first.place
            ));
        }
        for (target, (parts, named)) in &run.divisions {
            if *named != Some((*part, *of)) {
                verdict.reds.push(format!(
                    "{}: its division of {target} names part {}, where the run is part {part} of \
                     {of}",
                    run.place,
                    named.map_or_else(|| "none".to_owned(), |(part, of)| format!("{part} of {of}")),
                ));
            }
            if let Some((ours, _)) = first.divisions.get(target)
                && ours != parts
            {
                verdict.reds.push(format!(
                    "{}: divided {target} otherwise than {}",
                    run.place, first.place
                ));
            }
            if parts.len() != count {
                verdict.reds.push(format!(
                    "{}: divided {target} into {} parts, where {count} were asked",
                    run.place,
                    parts.len()
                ));
            }
            // No test in two parts.
            let listed: Vec<&String> = parts.iter().flatten().collect();
            let unique: BTreeSet<&String> = listed.iter().copied().collect();
            if unique.len() != listed.len() {
                verdict.reds.push(format!(
                    "{}: its division of {target} holds a test in more than one part",
                    run.place
                ));
            }
        }
        verdict.said.push(format!(
            "part {part} of {of}: {} ({}), {}",
            run.place,
            opening.revision.as_deref().unwrap_or("no revision"),
            run.divisions
                .iter()
                .map(|(target, (parts, _))| format!(
                    "{target} {} of {} tests",
                    parts.get(part.saturating_sub(1)).map_or(0, Vec::len),
                    parts.iter().map(Vec::len).sum::<usize>()
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

/// The tests a run ran of each target it divided held to its part's share
/// of the division: none missing, none beside it -- a part that lost its
/// share on the way to its tests ran nothing, and would pass.
fn ran_judged(run: &Read, part: usize, verdict: &mut Verdict) {
    let place = &run.place;
    for (target, (parts, _)) in &run.divisions {
        let share: BTreeSet<&String> = parts
            .get(part.saturating_sub(1))
            .into_iter()
            .flatten()
            .collect();
        let Some(ran) = run.ran.get(target) else {
            verdict.reds.push(format!(
                "{place}: it says not which tests of {target} it ran"
            ));
            continue;
        };
        let ran: BTreeSet<&String> = ran.iter().collect();
        if ran != share {
            verdict.reds.push(format!(
                "{place}: it ran {} of {target}'s tests where its part holds {}: not run {:?}, \
                 not its part's {:?}",
                ran.len(),
                share.len(),
                share.difference(&ran).collect::<Vec<_>>(),
                ran.difference(&share).collect::<Vec<_>>()
            ));
        }
    }
    for target in run.ran.keys() {
        if !run.divisions.contains_key(target) {
            verdict.reds.push(format!(
                "{place}: it ran tests of {target}, which it did not divide"
            ));
        }
    }
}

/// The last line of the parts' verdict said, by its status.
pub const ENDS: Ends = Ends {
    passed: "every part passed: the stage passed",
    classified: "every part passed but for failures its run classified: the stage passed with \
                 them",
    incomplete: "every part passed, with what was skipped above: the stage is incomplete",
    failed: "the stage failed",
};

/// `parts verdict <run>...`: the verdict over the runs named, said, and its
/// status.
pub(super) fn verdict(runs: &[String], output: &Output) -> ExitCode {
    let (evidence, unread) = evidence::gathered(runs);
    // Judged against the tree of the checkout it is asked in: the tree
    // that lands is the tree the parts ran.
    let tree = crate::repository::root(Path::new("."))
        .and_then(|root| {
            crate::repository::working_tree(
                &root,
                &atomos_directories::Directories::of_this_process(),
            )
        })
        .map_err(|error| atomos_error::said(&error));
    let (tree, untreed) = match tree {
        Ok(tree) => (tree, None),
        Err(why) => (
            String::new(),
            Some(format!(
                "the verdict is asked in the checkout it judges, whose tree it compares the \
                 parts' with: {why}"
            )),
        ),
    };
    let mut verdict = judged(&evidence, &tree);
    verdict.reds.splice(0..0, untreed.into_iter().chain(unread));
    output.answer(&evidence::said(&verdict, &ENDS));
    if verdict.status() == 1 {
        output.error("the parts do not make one passed stage: the reds above");
    }
    ExitCode::from(verdict.status())
}

#[cfg(test)]
mod tests {
    use super::{ENDS, judged};
    use crate::evidence::{Evidence, Verdict};

    /// The verdict over `runs` in a checkout whose tree is `t1`, the tree
    /// every run of these tests ran but where one says otherwise.
    fn verdict_of(runs: &[Evidence]) -> Verdict {
        judged(runs, "t1")
    }

    /// The verdict said, as `parts verdict` says it.
    fn said(verdict: &Verdict) -> String {
        crate::evidence::said(verdict, &ENDS)
    }

    /// The opening of part `part` of `of` of revision `revision`.
    fn opening(part: usize, of: usize, revision: &str) -> String {
        format!(
            r#"{{"event":"opened","tree":"t1","tier":"commit","whole":false,"part":{part},"of":{of},"revision":"{revision}","machine":{{"cores":2,"memory":17179869184,"key":"builder"}},"strict":false,"jobs":["effect/legacy"],"planned":["effect/legacy"]}}"#
        )
    }

    /// The division of `t/q` into `a` | `b c`, as part `part` wrote it.
    fn division(part: usize) -> String {
        format!(
            r#"{{"event":"divided","job":"effect/legacy","part":{part},"of":2,"target":"t/q","parts":[["a"],["b","c"]]}}"#
        )
    }

    /// The tests part `part` ran of `t/q`, its share of [`division`]: `a`
    /// for the first part, `b c` for the second, none for any other.
    fn ran(part: usize) -> String {
        let tests = match part {
            0 | 1 => r#"["a"]"#,
            2 => r#"["b","c"]"#,
            _ => "[]",
        };
        format!(r#"{{"event":"ran","job":"effect/legacy","target":"t/q","ran":{tests}}}"#)
    }

    /// The line a run that reached its end closes with: its tree read again,
    /// the index it opened with.
    const CLOSED: &str = r#"{"event":"closed","tree":"t1"}"#;

    fn ended(outcome: &str) -> String {
        format!(r#"{{"event":"ended","job":"effect/legacy","outcome":"{outcome}","seconds":1.0}}"#)
    }

    const STARTED: &str = r#"{"event":"started","job":"effect/legacy","deadline":9.0}"#;

    /// The line a run that reached its end ends with: the status it exited
    /// with, 0 here -- a run's own status is judged by every verdict alike,
    /// and its tests are `crate::evidence`'s.
    const EXITED: &str = r#"{"event":"exited","status":0}"#;

    /// The events of a run at `place`: `lines`, closed and ended as every
    /// run that reached its end is ([`CLOSED`], [`EXITED`]).
    fn run(place: &str, lines: &[String]) -> Evidence {
        unclosed(
            place,
            &[lines, &[CLOSED.to_owned(), EXITED.to_owned()][..]].concat(),
        )
    }

    /// The events of a run at `place`: `lines` alone.
    fn unclosed(place: &str, lines: &[String]) -> Evidence {
        Evidence {
            place: place.to_owned(),
            events: lines.iter().fold(String::new(), |mut events, line| {
                events.push_str(line);
                events.push('\n');
                events
            }),
        }
    }

    /// A passed run of part `part` of two.
    fn passed(part: usize) -> Evidence {
        run(
            &format!("run{part}"),
            &[
                opening(part, 2, "c1"),
                STARTED.to_owned(),
                division(part),
                ran(part),
                ended("passed"),
            ],
        )
    }

    fn reds(verdict: &Verdict) -> Vec<&str> {
        verdict.reds.iter().map(String::as_str).collect()
    }

    // Requirement: M0.306, the stage passes when every part of one
    // division of one tree ran and passed. Technique: the passing case.
    // Oracle: status 0, a line a part saying its share.
    #[test]
    fn every_part_of_one_tree_passed_is_a_passed_stage() {
        let verdict = verdict_of(&[passed(2), passed(1)]);
        assert_eq!(reds(&verdict), Vec::<&str>::new());
        assert_eq!(verdict.status(), 0);
        assert_eq!(
            verdict.said,
            [
                "part 2 of 2: run2 (c1), t/q 2 of 3 tests",
                "part 1 of 2: run1 (c1), t/q 1 of 3 tests"
            ]
        );
        assert!(said(&verdict).ends_with("every part passed: the stage passed\n"));
    }

    // Requirement: M0.306, a missing part is a red, and a part run twice is
    // no verdict either. Technique: boundary on the parts present -- none,
    // one of two, a part twice. Oracle: the rule's words.
    #[test]
    fn a_missing_or_doubled_part_is_a_red() {
        let alone = verdict_of(&[passed(1)]);
        assert_eq!(
            reds(&alone),
            ["part 2 of 2 has no run: a missing part is a red"]
        );
        assert_eq!(alone.status(), 1);
        let doubled = verdict_of(&[passed(1), passed(1), passed(2)]);
        assert_eq!(reds(&doubled), ["part 1 of 2 has 2 runs: run1, run1"]);
        let none = verdict_of(&[]);
        assert_eq!(reds(&none), ["no run names a part"]);
        let unopened = verdict_of(&[run("unopened", &[STARTED.to_owned(), ended("passed")])]);
        assert_eq!(
            reds(&unopened),
            [
                "unopened: its events never open: no run of the driver's, or one cut short \
                 before its first job",
                "no run names a part"
            ]
        );
        let whole = verdict_of(&[run(
            "whole",
            &[
                opening(1, 2, "c1").replace(r#""part":1,"of":2,"#, ""),
                STARTED.to_owned(),
                ended("passed"),
            ],
        )]);
        assert_eq!(
            reds(&whole),
            [
                "whole: its events name no part: a run of the whole stage, or of none",
                "no run names a part"
            ]
        );
    }

    /// Part `part`'s run, its share of the step `s` having found `tests`.
    fn counting(part: usize, tests: &str) -> Evidence {
        run(
            &format!("run{part}"),
            &[
                opening(part, 2, "c1"),
                STARTED.to_owned(),
                division(part),
                ran(part),
                format!(
                    r#"{{"event":"counted","job":"effect/legacy","step":"s","found":{tests}}}"#
                ),
                ended("passed"),
            ],
        )
    }

    // Requirement: REQ-CI-6165, a step that must find tests and found none
    // in any part is a red, as it is run whole, while a part whose share
    // found none beside a part that found some is none. Technique:
    // partition over the parts' counts -- none in each, some in one, one
    // part silent -- and a line that counts no step. Oracle: the rule's
    // words, and the reader's.
    #[test]
    fn a_step_none_of_whose_parts_found_a_test_is_a_red() {
        let empty = verdict_of(&[counting(1, "0"), counting(2, "0")]);
        assert_eq!(
            reds(&empty),
            [
                "effect/legacy: s found no test in any part: a step that must find tests is judged \
              over every part's"
            ]
        );
        assert_eq!(empty.status(), 1);
        let found = verdict_of(&[counting(1, "0"), counting(2, "3")]);
        assert_eq!(reds(&found), Vec::<&str>::new());
        let silent = verdict_of(&[counting(1, "0"), passed(2)]);
        assert_eq!(silent.reds.len(), 1, "{:?}", silent.reds);
        let formless = verdict_of(&[
            run(
                "run1",
                &[
                    opening(1, 2, "c1"),
                    STARTED.to_owned(),
                    division(1),
                    ran(1),
                    r#"{"event":"counted","job":"effect/legacy","found":0}"#.to_owned(),
                    ended("passed"),
                ],
            ),
            passed(2),
        ]);
        assert_eq!(
            reds(&formless),
            ["run1: line 5 counts the tests of no step"]
        );
    }

    // Requirement: M0.306 and decision 0424 point 1, one tree, one
    // revision, one tier, one count. Technique: partition, one field
    // changed at a time. Oracle: each named with both values.
    #[test]
    fn runs_of_different_trees_tiers_or_counts_are_a_red() {
        let other = |field: &str, value: &str| {
            let mut opened = opening(2, 2, "c1");
            opened = opened.replace(
                &format!(r#""{field}":"#),
                &format!(r#""{field}":{value},"was":"#),
            );
            run(
                "run2",
                &[
                    opened,
                    STARTED.to_owned(),
                    division(2),
                    ran(2),
                    ended("passed"),
                ],
            )
        };
        assert_eq!(
            reds(&verdict_of(&[passed(1), other("revision", r#""c2""#)])),
            ["run2: its revision is c2, where run1's is c1"]
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), other("tree", r#""t2""#)])),
            [
                "run2: its tree was t2 at its start and t1 at its end: it ran a tree that changed \
                 beneath it",
                "run2: it ran the tree t2, where the checkout judged holds t1",
                "run2: its tree is t2, where run1's is t1"
            ]
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), other("strict", "true")])),
            ["run2: strict true, where run1 was strict false"]
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), other("tier", r#""release""#)])),
            ["run2: its tier is release, where run1's is commit"]
        );
        let thirds = verdict_of(&[passed(1), other("of", "3")]);
        assert_eq!(
            reds(&thirds)[0],
            "run2: part 2 of 3, where run1 names 2 parts"
        );
        assert_eq!(thirds.status(), 1);
        // A revision on one part and none on the other: two builds.
        let unrevised = run(
            "run2",
            &[
                opening(2, 2, "c1").replace(r#""revision":"c1","#, ""),
                STARTED.to_owned(),
                division(2),
                ran(2),
                ended("passed"),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), unrevised])),
            ["run2: its revision is none, where run1's is c1"]
        );
    }

    // Requirement: M0.306, the parts ran one division, each its own part.
    // Technique: partition over the ways divisions differ. Oracle: each
    // named.
    #[test]
    fn parts_of_different_divisions_are_a_red() {
        let differing = run(
            "run2",
            &[
                opening(2, 2, "c1"),
                r#"{"event":"divided","part":2,"of":2,"target":"t/q","parts":[["a","b"],["c"]]}"#
                    .to_owned(),
                r#"{"event":"ran","target":"t/q","ran":["c"]}"#.to_owned(),
                ended("passed"),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), differing])),
            ["run2: divided t/q otherwise than run1"]
        );
        let elsewhere = run(
            "run2",
            &[
                opening(2, 2, "c1"),
                r#"{"event":"divided","part":2,"of":2,"target":"u/q","parts":[["a"],["b"]]}"#
                    .to_owned(),
                r#"{"event":"ran","target":"u/q","ran":["b"]}"#.to_owned(),
                ended("passed"),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), elsewhere])),
            [r#"run2: divided {"u/q"}, where run1 divided {"t/q"}"#]
        );
        let overlapping = |place: &str, part: usize| {
            run(
                place,
                &[
                    opening(part, 2, "c1"),
                    format!(
                        r#"{{"event":"divided","part":{part},"of":2,"target":"t/q","parts":[["a"],["a","b"],["c"]]}}"#
                    ),
                    if part == 1 {
                        ran(1)
                    } else {
                        r#"{"event":"ran","target":"t/q","ran":["a","b"]}"#.to_owned()
                    },
                    ended("passed"),
                ],
            )
        };
        assert_eq!(
            reds(&verdict_of(&[
                overlapping("run1", 1),
                overlapping("run2", 2)
            ])),
            [
                "run1: divided t/q into 3 parts, where 2 were asked",
                "run1: its division of t/q holds a test in more than one part",
                "run2: divided t/q into 3 parts, where 2 were asked",
                "run2: its division of t/q holds a test in more than one part"
            ]
        );
        let twice = run(
            "run2",
            &[
                opening(2, 2, "c1"),
                division(2),
                ran(2),
                division(2),
                ran(2),
                ended("passed"),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), twice])),
            [
                "run2: t/q is divided twice",
                "run2: the tests it ran of t/q are said twice"
            ]
        );
    }

    // Requirement: M0.306 and decision 0424 point 4, every job of every
    // part ended and passed; a failure its run classified is said and gives
    // 2, a skip is said and gives 4, as one run of the stage would.
    // Technique: partition over the outcomes and a run cut short. Oracle:
    // the CI's exit codes (docs/ci.md, "The commands").
    #[test]
    fn a_part_s_job_must_have_passed() {
        let ending = |outcome: &str| {
            run(
                "run2",
                &[
                    opening(2, 2, "c1"),
                    STARTED.to_owned(),
                    division(2),
                    ran(2),
                    ended(outcome),
                ],
            )
        };
        let failed = verdict_of(&[passed(1), ending("failed")]);
        assert_eq!(reds(&failed), ["run2: effect/legacy failed"]);
        assert!(said(&failed).ends_with("red: run2: effect/legacy failed\nthe stage failed\n"));
        let skipped = verdict_of(&[
            passed(1),
            run(
                "run2",
                &[
                    opening(2, 2, "c1"),
                    division(2),
                    ran(2),
                    r#"{"event":"ended","job":"effect/legacy","outcome":"skipped","skips":["no archive","no vale"]}"#
                        .to_owned(),
                ],
            ),
        ]);
        assert_eq!(
            skipped.skips,
            [
                "run2: effect/legacy skipped: no archive",
                "run2: effect/legacy skipped: no vale"
            ]
        );
        assert_eq!(skipped.status(), crate::task::INCOMPLETE);
        assert!(said(&skipped).contains("skip: run2: effect/legacy skipped: no archive\n"));
        assert!(said(&skipped).ends_with("the stage is incomplete\n"));
        // A skip that said nothing of what it skipped is still said.
        let unsaid = verdict_of(&[passed(1), ending("skipped")]);
        assert_eq!(unsaid.skips, ["run2: effect/legacy skipped"]);
        assert_eq!(unsaid.status(), crate::task::INCOMPLETE);
        let cut = run(
            "run2",
            &[opening(2, 2, "c1"), STARTED.to_owned(), division(2), ran(2)],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), cut])),
            ["run2: effect/legacy started and never ended: the run was cut short"]
        );
        let unstarted = run("run2", &[opening(2, 2, "c1")]);
        assert_eq!(
            reds(&verdict_of(&[passed(1), unstarted])),
            [
                "run2: effect/legacy never started",
                "run2: it divided no target: its stage ran no part",
                "run2: divided {}, where run1 divided {\"t/q\"}"
            ]
        );
        let jobless = run(
            "run2",
            &[
                opening(2, 2, "c1").replace(r#"["effect/legacy"]"#, "[]"),
                division(2),
                ran(2),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), jobless])),
            ["run2: it planned no job"]
        );
        let overran = verdict_of(&[
            passed(1),
            run(
                "run2",
                &[
                    opening(2, 2, "c1"),
                    division(2),
                    ran(2),
                    r#"{"event":"ended","job":"effect/legacy","outcome":"overran","why":"past 9 s"}"#
                        .to_owned(),
                ],
            ),
        ]);
        assert_eq!(reds(&overran), ["run2: effect/legacy overran: past 9 s"]);
    }

    // Requirement: decision 0424 point 4, a part failed by tests its run
    // classified alone, each named, gives 2; a classification that names
    // nothing is a red, and a skip beside it keeps the stage incomplete.
    // Technique: decision table over a quarantined end. Oracle: the
    // decision's codes and the words said.
    #[test]
    fn a_part_failed_by_classified_tests_alone_gives_two() {
        let held = |line: &str| {
            run(
                "run2",
                &[opening(2, 2, "c1"), division(2), ran(2), line.to_owned()],
            )
        };
        let classified = verdict_of(&[
            passed(1),
            held(
                r#"{"event":"ended","job":"effect/legacy","outcome":"quarantined","classified":["t/q b: failed 2 of 5 runs"]}"#,
            ),
        ]);
        assert_eq!(
            classified.classified,
            ["run2: effect/legacy: t/q b: failed 2 of 5 runs"]
        );
        assert_eq!(classified.status(), crate::task::CLASSIFIED);
        assert!(said(&classified).ends_with(
            "classified: run2: effect/legacy: t/q b: failed 2 of 5 runs\nevery part passed but \
             for failures its run classified: the stage passed with them\n"
        ));
        // A classification that names nothing classifies nothing; a skip
        // beside a classified failure keeps the run incomplete.
        assert_eq!(
            reds(&verdict_of(&[
                passed(1),
                held(r#"{"event":"ended","job":"effect/legacy","outcome":"quarantined"}"#)
            ])),
            [
                "run2: effect/legacy failed by classified tests, and names none: a failure \
                 classified unnamed is no classified failure"
            ]
        );
        let both = verdict_of(&[
            passed(1),
            held(
                r#"{"event":"ended","job":"effect/legacy","outcome":"quarantined","classified":["t/q b"],"skips":["no vale"]}"#,
            ),
        ]);
        assert_eq!(
            (both.skips.as_slice(), both.status()),
            (
                &["run2: effect/legacy skipped: no vale".to_owned()][..],
                crate::task::INCOMPLETE
            )
        );
    }

    // Requirement: M0.306, evidence out of its form is a red, never passed
    // over. Technique: error guessing -- a line no event, a run opened
    // without all it is or twice, a division of no target. Oracle: each
    // named with its line.
    #[test]
    fn events_out_of_their_form_are_a_red() {
        let broken = run(
            "run2",
            &[
                "not json".to_owned(),
                opening(2, 2, "c1"),
                opening(2, 2, "c1"),
                r#"{"event":"opened","part":2}"#.to_owned(),
                r#"{"event":"divided","job":"effect/legacy","text":"garbled"}"#.to_owned(),
                division(2),
                ran(2),
                ended("passed"),
                r#"{"event":"what","job":"effect/legacy"}"#.to_owned(),
                r#"{"event":"started"}"#.to_owned(),
                r#"{"event":"ended","job":"effect/legacy"}"#.to_owned(),
                r#"{"event":"ran","job":"effect/legacy","target":"t/q"}"#.to_owned(),
                CLOSED.to_owned(),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), broken])),
            [
                "run2: line 1 of its events is no event",
                "run2: its events open twice",
                "run2: line 4 opens the run without all it is",
                "run2: line 5 divides no target",
                "run2: line 10 starts no job",
                "run2: line 11 ends no job",
                "run2: line 12 says the tests of no target",
                "run2: its events close twice"
            ]
        );
    }

    // Requirement: M0.306, a part outside the count, or a division that
    // names another part than its run's, is a red. Technique: boundary on
    // the part's number -- 0, one past the count -- and partition over what
    // a division names. Oracle: each named.
    #[test]
    fn a_part_outside_its_count_or_a_division_of_another_part_is_a_red() {
        let numbered = |part: usize| {
            run(
                &format!("run{part}"),
                &[
                    opening(part, 2, "c1"),
                    STARTED.to_owned(),
                    division(part),
                    ran(part),
                    ended("passed"),
                ],
            )
        };
        let outside = verdict_of(&[passed(1), passed(2), numbered(3), numbered(0)]);
        assert_eq!(
            reds(&outside),
            ["run0: part 0 is none of 2", "run3: part 3 is none of 2"]
        );
        assert_eq!(outside.status(), 1);
        let another = run(
            "run2",
            &[
                opening(2, 2, "c1"),
                STARTED.to_owned(),
                division(1),
                ran(2),
                ended("passed"),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), another])),
            ["run2: its division of t/q names part 1 of 2, where the run is part 2 of 2"]
        );
        let unnamed = run(
            "run2",
            &[
                opening(2, 2, "c1"),
                STARTED.to_owned(),
                r#"{"event":"divided","target":"t/q","parts":[["a"],["b","c"]]}"#.to_owned(),
                ran(2),
                ended("passed"),
            ],
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), unnamed])),
            ["run2: its division of t/q names part none, where the run is part 2 of 2"]
        );
    }

    // Requirement: M0.306, the tree that lands is the tree the parts ran:
    // the verdict holds the runs' tree against the checkout's. Technique:
    // partition -- the runs agree with each other, not with the checkout.
    // Oracle: each run named with both trees.
    #[test]
    fn parts_of_another_tree_than_the_checkout_s_are_a_red() {
        let elsewhere = judged(&[passed(1), passed(2)], "t9");
        assert_eq!(
            reds(&elsewhere),
            [
                "run1: it ran the tree t1, where the checkout judged holds t9",
                "run2: it ran the tree t1, where the checkout judged holds t9"
            ]
        );
        assert_eq!(elsewhere.status(), 1);
    }

    // Requirement: M0.306, a strict run fails on a skip, as one strict run
    // of the stage would. Technique: the decision's two sides, strict and
    // not, with a skip. Oracle: the red, and status 1.
    #[test]
    fn strict_parts_fail_on_a_skip() {
        let strict = |part: usize, ending: &str| {
            run(
                &format!("run{part}"),
                &[
                    opening(part, 2, "c1").replace(r#""strict":false"#, r#""strict":true"#),
                    STARTED.to_owned(),
                    division(part),
                    ran(part),
                    ending.to_owned(),
                ],
            )
        };
        let skip =
            r#"{"event":"ended","job":"effect/legacy","outcome":"skipped","skips":["no vale"]}"#;
        let failed = verdict_of(&[strict(1, &ended("passed")), strict(2, skip)]);
        assert_eq!(failed.skips, ["run2: effect/legacy skipped: no vale"]);
        assert_eq!(
            reds(&failed),
            ["the parts ran strict, and a strict run fails on what it skipped"]
        );
        assert_eq!(failed.status(), 1);
        let passed_strict = verdict_of(&[strict(1, &ended("passed")), strict(2, &ended("passed"))]);
        assert_eq!(passed_strict.status(), 0);
    }

    // Requirement: M0.306 (review effectparts, 3), a part ran exactly its
    // share of the division: a part that lost its share on the way to its
    // tests, ran another's or said nothing of what it ran is a red.
    // Technique: partition over what a part says it ran. Oracle: each named
    // with what it misses and what it holds beside its share.
    #[test]
    fn a_part_that_ran_other_tests_than_its_share_is_a_red() {
        let saying = |ran: &[String]| {
            run(
                "run2",
                &[
                    &[opening(2, 2, "c1"), STARTED.to_owned(), division(2)][..],
                    ran,
                    &[ended("passed")][..],
                ]
                .concat(),
            )
        };
        let tests = |tests: &str| {
            format!(r#"{{"event":"ran","job":"effect/legacy","target":"t/q","ran":{tests}}}"#)
        };
        assert_eq!(
            reds(&verdict_of(&[passed(1), saying(&[tests("[]")])])),
            [
                r#"run2: it ran 0 of t/q's tests where its part holds 2: not run ["b", "c"], not its part's []"#
            ]
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), saying(&[tests(r#"["a","b"]"#)])])),
            [
                r#"run2: it ran 2 of t/q's tests where its part holds 2: not run ["c"], not its part's ["a"]"#
            ]
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), saying(&[])])),
            ["run2: it says not which tests of t/q it ran"]
        );
        assert_eq!(
            reds(&verdict_of(&[
                passed(1),
                saying(&[
                    ran(2),
                    r#"{"event":"ran","target":"u/q","ran":["x"]}"#.to_owned()
                ])
            ])),
            ["run2: it ran tests of u/q, which it did not divide"]
        );
        // In the order of their names or not, the same tests are the share.
        assert_eq!(
            reds(&verdict_of(&[passed(1), saying(&[tests(r#"["c","b"]"#)])])),
            Vec::<&str>::new()
        );
    }

    // Requirement: M0.306 (review effectparts, 4) and decision 0424 point
    // 1, the tree a part names is the tree it held to its end: read again
    // as the run closes, a tree that changed beneath it, a tree that could
    // not be read or a run that never closed is a red. Technique:
    // partition over the closing line. Oracle: each named.
    #[test]
    fn a_part_whose_tree_moved_beneath_it_or_never_closed_is_a_red() {
        let closing = |closed: Option<&str>| {
            let lines = [
                opening(2, 2, "c1"),
                STARTED.to_owned(),
                division(2),
                ran(2),
                ended("passed"),
            ];
            match closed {
                Some(line) => unclosed(
                    "run2",
                    &[&lines[..], &[line.to_owned(), EXITED.to_owned()][..]].concat(),
                ),
                None => unclosed("run2", &[&lines[..], &[EXITED.to_owned()][..]].concat()),
            }
        };
        assert_eq!(
            reds(&verdict_of(&[passed(1), closing(Some(CLOSED))])),
            Vec::<&str>::new()
        );
        assert_eq!(
            reds(&verdict_of(&[passed(1), closing(None)])),
            ["run2: its events end without its tree read again at its end: the run was cut short"]
        );
        assert_eq!(
            reds(&verdict_of(&[
                passed(1),
                closing(Some(r#"{"event":"closed","tree":"t2"}"#))
            ])),
            [
                "run2: its tree was t1 at its start and t2 at its end: it ran a tree that changed \
                 beneath it"
            ]
        );
        assert_eq!(
            reds(&verdict_of(&[
                passed(1),
                closing(Some(r#"{"event":"closed","why":"git: gone"}"#))
            ])),
            ["run2: its tree could not be read again at its end: git: gone"]
        );
        assert_eq!(
            reds(&verdict_of(&[
                passed(1),
                closing(Some(r#"{"event":"closed"}"#))
            ])),
            ["run2: its tree could not be read again at its end: its closing names no tree"]
        );
    }
}
