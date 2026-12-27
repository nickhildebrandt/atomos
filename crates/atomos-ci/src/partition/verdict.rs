// SPDX-License-Identifier: Apache-2.0

//! The one verdict over the runs of a stage's parts ([`judged`]): every
//! part of one division of one tree ran, and every job of each passed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_output::Output;

use super::Opening;

/// A line of a run's events, as the verdict reads it: every field it may
/// have, none required.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
struct Line {
    event: String,
    job: Option<String>,
    outcome: Option<String>,
    why: Option<String>,
    skips: Option<Vec<String>>,
    part: Option<usize>,
    of: Option<usize>,
    revision: Option<String>,
    index: Option<String>,
    staged: Option<bool>,
    tier: Option<String>,
    strict: Option<bool>,
    jobs: Option<Vec<String>>,
    target: Option<String>,
    parts: Option<Vec<Vec<String>>>,
    ran: Option<Vec<String>>,
}

/// The evidence of one run of a part: where it was read and its events.
#[derive(Debug, Clone)]
pub struct Evidence {
    /// Where it was read, as the verdict names it.
    pub place: String,
    /// The text of its `events.jsonl`.
    pub events: String,
}

/// The verdict over the runs of a stage's parts: what fails it and what
/// was skipped, each said.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdict {
    /// What fails it.
    pub reds: Vec<String>,
    /// What a part's jobs skipped.
    pub skips: Vec<String>,
    /// What it holds: a line a part.
    pub said: Vec<String>,
}

impl Verdict {
    /// Its status, as a run of the whole stage would have ended: 0 every
    /// part passed, 2 every part passed and something was skipped, 1
    /// anything failed.
    #[must_use]
    pub fn status(&self) -> u8 {
        if !self.reds.is_empty() {
            1
        } else if self.skips.is_empty() {
            0
        } else {
            2
        }
    }
}

/// A target's division as a run's events hold it: its parts, and the part
/// and count its line names, where it names them.
type Held = (Vec<Vec<String>>, Option<(usize, usize)>);

/// What one run's events say, read.
struct Read {
    place: String,
    opening: Option<Opening>,
    /// Each target's division.
    divisions: BTreeMap<String, Held>,
    /// The tests the run ran of each target, to their end.
    ran: BTreeMap<String, Vec<String>>,
    /// How each job ended: its outcome, why, and what it skipped.
    ended: BTreeMap<String, (String, Option<String>, Vec<String>)>,
    started: BTreeSet<String>,
    /// Its tree read again at its end: the index, whether the working tree
    /// was it, or why it could not be read.
    closed: Option<(Option<String>, Option<bool>, Option<String>)>,
}

/// The run's events `evidence` read: what it opened with, its divisions,
/// its jobs started and how each ended; and what is out of form.
fn read_run(evidence: &Evidence, reds: &mut Vec<String>) -> Read {
    let mut read = Read {
        place: evidence.place.clone(),
        opening: None,
        divisions: BTreeMap::new(),
        ran: BTreeMap::new(),
        ended: BTreeMap::new(),
        started: BTreeSet::new(),
        closed: None,
    };
    let place = &evidence.place;
    for (number, text) in evidence.events.lines().enumerate() {
        let Ok(line) = atomos_json::from_str::<Line>(text) else {
            reds.push(format!(
                "{place}: line {} of its events is no event",
                number + 1
            ));
            continue;
        };
        match line.event.as_str() {
            "part" => {
                let opening = (|| {
                    Some(Opening {
                        part: line.part?,
                        of: line.of?,
                        revision: line.revision?,
                        index: line.index?,
                        staged: line.staged?,
                        tier: line.tier?,
                        strict: line.strict?,
                        jobs: line.jobs?,
                    })
                })();
                match (opening, &read.opening) {
                    (Some(opening), None) => read.opening = Some(opening),
                    (Some(_), Some(_)) => {
                        reds.push(format!("{place}: its events name its part twice"));
                    }
                    (None, _) => reds.push(format!(
                        "{place}: line {} names a part without all it is",
                        number + 1
                    )),
                }
            }
            "divided" => match (line.target, line.parts) {
                (Some(target), Some(parts)) => {
                    let named = line.part.zip(line.of);
                    if read
                        .divisions
                        .insert(target.clone(), (parts, named))
                        .is_some()
                    {
                        reds.push(format!("{place}: {target} is divided twice"));
                    }
                }
                _ => reds.push(format!("{place}: line {} divides no target", number + 1)),
            },
            "ran" => match (line.target, line.ran) {
                (Some(target), Some(tests)) => {
                    if read.ran.insert(target.clone(), tests).is_some() {
                        reds.push(format!(
                            "{place}: the tests it ran of {target} are said twice"
                        ));
                    }
                }
                _ => reds.push(format!(
                    "{place}: line {} says the tests of no target",
                    number + 1
                )),
            },
            "closed" => {
                if read.closed.is_some() {
                    reds.push(format!("{place}: its events close twice"));
                }
                read.closed = Some((line.index, line.staged, line.why));
            }
            "started" => match line.job {
                Some(job) => {
                    read.started.insert(job);
                }
                None => reds.push(format!("{place}: line {} starts no job", number + 1)),
            },
            "ended" => match (line.job, line.outcome) {
                (Some(job), Some(outcome)) => {
                    read.ended
                        .insert(job, (outcome, line.why, line.skips.unwrap_or_default()));
                }
                _ => reds.push(format!("{place}: line {} ends no job", number + 1)),
            },
            _ => {}
        }
    }
    read
}

/// The verdict over `runs`, the evidence of a stage's parts, each read
/// from a run of its own ([`Verdict::status`]):
///
/// - each run names its part, and the runs name every part of one count
///   once: a part missing, twice or of another count is a red;
/// - every run built one revision of `index`, the index of the checkout
///   the verdict judges, its working tree that index, in one tier and
///   strict or not alike;
/// - every run read its tree again at its end and found the index it
///   opened with, its working tree still that index;
/// - every run divided the same targets alike, and ran its own part of
///   each, its share and nothing beside it: the parts' tests, put
///   together, are one division of the tests, each in one part;
/// - every job each run planned ended, and passed -- or skipped, said.
#[must_use]
pub fn judged(runs: &[Evidence], index: &str) -> Verdict {
    let mut verdict = Verdict::default();
    let read: Vec<Read> = runs
        .iter()
        .map(|run| read_run(run, &mut verdict.reds))
        .collect();
    let mut opened: Vec<(&Read, &Opening)> = Vec::new();
    for run in &read {
        match &run.opening {
            Some(opening) => opened.push((run, opening)),
            None => verdict.reds.push(format!(
                "{}: its events name no part: a run of the whole stage, or of none",
                run.place
            )),
        }
    }
    let Some(&(first_run, first)) = opened.first() else {
        verdict.reds.push("no run names a part".to_owned());
        return verdict;
    };
    let count = first.of;
    // One tree, one tier, one count.
    for (run, opening) in &opened {
        for (what, theirs, ours) in [
            ("revision", &opening.revision, &first.revision),
            ("index", &opening.index, &first.index),
            ("tier", &opening.tier, &first.tier),
        ] {
            if theirs != ours {
                verdict.reds.push(format!(
                    "{}: its {what} is {theirs}, where {}'s is {ours}",
                    run.place, opened[0].0.place
                ));
            }
        }
        if opening.of != count {
            verdict.reds.push(format!(
                "{}: part {} of {}, where {} names {count} parts",
                run.place, opening.part, opening.of, opened[0].0.place
            ));
        }
        if opening.index != index {
            verdict.reds.push(format!(
                "{}: it built the index {}, where the checkout judged holds {index}",
                run.place, opening.index
            ));
        }
        if opening.strict != first.strict {
            verdict.reds.push(format!(
                "{}: strict {}, where {} was strict {}",
                run.place, opening.strict, opened[0].0.place, first.strict
            ));
        }
        if !opening.staged {
            verdict.reds.push(format!(
                "{}: its working tree was not its index, so its index names no tree it built",
                run.place
            ));
        }
        closing_judged(run, opening, &mut verdict);
    }
    // Every part once.
    let mut by_part: BTreeMap<usize, Vec<&Read>> = BTreeMap::new();
    for (run, opening) in &opened {
        by_part.entry(opening.part).or_default().push(run);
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
    divisions_judged(first_run, &opened, count, &mut verdict);
    jobs_judged(&opened, &mut verdict);
    // A strict run fails on any skip, as each part would have.
    if first.strict && !verdict.skips.is_empty() {
        verdict
            .reds
            .push("the parts ran strict, and a strict run fails on what it skipped".to_owned());
    }
    verdict
}

/// A run's tree as read at its end held to the one it opened with: the
/// same index, still its working tree. A run that never closed was cut
/// short; one whose index moved named a tree it may not have built whole.
fn closing_judged(run: &Read, opening: &Opening, verdict: &mut Verdict) {
    let place = &run.place;
    match &run.closed {
        None => verdict.reds.push(format!(
            "{place}: its events end without its tree read again at its end: the run was cut short"
        )),
        Some((_, _, Some(why))) => verdict.reds.push(format!(
            "{place}: its tree could not be read again at its end: {why}"
        )),
        Some((index, staged, None)) => {
            if index.as_deref() != Some(opening.index.as_str()) {
                verdict.reds.push(format!(
                    "{place}: its index was {} at its start and {} at its end: it ran a tree \
                     staged anew beneath it",
                    opening.index,
                    index.as_deref().unwrap_or("none")
                ));
            }
            if *staged != Some(true) {
                verdict.reds.push(format!(
                    "{place}: its working tree was not its index at its end"
                ));
            }
        }
    }
}

/// Every run's divisions judged: the same targets divided alike, and the
/// parts' tests together one division of them.
fn divisions_judged(
    first: &Read,
    opened: &[(&Read, &Opening)],
    count: usize,
    verdict: &mut Verdict,
) {
    let targets: BTreeSet<&String> = first.divisions.keys().collect();
    for (run, opening) in opened {
        if run.divisions.is_empty() {
            verdict.reds.push(format!(
                "{}: it divided no target: its stage ran no part",
                run.place
            ));
        }
        ran_judged(run, opening, verdict);
        let theirs: BTreeSet<&String> = run.divisions.keys().collect();
        if theirs != targets {
            verdict.reds.push(format!(
                "{}: divided {theirs:?}, where {} divided {targets:?}",
                run.place, first.place
            ));
        }
        for (target, (parts, named)) in &run.divisions {
            if *named != Some((opening.part, opening.of)) {
                verdict.reds.push(format!(
                    "{}: its division of {target} names part {}, where the run is part {} of {}",
                    run.place,
                    named.map_or_else(|| "none".to_owned(), |(part, of)| format!("{part} of {of}")),
                    opening.part,
                    opening.of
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
            "part {} of {}: {} ({}), {}",
            opening.part,
            opening.of,
            run.place,
            opening.revision,
            run.divisions
                .iter()
                .map(|(target, (parts, _))| format!(
                    "{target} {} of {} tests",
                    parts
                        .get(opening.part.saturating_sub(1))
                        .map_or(0, Vec::len),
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
fn ran_judged(run: &Read, opening: &Opening, verdict: &mut Verdict) {
    let place = &run.place;
    for (target, (parts, _)) in &run.divisions {
        let share: BTreeSet<&String> = parts
            .get(opening.part.saturating_sub(1))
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

/// Every job each run planned judged by how it ended.
fn jobs_judged(opened: &[(&Read, &Opening)], verdict: &mut Verdict) {
    for (run, opening) in opened {
        if opening.jobs.is_empty() {
            verdict
                .reds
                .push(format!("{}: it planned no job", run.place));
        }
        for job in &opening.jobs {
            match run.ended.get(job) {
                None if run.started.contains(job) => verdict.reds.push(format!(
                    "{}: {job} started and never ended: the run was cut short",
                    run.place
                )),
                None => verdict
                    .reds
                    .push(format!("{}: {job} never started", run.place)),
                Some((outcome, _, _)) if outcome == "passed" => {}
                Some((outcome, _, skips)) if outcome == "skipped" => {
                    if skips.is_empty() {
                        verdict.skips.push(format!("{}: {job} skipped", run.place));
                    }
                    for skip in skips {
                        verdict
                            .skips
                            .push(format!("{}: {job} skipped: {skip}", run.place));
                    }
                }
                Some((outcome, why, _)) => verdict.reds.push(format!(
                    "{}: {job} {outcome}{}",
                    run.place,
                    why.as_ref()
                        .map_or_else(String::new, |why| format!(": {why}"))
                )),
            }
        }
    }
}

/// Why no run's events were found where the verdict was pointed.
#[derive(Debug, thiserror::Error)]
pub enum Unfound {
    /// A directory or file that could not be read.
    #[error("{}", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A directory that holds no run's events, nor a run that does.
    #[error("{}: no run's events are there", .0.display())]
    Eventless(PathBuf),
    /// A directory of several runs, none named.
    #[error(
        "{}: holds {} runs' events; name the run: {}",
        place.display(),
        runs.len(),
        runs.iter().map(|run| run.display().to_string()).collect::<Vec<_>>().join(", ")
    )]
    Several {
        /// The directory.
        place: PathBuf,
        /// Its runs.
        runs: Vec<PathBuf>,
    },
}

/// The events of the run at `place`: a run's directory, `events.jsonl` in
/// it; or a directory of runs holding exactly one, as `vm-gate.sh` brings
/// a gate's evidence home.
///
/// # Errors
///
/// A place that cannot be read, no events there, or several runs' with
/// none named.
fn evidence_at(place: &Path) -> Result<Evidence, Unfound> {
    let unread = |path: &Path| {
        let path = path.to_owned();
        move |source| Unfound::Unread { path, source }
    };
    let direct = place.join(EVENTS);
    let events = if direct.is_file() {
        direct
    } else {
        let mut found: Vec<PathBuf> = std::fs::read_dir(place)
            .map_err(unread(place))?
            .filter_map(Result::ok)
            .map(|entry| entry.path().join(EVENTS))
            .filter(|events| events.is_file())
            .collect();
        found.sort();
        match found.as_slice() {
            [one] => one.clone(),
            [] => return Err(Unfound::Eventless(place.to_owned())),
            several => {
                return Err(Unfound::Several {
                    place: place.to_owned(),
                    runs: several
                        .iter()
                        .filter_map(|events| events.parent())
                        .map(Path::to_owned)
                        .collect(),
                });
            }
        }
    };
    let text = std::fs::read_to_string(&events).map_err(unread(&events))?;
    Ok(Evidence {
        place: events.parent().unwrap_or(place).display().to_string(),
        events: text,
    })
}

/// The file of a run's events.
const EVENTS: &str = "events.jsonl";

/// `parts verdict <run>...`: the verdict over the runs named, said, and its
/// status.
pub(super) fn verdict(runs: &[String], output: &Output) -> ExitCode {
    let mut unread = Vec::new();
    let mut evidence = Vec::new();
    for run in runs {
        match evidence_at(Path::new(run)) {
            Ok(found) => evidence.push(found),
            Err(why) => unread.push(atomos_error::said(&why)),
        }
    }
    // Judged against the index of the checkout it is asked in: the tree
    // that lands is the tree the parts ran.
    let index = crate::repository::root(Path::new("."))
        .and_then(|root| super::index_of(&root))
        .map_err(|error| atomos_error::said(&error));
    let (index, unindexed) = match index {
        Ok((index, _)) => (index, None),
        Err(why) => (
            String::new(),
            Some(format!(
                "the verdict is asked in the checkout it judges, whose index it compares the \
                 parts' with: {why}"
            )),
        ),
    };
    let mut verdict = judged(&evidence, &index);
    verdict
        .reds
        .splice(0..0, unindexed.into_iter().chain(unread));
    let said = said(&verdict);
    atomos_output::answer(&said);
    if verdict.status() == 1 {
        output.error("the parts do not make one passed stage: the reds above");
    }
    ExitCode::from(verdict.status())
}

/// The verdict said: a line a part, each skip and each red, and the end.
#[must_use]
pub fn said(verdict: &Verdict) -> String {
    let mut said = String::new();
    for line in &verdict.said {
        let _ = writeln!(said, "{line}");
    }
    for skip in &verdict.skips {
        let _ = writeln!(said, "skip: {skip}");
    }
    for red in &verdict.reds {
        let _ = writeln!(said, "red: {red}");
    }
    said.push_str(match verdict.status() {
        0 => "every part passed: the stage passed\n",
        2 => "every part passed, with what was skipped above: the stage passed with skips\n",
        _ => "the stage failed\n",
    });
    said
}

#[cfg(test)]
mod tests {
    use super::{Evidence, Verdict, evidence_at, judged, said};

    /// The verdict over `runs` in a checkout whose index is `i1`, the
    /// index every run of these tests built but where one says otherwise.
    fn verdict_of(runs: &[Evidence]) -> Verdict {
        judged(runs, "i1")
    }

    /// The opening of part `part` of `of` of revision `revision`.
    fn opening(part: usize, of: usize, revision: &str) -> String {
        format!(
            r#"{{"event":"part","part":{part},"of":{of},"revision":"{revision}","index":"i1","staged":true,"tier":"commit","strict":false,"jobs":["effect/legacy"]}}"#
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
    const CLOSED: &str = r#"{"event":"closed","index":"i1","staged":true}"#;

    fn ended(outcome: &str) -> String {
        format!(r#"{{"event":"ended","job":"effect/legacy","outcome":"{outcome}","seconds":1.0}}"#)
    }

    const STARTED: &str = r#"{"event":"started","job":"effect/legacy","deadline":9.0}"#;

    /// The events of a run at `place`: `lines`, closed as every run that
    /// reached its end is ([`CLOSED`]).
    fn run(place: &str, lines: &[String]) -> Evidence {
        unclosed(place, &[lines, &[CLOSED.to_owned()][..]].concat())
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
        let whole = verdict_of(&[run("whole", &[STARTED.to_owned(), ended("passed")])]);
        assert_eq!(
            reds(&whole),
            [
                "whole: its events name no part: a run of the whole stage, or of none",
                "no run names a part"
            ]
        );
    }

    // Requirement: M0.306, one revision, one index, one tier, one count,
    // and a working tree that is its index. Technique: partition, one
    // field changed at a time. Oracle: each named with both values.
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
            reds(&verdict_of(&[passed(1), other("index", r#""i2""#)])),
            [
                "run2: its index is i2, where run1's is i1",
                "run2: it built the index i2, where the checkout judged holds i1",
                "run2: its index was i2 at its start and i1 at its end: it ran a tree staged \
                 anew beneath it"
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
        assert_eq!(
            reds(&verdict_of(&[passed(1), other("staged", "false")])),
            ["run2: its working tree was not its index, so its index names no tree it built"]
        );
        let thirds = verdict_of(&[passed(1), other("of", "3")]);
        assert_eq!(
            reds(&thirds)[0],
            "run2: part 2 of 3, where run1 names 2 parts"
        );
        assert_eq!(thirds.status(), 1);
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

    // Requirement: M0.306, every job of every part ended and passed; a
    // skip is said and gives 2, as one run of the stage would. Technique:
    // partition over the outcomes and a run cut short. Oracle: the CI's
    // exit codes (docs/ci.md, "The commands").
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
        assert_eq!(skipped.status(), 2);
        assert!(said(&skipped).contains("skip: run2: effect/legacy skipped: no archive\n"));
        assert!(said(&skipped).ends_with("the stage passed with skips\n"));
        // A skip that said nothing of what it skipped is still said.
        let unsaid = verdict_of(&[passed(1), ending("skipped")]);
        assert_eq!(unsaid.skips, ["run2: effect/legacy skipped"]);
        assert_eq!(unsaid.status(), 2);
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
                "run2: it divided no target: its stage ran no part",
                "run2: divided {}, where run1 divided {\"t/q\"}",
                "run2: effect/legacy never started"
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

    // Requirement: M0.306, evidence out of its form is a red, never passed
    // over. Technique: error guessing -- a line no event, a part named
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
                r#"{"event":"part","part":2}"#.to_owned(),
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
                "run2: its events name its part twice",
                "run2: line 4 names a part without all it is",
                "run2: line 5 divides no target",
                "run2: line 10 starts no job",
                "run2: line 11 ends no job",
                "run2: line 12 says the tests of no target",
                "run2: its events close twice"
            ]
        );
    }

    // Requirement: M0.306, the verdict reads a run's directory, or the
    // directory vm-gate.sh brings a gate's evidence home to, which holds
    // one run. Technique: partition -- a run, one run beneath, none,
    // several. Oracle: the events found, or why not.
    #[test]
    fn a_run_s_events_are_found_in_its_directory_or_the_one_beneath() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let home = directory.path();
        let one = home.join("one/1798083241-1");
        std::fs::create_dir_all(&one).expect("made");
        std::fs::write(one.join("events.jsonl"), "{}\n").expect("written");
        let found = evidence_at(&one).expect("the run's events");
        assert_eq!(
            (found.place, found.events),
            (one.display().to_string(), "{}\n".to_owned())
        );
        assert_eq!(
            evidence_at(&home.join("one"))
                .expect("the run's events")
                .place,
            one.display().to_string()
        );
        let empty = home.join("empty");
        std::fs::create_dir_all(&empty).expect("made");
        let said = |found: Result<super::Evidence, super::Unfound>| {
            found
                .map(|found| found.place)
                .map_err(|why| atomos_error::said(&why))
        };
        assert_eq!(
            said(evidence_at(&empty)),
            Err(format!("{}: no run's events are there", empty.display()))
        );
        let two = home.join("two");
        for run in ["1-1", "2-2"] {
            std::fs::create_dir_all(two.join(run)).expect("made");
            std::fs::write(two.join(run).join("events.jsonl"), "").expect("written");
        }
        assert_eq!(
            said(evidence_at(&two)),
            Err(format!(
                "{}: holds 2 runs' events; name the run: {}, {}",
                two.display(),
                two.join("1-1").display(),
                two.join("2-2").display()
            ))
        );
        assert!(
            said(evidence_at(&home.join("missing")))
                .is_err_and(|why| why.starts_with(&home.join("missing").display().to_string()))
        );
        // A run's events that cannot be read as text are named by their
        // file.
        let unreadable = home.join("unreadable");
        std::fs::create_dir_all(&unreadable).expect("made");
        std::fs::write(unreadable.join("events.jsonl"), b"\xff\n").expect("written");
        assert!(said(evidence_at(&unreadable)).is_err_and(|why| {
            why.starts_with(&format!("{}: ", unreadable.join("events.jsonl").display()))
        }),);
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
    // the verdict holds the runs' index against the checkout's. Technique:
    // partition -- the runs agree with each other, not with the checkout.
    // Oracle: each run named with both indexes.
    #[test]
    fn parts_of_another_index_than_the_checkout_s_are_a_red() {
        let elsewhere = judged(&[passed(1), passed(2)], "i9");
        assert_eq!(
            reds(&elsewhere),
            [
                "run1: it built the index i1, where the checkout judged holds i9",
                "run2: it built the index i1, where the checkout judged holds i9"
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

    // Requirement: M0.306 (review effectparts, 4), the tree a part names is
    // the tree it held to its end: read again as the run closes, an index
    // staged anew beneath it, a working tree that left it, a tree that could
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
                Some(line) => unclosed("run2", &[&lines[..], &[line.to_owned()][..]].concat()),
                None => unclosed("run2", &lines),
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
                closing(Some(r#"{"event":"closed","index":"i2","staged":true}"#))
            ])),
            [
                "run2: its index was i1 at its start and i2 at its end: it ran a tree staged anew \
              beneath it"
            ]
        );
        assert_eq!(
            reds(&verdict_of(&[
                passed(1),
                closing(Some(r#"{"event":"closed","index":"i1","staged":false}"#))
            ])),
            ["run2: its working tree was not its index at its end"]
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
            [
                "run2: its index was i1 at its start and none at its end: it ran a tree staged \
                 anew beneath it",
                "run2: its working tree was not its index at its end"
            ]
        );
    }
}
