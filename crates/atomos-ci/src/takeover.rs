// SPDX-License-Identifier: Apache-2.0

//! A lane's repeat of a run on the very same tree takes over the jobs that
//! passed there, and runs only the others (decision 0275 F4 (a), the
//! coordinator's ruling of 2026-12-24 on archreview-r58 R58-3).
//!
//! The same tree is the driver's own fingerprint of a run ([`fingerprint`]):
//! the name of the tree the working directory holds, and what the jobs
//! read beside it -- the commit checked out, whose history the rules read
//! commit by commit, the tree of the index, which they read rather than
//! the directory, and the day, by which a debt falls due ([`Checkout`]) --
//! the change's base, the tier and how it is kept, whether a skip fails,
//! the part, the machine and the caller's variables of the project's own
//! -- written beside the run's
//! events ([`FILE`]), plain text, so that a person reads what two runs
//! shared. A run asked to take over (`--take-over`, a lane's repeat) finds
//! the newest earlier run of the same fingerprint among the kept runs and
//! takes from it each job that ended `passed` there or was taken over there
//! itself, naming the run it took the job from -- where that run closed on
//! the tree it opened with, so that no job passed on a tree changed beneath
//! it is taken; a job that failed, was
//! skipped or never ended runs again, and a changed byte changes the
//! fingerprint, so that every job runs.
//!
//! Never taken over: a job whose verdict depends on the time, the network
//! or chance ([`takes_over`]) -- the tests, whose steps reach the network
//! and whose properties draw cases; the fuzz targets' runs; the
//! advisories, the toolchain's currency and what is on its way out, which
//! read the day; the contract's calendar; the durations -- and nothing in
//! a run not asked to: a landing's gate, QA's tier and effect, runs whole.

use std::collections::BTreeMap;
use std::path::Path;

use crate::model::Stage;
use crate::plan::{Job, Plan, Work};

/// The file of a run's directory that holds its fingerprint.
pub const FILE: &str = "fingerprint.txt";

/// The event a run's events say a job taken over with.
pub const TAKEN: &str = "taken over";

/// What a run's jobs read of the checkout beside its working tree, and
/// the day they read it on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkout {
    /// The commit checked out, `HEAD`: the history the rules read.
    pub head: String,
    /// The name of the tree the index holds, which the rules read.
    pub index: String,
    /// The day, `YYYY-MM-DD`, by which a debt falls due.
    pub day: String,
}

/// The fingerprint of a run of `plan` on the tree named `tree`, the
/// `checkout` beside it, its base `base` -- the commit the run handed its
/// jobs, none where it handed none: lines of text, each a part of what
/// makes two runs the same. None where the tree has no name
/// ([`crate::history::UNSAID`]), which no run shares.
#[must_use]
pub fn fingerprint(
    plan: &Plan,
    tree: &str,
    checkout: &Checkout,
    base: Option<&str>,
) -> Option<String> {
    if tree == crate::history::UNSAID || tree.is_empty() {
        return None;
    }
    Some(format!(
        "tree {tree}\nhead {}\nindex {}\nday {}\nbase {}\ntier {}\nkept {}\nstrict {}\npart \
         {}\nmachine {}\ninputs\n{}",
        checkout.head,
        checkout.index,
        checkout.day,
        base.unwrap_or("-"),
        plan.tier.word(),
        plan.kept.map_or("-", |kept| kept.word()),
        plan.strict,
        plan.part
            .as_ref()
            .map_or_else(|| "-".to_owned(), ToString::to_string),
        plan.machine.key,
        plan.inputs.said()
    ))
}

/// Whether the verdict of `job` is the tree's alone, so that a run of the
/// same tree may take it over: neither the time, the network nor chance
/// decides it. The rules, rustfmt, the secrets, the style, cargo's builds
/// and lints, the corpus replayed, the bindings, the cryptography's audit,
/// the suites, the graph, the features of the shipped and the files derived
/// from the tree, the doc tests and the documentation's build; and of the
/// shell script's stages, clippy's. Every other is run again: the commit
/// messages, which a message amended alone changes and the tree's name does
/// not, the tests, the fuzz targets, the sanitizers' runs, the advisories
/// (cargo-deny's and cargo-audit's), the toolchain's currency, the list of
/// what is on its way out, the password lists, the flakes, the budgets, the
/// candidate and the script's other stages -- the contract's calendar, the
/// coverage's tests, the effect's machines.
#[must_use]
pub fn takes_over(job: &Job) -> bool {
    match &job.work {
        Work::Rules(_)
        | Work::Format
        | Work::Secrets
        | Work::Style
        | Work::Cargo { .. }
        | Work::Replay
        | Work::Binding
        | Work::Cryptography
        | Work::Suites
        | Work::Docbuild(_) => true,
        Work::Deps(job) => matches!(
            job,
            crate::deps::Job::Graph | crate::deps::Job::Shipped | crate::deps::Job::Derived
        ),
        Work::Legacy { .. } => job.stage == Stage::Clippy,
        Work::Commits { .. }
        | Work::Toolchain
        | Work::PasswordLists
        | Work::Obsolete
        | Work::Tests { .. }
        | Work::Flakes
        | Work::Budgets
        | Work::Candidate
        | Work::Sanitizer(_) => false,
    }
}

/// A job taken over: its ID, and the run it is taken from, by the name of
/// its directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The job's ID, `<stage>/<name>`.
    pub job: String,
    /// The run it passed in.
    pub from: String,
}

/// The jobs of `plan` a run of the fingerprint `fingerprint` takes over
/// from the runs kept in `runs` -- each a directory, named by when it
/// started ([`crate::task`]) -- but `this`, its own: from the newest run of
/// the same fingerprint, each job that passed there, or was taken over
/// there, and that [`takes_over`]; a run that did not close on the tree
/// it opened with, the fingerprint's ([`closed_on`]), shares it with none.
/// None where no run shares it.
#[must_use]
pub fn taken(runs: &Path, this: &str, fingerprint: &str, plan: &Plan) -> Vec<Taken> {
    let Ok(entries) = std::fs::read_dir(runs) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name != this)
        .collect();
    // Newest first: a name begins with the second its run started.
    names.sort_by_key(|name| {
        std::cmp::Reverse((
            name.split('-')
                .next()
                .and_then(|seconds| seconds.parse::<u64>().ok())
                .unwrap_or(0),
            name.clone(),
        ))
    });
    let Some((from, events)) = names.into_iter().find_map(|name| {
        let directory = runs.join(&name);
        let same = std::fs::read_to_string(directory.join(FILE)).ok()? == fingerprint;
        let events = std::fs::read_to_string(directory.join(crate::evidence::EVENTS)).ok()?;
        (same && closed_on(&events, fingerprint)).then_some((name, events))
    }) else {
        return Vec::new();
    };
    let passed = passed(&events, &from);
    plan.jobs
        .iter()
        .filter(|job| takes_over(job))
        .filter_map(|job| {
            passed.get(&job.id()).map(|from| Taken {
                job: job.id(),
                from: from.clone(),
            })
        })
        .collect()
}

/// Whether a run's `events` close on the tree its fingerprint,
/// `fingerprint`, names: a run whose tree changed beneath it, or that
/// never closed, proves nothing of the tree it opened with.
#[must_use]
pub fn closed_on(events: &str, fingerprint: &str) -> bool {
    let Some(tree) = fingerprint
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("tree "))
    else {
        return false;
    };
    events.lines().any(|line| {
        atomos_json::from_str::<atomos_json::Value>(line)
            .is_ok_and(|event| event["event"] == crate::evidence::CLOSED && event["tree"] == tree)
    })
}

/// The jobs a run's `events` say passed, each by the run it passed in: the
/// run itself, named `name`, or the one it took the job over from. A job
/// whose last line says otherwise -- it failed, was skipped or ran again
/// -- is none of them.
#[must_use]
pub fn passed(events: &str, name: &str) -> BTreeMap<String, String> {
    let mut passed = BTreeMap::new();
    for line in events.lines() {
        let Ok(atomos_json::Value::Object(fields)) = atomos_json::from_str(line) else {
            continue;
        };
        let text = |key: &str| fields.get(key).and_then(atomos_json::Value::as_str);
        let (Some(event), Some(job)) = (text("event"), text("job")) else {
            continue;
        };
        match (event, text("outcome"), text("from")) {
            ("ended", Some("passed"), _) => {
                passed.insert(job.to_owned(), name.to_owned());
            }
            ("ended", ..) => {
                passed.remove(job);
            }
            (TAKEN, _, Some(from)) => {
                passed.insert(job.to_owned(), from.to_owned());
            }
            _ => {}
        }
    }
    passed
}

/// The lines of a run's events that say each job of `taken` taken over,
/// and from which run.
#[must_use]
pub fn events(taken: &[Taken]) -> Vec<String> {
    /// The line.
    #[derive(serde::Serialize)]
    struct Line<'a> {
        event: &'static str,
        job: &'a str,
        from: &'a str,
    }
    taken
        .iter()
        .filter_map(|taken| {
            atomos_json::to_string(&Line {
                event: TAKEN,
                job: &taken.job,
                from: &taken.from,
            })
            .ok()
        })
        .collect()
}

/// The lines of [`events`] of `taken` added to the run's events in
/// `directory` after the jobs' own.
///
/// # Errors
///
/// What the file system said where the run's events could not be added to.
#[expect(
    clippy::disallowed_methods,
    reason = "the CI's own record, appended a line at a time on the build host: no state of a machine, in no image (§5d rule 52)"
)]
pub fn written(directory: &Path, taken: &[Taken]) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    if taken.is_empty() {
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(directory.join("events.jsonl"))?;
    for line in events(taken) {
        writeln!(file, "{line}")?;
    }
    Ok(())
}

/// `plan` without the jobs of `taken`: a run of the others alone, no
/// whole tier's run where it took any over -- its times are no whole run's.
#[must_use]
pub fn remaining(plan: &Plan, taken: &[Taken]) -> Plan {
    let mut left = plan.clone();
    left.jobs
        .retain(|job| !taken.iter().any(|taken| taken.job == job.id()));
    left.whole = plan.whole && taken.is_empty();
    left
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Checkout, FILE, Taken, closed_on, events, fingerprint, passed, remaining, taken, takes_over,
    };
    use crate::machine::Machine;
    use crate::model::{Stage, Tier};
    use crate::plan::{Asked, Plan};

    /// The feature tier's plan on a machine of sixty-four cores.
    fn feature() -> Plan {
        let machine = Machine {
            cores: 64,
            memory: 256 * crate::plan::GIB,
            key: "build".to_owned(),
        };
        crate::plan::plan(
            &Asked {
                tier: Some(Tier::Feature),
                ..Asked::default()
            },
            &machine,
            crate::inputs::Inputs::default(),
        )
    }

    /// The checkout of the tests' runs: one commit, one index, one day.
    fn checkout() -> Checkout {
        Checkout {
            head: "c1".to_owned(),
            index: "i1".to_owned(),
            day: "2026-12-29".to_owned(),
        }
    }

    /// The line a run closed on the tree named `tree` with.
    fn closed(tree: &str) -> String {
        format!(r#"{{"event":"closed","tree":"{tree}"}}"#)
    }

    /// A run kept in `runs` as `name`, of `fingerprint`, its events `lines`
    /// and its closing on the fingerprint's tree.
    fn kept(runs: &Path, name: &str, fingerprint: &str, lines: &[String]) {
        let tree = fingerprint
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("tree "))
            .expect("a tree");
        let mut lines = lines.to_vec();
        lines.push(closed(tree));
        kept_as(runs, name, fingerprint, &lines);
    }

    /// A run kept in `runs` as `name`, of `fingerprint`, its events `lines`
    /// alone.
    fn kept_as(runs: &Path, name: &str, fingerprint: &str, lines: &[String]) {
        let directory = runs.join(name);
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::write(directory.join(FILE), fingerprint).expect("written");
        std::fs::write(directory.join("events.jsonl"), lines.join("\n")).expect("written");
    }

    /// The line a job ended with, `outcome`.
    fn ended(job: &str, outcome: &str) -> String {
        format!(r#"{{"event":"ended","job":"{job}","outcome":"{outcome}","seconds":1.0}}"#)
    }

    /// Verifies: REQ-CI-6159. Technique: scenario -- a run of the same
    /// fingerprint in which one job passed, one failed and one was taken
    /// over from a run before it, and a run of another. Oracle:
    /// specification (decision 0275 F4 (a)): the passed job is taken over
    /// from its run, the taken one from the run it passed in; the red job
    /// runs again; nothing of the other fingerprint is taken.
    #[test]
    fn a_repeat_takes_over_what_passed_and_runs_a_red_job_again() {
        let plan = feature();
        let runs = tempfile::tempdir().expect("a directory");
        let print = fingerprint(&plan, "t1", &checkout(), Some("b1")).expect("a fingerprint");
        kept(
            runs.path(),
            "100-1",
            &print,
            &[
                ended("format/rustfmt", "passed"),
                ended("clippy/legacy", "failed"),
                r#"{"event":"taken over","job":"docs/rules","from":"90-7"}"#.to_owned(),
                ended("affected/tests", "passed"),
            ],
        );
        kept(
            runs.path(),
            "200-2",
            &fingerprint(&plan, "t2", &checkout(), Some("b1")).expect("a fingerprint"),
            &[ended("clippy/legacy", "passed")],
        );
        let taken = taken(runs.path(), "300-3", &print, &plan);
        assert_eq!(
            taken,
            [
                Taken {
                    job: "format/rustfmt".to_owned(),
                    from: "100-1".to_owned()
                },
                Taken {
                    job: "docs/rules".to_owned(),
                    from: "90-7".to_owned()
                },
            ]
            .into_iter()
            .filter(|taken| plan.jobs.iter().any(|job| job.id() == taken.job))
            .collect::<Vec<_>>(),
            "the red job and the tests run again"
        );
        assert!(!taken.iter().any(|taken| taken.job == "clippy/legacy"));
        let left = remaining(&plan, &taken);
        assert_eq!(left.jobs.len(), plan.jobs.len() - taken.len());
        assert!(!left.whole, "a run that took jobs over is no whole run");
        assert_eq!(
            events(&taken[..1]),
            [r#"{"event":"taken over","job":"format/rustfmt","from":"100-1"}"#]
        );
    }

    /// Verifies: REQ-CI-6159. Technique: boundary -- the same run's tree
    /// named with one byte more, and a tree with no name. Oracle:
    /// specification: a changed byte changes the fingerprint, so that
    /// every job runs; a tree without a name has none.
    #[test]
    fn a_changed_byte_runs_every_job() {
        let plan = feature();
        let runs = tempfile::tempdir().expect("a directory");
        let print = fingerprint(&plan, "t1", &checkout(), Some("b1")).expect("a fingerprint");
        kept(
            runs.path(),
            "100-1",
            &print,
            &[ended("format/rustfmt", "passed")],
        );
        let changed = fingerprint(&plan, "t1x", &checkout(), Some("b1")).expect("a fingerprint");
        assert_eq!(taken(runs.path(), "300-3", &changed, &plan), []);
        let rebased = fingerprint(&plan, "t1", &checkout(), Some("b2")).expect("a fingerprint");
        assert_eq!(taken(runs.path(), "300-3", &rebased, &plan), []);
        assert_eq!(
            fingerprint(&plan, crate::history::UNSAID, &checkout(), None),
            None
        );
        assert_eq!(taken(&runs.path().join("none"), "1-1", &print, &plan), []);
        // Another commit of the same tree, another index, another day.
        for other in [
            Checkout {
                head: "c2".to_owned(),
                ..checkout()
            },
            Checkout {
                index: "i2".to_owned(),
                ..checkout()
            },
            Checkout {
                day: "2026-12-30".to_owned(),
                ..checkout()
            },
        ] {
            let other = fingerprint(&plan, "t1", &other, Some("b1")).expect("a fingerprint");
            assert_eq!(taken(runs.path(), "300-3", &other, &plan), [], "{other}");
        }
    }

    /// Verifies: REQ-CI-6159. Technique: state transition of the run
    /// taken from -- closed on its tree, on another, never closed, no
    /// events at all. Oracle: decision 0424 point 1's reading of a run: a
    /// run whose tree changed beneath it proves nothing of the tree it
    /// opened with, so that nothing is taken from it, nor from a run that
    /// never closed.
    #[test]
    fn nothing_is_taken_from_a_run_that_did_not_close_on_its_tree() {
        let plan = feature();
        let print = fingerprint(&plan, "t1", &checkout(), Some("b1")).expect("a fingerprint");
        let passed = [ended("format/rustfmt", "passed")];
        assert!(closed_on(
            &[passed[0].clone(), closed("t1")].join("\n"),
            &print
        ));
        assert!(!closed_on(&closed("t1"), "no tree"));
        for lines in [
            vec![passed[0].clone(), closed("t2")],
            vec![passed[0].clone(), "no event".to_owned()],
        ] {
            let runs = tempfile::tempdir().expect("a directory");
            kept_as(runs.path(), "100-1", &print, &lines);
            assert_eq!(taken(runs.path(), "300-3", &print, &plan), [], "{lines:?}");
        }
        let runs = tempfile::tempdir().expect("a directory");
        let run = runs.path().join("100-1");
        std::fs::create_dir_all(&run).expect("made");
        std::fs::write(run.join(FILE), &print).expect("written");
        assert_eq!(taken(runs.path(), "300-3", &print, &plan), []);
    }

    /// Verifies: REQ-CI-6159. Technique: equivalence partitioning over
    /// every job of the feature and the release tiers. Oracle:
    /// specification: no job whose verdict the time, the network or chance
    /// decides is taken over -- the tests, the fuzz targets, the
    /// sanitizers, the advisories, the contract, the coverage, the effect
    /// -- and the deterministic ones are.
    #[test]
    fn no_job_of_time_network_or_chance_is_taken_over() {
        let plan = feature();
        let taking: Vec<String> = plan
            .jobs
            .iter()
            .filter(|job| takes_over(job))
            .map(crate::plan::Job::id)
            .collect();
        for never in [
            "commit/messages",
            "affected/tests",
            "mechanism/tests",
            "contract/legacy",
            "coverage/legacy",
            "deps/audit",
            "deps/deny",
        ] {
            assert!(!taking.iter().any(|id| id == never), "{never}: {taking:?}");
        }
        assert!(taking.iter().any(|id| id == "format/rustfmt"), "{taking:?}");
        assert!(taking.iter().any(|id| id == "clippy/legacy"), "{taking:?}");
        assert!(
            plan.jobs
                .iter()
                .filter(|job| matches!(job.stage, Stage::Fuzz | Stage::Effect | Stage::Flakes))
                .all(|job| !takes_over(job))
        );
        let sanitizers = crate::plan::plan(
            &Asked {
                tier: Some(Tier::Release),
                stages: vec![Stage::Sanitizers],
                ..Asked::default()
            },
            &plan.machine,
            crate::inputs::Inputs::default(),
        );
        assert_ne!(sanitizers.jobs.len(), 0);
        assert!(sanitizers.jobs.iter().all(|job| !takes_over(job)));
    }

    /// Verifies: REQ-CI-6159. Technique: scenario -- a job that passed and
    /// then ended otherwise in one run's events, among lines of no job's.
    /// Oracle: specification: the job's last end is its verdict; a line
    /// that is no job's, or no JSON, names none.
    #[test]
    fn a_job_s_last_end_is_what_is_taken_over() {
        let events = [ended("a/b", "passed"), ended("a/b", "failed")].join("\n");
        assert!(passed(&events, "1-1").is_empty());
        let events = [
            ended("a/b", "failed"),
            ended("a/b", "passed"),
            "no event".to_owned(),
            r#"{"event":"opened","tree":"t"}"#.to_owned(),
            r#"{"event":"started","job":"a/b"}"#.to_owned(),
        ]
        .join("\n");
        assert_eq!(passed(&events, "1-1")["a/b"], "1-1");
        assert_eq!(passed(&events, "1-1").len(), 1);
    }

    /// Verifies: REQ-CI-6159. Technique: equivalence partitioning -- no
    /// job taken over, two, a run with no events to append to. Oracle:
    /// specification: the run's events hold a line for each job taken
    /// over, after its own; nothing is written where none is; a run whose
    /// events are gone is an error, never a file made anew.
    #[test]
    fn the_jobs_taken_over_are_lines_of_the_run_s_events() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let run = directory.path();
        std::fs::write(run.join("events.jsonl"), "{}\n").expect("written");
        let taken = [
            Taken {
                job: "a/b".to_owned(),
                from: "1-1".to_owned(),
            },
            Taken {
                job: "c/d".to_owned(),
                from: "2-2".to_owned(),
            },
        ];
        super::written(run, &[]).expect("nothing written");
        assert_eq!(
            std::fs::read_to_string(run.join("events.jsonl")).expect("read"),
            "{}\n"
        );
        super::written(run, &taken).expect("written");
        assert_eq!(
            std::fs::read_to_string(run.join("events.jsonl")).expect("read"),
            format!("{{}}\n{}\n", events(&taken).join("\n"))
        );
        assert!(super::written(&run.join("gone"), &taken).is_err());
    }
}
