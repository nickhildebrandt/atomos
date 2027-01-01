// SPDX-License-Identifier: Apache-2.0

//! The tests of `cargo xtask`'s commands: each read from its words, run,
//! and said. Apart from the commands so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::time::{Duration, SystemTime};

use atomos_output::Output;

use super::{
    Command, Error, Misused, NO_BUS, bound_of, drivers_unheld, failures_of, how, outcome_said,
    read_command, read_setup, setup_failures, summarised, summary_of, unnamed_said,
    unread_by_either, whole, withheld_into, withhold,
};
use crate::fix::{Chosen, fixed};
use crate::machine::Machine;
use crate::model::{Stage, Tier};
use crate::plan::{self, Asked, GIB};
use crate::run::{Done, Outcome};
use crate::times::Said;

/// Verifies: REQ-CI-780. Technique: partition -- a run whose objects
/// have a place of the person's own, and one with none. Oracle: Git's
/// tree name of the checkout, and `-`, no tree's, which no later run
/// shares.
#[test]
fn a_run_s_tree_is_named_where_its_objects_have_a_place() {
    let (output, _kept) = Output::kept(false);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = &directory.path().join("repository");
    std::fs::create_dir(root).expect("made");
    std::fs::write(root.join("a"), "a\n").expect("written");
    atomos_testkit::repository::made(root, &[]);
    let none = atomos_directories::Directories::of(|_| None);
    assert_eq!(super::tree_of(root, &none, &output), "-");
    let home = directory.path().join("cache");
    let cache = atomos_directories::Directories::of(|variable| {
        (variable == atomos_directories::Variable::CacheHome).then(|| home.as_os_str().to_owned())
    });
    let named = super::tree_of(root, &cache, &output);
    assert_eq!(named.len(), 40, "{named}");
    assert!(
        named.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{named}"
    );
}

/// Verifies: REQ-CI-778. Technique: error guessing -- the coverage's
/// task named with nothing to judge. Oracle: the task's usage, and the
/// status a usage error ends with.
#[test]
fn the_coverage_task_is_the_driver_s() {
    let (output, kept) = Output::kept(false);
    assert_eq!(
        super::dispatch(
            ["xtask", "coverage"].map(super::OsString::from).to_vec(),
            &output
        ),
        std::process::ExitCode::from(super::USAGE)
    );
    assert!(
        kept.status()
            .starts_with("error: coverage takes the exports"),
        "{}",
        kept.status()
    );
}

/// What [`the_entry_shows_its_task_on_the_process_s_own_streams`] starts
/// its child with: it runs the program's entry.
const ENTERING: &str = "ATOMOS_CI_TEST_ENTERING";

/// Verifies: REQ-CI-6115. Technique: scenario, in a child of the test's
/// own whose standard error is read. Oracle: CONTRIBUTING §6b -- the
/// program's entry makes the process's one display, of its own streams,
/// so a command line that names no task has its usage error there and
/// ends with the status a usage error ends with.
#[test]
fn the_entry_shows_its_task_on_the_process_s_own_streams() {
    if std::env::var_os(ENTERING).is_some() {
        let exit = super::main(["xtask"].map(super::OsString::from).to_vec());
        assert_eq!(exit, std::process::ExitCode::from(super::USAGE));
        return;
    }
    let said = atomos_testkit::run::test_output(
        "task::tests::the_entry_shows_its_task_on_the_process_s_own_streams",
        ENTERING,
        "1",
        atomos_testkit::timeout::Timeout::Start,
    )
    .expect("the child ran");
    let shown = String::from_utf8_lossy(&said.stderr);
    assert!(said.status.success(), "{shown}");
    assert!(shown.contains("error: no task named\n"), "{shown}");
    let first = super::usage();
    let first = first.lines().next().expect("the usage's first line");
    assert!(shown.contains(first), "{shown}");
}

/// Verifies: REQ-CI-6115. Technique: partition -- the harness's task with
/// words and without, another task, and no task. Oracle: CONTRIBUTING §6b
/// -- the fluidity harness, which makes its own display, is handed its
/// words before the process's one is made; every other command line is
/// the display's.
#[test]
fn the_harness_alone_is_handed_its_words_before_a_display_is_made() {
    let words = |line: &[&str]| {
        super::harness_words(&line.iter().map(super::OsString::from).collect::<Vec<_>>())
    };
    assert_eq!(
        words(&["xtask", "frametrace", "run", "--verbose"]),
        Some(vec!["run".to_owned(), "--verbose".to_owned()])
    );
    assert_eq!(words(&["xtask", "frametrace"]), Some(Vec::new()));
    assert_eq!(words(&["xtask", "ci", "frametrace"]), None);
    assert_eq!(words(&["xtask"]), None);
    assert_eq!(words(&[]), None);
}

/// Verifies: REQ-CI-6115. Technique: error guessing -- the harness's task
/// handed a display. Oracle: CONTRIBUTING §6b -- the task that makes its
/// own display is the entry's alone, so a display handed it shows it as no
/// task, and nothing runs that would make a second.
#[test]
fn a_display_handed_the_harness_s_task_shows_it_as_no_task() {
    let (output, kept) = Output::kept(false);
    assert_eq!(
        super::dispatch(
            ["xtask", "frametrace", "help"]
                .map(super::OsString::from)
                .to_vec(),
            &output
        ),
        std::process::ExitCode::from(super::USAGE)
    );
    assert!(
        kept.status()
            .starts_with("error: unknown task: frametrace\n"),
        "{}",
        kept.status()
    );
    assert_eq!(kept.answered(), "");
}

#[test]
fn a_file_withheld_keeps_its_text_without_the_secrets_the_scan_finds() {
    // Technique: equivalence classes of a file (a secret in it, none,
    // none to read). Oracle: the redaction of evidence itself, the path
    // said where nothing could be read, and the task's failure then.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (from, to) = (directory.path().join("said"), directory.path().join("kept"));
    let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
    std::fs::write(&from, format!("| a table |\nit printed {token}\n")).expect("written");
    withheld_into(&from, &to).expect("withheld");
    assert_eq!(
        std::fs::read_to_string(&to).expect("kept"),
        "| a table |\nit printed <withheld>\n"
    );
    std::fs::write(&from, "nothing to withhold\n").expect("written");
    withheld_into(&from, &to).expect("withheld");
    assert_eq!(
        std::fs::read_to_string(&to).expect("kept"),
        "nothing to withhold\n"
    );
    let missing = directory.path().join("missing");
    let why = atomos_error::said(&withheld_into(&missing, &to).expect_err("nothing to read"));
    assert!(
        why.starts_with(&format!("{} could not be read: ", missing.display())),
        "{why}"
    );
    // What the task says, kept: the test reads what it wrote.
    let (output, kept) = Output::kept(false);
    let ended = withhold(
        &[missing.display().to_string(), to.display().to_string()],
        &output,
    );
    assert_eq!(
        format!("{ended:?}"),
        format!("{:?}", std::process::ExitCode::FAILURE)
    );
    assert!(
        kept.status()
            .starts_with(&format!("error: {} could not be read: ", missing.display())),
        "{}",
        kept.status()
    );
    let ended = withhold(
        &[from.display().to_string(), to.display().to_string()],
        &output,
    );
    assert_eq!(
        format!("{ended:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
}

#[test]
fn the_driver_closes_both_buses_at_the_testkit_s_own_closed_address() {
    // One address, named twice: atomos-ci depends on the testkit only
    // for its tests.
    assert_eq!(NO_BUS, atomos_testkit::bus::CLOSED);
}

#[test]
fn the_driver_tells_its_jobs_their_run_s_directory_by_the_name_the_tests_read() {
    // One name, said twice: the tests read it by the testkit's, which
    // atomos-ci depends on for its tests alone.
    assert_eq!(crate::inputs::RUN, atomos_testkit::driver_run::VARIABLE);
}

/// The plan of `asked` on a machine of 4 cores and 8 GiB.
fn planned(asked: &Asked) -> plan::Plan {
    plan::plan(
        asked,
        &Machine {
            cores: 4,
            memory: 8 * GIB,
            key: "builder".to_owned(),
        },
        crate::inputs::Inputs::default(),
    )
}

/// Verifies: REQ-CI-6108. Technique: partition of the machine's history
/// -- none, one that cannot be read -- of the tier -- the feature tier,
/// a whole commit tier -- and of the wait for a quiet machine -- some,
/// none -- of the bound a gate holds a run to. Oracle: decision 0144's
/// point 4 -- a job with no runs is given its stage's unmeasured bound --
/// and the bound's definition, every job run to its deadline one after
/// another, a stage that compiles nothing twice (decision 0358), the
/// mutation stage's sized by its units; and a whole commit tier once more
/// after the wait, where there is one.
#[test]
fn a_run_s_bound_is_its_jobs_deadlines_together() {
    let root = tempfile::tempdir().expect("a directory");
    let history = tempfile::tempdir().expect("a directory");
    let once = |plan: &crate::plan::Plan| {
        plan.jobs
            .iter()
            .map(|job| {
                let unmeasured = crate::deadline::bounds_of(
                    job.stage,
                    &crate::deadline::Work::asked(plan.tier, |_| None),
                )
                .unmeasured;
                if job.stage.compiles() {
                    unmeasured
                } else {
                    unmeasured * 2
                }
            })
            .fold(Duration::ZERO, Duration::saturating_add)
    };
    let wait = super::QUIET_WITHIN;
    let feature = planned(&Asked {
        tier: Some(Tier::Feature),
        ..Asked::default()
    });
    assert!(feature.jobs.iter().any(|job| job.stage == Stage::Mutation));
    assert!(feature.jobs.iter().any(|job| !job.stage.compiles()));
    // No whole commit tier: no run again on a quiet machine.
    for again in [None, Some(wait)] {
        assert_eq!(
            bound_of(&feature, root.path(), history.path(), again).expect("a bound"),
            once(&feature)
        );
    }
    let commit = planned(&Asked {
        tier: Some(Tier::Commit),
        ..Asked::default()
    });
    assert!(commit.whole);
    assert_eq!(
        bound_of(&commit, root.path(), history.path(), Some(wait)).expect("a bound"),
        once(&commit) * 2 + wait
    );
    assert_eq!(
        bound_of(&commit, root.path(), history.path(), None).expect("a bound"),
        once(&commit)
    );
    // A history that cannot be read: a directory where its file stands.
    std::fs::create_dir(history.path().join(super::STAGES)).expect("made");
    assert!(bound_of(&feature, root.path(), history.path(), None).is_err());
}

/// A job that ran three minutes, and spent ten seconds of the
/// processor, as `outcome` says.
fn done(outcome: Outcome) -> Done {
    Done {
        outcome,
        ran: Some((SystemTime::now(), Duration::from_mins(3))),
        processor: Some(Duration::from_secs(10)),
        work: None,
        foreign: Vec::new(),
        not_started: Vec::new(),
    }
}

#[test]
fn a_run_s_status_is_its_signal_s_its_failure_s_its_time_s_or_its_skips() {
    let (output, _kept) = Output::kept(false);
    let directory = std::path::Path::new("/run/ci");
    let whole = planned(&Asked::default());
    let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let quiet = Said::default();
    let status = |plan: &plan::Plan, done: &[Done], said: &Said, signal: i32| {
        format!(
            "{:?}",
            summarised(
                plan,
                (done, &[]),
                &output,
                (said, signal, Duration::from_mins(4)),
                (directory, &[]),
            )
        )
    };
    let code = |code: u8| code.to_string();
    // What the times say and fails nothing passes.
    let said = Said {
        notes: vec!["the commit tier spent 80.0 s of the processor: a debt".to_owned()],
        failures: Vec::new(),
        over: false,
    };
    assert_eq!(status(&whole, &passed, &said, 0), code(0));
    // A time that fails the run fails a run whose every job passed.
    let failing = Said {
        notes: Vec::new(),
        failures: vec!["format: 105.0 s of the processor".to_owned()],
        over: false,
    };
    assert_eq!(status(&whole, &passed, &failing, 0), code(1));
    assert_eq!(status(&whole, &passed, &quiet, 15), code(143));
    let mut ended = passed.clone();
    ended[1] = done(Outcome::Cancelled);
    ended[2] = Done {
        outcome: Outcome::NotRun,
        ran: None,
        processor: None,
        work: None,
        foreign: Vec::new(),
        not_started: Vec::new(),
    };
    ended[3] = done(Outcome::Failed("it ended with status 1".to_owned()));
    assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
    // A job cancelled, or never run, with no signal to the run and no
    // failure: no pass, and no skip either.
    ended[3] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
    assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
    ended[2] = done(Outcome::Passed);
    assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
    ended[1] = done(Outcome::Passed);
    // A skip alone: the run is incomplete, its own code (decision 0424).
    assert_eq!(
        status(&whole, &ended, &quiet, 0),
        code(crate::task::INCOMPLETE)
    );
    let strict = planned(&Asked {
        strict: true,
        ..Asked::default()
    });
    assert_eq!(status(&strict, &ended, &quiet, 0), code(1));
    // What a run leaves out by ci/obsolete.tsv changes no status: each
    // job's own outcome says it (REQ-CI-617).
    let feature = planned(&Asked {
        tier: Some(Tier::Feature),
        ..Asked::default()
    });
    let all_passed: Vec<Done> = feature.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let left = [atomos_conformance::obsolete::Left {
        test: "tests::old_case".to_owned(),
        program: "a/lib/a".to_owned(),
        name: "a/lib/a/tests::old_case".to_owned(),
        decision: "D-20261224-0210".to_owned(),
        row: "M0.1".to_owned(),
        until: atomos_conformance::Day::from_unix_days(20_810),
    }];
    assert_eq!(
        format!(
            "{:?}",
            summarised(
                &feature,
                (&all_passed, &[]),
                &output,
                (&quiet, 0, Duration::from_mins(4)),
                (directory, &left)
            )
        ),
        code(0)
    );
    let mut one_failed = all_passed;
    one_failed[0] = done(Outcome::Failed("it ended with status 1".to_owned()));
    assert_eq!(
        format!(
            "{:?}",
            summarised(
                &feature,
                (&one_failed, &[]),
                &output,
                (&quiet, 0, Duration::from_mins(4)),
                (directory, &left)
            )
        ),
        code(1)
    );
}

/// Verifies: REQ-CI-603, REQ-CI-604, decision 0424 point 4. Technique:
/// state transitions over a run's outcomes, one job's end changed at a
/// time -- every job passed, a quarantined job, a skip beside it, a skip
/// inside the quarantined job, a strict run, and two failures at once.
/// Oracle: 0259 §9 (a quarantined failure exits 2, never 0) and decision
/// 0424 (exit codes of one meaning each: 2 every failure classified alone,
/// 4 a check did not run, outranking 2; 1 a failure).
#[test]
fn a_quarantined_job_exits_2_a_skip_4_and_every_failure_is_said() {
    let (output, _kept) = Output::kept(false);
    let directory = std::path::Path::new("/run/ci");
    let whole = planned(&Asked::default());
    let status = |plan: &plan::Plan, done: &[Done]| {
        format!(
            "{:?}",
            summarised(
                plan,
                (done, &[]),
                &output,
                (&Said::default(), 0, Duration::from_mins(4)),
                (directory, &[]),
            )
        )
    };
    let code = |code: u8| code.to_string();
    let held = |skips: &[&str]| {
        done(Outcome::Quarantined {
            tests: vec!["a b c: failed 2 of 5 runs".to_owned()],
            skips: skips.iter().map(|skip| (*skip).to_owned()).collect(),
        })
    };
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    assert_eq!(status(&whole, &ended), code(0));
    ended[1] = held(&[]);
    assert_eq!(status(&whole, &ended), code(crate::task::CLASSIFIED));
    ended[2] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
    assert_eq!(status(&whole, &ended), code(crate::task::INCOMPLETE));
    // A skip within the quarantined job is a skip all the same.
    ended[2] = done(Outcome::Passed);
    ended[1] = held(&["no vale"]);
    assert_eq!(status(&whole, &ended), code(crate::task::INCOMPLETE));
    // The skip alone, nothing classified: incomplete.
    ended[1] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
    assert_eq!(status(&whole, &ended), code(crate::task::INCOMPLETE));
    ended[1] = held(&[]);
    let strict = planned(&Asked {
        strict: true,
        ..Asked::default()
    });
    assert_eq!(status(&strict, &ended), code(1));
    ended[2] = done(Outcome::Failed("it ended with status 1".to_owned()));
    ended[3] = done(Outcome::Failed("it ended with status 2".to_owned()));
    assert_eq!(status(&whole, &ended), code(1));
    let empty = Outcome::Quarantined {
        tests: Vec::new(),
        skips: Vec::new(),
    };
    assert_eq!(empty.word(), "quarantined");
    assert_eq!(empty.failure(), None);
    assert_eq!(
        how(&held(&[]).outcome),
        "failed sometimes, 1 test(s) in quarantine"
    );
    assert_eq!(
        how(&held(&["no vale"]).outcome),
        "failed sometimes, 1 test(s) in quarantine, 1 skipped"
    );
}

/// Verifies: REQ-CI-801. Technique: scenario -- a run whose test job
/// failed with a red its judging found the base's, beside a job that
/// passed. Oracle: the rule that a red of the base is said and counted
/// and never makes a job green: the job's row says it failed, a
/// section counts each such red by its stage, and the run exits 1.
#[test]
fn a_red_of_the_base_is_counted_in_its_section_and_the_run_fails() {
    let (output, _kept) = Output::kept(false);
    let whole = planned(&Asked::default());
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    ended[1] = Done {
        foreign: vec!["a b c: failed 5 of 5 runs here".to_owned()],
        ..done(Outcome::Failed("it ended with status 1".to_owned()))
    };
    let (summary, _, _) = summary_of(&whole, &ended, &[]);
    let text = format!("{summary:?}");
    assert!(
        text.contains(
            "1 failed test(s) fail on the base too, of the same cause: the base's red, their \
             jobs failed all the same"
        ) && text.contains(&format!(
            "{}: a b c: failed 5 of 5 runs here",
            whole.jobs[1].stage
        )),
        "{text}"
    );
    assert_eq!(
        format!(
            "{:?}",
            summarised(
                &whole,
                (&ended, &[]),
                &output,
                (&Said::default(), 0, Duration::from_mins(4)),
                (std::path::Path::new("/run/ci"), &[]),
            )
        ),
        "1"
    );
}

/// Verifies: REQ-CI-6193. Technique: equivalence partitioning -- a run
/// whose every job started each of its programs, and one whose test job
/// its run ended before two of them started (foldtrainsys2's coverage run
/// of 2026-12-29: 4 of its 4 programs not started). Oracle: the
/// requirement -- each program not started is named by its stage, never
/// counted as passed, and the run fails as its job did.
#[test]
fn each_program_a_job_never_started_is_said_in_its_section_of_the_summary() {
    let whole = planned(&Asked::default());
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let heading = "test program(s) not started: none of their tests passed or failed";
    let (summary, _, _) = summary_of(&whole, &ended, &[]);
    assert!(!format!("{summary:?}").contains(heading), "{summary:?}");
    ended[1] = Done {
        not_started: vec![
            "atomos-etcd model".to_owned(),
            "atomos-replication model".to_owned(),
        ],
        ..done(Outcome::Failed("it ended with status 1".to_owned()))
    };
    let (summary, _, _) = summary_of(&whole, &ended, &[]);
    let text = format!("{summary:?}");
    let stage = &whole.jobs[1].stage;
    assert!(
        text.contains(&format!("2 {heading}"))
            && text.contains(&format!("{stage}: atomos-etcd model"))
            && text.contains(&format!("{stage}: atomos-replication model")),
        "{text}"
    );
}

/// Verifies: REQ-CI-604, REQ-CI-603. Technique: decision table of a
/// run's summary -- two jobs failed in a run that kept going, then a
/// skip beside a job in quarantine. Oracle: archreview-r27 point 5
/// (with `--keep-going` every failure is said) and 0259 §9 (a
/// quarantined failure counted apart from a skip).
#[test]
fn every_failure_is_said_and_a_skip_and_a_quarantine_each_have_their_section() {
    let whole = planned(&Asked::default());
    let directory = std::path::Path::new("/run/ci");
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    ended[1] = done(Outcome::Failed("it ended with status 1".to_owned()));
    ended[3] = done(Outcome::Failed("it ended with status 2".to_owned()));
    let said = failures_of(&whole, &ended, directory);
    assert_eq!(said.len(), 2, "{said:?}");
    for (said, (job, why)) in said.iter().zip([(1, "status 1"), (3, "status 2")]) {
        assert!(
            said.starts_with(&format!(
                "the pipeline failed at {}: it ended with {why}; its log is above, and in \
                 /run/ci; rerun it alone with: cargo xtask ci {}",
                whole.jobs[job].id(),
                whole.jobs[job].stage
            )),
            "{said}"
        );
    }
    ended[1] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
    ended[3] = done(Outcome::Quarantined {
        tests: vec!["a b c: failed 2 of 5 runs".to_owned()],
        skips: Vec::new(),
    });
    assert_eq!(failures_of(&whole, &ended, directory), Vec::<String>::new());
    let (summary, skipped, quarantined) = summary_of(&whole, &ended, &[]);
    assert_eq!(skipped, [format!("{}: no vale", whole.jobs[1].stage)]);
    assert_eq!(
        quarantined,
        [format!(
            "{}: a b c: failed 2 of 5 runs",
            whole.jobs[3].stage
        )]
    );
    let text = format!("{summary:?}");
    assert!(text.contains("1 check(s) did not run"), "{text}");
    assert!(
        text.contains("1 test(s) in quarantine failed sometimes"),
        "{text}"
    );
    assert!(text.contains("The commit tier"), "{text}");
    // A run of stages named is titled so.
    let named = planned(&Asked {
        stages: vec![Stage::Commit],
        ..Asked::default()
    });
    let passed: Vec<Done> = named.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let (summary, skipped, quarantined) = summary_of(&named, &passed, &[]);
    assert!(
        format!("{summary:?}").contains("The stages named"),
        "{summary:?}"
    );
    assert!(skipped.is_empty() && quarantined.is_empty());
}

/// Verifies: REQ-CI-593 (§5d rule 51). Technique: decision table (the
/// jobs passed or signalled, a place unread or none). Oracle:
/// specification -- a place the run could not read for its kept cases
/// fails a run whose jobs all passed (fail closed); a signal is still
/// the run's status.
#[test]
fn a_place_the_run_could_not_read_for_its_kept_cases_fails_it() {
    let (output, _kept) = Output::kept(false);
    let directory = std::path::Path::new("/run/ci");
    let whole = planned(&Asked::default());
    let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let unread = ["crates/a/tests: Permission denied (os error 13)".to_owned()];
    let quiet = Said::default();
    let status = |unread: &[String], signal: i32| {
        format!(
            "{:?}",
            summarised(
                &whole,
                (&passed, unread),
                &output,
                (&quiet, signal, Duration::from_mins(4)),
                (directory, &[])
            )
        )
    };
    let code = |code: u8| code.to_string();
    assert_eq!(status(&[], 0), code(0));
    assert_eq!(status(&unread, 0), code(1));
    assert_eq!(status(&unread, 15), code(143));
}

/// Verifies: REQ-CI-593 (§5d rule 51). Technique: partition -- a place
/// only the first run could not read, one only the second, and one both.
/// Oracle: specification -- decision 0358's second run of a slow stage
/// adds what it could not read to the first's, so that it fails the run
/// as the first's would; each place once.
#[test]
fn a_place_a_second_run_could_not_read_is_the_run_s_too() {
    let place = |name: &str| format!("crates/{name}/tests: Permission denied (os error 13)");
    assert_eq!(
        unread_by_either(vec![place("a"), place("b")], vec![place("b"), place("c")]),
        [place("a"), place("b"), place("c")]
    );
    assert_eq!(
        unread_by_either(Vec::new(), Vec::new()),
        Vec::<String>::new()
    );
}

// Requirement: a run whose driver cannot find its own program, which
// its jobs of its own run as, fails before any job, naming it (review
// finding 7 of 2026-12-23), as the reaper does. Technique: error
// guessing (no /proc in a sandbox). Oracle: the error's words.
#[test]
fn a_driver_that_cannot_find_its_own_program_fails_naming_it() {
    let lost = super::found(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
    assert_eq!(
        lost.map_err(|error| error.to_string()),
        Err("the driver's own program could not be found (/proc/self/exe)".to_owned())
    );
    let here = std::path::PathBuf::from("/usr/bin/atomos-xtask");
    assert_eq!(super::found(Ok(here.clone())).ok(), Some(here));
}

// Requirement: the driver's own jobs are programs whose status says
// how they came out (crate::run): a pass 0, a failure 1 with its reason
// said, an end the run asked for 128 and its signal. Technique:
// partition over the outcomes. Oracle: the status every job of the run
// is read by (crate::run's outcome of a program).
#[test]
fn a_job_of_the_driver_s_own_ends_with_the_status_of_its_outcome() {
    let (output, _kept) = Output::kept(false);
    let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    let status =
        |outcome: Outcome| format!("{:?}", outcome_said(&output, &outcome, None, (None, None)));
    assert_eq!(status(Outcome::Passed), code(0));
    assert_eq!(
        status(Outcome::Failed(
            "1 finding(s) of the repository's rules".to_owned()
        )),
        code(1)
    );
    assert_eq!(status(Outcome::NotRun), code(1));
    // No signal noted in the test's process: 128 and nought.
    assert_eq!(status(Outcome::Cancelled), code(128));
    // A skip is said where the run asks, as a stage of the shell script
    // says one, a line each; with nowhere to say it, a failure.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let skips = directory.path().join("rules.skips");
    let skipped = Outcome::Skipped(vec!["a page due again".to_owned(), "another".to_owned()]);
    assert_eq!(
        format!(
            "{:?}",
            outcome_said(&output, &skipped, Some(&skips), (None, None))
        ),
        code(2)
    );
    assert_eq!(
        std::fs::read_to_string(&skips).expect("said"),
        "a page due again\nanother\n"
    );
    assert_eq!(status(skipped.clone()), code(1));
    assert_eq!(
        format!(
            "{:?}",
            outcome_said(
                &output,
                &skipped,
                Some(&directory.path().join("none/skips")),
                (None, None)
            )
        ),
        code(1)
    );
}

// Requirement: a job of the driver's own is told the run it is a job
// of by the run's environment, and runs only within one (decision
// 0200; every job a program). Technique: equivalence partitions (a
// run's variables, one missing, a tier that is none). Oracle: the
// variables the run sets (crate::task's pipeline).
#[test]
fn a_job_of_the_driver_s_own_is_told_its_run_by_the_run_s_environment() {
    let run = |tier: &str, strict: Option<&str>| {
        let (tier, strict) = (tier.to_owned(), strict.map(str::to_owned));
        super::Within::of(move |name| match name {
            "ATOMOS_CI_TIER" => Some(tier.clone().into()),
            "ATOMOS_CI_STRICT" => strict.clone().map(Into::into),
            "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
            "ATOMOS_CI_HISTORY" => Some("/history".into()),
            "ATOMOS_CI_DRIVER" => Some("/driver".into()),
            crate::inputs::JOB_CORES => Some("4".into()),
            _ => None,
        })
    };
    assert_eq!(
        run("feature", Some("1")).expect("within a run"),
        super::Within {
            tier: Tier::Feature,
            strict: true,
            run: std::path::PathBuf::from("/run/1-2"),
            history: std::path::PathBuf::from("/history"),
            driver: std::path::PathBuf::from("/driver"),
            base: None,
            cores: Some(4),
            record: None,
            built_only: false,
        }
    );
    // The base the caller gave the run, which every job inherits.
    let based = super::Within::of(|name| match name {
        "ATOMOS_CI_TIER" => Some("commit".into()),
        "ATOMOS_CI_STRICT" => Some("0".into()),
        "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
        "ATOMOS_CI_HISTORY" => Some("/history".into()),
        "ATOMOS_CI_DRIVER" => Some("/driver".into()),
        crate::base::VARIABLE => Some("develop".into()),
        crate::mutation::recorded::RECORD => Some("/gate/record".into()),
        _ => None,
    });
    let based = based.expect("within a run");
    assert_eq!(based.base.as_deref(), Some("develop"));
    // The gate's record of verdicts, which the mutation job is handed.
    assert_eq!(
        based.record.as_deref(),
        Some(std::path::Path::new("/gate/record"))
    );
    assert!(!run("commit", Some("0")).expect("within a run").strict);
    let unrun = |within: Result<super::Within, Error>| {
        within.map_err(|error| atomos_error::said(&error)).err()
    };
    assert_eq!(
        unrun(run("commit", None)).as_deref(),
        Some("a job of the driver's own runs within a run, which sets ATOMOS_CI_STRICT")
    );
    assert_eq!(
        unrun(run("nightly", Some("0"))).as_deref(),
        Some("a job of the driver's own runs within a run, which sets ATOMOS_CI_TIER")
    );
    // What is no job of the driver's own is refused, naming itself.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let within = run("commit", Some("0")).expect("within a run");
    assert_eq!(
        super::ran(
            &plan::Work::Cargo {
                arguments: Vec::new()
            },
            directory.path(),
            log,
            &within
        ),
        (
            Outcome::Failed("Cargo { arguments: [] } is no job of the driver's own".to_owned()),
            None
        )
    );
    // The budgets' job is the stage's own: in a directory of no table it
    // fails at once, naming the table, counts no work, and keeps its run in
    // the run's history.
    let log = std::fs::File::create(directory.path().join("budgets")).expect("made");
    let within = super::Within {
        history: directory.path().join("history"),
        ..within
    };
    let (budgets, counted) = super::ran(&plan::Work::Budgets, directory.path(), log, &within);
    assert!(
        matches!(&budgets, Outcome::Failed(why) if why.starts_with("budgets: ci/budgets.tsv could not be read")),
        "{budgets:?}"
    );
    assert_eq!(counted, None);
    // A sanitizer's job is the driver's own: over a repository of no
    // commit it fails, naming the revision it lacks.
    let repository = tempfile::tempdir().expect("a directory of the test's own");
    atomos_testkit::repository::made(repository.path(), &[]);
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let (outcome, counted) = super::ran(
        &plan::Work::Sanitizer(crate::sanitizers::selection::Sanitizer::Thread),
        repository.path(),
        log,
        &within,
    );
    assert!(
        matches!(&outcome, Outcome::Failed(why) if why.starts_with("git names no revision")),
        "{outcome:?}"
    );
    assert_eq!(counted, None);
    assert!(within.history.join(crate::budgets::record::FILE).is_file());
}

/// Verifies: REQ-CI-265. Technique: error guessing -- a run that names no
/// cores for the job. Oracle: decision 0144 -- the mutation job runs on the
/// cores its run granted it: told none, it fails, naming what it lacks, and
/// counts no work.
#[test]
fn the_mutation_job_told_no_cores_fails_and_counts_no_work() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let uncounted = super::Within::of(|name| match name {
        "ATOMOS_CI_TIER" => Some("feature".into()),
        "ATOMOS_CI_STRICT" => Some("0".into()),
        "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
        "ATOMOS_CI_HISTORY" => Some("/history".into()),
        "ATOMOS_CI_DRIVER" => Some("/driver".into()),
        _ => None,
    })
    .expect("within a run");
    assert_eq!(uncounted.cores, None);
    let log = std::fs::File::create(directory.path().join("mutation")).expect("made");
    assert_eq!(
        super::ran(&plan::Work::Mutation, directory.path(), log, &uncounted),
        (
            Outcome::Failed(
                "the mutation job runs on the cores its run granted it, which \
                 ATOMOS_CI_JOB_CORES names"
                    .to_owned()
            ),
            None
        )
    );
}

// Requirement: the sanitizers' targets' check is a job of the driver's
// own (REQ-CI-6198). Technique: scenario -- a repository of no commit,
// then a manifest cargo cannot read added. Oracle: specification --
// nothing a build for the sanitizers' targets is made by changed, so it
// passes, counts no work and says so in its log; the manifest is checked,
// and fails as cargo's graph of it does.
#[test]
fn the_sanitizers_targets_check_is_a_job_of_the_driver_s_own() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = tempfile::tempdir().expect("a directory of the test's own");
    atomos_testkit::repository::made(repository.path(), &[]);
    let within = super::Within {
        tier: Tier::Feature,
        strict: false,
        run: directory.path().join("run"),
        history: directory.path().join("history"),
        driver: std::path::PathBuf::from("/driver"),
        base: None,
        cores: None,
        record: None,
        built_only: false,
    };
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let (outcome, counted) = super::ran(
        &plan::Work::SanitizerTargets,
        repository.path(),
        log,
        &within,
    );
    assert_eq!(outcome, Outcome::Passed);
    assert_eq!(counted, None);
    let said = std::fs::read_to_string(directory.path().join("log")).expect("said");
    assert!(
        said.contains("nothing a build for the sanitizers' targets is made by changed since"),
        "{said}"
    );
    // A manifest the change brings is checked: one cargo cannot read fails
    // as cargo's graph of it does.
    std::fs::write(repository.path().join("Cargo.toml"), "no manifest [").expect("written");
    let added = atomos_testkit::run::Run::new("git")
        .args(["add", "Cargo.toml"])
        .current_dir(repository.path())
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("git asked");
    assert!(added.status.success());
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let (outcome, _) = super::ran(
        &plan::Work::SanitizerTargets,
        repository.path(),
        log,
        &within,
    );
    assert!(
        outcome
            .failure()
            .is_some_and(|why| why.starts_with("cargo metadata could not say what the workspace")),
        "{outcome:?}"
    );
}

/// Verifies: REQ-CI-6161. Technique: scenario -- a job of the docbuild
/// stage started as the run starts it, in a directory of no manual.
/// Oracle: the stage's jobs are the driver's own (decision 0200, slice
/// CI-6): the manual's job runs, and fails naming the book it lacks,
/// rather than being refused as no job of the driver's own.
#[test]
fn a_job_of_the_docbuild_stage_is_the_driver_s_own() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let within = super::Within::of(|name| match name {
        "ATOMOS_CI_TIER" => Some("feature".into()),
        "ATOMOS_CI_STRICT" => Some("0".into()),
        "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
        "ATOMOS_CI_HISTORY" => Some("/history".into()),
        "ATOMOS_CI_DRIVER" => Some("/driver".into()),
        _ => None,
    })
    .expect("within a run");
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let (outcome, counted) = super::ran(
        &plan::Work::Docbuild(crate::docbuild::Job::Manual),
        directory.path(),
        log,
        &within,
    );
    assert!(
        matches!(&outcome, Outcome::Failed(why) if why.starts_with("manual/book.toml is not there")),
        "{outcome:?}"
    );
    assert_eq!(counted, None);
}

/// Verifies: REQ-CI-6156. Technique: scenario -- the mechanism stage's
/// job started as the run starts it, in a directory of no workspace.
/// Oracle: the stage's tests are a job of the driver's own (slice CI-6's
/// piece 6b): it runs, and fails said in its log, rather than being
/// refused as no job of the driver's own.
#[test]
fn the_mechanism_stage_s_tests_are_a_job_of_the_driver_s_own() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let run = directory.path().join("run");
    std::fs::create_dir_all(&run).expect("the run's directory");
    let run_said = run.display().to_string();
    let within = super::Within::of(|name| match name {
        "ATOMOS_CI_TIER" => Some("release".into()),
        "ATOMOS_CI_STRICT" => Some("0".into()),
        "ATOMOS_CI_RUN" => Some(run_said.clone().into()),
        "ATOMOS_CI_HISTORY" => Some("/history".into()),
        "ATOMOS_CI_DRIVER" => Some("/driver".into()),
        _ => None,
    })
    .expect("within a run");
    let path = directory.path().join("log");
    let log = std::fs::File::create(&path).expect("made");
    let (outcome, counted) = super::ran(
        &plan::Work::Tests { affected: false },
        directory.path(),
        log,
        &within,
    );
    assert!(matches!(&outcome, Outcome::Failed(_)), "{outcome:?}");
    let said = std::fs::read_to_string(&path).expect("its log");
    assert!(said.contains("  FAIL  "), "{said}");
    assert_eq!(counted, None);
}

/// Verifies: REQ-CI-6274. Technique: scenario -- the affected stage's job
/// in a run that builds alone, on a workspace of one crate, with no base
/// and a recorder of the test's that notes each program cargo hands it.
/// Oracle: specification (docs/ci.md, "A run that builds alone"): the job
/// builds every crate's test programs through its recorder, whatever the
/// change -- it asks no base -- and ends there, saying how many it built
/// and that it ran none, and passes.
#[test]
fn the_affected_tests_built_alone_build_every_crate_s_programs_and_run_none() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("workspace");
    for (path, text) in [
        (
            "Cargo.toml",
            "[package]\nname = \"atomos-built-alone\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
             [workspace]\n",
        ),
        (
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"atomos-built-alone\"\nversion = \"0.1.0\"\n",
        ),
        (
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    // The recorder as cargo starts it: `programs record <recording>
    // <program>`, noting the program as the driver's recorder does.
    let recorder = directory.path().join("recorder");
    atomos_testkit::executable::write(
        &recorder,
        "#!/bin/sh\nprintf '{\"program\":\"%s\",\"arguments\":[],\"directory\":\"%s\",\
         \"environment\":{}}\\n' \"$4\" \"$PWD\" >>\"$3\"\n",
        0o755,
    );
    let run = directory.path().join("run");
    std::fs::create_dir_all(&run).expect("the run's directory");
    let within = super::Within {
        tier: Tier::Commit,
        strict: false,
        run,
        history: directory.path().join("history"),
        driver: recorder,
        base: None,
        cores: None,
        record: None,
        built_only: true,
    };
    let path = directory.path().join("log");
    let log = std::fs::File::create(&path).expect("made");
    let (outcome, counted) = super::ran(&plan::Work::Tests { affected: true }, &root, log, &within);
    let said = std::fs::read_to_string(&path).expect("its log");
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert_eq!(counted, None);
    assert!(
        said.ends_with(
            "        every crate's test programs built, 1 of them, and none run: the run builds \
             alone\n"
        ),
        "{said}"
    );
}

/// Verifies: REQ-CI-12, REQ-CI-6274. Technique: scenario -- the replay's
/// job on a fuzz workspace of one target, which leaves a mark where it
/// runs, in a run that builds alone and then in one that does not. Oracle:
/// specification (docs/ci.md, "A run that builds alone"): built alone, the
/// target is built and run on no input -- no mark -- and the job says so and
/// passes; replayed, the same target runs and leaves its mark.
#[test]
fn the_replay_built_alone_builds_every_target_and_replays_no_input() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("workspace");
    let mark = root.join("ran");
    for (path, text) in [
        (
            "fuzz/Cargo.toml",
            "[package]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             publish = false\n\n[workspace]\n\n[[bin]]\nname = \"marks\"\n\
             path = \"targets/marks.rs\"\n",
        ),
        (
            "fuzz/Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\n",
        ),
        (
            "fuzz/targets/marks.rs",
            "fn main() {\n    std::fs::write(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../ran\"), \
             \"ran\").expect(\"written\");\n}\n",
        ),
        ("fuzz/corpus/marks/seed", "a seed"),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    atomos_testkit::repository::made(&root, &[]);
    // The replay reads its targets and corpora from the index.
    let added = atomos_testkit::run::Run::new("git")
        .args(["add", "."])
        .current_dir(&root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("asked");
    assert!(added.status.success(), "{added:?}");
    let run = directory.path().join("run");
    std::fs::create_dir_all(&run).expect("the run's directory");
    let replayed = |built_only: bool| {
        let within = super::Within {
            tier: Tier::Commit,
            strict: false,
            run: run.clone(),
            history: directory.path().join("history"),
            driver: std::path::PathBuf::from("/driver"),
            base: None,
            cores: None,
            record: None,
            built_only,
        };
        let path = directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let (outcome, _) = super::ran(&plan::Work::Replay, &root, log, &within);
        (outcome, std::fs::read_to_string(&path).expect("its log"))
    };
    let (outcome, said) = replayed(true);
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert!(
        said.contains("1 fuzz target(s) built in ") && said.contains("and no input replayed"),
        "{said}"
    );
    assert!(!mark.exists(), "{said}");
    let (outcome, said) = replayed(false);
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert!(mark.exists(), "{said}");
}

// Requirement: a job of the driver's own whose stage counts its work says
// how much it did where its run asks (roadmap M0.440), and fails where it
// cannot, as one whose skips cannot be said does. Technique: partition (a
// count and a place, a count and no place, no count, a place that cannot
// be written). Oracle: the form the run reads it in (crate::run's
// `worked`): a whole number and a line end; the status every job of the
// run is read by.
#[test]
fn a_job_says_how_much_work_it_did_where_its_run_asks() {
    let (output, _kept) = Output::kept(false);
    let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = directory.path().join("commit-messages.work");
    let status = |did: Option<u64>, file: Option<&std::path::Path>| {
        format!(
            "{:?}",
            outcome_said(&output, &Outcome::Passed, None, (did, file))
        )
    };
    assert_eq!(status(Some(40), Some(&file)), code(0));
    assert_eq!(std::fs::read_to_string(&file).expect("said"), "40\n");
    assert_eq!(status(Some(0), Some(&file)), code(0));
    assert_eq!(std::fs::read_to_string(&file).expect("said"), "0\n");
    // Nothing to say, or nowhere to say it: nothing written.
    let unsaid = directory.path().join("format-rustfmt.work");
    assert_eq!(status(None, Some(&unsaid)), code(0));
    assert_eq!(status(Some(3), None), code(0));
    assert!(!unsaid.exists());
    // A place that cannot be written: the job fails, saying why; one that
    // failed says its own failure, and writes nothing.
    let nowhere = directory.path().join("none/commit-messages.work");
    assert_eq!(status(Some(3), Some(&nowhere)), code(1));
    let failed = Outcome::Failed("1 finding(s) of the commit messages".to_owned());
    let unwritten = directory.path().join("lint-rules.work");
    assert_eq!(
        format!(
            "{:?}",
            outcome_said(&output, &failed, None, (Some(3), Some(&unwritten)))
        ),
        code(1)
    );
    assert!(!unwritten.exists());
    let refused = super::work_said(Some(3), Some(&nowhere)).expect_err("no directory");
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with("how much work it did, 3, could not be said in ATOMOS_CI_WORK: "),
        "{said}"
    );
}

// Requirement: REQ-CI-607 -- the driver's own program runs the job that
// builds the lists of compromised passwords again. Technique: the one
// partition that needs no cache, a repository without the record.
// Oracle: the job's own refusal, naming the record it reads first.
#[test]
fn the_driver_s_own_program_runs_the_lists_job() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let within = super::Within {
        tier: Tier::Release,
        strict: false,
        run: directory.path().join("run"),
        history: directory.path().join("history"),
        driver: directory.path().join("driver"),
        base: None,
        cores: None,
        record: None,
        built_only: false,
    };
    let outcome = super::ran(&plan::Work::PasswordLists, directory.path(), log, &within);
    assert!(
        matches!(&outcome, (Outcome::Failed(why), None)
            if why.starts_with(&format!("{} could not be read", crate::password_lists::RECORD))),
        "{outcome:?}"
    );
}

/// Verifies: REQ-CI-24, REQ-CI-25. Technique: partition -- the one that
/// needs no repository, a directory that is none, in a strict run. Oracle:
/// the job's own refusal, naming the index it reads first; a stage's rules
/// skip nothing, so strictness asks nothing of them.
#[test]
fn the_driver_s_own_program_runs_a_stage_s_rules() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let within = super::Within {
        tier: Tier::Commit,
        strict: true,
        run: directory.path().join("run"),
        history: directory.path().join("history"),
        driver: directory.path().join("driver"),
        base: None,
        cores: None,
        record: None,
        built_only: false,
    };
    let outcome = super::ran(
        &plan::Work::Rules(atomos_conformance::Set::Docs),
        directory.path(),
        log,
        &within,
    );
    assert!(
        matches!(&outcome, (Outcome::Failed(why), None)
            if why.starts_with("the index could not be read")),
        "{outcome:?}"
    );
}

fn read(words: &[&str]) -> Result<Command, Misused> {
    read_command(
        &words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>(),
    )
}

#[test]
fn the_command_line_reads_as_the_script_read_it() {
    assert_eq!(read(&[]), Ok(Command::Run(Asked::default())));
    assert_eq!(read(&["--list"]), Ok(Command::List));
    assert_eq!(read(&["-h"]), Ok(Command::List));
    // Stage 2, the feature tier, keeps going asked or not; another
    // tier only where asked.
    assert_eq!(
        read(&["--strict", "--tier", "feature"]),
        Ok(Command::Run(Asked {
            strict: true,
            keep_going: true,
            tier: Some(Tier::Feature),
            ..Asked::default()
        }))
    );
    assert_eq!(
        read(&["--tier", "commit"]),
        Ok(Command::Run(Asked {
            tier: Some(Tier::Commit),
            ..Asked::default()
        }))
    );
    assert_eq!(
        read(&["--keep-going", "--tier", "feature"]),
        Ok(Command::Run(Asked {
            keep_going: true,
            tier: Some(Tier::Feature),
            ..Asked::default()
        }))
    );
    assert_eq!(
        read(&["--plan", "contract", "clippy"]),
        Ok(Command::Plan(Asked {
            stages: vec![Stage::Contract, Stage::Clippy],
            ..Asked::default()
        }))
    );
    // The bound a gate holds the run to, said and not run; over --plan.
    assert_eq!(
        read(&["--bound", "--tier", "feature"]),
        Ok(Command::Bound(Asked {
            keep_going: true,
            tier: Some(Tier::Feature),
            ..Asked::default()
        }))
    );
    assert_eq!(
        read(&["--plan", "--bound", "commit", "message.txt"]),
        Ok(Command::Bound(Asked {
            stages: vec![Stage::Commit],
            arguments: vec!["message.txt".to_owned()],
            ..Asked::default()
        }))
    );
    assert_eq!(
        read(&["--plan", "commit", "HEAD~2..HEAD"]),
        Ok(Command::Plan(Asked {
            stages: vec![Stage::Commit],
            arguments: vec!["HEAD~2..HEAD".to_owned()],
            ..Asked::default()
        }))
    );
    assert_eq!(
        read(&["commit", ".git/COMMIT_EDITMSG"]),
        Ok(Command::Run(Asked {
            stages: vec![Stage::Commit],
            arguments: vec![".git/COMMIT_EDITMSG".to_owned()],
            ..Asked::default()
        }))
    );
}

/// Verifies: REQ-CI-601. Technique: partition (the coverage stage
/// named alone, run or planned; with a tier, another stage or none).
/// Oracle: specification (a gate never writes what it judges).
#[test]
fn the_list_of_gaps_is_written_by_the_coverage_stage_named_alone_and_in_no_tier() {
    for (asked, strict) in [
        (&["coverage", "--write-gaps"][..], false),
        (&["--write-gaps", "coverage"], false),
        (&["--strict", "coverage", "--write-gaps"], true),
    ] {
        assert_eq!(
            read(asked),
            Ok(Command::WriteGaps {
                strict,
                planned: false
            }),
            "{asked:?}"
        );
    }
    assert_eq!(
        read(&["--plan", "coverage", "--write-gaps"]),
        Ok(Command::WriteGaps {
            strict: false,
            planned: true
        })
    );
    for refused in [
        &["--write-gaps"][..],
        &["--write-gaps", "--tier", "feature", "coverage"],
        &["--tier", "feature", "coverage", "--write-gaps"],
        &["--write-gaps", "coverage", "affected"],
        &["--write-gaps", "affected"],
        &["--write-gaps", "commit", "message"],
        &["commit", "message", "--write-gaps"],
        &["--list", "--write-gaps"],
    ] {
        assert_eq!(read(refused), Err(Misused::WriteGaps), "{refused:?}");
    }
}

/// Verifies: REQ-CI-6274. Technique: partition over what `--build-only`
/// stands beside: stages that build alone, run, planned or bounded; no
/// stage, a tier, a part, a word that is no stage, a stage that builds
/// nothing, and a stage one of whose jobs builds only where its checks
/// run. Oracle:
/// specification (docs/ci.md, "A run that builds alone"): it builds the
/// stages named, in no tier, whole, and refuses every other word naming
/// what it refuses; and a job reads the word the run hands it, `1`, alone.
#[test]
fn a_run_that_builds_alone_is_asked_of_named_stages_in_no_tier() {
    let built = |stages: &[Stage]| Asked {
        built_only: true,
        stages: stages.to_vec(),
        ..Asked::default()
    };
    assert_eq!(
        read(&["--build-only", "clippy", "affected"]),
        Ok(Command::Run(built(&[Stage::Clippy, Stage::Affected])))
    );
    assert_eq!(
        read(&["--plan", "--build-only", "replay"]),
        Ok(Command::Plan(built(&[Stage::Replay])))
    );
    assert_eq!(
        read(&["--build-only", "--bound", "docbuild"]),
        Ok(Command::Bound(built(&[Stage::Docbuild])))
    );
    for words in [
        &["--build-only"][..],
        &["--build-only", "--tier", "feature", "affected"],
        &["--tier", "commit", "--build-only", "clippy"],
        &["--build-only", "--part", "1/2", "effect"],
    ] {
        assert_eq!(read(words), Err(Misused::BuiltUnnamed), "{words:?}");
    }
    assert_eq!(
        read(&["--build-only", "clippy", "message.txt"]),
        Err(Misused::Stage(crate::model::Unstaged {
            word: "message.txt".to_owned()
        }))
    );
    for stage in [Stage::Commit, Stage::Lint] {
        assert_eq!(
            read(&["--build-only", "clippy", &stage.to_string()]),
            Err(Misused::BuildsNothing(stage))
        );
    }
    assert_eq!(
        atomos_error::said(&Misused::BuildsNothing(Stage::Commit)),
        "--build-only would run nothing of the commit stage, which builds nothing: leave it out"
    );
    assert_eq!(
        atomos_error::said(&Misused::BuiltUnnamed),
        "--build-only builds the stages named, whole and in no tier: name at least one, without \
         --tier or --part"
    );
    assert_eq!(
        read(&["--build-only", "affected", "contract"]),
        Err(Misused::Unseparated("contract/legacy".to_owned()))
    );
    assert_eq!(
        atomos_error::said(&Misused::Unseparated("contract/legacy".to_owned())),
        "--build-only cannot build contract/legacy apart from its checks: name the stages whose \
         every job builds alone or builds nothing"
    );
    let within = |word: Option<&str>| {
        super::Within::of(|name| match name {
            "ATOMOS_CI_TIER" => Some("commit".into()),
            "ATOMOS_CI_STRICT" => Some("0".into()),
            "ATOMOS_CI_RUN" | "ATOMOS_CI_HISTORY" | "ATOMOS_CI_DRIVER" => Some("/x".into()),
            "ATOMOS_CI_BUILD_ONLY" => word.map(Into::into),
            _ => None,
        })
        .expect("within a run")
        .built_only
    };
    assert!(within(Some("1")));
    assert!(!within(Some("0")));
    assert!(!within(None));
}

// Requirement: M0.306, a part is one part of the effect stage, named
// alone. Technique: partition over where `--part` stands and what it
// names, its boundaries. Oracle: the brief's grammar, `ci --part i/n
// effect`.
#[test]
fn a_part_is_asked_of_the_effect_stage_alone() {
    let part = |index, count| crate::partition::Part::new(index, count).expect("a part");
    assert_eq!(
        read(&["--part", "2/2", "effect"]),
        Ok(Command::Run(Asked {
            stages: vec![Stage::Effect],
            part: Some(part(2, 2)),
            ..Asked::default()
        }))
    );
    assert_eq!(
        read(&["--plan", "--part", "1/16", "effect"]),
        Ok(Command::Plan(Asked {
            stages: vec![Stage::Effect],
            part: Some(part(1, 16)),
            ..Asked::default()
        }))
    );
    assert_eq!(read(&["--part"]), Err(Misused::NoPart));
    assert_eq!(
        read(&["--part", "3/2", "effect"]),
        Err(Misused::Part(crate::partition::Unparted("3/2".to_owned())))
    );
    // The whole tier, another stage, the effect stage beside another,
    // and the commit stage with its arguments are no part.
    for words in [
        &["--part", "1/2"][..],
        &["--part", "1/2", "coverage"],
        &["--part", "1/2", "effect", "package"],
        &["--part", "1/2", "commit", "HEAD~1..HEAD"],
    ] {
        assert_eq!(read(words), Err(Misused::Parted), "{words:?}");
    }
    assert_eq!(
        atomos_error::said(&Misused::Parted),
        "--part runs a part of the effect stage, named alone: ci --part 1/2 effect"
    );
}

/// Verifies: REQ-BUILD-602. Technique: decision table over what setup
/// did and whether a stage set up compiles. Oracle: specification -- the
/// setup of a stage that compiles nothing is whole without a sysroot,
/// which it never asks for (a run lays one before the bindings' job where
/// that job reads it, REQ-CI-6186); one that compiles is set up only with
/// the sysroot laid, and refused without it, saying what laying it met;
/// the merge drivers, the host's tools and the list's declarations each
/// fail the setup, and the sysroot is not laid after a failure of theirs.
#[test]
fn the_setup_lays_the_sysroot_for_a_stage_that_compiles_alone() {
    let unasked = || -> Result<bool, Error> {
        Err(Error::Unplaced(std::io::Error::other(
            "the sysroot was asked",
        )))
    };
    let none = Vec::<String>::new;
    assert_eq!(whole(none(), false, unasked).ok(), Some(none()));
    assert_eq!(whole(none(), true, || Ok(true)).ok(), Some(none()));
    let unlaid = whole(none(), true, || Ok(false)).expect("said");
    assert_eq!(unlaid.len(), 1, "{unlaid:?}");
    assert!(
        unlaid[0].contains("`cargo xtask sysroot lay`"),
        "{unlaid:?}"
    );
    assert!(whole(none(), true, unasked).is_err());
    for failed in [
        "the merge drivers",
        "the host's tools",
        "the list's declarations",
    ] {
        let failed = vec![failed.to_owned()];
        assert_eq!(
            whole(failed.clone(), false, unasked).ok(),
            Some(failed.clone())
        );
        assert_eq!(whole(failed.clone(), true, unasked).ok(), Some(failed));
    }
}

#[test]
fn setup_s_command_line_names_what_to_set_up_for() {
    let words =
        |words: &[&str]| -> Vec<String> { words.iter().map(|word| (*word).to_owned()).collect() };
    // No --for: every stage, and the checkout's own drivers.
    assert_eq!(read_setup(&[]), Ok((false, None)));
    assert_eq!(
        read_setup(&words(&["--check", "--for", "package"])),
        Ok((true, Some(vec![Stage::Package])))
    );
    assert_eq!(
        read_setup(&words(&["--for", "docs,docbuild"])),
        Ok((false, Some(vec![Stage::Docs, Stage::Docbuild])))
    );
    // `all` names every stage, and still a machine set up for stages.
    assert_eq!(
        read_setup(&words(&["--for", "all"])),
        Ok((false, Some(Stage::ALL.to_vec())))
    );
    let refused = |arguments: &[&str]| {
        read_setup(&words(arguments)).map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        refused(&["--for"]),
        Err("--for names no stage (a stage, or all, compile, workspace or tests)".to_owned())
    );
    assert_eq!(
        refused(&["--for", "pakage"]),
        Err("unknown stage: pakage".to_owned())
    );
    for (twice, word) in [
        (&["--check", "--check"][..], "--check"),
        (&["--for", "docs", "--for", "docs"], "--for"),
        (&["now"], "now"),
    ] {
        assert_eq!(
            refused(twice),
            Err(format!(
                "setup takes [--check] [--for <stage>[,...]], not {word}"
            ))
        );
    }
}

/// Verifies: REQ-CI-381. Technique: decision-table -- the scope
/// (`--for` or none) and the check (or the setup) against the merge
/// drivers, a tool and an undeclared need of an oracle group (an installer
/// that failed: the test after this one). Oracle: the brief setupscope -- the drivers
/// hold only a checkout set up without `--for`, since no stage merges in
/// it, and a scope notes them instead; every reason a closing line naming
/// what is lacking.
#[test]
fn a_setup_fails_by_name_and_for_the_drivers_only_without_a_scope() {
    let drivers = vec!["merge.atomos-rows.driver is not defined".to_owned()];
    let lacked = crate::tools::Left {
        lacking: vec![crate::tools::Missing {
            tool: crate::tools::Tool {
                kind: crate::tools::Kind::Cargo,
                name: "cargo-deny".to_owned(),
                version: Some("0.20.2".to_owned()),
                stages: vec![Stage::Deps],
                written: "deps".to_owned(),
                used_by: String::new(),
                why: "licences".to_owned(),
            },
            found: "not found along PATH".to_owned(),
        }],
        failed: None,
    };
    let none = crate::tools::Left::default();
    let undeclared = vec![crate::oracle_tools::Undeclared {
        need: "nmap".to_owned(),
        groups: vec!["atomos-a".to_owned()],
        why: "not on this machine".to_owned(),
    }];
    let drivers_lacking = "the check fails: this repository's configuration lacks the fold's \
                           merge drivers, which a checkout set up without --for is held to, \
                           since Git runs them at every merge, pick and rebase in it: \
                           merge.atomos-rows.driver is not defined; `cargo xtask setup` writes \
                           them";
    let tool_lacking = "the check fails: this machine lacks 1 thing(s) of ci/tools.tsv a setup \
                        can give: cargo cargo-deny 0.20.2";
    let need_undeclared =
        "the check fails: ci/tools.tsv does not declare 1 thing(s) the oracle groups run: nmap";
    // Nothing lacking: nothing fails, scoped or not.
    for scoped in [false, true] {
        assert_eq!(
            setup_failures(true, scoped, &[], &none, &[]),
            Vec::<String>::new()
        );
    }
    // The drivers alone: a failure of the whole checkout; a scope notes
    // them instead, needed only where Git merges.
    assert_eq!(
        setup_failures(true, false, &drivers, &none, &[]),
        [drivers_lacking]
    );
    assert_eq!(drivers_unheld(false, &drivers), None);
    assert_eq!(
        setup_failures(true, true, &drivers, &none, &[]),
        Vec::<String>::new()
    );
    assert_eq!(
        drivers_unheld(true, &drivers).as_deref(),
        Some(
            "this repository's configuration lacks the fold's merge drivers, needed only where \
             Git merges in this checkout -- a fold, a merge, a pick or a rebase -- which none of \
             the stages named does: merge.atomos-rows.driver is not defined; `cargo xtask \
             setup` writes them"
        )
    );
    // No driver lacking: nothing noted.
    assert_eq!(drivers_unheld(true, &[]), None);
    // A tool and an undeclared need fail in both.
    for scoped in [false, true] {
        assert_eq!(
            setup_failures(true, scoped, &[], &lacked, &[]),
            [tool_lacking]
        );
        assert_eq!(
            setup_failures(true, scoped, &[], &none, &undeclared),
            [need_undeclared]
        );
    }
    // All three, each its own line in this order.
    assert_eq!(
        setup_failures(true, false, &drivers, &lacked, &undeclared),
        [drivers_lacking, tool_lacking, need_undeclared]
    );
    assert_eq!(
        setup_failures(true, true, &drivers, &lacked, &undeclared),
        [tool_lacking, need_undeclared]
    );
    // A setup that installs, and still lacks a tool, says so as itself.
    assert_eq!(
        setup_failures(false, true, &[], &lacked, &[]),
        [
            "the setup fails: this machine lacks 1 thing(s) of ci/tools.tsv a setup can give: \
          cargo cargo-deny 0.20.2"
        ]
    );
}

/// Verifies: REQ-CI-381. Technique: partition -- an installer that
/// failed with nothing a row says lacking after it, and with a row still
/// lacking. Oracle: the brief setupscope's review -- what the root's
/// script sets up beyond the rows no second look sees, so a failed
/// installer is a reason of its own, said before what is lacking.
#[test]
fn a_failed_installer_fails_the_setup_whatever_a_second_look_finds() {
    let lacked = crate::tools::Left {
        lacking: vec![crate::tools::Missing {
            tool: crate::tools::Tool {
                kind: crate::tools::Kind::Cargo,
                name: "cargo-deny".to_owned(),
                version: Some("0.20.2".to_owned()),
                stages: vec![Stage::Deps],
                written: "deps".to_owned(),
                used_by: String::new(),
                why: "licences".to_owned(),
            },
            found: "not found along PATH".to_owned(),
        }],
        failed: None,
    };
    // An installer that failed fails the setup, though nothing a row says
    // is lacking after it -- its steps beyond the rows went undone -- and
    // is said before what is still lacking.
    let installer = "/usr/bin/sudo bash ci/host-setup.sh git ended with status 1";
    let failed = crate::tools::Left {
        lacking: Vec::new(),
        failed: Some(installer.to_owned()),
    };
    assert_eq!(
        setup_failures(false, true, &[], &failed, &[]),
        [format!("the setup fails: {installer}")]
    );
    let both = crate::tools::Left {
        failed: Some(installer.to_owned()),
        ..lacked
    };
    assert_eq!(
        setup_failures(false, false, &[], &both, &[]),
        [
            format!("the setup fails: {installer}"),
            "the setup fails: this machine lacks 1 thing(s) of ci/tools.tsv a setup can give: \
             cargo cargo-deny 0.20.2"
                .to_owned()
        ]
    );
}

#[test]
fn a_misused_command_line_is_named() {
    let said = |words: &[&str]| read(words).map_err(|error| atomos_error::said(&error));
    assert_eq!(
        said(&["--tier"]),
        Err("--tier names no tier (expected commit, feature, after-landing or release)".to_owned())
    );
    assert_eq!(
        said(&["--tier", "nightly"]),
        Err(
            "unknown tier: nightly (expected commit, feature, after-landing or release)".to_owned()
        )
    );
    assert_eq!(said(&["--fast"]), Err("unknown option: --fast".to_owned()));
    assert_eq!(
        said(&["lint", "dcos"]),
        Err("unknown stage: dcos".to_owned())
    );
    assert_eq!(said(&["lnt"]), Err("unknown stage: lnt".to_owned()));
}

/// Every file of a test's repository, as `cargo xtask fix .` names them.
fn every() -> Chosen {
    Chosen::Given(vec![".".to_owned()])
}

/// Git asked in `root`.
fn git(root: &std::path::Path, arguments: &[&str]) {
    let said = atomos_testkit::run::Run::new("git")
        .args(arguments)
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("asked");
    assert!(
        said.status.success(),
        "{}",
        String::from_utf8_lossy(&said.stderr)
    );
}

/// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
/// §5d rules 24 and 25: the fix writes again exactly the files out of
/// order, tracked or not yet, leaves an ordered one and one deleted
/// alone, says what it cannot mend, and fails on a file it cannot read,
/// or cannot open beneath the root through no symbolic link -- a link
/// out of the crates' sources, to one out of order outside the
/// repository, left as it is.
#[test]
fn the_fix_writes_again_only_what_is_out_of_order() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    atomos_testkit::repository::made(root, &[]);
    let write = |path: &str, text: &[u8]| {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    };
    write(
        "crates/a/src/ordered.rs",
        b"#[derive(Debug, Clone)]\nstruct A;\n",
    );
    write(
        "crates/a/src/tracked.rs",
        b"#[derive(Clone, Debug)]\nstruct B;\n",
    );
    write("crates/a/src/gone.rs", b"struct C;\n");
    git(root, &["add", "."]);
    std::fs::remove_file(root.join("crates/a/src/gone.rs")).expect("removed");
    write(
        "crates/a/src/untracked.rs",
        b"#[derive(PartialEq, Debug)]\nstruct D;\n",
    );
    write("crates/a/src/broken.rs", b"fn (\n");
    write("notes.txt", b"#[derive(Clone, Debug)]\n");
    let (written, unmended) = fixed(root, &every()).expect("fixed");
    assert_eq!(
        written,
        ["crates/a/src/tracked.rs", "crates/a/src/untracked.rs"]
    );
    assert_eq!(
        std::fs::read_to_string(root.join("crates/a/src/tracked.rs")).expect("read"),
        "#[derive(Debug, Clone)]\nstruct B;\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("crates/a/src/untracked.rs")).expect("read"),
        "#[derive(Debug, PartialEq)]\nstruct D;\n"
    );
    assert!(
        !unmended.is_empty()
            && unmended
                .iter()
                .all(|finding| finding.path == "crates/a/src/broken.rs"),
        "{unmended:?}"
    );
    // Fixed once, nothing is left to write.
    std::fs::remove_file(root.join("crates/a/src/broken.rs")).expect("removed");
    assert_eq!(
        fixed(root, &every()).expect("fixed"),
        (Vec::new(), Vec::new())
    );
    // A link the rule does not find, out of the crates' sources: not
    // opened, as no name of a path is followed.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let outside = elsewhere.path().join("outside.rs");
    std::fs::write(&outside, b"#[derive(Clone, Debug)]\nstruct E;\n").expect("written");
    std::fs::create_dir(root.join("tools")).expect("made");
    std::os::unix::fs::symlink(&outside, root.join("tools/linked.rs")).expect("linked");
    let refused = fixed(root, &every()).expect_err("a link is opened through");
    assert!(
        matches!(&refused, Error::Unread { path, .. } if path.ends_with("tools/linked.rs")),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        std::fs::read_to_string(&outside).expect("read"),
        "#[derive(Clone, Debug)]\nstruct E;\n",
        "nothing written through a link"
    );
    std::fs::remove_file(root.join("tools/linked.rs")).expect("removed");
    write("crates/a/src/latin1.rs", b"// caf\xe9\n");
    assert!(matches!(fixed(root, &every()), Err(Error::Unread { .. })));
    assert!(fixed(&root.join("nowhere"), &every()).is_err());
}

/// A workspace's manifest under Apache-2.0, its members written for
/// `MEMBERS`.
const WORKSPACE_MANIFEST: &str =
    "[workspace]\nmembers = [MEMBERS]\n\n[workspace.package]\nlicense = \"Apache-2.0\"\n";

/// The workspace's manifest of [`WORKSPACE_MANIFEST`] with no member
/// written at `root`: a table no member holds carries its licence.
fn memberless_workspace(root: &std::path::Path) {
    std::fs::write(
        root.join("Cargo.toml"),
        WORKSPACE_MANIFEST.replace("MEMBERS", ""),
    )
    .expect("written");
}

/// Verifies: REQ-OUT-4 and REQ-CI-41. Technique: partition (the table's
/// crate a member under a licence of its own, the workspace's licence
/// alone, no manifest but the table's own header, nothing that says one,
/// a manifest that does not read). Oracle: specification (C-LICENCE-2: the
/// table carries its crate's licence as the manifests publish it) -- the
/// table written says it, and what keeps the fix from knowing it is its
/// error, naming the file.
#[test]
fn the_fix_writes_the_width_table_under_the_licence_its_manifests_say() {
    use atomos_conformance::character_database::{
        DIRECTORY, Error as Table, FILES, MANIFEST, TABLE, generated_under,
    };
    let laid = || {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join(DIRECTORY)).expect("made");
        std::fs::create_dir_all(root.join(TABLE).parent().expect("a directory")).expect("made");
        let texts = FILES.map(|file| {
            let text = if file == "emoji-data.txt" {
                "# emoji-data.txt\n# Version: 18.0\n".to_owned()
            } else {
                format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
            };
            std::fs::write(root.join(DIRECTORY).join(file), &text).expect("written");
            text
        });
        (directory, texts)
    };
    let table = |texts: &[String; 5], licence: &str| {
        generated_under(texts.each_ref().map(String::as_str), licence).expect("a table")
    };
    let member = WORKSPACE_MANIFEST.replace("MEMBERS", "\"crates/atomos-terminal-text\"");
    for (case, workspace, own, said) in [
        (
            "the crate's own",
            Some(member.as_str()),
            Some("[package]\nname = \"atomos-terminal-text\"\nlicense = \"MIT OR Apache-2.0\"\n"),
            "MIT OR Apache-2.0",
        ),
        (
            "the workspace's, the crate taking it",
            Some(member.as_str()),
            Some("[package]\nname = \"atomos-terminal-text\"\nlicense.workspace = true\n"),
            "Apache-2.0",
        ),
        (
            "the workspace's, in no member",
            Some(WORKSPACE_MANIFEST),
            None,
            "Apache-2.0",
        ),
    ] {
        let (directory, texts) = laid();
        let root = directory.path();
        if let Some(workspace) = workspace {
            std::fs::write(root.join("Cargo.toml"), workspace.replace("MEMBERS", ""))
                .expect("written");
        }
        if let Some(own) = own {
            std::fs::write(root.join(MANIFEST), own).expect("written");
        }
        assert_eq!(
            crate::fix::tabled(root).expect("made"),
            vec![TABLE.to_owned()],
            "{case}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join(TABLE)).expect("read"),
            table(&texts, said),
            "{case}"
        );
    }
    // No manifest: the licence the table there names, kept.
    let (directory, texts) = laid();
    let root = directory.path();
    std::fs::write(root.join(TABLE), "// SPDX-License-Identifier: MPL-2.0\n").expect("written");
    assert_eq!(
        crate::fix::tabled(root).expect("made"),
        vec![TABLE.to_owned()]
    );
    assert_eq!(
        std::fs::read_to_string(root.join(TABLE)).expect("read"),
        table(&texts, "MPL-2.0")
    );
    // Nothing that says one.
    std::fs::remove_file(root.join(TABLE)).expect("removed");
    assert!(matches!(
        crate::fix::tabled(root),
        Err(Error::Table(Table::Unlicensed))
    ));
    // A manifest that does not read: a directory where it is to be.
    std::fs::create_dir_all(root.join(MANIFEST)).expect("made");
    assert!(matches!(
        crate::fix::tabled(root),
        Err(Error::Unread { path, .. }) if path == root.join(MANIFEST)
    ));
}

/// Verifies: REQ-OUT-4. Technique: state-transition (no table, the
/// table made, nothing left to make, a file that does not read, a file
/// missing). Oracle: specification -- the fix writes what the files
/// make, once, and fails naming what keeps it from making it.
#[test]
fn the_fix_writes_the_width_table_the_character_database_makes() {
    use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, generated_under};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    atomos_testkit::repository::made(root, &[]);
    memberless_workspace(root);
    std::fs::create_dir_all(root.join(DIRECTORY)).expect("made");
    std::fs::create_dir_all(root.join(TABLE).parent().expect("a directory")).expect("made");
    let texts = FILES.map(|file| {
        let text = if file == "emoji-data.txt" {
            "# emoji-data.txt\n# Version: 18.0\n2764 ; Emoji\n".to_owned()
        } else {
            format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
        };
        std::fs::write(root.join(DIRECTORY).join(file), &text).expect("written");
        text
    });
    let (written, unmended) = fixed(root, &every()).expect("fixed");
    assert_eq!((written, unmended), (vec![TABLE.to_owned()], Vec::new()));
    assert_eq!(
        std::fs::read_to_string(root.join(TABLE)).expect("read"),
        generated_under(texts.each_ref().map(String::as_str), "Apache-2.0").expect("a table")
    );
    assert_eq!(
        fixed(root, &every()).expect("fixed"),
        (Vec::new(), Vec::new())
    );
    std::fs::write(root.join(DIRECTORY).join(FILES[1]), "no version\n").expect("written");
    assert!(matches!(fixed(root, &every()), Err(Error::Table(_))));
    std::fs::remove_file(root.join(DIRECTORY).join(FILES[1])).expect("removed");
    assert!(matches!(fixed(root, &every()), Err(Error::Unread { .. })));
}

/// Verifies: REQ-TEXT-1. Technique: state-transition (the width table's
/// files alone, then the properties' too: the table made, nothing left to
/// make, a file of the properties' missing). Oracle: specification -- the
/// fix writes the properties' table where the tree holds what it is made
/// from, and fails naming the file it misses.
#[test]
fn the_fix_writes_the_properties_table_where_the_tree_holds_its_files() {
    use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, properties};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    git(root, &["init", "-q"]);
    memberless_workspace(root);
    for place in [DIRECTORY, TABLE, properties::TABLE] {
        let place = root.join(place);
        let made = if place.extension().is_some() {
            place.parent().expect("a directory").to_owned()
        } else {
            place
        };
        std::fs::create_dir_all(made).expect("made");
    }
    // A database every property of which takes its default everywhere.
    let defaults = [
        ("BidiMirroring.txt", "# @missing: 0000..10FFFF; <none>\n"),
        (
            "DerivedBidiClass.txt",
            "# @missing: 0000..10FFFF; Left_To_Right\n",
        ),
        (
            "DerivedCombiningClass.txt",
            "# @missing: 0000..10FFFF; Not_Reordered\n",
        ),
        (
            "DerivedCoreProperties.txt",
            "# @missing: 0000..10FFFF; InCB; None\n",
        ),
        (
            "DerivedGeneralCategory.txt",
            "# @missing: 0000..10FFFF; Cn\n",
        ),
        (
            "DerivedJoiningGroup.txt",
            "# @missing: 0000..10FFFF; No_Joining_Group\n",
        ),
        ("DerivedJoiningType.txt", "# @missing: 0000..10FFFF; U\n"),
        ("EastAsianWidth.txt", "# @missing: 0000..10FFFF; N\n"),
        (
            "GraphemeBreakProperty.txt",
            "# @missing: 0000..10FFFF; Other\n",
        ),
        (
            "IndicSyllabicCategory.txt",
            "# @missing: 0000..10FFFF; Other\n",
        ),
        ("LineBreak.txt", "# @missing: 0000..10FFFF; XX\n"),
        (
            "PropertyValueAliases.txt",
            "# @missing: 0000..10FFFF; Bidi_Paired_Bracket; <none>\n\
             # @missing: 0000..10FFFF; Bidi_Paired_Bracket_Type; n\n\
             bc ; L ; Left_To_Right\nbpt; n ; None\nccc; 0; NR ; Not_Reordered\nea ; N ; Neutral\ngc ; Cn ; Unassigned\n\
             GCB; XX ; Other\nInCB; None ; None\nInSC; Other ; Other\njg ; No_Joining_Group ; No_Joining_Group\n\
             jt ; U ; Non_Joining\nlb ; XX ; Unknown\nSB ; XX ; Other\nsc ; Zzzz ; Unknown\n\
             vo ; R ; Rotated\nWB ; XX ; Other\n",
        ),
        ("Scripts.txt", "# @missing: 0000..10FFFF; Unknown\n"),
        (
            "SentenceBreakProperty.txt",
            "# @missing: 0000..10FFFF; Other\n",
        ),
        ("VerticalOrientation.txt", "# @missing: 0000..10FFFF; R\n"),
        ("WordBreakProperty.txt", "# @missing: 0000..10FFFF; Other\n"),
    ];
    let mut files: Vec<&str> = FILES.to_vec();
    files.extend(properties::FILES);
    files.sort_unstable();
    files.dedup();
    for file in &files {
        let header = if *file == "emoji-data.txt" {
            "# emoji-data.txt\n# Version: 18.0\n".to_owned()
        } else {
            format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
        };
        let body = defaults
            .iter()
            .find(|(named, _)| named == file)
            .map_or("", |(_, body)| body);
        std::fs::write(root.join(DIRECTORY).join(file), header + body).expect("written");
    }
    let (written, _) = fixed(root, &every()).expect("fixed");
    assert_eq!(written, [TABLE, properties::TABLE]);
    let texts = properties::FILES
        .map(|file| std::fs::read_to_string(root.join(DIRECTORY).join(file)).expect("laid"));
    let table = std::fs::read_to_string(root.join(properties::TABLE)).expect("written");
    assert_eq!(
        Ok(table.clone()),
        properties::generated(texts.each_ref().map(String::as_str))
    );
    assert!(table.contains("\nlb\t0000\tXX\n"), "{table}");
    assert_eq!(
        fixed(root, &every()).expect("fixed"),
        (Vec::new(), Vec::new())
    );
    std::fs::remove_file(root.join(DIRECTORY).join("LineBreak.txt")).expect("removed");
    assert!(matches!(
        fixed(root, &every()),
        Err(Error::Unread { path, .. }) if path.ends_with("LineBreak.txt")
    ));
}

/// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
/// \u{a7}7a rule 17: the fix writes the owner table's entries into
/// `deny.toml` and `clippy.toml` where they are not the table's, leaves
/// the rest of each file as it was, says what it cannot mend, and opens
/// each beneath the root through no symbolic link -- a linked
/// `deny.toml` is refused, and the file it leads to left as it is.
#[test]
fn the_fix_writes_the_owner_table_s_entries_beneath_the_root_alone() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    atomos_testkit::repository::made(root, &[]);
    let write = |path: &str, text: &[u8]| {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    };
    // The owner table's entries are written where they are not the
    // table's, and the rest of the file is left as it was (§7a rule 17).
    let begin = atomos_conformance::owners::BEGIN;
    let end = atomos_conformance::owners::END;
    write("ci/owners.tsv", b"crate\tzbus\t-\t-\tits own client\n");
    write(
        "deny.toml",
        format!("[bans]\n{begin}\ndeny = []\n{end}\n").as_bytes(),
    );
    let (written, unmended) = fixed(root, &every()).expect("fixed");
    assert_eq!(
        (written, unmended),
        (vec!["deny.toml".to_owned()], Vec::new())
    );
    assert_eq!(
        std::fs::read_to_string(root.join("deny.toml")).expect("read"),
        format!(
            "[bans]\n{begin}\ndeny = [\n    {{ crate = \"zbus\", reason = \"its own client\" }},\n]\n{end}\n"
        )
    );
    // A row of the technology table out of its form would drop its
    // packages' refusals (C-TECHNOLOGIES-1): it is said, and nothing is
    // written while it is.
    let technologies = atomos_conformance::technologies::TABLE;
    write(
        technologies,
        b"# kind: data\n\
          # columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t[standard:]\t[versions:]\twhy\n\
          a format\tatomos-a\tsees\tpng\t-\twhy\n",
    );
    let (written, unmended) = fixed(root, &every()).expect("fixed");
    assert_eq!(written, Vec::<String>::new());
    assert!(
        !unmended.is_empty() && unmended.iter().all(|finding| finding.path == technologies),
        "{unmended:?}"
    );
    std::fs::remove_file(root.join(technologies)).expect("removed");
    // A clippy.toml without its region is what the fix cannot mend.
    write("clippy.toml", b"doc-valid-idents = []\n");
    let (written, unmended) = fixed(root, &every()).expect("fixed");
    assert_eq!(written, Vec::<String>::new());
    assert_eq!(
        unmended
            .iter()
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>(),
        ["clippy.toml"]
    );
    std::fs::remove_file(root.join("clippy.toml")).expect("removed");
    assert_eq!(
        fixed(root, &every()).expect("fixed"),
        (Vec::new(), Vec::new())
    );
    std::fs::remove_file(root.join("deny.toml")).expect("removed");
    std::fs::create_dir(root.join("deny.toml")).expect("made");
    assert!(matches!(fixed(root, &every()), Err(Error::Unread { .. })));
    std::fs::remove_dir(root.join("deny.toml")).expect("removed");
    // A deny.toml that is a link, to a file outside the repository:
    // refused, and nothing written through it.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let outside = elsewhere.path().join("deny.toml");
    let unmended = format!("[bans]\n{begin}\ndeny = []\n{end}\n");
    std::fs::write(&outside, &unmended).expect("written");
    std::os::unix::fs::symlink(&outside, root.join("deny.toml")).expect("linked");
    let refused = fixed(root, &every()).expect_err("a link is opened through");
    assert!(
        matches!(&refused, Error::Unread { path, .. } if path.ends_with("deny.toml")),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        std::fs::read_to_string(&outside).expect("read"),
        unmended,
        "nothing written through a link"
    );
}

/// A workspace of one crate, `crates/a`, its library `lib`, in a
/// repository of its own at `root` that ignores rustfmt's backups, as
/// atomos's does, every file staged.
fn workspace(root: &std::path::Path, lib: &str) {
    atomos_testkit::repository::made(root, &[]);
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\"]\n",
    )
    .expect("written");
    std::fs::write(
        root.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("written");
    std::fs::write(root.join("crates/a/src/lib.rs"), lib).expect("written");
    std::fs::write(root.join(".gitignore"), "*.rs.bk\n").expect("written");
    git(root, &["add", "."]);
}

/// Out of rustfmt's form, and of rule 24's order.
const UNFORMED: &str = "#[derive(Clone, Debug)]\nstruct   S ;\n";

/// Verifies: REQ-CI-28. Technique: breakers, each a symbolic link the
/// working tree holds among a crate's sources whatever its name, red
/// without the fix -- a directory of modules linked out of the
/// repository (`mod part;`), and a file no `.rs` names that a `#[path]`
/// module is, both not yet tracked; one that Git ignores; the tracked
/// link to a Rust file.
/// Oracle: specification -- the fix ends in 1 naming the link, and
/// neither it nor rustfmt, which is not started, writes what the link
/// points at.
#[test]
fn the_fix_writes_through_no_linked_module_and_starts_no_rustfmt() {
    for (lib, link, target) in [
        ("mod part;\n", "part", "mod.rs"),
        (
            "#[path = \"data.txt\"]\nmod data;\n",
            "data.txt",
            "data.txt",
        ),
        ("#[path = \"x.rs.bk\"]\nmod x;\n", "x.rs.bk", "x.rs.bk"),
        ("mod linked;\n", "linked.rs", "linked.rs"),
    ] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root, lib);
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join(target);
        std::fs::write(&outside, UNFORMED).expect("written");
        let pointed = if target == "mod.rs" {
            elsewhere.path().to_owned()
        } else {
            outside.clone()
        };
        std::os::unix::fs::symlink(&pointed, root.join("crates/a/src").join(link)).expect("linked");
        if link == "linked.rs" {
            git(root, &["add", "."]);
        }
        let ended = crate::fix::run(root, &every(), &Output::kept(false).0);
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            UNFORMED,
            "nothing written through {link}"
        );
        assert_eq!(
            format!("{ended:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE),
            "{link}"
        );
        let Err(Error::Linked(found)) = fixed(root, &every()) else {
            panic!("{link} is no finding");
        };
        assert_eq!(
            found
                .iter()
                .map(|finding| (finding.path.as_str(), finding.rule))
                .collect::<Vec<_>>(),
            [(format!("crates/a/src/{link}").as_str(), "C-UNSAFE-1")]
        );
    }
}

/// Verifies: REQ-CI-28. Technique: equivalence partitioning over where
/// the link stands, a fault each -- a tracked crate's source directory
/// (beneath the crates' place), the crates' place itself, and the
/// directory above the fuzz targets' place -- replaced in the working
/// tree by a link to a directory outside the repository that holds a
/// file out of order. Oracle: specification -- the fix fails naming the
/// link, and writes nothing beneath it.
#[test]
fn the_fix_writes_beneath_no_linked_parent_of_a_tracked_file() {
    for (link, inside) in [
        ("crates/a/src", "lib.rs"),
        ("crates", "a/src/lib.rs"),
        ("fuzz", "targets/x.rs"),
    ] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root, UNFORMED);
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join(inside);
        std::fs::create_dir_all(outside.parent().expect("in a directory")).expect("made");
        std::fs::write(&outside, UNFORMED).expect("written");
        let replaced = root.join(link);
        if replaced.exists() {
            std::fs::remove_dir_all(&replaced).expect("removed");
        }
        std::os::unix::fs::symlink(elsewhere.path(), &replaced).expect("linked");
        let refused = fixed(root, &every()).expect_err("a linked parent");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {link}"
            )
        );
        let ended = crate::fix::run(root, &every(), &Output::kept(false).0);
        assert_eq!(
            format!("{ended:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE),
            "{link}"
        );
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            UNFORMED,
            "nothing written beneath {link}"
        );
    }
}

/// Verifies: REQ-CI-6144. Technique: partition -- one entry that is no
/// run's, and several. Oracle: specification -- each named, for its owner
/// to remove.
#[test]
fn what_is_no_run_s_in_the_runs_directory_is_named_each() {
    let runs = std::path::Path::new("/w/target/ci");
    assert_eq!(
        unnamed_said(runs, &[runs.join("1797700000-1")]),
        "/w/target/ci holds one entry named as no run is, which no run removes: remove it by \
         its name: 1797700000-1"
    );
    assert_eq!(
        unnamed_said(runs, &[runs.join("1797700000-1"), runs.join("notes")]),
        "/w/target/ci holds 2 entries named as no run is, which no run removes: remove each by \
         its name: 1797700000-1, notes"
    );
}

/// Verifies: REQ-CI-28. Technique: partition of the files of a change --
/// a tracked file changed, one not yet tracked, one committed and left
/// alone, one deleted -- and of its base: the history's, and a name that
/// is no commit. Oracle: specification -- the fix writes the change's
/// files alone, its manifest's keys too, and without a base fails saying
/// how to give one or the files.
#[test]
fn the_fix_writes_the_files_the_change_touches_against_its_base() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    atomos_testkit::repository::made(root, &["-b", "develop"]);
    let write = |path: &str, text: &str| {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    };
    let unordered = "#[derive(Clone, Debug)]\nstruct A;\n";
    write("crates/a/src/committed.rs", unordered);
    write("crates/a/src/changed.rs", "struct A;\n");
    write("crates/a/src/deleted.rs", unordered);
    git(root, &["add", "."]);
    git(
        root,
        &[
            "-c",
            "user.name=a",
            "-c",
            "user.email=",
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "feat: the start",
        ],
    );
    write("crates/a/src/changed.rs", unordered);
    write("crates/a/src/added.rs", unordered);
    write(
        "crates/a/Cargo.toml",
        "[package]\nversion.workspace = true\nname = \"atomos-a\"\n",
    );
    std::fs::remove_file(root.join("crates/a/src/deleted.rs")).expect("removed");
    let (written, unmended) = fixed(root, &Chosen::Touched(None)).expect("fixed");
    assert_eq!(
        written,
        [
            "crates/a/Cargo.toml",
            "crates/a/src/added.rs",
            "crates/a/src/changed.rs"
        ]
    );
    assert_eq!(unmended, Vec::new());
    assert_eq!(
        std::fs::read_to_string(root.join("crates/a/Cargo.toml")).expect("read"),
        "[package]\nname = \"atomos-a\"\nversion.workspace = true\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("crates/a/src/committed.rs")).expect("read"),
        unordered,
        "a file the change leaves alone is left alone"
    );
    let refused =
        fixed(root, &Chosen::Touched(Some("no-such-commit".to_owned()))).expect_err("no base");
    assert!(matches!(refused, Error::Unbased(_)), "{refused:?}");
    let ended = crate::fix::run(
        root,
        &Chosen::Touched(Some("no-such-commit".to_owned())),
        &Output::kept(false).0,
    );
    assert_eq!(
        format!("{ended:?}"),
        format!("{:?}", std::process::ExitCode::FAILURE)
    );
    // Nothing left: 0.
    let ended = crate::fix::run(root, &Chosen::Touched(None), &Output::kept(false).0);
    assert_eq!(
        format!("{ended:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
}

/// Verifies: REQ-CI-6138. Technique: partition of what the rules' job
/// shows of a file -- a patch, a file rustfmt refuses once put in order,
/// and one whose finding no fix mends. Oracle: specification.
#[test]
fn the_patch_shown_is_the_fix_s_or_why_there_is_none() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let mut tree = atomos_conformance::Tree::new();
    let refused = "crates/a/src/refused.rs";
    tree.insert(refused, "#[derive(Clone, Debug)]\nstruct A\nfn f() {}\n");
    let level = "crates/a/src/lib.rs";
    tree.insert(level, "//! A.\n\n#![warn(missing_docs)]\n");
    // A file that is no UTF-8 is its rule's finding, and shows no patch.
    let latin = "crates/a/src/latin.rs";
    tree.insert(latin, b"//! \xe9.\n#![warn(missing_docs)]\n".to_vec());
    let paths: std::collections::BTreeSet<&str> = [level, latin].into_iter().collect();
    assert_eq!(crate::fix::shown(root, &tree, &paths), Vec::<String>::new());
    let paths: std::collections::BTreeSet<&str> = [level, refused].into_iter().collect();
    let shown = crate::fix::shown(root, &tree, &paths);
    assert_eq!(shown.len(), 1, "{shown:?}");
    let said = "  FIX   crates/a/src/refused.rs: no patch: rustfmt could not format \
                crates/a/src/refused.rs as the fix put it in order: ";
    assert!(shown[0].starts_with(said), "{shown:?}");
    // A patch beside a refusal: the refusal stands after the patch's end,
    // apart from what `git apply` reads.
    let patched = "crates/a/src/patched.rs";
    let unordered = "#[derive(Clone, Debug)]\nstruct A;\n";
    tree.insert(patched, unordered);
    let paths: std::collections::BTreeSet<&str> = [level, patched, refused].into_iter().collect();
    let shown = crate::fix::shown(root, &tree, &paths);
    let mut wanted = vec![
        "  FIX   cargo xtask fix crates/a/src/patched.rs writes what these rules ask; the patch \
         it writes, for git apply in the repository's root:"
            .to_owned(),
    ];
    wanted.extend(
        crate::fix::patch(patched, unordered, "#[derive(Debug, Clone)]\nstruct A;\n")
            .lines()
            .map(str::to_owned),
    );
    wanted.push("  FIX   the patch ends here".to_owned());
    assert_eq!(shown[..wanted.len()], wanted[..], "{shown:?}");
    assert_eq!(shown.len(), wanted.len() + 1, "{shown:?}");
    assert!(shown[wanted.len()].starts_with(said), "{shown:?}");
}

/// Verifies: REQ-CI-28. Technique: specification -- the edition rustfmt is
/// handed is the one every member inherits. Oracle: the workspace's
/// manifest.
#[test]
fn rustfmt_formats_in_the_workspace_s_edition() {
    let manifest: toml::Table = include_str!("../../../../Cargo.toml")
        .parse()
        .expect("the workspace's manifest");
    let edition = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("edition"))
        .and_then(toml::Value::as_str);
    assert_eq!(edition, Some(crate::fix::EDITION));
}

/// Verifies: REQ-CI-28. Technique: state-transition -- a file written, a
/// file left to mend by hand, then one that cannot be read. Oracle:
/// specification -- 0 where nothing is left, 1 otherwise (§10's exit
/// codes).
#[test]
fn the_fix_ends_in_one_while_anything_is_left_or_unread() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    atomos_testkit::repository::made(root, &[]);
    let write = |path: &str, text: &[u8]| {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    };
    let ended = |chosen: &Chosen| {
        let code = crate::fix::run(root, chosen, &Output::kept(false).0);
        format!("{code:?}")
    };
    let failed = format!("{:?}", std::process::ExitCode::FAILURE);
    write("crates/a/src/a.rs", b"#[derive(Clone, Debug)]\nstruct A;\n");
    write("crates/a/src/b.rs", b"use crate::a; use std::fmt;\n");
    assert_eq!(ended(&every()), failed, "b.rs is left to mend by hand");
    assert_eq!(
        std::fs::read_to_string(root.join("crates/a/src/a.rs")).expect("read"),
        "#[derive(Debug, Clone)]\nstruct A;\n"
    );
    std::fs::remove_file(root.join("crates/a/src/b.rs")).expect("removed");
    assert_eq!(
        ended(&every()),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    write("crates/a/src/latin1.rs", b"// caf\xe9\n");
    assert_eq!(ended(&every()), failed, "a file that is no UTF-8");
}

/// Verifies: REQ-CI-6138. Technique: a breaker and its passer of the deps
/// stage's rule the fixer writes away, C-MANIFEST-1's order of a table of
/// dependencies. Oracle: the manifest put in order by hand, whose
/// difference from the breaker is the patch shown, and the rule, which
/// finds no order in it.
#[test]
fn a_manifest_s_dependencies_out_of_order_show_the_patch_that_orders_them() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = "crates/atomos-a/Cargo.toml";
    let breaker = "[package]\nname = \"atomos-a\"\n\n[dependencies]\nzeta = 1\nalpha = 1\n";
    let fixed = "[package]\nname = \"atomos-a\"\n\n[dependencies]\nalpha = 1\nzeta = 1\n";
    let rules = atomos_conformance::of(atomos_conformance::Set::Deps);
    let rule = rules
        .iter()
        .find(|rule| rule.id == "C-MANIFEST-1")
        .expect("the shape's rule");
    let judged = |text: &str| {
        let mut tree = atomos_conformance::Tree::new();
        tree.insert(path, text);
        let orders: Vec<String> = (rule.check)(&tree)
            .into_iter()
            .map(|finding| finding.message)
            .filter(|message| message.contains("out of order"))
            .collect();
        let paths: std::collections::BTreeSet<&str> = [path].into_iter().collect();
        (orders, crate::fix::shown(directory.path(), &tree, &paths))
    };
    let (orders, shown) = judged(breaker);
    assert_eq!(
        orders,
        ["[dependencies] lists alpha after zeta, out of order"]
    );
    let mut expected = vec![format!(
        "  FIX   cargo xtask fix {path} writes what these rules ask; the patch it writes, for git \
         apply in the repository's root:"
    )];
    expected.extend(
        crate::fix::patch(path, breaker, fixed)
            .lines()
            .map(str::to_owned),
    );
    expected.push("  FIX   the patch ends here".to_owned());
    assert_eq!(shown, expected);
    assert_eq!(judged(fixed), (Vec::new(), Vec::new()));
}

/// Verifies: REQ-CI-28. Technique: partition of the paths a person names
/// -- from a crate's directory, the root itself, from above, a path that
/// names nothing, one outside the repository. Oracle: Git's names from the
/// repository's root.
#[test]
fn the_paths_named_are_read_from_the_working_directory() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().join("repository");
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    std::fs::write(root.join("crates/a/src/lib.rs"), "").expect("written");
    let named = |here: &std::path::Path, words: &[&str]| {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        crate::fix::given(here, &root, &words).map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        named(&root.join("crates/a"), &["src/lib.rs", "."]),
        Ok(vec![
            "crates/a/src/lib.rs".to_owned(),
            "crates/a".to_owned()
        ])
    );
    assert_eq!(named(&root, &["."]), Ok(vec![".".to_owned()]));
    // `..` and `.` taken lexically, down and then up: within, the root,
    // and above it.
    assert_eq!(
        named(
            &root.join("crates/a"),
            &["./src/../src/lib.rs", "src/../../.."]
        ),
        Ok(vec!["crates/a/src/lib.rs".to_owned(), ".".to_owned()])
    );
    assert_eq!(
        named(&root.join("crates/a"), &["src/../../../.."]),
        Err(format!(
            "src/../../../.. lies outside the repository at {}",
            root.display()
        ))
    );
    assert_eq!(
        named(&root.join("crates/a"), &["src/none.rs"]),
        Err("src/none.rs names nothing in the working tree".to_owned())
    );
    assert_eq!(
        named(directory.path(), &["."]),
        Err(format!(
            ". lies outside the repository at {}",
            root.display()
        ))
    );
}

// Requirement: a whole commit tier over its bound on a machine loaded
// above one a core counts by its run once more on the machine quiet, the
// first's figure handed to it to say (decision 0279 as amended
// 2026-12-30, the coordinator's ruling 2). Technique: partition -- under
// the bound, over it on a quiet machine, over it on a loaded one that came
// to be quiet, and on one that did not. Oracle: the rule's words.
#[test]
fn a_run_over_its_bound_on_a_loaded_machine_counts_by_its_run_once_more() {
    use std::process::ExitCode;

    use crate::history::Load;
    let over = Said {
        notes: Vec::new(),
        failures: vec![
            "the commit tier spent 240.0 s of the processor, its bound 230 s".to_owned(),
        ],
        over: true,
    };
    let under = Said {
        over: false,
        ..over.clone()
    };
    let loaded = Some(Load {
        start: 2.5,
        end: 2.0,
    });
    let quiet = Some(Load {
        start: 0.5,
        end: 0.5,
    });
    let first = |said: &Said, load| (ExitCode::FAILURE, Some((said.clone(), load)));
    let handed = std::cell::RefCell::new(Vec::new());
    let mut again = |before: &str| {
        handed.borrow_mut().push(before.to_owned());
        Ok(ExitCode::SUCCESS)
    };
    let ran = |first, quieted: bool, again: &mut dyn FnMut(&str) -> Result<ExitCode, Error>| {
        super::repeated(first, || quieted, again).expect("a status")
    };
    assert_eq!(
        ran(first(&under, loaded), true, &mut again),
        ExitCode::FAILURE
    );
    assert_eq!(
        ran(first(&over, quiet), true, &mut again),
        ExitCode::FAILURE
    );
    assert_eq!(
        ran(first(&over, loaded), false, &mut again),
        ExitCode::FAILURE
    );
    assert_eq!(
        ran((ExitCode::FAILURE, None), true, &mut again),
        ExitCode::FAILURE
    );
    assert!(handed.borrow().is_empty(), "{handed:?}");
    assert_eq!(
        ran(first(&over, loaded), true, &mut again),
        ExitCode::SUCCESS
    );
    assert_eq!(
        *handed.borrow(),
        [
            "the run before this one, on a machine loaded with 2.50 a core as it started: the commit \
          tier spent 240.0 s of the processor, its bound 230 s"
        ]
    );
}

// Requirement: a wait for a quiet machine the caller names in no whole
// minutes is refused and said, never a default in its place (the review's
// finding 6). Technique: partition -- the minutes unset, named, zero and
// unreadable. Oracle: the review's words.
#[test]
fn the_minutes_to_wait_for_a_quiet_machine_are_read_or_refused() {
    use std::ffi::OsString;

    assert_eq!(super::quiet_within(None), Ok(super::QUIET_WITHIN));
    assert_eq!(
        super::quiet_within(Some(OsString::from(" 5 "))).map(|within| within.as_secs()),
        Ok(300)
    );
    assert_eq!(
        super::quiet_within(Some(OsString::from("0"))),
        Ok(Duration::ZERO)
    );
    for unread in ["5m", "-1", ""] {
        assert_eq!(
            super::quiet_within(Some(OsString::from(unread))),
            Err(super::Unwaitable(unread.to_owned()))
        );
    }
}

// Requirement: the machine is quiet enough for the run once more below
// 60 % of its processors' time busy over a window (the coordinator's
// ruling 4 of 2026-12-30), and a wait that cannot be made -- no minutes,
// unreadable minutes, an unreadable machine, a run interrupted -- leaves
// the first verdict standing, said. Technique: partition -- a machine
// quiet after a busy window, one that stays busy, one unreadable, the
// minutes zero and unreadable, a run interrupted. Oracle: the rulings'
// words.
#[test]
fn the_wait_for_a_quiet_machine_is_judged_by_its_busy_share() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};

    use crate::budgets::quiet::{Error as Unmeasured, MOST_BUSY, Window};
    let window = |busy| Window {
        busy,
        busiest: Vec::new(),
        most: MOST_BUSY,
    };
    let interrupted = Arc::new(AtomicI32::new(0));
    let long = Ok(super::QUIET_WITHIN);
    let (output, kept) = Output::kept(false);
    let mut windows = vec![window(599), window(600)];
    assert!(super::quieted(
        &output,
        &interrupted,
        long.clone(),
        &mut || { windows.pop().ok_or(Unmeasured::Ended) }
    ));
    let said = kept.status();
    assert!(said.contains("not quiet yet: 60.0 %"), "{said}");
    assert!(
        said.contains("quiet: 59.9 % of the processors' time busy, 59.9 % at the most"),
        "{said}"
    );
    let (output, kept) = Output::kept(false);
    assert!(!super::quieted(
        &output,
        &interrupted,
        Ok(Duration::ZERO),
        &mut || Ok(window(0))
    ));
    assert!(
        kept.status().contains("ATOMOS_CI_QUIET_WITHIN=0"),
        "{}",
        kept.status()
    );
    let (output, kept) = Output::kept(false);
    assert!(!super::quieted(
        &output,
        &interrupted,
        Err(super::Unwaitable("5m".to_owned())),
        &mut || Ok(window(0))
    ));
    assert!(
        kept.status()
            .contains("ATOMOS_CI_QUIET_WITHIN=5m names no whole number of minutes"),
        "{}",
        kept.status()
    );
    let (output, kept) = Output::kept(false);
    assert!(!super::quieted(
        &output,
        &interrupted,
        Ok(crate::budgets::quiet::WINDOW / 2),
        &mut || Ok(window(900))
    ));
    assert!(
        kept.status().contains("was not quiet within"),
        "{}",
        kept.status()
    );
    let (output, kept) = Output::kept(false);
    assert!(!super::quieted(
        &output,
        &interrupted,
        long.clone(),
        &mut || {
            Err(Unmeasured::Unformed {
                path: "/proc/stat".into(),
            })
        }
    ));
    assert!(
        kept.status().contains("this run's verdict stands"),
        "{}",
        kept.status()
    );
    let (output, kept) = Output::kept(false);
    let signalled = Arc::clone(&interrupted);
    let mut busy = move || {
        signalled.store(15, Ordering::SeqCst);
        Ok(window(900))
    };
    assert!(!super::quieted(
        &output,
        &interrupted,
        long.clone(),
        &mut busy
    ));
    assert!(
        kept.status().contains("ended by a signal"),
        "{}",
        kept.status()
    );
    assert!(!super::quieted(&output, &interrupted, long, &mut || Ok(
        window(0)
    )));
}

// Requirement: the refusals' job keeps each set of crates' place from
// run to run (crate::refusals, "A place of its own"), so a run compiles
// again only what changed. Technique: equivalence partitions (two
// runs' directories against the places). Oracle: the plan's build
// directory of the job (crate::refusals::BUILD) and the runs' place.
#[test]
fn the_refusals_places_are_kept_beside_the_runs_and_in_none_of_them() {
    let root = std::path::Path::new("/checkout");
    let places = crate::refusals::places(root);
    assert_eq!(places, crate::refusals::places(root), "the same each run");
    let target = super::target_directory(root);
    assert_eq!(
        places.strip_prefix(&target).ok(),
        Some(std::path::Path::new(crate::refusals::PLACES))
    );
    assert!(!places.starts_with(target.join("ci")), "in no run");
    // Where cargo's target directory is the checkout's own, the plan
    // gives the job the very directory its places are in.
    assert_eq!(
        root.join(crate::refusals::BUILD),
        root.join("target").join(crate::refusals::PLACES)
    );
}
