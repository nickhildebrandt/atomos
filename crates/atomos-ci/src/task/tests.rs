// SPDX-License-Identifier: Apache-2.0

//! The tests of `cargo xtask`'s commands: each read from its words, run,
//! and said. Apart from the commands so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::ffi::OsString;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use atomos_arguments::{Asked as Read, Environment};
use atomos_output::Output;

use super::{
    Error, Misread, Misused, NO_BUS, bound_of, drivers_unheld, failures_of, grammar, how,
    outcome_said, setup_failures, summarised, summary_of, unnamed_said, unread_by_either, whole,
    withheld_into,
};
use crate::commits::Messages;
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

/// The words `line`, the program's name first, as the kernel hands them.
fn words_of(line: &[&str]) -> Vec<OsString> {
    let mut words = vec![OsString::from("cargo xtask")];
    words.extend(line.iter().map(OsString::from));
    words
}

/// Verifies: REQ-CI-778. Technique: error guessing -- the coverage's
/// task named with nothing to judge. Oracle: the tree's refusal of a
/// missing operand, and the status a usage error ends with.
#[test]
fn the_coverage_task_is_the_driver_s() {
    let (output, kept) = Output::kept(false);
    assert_eq!(
        super::dispatch(words_of(&["__coverage"]), &output),
        ExitCode::from(super::USAGE)
    );
    assert!(
        kept.status()
            .starts_with("cargo xtask: missing exports operand\n"),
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
/// so a command line that names no command has its refusal there and
/// ends with the status a usage error ends with.
#[test]
fn the_entry_shows_its_task_on_the_process_s_own_streams() {
    if std::env::var_os(ENTERING).is_some() {
        let exit = super::main(words_of(&[]));
        assert_eq!(exit, ExitCode::from(super::USAGE));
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
    assert!(
        shown.contains(
            "cargo xtask: missing command\nTry 'cargo xtask --help' for more information.\n"
        ),
        "{shown}"
    );
}

/// Verifies: REQ-CI-6115. Technique: partition -- the fluidity harness's
/// command, any other, the help and the version, through a display handed
/// over. Oracle: CONTRIBUTING §6b -- every command, the harness's too,
/// shows what it does through the one display it is handed, so that
/// nothing reaches the test program's own streams; and decision 0068 --
/// the version is the line every program says, `atomos_version::STATED`
/// after the name.
#[test]
fn every_command_shows_itself_through_the_display_it_is_handed() {
    let (output, kept) = Output::kept(false);
    assert_eq!(
        super::dispatch(words_of(&["trace", "verify"]), &output),
        ExitCode::from(super::USAGE)
    );
    assert!(
        kept.status().starts_with("cargo xtask: missing "),
        "{}",
        kept.status()
    );
    assert_eq!(
        super::dispatch(words_of(&["--help"]), &output),
        ExitCode::SUCCESS
    );
    assert!(
        kept.answered().starts_with("Usage: cargo xtask "),
        "{}",
        kept.answered()
    );
    assert_eq!(
        super::dispatch(words_of(&["--version"]), &output),
        ExitCode::SUCCESS
    );
    assert!(
        kept.answered()
            .contains(&format!("cargo xtask {}\n", atomos_version::STATED)),
        "{}",
        kept.answered()
    );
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
    // What the command says, kept: the test reads what it wrote.
    let (output, kept) = Output::kept(false);
    let to_said = to.display().to_string();
    let ended = super::dispatch(
        words_of(&[
            "evidence",
            "create",
            "--output",
            &to_said,
            &missing.display().to_string(),
        ]),
        &output,
    );
    assert_eq!(ended, ExitCode::FAILURE);
    assert!(
        kept.status()
            .starts_with(&format!("error: {} could not be read: ", missing.display())),
        "{}",
        kept.status()
    );
    let ended = super::dispatch(
        words_of(&[
            "evidence",
            "create",
            "--output",
            &to_said,
            &from.display().to_string(),
        ]),
        &output,
    );
    assert_eq!(ended, ExitCode::SUCCESS);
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
        note: None,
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
        note: None,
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

/// Technique: scenario -- a run whose job passed and said what it did not
/// reach, beside jobs that passed and said nothing. Oracle: the rule that
/// a pass short of its work is never read as a whole one: the job's row
/// says "passed" and its note, the others "passed" alone.
#[test]
fn a_pass_s_note_stands_beside_it_in_its_row() {
    let whole = planned(&Asked::default());
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    ended[1] = Done {
        note: Some("8 of 11 rows had no round".to_owned()),
        ..done(Outcome::Passed)
    };
    let (summary, _, _) = summary_of(&whole, &ended, &[]);
    let text = format!("{summary:?}");
    assert!(text.contains("passed: 8 of 11 rows had no round"), "{text}");
    assert_eq!(text.matches("had no round").count(), 1, "{text}");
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
                 /run/ci; rerun it alone with: cargo xtask test {}",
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

/// Verifies: M3.221, the tier after landing as `test --after-landing`
/// (the coordinator's ruling of 2026-12-31). Technique: partition -- the
/// switch alone, beside a stage, beside a test run again. Oracle:
/// specification -- the tier is asked and keeps going, as the feature
/// tier does; a stage beside it is refused as misused, a test again, the
/// first answer or a part by the tree.
#[test]
fn the_tier_after_landing_is_test_s_switch() {
    let asked = read(&["test", "--after-landing"]).expect("asked");
    assert_eq!(asked.tier, Some(Tier::AfterLanding));
    assert!(asked.keep_going);
    assert_eq!(asked.stages, Vec::<Stage>::new());
    assert_eq!(
        read(&["test", "--after-landing", "commit"]),
        Err(Misused::AfterLanding)
    );
    for words in [
        &["test", "--after-landing", "--record", "1-2", "--only", "a"][..],
        &["test", "--after-landing", "--first"],
        &["test", "--after-landing", "--part", "1/2"],
    ] {
        assert_eq!(refusal(words).1, grammar::USAGE.status, "{words:?}");
    }
}

// Requirement: REQ-CI-6142 -- the driver's own program runs the job of the
// loom models. Technique: the one partition that needs no build, a
// repository without a workspace. Oracle: the job's own failure, naming
// the crates whose models it builds.
#[test]
fn the_driver_s_own_program_runs_the_loom_models_job() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let within = super::Within {
        tier: Tier::Feature,
        strict: false,
        run: directory.path().join("run"),
        history: directory.path().join("history"),
        driver: directory.path().join("driver"),
        base: None,
        cores: None,
        record: None,
    };
    let outcome = super::ran(&plan::Work::Loom, directory.path(), log, &within);
    assert!(
        matches!(&outcome, (Outcome::Failed(why), None)
        if why.starts_with(&format!(
            "the loom models of {} did not pass clippy: cargo ended with status 101",
            plan::LOOM_CRATES.join(", ")
        ))),
        "{outcome:?}"
    );
}

/// `words` read by `cargo xtask`'s tree, in an environment that sets
/// nothing: the invocation, or the refusal.
fn reading(words: &[&str]) -> Result<atomos_arguments::Invocation, atomos_arguments::Error> {
    let words: Vec<OsString> = words.iter().map(OsString::from).collect();
    match atomos_arguments::read(&grammar::PROGRAM, &words, &Environment::default()) {
        Ok(Read::Run(invocation)) => Ok(invocation),
        Ok(other) => panic!("{words:?} asks no run: {other:?}"),
        Err(error) => Err(error),
    }
}

/// What the pipeline's verb `words` begin with asks of a run: `validate`
/// the commit tier, `test` the feature tier or with stages named none,
/// `publish` the release tier.
fn read(words: &[&str]) -> Result<Asked, Misused> {
    let invocation = reading(words).expect("read by the tree");
    let tier = match invocation.command().name {
        "validate" => Some(Tier::Commit),
        "test" if invocation.flag(&grammar::AFTER_LANDING) => Some(Tier::AfterLanding),
        "test" if invocation.operands.is_empty() => Some(Tier::Feature),
        "test" => None,
        "publish" => Some(Tier::Release),
        other => panic!("{other} is no verb of the pipeline"),
    };
    super::asked_of(&invocation, tier).expect("read as declared")
}

/// What `cargo xtask` writes to standard error refusing `words`, and the
/// status it exits with.
fn refusal(words: &[&str]) -> (String, u8) {
    let error = reading(words).expect_err("refused");
    let said = String::from_utf8(error.report(std::ffi::OsStr::new(grammar::NAME))).expect("text");
    (said, error.status)
}

/// Verifies: M3.221 (the coordinator's ruling of 2026-12-28: `validate`
/// is stage 1, `test` stage 2, `publish` stage 3, and the CI's stages are
/// run as `test <stage>`, as `ci <stage>` ran them). Technique: partition
/// -- each verb alone, with its flags, `test` with stages, `publish` with
/// stages; `validate` with a stage refused by the tree. Oracle:
/// specification (docs/cli/standard.md's part on `cargo xtask`; the
/// feature tier keeps going asked or not, another run only where asked).
#[test]
fn each_verb_of_the_pipeline_asks_its_tier_and_test_its_stages_alone() {
    for (verb, tier) in [
        ("validate", Tier::Commit),
        ("test", Tier::Feature),
        ("publish", Tier::Release),
    ] {
        assert_eq!(
            read(&[verb]),
            Ok(Asked {
                keep_going: tier == Tier::Feature,
                tier: Some(tier),
                ..Asked::default()
            }),
            "{verb}"
        );
        assert_eq!(
            read(&[verb, "--strict", "--keep-going"]),
            Ok(Asked {
                strict: true,
                keep_going: true,
                tier: Some(tier),
                ..Asked::default()
            }),
            "{verb}"
        );
    }
    // Every stage runs alone under test, in no tier, as each runs alone.
    for stage in Stage::ALL {
        assert_eq!(
            read(&["test", stage.word()]),
            Ok(Asked {
                stages: vec![stage],
                ..Asked::default()
            }),
            "{stage}"
        );
    }
    assert_eq!(
        read(&["test", "--strict", "docbuild", "affected"]),
        Ok(Asked {
            strict: true,
            stages: vec![Stage::Docbuild, Stage::Affected],
            ..Asked::default()
        })
    );
    assert_eq!(
        read(&["publish", "lint", "effect"]),
        Ok(Asked {
            tier: Some(Tier::Release),
            stages: vec![Stage::Lint, Stage::Effect],
            ..Asked::default()
        })
    );
    let said = reading(&["test", "-n", "docbuild"]).expect("read");
    assert!(said.flag(&grammar::DRY_RUN));
    let said = reading(&["validate", "--dry-run"]).expect("read");
    assert!(said.flag(&grammar::DRY_RUN));
    // Stage 1 is the commit tier whole: a word after it names what it
    // judges, and a stage is none of those.
    let (said, status) = refusal(&["validate", "lint"]);
    assert!(
        said.starts_with("cargo xtask: unknown command 'lint'"),
        "{said}"
    );
    assert_eq!(status, super::USAGE);
    // Its flags are its own run's: a command beneath it refuses them.
    let (said, _) = refusal(&["validate", "--strict", "derived"]);
    assert!(
        said.starts_with("cargo xtask: unrecognized option '--strict'"),
        "{said}"
    );
}

/// Verifies: M3.221, the commit stage's input named, never told by its
/// content. Technique: partition -- a message, a range, both, either
/// without the commit stage first. Oracle: specification (the hook's
/// line, CONTRIBUTING §9).
#[test]
fn the_commit_stage_is_handed_a_message_or_a_range_by_name() {
    assert_eq!(
        read(&["test", "--message", ".git/COMMIT_EDITMSG", "commit"]),
        Ok(Asked {
            stages: vec![Stage::Commit],
            messages: Messages::File(".git/COMMIT_EDITMSG".into()),
            ..Asked::default()
        })
    );
    assert_eq!(
        read(&["test", "commit", "--commits", "HEAD~2..HEAD"]),
        Ok(Asked {
            stages: vec![Stage::Commit],
            messages: Messages::Range("HEAD~2..HEAD".to_owned()),
            ..Asked::default()
        })
    );
    assert_eq!(
        read(&["test", "--message", "m", "--commits", "HEAD", "commit"]),
        Err(Misused::Both)
    );
    for words in [
        &["test", "--message", "m"][..],
        &["test", "--commits", "HEAD", "lint"],
        &["test", "--message", "m", "lint", "commit"],
    ] {
        assert_eq!(read(words), Err(Misused::Uncommitted), "{words:?}");
    }
    assert_eq!(
        atomos_error::said(&Misused::Uncommitted),
        "--message and --commits are the commit stage's, named first: test --message <FILE> \
         commit"
    );
}

// Requirement: M0.306, a part is one part of the effect stage, named
// alone. Technique: partition over what `--part` names and its
// boundaries. Oracle: the brief's grammar, `publish --part i/n effect`.
#[test]
fn a_part_is_asked_of_the_effect_stage_alone() {
    let part = |index, count| crate::partition::Part::new(index, count).expect("a part");
    assert_eq!(
        read(&["publish", "--part", "2/2", "effect"]),
        Ok(Asked {
            tier: Some(Tier::Release),
            stages: vec![Stage::Effect],
            part: Some(part(2, 2)),
            ..Asked::default()
        })
    );
    assert_eq!(
        read(&["publish", "-n", "--part", "1/16", "effect"]),
        Ok(Asked {
            tier: Some(Tier::Release),
            stages: vec![Stage::Effect],
            part: Some(part(1, 16)),
            ..Asked::default()
        })
    );
    // Named alone under test, the part runs as the effect stage alone.
    assert_eq!(
        read(&["test", "--part", "1/16", "effect"]),
        Ok(Asked {
            stages: vec![Stage::Effect],
            part: Some(part(1, 16)),
            ..Asked::default()
        })
    );
    // The whole tier, another stage, the effect stage beside another are
    // no part.
    for words in [
        &["publish", "--part", "1/2"][..],
        &["publish", "--part", "1/2", "coverage"],
        &["publish", "--part", "1/2", "effect", "package"],
    ] {
        assert_eq!(read(words), Err(Misused::Parted), "{words:?}");
    }
    assert_eq!(
        atomos_error::said(&Misused::Parted),
        "--part runs a part of the effect stage, named alone: --part 1/2 effect"
    );
    // A part that is none is refused by the reader, in GNU's words.
    let (said, status) = refusal(&["publish", "--part", "3/2", "effect"]);
    assert!(
        said.starts_with("cargo xtask: invalid argument '3/2' for '--part'"),
        "{said}"
    );
    assert_eq!(status, super::USAGE);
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
        unlaid[0].contains("`cargo xtask build sysroot`"),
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

/// Verifies: M3.221, `--record` in place of `rerun`. Technique: partition
/// -- the run and its test, either alone, `--program` and `--times`
/// without them. Oracle: specification (the relations the tree declares).
#[test]
fn a_test_of_a_record_is_run_again_by_its_run_and_its_name() {
    let said =
        reading(&["test", "--record", "r1", "--only", "a::b", "--times", "3"]).expect("read");
    assert!(said.flag(&grammar::RECORD));
    assert_eq!(
        said.value::<String>(&grammar::ONLY),
        Ok(Some("a::b".to_owned()))
    );
    assert_eq!(
        said.value::<std::num::NonZeroU32>(&grammar::TIMES),
        Ok(std::num::NonZeroU32::new(3))
    );
    for words in [
        &["test", "--record", "r1"][..],
        &["test", "--only", "a::b"],
        &["test", "--times", "2"],
        &["test", "--program", "atomos-ci"],
        &["test", "--record", "r1", "--only", "a::b", "--times", "0"],
        // A run's flags beside the record: a test run again is no run.
        &["test", "-n", "--record", "r1", "--only", "a::b"],
        &["test", "--record", "r1", "--only", "a::b", "--strict"],
        &["test", "--record", "r1", "--only", "a::b", "--keep-going"],
        &["test", "--record", "r1", "--only", "a::b", "--part", "1/2"],
        &[
            "test",
            "--record",
            "r1",
            "--only",
            "a::b",
            "--commits",
            "a..b",
        ],
        &["test", "--record", "r1", "--only", "a::b", "--message", "m"],
    ] {
        let (said, status) = refusal(words);
        assert!(said.starts_with("cargo xtask: "), "{words:?}: {said}");
        assert!(
            said.ends_with("Try 'cargo xtask test --help' for more information.\n"),
            "{words:?}: {said}"
        );
        assert_eq!(status, super::USAGE, "{words:?}");
    }
    // A stage beside the record: refused by the verb, before anything runs.
    let staged = reading(&["test", "--record", "r1", "--only", "a::b", "clippy"]).expect("read");
    assert_eq!(super::rerun_of(&staged), Ok(Err(Misused::Recorded)));
    let asked = super::rerun_of(&said)
        .expect("read as declared")
        .expect("a test again");
    assert_eq!(
        (asked.run.as_str(), asked.test.as_str(), asked.times),
        ("r1", "a::b", 3)
    );
    assert_eq!((asked.condition, asked.seed), (None, None));
    // The record is test's: stage 1 and stage 3 take none.
    let (said, _) = refusal(&["validate", "--record", "r1", "--only", "a::b"]);
    assert!(
        said.starts_with("cargo xtask: unrecognized option '--record'"),
        "{said}"
    );
}

/// Verifies: REQ-CI-605, a test run again under a row of the flakes
/// stage's. Technique: partition -- `--condition` without the record, a
/// row that is no number, none or beyond the stage's, a seed without its
/// row, and the last row with its seed. Oracle: specification (the
/// relations the tree declares; the stage's rows).
#[test]
fn a_test_of_a_record_is_run_again_under_a_row_of_the_flakes_stage_s() {
    fn again_under<'a>(more: &[&'a str]) -> Vec<&'a str> {
        let mut words = vec!["test", "--record", "r1", "--only", "a::b"];
        words.extend_from_slice(more);
        words
    }
    // No row, a word for one, a seed without its row; a row without the record.
    let beside = [
        &["--condition", "0"][..],
        &["--condition", "one"],
        &["--seed", "s"],
    ];
    for words in
        beside
            .map(again_under)
            .iter()
            .map(Vec::as_slice)
            .chain([&["test", "--condition", "1"][..]])
    {
        let (said, status) = refusal(words);
        assert!(said.starts_with("cargo xtask: "), "{words:?}: {said}");
        assert_eq!(status, super::USAGE, "{words:?}");
    }
    let rows = crate::flakes::conditions::ROWS.len();
    let (last, beyond) = (rows.to_string(), (rows + 1).to_string());
    let under = reading(&again_under(&[
        "--condition",
        &last,
        "--seed",
        "s/11.1/x test/a",
    ]));
    let asked = super::rerun_of(&under.expect("read"))
        .expect("read as declared")
        .expect("a test again");
    assert_eq!(
        (asked.condition, asked.seed.as_deref()),
        (Some(rows), Some("s/11.1/x test/a"))
    );
    // A row beyond the stage's: refused by the verb.
    let none = reading(&again_under(&["--condition", &beyond])).expect("read");
    assert_eq!(super::rerun_of(&none), Ok(Err(Misused::Row)));
}

/// Verifies: M3.221, `doctor` and `setup` name what to set up for.
/// Technique: partition -- nothing, one stage, a group, a misspelling.
/// Oracle: specification (`ci/tools.tsv`'s stages; Q-318: doctor is
/// setup's look).
#[test]
fn setup_and_doctor_name_what_to_set_up_for() {
    let scope = |words: &[&str]| {
        reading(words)
            .expect("read")
            .value::<crate::tools::Scope>(&grammar::FOR)
            .expect("readable")
            .map(|scope| scope.0)
    };
    assert_eq!(scope(&["setup"]), None);
    assert_eq!(
        scope(&["doctor", "--for", "package"]),
        Some(vec![Stage::Package])
    );
    assert_eq!(
        scope(&["setup", "-n", "--for", "docs,docbuild"]),
        Some(vec![Stage::Docs, Stage::Docbuild])
    );
    let (said, status) = refusal(&["setup", "--for", "pakage"]);
    assert!(
        said.starts_with("cargo xtask: invalid argument 'pakage' for '--for'"),
        "{said}"
    );
    assert_eq!(status, super::USAGE);
    let (said, _) = refusal(&["doctor", "now"]);
    assert_eq!(
        said,
        "cargo xtask: extra operand 'now'\nTry 'cargo xtask doctor --help' for more \
         information.\n"
    );
}

/// `cargo xtask` run in this process with `words` after its name: what it
/// exits with.
fn exits(words: &[&str]) -> ExitCode {
    let mut arguments = vec![OsString::from(grammar::NAME)];
    arguments.extend(words.iter().map(OsString::from));
    super::main(arguments)
}

/// Verifies: M3.221, CLI-041 (review of 2026-12-27, findings 1 and 9).
/// Technique: partition -- the version, a command that answers a JSON
/// document, one that answers none yet, a verb misused each way only the
/// verb sees, a command its module runs, a task of the driver's own that
/// cannot read its history. Oracle: specification (docs/cli/standard.md's
/// statuses: 0 done, 1 failed, 3 the command line wrong; `--json` is every
/// command's flag, so a command that answers no document yet fails, and
/// does not call a line the tree took wrong).
#[test]
fn the_driver_exits_with_what_each_command_line_comes_to() {
    assert_eq!(exits(&["--version"]), ExitCode::SUCCESS);
    assert_eq!(exits(&["stage", "list", "--json"]), ExitCode::SUCCESS);
    assert_ne!(grammar::FAILED.status, super::USAGE);
    assert_eq!(
        exits(&["validate", "fold", "--onto", "HEAD", "block", "--json"]),
        ExitCode::from(grammar::FAILED.status)
    );
    // Misuses only the verb sees: usage errors, before anything runs.
    assert_eq!(
        exits(&["publish", "--part", "1/2", "lint"]),
        ExitCode::from(super::USAGE)
    );
    assert_eq!(
        exits(&["test", "--record", "r1", "--only", "a::b", "clippy"]),
        ExitCode::from(super::USAGE)
    );
    // The move's comparison of two checkouts that are not there fails.
    assert_eq!(
        exits(&[
            "validate",
            "layout",
            "--before",
            "/nonexistent/before",
            "--after",
            "/nonexistent/after",
        ]),
        ExitCode::FAILURE
    );
    // A history that cannot be read -- a directory -- judges nothing: the
    // judge fails before it reads the run's results.
    assert_eq!(
        exits(&[
            "validate",
            "times",
            "--history",
            env!("CARGO_MANIFEST_DIR"),
            "--tier",
            "commit"
        ]),
        ExitCode::FAILURE
    );
}

/// Verifies: M3.221 (review of 2026-12-27, finding 1): a misreading is said
/// in one place for every command. Technique: error guessing -- a word the
/// reader refuses, handed past it; an operand the tree requires, taken
/// away. Oracle: specification (`Misread`: the program's fault, never the
/// command line's, which fails with status 1 naming what was misread).
#[test]
fn a_misreading_of_any_command_is_said_by_the_one_dispatch_and_fails() {
    let words: Vec<OsString> = ["__shares", "shares", "run"]
        .iter()
        .map(OsString::from)
        .collect();
    let mut invocation = reading(&["__shares", "shares", "run"]).expect("read");
    // A path is never empty: the reader refuses one.
    *invocation.operands.first_mut().expect("an operand") = OsString::new();
    let (output, kept) = Output::kept(false);
    assert!(
        matches!(
            super::dispatched(&invocation, &words, &output),
            Err(Misread::Unreadable { ref of, .. }) if of == "SHARES"
        ),
        "{:?}",
        super::dispatched(&invocation, &words, &output)
    );
    assert_eq!(
        super::run_command(&invocation, &words, &output),
        ExitCode::FAILURE
    );
    assert!(
        kept.status().contains("a fault of cargo xtask"),
        "{}",
        kept.status()
    );
    invocation.operands.clear();
    invocation.assigned.clear();
    assert_eq!(
        super::dispatched(&invocation, &words, &output),
        Err(Misread::Absent("SHARES".to_owned()))
    );
    assert_eq!(
        super::run_command(&invocation, &words, &output),
        ExitCode::FAILURE
    );
}

/// Verifies: M3.221, CLI-041: `doctor --json` answers what is lacking, and
/// what cannot be written is said. Technique: partition -- a host lacking
/// everything, a result that serialises, one that does not. Oracle:
/// specification (the envelope of docs/cli/standard.md; status 1 where
/// something is lacking, as `doctor` exits).
#[test]
fn doctor_s_document_fails_where_something_is_lacking_or_cannot_be_written() {
    let invocation = reading(&["doctor", "--json"]).expect("read");
    let bare = |_: &std::path::Path| crate::tools::Host::default();
    let (output, _kept) = Output::kept(false);
    assert_eq!(
        super::set_up(&invocation, true, None, &output, &bare),
        ExitCode::FAILURE
    );
    assert_eq!(
        super::json_answered(&output, &["lint"], ExitCode::SUCCESS),
        ExitCode::SUCCESS
    );
    // A map whose keys are no strings is no JSON object.
    let unwritable = std::collections::BTreeMap::from([((1_u8, 2_u8), 3_u8)]);
    assert_eq!(
        super::json_answered(&output, &unwritable, ExitCode::SUCCESS),
        ExitCode::FAILURE
    );
}

/// Verifies: M3.221, refusals in GNU's words, each kind once. Technique:
/// partition over the refusal's kinds. Oracle: glibc's `getopt_long` and
/// coreutils' texts, as atomos-arguments words them.
#[test]
fn a_refused_command_line_is_said_in_gnu_s_words() {
    for (words, first) in [
        (&["--fast"][..], "unrecognized option '--fast'"),
        (&["test", "-Q"], "invalid option -- 'Q'"),
        (&["test", "--part"], "option '--part' requires an argument"),
        (
            &["test", "--strict=yes"],
            "option '--strict' doesn't allow an argument",
        ),
        (
            &["test", "lint", "dcos"],
            "invalid argument 'dcos' for 'STAGE'",
        ),
        (&[], "missing command"),
        (&["history", "verify"], "missing history operand"),
        (&["history", "verify", "h.tsv"], "missing option '--tier'"),
    ] {
        let (said, status) = refusal(words);
        assert!(
            said.starts_with(&format!("cargo xtask: {first}")),
            "{words:?}: {said}"
        );
        assert_eq!(status, super::USAGE, "{words:?}");
    }
}

/// The spellings of `cargo xtask` before the command-line standard's
/// grammar (decision 0285): none is read, translated or warned of.
const FORMER: &[&str] = &[
    "ci",
    "ci --fix",
    "ci --plan",
    "ci coverage --write-gaps",
    "rerun",
    "job",
    "judge",
    "deadlines",
    "suites",
    "gating",
    "conservation",
    "shares",
    "programs",
    "parts",
    "recipes",
    "control-groups",
    "adopted",
    "continuous",
    "release request",
    "release sign",
    "judge --replay",
    "deadlines --replay",
    "parts times",
    "parts verdict",
    "suites list",
    "adopted register",
    "adopted compare",
    "fold rows",
    "fold locks",
    "fold numbers",
    "fold check",
    "bless",
    "generate",
    "binding",
    "unicode",
    "features regenerate",
    "features check",
    "setup --check",
    "schedule check",
    "schedule code",
    "release compare",
    "continuous watch",
    "bench",
    "frametrace",
    "hardware",
    "restructure",
    "manual check",
    "manual links",
    "site pin",
    "oracles",
    "wayland update",
    "pdf-lab survey",
    "pdf-lab fill",
    "pdf-lab seeds",
    "verdict",
    "--plan",
    "--tier",
    "--fix",
    "--list",
    "--check",
    "--write-gaps",
    "keep",
    "withhold",
    "stage-one",
    "claims",
    "derive",
    "derive --check",
    "acceptance",
    "coverage",
    "rust verify",
    "compliance pin",
    "compliance check",
    "fold derived",
    "control-groups lay",
    "release programs",
    "golden regenerate",
    "golden verify",
    "file regenerate",
    "file verify",
    "feature regenerate",
    "feature verify",
    "unicode regenerate",
    "part regenerate",
    "layout build",
    "layout verify",
    "layout regenerate",
    "manual build",
    "manual verify",
    "desktop build",
    "site build",
    "oracle build",
    "corpus regenerate",
    "corpus build",
    "seed build",
    "release build",
    "schedule verify",
    "fold verify",
    "measure",
    "__judge",
];

/// Verifies: M3.221, decision 0082 (as the coordinator ruled on
/// 2026-12-27: before 1.0 no former spelling is read or warned of) -- a
/// former spelling is refused as any unknown word. Technique: the whole
/// list of the spellings the standard's grammar replaced. Oracle:
/// specification (the reader's refusal of what it does not know, in GNU's
/// words, at the usage status, and nothing beside it).
#[test]
fn a_former_spelling_is_refused_as_any_unknown_word() {
    for spelling in FORMER {
        let words: Vec<&str> = spelling.split(' ').collect();
        let (said, status) = refusal(&words);
        assert_eq!(status, super::USAGE, "{spelling}");
        assert!(said.starts_with("cargo xtask: "), "{spelling}: {said}");
        assert!(
            said.ends_with(" for more information.\n"),
            "{spelling}: {said}"
        );
        for warned in ["former", "spelled", "decision 0082"] {
            assert!(!said.contains(warned), "{spelling}: {said}");
        }
    }
    // A former word is refused as a word never spelled is.
    for word in ["rerun", "nonesuch"] {
        let error = reading(&[word]).expect_err(word);
        assert!(
            matches!(
                &error.refusal,
                atomos_arguments::Refusal::UnknownCommand { word: refused, .. }
                    if refused.as_os_str() == std::ffi::OsStr::new(word)
            ),
            "{word}: {:?}",
            error.refusal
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
                kind: atomos_conformance::tools::Kind::Cargo,
                name: "cargo-deny".to_owned(),
                version: Some("0.20.2".to_owned()),
                stages: vec![Stage::Deps],
                written: "deps".to_owned(),
                used_by: String::new(),
                why: "licences".to_owned(),
                line: 1,
                keyed: Vec::new(),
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
                kind: atomos_conformance::tools::Kind::Cargo,
                name: "cargo-deny".to_owned(),
                version: Some("0.20.2".to_owned()),
                stages: vec![Stage::Deps],
                written: "deps".to_owned(),
                used_by: String::new(),
                why: "licences".to_owned(),
                line: 1,
                keyed: Vec::new(),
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

/// The golden `name` under `tests/golden/<topic>/`, held to `now` by the
/// testkit's one compare-or-bless (`cargo xtask build golden` writes
/// it anew): the diff is then read as the change it is.
fn golden(topic: &str, name: &str, now: &str) {
    let path: std::path::PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "golden", topic, name]
        .iter()
        .collect();
    atomos_testkit::golden::held(&path, now);
}

/// Every command of the tree with the commands above it, the root first,
/// depth first in the tree's order.
fn every_path() -> Vec<Vec<&'static atomos_arguments::Command>> {
    fn walk(
        path: &mut Vec<&'static atomos_arguments::Command>,
        found: &mut Vec<Vec<&'static atomos_arguments::Command>>,
    ) {
        found.push(path.clone());
        let below = path.last().map_or(&[][..], |command| command.commands);
        for command in below {
            path.push(command);
            walk(path, found);
            path.pop();
        }
    }
    let mut found = Vec::new();
    walk(&mut vec![grammar::PROGRAM.root], &mut found);
    found
}

/// Verifies: M3.221 (brief: golden help), REQ-CI-28. Technique: syntax,
/// every command of the tree, the hidden ones too. Oracle: approved (the
/// GNU Coding Standards' layout atomos-arguments writes, read in review):
/// a description, a flag or a command dropped from the tree changes its
/// golden.
#[test]
fn the_help_of_every_command_is_its_golden() {
    let mut all = String::new();
    for path in every_path() {
        let words: Vec<&str> = path.iter().skip(1).map(|command| command.name).collect();
        std::fmt::Write::write_fmt(
            &mut all,
            format_args!("==> cargo xtask {} <==\n", words.join(" ")),
        )
        .expect("a String takes the line");
        all.push_str(&atomos_arguments::help(&grammar::PROGRAM, &path));
        all.push('\n');
    }
    golden("help", "xtask.txt", &all);
}

/// Verifies: M3.221, CLI-095. Technique: syntax, the whole tree. Oracle:
/// approved (the surface, read in review as the change to the command
/// line).
#[test]
fn the_surface_of_the_tree_is_its_golden() {
    golden(
        "surface",
        "xtask.txt",
        &atomos_arguments::surface(&grammar::PROGRAM),
    );
}

/// Verifies: M3.221 (brief: every command of the tree has its row; a new
/// command without one fails by name). Technique: the whole tree, every
/// command that runs -- each without a command beneath, and each that runs
/// alone. Oracle: specification (the runner table of `super::runner`, the
/// one place a command is given its work).
#[test]
fn every_command_of_the_tree_has_its_runner() {
    // A tree with a command no runner is written for.
    static UNRUN: atomos_arguments::Command =
        atomos_arguments::Command::named("nonesuch", "A command no runner is written for");
    static ROOTED: atomos_arguments::Command = atomos_arguments::Command {
        commands: &[&UNRUN],
        ..atomos_arguments::Command::named("cargo xtask", "A tree with a command unrun")
    };
    static UNRUN_PROGRAM: atomos_arguments::Program = atomos_arguments::Program {
        root: &ROOTED,
        usage: 3,
        exits: &[&grammar::USAGE],
    };
    let unrun: Vec<String> = every_path()
        .into_iter()
        .skip(1)
        .filter(|path| {
            path.last()
                .is_some_and(|command| command.commands.is_empty() || command.alone)
        })
        .map(|path| {
            path.iter()
                .skip(1)
                .map(|command| command.name)
                .collect::<Vec<_>>()
        })
        .filter(|names| super::runner(names).is_none())
        .map(|names| names.join(" "))
        .collect();
    assert_eq!(unrun, Vec::<String>::new());
    // A path of no command has no runner, and a command the tree declares
    // without one is said to be the driver's fault, not run as another.
    assert!(super::runner(&["nonesuch"]).is_none());
    let words = [OsString::from("nonesuch")];
    let Ok(Read::Run(invocation)) =
        atomos_arguments::read(&UNRUN_PROGRAM, &words, &Environment::default())
    else {
        panic!("the test's tree reads its one command");
    };
    let (output, kept) = Output::kept(false);
    let status = super::dispatched(&invocation, &words, &output).expect("no misreading");
    assert_eq!(status, ExitCode::FAILURE);
    assert!(
        kept.status()
            .contains("nonesuch is declared, and nothing runs it"),
        "{}",
        kept.status()
    );
}

/// Verifies: M3.221 (the review of 2026-12-29, finding 3: each row names
/// its verbs, so that a verb added beneath a noun has no runner until its
/// row names it, and the test above names it). Technique: the whole tree,
/// a word no command of it holds put beneath each of its commands.
/// Oracle: specification (the runner table runs the tree's commands and
/// nothing else).
#[test]
fn the_runner_table_runs_no_verb_the_tree_does_not_hold() {
    let ran: Vec<String> = every_path()
        .into_iter()
        .map(|path| {
            let mut names: Vec<&str> = path.iter().skip(1).map(|command| command.name).collect();
            names.push("nonesuch");
            names
        })
        .filter(|names| super::runner(names).is_some())
        .map(|names| names.join(" "))
        .collect();
    assert_eq!(ran, Vec::<String>::new());
}

/// Verifies: M3.221. Technique: each tier against the tree. Oracle: the
/// ruling of 2026-12-28 -- stage 1 is `validate`, stage 2 `test`, stage 3
/// `publish`, each a top-level verb of the tree that runs its tier.
#[test]
fn each_tier_s_verb_is_the_tree_s_command_that_runs_it() {
    for (tier, command) in [
        (Tier::Commit, &super::grammar::VALIDATE),
        (Tier::Feature, &super::grammar::TEST),
        (Tier::Release, &super::grammar::PUBLISH),
    ] {
        assert_eq!(tier.verb(), command.name, "{tier:?}");
        assert_eq!(tier.words(), [command.name], "{tier:?}");
        assert!(
            super::grammar::PROGRAM
                .root
                .commands
                .iter()
                .any(|top| std::ptr::eq(*top, command)),
            "{tier:?}"
        );
    }
}

/// Verifies: M3.221 (coretech-r48: the generated pages' mark in the
/// grammar as one constant). Technique: the one spelling against the tree.
/// Oracle: the tree's own path of the command that writes golden files.
#[test]
fn the_golden_files_command_is_the_tree_s() {
    assert_eq!(
        atomos_testkit::golden::COMMAND,
        format!(
            "{} {} {}",
            grammar::NAME,
            grammar::BUILD.name,
            atomos_task_grammar::bless::BUILD_GOLDEN.name
        )
    );
    assert!(atomos_testkit::golden::REMEDY.contains(atomos_testkit::golden::COMMAND));
}

/// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
/// §5d: `format` mends the order rules' departures in the files it is
/// named, or the change's; it takes no run's flag.
#[test]
fn format_takes_files_and_no_run_s_flag() {
    let none = reading(&["format"]).expect("read");
    assert_eq!(none.command().name, "format");
    assert_eq!(super::operands::<String>(&none, 0), Ok(Vec::new()));
    let named = reading(&["format", "crates/a", "README.md"]).expect("read");
    assert_eq!(
        super::operands::<String>(&named, 0),
        Ok(vec!["crates/a".to_owned(), "README.md".to_owned()])
    );
    let (said, _) = refusal(&["format", "--strict"]);
    assert!(
        said.starts_with("cargo xtask: unrecognized option '--strict'"),
        "{said}"
    );
}

/// Every file of a test's repository, as `cargo xtask format .` names them.
pub(crate) fn every() -> Chosen {
    Chosen::Given(vec![".".to_owned()])
}

/// Git asked in `root`.
pub(crate) fn git(root: &std::path::Path, arguments: &[&str]) {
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

/// Every `cargo xtask` command line the documentation shows is one the tree
/// takes (CLI-071 of docs/cli/standard.md, roadmap M3.221): each line of
/// the pages of `docs/` -- but its records, whose commands are what was
/// decided, measured, planned or asked at the time -- of `CONTRIBUTING.md`,
/// `README.md` and `fuzz/README.md`, and every command's examples, read as
/// a shell reads it by the one reader of documented command lines,
/// `atomos_conformance::command_line::shown`, and read by the reader the
/// driver reads its own command line with, `atomos_arguments::read`, over
/// [`PROGRAM`].
mod documented {
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    use atomos_arguments::{Command, Environment, Refusal};
    use atomos_conformance::command_line::shown::{Shown, shown_in, shown_on_page};

    use crate::task::grammar::{NAME, PROGRAM};

    /// The pages of the brain, `docs/`, named from the crate as the tests'
    /// affected run (ci/affected.py) reads what a test reads.
    const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs");

    /// The places of `docs/` that are records -- of a decision, a measurement,
    /// a plan, a question -- and show a command as it was, or as it was to be,
    /// when they were written, as paths from `docs/`.
    const RECORDS: [&str; 4] = ["decisions", "measurements", "planning", "QUESTIONS.md"];

    /// The pages outside `docs/` a contributor reads the tasks from, each
    /// named from the crate, with the name a failure says it by.
    const PAGES: [(&str, &str); 3] = [
        (
            "CONTRIBUTING.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../CONTRIBUTING.md"),
        ),
        (
            "README.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md"),
        ),
        (
            "fuzz/README.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/README.md"),
        ),
    ];

    /// What of a page's `text` is no record's: all of it, but where a part
    /// of it is generated from a measurement, from that part's mark on --
    /// the measurement's own words, a record's, which the development
    /// machine's page copies ([`crate::development_machine`]).
    fn unrecorded(text: &str) -> &str {
        text.lines()
            .find(|line| {
                line.starts_with("<!-- @generated by") && line.contains("docs/measurements/")
            })
            .and_then(|mark| text.find(mark))
            .map_or(text, |at| &text[..at])
    }

    /// The program's words, as a command line names it: `cargo xtask`.
    fn program() -> Vec<&'static str> {
        NAME.split(' ').collect()
    }

    /// Every Markdown page beneath `docs/` but its records, as a path from
    /// `docs/`, in the order of their paths.
    fn pages() -> Vec<PathBuf> {
        let docs = Path::new(DOCS);
        let mut found = Vec::new();
        let mut waiting = vec![docs.to_owned()];
        while let Some(place) = waiting.pop() {
            for entry in std::fs::read_dir(&place).expect("a directory of docs/ is listed") {
                let path = entry.expect("an entry is read").path();
                if path.is_dir() {
                    waiting.push(path);
                } else if path.extension().is_some_and(|ending| ending == "md") {
                    found.push(path.strip_prefix(docs).expect("beneath docs/").to_owned());
                }
            }
        }
        found.retain(|page| !RECORDS.iter().any(|record| page.starts_with(record)));
        found.sort();
        found
    }

    /// Every command `command`, reached by `path`, and the commands beneath it
    /// show as their examples, each at `the examples of <path>:<n>`; and an
    /// example that shows no command of the program, said as wrong.
    fn examples(command: &Command, path: &str, found: &mut Vec<Shown>, wrong: &mut Vec<String>) {
        let program = program();
        for (place, example) in command.examples.iter().enumerate() {
            let at = format!("the examples of `{path}`");
            let shown = shown_in(example.line, &at, place + 1, false, &program);
            if shown.is_empty() {
                wrong.push(format!(
                    "{at}:{}: `{}` is no command line of {NAME}",
                    place + 1,
                    example.line
                ));
            }
            found.extend(shown);
        }
        for beneath in command.commands {
            examples(beneath, &format!("{path} {}", beneath.name), found, wrong);
        }
    }

    /// Why the tree refuses `shown`, or nothing where it takes it: a line
    /// typed whole must be read (to run, to help or to say the version); a
    /// sentence's name of a command may leave out an operand, a command or a
    /// flag the command requires, and the value of the option it ends with.
    fn refused(shown: &Shown) -> Option<String> {
        let words: Vec<OsString> = shown
            .words
            .iter()
            .skip(program().len())
            .map(OsString::from)
            .collect();
        let Err(error) = atomos_arguments::read(&PROGRAM, &words, &Environment::default()) else {
            return None;
        };
        let named = !shown.whole
            && matches!(
                error.refusal,
                Refusal::MissingOperand(_)
                    | Refusal::MissingCommand
                    | Refusal::Missing(_)
                    | Refusal::Scan(
                        atomos_arguments::Refused::LongArgumentMissing(_)
                            | atomos_arguments::Refused::ShortArgumentMissing(_)
                    )
            );
        (!named).then(|| {
            let report = error.report(OsStr::new(NAME));
            format!(
                "{}: `{}` is not a command {NAME} takes: {}",
                shown.at,
                shown.words.join(" "),
                String::from_utf8_lossy(&report)
                    .trim_end()
                    .replace('\n', " ")
            )
        })
    }

    /// Verifies: CLI-071, M3.221. Technique: model check over every documented
    /// command line -- each page's blocks and prose spans, and each command's
    /// examples. Oracle: the tree the driver reads its own command line by --
    /// a line it refuses names a command, a flag or a value `cargo xtask` does
    /// not take (CLI-071); a sentence's name of a command may leave out only
    /// what the command requires.
    #[test]
    fn every_cargo_xtask_line_the_documentation_and_the_examples_show_is_one_the_tree_takes() {
        let program = program();
        let mut shown = Vec::new();
        for page in pages() {
            let text =
                std::fs::read_to_string(Path::new(DOCS).join(&page)).expect("a page is readable");
            let named = format!("docs/{}", page.display());
            shown.extend(shown_on_page(&named, unrecorded(&text), &program));
        }
        for (named, path) in PAGES {
            let text = std::fs::read_to_string(path).expect("a page is readable");
            shown.extend(shown_on_page(named, &text, &program));
        }
        let from_pages = shown.len();
        let mut wrong = Vec::new();
        examples(PROGRAM.root, NAME, &mut shown, &mut wrong);
        wrong.extend(shown.iter().filter_map(refused));
        assert!(from_pages > 0, "no page shows a {NAME} command line");
        assert!(
            wrong.is_empty(),
            "{} of {} command lines are wrong ({from_pages} of the pages):\n{}",
            wrong.len(),
            shown.len(),
            wrong.join("\n")
        );
    }

    /// Verifies: CLI-071, M3.221. Technique: partition over where a page shows
    /// a command of a program of two words -- a block's line behind a prompt,
    /// a prose span -- and over lines of other programs beside them: `cargo
    /// test` and `cargo xtask-other`. Oracle: the `cargo xtask` commands a
    /// reader types or is named, with their words and their lines, and no
    /// other.
    #[test]
    fn the_reader_finds_cargo_xtask_lines_in_blocks_and_prose_and_no_other() {
        let text = "# Tasks\n\nRun `cargo xtask fold merge`, not `cargo test`.\n\n\
                    ```console\n$ cargo test -p atomos-ci\n$ cargo xtask-other check\n\
                    $ cargo xtask validate golden --list a.tsv\n```\n";
        let shown = shown_on_page("CONTRIBUTING.md", text, &program());
        let found: Vec<(&str, String, bool)> = shown
            .iter()
            .map(|one| (one.at.as_str(), one.words.join(" "), one.whole))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "CONTRIBUTING.md:8",
                    "cargo xtask validate golden --list a.tsv".to_owned(),
                    true
                ),
                (
                    "CONTRIBUTING.md:3",
                    "cargo xtask fold merge".to_owned(),
                    false
                ),
            ]
        );
    }

    /// Verifies: CLI-071, M3.221. Technique: decision table over a line typed
    /// whole or named in a sentence, and the tree's answer -- help, the
    /// version, a missing command, a command it does not know. Oracle:
    /// CLI-071 -- a typed line is one the tree reads; a sentence may leave out
    /// what a command requires, and nothing else.
    #[test]
    fn a_typed_line_must_be_read_and_a_named_one_may_leave_out_what_is_required() {
        let line = |words: &str, whole: bool| Shown {
            at: "README.md:1".to_owned(),
            words: words.split(' ').map(str::to_owned).collect(),
            whole,
        };
        for taken in [
            line("cargo xtask --help", true),
            line("cargo xtask --version", true),
            line("cargo xtask", false),
        ] {
            assert_eq!(refused(&taken), None, "{taken:?}");
        }
        for (wrong, why) in [
            (line("cargo xtask", true), "missing command"),
            (line("cargo xtask frobnicate", true), "frobnicate"),
            (line("cargo xtask frobnicate", false), "frobnicate"),
        ] {
            let said = refused(&wrong).expect("refused");
            assert!(
                said.starts_with(&format!(
                    "README.md:1: `{}` is not a command cargo xtask takes: cargo xtask: ",
                    wrong.words.join(" ")
                )) && said.contains(why),
                "{said}"
            );
        }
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
        "  FIX   cargo xtask format crates/a/src/patched.rs writes what these rules ask; the patch \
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
        "  FIX   cargo xtask format {path} writes what these rules ask; the patch it writes, for git \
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
