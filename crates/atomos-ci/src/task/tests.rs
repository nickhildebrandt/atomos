// SPDX-License-Identifier: Apache-2.0

//! The tests of `cargo xtask`'s commands: each read from its words, run,
//! and said. Apart from the commands so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::time::{Duration, SystemTime};

use atomos_output::Output;

use super::{
    Command, Error, Misused, NO_BUS, bound_of, failures_of, fix, fixed, how, outcome_said,
    read_command, read_setup, read_workspaces, summarised, summary_of, unread_by_either, whole,
    withheld_into, withhold,
};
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
    let said = crate::process::Program::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("git ran");
    assert!(said.exit.success(), "{said:?}");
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

/// Verifies: REQ-CI-6120. Technique: partition -- one user ID, none, two,
/// a word that is no number, a signed one, and one past a user ID's 32
/// bits. Oracle: specification -- the user's directory and this checkout's
/// prefix the harness makes its workspaces by, and the usage error and its
/// status otherwise.
#[test]
fn the_workspaces_task_says_the_user_s_directory_and_the_checkout_s_prefix() {
    let said = read_workspaces(&["1044".to_owned()]).expect("one user ID");
    assert_eq!(
        said,
        format!(
            "/var/tmp/atomos-qemu-1044\t{}\n",
            atomos_test_workspaces::checkout_prefix(atomos_test_workspaces::CHECKOUT)
        )
    );
    for misused in [
        vec![],
        vec!["1044", "1045"],
        vec!["lane44"],
        vec!["-1"],
        vec!["+1044"],
        vec!["4294967296"],
    ] {
        let misused: Vec<String> = misused.into_iter().map(str::to_owned).collect();
        assert_eq!(
            read_workspaces(&misused),
            Err(Misused::Workspaces(misused.clone()))
        );
    }
    let task = |arguments: &[&str]| {
        super::main(
            ["xtask", "workspaces"]
                .iter()
                .chain(arguments)
                .map(super::OsString::from)
                .collect(),
        )
    };
    assert_eq!(task(&["0"]), std::process::ExitCode::SUCCESS);
    assert_eq!(task(&[]), std::process::ExitCode::from(super::USAGE));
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
/// -- none, one that cannot be read -- of the bound a gate holds a run to.
/// Oracle: decision 0144's point 4 -- a job with no runs is given its
/// stage's unmeasured bound -- and the bound's definition, every job run
/// to its deadline one after another: their sum, the mutation stage's
/// sized by its units.
#[test]
fn a_run_s_bound_is_its_jobs_deadlines_together() {
    let root = tempfile::tempdir().expect("a directory");
    let history = tempfile::tempdir().expect("a directory");
    let plan = planned(&Asked {
        tier: Some(Tier::Feature),
        ..Asked::default()
    });
    assert!(plan.jobs.iter().any(|job| job.stage == Stage::Mutation));
    let expected = plan
        .jobs
        .iter()
        .map(|job| {
            crate::deadline::bounds_of(
                job.stage,
                &crate::deadline::Work::asked(plan.tier, |_| None),
            )
            .unmeasured
        })
        .fold(Duration::ZERO, Duration::saturating_add);
    assert_eq!(
        bound_of(&plan, root.path(), history.path()).expect("a bound"),
        expected
    );
    // A history that cannot be read: a directory where its file stands.
    std::fs::create_dir(history.path().join(super::STAGES)).expect("made");
    assert!(bound_of(&plan, root.path(), history.path()).is_err());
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
        failed: Vec::new(),
    }
}

/// Verifies: REQ-CI-369, REQ-CI-370, REQ-CI-371. Technique: decision-table. Oracle:
/// specification.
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
    };
    assert_eq!(status(&whole, &passed, &said, 0), code(0));
    // A time that fails the run fails a run whose every job passed.
    let failing = Said {
        notes: Vec::new(),
        failures: vec!["format: 105.0 s of the processor".to_owned()],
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
        failed: Vec::new(),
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

/// Verifies: REQ-CI-603, REQ-CI-604, REQ-CI-370. Technique: state-transition. Oracle:
/// specification (decision 0259 section 9: a quarantined failure exits 2, never 0; decision
/// 0424: exit codes of one meaning each, 2 every failure classified alone, 4 a check did not
/// run, outranking 2, 1 a failure; CONTRIBUTING section 10's exit codes).
///
/// The transitions, over a run's outcomes, one job's end changed at a time: every job
/// passed, a quarantined job, a skip beside it, a skip inside the quarantined job, a strict
/// run, and two failures at once.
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

/// Verifies: REQ-CI-6133. Technique: scenario -- a run whose test job
/// failed two tests of one name in two programs, and a program that failed
/// naming none, beside a job that passed. Oracle: the repeat line
/// (qualityconcept T3) -- each failed test is said beside its stage,
/// followed by the one command that repeats it, or why none does, under a
/// heading that says how long the commands hold -- and again, each on a
/// line of its own, after its job's failure as the run's last words.
#[test]
fn every_failed_test_is_said_with_the_command_that_repeats_it() {
    use crate::verdict::program::Failed;
    use crate::verdict::rerun::Repeat;
    let whole = planned(&Asked::default());
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let failed = |program: &str, test: Option<&str>, repeat: Repeat| Failed {
        krate: Some("atomos-files".to_owned()),
        program: program.to_owned(),
        test: test.map(str::to_owned),
        repeat,
    };
    ended[1] = Done {
        failed: vec![
            failed(
                "window",
                Some("closes"),
                Repeat::Command(
                    "cargo xtask rerun 1-2 closes --job affected/legacy --program test/window"
                        .to_owned(),
                ),
            ),
            failed(
                "other",
                Some("closes"),
                Repeat::Command(
                    "cargo xtask rerun 1-2 closes --job affected/legacy --program lib/other"
                        .to_owned(),
                ),
            ),
            failed(
                "/w/stand-01",
                None,
                Repeat::Unrepeatable("its program failed naming no test".to_owned()),
            ),
        ],
        ..done(Outcome::Failed("it ended with status 1".to_owned()))
    };
    let (summary, _, _) = summary_of(&whole, &ended, &[]);
    let text = format!("{summary:?}");
    let stage = whole.jobs[1].stage;
    for line in [
        "3 failed test(s), each with the one command that repeats it as its stage ran it, while \
         the run's build directory keeps the run and the build that failed"
            .to_owned(),
        format!(
            "{stage}: atomos-files window closes: repeated by cargo xtask rerun 1-2 closes --job \
             affected/legacy --program test/window"
        ),
        format!(
            "{stage}: atomos-files other closes: repeated by cargo xtask rerun 1-2 closes --job \
             affected/legacy --program lib/other"
        ),
        format!(
            "{stage}: atomos-files /w/stand-01 -: repeated by no command: its program failed \
             naming no test"
        ),
    ] {
        assert!(text.contains(&line), "{line}\n{text}");
    }
    // The run's last words say them again, each whole on its line.
    let id = whole.jobs[1].id();
    assert_eq!(
        failures_of(&whole, &ended, std::path::Path::new("/run/ci")),
        [
            format!(
                "the pipeline failed at {id}: it ended with status 1; its log is above, and in \
                 /run/ci; rerun it alone with: cargo xtask ci {stage}"
            ),
            format!(
                "{id}: atomos-files window closes: repeated by cargo xtask rerun 1-2 closes --job \
                 affected/legacy --program test/window"
            ),
            format!(
                "{id}: atomos-files other closes: repeated by cargo xtask rerun 1-2 closes --job \
                 affected/legacy --program lib/other"
            ),
            format!(
                "{id}: atomos-files /w/stand-01 -: repeated by no command: its program failed \
                 naming no test"
            ),
        ]
    );
}

/// Verifies: REQ-CI-604, REQ-CI-603, REQ-CI-371, REQ-CI-376. Technique: decision-table.
/// Oracle: specification (archreview-r27 point 5: with `--keep-going` every failure is
/// said; decision 0259 section 9: a quarantined failure counted apart from a skip).
///
/// The table, of a run's summary: two jobs failed in a run that kept
/// going, then a skip beside a job in quarantine.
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

// A run whose driver cannot find its own program, which
// its jobs of its own run as, fails before any job, naming it (review
// finding 7 of 2026-12-23), as the reaper does. The fault: no /proc in
// a sandbox. Decided by the error's words.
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

// The driver's own jobs are programs whose status says
// how they came out (crate::run): a pass 0, a failure 1 with its reason
// said, an end the run asked for 128 and its signal. The classes: the
// outcomes. Decided by the status every job of the run is read by
// (crate::run's outcome of a program).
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

// A job of the driver's own is told the run it is a job
// of by the run's environment, and runs only within one (decision
// 0200; every job a program). The classes: a run's variables, one
// missing, a tier that is none. Decided by the variables the run sets
// (crate::task's pipeline).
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
    assert_eq!(
        based.as_ref().expect("within a run").base.as_deref(),
        Some("develop")
    );
    // The gate's record of verdicts, which the mutation job is handed.
    assert_eq!(
        based.as_ref().expect("within a run").record.as_deref(),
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
        super::ran(&plan::Work::Format, directory.path(), log, &within),
        (
            Outcome::Failed("Format is no job of the driver's own".to_owned()),
            None
        )
    );
    // The budgets' job is the stage's own: in a directory of no table it
    // fails at once, naming the table, and counts no work.
    let log = std::fs::File::create(directory.path().join("budgets")).expect("made");
    let (budgets, counted) = super::ran(&plan::Work::Budgets, directory.path(), log, &within);
    assert!(
        matches!(&budgets, Outcome::Failed(why) if why.starts_with("budgets: ci/budgets.tsv could not be read")),
        "{budgets:?}"
    );
    assert_eq!(counted, None);
    // The mutation job told no cores fails, naming what it lacks, and
    // counts no work; the `based` run above was told none.
    let log = std::fs::File::create(directory.path().join("mutation")).expect("made");
    let uncounted = based.expect("within a run");
    assert_eq!(uncounted.cores, None);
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

// Requirement: the refusals' job keeps each set of crates' place from
// run to run (crate::refusals, "A place of its own"), so a run compiles
// again only what changed. Technique: equivalence partitions (two
// runs' directories against the places). Oracle: the plan's build
// directory of the job (crate::refusals::BUILD) and the runs' place.
#[test]
fn the_refusals_places_are_kept_beside_the_runs_and_in_none_of_them() {
    let root = std::path::Path::new("/checkout");
    let places = super::refusals_places(root);
    assert_eq!(places, super::refusals_places(root), "the same each run");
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

// Requirement: the driver's own program runs the job that builds the
// release programs twice (D-20261225-0413-5). Technique: the one partition
// that builds nothing, a feature tier's run in no checkout. Oracle: the
// job's own refusal, naming what it could not read first.
#[test]
fn the_driver_s_own_program_runs_the_repetition() {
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
    let outcome = super::ran(
        &plan::Work::Repeated,
        &directory.path().join("no checkout"),
        log,
        &within,
    );
    assert!(
        matches!(&outcome, (Outcome::Failed(why), None)
            if why.starts_with("what the change since the run's base reaches of the release set")),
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

/// Verifies: REQ-CI-352, REQ-CI-604. Technique: syntax. Oracle: specification.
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
/// did and whether a stage set up compiles. Oracle: specification -- a
/// stage that compiles nothing is set up whole without a sysroot, which
/// is then never asked for; one that compiles is set up only with the
/// sysroot laid, and refused without it, saying what laying it met; the
/// merge drivers, the host's tools and the list's declarations each fail
/// the setup, and the sysroot is not laid after a failure of theirs.
#[test]
fn a_stage_that_compiles_nothing_needs_no_sysroot_and_one_that_compiles_does() {
    let unasked = || -> Result<bool, Error> {
        Err(Error::Unplaced(std::io::Error::other(
            "the sysroot was asked",
        )))
    };
    assert_eq!(whole([true; 3], false, unasked).ok(), Some(true));
    assert_eq!(whole([true; 3], true, || Ok(true)).ok(), Some(true));
    assert_eq!(whole([true; 3], true, || Ok(false)).ok(), Some(false));
    assert!(whole([true; 3], true, unasked).is_err());
    for failed in 0..3 {
        let mut done = [true; 3];
        done[failed] = false;
        assert_eq!(whole(done, false, unasked).ok(), Some(false), "{done:?}");
        assert_eq!(whole(done, true, unasked).ok(), Some(false), "{done:?}");
    }
}

#[test]
fn setup_s_command_line_names_what_to_set_up_for() {
    let words =
        |words: &[&str]| -> Vec<String> { words.iter().map(|word| (*word).to_owned()).collect() };
    assert_eq!(read_setup(&[]), Ok((false, Stage::ALL.to_vec())));
    assert_eq!(
        read_setup(&words(&["--check", "--for", "package"])),
        Ok((true, vec![Stage::Package]))
    );
    assert_eq!(
        read_setup(&words(&["--for", "docs,docbuild"])),
        Ok((false, vec![Stage::Docs, Stage::Docbuild]))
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

/// Verifies: REQ-CI-352. Technique: syntax. Oracle: specification.
#[test]
fn a_misused_command_line_is_named() {
    let said = |words: &[&str]| read(words).map_err(|error| atomos_error::said(&error));
    assert_eq!(
        said(&["--tier"]),
        Err("--tier names no tier (expected commit, feature or release)".to_owned())
    );
    assert_eq!(
        said(&["--tier", "nightly"]),
        Err("unknown tier: nightly (expected commit, feature or release)".to_owned())
    );
    assert_eq!(said(&["--fast"]), Err("unknown option: --fast".to_owned()));
    assert_eq!(
        said(&["lint", "dcos"]),
        Err("unknown stage: dcos".to_owned())
    );
    assert_eq!(said(&["lnt"]), Err("unknown stage: lnt".to_owned()));
    for words in [
        &["--fix", "docs"][..],
        &["--fix", "--strict"],
        &["lint", "--fix", "lint"],
    ] {
        assert_eq!(
            said(words),
            Err(
                "--fix mends the lint stage's order in the working tree, and takes no other \
                 stage, tier, --plan or --strict"
                    .to_owned()
            ),
            "{words:?}"
        );
    }
}

/// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
/// §5d: `ci --fix` mends the order rules' departures wherever it is written
/// on the command line, as CONTRIBUTING's usage gives it.
#[test]
fn fix_stands_before_the_lint_stage_or_after_it() {
    for words in [&["--fix"][..], &["--fix", "lint"], &["lint", "--fix"]] {
        assert_eq!(read(words), Ok(Command::Fix), "{words:?}");
    }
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
    git(root, &["init", "-q"]);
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
    let (written, unmended) = fixed(root).expect("fixed");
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
    assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
    // A link the rule does not find, out of the crates' sources: not
    // opened, as no name of a path is followed.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let outside = elsewhere.path().join("outside.rs");
    std::fs::write(&outside, b"#[derive(Clone, Debug)]\nstruct E;\n").expect("written");
    std::fs::create_dir(root.join("tools")).expect("made");
    std::os::unix::fs::symlink(&outside, root.join("tools/linked.rs")).expect("linked");
    let refused = fixed(root).expect_err("a link is opened through");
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
    assert!(matches!(fixed(root), Err(Error::Unread { .. })));
    assert!(fixed(&root.join("nowhere")).is_err());
}

/// Verifies: REQ-OUT-4. Technique: state-transition (no table, the
/// table made, nothing left to make, a file that does not read, a file
/// missing). Oracle: specification -- the fix writes what the files
/// make, once, and fails naming what keeps it from making it.
#[test]
fn the_fix_writes_the_width_table_the_character_database_makes() {
    use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, generated};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    git(root, &["init", "-q"]);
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
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!((written, unmended), (vec![TABLE.to_owned()], Vec::new()));
    assert_eq!(
        std::fs::read_to_string(root.join(TABLE)).expect("read"),
        generated(texts.each_ref().map(String::as_str)).expect("a table")
    );
    assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
    std::fs::write(root.join(DIRECTORY).join(FILES[1]), "no version\n").expect("written");
    assert!(matches!(fixed(root), Err(Error::Table(_))));
    std::fs::remove_file(root.join(DIRECTORY).join(FILES[1])).expect("removed");
    assert!(matches!(fixed(root), Err(Error::Unread { .. })));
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
    let mut every: Vec<&str> = FILES.to_vec();
    every.extend(properties::FILES);
    every.sort_unstable();
    every.dedup();
    for file in &every {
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
    let (written, _) = fixed(root).expect("fixed");
    assert_eq!(written, [TABLE, properties::TABLE]);
    let texts = properties::FILES
        .map(|file| std::fs::read_to_string(root.join(DIRECTORY).join(file)).expect("laid"));
    let table = std::fs::read_to_string(root.join(properties::TABLE)).expect("written");
    assert_eq!(
        Ok(table.clone()),
        properties::generated(texts.each_ref().map(String::as_str))
    );
    assert!(table.contains("\nlb\t0000\tXX\n"), "{table}");
    assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
    std::fs::remove_file(root.join(DIRECTORY).join("LineBreak.txt")).expect("removed");
    assert!(matches!(
        fixed(root),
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
    git(root, &["init", "-q"]);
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
    let (written, unmended) = fixed(root).expect("fixed");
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
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!(written, Vec::<String>::new());
    assert!(
        !unmended.is_empty() && unmended.iter().all(|finding| finding.path == technologies),
        "{unmended:?}"
    );
    std::fs::remove_file(root.join(technologies)).expect("removed");
    // A clippy.toml without its region is what the fix cannot mend.
    write("clippy.toml", b"doc-valid-idents = []\n");
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!(written, Vec::<String>::new());
    assert_eq!(
        unmended
            .iter()
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>(),
        ["clippy.toml"]
    );
    std::fs::remove_file(root.join("clippy.toml")).expect("removed");
    assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
    std::fs::remove_file(root.join("deny.toml")).expect("removed");
    std::fs::create_dir(root.join("deny.toml")).expect("made");
    assert!(matches!(fixed(root), Err(Error::Unread { .. })));
    std::fs::remove_dir(root.join("deny.toml")).expect("removed");
    // A deny.toml that is a link, to a file outside the repository:
    // refused, and nothing written through it.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let outside = elsewhere.path().join("deny.toml");
    let unmended = format!("[bans]\n{begin}\ndeny = []\n{end}\n");
    std::fs::write(&outside, &unmended).expect("written");
    std::os::unix::fs::symlink(&outside, root.join("deny.toml")).expect("linked");
    let refused = fixed(root).expect_err("a link is opened through");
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
    git(root, &["init", "-q"]);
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

/// Verifies: REQ-CI-28. Technique: partition. Oracle: specification (the fix ends in 1
/// naming the link, and neither it nor rustfmt, which is not started, writes what the
/// link points at).
///
/// The partition: each a symbolic link the working tree holds among a
/// crate's sources whatever its name, red without the fix -- a directory
/// of modules linked out of the repository (`mod part;`), and a file no
/// `.rs` names that a `#[path]` module is, both not yet tracked; one that
/// Git ignores; the tracked link to a Rust file.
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
        let ended = fix(root, &Output::kept(false).0);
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
        let Err(Error::Linked(found)) = fixed(root) else {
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

/// Verifies: REQ-CI-28. Technique: partition. Oracle: specification (the fix fails
/// naming the link, and writes nothing beneath it).
///
/// The partition, over where the link stands, a fault each -- a tracked
/// crate's source directory (beneath the crates' place), the crates' place
/// itself, and the directory above the fuzz targets' place -- replaced in
/// the working tree by a link to a directory outside the repository that
/// holds a file out of order.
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
        let refused = fixed(root).expect_err("a linked parent");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {link}"
            )
        );
        let ended = fix(root, &Output::kept(false).0);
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
