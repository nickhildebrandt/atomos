// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask __verdict JOB ROOT RUN SHARE` ([`VERDICT`]): the tests of
//! the test job `JOB` of the run whose directory is `RUN` judged as its
//! program ended ([`super::judged`]) -- the driver's own program, which the
//! run starts as the job's program ends ([`crate::run`]), so that the
//! judging is a program as every job is: held to what is left of the job's
//! deadline, ended with its group, and what its repetitions spend of the
//! processor counted as the job's. `ROOT` is the repository whose
//! `ci/quarantine.tsv` is read, `SHARE` the seconds of the job's deadline
//! the repetitions may take ([`super::JUDGING_SHARE`]).
//!
//! What the run needs of it -- whether the stage's log found something,
//! and the tests in quarantine it said -- and what a reader of the run
//! needs of it -- the tests whose failure fails the job, by their names
//! ([`Judgement`]) -- is written beside the job's log, `<job>.verdict.json`,
//! for the run to read and for whoever reads a red run's evidence after it
//! (archreview-r55 R55-3: a red's tests read as data, never from printed
//! text), and what it judged said in a line of the job's log; it keeps no
//! record of each test (archreview-r48 R48-6: the record of a test run is
//! 02-testrecord's), and so the file names each failed test and nothing
//! more of it. It ends 0
//! where it judged, 128 and the signal's number where a signal ended it
//! -- its repetitions then ended early, and it writes no verdict --, 1
//! where it could not write its verdict, and 3 where its command line
//! does not read.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use atomos_arguments::{
    Argument, Arity, Command, FromArgument, Invocation, Kind, Operand, Unreadable,
};
use atomos_conformance::quarantine::{Entry, LIST};
use atomos_syscall_process::process::{Signal, note_signals, noted_signal};
use serde::{Deserialize, Serialize};

use super::{Judging, Verdict, honoured, judged, today};
use crate::task::grammar::TASK_EXITS;
use crate::task::{self, Misread};

/// `__verdict`: a test job's tests judged as its program ends, as the run
/// starts it ([`crate::run`]).
pub static VERDICT: Command = Command {
    description: "The tests of the test job JOB of the run whose directory is RUN judged, in \
                  the repository ROOT, within SHARE seconds of the job's deadline; the verdict \
                  written beside the job's log. Ends 128 and the signal's number where a signal \
                  ended the repetitions, and writes no verdict then.",
    shown: false,
    operands: &[
        Operand::new(
            Argument::new("JOB", Kind::Text).read_as::<String>(),
            Arity::One,
            "the job, as the run's plan names it",
        ),
        Operand::new(
            Argument::new("ROOT", Kind::Path),
            Arity::One,
            "the repository whose ci/quarantine.tsv is read",
        ),
        Operand::new(
            Argument::new("RUN", Kind::Path),
            Arity::One,
            "the run's directory",
        ),
        Operand::new(
            Argument::new("SHARE", Kind::Text).read_as::<Share>(),
            Arity::One,
            "the seconds of the job's deadline the repetitions may take",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__verdict",
        "Judge a test job's tests when its program ends",
    )
};

/// The extension of the file a job's verdict is written to, beside its
/// log.
pub const EXTENSION: &str = "verdict.json";

/// The repetitions' share of a job's deadline, as the command line names
/// it: seconds, a decimal fraction among them, as the run writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share(pub Duration);

impl FromArgument for Share {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|text| text.parse::<f64>().ok())
            .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
            .map(Self)
            .ok_or_else(|| Unreadable::because("not a number of seconds"))
    }
}

/// What the run reads of a judging: whether the stage's log found
/// something, and the tests in quarantine the judging said, each a line
/// ([`super::outcome`]); and the tests whose failure fails the job, each
/// by its names ([`super::Verdict::failed`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Judgement {
    /// Whether the stage's log found something.
    pub found: bool,
    /// The tests in quarantine that failed, where the job comes out
    /// quarantined by them.
    pub quarantined: Option<Vec<String>>,
    /// The tests whose failure fails the job, in the order they were
    /// judged: every test its program lists that failed in the stage's own
    /// run, but one judged quarantined, and every program that failed
    /// naming no test.
    pub failed: Vec<Failed>,
}

/// A test whose failure fails its job, by its names alone: what a reader
/// of a red run names it by -- the record of the test's run, its class,
/// signature and runs, is 02-testrecord's (archreview-r48 R48-6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failed {
    /// Its package, where the log says it.
    #[serde(rename = "crate")]
    pub krate: Option<String>,
    /// Its program's target, by its name, as the runner recorded it; its
    /// program's file where the run kept no start of it.
    pub program: String,
    /// Its name, as libtest says it (`---- <test> stdout ----`); none for
    /// a program that failed naming no test.
    pub test: Option<String>,
}

/// What the judging was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The job, by its id.
    pub job: String,
    /// The repository.
    pub root: PathBuf,
    /// The run's directory.
    pub run: PathBuf,
    /// The repetitions' share of the job's deadline.
    pub share: Duration,
    /// The base the run compares with, where it was named
    /// (`ATOMOS_AFFECTED_BASE`); none for the repository's own
    /// ([`crate::repository::base`]).
    pub base: Option<String>,
}

/// What `invocation` asks, the run's base `base` where it named one.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub fn asked(invocation: &Invocation, base: Option<String>) -> Result<Asked, Misread> {
    let Share(share) = task::operand(invocation, 3)?;
    Ok(Asked {
        job: task::operand(invocation, 0)?,
        root: task::operand(invocation, 1)?,
        run: task::operand(invocation, 2)?,
        share,
        base,
    })
}

/// Why a job's tests were not judged.
#[derive(Debug, thiserror::Error)]
pub enum Unjudged {
    /// The signals that end a repetition at once could not be noted.
    #[error("the signals that end the repetitions could not be noted")]
    Unnoted(#[source] atomos_syscall_process::Errno),
    /// The verdict could not be written.
    #[error("the verdict could not be written to {}", path.display())]
    Unwritten {
        /// Where it was to be.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
}

/// `cargo xtask __verdict`, as `invocation` asks it.
pub(crate) fn run(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = task::output(invocation);
    // The environment read here alone: the judging is given its base, so
    // that no test of it depends on the environment its run was given.
    let asked = asked(invocation, std::env::var(crate::repository::BASE).ok())?;
    Ok(match judging(&asked) {
        Ok((verdict, ended)) => {
            output.note(&said(&verdict));
            status(ended)
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

/// How the judging ends: 0 where it judged, 128 and the signal's number
/// where a signal it noted, `ended`, ended it.
fn status(ended: Option<Signal>) -> ExitCode {
    ended.map_or(ExitCode::SUCCESS, |signal| {
        ExitCode::from(u8::try_from(128 + signal.as_raw()).unwrap_or(u8::MAX))
    })
}

/// The tests of the job `asked` names judged, and the verdict written
/// beside its log: the verdict, and the signal that ended the judging,
/// where one did -- its repetitions then ended early, and the verdict is
/// not written.
///
/// # Errors
///
/// [`Unjudged`]: the signals could not be noted, or the verdict could not
/// be written.
pub fn judging(asked: &Asked) -> Result<(Verdict, Option<Signal>), Unjudged> {
    // Noted, so that a wait for a repetition ends at once and ends that
    // repetition's group, which the run's signal to this program's group
    // does not reach (crate::process::Waited::Interrupted).
    note_signals(&crate::reaper::HANDED_ON).map_err(Unjudged::Unnoted)?;
    let log = crate::run::named(&asked.run, &asked.job, "log");
    let verdict = judged(&Judging {
        log: &log,
        run: &asked.run,
        root: &asked.root,
        today: today(),
        // A repetition ends on a signal this program noted, never on a
        // flag: nothing sets one here.
        stop: Arc::new(AtomicBool::new(false)),
        until: Instant::now() + asked.share,
        entries: entries(&asked.root, asked.base.as_deref()),
    });
    let ended = noted_signal();
    // Written only where no signal ended a repetition early.
    ended
        .is_none()
        .then(|| {
            written(
                &crate::run::named(&asked.run, &asked.job, EXTENSION),
                &verdict,
            )
        })
        .transpose()?;
    Ok((verdict, ended))
}

/// What the run reads of `verdict` ([`Judgement`]) written to `path`.
///
/// # Errors
///
/// [`Unjudged::Unwritten`]: it could not be.
fn written(path: &Path, verdict: &Verdict) -> Result<(), Unjudged> {
    serde_json::to_vec(&Judgement {
        found: verdict.found,
        quarantined: verdict.quarantined.clone(),
        failed: verdict.failed(),
    })
    .map_err(std::io::Error::other)
    .and_then(|bytes| std::fs::write(path, bytes))
    .map_err(|source| Unjudged::Unwritten {
        path: path.to_owned(),
        source,
    })
}

/// The quarantine's rows the run at `root`, its base `named` or the
/// repository's own ([`crate::repository::base`]), honours: the list as
/// its base holds it alike ([`super::honoured`]); none where the base
/// cannot be read.
#[must_use]
pub fn entries(root: &Path, named: Option<&str>) -> Vec<Entry> {
    let base = crate::repository::base(root, named).ok().and_then(|base| {
        crate::repository::commit(root, &base, &[LIST])
            .ok()
            .flatten()
    });
    let text = |tree: &atomos_conformance::Tree| {
        tree.under(&[LIST])
            .find(|(path, _)| *path == LIST)
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    };
    let tree = std::fs::read_to_string(root.join(LIST)).ok();
    honoured(tree.as_deref(), base.as_ref().and_then(text).as_deref())
}

/// The line the judging says of `verdict` in the job's log.
fn said(verdict: &Verdict) -> String {
    let again: Vec<_> = verdict.tests.iter().filter(|test| test.runs > 1).collect();
    // Summed from nought: an empty sum of floats is -0.0.
    let took = again
        .iter()
        .fold(0.0, |took, test| took + test.repeated_for);
    format!(
        "the job's tests judged: {} named, {} run again in {took:.1} s (decision 0259 \u{a7}9){}",
        verdict.tests.len(),
        again.len(),
        verdict
            .quarantined
            .as_ref()
            .map_or_else(String::new, |said| format!(
                "; in quarantine: {}",
                said.join("; ")
            ))
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_arguments::{Asked as Read, Environment, FromArgument as _, Refusal, Why};
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{Asked, EXTENSION, Failed, Judgement, Share, asked};
    use crate::task::grammar::PROGRAM;
    use crate::verdict::{Class, Verdict};

    /// A test program of the test's own: it lists `closes` as libtest
    /// does; it fails, panicking as the stage's log says `closes` did,
    /// where the file `$FIXTURE_FLAKY_MARK` is not there yet, making it,
    /// and passes once it is -- flaky by construction, its first run red
    /// and every one after it green.
    const FLAKY: &str = r#"#!/bin/bash
if [ "$1" = --list ]; then echo 'closes: test'; exit 0; fi
if [ -e "$FIXTURE_FLAKY_MARK" ]; then echo 'test closes ... ok'; exit 0; fi
touch "$FIXTURE_FLAKY_MARK"
printf '%s\n' "test closes ... FAILED" "---- closes stdout ----" \
    "thread 'closes' (9) panicked at crates/atomos-files/tests/window.rs:61:9:" \
    "assertion failed: 3 windows"
exit 101
"#;

    /// A test program of the test's own that fails `closes` on the seed
    /// 42 and passes it on any other: a failure a seed makes.
    const SEEDED: &str = r#"#!/bin/bash
if [ "$1" = --list ]; then echo 'closes: test'; exit 0; fi
if [ "$PROPTEST_RNG_SEED" = 42 ]; then
    printf '%s\n' "test closes ... FAILED" "---- closes stdout ----" \
        "thread 'closes' (9) panicked at crates/atomos-files/tests/window.rs:61:9:" \
        "assertion failed: 3 windows"
    exit 101
fi
echo 'test closes ... ok'
"#;

    /// The quarantine's header.
    const HEADER: &str = "# kind: exceptions\n# columns:\ttest\tsignature\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n";

    /// `git` asked in `root`, its own variables left out.
    fn git(root: &Path, arguments: &[&str]) {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// A repository at `root` whose quarantine holds `closes` of
    /// atomos-files' `window` from today for the cause the fixtures fail
    /// of, committed, then a second commit beside it: the base a run
    /// judges against (HEAD~1, on no branch called develop) holds the row.
    fn held_in_quarantine(root: &Path) {
        let today = crate::verdict::today();
        let row = format!(
            "atomos-files/test/window/closes\t{}\tfailed: 2\truns: 40\tcondition: stage 2 coverage\tcaptured: a.log b.log\towner: 00-windowflakes\tentered: {today}\tuntil: {}\trow: M0.8\ta window test that loses its race now and then\n",
            atomos_conformance::quarantine::signature(
                "crates/atomos-files/tests/window.rs:61:9",
                "assertion failed: 3 windows"
            ),
            today.plus(7)
        );
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join("ci/quarantine.tsv"), format!("{HEADER}{row}")).expect("written");
        let author = [
            "-c",
            "user.name=test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
        ];
        git(root, &["init", "-q"]);
        git(root, &["add", "-A"]);
        git(
            root,
            &[&author[..], &["commit", "-q", "-m", "base"]].concat(),
        );
        git(
            root,
            &[
                &author[..],
                &["commit", "-q", "--allow-empty", "-m", "change"],
            ]
            .concat(),
        );
    }

    /// A run's directory below `directory` whose job `affected/legacy`
    /// ran `program`, which failed `closes` -- the one finding the stage
    /// counted -- as the stage's log says, cargo having started it with
    /// `environment`, built from atomos-files' test target `window` as
    /// the runner recorded it.
    fn failed_run(directory: &Path, program: &Path, environment: &str) -> std::path::PathBuf {
        let run = directory.join("run");
        std::fs::create_dir_all(run.join("programs")).expect("made");
        // The test's crate and target, as cargo started its program.
        let beside = if environment.is_empty() { "" } else { "," };
        std::fs::write(
            run.join("programs/1-a-0.recorded"),
            format!(
                "{{\"program\":\"{}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{\"CARGO_PKG_NAME\":\"atomos-files\"{beside}{environment}}},\"target\":\"test/window\"}}\n",
                program.display()
            ),
        )
        .expect("written");
        std::fs::write(
            run.join("affected-legacy.log"),
            format!(
                "     Running {program}\ntest opens ... ok\ntest closes ... FAILED\n---- closes stdout ----\nthread 'closes' (7) panicked at crates/atomos-files/tests/window.rs:61:9:\nassertion failed: 3 windows\nerror: test failed: {program} of atomos-files ended with status 101\n  FAIL  affected failed\n  1 finding(s) in stage affected\n",
                program = program.display()
            ),
        )
        .expect("written");
        run
    }

    /// The judgement the judging of `run`'s job wrote, where it wrote one.
    fn written(run: &Path) -> Option<Judgement> {
        std::fs::read_to_string(run.join(format!("affected-legacy.{EXTENSION}")))
            .ok()
            .map(|text| serde_json::from_str(&text).expect("a judgement"))
    }

    /// `cargo xtask __verdict` of the job `affected/legacy` of `run`, in the
    /// repository at `root`: its status, and the judgement it wrote.
    fn task(root: &Path, run: &Path) -> (String, Option<Judgement>) {
        let status = crate::task::main(
            [
                "xtask",
                super::VERDICT.name,
                "affected/legacy",
                &root.display().to_string(),
                &run.display().to_string(),
                "60.5",
            ]
            .map(Into::into)
            .to_vec(),
        );
        (format!("{status:?}"), written(run))
    }

    /// The judging of the job `affected/legacy` of `run`, in the
    /// repository at `root`, asked as the task asks it: what it judged.
    fn judged(root: &Path, run: &Path) -> Verdict {
        let (verdict, ended) = super::judging(&Asked {
            job: "affected/legacy".to_owned(),
            root: root.to_owned(),
            run: run.to_owned(),
            share: Timeout::Start.duration(),
            base: None,
        })
        .expect("judged");
        assert_eq!(ended, None);
        verdict
    }

    /// Verifies: REQ-CI-603, REQ-CI-602. Technique: scenario, end to end
    /// -- a test job whose one failure is a test `ci/quarantine.tsv` holds
    /// in force, flaky by construction in its repetitions, then the same
    /// with the row taken away, through the task. Oracle: 0259 §9 -- the
    /// test is quarantined, its runs and failures counted, the judgement
    /// the run reads written beside the job's log.
    #[test]
    fn a_flaky_test_in_quarantine_is_judged_quarantined_and_written() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        held_in_quarantine(&root);
        let program = directory.path().join("window-0123456789abcdef");
        atomos_testkit::executable::write(&program, FLAKY, 0o755);
        let mark = directory.path().join("ran-once");
        let run = failed_run(
            directory.path(),
            &program,
            &format!("\"FIXTURE_FLAKY_MARK\":\"{}\"", mark.display()),
        );
        let verdict = judged(&root, &run);
        let written = written(&run).expect("written");
        assert!(written.found, "{written:?}");
        assert_eq!(written.quarantined, verdict.quarantined);
        let said = written.quarantined.expect("quarantined");
        assert!(
            said[0].contains("atomos-files/test/window/closes: failed 2 of 5 runs"),
            "{said:?}"
        );
        let closes = verdict
            .tests
            .iter()
            .find(|test| test.test.as_deref() == Some("closes"))
            .expect("closes");
        assert_eq!(
            (closes.class, closes.runs, closes.failures),
            (Some(Class::Quarantined), 5, 2)
        );
        let took: f64 = verdict.tests.iter().map(|test| test.repeated_for).sum();
        assert_eq!(
            super::said(&Verdict {
                tests: verdict.tests.clone(),
                quarantined: None,
                found: true,
            }),
            format!(
                "the job's tests judged: 2 named, 1 run again in {took:.1} s (decision 0259 \u{a7}9)"
            )
        );
        // A log that names no test -- a stage that passed says none by
        // name -- judged nothing, in no time.
        assert_eq!(
            super::said(&Verdict {
                tests: Vec::new(),
                quarantined: None,
                found: false,
            }),
            "the job's tests judged: 0 named, 0 run again in 0.0 s (decision 0259 \u{a7}9)"
        );
        // And the tests in quarantine it said, where it said any.
        assert!(
            super::said(&verdict).ends_with(&format!("; in quarantine: {}", said.join("; "))),
            "{}",
            super::said(&verdict)
        );
        // The row taken away in the change, its base holding it still: the
        // same failure is flaky and held by nothing -- and so would a row
        // the change adds be.
        std::fs::write(root.join("ci/quarantine.tsv"), HEADER).expect("written");
        std::fs::remove_file(&mark).expect("removed");
        let (status, written) = task(&root, &run);
        assert_eq!(status, format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(
            written,
            Some(Judgement {
                found: true,
                quarantined: None,
                failed: vec![Failed {
                    krate: Some("atomos-files".to_owned()),
                    program: "window".to_owned(),
                    test: Some("closes".to_owned()),
                }],
            })
        );
    }

    /// A test program of the test's own that lists `opens`, `closes` and
    /// `waits`, ignored, as libtest does, and fails `closes` on every run.
    const BROKEN: &str = r#"#!/bin/bash
if [ "$1" = --list ]; then printf '%s\n' 'opens: test' 'closes: test' 'waits: test'; exit 0; fi
printf '%s\n' "test closes ... FAILED" "---- closes stdout ----" \
    "thread 'closes' (9) panicked at crates/atomos-files/tests/window.rs:61:9:" \
    "assertion failed: 3 windows"
exit 101
"#;

    /// Verifies: REQ-CI-653. Technique: scenario through the task -- a
    /// stage's log of one test that passed, one ignored, one that failed,
    /// and a failure printed by a test's own child beside them, of a name
    /// the program does not list. Oracle: the test harness's own list --
    /// the verdict file names the one failed test the program lists, by
    /// its crate, program and name, and nothing of its record (its class,
    /// signature or runs; archreview-r48 R48-6).
    #[test]
    fn the_verdict_file_names_the_failed_tests_the_program_lists_and_no_other() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(&root).expect("made");
        let program = directory.path().join("window-0123456789abcdef");
        atomos_testkit::executable::write(&program, BROKEN, 0o755);
        let run = failed_run(directory.path(), &program, "");
        std::fs::write(
            run.join("affected-legacy.log"),
            format!(
                "     Running {program}\ntest opens ... ok\ntest waits ... ignored\ntest closes ... FAILED\ntest stand_in::refuses ... FAILED\n---- closes stdout ----\nthread 'closes' (7) panicked at crates/atomos-files/tests/window.rs:61:9:\nassertion failed: 3 windows\nerror: test failed: {program} of atomos-files ended with status 101\n  FAIL  affected failed\n  1 finding(s) in stage affected\n",
                program = program.display()
            ),
        )
        .expect("written");
        let (status, written) = task(&root, &run);
        assert_eq!(status, format!("{:?}", ExitCode::SUCCESS));
        let written = written.expect("written");
        assert_eq!(
            written.failed,
            [Failed {
                krate: Some("atomos-files".to_owned()),
                program: "window".to_owned(),
                test: Some("closes".to_owned()),
            }]
        );
        let text = std::fs::read_to_string(run.join(format!("affected-legacy.{EXTENSION}")))
            .expect("written");
        assert_eq!(
            text,
            r#"{"found":true,"quarantined":null,"failed":[{"crate":"atomos-files","program":"window","test":"closes"}]}"#
        );
    }

    /// Verifies: REQ-CI-603, REQ-CI-606. Technique: scenario, end to end
    /// -- a test that fails on the seed its stage ran it with, in
    /// quarantine. Oracle: 0259 §9 and the start cargo gave it -- run
    /// again under that start, its seed among its environment, it fails
    /// each time: broken, never quarantined; without its seed it would
    /// pass.
    #[test]
    fn a_test_that_fails_on_its_seed_fails_on_it_again_and_is_broken() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        held_in_quarantine(&root);
        let program = directory.path().join("window-0123456789abcdef");
        atomos_testkit::executable::write(&program, SEEDED, 0o755);
        let run = failed_run(directory.path(), &program, "\"PROPTEST_RNG_SEED\":\"42\"");
        let verdict = judged(&root, &run);
        assert_eq!(verdict.quarantined, None);
        let closes = verdict
            .tests
            .iter()
            .find(|test| test.test.as_deref() == Some("closes"))
            .expect("closes");
        assert_eq!(
            (closes.class, closes.runs, closes.failures),
            (Some(Class::Broken), 5, 5)
        );
    }

    /// `words`, after the program's name, read by the tree of `cargo
    /// xtask`: what the judging is asked, the run's base `base`, or the
    /// refusal.
    fn read(words: &[&str], base: Option<String>) -> Result<Asked, Refusal> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
            Ok(Read::Run(invocation)) => Ok(asked(&invocation, base)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))),
            Ok(other) => panic!("{words:?} asked {other:?}"),
            Err(error) => {
                assert_eq!(error.status, PROGRAM.usage, "{words:?}");
                Err(error.refusal)
            }
        }
    }

    /// Verifies: REQ-CI-603. Technique: equivalence partitioning of the
    /// command line -- four words, too few, too many, a share that is no
    /// number of seconds, its boundaries -- and error guessing (a run's
    /// directory that cannot be written). Oracle: the tree's operands, and
    /// the status 1 a judging that wrote no verdict ends with, which fails
    /// its job (`crate::run`).
    #[test]
    fn a_command_line_reads_as_the_tree_says_and_a_verdict_unwritten_fails() {
        let asked = read(
            &[
                "__verdict",
                "affected/legacy",
                "/r",
                "/r/target/ci/1",
                "1689.500",
            ],
            Some("698eb21cd5".to_owned()),
        )
        .expect("read");
        // The share as the run gives it, in seconds to the millisecond.
        assert_eq!(asked.share.as_millis(), 1_689_500);
        assert_eq!(
            asked,
            Asked {
                job: "affected/legacy".to_owned(),
                root: "/r".into(),
                run: "/r/target/ci/1".into(),
                share: asked.share,
                base: Some("698eb21cd5".to_owned()),
            }
        );
        assert_eq!(
            read(&["__verdict", "a/b", "/r", "/r/1", "0"], None).map(|asked| asked.share),
            Ok(Duration::ZERO)
        );
        assert_eq!(
            read(
                &["__verdict", "affected/legacy", "/r", "/r/target/ci/1"],
                None
            ),
            Err(Refusal::MissingOperand("SHARE"))
        );
        assert_eq!(
            read(
                &[
                    "__verdict",
                    "affected/legacy",
                    "/r",
                    "/r/target/ci/1",
                    "1",
                    "1"
                ],
                None
            ),
            Err(Refusal::ExtraOperand(OsString::from("1")))
        );
        // A negative share reads as an option the command does not take.
        assert!(matches!(
            read(
                &["__verdict", "affected/legacy", "/r", "/r/target/ci/1", "-1"],
                None
            ),
            Err(Refusal::Scan(_))
        ));
        for share in ["soon", "", "1e999", "NaN"] {
            assert!(
                matches!(
                    read(&["__verdict", "affected/legacy", "/r", "/r/target/ci/1", share], None),
                    Err(Refusal::InvalidArgument { ref of, why: Why::Unreadable(_), .. })
                        if of == "SHARE"
                ),
                "{share:?}"
            );
        }
        // A share read is the seconds given, to the millisecond.
        assert_eq!(
            Share::from_argument(OsStr::new("60.5")).map(|share| share.0.as_millis()),
            Ok(60_500)
        );
        let usage = crate::task::main(["xtask", super::VERDICT.name].map(Into::into).to_vec());
        assert_eq!(
            format!("{usage:?}"),
            format!("{:?}", ExitCode::from(crate::task::USAGE))
        );
        // A run's directory that is not there: nothing to judge, and no
        // verdict written.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let gone = directory.path().join("gone");
        let (status, written) = task(directory.path(), &gone);
        assert_eq!(status, format!("{:?}", ExitCode::FAILURE));
        assert_eq!(written, None);
        // A signal that ended the repetitions: its number, as the run's
        // jobs end on one.
        assert_eq!(
            format!(
                "{:?}",
                super::status(Some(atomos_syscall_process::process::Signal::TERM))
            ),
            format!("{:?}", ExitCode::from(143))
        );
    }
}
