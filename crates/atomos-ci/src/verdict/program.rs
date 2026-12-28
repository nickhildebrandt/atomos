// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask verdict <job> <root> <run> <share>`: the tests of
//! the test job `<job>` of the run whose directory is `<run>` judged as
//! its program ended ([`super::judged`]) -- the driver's own program,
//! which the run starts as the job's program ends ([`crate::run`]), so
//! that the judging is a program as every job is: held to what is left of
//! the job's deadline, ended with its group, and what its repetitions
//! spend of the processor counted as the job's. `<root>` is the repository
//! whose `ci/quarantine.tsv` is read, `<share>` the seconds of the job's
//! deadline the repetitions may take ([`super::JUDGING_SHARE`]).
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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use atomos_conformance::quarantine::{self, Admitted, LIST};
use atomos_output::Output;
use atomos_syscall_process::process::{Signal, note_signals, noted_signal};
use serde::{Deserialize, Serialize};

use super::{Judging, Verdict, honoured, judged, today};

/// The task's name: `cargo xtask verdict`.
pub const TASK: &str = "verdict";

/// The extension of the file a job's verdict is written to, beside its
/// log.
pub const VERDICT: &str = "verdict.json";

/// What the run reads of a judging: whether the stage's log found
/// something, and the tests in quarantine the judging said, each a line
/// ([`super::outcome`]); the tests whose failure fails the job, each
/// by its names ([`super::Verdict::failed`]); and the failed tests that are
/// the base's red, each a line ([`super::Verdict::foreign`]).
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
    /// The failed tests that are the base's red, each said with its
    /// evidence: said and counted, the job failed all the same.
    pub foreign: Vec<String>,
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

/// A command line of `verdict` that does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "verdict takes a job, the repository, the run's directory and the repetitions' share of \
     the job's deadline in seconds: verdict <job> <root> <run> <share>"
)]
pub struct Misused;

/// `arguments` read, the run's base `base` where it named one.
///
/// # Errors
///
/// [`Misused`]: not four, or a share that is no number of seconds.
pub fn read(arguments: &[String], base: Option<String>) -> Result<Asked, Misused> {
    let [job, root, run, share] = arguments else {
        return Err(Misused);
    };
    Ok(Asked {
        job: job.clone(),
        root: PathBuf::from(root),
        run: PathBuf::from(run),
        share: share
            .parse::<f64>()
            .ok()
            .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
            .ok_or(Misused)?,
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

/// `cargo xtask verdict`.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    // The environment read here alone: the judging is given its base, so
    // that no test of it depends on the environment its run was given.
    let asked = match read(arguments, std::env::var(crate::repository::BASE).ok()) {
        Ok(asked) => asked,
        Err(error) => {
            output.error(&error.to_string());
            return ExitCode::from(crate::task::USAGE);
        }
    };
    match judging(&asked) {
        Ok((verdict, ended)) => {
            output.note(&said(&verdict));
            status(ended)
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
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
    let (admitted, passed_over) = entries(&asked.root, asked.base.as_deref());
    let output = Output::new(false);
    for why in &passed_over {
        output.note(why);
    }
    let verdict = judged(&Judging {
        log: &log,
        run: &asked.run,
        root: &asked.root,
        today: today(),
        // A repetition ends on a signal this program noted, never on a
        // flag: nothing sets one here.
        stop: Arc::new(AtomicBool::new(false)),
        until: Instant::now() + asked.share,
        entries: admitted,
        job: &asked.job,
        base: crate::repository::base(&asked.root, asked.base.as_deref())
            .ok()
            .and_then(|base| crate::repository::named_commit(&asked.root, &base)),
    });
    let ended = noted_signal();
    // Written only where no signal ended a repetition early.
    ended
        .is_none()
        .then(|| {
            written(
                &crate::run::named(&asked.run, &asked.job, VERDICT),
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
    atomos_json::to_vec(&Judgement {
        found: verdict.found,
        quarantined: verdict.quarantined.clone(),
        failed: verdict.failed(),
        foreign: verdict.foreign.clone(),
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
/// its base holds it alike ([`super::honoured`]), each row whose proof ran
/// on a commit of the base's history -- a tree without the change the run
/// judges (decision 0358) -- and that the security rule admits, its test
/// and the specification read in the base ([`quarantine::admit`]); none
/// where the base cannot be read. Apart, why each row it holds was passed
/// over.
#[must_use]
pub fn entries(root: &Path, named: Option<&str>) -> (Vec<Admitted>, Vec<String>) {
    let Ok(base) = crate::repository::base(root, named) else {
        return (Vec::new(), Vec::new());
    };
    let listed = crate::repository::commit(root, &base, &[LIST])
        .ok()
        .flatten()
        .and_then(|tree| {
            tree.file(LIST)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        });
    let tree = std::fs::read_to_string(root.join(LIST)).ok();
    let held = honoured(tree.as_deref(), listed.as_deref());
    if held.is_empty() {
        return (Vec::new(), Vec::new());
    }
    // Each held test's crate, where the base lays it -- `crates/<folder>`
    // or a domain's place after the move (atomos_conformance::domains::in_crate),
    // read from the base's listing of its files, each directory once.
    let named: BTreeSet<&str> = held
        .iter()
        .map(|entry| entry.test.crate_name.as_str())
        .collect();
    let crates: BTreeSet<String> = crate::repository::files(root, Some(&base))
        .unwrap_or_default()
        .iter()
        .filter_map(|(_, path)| atomos_conformance::domains::in_crate(path))
        .filter(|krate| named.contains(krate.folder))
        .map(|krate| format!("{}/", krate.directory))
        .collect();
    let mut places: Vec<&str> = vec![quarantine::SPECIFICATION];
    places.extend(crates.iter().map(String::as_str));
    // Unread, the base's sources are none, and admit nothing: a test's
    // class is read, never assumed (quarantine::admit refuses a test whose
    // trace it does not find).
    let sources = crate::repository::commit(root, &base, &places)
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut admitted = Vec::new();
    let mut passed_over = Vec::new();
    for entry in held {
        if !crate::repository::is_ancestor(root, &entry.captured.commit, &base) {
            passed_over.push(format!(
                "{} is not honoured: its proof ran on {}, which is no commit of the base's \
                 history -- a red is chance only by proof on a tree without the change \
                 (decision 0358)",
                entry.test, entry.captured.commit
            ));
            continue;
        }
        match quarantine::admit(&sources, entry) {
            Ok(entry) => admitted.push(entry),
            Err(why) => passed_over.push(format!("not honoured: {}", atomos_error::said(&why))),
        }
    }
    (admitted, passed_over)
}

/// The lines the judging says of `verdict` in the job's log: what it
/// judged, and the evidence of each red asked of the base.
fn said(verdict: &Verdict) -> String {
    let again: Vec<_> = verdict.tests.iter().filter(|test| test.runs > 1).collect();
    // Summed from nought: an empty sum of floats is -0.0.
    let took = again
        .iter()
        .fold(0.0, |took, test| took + test.repeated_for);
    let asked: Vec<_> = verdict
        .tests
        .iter()
        .filter(|test| test.evidence.is_some())
        .collect();
    let based = asked.iter().fold(0.0, |took, test| took + test.based_for);
    let mut lines = vec![format!(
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
    )];
    if !asked.is_empty() {
        lines.push(format!(
            "{} red(s) asked of the base in {based:.1} s, {} of them the base's",
            asked.len(),
            verdict.foreign.len()
        ));
    }
    lines.extend(asked.iter().map(|test| {
        format!(
            "  {} {} {}: {}{}",
            test.krate.as_deref().unwrap_or("-"),
            test.program(),
            test.test.as_deref().unwrap_or("-"),
            if test.class == Some(super::Class::Foreign) {
                "the base's red: "
            } else {
                "the change's red: "
            },
            test.evidence.as_deref().unwrap_or_default()
        )
    }));
    if let Some(why) = &verdict.unread {
        lines.push(format!(
            "the list of the tests that start a process could not be read: {why}; every failed \
             test was run again told that its tests share its process"
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::process::ExitCode;

    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{Asked, Failed, Judgement, Misused, VERDICT, read};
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
        held_with_proof(root, true);
    }

    /// [`held_in_quarantine`], its proof's commit the base's first where
    /// `in_base`, and otherwise a commit of no branch beside it.
    pub(crate) fn held_with_proof(root: &Path, in_base: bool) {
        let author = [
            "-c",
            "user.name=test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
        ];
        let commit = |message: &str| {
            git(
                root,
                &[
                    &author[..],
                    &["commit", "-q", "--allow-empty", "-m", message],
                ]
                .concat(),
            );
        };
        let head = || {
            let said = Run::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(Timeout::Start)
                .output()
                .expect("asked");
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
        };
        std::fs::create_dir_all(root).expect("made");
        git(root, &["init", "-q"]);
        commit("the tree the flakiness was proven on");
        let proof = if in_base {
            head()
        } else {
            git(root, &["checkout", "-q", "-b", "elsewhere"]);
            commit("a tree of another change");
            let elsewhere = head();
            git(root, &["checkout", "-q", "-"]);
            elsewhere
        };
        let today = crate::verdict::today();
        let row = format!(
            "atomos-files/test/window/closes\t{}\tfailed: 2\truns: 40\tcondition: stage 2 coverage\tcaptured: {proof} a.log b.log\towner: 00-windowflakes\tentered: {today}\tuntil: {}\trow: M0.8\ta window test that loses its race now and then\n",
            atomos_conformance::quarantine::signature(
                "crates/atomos-files/tests/window.rs:61:9",
                "assertion failed: 3 windows"
            ),
            today.plus(7)
        );
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join("ci/quarantine.tsv"), format!("{HEADER}{row}")).expect("written");
        for (path, text) in crate::verdict::tests::traced(&["closes"]) {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        git(root, &["add", "-A"]);
        commit("base");
        commit("change");
    }

    /// Verifies: REQ-CI-781. Technique: partition -- a row whose proof ran
    /// on a commit of the base's history, and one whose proof ran on a
    /// commit beside it. Oracle: specification -- decision 0358: an entry
    /// needs proof on a tree without the change.
    #[test]
    fn a_row_is_honoured_only_with_proof_on_a_tree_of_the_base() {
        let held = tempfile::tempdir().expect("a directory of the test's own");
        held_with_proof(held.path(), true);
        let (admitted, passed_over) = super::entries(held.path(), Some("HEAD~1"));
        assert_eq!(admitted.len(), 1, "{passed_over:?}");
        assert_eq!(admitted[0].entry().test.test, "closes");
        assert_eq!(passed_over, Vec::<String>::new());
        let beside = tempfile::tempdir().expect("a directory of the test's own");
        held_with_proof(beside.path(), false);
        let (admitted, passed_over) = super::entries(beside.path(), Some("HEAD~1"));
        assert_eq!(admitted.len(), 0);
        assert_eq!(passed_over.len(), 1);
        assert!(
            passed_over[0].contains("which is no commit of the base's history"),
            "{passed_over:?}"
        );
        // A base whose sources no longer say what the test verifies: its
        // class unread, the row is not honoured.
        let untraced = tempfile::tempdir().expect("a directory of the test's own");
        held_with_proof(untraced.path(), true);
        git(
            untraced.path(),
            &["rm", "-q", "crates/atomos-files/tests/window.rs"],
        );
        for message in ["base without the trace", "change"] {
            git(
                untraced.path(),
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    message,
                ],
            );
        }
        // No repository at all: nothing honoured, nothing to say.
        assert_eq!(
            super::entries(Path::new("/nonexistent/repository"), None),
            (Vec::new(), Vec::new())
        );
        let (admitted, passed_over) = super::entries(untraced.path(), Some("HEAD~1"));
        assert_eq!(admitted.len(), 0);
        assert!(
            passed_over[0].starts_with("not honoured: ")
                && passed_over[0].contains("its function is found in no file"),
            "{passed_over:?}"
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
        std::fs::read_to_string(run.join(format!("affected-legacy.{VERDICT}")))
            .ok()
            .map(|text| atomos_json::from_str(&text).expect("a judgement"))
    }

    /// `cargo xtask verdict` of the job `affected/legacy` of `run`, in the
    /// repository at `root`: its status, and the judgement it wrote.
    fn task(root: &Path, run: &Path) -> (String, Option<Judgement>) {
        let status = crate::task::main(
            [
                "xtask",
                super::TASK,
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

    /// Verifies: REQ-CI-781. Technique: scenario, end to end -- a flaky
    /// failure of a test whose row's proof ran beside the base, through the
    /// judging. Oracle: decision 0358 -- the row is passed over, and the
    /// failure counts.
    #[test]
    fn a_row_passed_over_holds_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        held_with_proof(&root, false);
        let program = directory.path().join("window-0123456789abcdef");
        atomos_testkit::executable::write(&program, FLAKY, 0o755);
        let mark = directory.path().join("ran-once");
        let run = failed_run(
            directory.path(),
            &program,
            &format!("\"FIXTURE_FLAKY_MARK\":\"{}\"", mark.display()),
        );
        let verdict = judged(&root, &run);
        assert_eq!(verdict.quarantined, None);
        assert!(verdict.found);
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
        // The list of the tests that start a process, which names none.
        std::fs::write(
            root.join(crate::programs::forking::LIST),
            "# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n",
        )
        .expect("the list written");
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
                foreign: Vec::new(),
                unread: None,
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
                foreign: Vec::new(),
                unread: None,
            }),
            "the job's tests judged: 0 named, 0 run again in 0.0 s (decision 0259 \u{a7}9)"
        );
        // A list of the tests that start a process that could not be read,
        // said after the rest.
        assert_eq!(
            super::said(&Verdict {
                tests: Vec::new(),
                quarantined: None,
                found: false,
                foreign: Vec::new(),
                unread: Some("ci/forking-tests.tsv: not there".to_owned()),
            }),
            "the job's tests judged: 0 named, 0 run again in 0.0 s (decision 0259 \u{a7}9)\n\
             the list of the tests that start a process could not be read: \
             ci/forking-tests.tsv: not there; every failed test was run again told that its \
             tests share its process"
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
                foreign: Vec::new(),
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
        let text = std::fs::read_to_string(run.join(format!("affected-legacy.{VERDICT}")))
            .expect("written");
        assert_eq!(
            text,
            r#"{"found":true,"quarantined":null,"failed":[{"crate":"atomos-files","program":"window","test":"closes"}],"foreign":[]}"#
        );
    }

    /// Verifies: REQ-CI-801. Technique: scenario -- a judging that asked
    /// the base of two reds, one the base's and one the change's. Oracle:
    /// the rule that each red asked of the base is said in the job's log
    /// with its evidence, the base's counted apart.
    #[test]
    fn each_red_asked_of_the_base_is_said_with_its_evidence() {
        let judged = |test: &str, class: Class, evidence: &str| crate::verdict::Judged {
            krate: Some("atomos-files".to_owned()),
            target: atomos_conformance::lists::identity::Target::of("test/window"),
            file: "/w/window-01".to_owned(),
            test: Some(test.to_owned()),
            outcome: "failed".to_owned(),
            signature: None,
            causes: Vec::new(),
            class: Some(class),
            runs: 5,
            failures: 5,
            quarantine: None,
            repeated_for: 1.0,
            evidence: Some(evidence.to_owned()),
            based_for: 2.0,
        };
        let verdict = Verdict {
            tests: vec![
                judged("closes", Class::Foreign, "on the base it failed 5 of 5"),
                judged("opens", Class::Broken, "on the base it failed 0 of 5"),
            ],
            quarantined: None,
            found: true,
            foreign: vec!["atomos-files window closes: the base's".to_owned()],
            unread: None,
        };
        assert_eq!(
            super::said(&verdict),
            "the job's tests judged: 2 named, 2 run again in 2.0 s (decision 0259 \u{a7}9)\n\
             2 red(s) asked of the base in 4.0 s, 1 of them the base's\n\
             \x20 atomos-files window closes: the base's red: on the base it failed 5 of 5\n\
             \x20 atomos-files window opens: the change's red: on the base it failed 0 of 5"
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

    /// Verifies: REQ-CI-603. Technique: equivalence partitioning of the
    /// command line -- four words, too few, a share that is no number of
    /// seconds -- and error guessing (a run's directory that cannot be
    /// written). Oracle: the usage, and the status 1 a judging that wrote
    /// no verdict ends with, which fails its job (`crate::run`).
    #[test]
    fn a_command_line_reads_as_the_usage_says_and_a_verdict_unwritten_fails() {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        let asked = read(
            &words(&["affected/legacy", "/r", "/r/target/ci/1", "1689.5"]),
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
        for misused in [
            &["affected/legacy", "/r", "/r/target/ci/1"][..],
            &["affected/legacy", "/r", "/r/target/ci/1", "1", "1"],
            &["affected/legacy", "/r", "/r/target/ci/1", "-1"],
            &["affected/legacy", "/r", "/r/target/ci/1", "soon"],
        ] {
            assert_eq!(read(&words(misused), None), Err(Misused), "{misused:?}");
        }
        let usage = crate::task::main(["xtask", super::TASK].map(Into::into).to_vec());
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
