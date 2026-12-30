// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask __verdict JOB ROOT RUN SHARE`
//! ([`atomos_task_grammar::verdict::VERDICT`]): the tests of the test job `JOB`
//! of the run whose directory is `RUN` judged as its program ended
//! ([`super::judged`]) -- the driver's own program, which the run starts as the
//! job's program ends ([`crate::run`]), so that the judging is a program as
//! every job is: held to what is left of the job's deadline, ended with its
//! group, and what its repetitions spend of the processor counted as the job's.
//! `ROOT` is the repository whose `ci/quarantine.tsv` is read, `SHARE` the
//! seconds of the job's deadline the repetitions may take
//! ([`super::JUDGING_SHARE`]).
//!
//! What the run needs of it -- whether the stage's log found something,
//! and the tests in quarantine it said -- and what a reader of the run
//! needs of it -- the tests whose failure fails the job, by their names,
//! each with the one command that repeats it ([`super::rerun::Repeater::repeated`])
//! ([`Judgement`]) -- is written beside the job's log, `<job>.verdict.json`,
//! for the run to read and for whoever reads a red run's evidence after it
//! (archreview-r55 R55-3: a red's tests read as data, never from printed
//! text), and what it judged said in a line of the job's log; it keeps no
//! record of each test (archreview-r48 R48-6: the record of a test run is
//! 02-testrecord's), and so the file names each failed test, and how it is
//! repeated, and nothing more of it. It ends 0
//! where it judged, 128 and the signal's number where a signal ended it
//! -- its repetitions then ended early, and it writes no verdict --, 1
//! where it could not write its verdict, and 3 where its command line
//! does not read.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_conformance::quarantine::{self, Admitted, LIST};
use atomos_output::Output;
use atomos_syscall_process::process::{Signal, note_signals, noted_signal};
use atomos_syscall_process::supervision::Stop;
use atomos_task_grammar::verdict::Share;
use serde::{Deserialize, Serialize};

use super::rerun::{Repeat, Repeater, Repeating};
use super::{Judging, Verdict, honoured, judged, today};
use crate::task::{self, Misread};

/// The extension of the file a job's verdict is written to, beside its
/// log.
pub const EXTENSION: &str = "verdict.json";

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
    /// judged: every test the log reads as its program's own -- a test's
    /// child's word aside ([`super::log`]) -- that failed in the stage's own
    /// run, but one judged quarantined, and every program that failed
    /// naming no test or with its run unfinished.
    pub failed: Vec<Failed>,
    /// The failed tests that are the base's red, each said with its
    /// evidence: said and counted, the job failed all the same.
    pub foreign: Vec<String>,
    /// Each program the run never started, by its names, its test none:
    /// none of its tests ran, so none passed or failed
    /// ([`super::Verdict::not_started`]).
    pub not_started: Vec<Failed>,
}

/// A test whose failure fails its job, by its names alone, and how it is
/// repeated: what a reader of a red run names it by and runs again -- the
/// record of the test's run, its class, signature and runs, is
/// 02-testrecord's (archreview-r48 R48-6) -- and, where it could not be run
/// again, why (archreview-r76 R76-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failed {
    /// Its package, where the log says it.
    #[serde(rename = "crate")]
    pub krate: Option<String>,
    /// Its program's target, by its name, as the runner recorded it; its
    /// program's file where the run kept no start of it.
    pub program: String,
    /// Its name, as libtest says it (`---- <test> stdout ----`,
    /// libtest-mimic `---- <test> ----`); none for a program that failed
    /// naming no test, or with its run unfinished.
    pub test: Option<String>,
    /// Why it was not run again, where it could not be, as its keyword
    /// ([`super::Unrepeatable`]): it fails its job as a broken test does.
    pub unrepeated: Option<super::Unrepeatable>,
    /// The one command that repeats it from the shell that started the
    /// run, or why none does ([`super::rerun::Repeater::repeated`]).
    pub repeat: Repeat,
}

impl Failed {
    /// `<crate> <program> <test>`, a dash for a name not known: what a
    /// reader of a red run names it by.
    #[must_use]
    pub fn names(&self) -> String {
        format!(
            "{} {} {}",
            self.krate.as_deref().unwrap_or("-"),
            self.program,
            self.test.as_deref().unwrap_or("-")
        )
    }

    /// Its program as a reader names it: its package and its program,
    /// `-` for a package the log does not say.
    #[must_use]
    pub fn program_named(&self) -> String {
        format!("{} {}", self.krate.as_deref().unwrap_or("-"), self.program)
    }
}

impl std::fmt::Display for Failed {
    /// `<crate> <program> <test>: repeated by <command>` ([`Failed::names`]):
    /// the line the run's last words say of it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.names(), self.repeat)
    }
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
    /// ([`crate::base`]).
    pub base: Option<String>,
    /// What reaches the run's tree from the shell that started the run,
    /// where the run was told ([`crate::inputs::REPEAT_VIA`]): each failed
    /// test's command begins with it.
    pub via: Option<String>,
}

/// What `invocation` asks, the run's base `base` and what reaches its tree,
/// `via`, where it named them.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub fn asked(
    invocation: &Invocation,
    (base, via): (Option<String>, Option<String>),
) -> Result<Asked, Misread> {
    let Share(share) = task::operand(invocation, 3)?;
    Ok(Asked {
        job: task::operand(invocation, 0)?,
        root: task::operand(invocation, 1)?,
        run: task::operand(invocation, 2)?,
        share,
        base,
        via,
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

/// `cargo xtask __verdict`, as `invocation` asks it, said through
/// `output`.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    // The environment read here alone: the judging is given its base and
    // what reaches its run's tree, so that no test of it depends on the
    // environment its run was given.
    let asked = asked(
        invocation,
        (
            std::env::var(crate::base::VARIABLE).ok(),
            crate::inputs::repeat_via(std::env::var(crate::inputs::REPEAT_VIA).ok()),
        ),
    )?;
    Ok(match judging(&asked, output) {
        Ok(judged) => {
            output.note(&said(&judged.verdict, judged.unhonoured.as_deref()));
            status(judged.ended)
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

/// What a judging came to.
#[derive(Debug)]
pub struct Judged {
    /// The verdict.
    pub verdict: Verdict,
    /// Why the quarantine honoured no row, where a reason kept every row
    /// from it ([`entries`]): each failure was then judged strictly.
    pub unhonoured: Option<String>,
    /// The signal that ended the judging, where one did: its repetitions
    /// then ended early, and the verdict is not written.
    pub ended: Option<Signal>,
}

/// The tests of the job `asked` names judged, and the verdict written
/// beside its log, where no signal ended the judging. A row of the
/// quarantine passed over is said through `output`.
///
/// # Errors
///
/// [`Unjudged`]: the signals could not be noted, or the verdict could not
/// be written.
pub fn judging(asked: &Asked, output: &Output) -> Result<Judged, Unjudged> {
    // Noted, so that a wait for a repetition ends at once and ends that
    // repetition's group, which the run's signal to this program's group
    // does not reach (atomos_syscall_process::supervision::Waited::Interrupted).
    note_signals(&crate::reaper::HANDED_ON).map_err(Unjudged::Unnoted)?;
    let log = crate::run::named(&asked.run, &asked.job, "log");
    let honoured = entries(&asked.root, asked.base.as_deref());
    let unhonoured = honoured.as_ref().err().map(Unhonoured::reported);
    let (admitted, passed_over) = honoured.unwrap_or_default();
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
        stop: Arc::new(Stop::new()),
        until: Instant::now() + asked.share,
        entries: admitted,
        job: &asked.job,
        base: crate::base::resolved(&asked.root, asked.base.as_deref())
            .ok()
            .and_then(|base| base.commit().map(str::to_owned)),
    });
    let ended = noted_signal();
    // Written only where no signal ended a repetition early.
    ended
        .is_none()
        .then(|| {
            written(
                &crate::run::named(&asked.run, &asked.job, EXTENSION),
                &verdict,
                &Repeater::new(Repeating {
                    run: &asked.run,
                    root: &asked.root,
                    job: &asked.job,
                    via: asked.via.as_deref(),
                }),
            )
        })
        .transpose()?;
    Ok(Judged {
        verdict,
        unhonoured,
        ended,
    })
}

/// What the run reads of `verdict` ([`Judgement`]) written to `path`, each
/// failed test repeated as `repeater` says.
///
/// # Errors
///
/// [`Unjudged::Unwritten`]: it could not be.
fn written(path: &Path, verdict: &Verdict, repeater: &Repeater<'_>) -> Result<(), Unjudged> {
    atomos_json::to_vec(&Judgement {
        found: verdict.found,
        quarantined: verdict.quarantined.clone(),
        failed: verdict.failed(repeater),
        foreign: verdict.foreign.clone(),
        not_started: verdict.not_started.clone(),
    })
    .map_err(std::io::Error::other)
    .and_then(|bytes| std::fs::write(path, bytes))
    .map_err(|source| Unjudged::Unwritten {
        path: path.to_owned(),
        source,
    })
}

/// Why the quarantine honours no row although rows may be held.
#[derive(Debug, thiserror::Error)]
pub enum Unhonoured {
    /// The change has no base to compare with.
    #[error(transparent)]
    Baseless(#[from] crate::base::Baseless),
    /// The list at the base could not be read.
    #[error("{LIST} at the base {commit} could not be read")]
    Unread {
        /// The base's commit.
        commit: String,
        /// Why.
        source: crate::repository::Error,
    },
}

impl Unhonoured {
    /// The reason and the remedy, as the job's line says them.
    #[must_use]
    pub fn reported(&self) -> String {
        match self {
            Self::Baseless(baseless) => baseless.reported(),
            Self::Unread { .. } => format!(
                "{}; make the repository readable (git status says why)",
                atomos_error::said(self)
            ),
        }
    }
}

/// The quarantine's rows the run at `root`, its base `named` or the
/// repository's own ([`crate::base`]), honours: the list as its base holds
/// it alike ([`super::honoured`]), each row whose proof ran on a commit of
/// the base's history -- a tree without the change the run judges
/// (decision 0358) -- and that the security rule admits, its test and the
/// specification read in the base ([`quarantine::admit`]); none where
/// nothing is before the change, which holds no row. Apart, why each row it
/// holds was passed over.
///
/// # Errors
///
/// [`Unhonoured`]: why it honours none although rows may be held. Each
/// failure is then judged strictly, as no row held it -- and the job's
/// line says why.
pub fn entries(
    root: &Path,
    named: Option<&str>,
) -> Result<(Vec<Admitted>, Vec<String>), Unhonoured> {
    let resolved = crate::base::resolved(root, named)?;
    let Some(base) = resolved.commit() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let listed = crate::repository::committed(root, base, &[LIST])
        .map_err(|source| Unhonoured::Unread {
            commit: base.to_owned(),
            source,
        })?
        .file(LIST)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    let tree = std::fs::read_to_string(root.join(LIST)).ok();
    let held = honoured(tree.as_deref(), listed.as_deref());
    if held.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    // Each held test's crate, where the base lays it -- `crates/<folder>`
    // or a domain's place after the move (atomos_conformance::domains::in_crate),
    // read from the base's listing of its files, each directory once.
    let named: BTreeSet<&str> = held
        .iter()
        .map(|entry| entry.test.crate_name.as_str())
        .collect();
    let crates = crate::repository::crate_directories(root, base, &named).unwrap_or_default();
    let mut places: Vec<&str> = vec![quarantine::SPECIFICATION];
    places.extend(crates.iter().map(String::as_str));
    // Unread, the base's sources are none, and admit nothing: a test's
    // class is read, never assumed (quarantine::admit refuses a test whose
    // trace it does not find).
    let sources = crate::repository::commit(root, base, &places)
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut admitted = Vec::new();
    let mut passed_over = Vec::new();
    for entry in held {
        if !crate::repository::is_ancestor(root, &entry.captured.commit, base) {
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
    Ok((admitted, passed_over))
}

/// The lines the judging says of `verdict` in the job's log: what it
/// judged, and the evidence of each red asked of the base, and why the
/// quarantine honoured no row, where a reason kept them all from it
/// (`unhonoured`).
fn said(verdict: &Verdict, unhonoured: Option<&str>) -> String {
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
        "the job's tests judged: {} named, {} run again in {took:.1} s (decision 0259 \u{a7}9){}{}{}",
        verdict.tests.len(),
        again.len(),
        if verdict.not_started.is_empty() {
            String::new()
        } else {
            format!(
                "; {} program(s) not started, none of their tests passed or failed: {}",
                verdict.not_started.len(),
                verdict
                    .not_started
                    .iter()
                    .map(Failed::program_named)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        verdict
            .quarantined
            .as_ref()
            .map_or_else(String::new, |said| format!(
                "; in quarantine: {}",
                said.join("; ")
            )),
        unhonoured.map_or_else(String::new, |why| format!(
            "; the quarantine honoured no row, each failure judged strictly: {why}"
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
    lines.join("\n")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::{OsStr, OsString};
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_arguments::{Asked as Read, Environment, FromArgument as _, Refusal, Why};
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{Asked, EXTENSION, Failed, Judgement, Share, asked};
    use crate::task::grammar::PROGRAM;
    use crate::verdict::rerun::Repeat;
    use crate::verdict::{Class, Unrepeatable, Verdict};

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
    const HEADER: &str = "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n";

    /// `git` asked in `root`, its own variables left out, which must
    /// agree: what it said, trimmed.
    fn git(root: &Path, arguments: &[&str]) -> String {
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
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// A repository at `root` whose quarantine holds `closes` of
    /// atomos-files' `window` from today for the cause the fixtures fail
    /// of, committed on develop, then a second commit beside it: the base
    /// a run judges against (HEAD's parent, no tracked file changed) holds the
    /// row.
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
        atomos_testkit::repository::made(root, &["-b", "develop"]);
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
            "atomos-files/test/window/closes\t{}\tkind: flaky\tfailed: 2\truns: 40\tcondition: stage 2 coverage\tcaptured: {proof} a.log b.log\towner: 00-windowflakes\tentered: {today}\tuntil: {}\trow: M0.8\ta window test that loses its race now and then\n",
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
        let (admitted, passed_over) =
            super::entries(held.path(), Some("HEAD~1")).expect("read at the base");
        assert_eq!(admitted.len(), 1, "{passed_over:?}");
        assert_eq!(admitted[0].entry().test.test, "closes");
        assert_eq!(passed_over, Vec::<String>::new());
        let beside = tempfile::tempdir().expect("a directory of the test's own");
        held_with_proof(beside.path(), false);
        let (admitted, passed_over) =
            super::entries(beside.path(), Some("HEAD~1")).expect("read at the base");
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
        // No repository at all: no base, so nothing honoured, and why
        // (REQ-CI-654).
        assert!(super::entries(Path::new("/nonexistent/repository"), None).is_err());
        let (admitted, passed_over) =
            super::entries(untraced.path(), Some("HEAD~1")).expect("read at the base");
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
        std::fs::read_to_string(run.join(format!("affected-legacy.{EXTENSION}")))
            .ok()
            .map(|text| atomos_json::from_str(&text).expect("a judgement"))
    }

    /// `cargo xtask __verdict` of the job `affected/legacy` of `run`, in the
    /// repository at `root`: its status, and the judgement it wrote.
    fn task(root: &Path, run: &Path) -> (String, Option<Judgement>) {
        let status = crate::task::dispatch(
            [
                "xtask",
                atomos_task_grammar::verdict::VERDICT.name,
                "affected/legacy",
                &root.display().to_string(),
                &run.display().to_string(),
                "60.5",
            ]
            .map(Into::into)
            .to_vec(),
            &atomos_output::Output::kept(false).0,
        );
        (format!("{status:?}"), written(run))
    }

    /// The judging of the job `affected/legacy` of `run`, in the
    /// repository at `root`, asked as the task asks it: what it judged.
    fn judged(root: &Path, run: &Path) -> Verdict {
        let judged = super::judging(
            &Asked {
                job: "affected/legacy".to_owned(),
                root: root.to_owned(),
                run: run.to_owned(),
                share: Timeout::Start.duration(),
                base: None,
                via: None,
            },
            &atomos_output::Output::kept(false).0,
        )
        .expect("judged");
        assert_eq!(judged.ended, None);
        assert_eq!(judged.unhonoured, None);
        judged.verdict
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
            super::said(
                &Verdict {
                    tests: verdict.tests.clone(),
                    quarantined: None,
                    found: true,
                    foreign: Vec::new(),
                    not_started: Vec::new(),
                },
                None
            ),
            format!(
                "the job's tests judged: 2 named, 1 run again in {took:.1} s (decision 0259 \u{a7}9)"
            )
        );
        // A log that names no test -- a stage that passed says none by
        // name -- judged nothing, in no time.
        assert_eq!(
            super::said(
                &Verdict {
                    tests: Vec::new(),
                    quarantined: None,
                    found: false,
                    foreign: Vec::new(),
                    not_started: Vec::new(),
                },
                None
            ),
            "the job's tests judged: 0 named, 0 run again in 0.0 s (decision 0259 \u{a7}9)"
        );
        // And the tests in quarantine it said, where it said any.
        assert!(
            super::said(&verdict, None).ends_with(&format!("; in quarantine: {}", said.join("; "))),
            "{}",
            super::said(&verdict, None)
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
                    unrepeated: None,
                    repeat: Repeat::Command(format!(
                        "cargo xtask test --record {} --only closes --job affected/legacy",
                        run.display()
                    )),
                }],
                foreign: Vec::new(),
                not_started: Vec::new(),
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

    /// Verifies: REQ-CI-653, REQ-CI-606, REQ-CI-6133. Technique: scenario
    /// through the task -- a stage's log of one test that passed, one
    /// ignored, one that failed, a failure of a name the program does not
    /// list, and a run a test's own child said inside the program's, its
    /// test failing; then judged for a run started from another machine's
    /// shell. Oracle: libtest's frames and the harness's own list -- the
    /// verdict file names each failure of the program's own run, by its
    /// crate, program and name, with the one command that repeats it
    /// (qualityconcept T3), begun with what reaches the run's tree where the
    /// run was told it; the one its program does not list with why it was
    /// not run again; nothing of the child's, and nothing of a test's record
    /// (its class, signature or runs; archreview-r48 R48-6).
    #[test]
    fn the_verdict_file_names_every_failure_of_the_program_s_own_run_and_no_child_s() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(&root).expect("made");
        let program = directory.path().join("window-0123456789abcdef");
        atomos_testkit::executable::write(&program, BROKEN, 0o755);
        let run = failed_run(directory.path(), &program, "");
        std::fs::write(
            run.join("affected-legacy.log"),
            format!(
                "     Running {program}\n\nrunning 4 tests\ntest opens ... ok\ntest waits ... ignored\ntest closes ... FAILED\n\nrunning 1 test\ntest stand_in::refuses ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed\ntest moves     ... FAILED\n\nfailures:\n\n---- closes stdout ----\nthread 'closes' (7) panicked at crates/atomos-files/tests/window.rs:61:9:\nassertion failed: 3 windows\n\nfailures:\n    closes\n    moves\n\ntest result: FAILED. 2 passed; 2 failed\nerror: test failed: {program} of atomos-files ended with status 101\n  FAIL  affected failed\n  1 finding(s) in stage affected\n",
                program = program.display()
            ),
        )
        .expect("written");
        let (status, written) = task(&root, &run);
        assert_eq!(status, format!("{:?}", ExitCode::SUCCESS));
        let written = written.expect("written");
        let failed = |test: &str, unrepeated: Option<Unrepeatable>, repeat: Repeat| Failed {
            krate: Some("atomos-files".to_owned()),
            program: "window".to_owned(),
            test: Some(test.to_owned()),
            unrepeated,
            repeat,
        };
        let command = format!(
            "cargo xtask test --record {} --only closes --job affected/legacy",
            run.display()
        );
        let unlisted = Repeat::Unrepeatable(Unrepeatable::Unlisted.to_string());
        assert_eq!(
            written.failed,
            [
                failed("closes", None, Repeat::Command(command.clone())),
                failed("moves", Some(Unrepeatable::Unlisted), unlisted.clone())
            ]
        );
        assert_eq!(
            written.failed[0].to_string(),
            format!("atomos-files window closes: repeated by {command}")
        );
        // Why, as data: its keyword, never the words the job's log says.
        let text = std::fs::read_to_string(run.join(format!("affected-legacy.{EXTENSION}")))
            .expect("written");
        assert_eq!(
            text,
            format!(
                r#"{{"found":true,"quarantined":null,"failed":[{{"crate":"atomos-files","program":"window","test":"closes","unrepeated":null,"repeat":{{"command":"{command}"}}}},{{"crate":"atomos-files","program":"window","test":"moves","unrepeated":"unlisted","repeat":{{"unrepeatable":"its program lists no test of its name"}}}}],"foreign":[],"not_started":[]}}"#
            )
        );
        // A run started from another machine's shell: what reaches its
        // tree begins the command.
        let via = "/c/vm-run.sh --gate atomos-build5 /t/atomos-lane --";
        super::judging(
            &Asked {
                job: "affected/legacy".to_owned(),
                root: root.clone(),
                run: run.clone(),
                share: Timeout::Start.duration(),
                base: None,
                via: Some(via.to_owned()),
            },
            &atomos_output::Output::kept(false).0,
        )
        .expect("judged");
        assert_eq!(
            self::written(&run).expect("written").failed[0].repeat,
            Repeat::Command(format!("{via} {command}"))
        );
        // A program that failed naming no test: no command repeats it.
        let unnamed = Failed {
            krate: None,
            program: "/w/window-01".to_owned(),
            test: None,
            unrepeated: None,
            repeat: Repeat::Unrepeatable("its program failed naming no test".to_owned()),
        };
        assert_eq!(
            unnamed.to_string(),
            "- /w/window-01 -: repeated by no command: its program failed naming no test"
        );
    }

    /// Verifies: REQ-CI-6193. Technique: scenario through the task -- a
    /// stage cut at a bound while a program waited behind a long one, never
    /// started. Oracle: the rule that a test not run is neither passed nor
    /// failed -- the verdict file and the judging's line name the program
    /// as not started, by its crate and program, and no test of it.
    #[test]
    fn a_program_the_run_never_started_is_said_as_not_started() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(&root).expect("made");
        let program = directory.path().join("window-0123456789abcdef");
        atomos_testkit::executable::write(&program, BROKEN, 0o755);
        let run = failed_run(directory.path(), &program, "");
        std::fs::write(
            run.join("affected-legacy.log"),
            format!(
                "     Running /w/deps/model-01\ntest every_rule ... ok\n\nDEADLINE: tests was ended with the steps run beside it, past their bound of 3600 s together: no program of it was running then; 1 of its 2 program(s) not started\n     Running {program}\n(not started: the run was ended first)\n  FAIL  tests ran past a bound\n  1 finding(s) in stage affected\n",
                program = program.display()
            ),
        )
        .expect("written");
        let (status, written) = task(&root, &run);
        assert_eq!(status, format!("{:?}", ExitCode::SUCCESS));
        let written = written.expect("written");
        let not_started = [Failed {
            krate: Some("atomos-files".to_owned()),
            program: "window".to_owned(),
            test: None,
            unrepeated: None,
            repeat: Repeat::Unrepeatable(super::super::rerun::NEVER_STARTED.to_owned()),
        }];
        assert_eq!(written.not_started, not_started);
        assert!(written.failed.is_empty(), "{:?}", written.failed);
        let verdict = Verdict {
            tests: Vec::new(),
            quarantined: None,
            found: true,
            foreign: Vec::new(),
            not_started: not_started.to_vec(),
        };
        assert_eq!(
            super::said(&verdict, None),
            "the job's tests judged: 0 named, 0 run again in 0.0 s (decision 0259 \u{a7}9); 1 \
             program(s) not started, none of their tests passed or failed: atomos-files window"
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
            not_started: Vec::new(),
        };
        assert_eq!(
            super::said(&verdict, None),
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

    /// Verifies: REQ-CI-654, REQ-CI-602. Technique: state transition of
    /// the base -- held, develop's first commit, none, given, its list
    /// unreadable -- and a scenario, end to end, of a flaky test in
    /// quarantine judged without a base. Oracle: REQ-CI-654 -- without a
    /// base no row is honoured, every failure is judged strictly, and the
    /// job's line says why; at the history's start nothing is before, so
    /// nothing is honoured, and nothing is wrong.
    #[test]
    fn without_a_base_the_quarantine_honours_no_row_and_says_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        held_in_quarantine(&root);
        let rows = |named: Option<&str>| super::entries(&root, named);
        assert_eq!(rows(None).expect("honoured").0.len(), 1);
        // Develop's first commit: nothing before it, no row honoured.
        git(&root, &["checkout", "-q", "--detach", "HEAD~1"]);
        assert_eq!(rows(None).expect("no row, and no reason").0.len(), 0);
        git(&root, &["checkout", "-q", "develop"]);
        // No develop and no base given: none honoured, and why.
        git(&root, &["branch", "-q", "-m", "develop", "elsewhere"]);
        let why = rows(None).expect_err("no base").reported();
        assert!(
            why.starts_with("the change has no base to compare with: ")
                && why.contains("git fetch <remote> develop:develop"),
            "{why}"
        );
        let program = directory.path().join("window-0123456789abcdef");
        atomos_testkit::executable::write(&program, FLAKY, 0o755);
        let mark = directory.path().join("ran-once");
        let run = failed_run(
            directory.path(),
            &program,
            &format!("\"FIXTURE_FLAKY_MARK\":\"{}\"", mark.display()),
        );
        let judged = super::judging(
            &Asked {
                job: "affected/legacy".to_owned(),
                root: root.clone(),
                run,
                share: Timeout::Start.duration(),
                base: None,
                via: None,
            },
            &atomos_output::Output::kept(false).0,
        )
        .expect("judged");
        assert_eq!(judged.verdict.quarantined, None);
        assert_eq!(judged.unhonoured.as_deref(), Some(why.as_str()));
        assert!(
            super::said(&judged.verdict, judged.unhonoured.as_deref()).ends_with(&format!(
                "; the quarantine honoured no row, each failure judged strictly: {why}"
            )),
            "{}",
            super::said(&judged.verdict, judged.unhonoured.as_deref())
        );
        // A base given: its rows honoured again.
        assert_eq!(rows(Some("HEAD~1")).expect("honoured").0.len(), 1);
        // The list at the base unreadable, its object gone: none, and why.
        let blob = git(&root, &["rev-parse", "HEAD~1:ci/quarantine.tsv"]);
        let (fan, rest) = blob.split_at(2);
        std::fs::remove_file(root.join(".git/objects").join(fan).join(rest)).expect("removed");
        let commit = git(&root, &["rev-parse", "HEAD~1"]);
        let why = rows(Some("HEAD~1")).expect_err("unreadable").reported();
        assert!(
            why.starts_with(&format!(
                "ci/quarantine.tsv at the base {commit} could not be read: "
            )) && why.ends_with("; make the repository readable (git status says why)"),
            "{why}"
        );
    }

    /// `words`, after the program's name, read by the tree of `cargo
    /// xtask`: what the judging is asked, the run's base `base`, or the
    /// refusal.
    fn read(words: &[&str], base: (Option<String>, Option<String>)) -> Result<Asked, Refusal> {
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
            (
                Some("698eb21cd5".to_owned()),
                Some("vm-run.sh --gate h /r --".to_owned()),
            ),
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
                via: Some("vm-run.sh --gate h /r --".to_owned()),
            }
        );
        assert_eq!(
            read(&["__verdict", "a/b", "/r", "/r/1", "0"], (None, None)).map(|asked| asked.share),
            Ok(Duration::ZERO)
        );
        assert_eq!(
            read(
                &["__verdict", "affected/legacy", "/r", "/r/target/ci/1"],
                (None, None)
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
                (None, None)
            ),
            Err(Refusal::ExtraOperand(OsString::from("1")))
        );
        // A negative share reads as an option the command does not take.
        assert!(matches!(
            read(
                &["__verdict", "affected/legacy", "/r", "/r/target/ci/1", "-1"],
                (None, None)
            ),
            Err(Refusal::Scan(_))
        ));
        for share in ["soon", "", "1e999", "NaN"] {
            assert!(
                matches!(
                    read(&["__verdict", "affected/legacy", "/r", "/r/target/ci/1", share], (None, None)),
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
        let (output, kept) = atomos_output::Output::kept(false);
        let usage = crate::task::dispatch(
            ["xtask", atomos_task_grammar::verdict::VERDICT.name]
                .map(Into::into)
                .to_vec(),
            &output,
        );
        assert_eq!(
            format!("{usage:?}"),
            format!("{:?}", ExitCode::from(crate::task::USAGE))
        );
        assert!(
            kept.status().contains("missing job operand"),
            "the reader's refusal, said through the display: {}",
            kept.status()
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
