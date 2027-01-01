// SPDX-License-Identifier: Apache-2.0

//! The `docbuild` stage's jobs (CONTRIBUTING §8, §8a): the
//! documentation built, and everything it shows held to what the tree
//! does -- rustdoc without a warning, every example a page shows read by
//! the `atomos` just built ([`examples`]), every transcript run again, the
//! revision every program says held to Git and to the release's pattern
//! ([`identity`]), `ci/revision.py` held to its cases, and the manual
//! drawn, built, seen in a browser, read in its style and its website
//! built ([`manual`]). Each a job of the driver's own (slice CI-6 of
//! decision 0200, roadmap M0.87), ported from `ci/legacy.sh`'s
//! `stage_docbuild`: every failure the script said is a failure here, every
//! note a note; what the script skipped for a tool it found missing --
//! Python, Vale, Graphviz, Chromium -- the run's preflight asks for before
//! any job starts (`ci/tools.tsv`, [`crate::tools`]), so that none of these
//! jobs skips for a tool.
//!
//! A job that builds holds cargo's target directory while it runs, one job
//! at a time (decision 0200, "The ledger"); a check that reads what another
//! job built and builds nothing itself is a job of its own, started once
//! that job passed ([`Job::after`]), and holds no build directory: the
//! manual seen in a browser and its generated pages read by Vale, beside
//! the builds after it, rather than in the target directory's turn (roadmap
//! M0.344). And the packages the change edits documented alone, rustdoc's
//! every warning an error ([`Job::Changed`], the rustdoc stage's one job),
//! planned first and run beside the stages that build in the target
//! directory: the documentation's red in a run's first minutes, where the
//! workspace's is its last.
//!
//! Every cargo a job starts is handed the revision the run stated
//! (`ATOMOS_COMMIT`, `ATOMOS_COMMIT_DATE`, decision 0068), as the script's
//! were: the programs it builds say it, and the build is the same the
//! stage's other cargo jobs make in cargo's target directory.

pub mod changed;
pub mod examples;
pub mod identity;
pub mod manual;

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_syscall_process::supervision::{self, Stop};

use crate::building::Building;
use crate::process::Program;
use crate::run::Outcome;

/// A job of the documentation's, each the driver's own program as a run
/// starts it ([`run`]): the `docbuild` stage's ([`Job::ALL`]), and the
/// `rustdoc` stage's ([`Job::Changed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// `cargo doc` over the workspace, every warning of rustdoc's an error.
    Rustdoc,
    /// `cargo doc` over the packages a change edits, every warning of
    /// rustdoc's an error: each package a path the change made differ from
    /// its base lies in, as a first answer finds them at its distance 0
    /// ([`crate::first_answer::owner`]); the `rustdoc` stage's job, no
    /// `docbuild` job's.
    Changed,
    /// Every example a page of `docs/` shows, read by `atomos validate`
    /// ([`examples`]).
    Examples,
    /// The transcripts of the pages outside the manual run again: the
    /// tests of `atomos-cli`'s `tests/documented.rs`.
    Transcripts,
    /// `ci/revision.py` held to its cases.
    Revision,
    /// Every program a release ships that answers `--version` built and
    /// asked, held to the revision and to the release's pattern
    /// ([`identity`]).
    Identity,
    /// The manual's diagrams drawn, and the manual built twice and checked
    /// ([`manual::run`]).
    Manual,
    /// What atomos adds to mdBook's theme seen in a browser, in the manual
    /// [`Job::Manual`] built ([`manual::browser`]).
    ManualBrowser,
    /// The pages [`Job::Manual`]'s build generated, read in the manual's
    /// style ([`manual::style`]).
    ManualStyle,
    /// The website built from the manual [`Job::Manual`] built, its output
    /// checked by the build ([`manual::website`]).
    Website,
    /// The manual's examples run or read: the tests of `atomos-cli`'s
    /// `tests/manual.rs`.
    ManualExamples,
}

impl Job {
    /// Every job of the `docbuild` stage, in the order the script ran
    /// them.
    pub const ALL: [Self; 10] = [
        Self::Examples,
        Self::Transcripts,
        Self::Revision,
        Self::Identity,
        Self::Manual,
        Self::ManualBrowser,
        Self::ManualStyle,
        Self::Website,
        Self::ManualExamples,
        Self::Rustdoc,
    ];

    /// Its word: its name in the plan.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Rustdoc => "rustdoc",
            Self::Changed => "changed",
            Self::Examples => "examples",
            Self::Transcripts => "transcripts",
            Self::Revision => "revision",
            Self::Identity => "identity",
            Self::Manual => "manual",
            Self::ManualBrowser => "manual-browser",
            Self::ManualStyle => "manual-style",
            Self::Website => "website",
            Self::ManualExamples => "manual-examples",
        }
    }

    /// What it does, as the plan says it.
    #[must_use]
    pub const fn does(self) -> &'static str {
        match self {
            Self::Rustdoc => "cargo doc --workspace --no-deps, every warning of rustdoc's an error",
            Self::Changed => {
                "cargo doc --no-deps over each package a path the change made differ from its base \
                 lies in, every warning of rustdoc's an error"
            }
            Self::Examples => "every example of docs/ read by the atomos just built",
            Self::Transcripts => "cargo test -p atomos-cli --test documented, a test at the least",
            Self::Revision => "ci/revision.py held to its cases",
            Self::Identity => {
                "every program a release ships built and asked its version, held to Git and to \
                 ci/release-identity.ere"
            }
            Self::Manual => "the manual drawn, built twice and checked",
            Self::ManualBrowser => "the manual docbuild/manual built seen in Chromium",
            Self::ManualStyle => "the pages docbuild/manual generated read by Vale",
            Self::Website => {
                "the website built from the manual docbuild/manual built, its output checked"
            }
            Self::ManualExamples => "cargo test -p atomos-cli --test manual, a test at the least",
        }
    }

    /// Whether it runs test programs, which take what the run leaves out
    /// (`ci/obsolete.tsv`, [`crate::obsolete::VARIABLE`]).
    #[must_use]
    pub const fn runs_tests(self) -> bool {
        matches!(self, Self::Transcripts | Self::ManualExamples)
    }

    /// What it does in a run that builds alone: rustdoc's builds, of the
    /// workspace or of what a change edits, run as they are; the revision's
    /// cases build nothing, and neither do the checks that read what the
    /// manual's job built -- the browser, the style and the website, whose
    /// builds that job makes before it, which built alone makes no manual
    /// for them to read; every other job ends after its builds.
    #[must_use]
    pub const fn building(self) -> Building {
        match self {
            Self::Rustdoc | Self::Changed => Building::Whole,
            Self::Revision | Self::ManualBrowser | Self::ManualStyle | Self::Website => {
                Building::Nothing
            }
            Self::Examples
            | Self::Transcripts
            | Self::Identity
            | Self::Manual
            | Self::ManualExamples => Building::Stopped,
        }
    }

    /// Whether it builds in cargo's target directory: all but the
    /// revision's cases and the checks that read what the manual's build
    /// wrote, which build nothing.
    #[must_use]
    pub const fn builds(self) -> bool {
        !matches!(
            self,
            Self::Revision | Self::ManualBrowser | Self::ManualStyle
        )
    }

    /// The job whose work it reads, which it starts only once that passed
    /// ([`crate::plan::Job::after`]): the manual's build, for what reads the
    /// manual it built -- the browser, the style and the website; none for
    /// any other.
    #[must_use]
    pub const fn after(self) -> Option<Self> {
        match self {
            Self::ManualBrowser | Self::ManualStyle | Self::Website => Some(Self::Manual),
            _ => None,
        }
    }
}

/// How long a cargo of the stage may take, a build of the workspace's
/// documentation or of its programs from nothing among them: the stage's
/// own bound in the release tier (docs/ci.md, "Deadlines"), so that the
/// stage's deadline, never this, ends a slow build.
pub const BUILT_WITHIN: Duration = Duration::from_hours(1);

/// How long a program may take to answer a question -- Git's, a program's
/// `--version`: a hung program's, never a slow one's.
pub const ANSWERED_WITHIN: Duration = Duration::from_mins(1);

/// How long `ci/revision.py` may take over its cases, as the script bounded
/// it.
pub const CASES_WITHIN: Duration = Duration::from_mins(5);

/// The revision's variables every cargo of the stage is handed, as the run
/// stated them ([`crate::inputs::REVISION`]).
const REVISION: [&str; 2] = crate::inputs::REVISION;

/// The run's variables a job reads beside the revision: what the run
/// leaves out ([`crate::obsolete::VARIABLE`]), the change's base, which
/// the run hands a job that compares ([`crate::base::VARIABLE`]), and
/// whether the run builds alone ([`crate::inputs::BUILD_ONLY`]).
const READ: [&str; 3] = [
    crate::obsolete::VARIABLE,
    crate::base::VARIABLE,
    crate::inputs::BUILD_ONLY,
];

/// What a job of the stage is run with.
#[derive(Debug, Clone)]
pub struct Setting {
    /// The repository's root.
    pub root: PathBuf,
    /// Cargo, as the job starts it; its directory is the root.
    pub cargo: Program,
    /// Whether the run is strict, in which an allowed skip fails too.
    pub strict: bool,
    /// Set once the job is asked to end: every program it started is
    /// ended then.
    pub stop: Arc<Stop>,
    /// The variables of the run the job reads, by name, each where it is
    /// set: the revision ([`crate::inputs::REVISION`]), what the run leaves
    /// out ([`crate::obsolete::VARIABLE`]), the change's base
    /// ([`crate::base::VARIABLE`]) and whether it builds alone
    /// ([`crate::inputs::BUILD_ONLY`]).
    pub variables: Vec<(String, String)>,
}

impl Setting {
    /// The setting of a job of the run whose environment `variable` reads,
    /// in the repository at `root`.
    #[must_use]
    pub fn of_run(
        root: &Path,
        strict: bool,
        stop: Arc<Stop>,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Self {
        Self {
            root: root.to_owned(),
            cargo: Program::cargo(),
            strict,
            stop,
            variables: REVISION
                .into_iter()
                .chain(READ)
                .filter_map(|name| variable(name).map(|value| (name.to_owned(), value)))
                .collect(),
        }
    }

    /// Whether the job makes its builds and runs nothing it built, as the
    /// run hands it ([`crate::inputs::BUILD_ONLY`], `1`).
    #[must_use]
    pub fn built_only(&self) -> bool {
        self.variable(crate::inputs::BUILD_ONLY) == Some("1")
    }

    /// The run's variable `name`, where it is set and not empty.
    #[must_use]
    pub fn variable(&self, name: &str) -> Option<&str> {
        self.variables
            .iter()
            .find(|(set, value)| set == name && !value.is_empty())
            .map(|(_, value)| value.as_str())
    }

    /// Cargo asked `arguments` in the root, handed the run's revision and
    /// ended once the job is asked to end.
    #[must_use]
    pub fn cargo<I, S>(&self, arguments: I) -> Program
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        REVISION
            .into_iter()
            .filter_map(|name| self.variable(name).map(|value| (name, value)))
            .fold(
                self.cargo
                    .clone()
                    .args(arguments)
                    .current_dir(&self.root)
                    .until(Arc::clone(&self.stop)),
                |program, (name, value)| program.env(name, value),
            )
    }

    /// `program` started in the root, ended once the job is asked to end.
    #[must_use]
    pub fn program(&self, program: impl AsRef<std::ffi::OsStr>) -> Program {
        Program::new(program)
            .current_dir(&self.root)
            .until(Arc::clone(&self.stop))
    }
}

/// `job` run as `setting` says, what it found written to `log`: how it came
/// out.
#[must_use]
pub fn run(job: Job, setting: &Setting, log: File) -> Outcome {
    let mut said = Said::new(log);
    if setting.built_only() {
        built_alone(job, setting, &mut said);
        return said.ended(&setting.root, setting.strict);
    }
    match job {
        Job::Rustdoc => rustdoc(setting, &mut said),
        Job::Changed => changed::run(setting, &mut said),
        Job::Examples => examples::run(setting, &mut said),
        Job::Transcripts => tested(setting, &mut said, &TRANSCRIPTS),
        Job::ManualExamples => tested(setting, &mut said, &MANUAL_EXAMPLES),
        Job::Revision => revision(setting, &mut said),
        Job::Identity => identity::run(setting, &mut said),
        Job::Manual => manual::run(setting, &mut said),
        Job::ManualBrowser => manual::browser(setting, &mut said),
        Job::ManualStyle => manual::style(setting, &mut said),
        Job::Website => manual::website(setting, &mut said),
    }
    said.ended(&setting.root, setting.strict)
}

/// `job`'s builds alone, as a run that builds alone asks them
/// ([`Job::building`]), what they found said to `said`: rustdoc's, of the
/// workspace or of what a change edits, as they are; the CLI the examples
/// are read by; the test programs of the transcripts and of the manual's
/// examples, not run; every program a release ships that says its
/// version, not asked; the manual's diagrams and the program that builds
/// the manual, nothing built by it; and nothing for the revision's cases
/// or for what reads the manual's build.
fn built_alone(job: Job, setting: &Setting, said: &mut Said) {
    match job {
        Job::Rustdoc => rustdoc(setting, said),
        Job::Changed => changed::run(setting, said),
        Job::Examples => {
            if examples::built(setting, said) {
                said.note("documented examples: the CLI built, no example read");
            }
        }
        Job::Transcripts => built_tests(setting, said, &TRANSCRIPTS),
        Job::ManualExamples => built_tests(setting, said, &MANUAL_EXAMPLES),
        Job::Revision => said.note("the revision's cases build nothing"),
        Job::ManualBrowser | Job::ManualStyle | Job::Website => {
            said.note("what reads the manual's build builds nothing of its own");
        }
        Job::Identity => identity::built_alone(setting, said),
        Job::Manual => manual::built_alone(setting, said),
    }
}

/// `step`'s test program built by cargo and not run: failed where cargo
/// failed.
fn built_tests(setting: &Setting, said: &mut Said, step: &Step) {
    let cargo = setting.cargo([
        "test",
        "-p",
        "atomos-cli",
        "--test",
        step.target,
        "--no-run",
    ]);
    if let Some(done) = said.ran(step.what, &cargo, BUILT_WITHIN) {
        said.shown(&done);
        if done.exit.success() {
            said.note(&format!("{}: built, not run", step.what));
        } else {
            said.fail(&format!("{}: did not build", step.what));
        }
    }
}

/// What a job says, as it says it -- each line written to its log at once,
/// in the form the script wrote it -- and what it counted: its failures, the
/// reasons it skipped, and whether it was asked to end.
#[derive(Debug)]
pub struct Said {
    /// The job's log.
    log: File,
    /// The failures said.
    findings: usize,
    /// The first failure said, which names the job's failure where it is
    /// the only one.
    first: Option<String>,
    /// The reasons of the skips said.
    skips: Vec<String>,
    /// Whether a program it started was ended because the job was asked to
    /// end.
    cancelled: bool,
}

impl Said {
    /// Nothing said yet, into `log`.
    #[must_use]
    pub fn new(log: File) -> Self {
        Self {
            log,
            findings: 0,
            first: None,
            skips: Vec::new(),
            cancelled: false,
        }
    }

    /// `text` written as a line of the log; a log that cannot be written
    /// leaves the outcome to say what the job found.
    fn line(&mut self, text: &str) {
        let _ = writeln!(self.log, "{text}");
    }

    /// A failure: `why`.
    pub fn fail(&mut self, why: &str) {
        self.findings += 1;
        if self.first.is_none() {
            self.first = Some(why.to_owned());
        }
        self.line(&format!("  FAIL  {why}"));
    }

    /// A note: `text`.
    pub fn note(&mut self, text: &str) {
        self.line(&format!("        {text}"));
    }

    /// What a person does about the failure above: `text`.
    pub fn action(&mut self, text: &str) {
        self.line(&format!("        \u{2192} {text}"));
    }

    /// A check that could not run, for `reason`: judged by
    /// `ci/skips-allowed.tsv` once the job ends ([`Said::ended`]).
    pub fn skip(&mut self, reason: &str) {
        self.skips.push(reason.to_owned());
    }

    /// A place `reader` reads, `place`, that is not there: a failure, never
    /// a check that found nothing to read (§10, D5 and D8).
    pub fn missing(&mut self, place: &str, reader: &str) {
        self.fail(&format!(
            "{place} is not there, and {reader} reads it: a check with nothing to read holds \
             nothing (\u{a7}10)"
        ));
        self.action("point the check at where it went, or remove it together with what it held");
    }

    /// What `said` said on either stream, written to the log as it is: its
    /// errors first, as cargo's build comes before what its programs say.
    pub fn shown(&mut self, said: &supervision::Said) {
        let _ = self.log.write_all(&said.errors);
        let _ = self.log.write_all(&said.output);
    }

    /// `program` run to its end within `within`, `what` the words it is
    /// named by: what it said, or none where it could not be run or did not
    /// end -- said as a failure -- or was ended because the job was asked
    /// to end.
    pub fn ran(
        &mut self,
        what: &str,
        program: &Program,
        within: Duration,
    ) -> Option<supervision::Said> {
        match program.output(within) {
            Ok(said) => Some(said),
            Err(supervision::Error::Stopped { .. }) => {
                self.cancelled = true;
                self.note(&format!("{what}: ended, as the job was asked to end"));
                None
            }
            Err(error) => {
                self.fail(&format!("{what}: {}", atomos_error::said(&error)));
                None
            }
        }
    }

    /// What another check wrote as `lines`, and how it came out,
    /// `outcome`, taken as this job's: its failure one of the job's, its
    /// skips the job's, its cancellation the job's.
    pub fn taken(&mut self, lines: &[String], outcome: Outcome) {
        for line in lines {
            self.line(line);
        }
        match outcome {
            Outcome::Failed(why) => {
                self.findings += 1;
                if self.first.is_none() {
                    self.first = Some(why);
                }
            }
            Outcome::Skipped(reasons) => self.skips.extend(reasons),
            Outcome::Cancelled => self.cancelled = true,
            _ => {}
        }
    }

    /// Whether the job was asked to end while a program of it ran: nothing
    /// after is asked.
    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.cancelled
    }

    /// How the job came out, the repository at `root` holding the list its
    /// skips are judged by, in a run `strict` or not: cancelled where it
    /// was asked to end; failed by a failure or a skip no row allows;
    /// skipped where every skip was allowed; passed otherwise.
    #[must_use]
    pub fn ended(mut self, root: &Path, strict: bool) -> Outcome {
        if self.cancelled {
            return Outcome::Cancelled;
        }
        let allowed = if self.skips.is_empty() {
            crate::skips::Allowed::default()
        } else {
            match std::fs::read_to_string(root.join(crate::skips::LIST)) {
                Err(_) => crate::skips::Allowed::default(),
                Ok(text) => match crate::skips::Allowed::read(&text) {
                    Ok(allowed) => allowed,
                    Err(error) => {
                        self.fail(&atomos_error::said(&error));
                        crate::skips::Allowed::default()
                    }
                },
            }
        };
        let (judged, outcome) = crate::skips::judged(&self.skips, &allowed, strict, self.findings);
        for judged in &judged {
            self.line(&format!("  {judged}"));
        }
        match (outcome, self.findings, self.first.take()) {
            (Outcome::Failed(_), 1, Some(first))
                if judged
                    .iter()
                    .all(|judged| matches!(judged, crate::skips::Judged::Allowed { .. })) =>
            {
                Outcome::Failed(first)
            }
            (outcome, _, _) => outcome,
        }
    }
}

/// The target directory cargo builds into, as cargo states it -- the
/// configuration may have put it anywhere: none, said as a failure of
/// `what`, where it states none.
fn target(setting: &Setting, said: &mut Said, what: &str) -> Option<PathBuf> {
    let asked = setting.cargo([
        "metadata",
        "--format-version",
        "1",
        "--no-deps",
        "--offline",
    ]);
    let answer = said.ran(what, &asked, ANSWERED_WITHIN)?;
    let named = answer
        .exit
        .success()
        .then(|| {
            atomos_json::from_str::<atomos_json::Value>(&String::from_utf8_lossy(&answer.output))
                .ok()
        })
        .flatten()
        .and_then(|read| {
            read.get("target_directory")
                .and_then(atomos_json::Value::as_str)
                .map(PathBuf::from)
        });
    if named.is_none() {
        said.fail(&format!("{what}: cargo metadata names no target directory"));
    }
    named
}

/// The configuration that makes each of rustdoc's warnings an error.
const DENIED: &str = "target.x86_64-unknown-linux-gnu.rustdocflags=[\"-Dwarnings\"]";

/// `cargo doc` over the workspace, without its dependencies, rustdoc's
/// every warning an error: a broken link, an unclosed tag, a code block
/// rustdoc cannot read fails the stage. The warnings are denied by
/// `--config`, which cargo joins to the configuration's `rustdocflags`,
/// not by `RUSTDOCFLAGS`, which cargo would take alone: rustdoc would then
/// compile for the oldest x86-64, not the baseline (decision 0301;
/// atomos-hardware refuses such a build, C-PROCESSOR-2).
fn rustdoc(setting: &Setting, said: &mut Said) {
    documented(setting, said, ["--workspace"]);
}

/// `cargo doc` over `selection` -- `--workspace`, or packages by `-p` --
/// without their dependencies, rustdoc's every warning an error, judged
/// alike for every job that documents ([`rustdoc`], the rustdoc stage's
/// [`Job::Changed`]): cargo's status 0 a pass, said as one, any other a
/// failure, cargo's own words in the log above it.
fn documented<'a>(
    setting: &Setting,
    said: &mut Said,
    selection: impl IntoIterator<Item = &'a str>,
) {
    let cargo = setting
        .cargo(["doc"])
        .args(selection)
        .args(["--no-deps", "--config", DENIED]);
    let Some(done) = said.ran("cargo doc", &cargo, BUILT_WITHIN) else {
        return;
    };
    said.shown(&done);
    if done.exit.success() {
        said.note("cargo doc passed");
    } else {
        said.fail("cargo doc failed");
    }
}

/// A step of the stage that runs one test program of `atomos-cli` by
/// cargo: what it is said as, what is said where it ran no test, and the
/// test target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Step {
    /// What it is said as.
    what: &'static str,
    /// What it is said to have done where it ran no test: a failure, as
    /// the target it names no longer names anything then.
    nothing: &'static str,
    /// The test target of `atomos-cli`.
    target: &'static str,
}

/// The transcripts' step (§8): each transcript of a page outside
/// `manual/` whose commands read nothing but files, run by
/// `tests/documented.rs` under the one rule of transcripts
/// (`atomos_testkit::transcript`, decision 0087).
const TRANSCRIPTS: Step = Step {
    what: "the documentation's transcripts",
    nothing: "no transcript was run",
    target: "documented",
};

/// The manual's examples (§8a): every example a page shows run or
/// read by the one reader of its blocks, `tests/manual.rs`.
const MANUAL_EXAMPLES: Step = Step {
    what: "the manual's examples",
    nothing: "no example was run or read",
    target: "manual",
};

/// `step`'s tests run by cargo, handed what the run leaves out: failed
/// where cargo failed, or where it counted no test passed; each skip a
/// program says (`skipped: <why>`) said as one.
fn tested(setting: &Setting, said: &mut Said, step: &Step) {
    let left_out: Vec<&str> = setting
        .variable(crate::obsolete::VARIABLE)
        .map_or_else(Vec::new, |words| {
            words.lines().filter(|word| !word.is_empty()).collect()
        });
    let cargo = setting
        .cargo(["test", "-p", "atomos-cli", "--test", step.target, "--"])
        .args(left_out);
    let Some(done) = said.ran(step.what, &cargo, BUILT_WITHIN) else {
        return;
    };
    said.shown(&done);
    let output = String::from_utf8_lossy(&done.output);
    if !done.exit.success() {
        said.fail(&format!("{} failed", step.what));
        return;
    }
    for reason in output
        .lines()
        .filter_map(|line| line.strip_prefix(crate::test_steps::said::SKIPPED))
    {
        said.skip(&format!("{}: {reason}", step.what));
    }
    match passed(&output) {
        0 => said.fail(&format!("{}: {}", step.what, step.nothing)),
        total => said.note(&format!("{} passed ({total} tests)", step.what)),
    }
}

/// The tests libtest counted passed in `output`: the sum of the passed of
/// every `test result:` line, as the script summed them.
fn passed(output: &str) -> u64 {
    output
        .lines()
        .filter(|line| line.starts_with("test result:"))
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words
                .windows(2)
                .filter(|pair| pair[1] == "passed;")
                .filter_map(|pair| pair[0].parse::<u64>().ok())
                .sum::<u64>()
        })
        .sum()
}

/// Decision 0068: `ci/revision.py`, which states the revision every build
/// of the pipeline says, held to its cases -- each a repository of its
/// own, made by Git: every way a tree may differ from its commit, and each
/// key and attribute by which Git's own comparison reads such a tree clean,
/// read dirty; ignored files and an empty directory read clean; no program
/// the repository's configuration names run; nothing of the caller's
/// environment or a user's configuration read; reftable references read, a
/// SHA-256 repository and no repository refused; and a statement already
/// set that differs refused. Each line it says is `FAIL` or `NOTE`, a tab,
/// and the text.
fn revision(setting: &Setting, said: &mut Said) {
    let program = setting
        .program("python3")
        .arg("-I")
        .arg(setting.root.join("ci/revision.py"))
        .arg("check");
    let Some(done) = said.ran("the revision's statement", &program, CASES_WITHIN) else {
        return;
    };
    revision_said(&done, said);
}

/// What [`revision`] says of the cases' answer `done`.
fn revision_said(done: &supervision::Said, said: &mut Said) {
    let output = String::from_utf8_lossy(&done.output);
    if !done.exit.success() && !output.lines().any(|line| line.starts_with("FAIL")) {
        let _ = said.log.write_all(&done.errors);
        said.fail("the revision's statement: ci/revision.py check failed; its error is above");
        return;
    }
    for line in output.lines() {
        match line.split_once('\t') {
            Some(("FAIL", text)) => {
                said.fail(&format!("the revision's statement: {text}"));
                said.action(
                    "ci/revision.py's cases say what it must state; mend the rule, not the case \
                     (decision 0068)",
                );
            }
            Some(("NOTE", text)) => said.note(text),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use atomos_syscall_process::supervision::Stop;

    use super::{Job, Said, Setting, run};
    use crate::process::Program;
    use crate::run::Outcome;

    /// A program at `path` that says `output`, and `errors` on its
    /// standard error, and ends with `status`, written by a process of its
    /// own (§5d rule 36).
    pub(super) fn program(path: &Path, output: &str, errors: &str, status: i32) {
        atomos_testkit::executable::write(
            path,
            format!(
                "#!/bin/sh\ncat <<'END'\n{output}END\ncat >&2 <<'END'\n{errors}END\nexit {status}\n"
            ),
            0o755,
        );
    }

    /// A job's stop, set: the job was asked to end before it began.
    pub(super) fn stopped() -> Arc<Stop> {
        let stop = Stop::new();
        stop.set();
        Arc::new(stop)
    }

    /// The setting of a job in `root`, `cargo` the program it starts as
    /// cargo, the run's variables `variables`.
    pub(super) fn setting(root: &Path, cargo: &Path, variables: &[(&str, &str)]) -> Setting {
        Setting {
            root: root.to_owned(),
            cargo: Program::new(cargo),
            strict: false,
            stop: Arc::new(Stop::new()),
            variables: variables
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    /// `job` run in `setting`: how it came out, and its log.
    pub(super) fn ran(job: Job, setting: &Setting) -> (Outcome, String) {
        let logs = tempfile::tempdir().expect("a directory of the test's own");
        let log = logs.path().join("job.log");
        let outcome = run(job, setting, std::fs::File::create(&log).expect("made"));
        (outcome, std::fs::read_to_string(&log).expect("written"))
    }

    /// What `said` wrote into its log at `log`, once ended: how it came
    /// out, and the log.
    pub(super) fn ended(said: Said, root: &Path, log: &Path) -> (Outcome, String) {
        let outcome = said.ended(root, false);
        (outcome, std::fs::read_to_string(log).expect("written"))
    }

    mod jobs {
        use super::super::{Job, Setting};

        /// Verifies: REQ-CI-6161, REQ-CI-6264, REQ-CI-6265. Technique:
        /// exhaustive over the jobs. Oracle: the script's `stage_docbuild`,
        /// whose checks each job runs: ten jobs, each named once, those
        /// that run test programs the two of its `cargo_test_step`s; every
        /// one building in cargo's target directory but the revision's
        /// cases and the two checks that read what the manual's build wrote
        /// -- the browser's and Vale's, 343 s of a run's docbuild in which
        /// nothing was compiled (buildspeed-r29) -- which, with the website,
        /// start once the manual's build passed; and the rustdoc stage's
        /// job, the packages a change edits documented, building as the
        /// workspace's documentation does and no job of the docbuild stage.
        #[test]
        fn each_check_of_the_script_s_stage_is_a_job_of_its_own() {
            let names: Vec<&str> = Job::ALL.iter().map(|job| job.word()).collect();
            assert_eq!(
                names,
                [
                    "examples",
                    "transcripts",
                    "revision",
                    "identity",
                    "manual",
                    "manual-browser",
                    "manual-style",
                    "website",
                    "manual-examples",
                    "rustdoc"
                ]
            );
            let tests: Vec<Job> = Job::ALL
                .into_iter()
                .filter(|job| job.runs_tests())
                .collect();
            assert_eq!(tests, [Job::Transcripts, Job::ManualExamples]);
            let unbuilt: Vec<Job> = Job::ALL.into_iter().filter(|job| !job.builds()).collect();
            assert_eq!(
                unbuilt,
                [Job::Revision, Job::ManualBrowser, Job::ManualStyle]
            );
            let after: Vec<(Job, Job)> = Job::ALL
                .into_iter()
                .filter_map(|job| job.after().map(|before| (job, before)))
                .collect();
            assert_eq!(
                after,
                [
                    (Job::ManualBrowser, Job::Manual),
                    (Job::ManualStyle, Job::Manual),
                    (Job::Website, Job::Manual)
                ]
            );
            assert!(!Job::ALL.contains(&Job::Changed));
            assert!(Job::Changed.builds() && !Job::Changed.runs_tests());
            assert_eq!(
                (Job::Changed.word(), Job::Changed.after()),
                ("changed", None)
            );
            assert!(
                Job::ALL
                    .iter()
                    .chain([&Job::Changed])
                    .all(|job| !job.does().is_empty())
            );
            // The revision, what the run leaves out, the change's base and
            // whether it builds alone are read; nothing else of the run's.
            let setting = Setting::of_run(
                std::path::Path::new("/"),
                false,
                std::sync::Arc::new(atomos_syscall_process::supervision::Stop::new()),
                |name| Some(format!("{name}!")),
            );
            let read: Vec<&str> = setting
                .variables
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            assert_eq!(
                read,
                [
                    "ATOMOS_COMMIT",
                    "ATOMOS_COMMIT_DATE",
                    "ATOMOS_CI_LEFT_OUT",
                    "ATOMOS_AFFECTED_BASE",
                    "ATOMOS_CI_BUILD_ONLY"
                ]
            );
            assert_eq!(setting.variable("ATOMOS_COMMIT"), Some("ATOMOS_COMMIT!"));
            assert_eq!(setting.variable("PATH"), None);
        }
    }

    mod rustdoc {
        use super::super::{Job, Said, Setting, documented};
        use super::{ended, program, ran, setting};
        use crate::process::Program;
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161, REQ-CI-6265. Technique: partition of the
        /// selections -- the workspace, packages by name -- and of cargo's
        /// answers. Oracle: specification (decision 0200 as amended
        /// 2027-01-01): every job that documents asks one cargo doc, the
        /// selection after `doc` and the same denial of rustdoc's warnings
        /// after it, and judges cargo's status alike -- 0 a pass said as
        /// one, any other a failure, cargo's words above it.
        #[test]
        fn every_selection_is_documented_and_judged_alike() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let cargo = root.join("cargo");
            let log = root.join("log");
            let denied = "--no-deps --config \
                          target.x86_64-unknown-linux-gnu.rustdocflags=[\"-Dwarnings\"]";
            for (selection, status, expected) in [
                (
                    &["--workspace"][..],
                    0,
                    (
                        Outcome::Passed,
                        format!("doc --workspace {denied}\n        cargo doc passed\n"),
                    ),
                ),
                (
                    &["-p", "a", "-p", "c"][..],
                    0,
                    (
                        Outcome::Passed,
                        format!("doc -p a -p c {denied}\n        cargo doc passed\n"),
                    ),
                ),
                (
                    &["-p", "a"][..],
                    101,
                    (
                        Outcome::Failed("cargo doc failed".to_owned()),
                        format!("doc -p a {denied}\n  FAIL  cargo doc failed\n"),
                    ),
                ),
            ] {
                atomos_testkit::executable::write(
                    &cargo,
                    format!("#!/bin/sh\necho \"$*\"\nexit {status}\n"),
                    0o755,
                );
                let setting = setting(root, &cargo, &[]);
                let mut said = Said::new(std::fs::File::create(&log).expect("made"));
                documented(&setting, &mut said, selection.iter().copied());
                assert_eq!(ended(said, root, &log), expected, "{selection:?}");
            }
        }

        /// Verifies: REQ-CI-6161. Technique: partition of cargo's answers.
        /// Oracle: the script's `cargo_step "cargo doc"`: cargo's status 0
        /// is a pass, said as one; any other a failure, cargo's own words
        /// in the log above it; the revision the run stated handed to
        /// cargo, and rustdoc's warnings made errors.
        #[test]
        fn rustdoc_passes_where_cargo_doc_does_and_fails_otherwise() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let cargo = root.join("cargo");
            atomos_testkit::executable::write(
                &cargo,
                "#!/bin/sh\necho \"$* $ATOMOS_COMMIT\"\nexit 0\n",
                0o755,
            );
            let setting = setting(root, &cargo, &[("ATOMOS_COMMIT", "abc")]);
            let (outcome, log) = ran(Job::Rustdoc, &setting);
            assert_eq!(outcome, Outcome::Passed, "{log}");
            assert_eq!(
                log,
                "doc --workspace --no-deps --config \
                 target.x86_64-unknown-linux-gnu.rustdocflags=[\"-Dwarnings\"] abc\n        \
                 cargo doc passed\n"
            );
            program(&cargo, "", "error: unresolved link to `nowhere`\n", 101);
            let (outcome, log) = ran(Job::Rustdoc, &setting);
            assert_eq!(outcome, Outcome::Failed("cargo doc failed".to_owned()));
            assert!(log.starts_with("error: unresolved link"), "{log}");
            assert!(log.ends_with("  FAIL  cargo doc failed\n"), "{log}");
            let gone = Setting {
                cargo: Program::new(root.join("no-cargo")),
                ..setting
            };
            assert!(
                matches!(ran(Job::Rustdoc, &gone).0, Outcome::Failed(ref why) if why.starts_with("cargo doc: ")),
            );
        }

        /// Verifies: REQ-CI-6161. Technique: breaker -- a fault planted for
        /// the check: a crate whose documentation links to nothing, which
        /// rustdoc warns of. Oracle: the job's failure, by the real cargo
        /// and rustdoc this test was built with; and the same crate
        /// without the broken link passes, so that the failure is the
        /// warning's alone.
        #[test]
        fn a_doc_warning_is_red() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            std::fs::create_dir_all(root.join("src")).expect("made");
            std::fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
            )
            .expect("written");
            std::fs::write(
                root.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
            )
            .expect("written");
            let cargo = Program::cargo().env("CARGO_TARGET_DIR", root.join("target"));
            let setting = Setting {
                cargo,
                ..setting(root, std::path::Path::new("cargo"), &[])
            };
            std::fs::write(root.join("src/lib.rs"), "//! A link to [`nowhere`].\n")
                .expect("written");
            let (outcome, log) = ran(Job::Rustdoc, &setting);
            assert_eq!(
                outcome,
                Outcome::Failed("cargo doc failed".to_owned()),
                "{log}"
            );
            assert!(log.contains("nowhere"), "{log}");
            std::fs::write(root.join("src/lib.rs"), "//! A crate of a test.\n").expect("written");
            let (outcome, log) = ran(Job::Rustdoc, &setting);
            assert_eq!(outcome, Outcome::Passed, "{log}");
        }
    }

    mod steps {
        use super::super::{Job, passed};
        use super::{program, ran, setting};
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: partition of a test step's
        /// answers -- tests passed, none counted, cargo failed, a program's
        /// skip. Oracle: the script's `test_step_said` for a step that
        /// names what it runs (`--nothing-fails`): passed with its count;
        /// a run that counts no test a failure, never a skip; a failed
        /// cargo a failure; each `skipped:` line a skip the list judges;
        /// and what the run leaves out handed to the program.
        #[test]
        fn a_test_step_fails_where_it_ran_nothing_and_passes_with_its_count() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let cargo = root.join("cargo");
            program(
                &cargo,
                "running 2 tests\ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n",
                "",
                0,
            );
            let setting = setting(root, &cargo, &[]);
            let (outcome, log) = ran(Job::Transcripts, &setting);
            assert_eq!(outcome, Outcome::Passed);
            assert!(
                log.ends_with("        the documentation's transcripts passed (2 tests)\n"),
                "{log}"
            );
            program(
                &cargo,
                "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out\n",
                "",
                0,
            );
            let (outcome, log) = ran(Job::ManualExamples, &setting);
            assert_eq!(
                outcome,
                Outcome::Failed("the manual's examples: no example was run or read".to_owned())
            );
            assert!(log.ends_with("  FAIL  the manual's examples: no example was run or read\n"));
            program(&cargo, "", "error[E0425]: cannot find value\n", 101);
            assert_eq!(
                ran(Job::Transcripts, &setting).0,
                Outcome::Failed("the documentation's transcripts failed".to_owned())
            );
            // A skip no row allows fails the job; the list allows none here.
            program(
                &cargo,
                &format!(
                    "{}no network\ntest result: ok. 1 passed; 0 failed; 0 ignored\n",
                    crate::test_steps::said::SKIPPED
                ),
                "",
                0,
            );
            let (outcome, log) = ran(Job::Transcripts, &setting);
            assert_eq!(
                outcome,
                Outcome::Failed("1 skip(s) refused".to_owned()),
                "{log}"
            );
            assert!(
                log.contains("no row of ci/skips-allowed.tsv allows it: the documentation's transcripts: no network"),
                "{log}"
            );
            // What the run leaves out, a word a line, after the harness's
            // separator.
            atomos_testkit::executable::write(
                &cargo,
                "#!/bin/sh\necho \"$*\"\necho 'test result: ok. 1 passed;'\n",
                0o755,
            );
            let leaving = super::setting(
                root,
                &cargo,
                &[("ATOMOS_CI_LEFT_OUT", "--skip\nold::test\n--exact\n")],
            );
            let (_, log) = ran(Job::Transcripts, &leaving);
            assert!(
                log.starts_with(
                    "test -p atomos-cli --test documented -- --skip old::test --exact\n"
                ),
                "{log}"
            );
            assert_eq!(
                passed(
                    "test result: ok. 3 passed; 1 failed\nnoise 4 passed;\ntest result: ok. 2 passed;\n"
                ),
                5
            );
        }

        /// Verifies: REQ-CI-6161. Technique: partition of a test step's
        /// cargo that never answers -- ended as the job was asked to end,
        /// not there at all. Oracle: the script's `cargo_test_step`, ended
        /// with its stage: the job cancelled, never passed; a cargo that
        /// cannot be started a failure naming the step.
        #[test]
        fn a_test_step_whose_cargo_never_answers_is_cancelled_or_failed() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            // A cargo that answers only once it is ended: one that ended
            // first would answer before the job's end is seen.
            let cargo = root.join("cargo");
            atomos_testkit::executable::write(&cargo, "#!/bin/sh\nexec sleep 60\n", 0o755);
            let stopped = super::super::Setting {
                stop: super::stopped(),
                ..setting(root, &cargo, &[])
            };
            let (outcome, log) = ran(Job::ManualExamples, &stopped);
            assert_eq!(outcome, Outcome::Cancelled, "{log}");
            assert_eq!(
                log,
                "        the manual's examples: ended, as the job was asked to end\n"
            );
            let (outcome, _) = ran(Job::Transcripts, &setting(root, &root.join("none"), &[]));
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the documentation's transcripts: ")),
                "{outcome:?}"
            );
        }
    }

    mod revision {
        use atomos_syscall_process::supervision::{Exit, Said as Answer};

        use super::super::{Job, Said, revision_said};
        use super::{ended, ran, setting};
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: partition of
        /// `ci/revision.py check`'s answers. Oracle: the script's
        /// `check_revision_statement`: each `FAIL` line a failure with its
        /// action, each `NOTE` a note, a failure without a `FAIL` line the
        /// program's error, said as one.
        #[test]
        fn each_case_revision_py_fails_is_a_failure_and_its_notes_notes() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let log = root.join("log");
            let answer = |output: &str, status: i32| Answer {
                exit: Exit::Code(status),
                output: output.as_bytes().to_vec(),
                errors: b"Traceback\n".to_vec(),
            };
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            revision_said(
                &answer("NOTE\tthe revision's 40 cases held\nnoise of its own\n", 0),
                &mut said,
            );
            assert_eq!(
                ended(said, root, &log),
                (
                    Outcome::Passed,
                    "        the revision's 40 cases held\n".to_owned()
                )
            );
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            revision_said(
                &answer(
                    "FAIL\trevision.py: a dirty tree read clean\nNOTE\tdone\n",
                    1,
                ),
                &mut said,
            );
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "the revision's statement: revision.py: a dirty tree read clean".to_owned()
                )
            );
            assert!(text.contains("mend the rule, not the case"), "{text}");
            assert!(text.ends_with("        done\n"), "{text}");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            revision_said(&answer("", 2), &mut said);
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "the revision's statement: ci/revision.py check failed; its error is above"
                        .to_owned()
                )
            );
            assert!(text.starts_with("Traceback\n"), "{text}");
            // The job asks python3 -I ci/revision.py check in the root; one
            // that is not there fails it.
            std::fs::create_dir_all(root.join("ci")).expect("made");
            let (outcome, _) = ran(Job::Revision, &setting(root, &root.join("cargo"), &[]));
            assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
            // And the job asked to end ends the cases, cancelled: cases
            // that answer only once they are ended.
            std::fs::write(root.join("ci/revision.py"), "import time\ntime.sleep(60)\n")
                .expect("written");
            let stopped = super::super::Setting {
                stop: super::stopped(),
                ..setting(root, &root.join("cargo"), &[])
            };
            assert_eq!(ran(Job::Revision, &stopped).0, Outcome::Cancelled);
        }
    }

    mod said {
        use super::super::{BUILT_WITHIN, Said};
        use super::{ended, stopped};
        use crate::process::Program;
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: partition of what a job says.
        /// Oracle: the script's `fail`, `note`, `action`, `missing` and
        /// `skip`: each line in its form; one failure names the job's
        /// failure, more are counted; a skip judged by
        /// `ci/skips-allowed.tsv`, allowed or not; and a program ended
        /// because the job was asked to end a cancellation, never a pass.
        #[test]
        fn a_job_says_what_the_script_said_and_comes_out_as_it_did() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let log = root.join("log");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.missing("manual/book.toml", "the manual's check");
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "manual/book.toml is not there, and the manual's check reads it: a check with \
                     nothing to read holds nothing (\u{a7}10)"
                        .to_owned()
                )
            );
            assert!(text.ends_with(
                "        \u{2192} point the check at where it went, or remove it together with what it held\n"
            ));
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.fail("one");
            said.fail("two");
            assert_eq!(
                ended(said, root, &log).0,
                Outcome::Failed("2 finding(s)".to_owned())
            );
            std::fs::create_dir_all(root.join("ci")).expect("made");
            std::fs::write(
                root.join("ci/skips-allowed.tsv"),
                "# kind: exceptions\n# columns:\treason\twhy\nthe step: no network\tgranted: Q-322\ta machine without one\n",
            )
            .expect("written");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.skip("the step: no network");
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(
                outcome,
                Outcome::Skipped(vec!["the step: no network".to_owned()]),
                "{text}"
            );
            assert!(text.contains("allowed: a machine without one"), "{text}");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.skip("the step: no network");
            said.fail("one");
            assert_eq!(ended(said, root, &log).0, Outcome::Failed("one".to_owned()));
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            let asked = Program::new("sleep").arg("60").until(stopped());
            assert!(said.ran("a sleep", &asked, BUILT_WITHIN).is_none());
            assert!(said.cancelled());
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(outcome, Outcome::Cancelled);
            assert_eq!(
                text,
                "        a sleep: ended, as the job was asked to end\n"
            );
        }

        /// Verifies: REQ-CI-6161. Technique: partition of another check's
        /// outcomes -- passed, failed, skipped, cancelled. Oracle: the
        /// script, which ran that check inside the stage: its lines the
        /// job's, as written; its failure one of the job's, named where it
        /// is the only one; its skips judged as the job's; its
        /// cancellation the job's.
        #[test]
        fn what_another_check_said_is_taken_as_the_job_s() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let log = root.join("log");
            let lines = ["  FAIL  a page".to_owned()];
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.taken(
                &lines,
                Outcome::Failed("1 finding(s) of the style".to_owned()),
            );
            assert_eq!(
                ended(said, root, &log),
                (
                    Outcome::Failed("1 finding(s) of the style".to_owned()),
                    "  FAIL  a page\n".to_owned()
                )
            );
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.fail("first");
            said.taken(&[], Outcome::Failed("second".to_owned()));
            assert_eq!(
                ended(said, root, &log).0,
                Outcome::Failed("2 finding(s)".to_owned())
            );
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.taken(&["        clean".to_owned()], Outcome::Passed);
            assert_eq!(
                ended(said, root, &log),
                (Outcome::Passed, "        clean\n".to_owned())
            );
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.taken(&[], Outcome::Cancelled);
            assert!(said.cancelled());
            assert_eq!(ended(said, root, &log).0, Outcome::Cancelled);
            // A skip, judged by a list that cannot be read: a failure
            // naming the list's fault, and the skip refused.
            std::fs::create_dir_all(root.join("ci")).expect("made");
            std::fs::write(root.join("ci/skips-allowed.tsv"), "no list\n").expect("written");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            said.taken(
                &[],
                Outcome::Skipped(vec!["the step: no network".to_owned()]),
            );
            let (outcome, text) = ended(said, root, &log);
            assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
            assert!(
                text.contains("no row of ci/skips-allowed.tsv allows it: the step: no network"),
                "{text}"
            );
        }
    }

    mod built_alone {
        use std::path::Path;

        use super::super::{Job, Setting};
        use super::{ran, setting};
        use crate::building::Building;
        use crate::run::Outcome;

        /// A cargo at `root/cargo` that notes each command line it is asked
        /// in `root/asked`, answers `cargo metadata` with `root/target` as
        /// the target directory, and ends with `status`.
        fn cargo(root: &Path, status: i32) -> std::path::PathBuf {
            let cargo = root.join("cargo");
            atomos_testkit::executable::write(
                &cargo,
                format!(
                    "#!/bin/sh\necho \"$*\" >>'{asked}'\ncase \"$1\" in metadata) echo \
                     '{{\"target_directory\":\"{target}\"}}'; exit 0 ;; esac\nexit {status}\n",
                    asked = root.join("asked").display(),
                    target = root.join("target").display(),
                ),
                0o755,
            );
            cargo
        }

        /// What the cargo of [`cargo`] was asked, a command line a line,
        /// forgotten after.
        fn asked(root: &Path) -> String {
            let asked = std::fs::read_to_string(root.join("asked")).unwrap_or_default();
            let _ = std::fs::remove_file(root.join("asked"));
            asked
        }

        /// The setting of a job in `root` of a run that builds alone.
        fn building(root: &Path, status: i32) -> Setting {
            setting(
                root,
                &cargo(root, status),
                &[(crate::inputs::BUILD_ONLY, "1")],
            )
        }

        /// Verifies: REQ-CI-6161, REQ-CI-6274. Technique: exhaustive over
        /// the stage's jobs built alone. Oracle: specification (docs/ci.md,
        /// "A run that builds alone"): rustdoc runs as it is; each job that
        /// runs what it built asks cargo for its builds alone -- the test
        /// programs with `--no-run`, the CLI built and no example read --
        /// and passes, saying so; the revision's cases ask nothing; and a
        /// run handed no `1` runs the job whole.
        #[test]
        fn each_job_makes_its_builds_alone_and_runs_nothing_it_built() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let setting = building(root, 0);
            assert!(setting.built_only());
            let cases = [
                (
                    Job::Transcripts,
                    "test -p atomos-cli --test documented --no-run\n",
                    "the documentation's transcripts: built, not run",
                ),
                (
                    Job::ManualExamples,
                    "test -p atomos-cli --test manual --no-run\n",
                    "the manual's examples: built, not run",
                ),
                (
                    Job::Examples,
                    "build --quiet -p atomos-cli\n",
                    "documented examples: the CLI built, no example read",
                ),
                (
                    Job::Rustdoc,
                    "doc --workspace --no-deps --config \
                     target.x86_64-unknown-linux-gnu.rustdocflags=[\"-Dwarnings\"]\n",
                    "cargo doc passed",
                ),
                (Job::Revision, "", "the revision's cases build nothing"),
            ];
            for (job, commands, note) in cases {
                let (outcome, log) = ran(job, &setting);
                assert_eq!(outcome, Outcome::Passed, "{job:?}: {log}");
                assert_eq!(asked(root), commands, "{job:?}");
                assert!(
                    log.ends_with(&format!("        {note}\n")),
                    "{job:?}: {log}"
                );
            }
            // Every job but rustdoc's and the revision's stops after its
            // builds in such a run.
            let stopped: Vec<Job> = Job::ALL
                .into_iter()
                .filter(|job| job.building() == Building::Stopped)
                .collect();
            assert_eq!(
                stopped,
                [
                    Job::Examples,
                    Job::Transcripts,
                    Job::Identity,
                    Job::Manual,
                    Job::ManualExamples
                ]
            );
            assert_eq!(Job::Rustdoc.building(), Building::Whole);
            assert_eq!(Job::Revision.building(), Building::Nothing);
            // Handed anything but `1`, the job runs whole: its tests run.
            let whole = Setting {
                variables: vec![(crate::inputs::BUILD_ONLY.to_owned(), "0".to_owned())],
                ..setting
            };
            assert!(!whole.built_only());
            let _ = ran(Job::Transcripts, &whole);
            assert_eq!(asked(root), "test -p atomos-cli --test documented --\n");
        }

        /// Verifies: REQ-CI-6274. Technique: breaker -- a build that fails.
        /// Oracle: specification: a job built alone fails where its build
        /// does, naming what did not build, as a seed is never laid from a
        /// build that failed.
        #[test]
        fn a_build_that_fails_fails_the_job_built_alone() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let setting = building(root, 101);
            assert_eq!(
                ran(Job::Transcripts, &setting).0,
                Outcome::Failed("the documentation's transcripts: did not build".to_owned())
            );
            assert_eq!(
                ran(Job::Examples, &setting).0,
                Outcome::Failed("documented examples: the CLI did not build".to_owned())
            );
            // A cargo that cannot be started fails the job, naming its step.
            std::fs::remove_file(root.join("cargo")).expect("removed");
            let (outcome, log) = ran(Job::Transcripts, &setting);
            assert!(
                matches!(&outcome, Outcome::Failed(why)
                    if why.starts_with("the documentation's transcripts: ")
                        && !why.ends_with("did not build")),
                "{outcome:?}: {log}"
            );
            assert!(!log.contains("built, not run"), "{log}");
        }

        /// Verifies: REQ-CI-6274. Technique: partition -- the manual's
        /// book, the target directory, its diagrams and its program's build
        /// each there or not. Oracle: specification: built alone, the
        /// manual's job draws the diagrams into the target directory cargo
        /// states and builds the manual's program as `cargo xtask manual`
        /// builds it, and builds no manual; no book, no target directory
        /// named, diagrams that do not draw, or a program that does not
        /// build fail it, and nothing after a failure is asked.
        #[test]
        fn the_manual_built_alone_draws_its_diagrams_and_builds_its_program() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let setting = building(root, 0);
            let (outcome, log) = ran(Job::Manual, &setting);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "manual/book.toml is not there, and the manual's check reads it: a check \
                     with nothing to read holds nothing (\u{a7}10)"
                        .to_owned()
                ),
                "{log}"
            );
            assert_eq!(asked(root), "");
            std::fs::create_dir_all(root.join("manual")).expect("made");
            std::fs::write(root.join("manual/book.toml"), "").expect("written");
            std::fs::create_dir_all(root.join("ci")).expect("made");
            let diagrams = root.join("ci/manual-diagrams.sh");
            atomos_testkit::executable::write(
                &diagrams,
                "#!/bin/sh\ntouch \"$1/drawn\"\nexit 0\n",
                0o755,
            );
            std::fs::create_dir_all(root.join("target")).expect("made");
            let (outcome, log) = ran(Job::Manual, &setting);
            assert_eq!(outcome, Outcome::Passed, "{log}");
            assert!(root.join("target/drawn").is_file(), "{log}");
            assert_eq!(
                asked(root),
                "metadata --format-version 1 --no-deps --offline\n\
                 build --quiet --package atomos-manual-build --bin atomos-manual-build\n"
            );
            assert!(
                log.ends_with(
                    "        the manual's diagrams drawn and its program built, the manual not \
                     built\n"
                ),
                "{log}"
            );
            // The manual's program that does not build fails the job.
            let failing = building(root, 101);
            assert_eq!(
                ran(Job::Manual, &failing).0,
                Outcome::Failed("the manual's program did not build".to_owned())
            );
            let _ = asked(root);
            // Diagrams that do not draw end the job before the program's build.
            atomos_testkit::executable::write(&diagrams, "#!/bin/sh\nexit 1\n", 0o755);
            assert!(matches!(ran(Job::Manual, &setting).0, Outcome::Failed(_)));
            assert_eq!(
                asked(root),
                "metadata --format-version 1 --no-deps --offline\n"
            );
            // A cargo gone after it named the target directory: the
            // program's build cannot start, and the job fails, said.
            atomos_testkit::executable::write(
                &diagrams,
                "#!/bin/sh\ntouch \"$1/drawn\"\nexit 0\n",
                0o755,
            );
            std::fs::write(
                root.join("cargo"),
                format!(
                    "#!/bin/sh\nrm -f \"$0\"\necho '{{\"target_directory\":\"{}\"}}'\n",
                    root.join("target").display()
                ),
            )
            .expect("written");
            let (outcome, log) = ran(Job::Manual, &setting);
            assert!(
                matches!(&outcome, Outcome::Failed(why) if why.starts_with("the manual's program: ")),
                "{outcome:?}: {log}"
            );
            assert!(!log.contains("its program built"), "{log}");
            // A cargo that names no target directory ends it before the
            // diagrams are drawn; written anew, as the one before removed
            // itself.
            atomos_testkit::executable::write(root.join("cargo"), "#!/bin/sh\nexit 1\n", 0o755);
            let (outcome, log) = ran(Job::Manual, &setting);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "the manual (\u{a7}8a): cargo metadata names no target directory".to_owned()
                ),
                "{log}"
            );
        }

        /// Verifies: REQ-CI-6274. Technique: partition -- the release set
        /// read or not, the build passing or failing. Oracle: specification:
        /// built alone, the version identity's job builds every program a
        /// release ships that says its version, as the job builds them, and
        /// asks none its version; a set that cannot be read, or a build
        /// that fails, fails it.
        #[test]
        fn the_version_identity_built_alone_builds_the_release_s_programs_and_asks_none() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let scratch = directory.path();
            let repository = crate::repository::root(Path::new(env!("CARGO_MANIFEST_DIR")))
                .expect("the repository");
            let setting = Setting {
                root: repository.clone(),
                ..building(scratch, 0)
            };
            let (outcome, log) = ran(Job::Identity, &setting);
            assert_eq!(outcome, Outcome::Passed, "{log}");
            let commands = asked(scratch);
            let mut lines = commands.lines();
            assert!(
                lines
                    .next()
                    .is_some_and(|line| line.starts_with("build --quiet --message-format=json -p ")),
                "{commands}"
            );
            // Then each program alone, as the job's `cargo run` builds it.
            let alone: Vec<&str> = lines.collect();
            assert!(!alone.is_empty(), "{commands}");
            assert!(
                alone
                    .iter()
                    .all(|line| line.starts_with("build --quiet --package ")
                        && line.contains(" --bin ")),
                "{commands}"
            );
            assert!(!commands.contains("--version"), "{commands}");
            assert!(
                log.contains(&format!(
                    "version identity: {} program(s) built, none asked its version",
                    alone.len()
                )),
                "{log}"
            );
            // A program that does not build alone fails the job, named.
            std::fs::write(
                scratch.join("cargo"),
                "#!/bin/sh\ncase \"$*\" in *--message-format=json*) exit 0 ;; esac\nexit 101\n",
            )
            .expect("written");
            let (outcome, log) = ran(Job::Identity, &setting);
            assert!(matches!(outcome, Outcome::Failed(_)), "{log}");
            assert!(log.contains("did not build as its run builds it"), "{log}");
            assert!(!log.contains("none asked its version"), "{log}");
            // A cargo gone after the programs' build together: each build
            // alone that cannot start fails the job, said, and none passes.
            std::fs::write(scratch.join("cargo"), "#!/bin/sh\nrm -f \"$0\"\nexit 0\n")
                .expect("written");
            let (outcome, log) = ran(Job::Identity, &setting);
            assert!(matches!(outcome, Outcome::Failed(_)), "{log}");
            assert!(log.contains(": its run's build: "), "{log}");
            assert!(!log.contains("none asked its version"), "{log}");
            let failing = Setting {
                root: repository,
                ..building(scratch, 101)
            };
            assert!(matches!(
                ran(Job::Identity, &failing).0,
                Outcome::Failed(ref why) if why.starts_with("version identity: the programs")
            ));
            let _ = asked(scratch);
            let unset = building(scratch, 0);
            assert!(matches!(
                ran(Job::Identity, &unset).0,
                Outcome::Failed(ref why) if why.contains("could not be read from the release set")
            ));
            assert_eq!(asked(scratch), "");
        }
    }

    /// Verifies: REQ-CI-6161. Technique: scenario -- a job of the docbuild
    /// stage started as the run starts it, in a directory of no manual.
    /// Oracle: the stage's jobs are the driver's own (decision 0200, slice
    /// CI-6): the manual's job runs, and fails naming the book it lacks,
    /// rather than being refused as no job of the driver's own.
    #[test]
    fn a_job_of_the_docbuild_stage_is_the_driver_s_own() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let within = crate::task::Within::of(|name| match name {
            "ATOMOS_CI_TIER" => Some("feature".into()),
            "ATOMOS_CI_STRICT" => Some("0".into()),
            "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
            "ATOMOS_CI_HISTORY" => Some("/history".into()),
            "ATOMOS_CI_DRIVER" => Some("/driver".into()),
            _ => None,
        })
        .expect("within a run");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let (outcome, counted) = crate::task::ran(
            &crate::plan::Work::Docbuild(crate::docbuild::Job::Manual),
            directory.path(),
            log,
            &within,
        );
        assert!(
            outcome
                .failure()
                .is_some_and(|why| why.starts_with("manual/book.toml is not there")),
            "{outcome:?}"
        );
        assert_eq!(counted, None);
    }
}
