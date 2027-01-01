// SPDX-License-Identifier: Apache-2.0

//! The bisect's predicates of the tier after landing: each judges a fresh
//! tree of a commit once, by its own verdict alone -- a test's, a
//! deterministic stage's, the workspace's build -- after the crates are
//! fetched once, `--locked`, and offline from then on; anything else is
//! unjudged with its reason (the coordinator's addendum of 2026-12-28
//! 05:19, point 3; archreview-r98 R98-6). Each holds the bisect's bound:
//! past it, every probe is unjudged ([`super::BISECT_WITHIN`]).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_conformance::lists::identity::{TargetKind, TestIdentity};

use super::bisect::{self, Predicate, Probed};
use super::{BISECT_WITHIN, WALL, any_started, listed_runs};
use crate::process::Program;
use crate::verdict::log::Came;

/// How long one probe's build may take.
const BUILD_WITHIN: Duration = Duration::from_mins(60);

/// How long one probe's test may take: the test is judged by its verdict,
/// and a probe past this is unjudged -- time is a performance predicate's
/// question (04-perfbisect), never this one's.
const TEST_WITHIN: Duration = Duration::from_mins(30);

/// How long the crates' fetch may take.
const FETCH_WITHIN: Duration = Duration::from_mins(20);

/// What cargo says of a workspace that does not build.
pub const UNCOMPILED: &str = "error: could not compile";

/// What is left of a bisect's bound `until`, at most `most`: none where it
/// has passed.
fn left(until: Instant, most: Duration) -> Option<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    (!left.is_zero()).then(|| left.min(most))
}

/// The probe's words where the bisect's bound has passed.
fn past_bound() -> Probed {
    Probed::Unjudged(format!(
        "the bisect's bound of {} hours passed",
        BISECT_WITHIN.as_secs() / 3600
    ))
}

/// A test's verdict, judged in a fresh tree by cargo: the crates fetched
/// `--locked`, the test's program built offline, and the test run alone
/// by its exact name. Red where it ran and failed; green where it ran and
/// passed; anything else unjudged, its reason said.
#[derive(Debug)]
pub struct TestPredicate {
    /// The test.
    pub test: TestIdentity,
    /// Where cargo builds, outside every tree.
    pub target: PathBuf,
    /// The bisect's bound: past it, every probe is unjudged.
    pub until: Instant,
}

impl TestPredicate {
    /// What cargo is asked for the test's program, after `verb`.
    pub(super) fn arguments(&self, verb: &[&str]) -> Vec<String> {
        let mut arguments: Vec<String> = verb.iter().map(|word| (*word).to_owned()).collect();
        arguments.extend(["--locked", "--offline", "-p"].map(str::to_owned));
        arguments.push(self.test.crate_name.clone());
        match self.test.target.kind {
            TargetKind::Lib => arguments.push("--lib".to_owned()),
            TargetKind::Bin => {
                arguments.extend(["--bin".to_owned(), self.test.target.name.clone()]);
            }
            TargetKind::Test => {
                arguments.extend(["--test".to_owned(), self.test.target.name.clone()]);
            }
        }
        arguments
    }
}

/// cargo in `tree` with `arguments` and `variables`, within `within`:
/// what it said, or why it could not be run.
fn cargo_in(
    tree: &Path,
    arguments: &[String],
    variables: &[(&str, &Path)],
    within: Duration,
) -> Result<atomos_syscall_process::supervision::Said, bisect::Error> {
    let mut program = Program::new("cargo").args(arguments).current_dir(tree);
    for (name, value) in variables {
        program = program.env(name, value);
    }
    Ok(program.output(within)?)
}

/// The crates of the workspace of `manifest` in `tree` fetched,
/// `--locked`: or why not, a cause outside the tree -- a download, the
/// network, the host (archreview-r98 R98-6 (5), (6)).
///
/// # Errors
///
/// What cargo said, or why it could not be run.
pub fn fetched(tree: &Path, manifest: &str) -> Result<(), bisect::Error> {
    let arguments = ["fetch", "--locked", "--manifest-path", manifest].map(str::to_owned);
    let said = cargo_in(tree, &arguments, &[], FETCH_WITHIN)?;
    said.exit
        .success()
        .then_some(())
        .ok_or_else(|| bisect::Error::Unfetched {
            manifest: manifest.to_owned(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
}

/// Every workspace `tree` holds -- the product's, and the fuzz targets' --
/// fetched, `--locked`.
///
/// # Errors
///
/// The first that could not be.
pub fn fetched_all(tree: &Path) -> Result<(), bisect::Error> {
    ["Cargo.toml", "fuzz/Cargo.toml"]
        .into_iter()
        .filter(|manifest| tree.join(manifest).is_file())
        .try_for_each(|manifest| fetched(tree, manifest))
}

/// The verdict of a run of the test `name` alone, as libtest said it in
/// `output` -- read as a job's log, after its program's heading -- and the
/// program ended `success`.
#[must_use]
pub fn verdict_of(name: &str, output: &str, success: bool) -> Probed {
    let read = crate::verdict::log::read(output);
    match read
        .tests
        .iter()
        .find(|test| test.name == name)
        .map(|test| &test.came)
    {
        Some(Came::Passed) if success => Probed::Green,
        Some(Came::Failed { .. }) if !success => Probed::Red,
        Some(Came::Ignored) => Probed::Unjudged(format!("{name} is ignored in this tree")),
        Some(_) => Probed::Unjudged(format!("{name}'s line and its program's status disagree")),
        None => Probed::Unjudged(format!("{name} did not run: the tree does not hold it")),
    }
}

/// What cargo said, its standard error and then its standard output, as a
/// job's log reads.
fn both(said: &atomos_syscall_process::supervision::Said) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&said.errors),
        String::from_utf8_lossy(&said.output)
    )
}

impl Predicate for TestPredicate {
    fn said(&self) -> String {
        format!("the test {} fails", self.test)
    }

    fn judge(&mut self, _: &str, tree: &Path) -> Probed {
        let target = self.target.clone();
        let variables = [("CARGO_TARGET_DIR", target.as_path())];
        let Some(build_within) = left(self.until, BUILD_WITHIN) else {
            return past_bound();
        };
        let built = fetched(tree, "Cargo.toml").and_then(|()| {
            let said = cargo_in(
                tree,
                &self.arguments(&["test", "--no-run"]),
                &variables,
                build_within,
            )?;
            said.exit
                .success()
                .then_some(())
                .ok_or(bisect::Error::Unbuilt {
                    status: said.exit.status(),
                })
        });
        let Some(test) = left(self.until, TEST_WITHIN) else {
            return past_bound();
        };
        let mut arguments = self.arguments(&["test"]);
        arguments
            .extend(["--", "--exact", &self.test.test, "--test-threads", "1"].map(str::to_owned));
        // One program ran, the target named exactly: cargo's heading of it,
        // on its standard error, and what the program said, on its standard
        // output, read in that order as a job's log is.
        built
            .and_then(|()| cargo_in(tree, &arguments, &variables, test))
            .map_or_else(
                |error| Probed::Unjudged(atomos_error::said(&error)),
                |said| verdict_of(&self.test.test, &both(&said), said.exit.success()),
            )
    }
}

/// A stage's verdict -- the docs, the doc build, a corpus's replay --
/// judged in a fresh tree by the driver's own run of that stage alone,
/// offline after one fetch: red where a job of it started and the run
/// failed, green where it passed, unjudged where none started. One run
/// each way decides: the stage is a function of the tree.
#[derive(Debug)]
pub struct StagePredicate {
    /// The stage, by its word.
    pub stage: String,
    /// Where the driver builds, outside every tree.
    pub target: PathBuf,
    /// The bisect's bound.
    pub until: Instant,
}

impl Predicate for StagePredicate {
    fn said(&self) -> String {
        format!("the stage {} fails", self.stage)
    }

    fn judge(&mut self, _: &str, tree: &Path) -> Probed {
        let Some(within) = left(self.until, WALL) else {
            return past_bound();
        };
        if let Err(error) = fetched_all(tree) {
            return Probed::Unjudged(atomos_error::said(&error));
        }
        let runs = self.target.join("ci");
        let before = listed_runs(&runs);
        let said = Program::new("cargo")
            .args(["--locked", "xtask", "test", self.stage.as_str()])
            .current_dir(tree)
            .env("CARGO_TARGET_DIR", &self.target)
            .env("CARGO_NET_OFFLINE", "true")
            .output(within);
        let started = listed_runs(&runs)
            .into_iter()
            .find(|run| !before.contains(run))
            .is_some_and(|run| any_started(&run));
        match said {
            Ok(said) if matches!(said.exit.status(), 0 | 2) => Probed::Green,
            Ok(_) if started => Probed::Red,
            Ok(said) => Probed::Unjudged(format!(
                "no job of the stage {} started (status {})",
                self.stage,
                said.exit.status()
            )),
            Err(error) => Probed::Unjudged(atomos_error::said(&error)),
        }
    }

    fn runs(&self) -> u32 {
        1
    }
}

/// Whether the workspace's tests build, judged in a fresh tree: red where
/// cargo said a crate could not be compiled, green where every test
/// program built, unjudged otherwise -- a fetch, a host's limit. One run
/// each way decides: a build is a function of the tree.
#[derive(Debug)]
pub struct BuildPredicate {
    /// Where cargo builds, outside every tree.
    pub target: PathBuf,
    /// The bisect's bound.
    pub until: Instant,
}

impl Predicate for BuildPredicate {
    fn said(&self) -> String {
        "the workspace's tests do not build".to_owned()
    }

    fn judge(&mut self, _: &str, tree: &Path) -> Probed {
        let Some(within) = left(self.until, BUILD_WITHIN) else {
            return past_bound();
        };
        let arguments = [
            "test",
            "--locked",
            "--offline",
            "--workspace",
            "--all-targets",
            "--no-run",
        ]
        .map(str::to_owned);
        let target = self.target.clone();
        let said = fetched(tree, "Cargo.toml").and_then(|()| {
            cargo_in(
                tree,
                &arguments,
                &[("CARGO_TARGET_DIR", target.as_path())],
                within,
            )
        });
        match said {
            Ok(said) if said.exit.success() => Probed::Green,
            Ok(said) if both(&said).contains(UNCOMPILED) => Probed::Red,
            Ok(said) => Probed::Unjudged(format!(
                "cargo ended with status {} and said no crate could not be compiled",
                said.exit.status()
            )),
            Err(error) => Probed::Unjudged(atomos_error::said(&error)),
        }
    }

    fn runs(&self) -> u32 {
        1
    }
}
