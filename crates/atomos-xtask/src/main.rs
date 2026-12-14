// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks (decision 0070), run by cargo
//! as the alias in `.cargo/config.toml` says, so that no script of another
//! language and no tool beyond the toolchain is needed for them.
//!
//! One task so far, the atomos Manual (decision 0070): built from
//! `manual/` and checked, its command reference rendered from the command
//! line's own grammar. Nothing here is shipped, and nothing here runs
//! another program (§3): the manual is built by mdBook as a library. Its
//! output goes into the target directory this program was built into,
//! where it is not told otherwise.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod manual;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_output::Output;
use clap::{Parser, Subcommand};

/// The workspace's own tasks.
#[derive(Debug, Parser)]
#[command(name = "cargo xtask", version, about = "The workspace's own tasks")]
struct Tasks {
    /// The task to run.
    #[command(subcommand)]
    task: Task,

    /// Show everything every step logs, between the steps.
    #[arg(short, long, global = true)]
    verbose: bool,
}

/// The tasks.
#[derive(Debug, Subcommand)]
enum Task {
    /// The atomos Manual, in `manual/`.
    Manual {
        /// What to do with it.
        #[command(subcommand)]
        what: ManualTask,
    },
}

/// What can be done with the manual.
#[derive(Debug, Subcommand)]
enum ManualTask {
    /// Build the manual's pages: HTML, with its search, which works from a
    /// copy on the disk as from the website.
    Build {
        /// The directory the pages go into. Defaults to
        /// `target/manual/html`.
        #[arg(long)]
        into: Option<PathBuf>,
    },
    /// Check the manual as stage 2 does: every page's front matter and
    /// shape, every transcript's mark, the vocabulary Vale reads current,
    /// the command reference complete, every link and anchor of the built
    /// pages, and two builds the same to the byte.
    Check,
    /// Write what Vale reads of the terminology -- its vocabulary and the
    /// words it replaces -- from `manual/terminology.yaml`.
    Vocabulary,
}

fn main() -> ExitCode {
    let tasks = Tasks::parse();
    let output = Output::new(tasks.verbose);
    output.listen();
    match located().and_then(|target| {
        run(
            &tasks.task,
            &plain(Path::new(manual::SOURCE)),
            &target,
            &output,
        )
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The target directory this program was built into, where its output goes
/// where it is not told otherwise: wherever cargo's configuration put it.
fn located() -> Result<PathBuf, manual::Error> {
    std::env::current_exe()
        .ok()
        .as_deref()
        .and_then(target_of)
        .ok_or(manual::Error::Target)
}

/// The target directory holding `program`: the nearest directory above it
/// with cargo's `CACHEDIR.TAG`, which cargo writes at the top of every
/// target directory it builds into -- `CARGO_TARGET_DIR`, `build.target-dir`
/// or the workspace's own `target/` alike.
fn target_of(program: &Path) -> Option<PathBuf> {
    program
        .ancestors()
        .skip(1)
        .find(|directory| directory.join("CACHEDIR.TAG").is_file())
        .map(Path::to_owned)
}

/// A task, on the manual in `source`, its output under `target` where it
/// is not told where.
fn run(task: &Task, source: &Path, target: &Path, output: &Output) -> Result<(), manual::Error> {
    let Task::Manual { what } = task;
    match what {
        ManualTask::Build { into } => manual::build(
            source,
            &into.clone().unwrap_or_else(|| target.join("manual/html")),
            output,
        ),
        ManualTask::Check => manual::check(source, &target.join("manual/check"), output),
        ManualTask::Vocabulary => manual::vocabulary(source, output),
    }
}

/// A path with its `..` folded away, as a person reads it:
/// `crates/atomos-xtask/../../manual` is `manual`.
fn plain(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir if folded.file_name().is_some() => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    folded
}

/// An error and every cause under it, each said once (§6).
fn said(error: &dyn std::error::Error) -> String {
    let mut said = error.to_string();
    let mut cause = error.source();
    while let Some(under) = cause {
        said.push_str(": ");
        said.push_str(&under.to_string());
        cause = under.source();
    }
    said
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_output::Output;

    use super::{ManualTask, Task, plain, run, said, target_of};
    use crate::manual;

    #[test]
    fn a_path_is_said_without_its_climbs() {
        assert_eq!(
            plain(Path::new("/w/crates/atomos-xtask/../../manual")),
            PathBuf::from("/w/manual")
        );
        assert_eq!(plain(Path::new("../x")), PathBuf::from("../x"));
    }

    #[test]
    fn every_task_runs_on_the_manual_and_puts_its_output_where_it_is_told() {
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let source = plain(Path::new(manual::SOURCE));
        let output = Output::new(false);
        let task = |what| Task::Manual { what };
        run(
            &task(ManualTask::Build { into: None }),
            &source,
            target.path(),
            &output,
        )
        .expect("built");
        assert!(target.path().join("manual/html/index.html").is_file());
        run(&task(ManualTask::Check), &source, target.path(), &output).expect("checked");

        let terms = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::copy(
            source.join("terminology.yaml"),
            terms.path().join("terminology.yaml"),
        )
        .expect("copied");
        run(
            &task(ManualTask::Vocabulary),
            terms.path(),
            target.path(),
            &output,
        )
        .expect("written");
        assert_eq!(
            std::fs::read_to_string(terms.path().join(manual::terminology::ACCEPTED))
                .expect("written"),
            std::fs::read_to_string(source.join(manual::terminology::ACCEPTED)).expect("committed"),
        );
    }

    #[test]
    fn the_target_directory_is_the_nearest_above_the_program_cargo_tagged() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = directory.path().join("elsewhere/target");
        let program = target.join("x86_64-unknown-linux-gnu/debug/atomos-xtask");
        std::fs::create_dir_all(program.parent().expect("its directory")).expect("made");
        assert_eq!(target_of(&program), None, "no tag, no target directory");
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .expect("written");
        // A directory named so above a program is not one cargo tagged.
        std::fs::create_dir_all(program.with_file_name("CACHEDIR.TAG")).expect("made");
        assert_eq!(target_of(&program), Some(target.clone()));
        let own = std::env::current_exe().expect("this test");
        let found = target_of(&own).expect("the test's own target directory");
        assert!(own.starts_with(&found), "{own:?} under {found:?}");
    }

    #[test]
    fn an_error_is_said_with_every_cause_under_it() {
        let error = manual::Error::File {
            doing: "reading",
            path: "manual/book.toml".into(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert_eq!(said(&error), "reading manual/book.toml: gone");
    }
}
