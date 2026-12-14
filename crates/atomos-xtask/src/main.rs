// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks (decision 0070), run by cargo
//! as the alias in `.cargo/config.toml` says, so that no script of another
//! language and no tool beyond the toolchain is needed for them.
//!
//! One task so far, the atomos Manual (decision 0070): built from
//! `manual/` and checked, its command reference rendered from the command
//! line's own grammar. Nothing here is shipped, and nothing here runs
//! another program (§3): the manual is built by mdBook as a library. Its
//! output goes into the target directory cargo built this program into,
//! where it is not told otherwise, and a build empties nothing outside it
//! that it did not make.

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
/// where it is not told otherwise: the one cargo states.
fn located() -> Result<PathBuf, manual::Error> {
    // Linux names the running program from /proc/self/exe; an empty path,
    // were it not, is refused below as no program cargo built.
    let program = std::env::current_exe().unwrap_or_default();
    let stated = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map(PathBuf::from);
    target_of(&program, stated.as_deref())
}

/// The lock cargo keeps in every directory it builds programs into.
const LOCK: &str = ".cargo-lock";

/// The target directory cargo built `program` into: the one
/// `CARGO_TARGET_DIR` names where it is `stated` -- cargo builds there over
/// any configuration, and stage 2 sets it from `cargo metadata` -- with the
/// program in it; otherwise the directory above the profile directory the
/// program is in (`debug`, `release`), as cargo lays out every target
/// directory. That is the target directory itself, or for a build with
/// `--target` its directory for that platform: within it either way, never
/// above it.
///
/// A program is cargo's where cargo's lock, `.cargo-lock`, is beside it:
/// cargo takes it in every directory it builds programs into, at every
/// build, and keeps it there -- with a separate `build.build-dir` too. Its
/// dep-info file is no sign, as cargo leaves none beside a program it built
/// for the tests; nor is `CACHEDIR.TAG`, which cargo writes only into a
/// target directory it creates itself, never into one that was there.
fn target_of(program: &Path, stated: Option<&Path>) -> Result<PathBuf, manual::Error> {
    let refused = |why| manual::Error::Target {
        program: program.to_owned(),
        why,
    };
    let (Some(laid_out), true) = (
        program.ancestors().nth(2),
        program.with_file_name(LOCK).is_file(),
    ) else {
        return Err(refused(format!(
            "no {LOCK} is beside it, as cargo keeps in every directory it builds programs into"
        )));
    };
    match stated {
        None => Ok(laid_out.to_owned()),
        Some(stated) => match (stated.canonicalize(), program.canonicalize()) {
            (Ok(directory), Ok(real)) if real.starts_with(&directory) => Ok(directory),
            _ => Err(refused(format!(
                "it is not in {}, the target directory CARGO_TARGET_DIR names",
                stated.display()
            ))),
        },
    }
}

/// A task, on the manual in `source`, its output under `target` where it
/// is not told where.
fn run(task: &Task, source: &Path, target: &Path, output: &Output) -> Result<(), manual::Error> {
    let Task::Manual { what } = task;
    match what {
        ManualTask::Build { into } => manual::build(
            source,
            &into.clone().unwrap_or_else(|| target.join("manual/html")),
            target,
            output,
        ),
        ManualTask::Check => manual::check(source, &target.join("manual/check"), target, output),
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

    use super::{LOCK, ManualTask, Task, plain, run, said, target_of};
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

    /// A program as cargo leaves it at `path`: the program and cargo's lock
    /// beside it, and no `CACHEDIR.TAG` anywhere.
    fn built(path: &Path) {
        std::fs::create_dir_all(path.parent().expect("its directory")).expect("made");
        std::fs::write(path, "a program").expect("written");
        std::fs::write(path.with_file_name(LOCK), "").expect("written");
    }

    #[test]
    fn the_target_directory_is_the_one_cargo_laid_the_program_out_in_without_a_tag() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = directory.path().join("elsewhere/target");
        let program = target.join("debug/atomos-xtask");
        built(&program);
        assert_eq!(target_of(&program, None).expect("found"), target);
        // Built with `--target`: within the target directory, never above it.
        let crossed = target.join("x86_64-unknown-linux-gnu/release/atomos-xtask");
        built(&crossed);
        assert_eq!(
            target_of(&crossed, None).expect("found"),
            target.join("x86_64-unknown-linux-gnu")
        );
    }

    #[test]
    fn the_target_directory_cargo_target_dir_names_is_taken_with_the_program_in_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = directory.path().join("target");
        let crossed = target.join("x86_64-unknown-linux-gnu/debug/atomos-xtask");
        built(&crossed);
        let real = target.canonicalize().expect("real");
        assert_eq!(target_of(&crossed, Some(&target)).expect("found"), real);
        // Named through a link, it is the directory the link leads to.
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("linked");
        assert_eq!(target_of(&crossed, Some(&link)).expect("found"), real);

        // Another directory, and one that is not there: the program is in
        // neither, whatever is above it.
        let other = directory.path().join("other");
        std::fs::create_dir(&other).expect("made");
        for stated in [other, directory.path().join("gone")] {
            let Err(manual::Error::Target { why, .. }) = target_of(&crossed, Some(&stated)) else {
                panic!("{stated:?}: refused");
            };
            assert_eq!(
                why,
                format!(
                    "it is not in {}, the target directory CARGO_TARGET_DIR names",
                    stated.display()
                )
            );
        }
    }

    #[test]
    fn a_program_cargo_did_not_leave_where_it_is_has_no_target_directory() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // A copy of the program, without the lock cargo keeps beside it: a
        // target directory found above it could be anything.
        let copied = directory.path().join("usr/local/bin/atomos-xtask");
        std::fs::create_dir_all(copied.parent().expect("its directory")).expect("made");
        std::fs::write(&copied, "a program").expect("written");
        let refused = target_of(&copied, Some(directory.path())).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "{} is in no target directory cargo built it into: no .cargo-lock is beside it, \
                 as cargo keeps in every directory it builds programs into; run the tasks as \
                 `cargo xtask`",
                copied.display()
            )
        );
        // Nor a program with no directory above its own.
        assert!(target_of(Path::new("atomos-xtask"), None).is_err());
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
