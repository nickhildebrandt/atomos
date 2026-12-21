// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks (decision 0070), run by cargo
//! as the alias in `.cargo/config.toml` says, so that no script of another
//! language and no tool beyond the toolchain is needed for them.
//!
//! Three tasks: the atomos Manual (decision 0070), built from `manual/` and
//! checked, its command reference rendered from the command line's own
//! grammar; the atomos Desktop as a release lays it beside `atomos` (M12.1):
//! its programs with their desktop entries, catalogues, icons and schemas;
//! and the Debian programs the oracle tests ask, pinned and laid out
//! (decision 0077). Nothing here is shipped, and nothing here runs another
//! program (§3): the manual is built by mdBook as a library, the desktop's
//! entries and catalogues by `atomos-gettext`, and the packages are
//! fetched, checked and unpacked by atomos's own engine.
//! Output goes into the target directory cargo built this program into,
//! where it is not told otherwise, and a task empties nothing outside it
//! that it did not make.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod desktop;
mod manual;
mod oracles;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_modulekit::registry::Registry;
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
    /// The atomos Desktop as a release lays it beside `atomos`.
    Desktop {
        /// What to do with it.
        #[command(subcommand)]
        what: DesktopTask,
    },
    /// The Debian programs the oracle tests ask, pinned in
    /// `ci/oracles/packages.lock`.
    Oracles {
        /// What to do with them.
        #[command(subcommand)]
        what: OraclesTask,
    },
}

/// What can be done with the oracles' packages.
#[derive(Debug, Subcommand)]
enum OraclesTask {
    /// Pin the packages `ci/oracles/packages` names, and what they need,
    /// from Debian's archive as it is now: written to
    /// `ci/oracles/packages.lock`.
    Pin,
    /// Lay the packages the lock list pins out, each held to its SHA-256,
    /// and say where on standard output.
    Lay {
        /// The lock list. Defaults to `ci/oracles/packages.lock`.
        #[arg(long)]
        lock: Option<PathBuf>,
        /// The directory they are laid out beneath. Defaults to
        /// `target/oracles`.
        #[arg(long)]
        into: Option<PathBuf>,
    },
}

/// What can be done with the desktop.
#[derive(Debug, Subcommand)]
enum DesktopTask {
    /// Gather the compositor and the kit's apps, as the target directory's
    /// `release` holds them, with their desktop entries, message
    /// catalogues, icons and settings schemas, into a tree rooted as the
    /// image is.
    Build {
        /// The directory the tree goes into. Defaults to
        /// `target/release/desktop`, beside the programs, where `atomos`
        /// looks for it.
        #[arg(long)]
        into: Option<PathBuf>,
    },
}

/// Why a task failed.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// The manual's, or the target directory's.
    #[error(transparent)]
    Manual(#[from] manual::Error),
    /// The desktop's.
    #[error(transparent)]
    Desktop(#[from] desktop::Error),
    /// The oracles'.
    #[error(transparent)]
    Oracles(#[from] oracles::Error),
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
    /// Follow every link and anchor of a manual built elsewhere -- the
    /// Debian package's, unpacked -- as `check` follows its own build's:
    /// every file a page loads or links to there, every fragment to an id,
    /// nothing loaded from another site.
    Links {
        /// The directory the manual's pages are in.
        directory: PathBuf,
    },
}

fn main() -> ExitCode {
    let tasks = Tasks::parse();
    let output = Output::new(tasks.verbose);
    output.listen();
    let fetcher = atomos_oci::fetch::Fetcher::default();
    let download = |url: &str, most: u64| {
        fetcher
            .bytes(url, most)
            .map_err(atomos_engine::upstream::Unfetched::from)
    };
    match located().map_err(Error::from).and_then(|target| {
        let registry = atomos_modules::registry().map_err(oracles::Error::Registry)?;
        run(
            &tasks.task,
            (&plain(Path::new(manual::SOURCE)), &target),
            &output,
            (&registry, &download),
        )
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_journal::said(&error));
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

/// A task, on the manual in `source` and the workspace above it, its output
/// under `target` where it is not told where; what it pins pinned from the
/// archive the modules of `registry` describe, and what it fetches fetched
/// with `download`.
fn run(
    task: &Task,
    (source, target): (&Path, &Path),
    output: &Output,
    (registry, download): (&Registry, oracles::Download<'_>),
) -> Result<(), Error> {
    match task {
        Task::Manual { what } => match what {
            ManualTask::Build { into } => manual::build(
                source,
                &into.clone().unwrap_or_else(|| target.join("manual/html")),
                target,
                output,
            ),
            ManualTask::Check => {
                manual::check(source, &target.join("manual/check"), target, output)
            }
            ManualTask::Vocabulary => manual::vocabulary(source, output),
            ManualTask::Links { directory } => manual::links(directory, output),
        }
        .map_err(Error::from),
        Task::Desktop { what } => match what {
            DesktopTask::Build { into } => desktop::build(
                &plain(&source.join("..")),
                &target.join("release"),
                &into
                    .clone()
                    .unwrap_or_else(|| target.join("release/desktop")),
                target,
                output,
            )
            .map_err(Error::from),
        },
        Task::Oracles { what } => {
            let workspace = plain(&source.join(".."));
            match what {
                OraclesTask::Pin => {
                    let lock = oracles::pin(
                        &workspace,
                        registry,
                        (download, &oracles::mirrors()?),
                        std::time::SystemTime::now(),
                    )?;
                    output.note(&format!(
                        "{} pins {} packages",
                        oracles::LOCK,
                        lock.packages().len()
                    ));
                }
                OraclesTask::Lay { lock, into } => {
                    let laid = oracles::lay(
                        &lock
                            .clone()
                            .unwrap_or_else(|| workspace.join(oracles::LOCK)),
                        &into.clone().unwrap_or_else(|| target.join(oracles::LAID)),
                        (download, &oracles::mirrors()?),
                    )?;
                    atomos_output::say!("{}", laid.display());
                }
            }
            Ok(())
        }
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

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_output::Output;

    use super::{Error, LOCK, ManualTask, OraclesTask, Task, plain, run, target_of};
    use crate::{desktop, manual, oracles};

    /// What a task fetches where it is to fetch nothing.
    fn nothing(url: &str, _: u64) -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
        Err(oracles::tests::refused(url))
    }

    #[test]
    fn the_desktop_is_built_beside_the_release_s_programs_or_where_it_is_told() {
        use std::os::unix::fs::PermissionsExt as _;

        let target = tempfile::tempdir().expect("a directory of the test's own");
        let programs = desktop::tests::programs();
        std::fs::rename(programs.path(), target.path().join("release")).expect("moved");
        let source = plain(Path::new(manual::SOURCE));
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let task = |into| Task::Desktop {
            what: super::DesktopTask::Build { into },
        };
        run(
            &task(None),
            (&source, target.path()),
            &output,
            (&registry, &nothing),
        )
        .expect("built");
        let compositor = target
            .path()
            .join("release/desktop/usr/lib/atomos/atomos-compositor");
        assert_eq!(
            std::fs::metadata(&compositor)
                .expect("there")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        // Told where: a directory of other files outside the target
        // directory is refused.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(elsewhere.path().join("kept"), "").expect("written");
        assert!(matches!(
            run(
                &task(Some(elsewhere.path().to_owned())),
                (&source, target.path()),
                &output,
                (&registry, &nothing),
            ),
            Err(Error::Desktop(desktop::Error::Destination { .. }))
        ));
        assert!(elsewhere.path().join("kept").is_file());
    }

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
        let registry = oracles::tests::registry(false);
        let task = |what| Task::Manual { what };
        manual::rendered_for(&source, &target.path().join("manual/diagrams"));
        run(
            &task(ManualTask::Build { into: None }),
            (&source, target.path()),
            &output,
            (&registry, &nothing),
        )
        .expect("built");
        assert!(target.path().join("manual/html/index.html").is_file());
        // The pages built followed, as a copy of them elsewhere is; and a
        // copy with a page taken away is refused, naming what it lost.
        run(
            &task(ManualTask::Links {
                directory: target.path().join("manual/html"),
            }),
            (&source, target.path()),
            &output,
            (&registry, &nothing),
        )
        .expect("followed");
        std::fs::remove_file(target.path().join("manual/html/desktop/calculator.html"))
            .expect("a page taken away");
        let broken = run(
            &task(ManualTask::Links {
                directory: target.path().join("manual/html"),
            }),
            (&source, target.path()),
            &output,
            (&registry, &nothing),
        )
        .expect_err("a page is missing");
        assert!(
            atomos_journal::said(&broken).contains("desktop/calculator.html"),
            "{}",
            atomos_journal::said(&broken)
        );
        run(
            &task(ManualTask::Check),
            (&source, target.path()),
            &output,
            (&registry, &nothing),
        )
        .expect("checked");

        let terms = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::copy(
            source.join("terminology.yaml"),
            terms.path().join("terminology.yaml"),
        )
        .expect("copied");
        run(
            &task(ManualTask::Vocabulary),
            (terms.path(), target.path()),
            &output,
            (&registry, &nothing),
        )
        .expect("written");
        assert_eq!(
            std::fs::read_to_string(terms.path().join(manual::terminology::ACCEPTED))
                .expect("written"),
            std::fs::read_to_string(source.join(manual::terminology::ACCEPTED)).expect("committed"),
        );
    }

    #[test]
    fn the_oracles_are_pinned_in_the_workspace_and_laid_out_where_told_or_in_the_target() {
        // The workspace above the manual's directory, as `manual/` is in
        // the repository.
        let workspace = oracles::tests::workspace("greeting\n");
        let source = workspace.path().join("manual");
        let target = oracles::tests::directory();
        let output = Output::new(false);
        let task = |what| Task::Oracles { what };
        let places = (source.as_path(), target.path());
        let installing = oracles::tests::registry(true);
        let archive = oracles::tests::archive;
        run(
            &task(OraclesTask::Pin),
            places,
            &output,
            (&installing, &archive),
        )
        .expect("pinned");
        let lock = workspace.path().join(oracles::LOCK);
        assert!(
            std::fs::read_to_string(&lock)
                .expect("written")
                .contains("\npackage greeting "),
            "pinned into the workspace's lock list"
        );
        // Unanswered: said as the archive's.
        assert!(matches!(
            run(
                &task(OraclesTask::Pin),
                places,
                &output,
                (&installing, &nothing)
            ),
            Err(Error::Oracles(oracles::Error::Unasked(_)))
        ));

        // By default, the workspace's list into the target directory.
        let lay = |lock, into| Task::Oracles {
            what: OraclesTask::Lay { lock, into },
        };
        run(&lay(None, None), places, &output, (&installing, &archive)).expect("laid out");
        let laid: Vec<_> = std::fs::read_dir(target.path().join(oracles::LAID))
            .expect("laid out in the target directory")
            .collect();
        assert_eq!(laid.len(), 1);
        // Told where: the list named, into the directory named.
        let elsewhere = workspace.path().join("elsewhere.lock");
        std::fs::rename(&lock, &elsewhere).expect("moved");
        let into = workspace.path().join("laid");
        run(
            &lay(Some(elsewhere), Some(into.clone())),
            places,
            &output,
            (&installing, &archive),
        )
        .expect("laid out");
        assert_eq!(std::fs::read_dir(&into).expect("laid out there").count(), 1);
        assert!(matches!(
            run(&lay(None, None), places, &output, (&installing, &archive)),
            Err(Error::Oracles(oracles::Error::File { .. }))
        ));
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
        assert_eq!(
            atomos_journal::said(&error),
            "reading manual/book.toml: gone"
        );
    }
}
