// SPDX-License-Identifier: Apache-2.0

//! The workspace's tasks that link the product (decisions 0070, 0200):
//! `cargo xtask manual`, `desktop`, `site`, `oracle`, `protocol`, `corpus`
//! and `seed`, and the hidden `__generate` that `cargo xtask file` hands
//! over, which `cargo xtask` hands to this program, built in the product's
//! own debug profile beside the crates it links, so that the CI's driver
//! links none of them. Their command line is declared in the one tree of
//! `cargo xtask`, beside the driver's own commands
//! (`atomos_ci::task::manual`), and this program reads the words it is
//! handed by that tree (decision 0285, roadmap M3.221): its help, its
//! refusals and its reading are the driver's, and a command of the tree
//! that is the driver's own it refuses.
//!
//! The tasks: the atomos Manual (decision 0070), built from `manual/` and
//! checked, its command reference rendered from the command line's own
//! grammar; the atomos Desktop as a release lays it beside `atomos` (M12.1):
//! its programs with their desktop entries, catalogues, icons and schemas;
//! the website, built from `site/` with the manual (roadmap M14.47); the
//! Debian programs the oracle tests ask, pinned and laid out (decision
//! 0077); the Wayland protocols' checked-in code, updated to upstream's
//! newest releases (roadmap M22.74); the PDF engine's corpus, surveyed
//! from its pinned sources and fetched by its digests, and its fuzz
//! target's seeds (decision 0254 section 8, roadmap M22.193); and every
//! file of the repository generated from the tree, written again or
//! compared with what its generator writes (`ci/generated.tsv`,
//! STD-STRUCT-15).
//! Nothing here is shipped, and nothing here runs another program (§3): the
//! manual is built by mdBook as a library, the desktop's entries and
//! catalogues by `atomos-gettext`, the website's pages by `atomos-jinja`,
//! the packages are fetched, checked and unpacked by atomos's own engine,
//! and the protocols' code is generated and formatted by libraries.
//! Output goes into the target directory cargo built this program into,
//! where it is not told otherwise, and a task empties nothing outside it
//! that it did not make.

#![forbid(unsafe_code)]

mod desktop;
mod generated;
mod manual;
mod oracles;
mod pdf_lab;
mod site;
mod wayland;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{Asked, Command, Environment, Invocation};
use atomos_ci::task::grammar::{self, INTO, OUTPUT, PROGRAM};
use atomos_ci::task::manual as declared;
use atomos_ci::task::{Misread, every, operands, optional};
use atomos_modulekit::registry::Registry;
use atomos_output::Output;

/// The tasks, as the tree's commands read them.
#[derive(Debug, PartialEq, Eq)]
enum Task {
    /// The atomos Manual, in `manual/`: `manual ...`.
    Manual {
        /// What to do with it.
        what: ManualTask,
    },
    /// The atomos Desktop as a release lays it beside `atomos`: `desktop
    /// build`.
    Desktop {
        /// What to do with it.
        what: DesktopTask,
    },
    /// The atomos website, in `site/`, built with the manual: `site ...`.
    Site {
        /// What to do with it.
        what: SiteTask,
    },
    /// The Debian programs the oracle tests ask, pinned in
    /// `ci/oracles/packages.lock`: `oracle ...`.
    Oracle {
        /// What to do with them.
        what: OracleTask,
    },
    /// The Wayland protocols' code, checked in under
    /// `crates/atomos-wayland-protocols/src/generated`: `protocol update`.
    Protocol {
        /// What to do with it.
        what: ProtocolTask,
    },
    /// The PDF engine's corpus, `crates/atomos-pdf-lab/data/corpus.tsv`
    /// (decision 0254 section 8), and its fuzz target's seeds: `corpus
    /// ...` and `seed build`.
    PdfLab {
        /// What to do with it.
        what: PdfLabTask,
    },
    /// Every file of the repository generated from the tree, as
    /// `ci/generated.tsv` names it, written again where it differs from
    /// what its generator writes: `__generate regenerate` and `verify`.
    Generate {
        /// Write nothing: name each file that differs, and fail where any
        /// does (`verify`).
        check: bool,
        /// The generators to run, by their names: `requirements`,
        /// `vocabulary`, `wayland`, `every-construct`, `s3`. Every one where
        /// none is named.
        names: Vec<String>,
        /// The generators `cargo xtask file` runs itself, whose rows of the
        /// registry are its own: named by the driver as it hands over.
        driver: Vec<String>,
    },
}

/// What can be done with the Wayland protocols' code, besides generating
/// it again (`cargo xtask file regenerate wayland`).
#[derive(Debug, PartialEq, Eq)]
enum ProtocolTask {
    /// `protocol update`: each upstream release's newest version pinned --
    /// its tarball fetched from freedesktop.org and its signature held to
    /// the keys pinned -- each protocol's XML taken from it, and the code
    /// generated again.
    Update,
}

/// What can be done with the PDF engine's corpus.
#[derive(Debug, PartialEq, Eq)]
enum PdfLabTask {
    /// `corpus regenerate`: the corpus table written again from the sources
    /// table, every source listed at its pinned version, every file
    /// fetched for its SHA-256.
    Survey {
        /// The file the table is written to, where not
        /// `crates/atomos-pdf-lab/data/corpus.tsv`.
        into: Option<PathBuf>,
    },
    /// `corpus build`: every file the corpus table pins fetched into a
    /// store, each kept only where it is that file.
    Fill {
        /// The store's directory, where not `target/pdf-corpus`.
        into: Option<PathBuf>,
    },
    /// `seed build`: the files the corpus table makes seeds written into
    /// the corpus of the fuzz target that reads a whole file,
    /// `read_pdf_cross_reference`.
    Seeds {
        /// The store they are fetched into first, where not
        /// `target/pdf-corpus`.
        store: Option<PathBuf>,
    },
}

/// What can be done with the oracles' packages.
#[derive(Debug, PartialEq, Eq)]
enum OracleTask {
    /// `oracle update`: the packages `ci/oracles/packages` names, and what
    /// they need, pinned from Debian's archive as it is now, written to
    /// `ci/oracles/packages.lock`.
    Update,
    /// `oracle build`: the packages the lock list pins laid out, each held
    /// to its SHA-256, and where said on standard output.
    Build {
        /// The lock list, where not `ci/oracles/packages.lock`.
        lock: Option<PathBuf>,
        /// The directory they are laid out beneath, where not
        /// `target/oracles`.
        into: Option<PathBuf>,
    },
}

/// What can be done with the desktop.
#[derive(Debug, PartialEq, Eq)]
enum DesktopTask {
    /// `desktop build`: the desktop's internal programs and the kit's apps
    /// gathered from the target directory, with the apps' desktop entries,
    /// message catalogues, icons and settings schemas, into a tree rooted
    /// as the image is.
    Build {
        /// The directory the tree goes into, where not
        /// `target/release/desktop`, beside the programs, where `atomos`
        /// looks for it.
        into: Option<PathBuf>,
    },
}

/// What can be done with the website.
#[derive(Debug, PartialEq, Eq)]
enum SiteTask {
    /// `site build`: the website built into one directory ready to upload
    /// -- its `public/`, the manual `cargo xtask manual build` built
    /// copied beneath it -- with each common server's headers and
    /// `README-DEPLOY.txt` beside it.
    Build {
        /// The directory the site goes into, where not `target/site`.
        into: Option<PathBuf>,
        /// The manual, as `cargo xtask manual build` built it, where not
        /// `target/manual/html`.
        manual: Option<PathBuf>,
        /// A release's directory for the download page to offer: a build
        /// to publish.
        release: Option<PathBuf>,
        /// Where the site is published: the placeholder,
        /// [`site::PLACEHOLDER`], where `--url` is not given.
        url: Option<String>,
        /// The day the build is dated by, `YYYY-MM-DD`.
        date: Option<String>,
        /// The Impressum's file.
        impressum: Option<PathBuf>,
        /// A figure not measured yet shown as its gap: a build to look at.
        draft: bool,
    },
    /// `site update`: the decisions the site's claims were written from
    /// recorded, each with its SHA-256, in `site/claims.lock`.
    Update,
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
    /// The website's.
    #[error(transparent)]
    Site(#[from] site::Error),
    /// The Wayland protocols' code's.
    #[error(transparent)]
    Wayland(#[from] wayland::Error),
    /// The generated files'.
    #[error(transparent)]
    Generated(#[from] generated::Error),
    /// The PDF corpus's.
    #[error(transparent)]
    PdfLab(#[from] pdf_lab::Error),
}

/// What can be done with the manual.
#[derive(Debug, PartialEq, Eq)]
enum ManualTask {
    /// `manual build`: the manual's pages, HTML, with its search, which
    /// works from a copy on the disk as from the website.
    Build {
        /// The directory the pages go into, where not
        /// `target/manual/html`.
        into: Option<PathBuf>,
    },
    /// `manual verify`: the manual checked as stage 2 does -- every page's
    /// front matter and shape, every transcript's mark, the command
    /// reference complete, every link and anchor of the built pages, and
    /// two builds the same to the byte; or with `--pages` every link and
    /// anchor of pages built elsewhere -- the Debian package's manual,
    /// unpacked, or the website -- followed as the check follows its own
    /// build's: every file a page loads or links to there, every fragment
    /// to an id, nothing loaded from another site.
    Verify {
        /// The directory of the pages built elsewhere, followed alone.
        pages: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let words: Vec<OsString> = std::env::args_os().skip(1).collect();
    match atomos_arguments::read(&PROGRAM, &words, &Environment::of_process(&PROGRAM)) {
        Ok(Asked::Run(invocation)) => ran(&invocation),
        Ok(Asked::Help(path)) => {
            atomos_output::answer(&atomos_arguments::help(&PROGRAM, &path));
            ExitCode::SUCCESS
        }
        Ok(Asked::Version) => {
            atomos_output::answer(&format!(
                "{} {}\n",
                grammar::NAME,
                env!("CARGO_PKG_VERSION")
            ));
            ExitCode::SUCCESS
        }
        Err(error) => atomos_ci::task::refused(&error),
    }
}

/// The command `invocation` names run, where it is one of this program's:
/// 0 where it was done, 1 where it failed, is the driver's own, or was
/// asked for a JSON document, which no task answers yet -- a failure, as
/// cargo xtask's, not the usage status: `--json` is every command's flag.
fn ran(invocation: &Invocation) -> ExitCode {
    let output = atomos_ci::task::output(invocation);
    output.listen();
    if invocation.flag(&grammar::JSON) {
        output.error(&format!(
            "{} answers no JSON document yet: run it without --json (CLI-041)",
            atomos_ci::task::path_of(invocation)
        ));
        return ExitCode::from(grammar::FAILED.status);
    }
    match task_of(invocation) {
        Ok(Some(task)) => performed(&task, &output),
        Ok(None) => {
            output.error(&format!(
                "{} is a command of the CI's driver, which atomos-manual-build does not run: run \
                 it as cargo xtask",
                atomos_ci::task::path_of(invocation)
            ));
            ExitCode::FAILURE
        }
        Err(error) => atomos_ci::task::misread(&output, &error),
    }
}

/// `task` carried out, what it says said on `output`: what the process
/// exits with.
fn performed(task: &Task, output: &Output) -> ExitCode {
    let fetcher = atomos_oci::fetch::Fetcher::default();
    let download = |url: &str, most: u64| {
        fetcher
            .bytes(url, most)
            .map_err(atomos_engine::upstream::Unfetched::from)
    };
    match located().map_err(Error::from).and_then(|target| {
        let registry = atomos_modules::registry().map_err(oracles::Error::Registry)?;
        run(
            task,
            (&plain(Path::new(manual::SOURCE)), &target),
            output,
            (&registry, &download, &pdf_lab::Lab::pinned()),
        )
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The task the command `invocation` names, with what it was given, read
/// as the tree declares it; none where the command is the driver's own.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for a flag or an operand
/// than this program reads it as.
fn task_of(invocation: &Invocation) -> Result<Option<Task>, Misread> {
    let command = invocation.command();
    let is = |declared: &Command| std::ptr::eq(command, declared);
    let task = if is(&declared::MANUAL_BUILD) {
        Task::Manual {
            what: ManualTask::Build {
                into: optional(invocation, &INTO)?,
            },
        }
    } else if is(&declared::MANUAL_VERIFY) {
        Task::Manual {
            what: ManualTask::Verify {
                pages: optional(invocation, &declared::PAGES)?,
            },
        }
    } else if is(&declared::DESKTOP_BUILD) {
        Task::Desktop {
            what: DesktopTask::Build {
                into: optional(invocation, &INTO)?,
            },
        }
    } else if is(&declared::SITE_BUILD) {
        Task::Site {
            what: SiteTask::Build {
                into: optional(invocation, &INTO)?,
                manual: optional(invocation, &declared::MANUAL_FLAG)?,
                release: optional(invocation, &declared::RELEASE_FLAG)?,
                url: optional(invocation, &declared::URL)?,
                date: optional(invocation, &declared::DATE)?,
                impressum: optional(invocation, &declared::IMPRESSUM)?,
                draft: invocation.flag(&declared::DRAFT),
            },
        }
    } else if is(&declared::SITE_UPDATE) {
        Task::Site {
            what: SiteTask::Update,
        }
    } else if is(&declared::ORACLE_UPDATE) {
        Task::Oracle {
            what: OracleTask::Update,
        }
    } else if is(&declared::ORACLE_BUILD) {
        Task::Oracle {
            what: OracleTask::Build {
                lock: optional(invocation, &declared::LOCK)?,
                into: optional(invocation, &INTO)?,
            },
        }
    } else if is(&declared::PROTOCOL_UPDATE) {
        Task::Protocol {
            what: ProtocolTask::Update,
        }
    } else if is(&declared::CORPUS_REGENERATE) {
        Task::PdfLab {
            what: PdfLabTask::Survey {
                into: optional(invocation, &OUTPUT)?,
            },
        }
    } else if is(&declared::CORPUS_BUILD) {
        Task::PdfLab {
            what: PdfLabTask::Fill {
                into: optional(invocation, &INTO)?,
            },
        }
    } else if is(&declared::SEED_BUILD) {
        Task::PdfLab {
            what: PdfLabTask::Seeds {
                store: optional(invocation, &declared::STORE)?,
            },
        }
    } else if is(&declared::GENERATE_REGENERATE) || is(&declared::GENERATE_VERIFY) {
        Task::Generate {
            check: is(&declared::GENERATE_VERIFY),
            names: operands(invocation, 0)?,
            driver: every(invocation, &declared::DRIVER)?,
        }
    } else {
        return Ok(None);
    };
    Ok(Some(task))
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

/// Where `cargo xtask manual build` builds the manual, beneath the target
/// directory, and where the website takes it from unless told otherwise.
const MANUAL: &str = "manual/html";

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
/// with `download`; the PDF corpus's tasks on `lab`.
fn run(
    task: &Task,
    (source, target): (&Path, &Path),
    output: &Output,
    (registry, download, lab): (&Registry, oracles::Download<'_>, &pdf_lab::Lab),
) -> Result<(), Error> {
    match task {
        Task::Manual { what } => match what {
            ManualTask::Build { into } => manual::build(
                source,
                &into.clone().unwrap_or_else(|| target.join(MANUAL)),
                target,
                output,
            ),
            ManualTask::Verify { pages: None } => {
                manual::check(source, &target.join("manual/check"), target, output)
            }
            ManualTask::Verify { pages: Some(pages) } => manual::links(pages, output),
        }
        .map_err(Error::from),
        Task::Desktop { what } => match what {
            DesktopTask::Build { into } => desktop::build(
                &plain(&source.join("..")),
                &into
                    .clone()
                    .unwrap_or_else(|| target.join("release/desktop")),
                target,
                output,
            )
            .map_err(Error::from),
        },
        Task::Site { what } => {
            let workspace = plain(&source.join(".."));
            match what {
                SiteTask::Build {
                    into,
                    manual,
                    release,
                    url,
                    date,
                    impressum,
                    draft,
                } => site::build(
                    &workspace,
                    (
                        &into.clone().unwrap_or_else(|| target.join("site")),
                        &manual.clone().unwrap_or_else(|| target.join(MANUAL)),
                    ),
                    (
                        release.as_deref(),
                        &site::Settings {
                            url: url.clone(),
                            date: date.clone(),
                            impressum: impressum.clone(),
                            draft: *draft,
                        },
                    ),
                    target,
                    output,
                ),
                SiteTask::Update => site::pin(&workspace, output),
            }
            .map_err(Error::from)
        }
        Task::Oracle { what } => {
            let workspace = plain(&source.join(".."));
            match what {
                OracleTask::Update => {
                    let lock =
                        oracles::pin(&workspace, registry, download, std::time::SystemTime::now())?;
                    output.note(&format!(
                        "{} pins {} packages",
                        oracles::LOCK,
                        lock.packages().len()
                    ));
                }
                OracleTask::Build { lock, into } => {
                    let laid = oracles::lay(
                        &lock
                            .clone()
                            .unwrap_or_else(|| workspace.join(oracles::LOCK)),
                        &into.clone().unwrap_or_else(|| target.join(oracles::LAID)),
                        download,
                    )?;
                    atomos_output::say!("{}", laid.display());
                }
            }
            Ok(())
        }
        Task::Protocol { what } => protocol_task(
            what,
            &plain(&source.join("..").join(wayland::CRATE)),
            output,
            download,
        ),
        Task::PdfLab { what } => {
            pdf_lab::task(what, lab, (&plain(&source.join("..")), target), output)
                .map_err(Error::from)
        }
        Task::Generate {
            check,
            names,
            driver,
        } => generate_task((*check, names, driver), &plain(&source.join("..")), output),
    }
}

/// The generated files of the workspace at `workspace` that the generators
/// `named` write -- every one's where none is named, the rows of the
/// `driver`'s own generators its -- checked against their generators when
/// `check`, else written again where they differ.
fn generate_task(
    (check, named, driver): (bool, &[String], &[String]),
    workspace: &Path,
    output: &Output,
) -> Result<(), Error> {
    let asked = generated::Asked { named, driver };
    if check {
        let generators = generated::check(workspace, asked)?;
        output.note(&format!(
            "every file of {} the {generators} generator(s) write is as they write it",
            generated::REGISTRY
        ));
    } else {
        let written = generated::generate(workspace, asked)?;
        for path in &written {
            output.note(&format!("{path} written"));
        }
        if written.is_empty() {
            output.note("every generated file is as its generator writes it");
        }
    }
    Ok(())
}

/// `what` done with the Wayland protocols' code of the crate at `root`,
/// the workspace's own.
fn protocol_task(
    what: &ProtocolTask,
    root: &Path,
    output: &Output,
    download: oracles::Download<'_>,
) -> Result<(), Error> {
    match what {
        ProtocolTask::Update => {
            let updated = wayland::update(root, download, std::time::SystemTime::now())?;
            for release in &updated {
                output.note(&format!(
                    "{} {} pinned, was {}",
                    release.project, release.to, release.from
                ));
            }
            if updated.is_empty() {
                output.note("every release pinned is the newest");
            }
        }
    }
    Ok(())
}

/// A path with its `..` folded away, as a person reads it:
/// `crates/atomos-manual-build/../../manual` is `manual`.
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
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Error, LOCK, ManualTask, OracleTask, ProtocolTask, SiteTask, Task, plain, run, target_of,
    };
    use crate::{desktop, manual, oracles, site, wayland};

    /// `words` after the program's name, read by the tree it shares with
    /// cargo xtask.
    fn reading(words: &[&str]) -> atomos_arguments::Invocation {
        let words: Vec<std::ffi::OsString> = words.iter().map(std::ffi::OsString::from).collect();
        match atomos_arguments::read(
            &super::PROGRAM,
            &words,
            &atomos_arguments::Environment::default(),
        ) {
            Ok(atomos_arguments::Asked::Run(invocation)) => invocation,
            other => panic!("{words:?}: {other:?}"),
        }
    }

    /// Verifies: M3.221, CLI-041 (review of 2026-12-27, finding 9), and a
    /// misreading said. Technique: partition -- `--json`, which no task
    /// answers yet; a word the reader refuses, handed past it. Oracle:
    /// specification (docs/cli/standard.md's statuses: a command line the
    /// tree takes fails with 1, never the usage status 3; a misreading is
    /// the program's fault, status 1).
    #[test]
    fn a_task_asked_for_json_or_misread_fails_before_it_starts() {
        let failed = format!("{:?}", std::process::ExitCode::FAILURE);
        let json = reading(&["manual", "build", "--json"]);
        assert_eq!(format!("{:?}", super::ran(&json)), failed);
        let mut misread = reading(&["manual", "build", "--into", "pages"]);
        let into = misread
            .given
            .iter_mut()
            .find(|given| std::ptr::eq(given.flag, &raw const super::INTO))
            .expect("--into given");
        // A path is never empty: the reader refuses one.
        into.argument = Some(std::ffi::OsString::new());
        assert!(super::task_of(&misread).is_err());
        assert_eq!(format!("{:?}", super::ran(&misread)), failed);
    }

    /// What a task fetches where it is to fetch nothing.
    fn nothing(url: &str, _: u64) -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
        Err(oracles::tests::refused(url))
    }

    #[test]
    fn the_desktop_is_built_beside_the_release_s_programs_or_where_it_is_told() {
        use std::os::unix::fs::PermissionsExt as _;

        let target = desktop::tests::programs();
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
            (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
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
                (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
            ),
            Err(Error::Desktop(desktop::Error::Destination { .. }))
        ));
        assert!(elsewhere.path().join("kept").is_file());
    }

    #[test]
    fn a_path_is_said_without_its_climbs() {
        assert_eq!(
            plain(Path::new("/w/crates/atomos-manual-build/../../manual")),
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
            (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
        )
        .expect("built");
        assert!(target.path().join("manual/html/index.html").is_file());
        // The pages built followed, as a copy of them elsewhere is; and a
        // copy with a page taken away is refused, naming what it lost.
        run(
            &task(ManualTask::Verify {
                pages: Some(target.path().join("manual/html")),
            }),
            (&source, target.path()),
            &output,
            (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
        )
        .expect("followed");
        std::fs::remove_file(target.path().join("manual/html/desktop/calculator.html"))
            .expect("a page taken away");
        let broken = run(
            &task(ManualTask::Verify {
                pages: Some(target.path().join("manual/html")),
            }),
            (&source, target.path()),
            &output,
            (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
        )
        .expect_err("a page is missing");
        assert!(
            atomos_error::said(&broken).contains("desktop/calculator.html"),
            "{}",
            atomos_error::said(&broken)
        );
        run(
            &task(ManualTask::Verify { pages: None }),
            (&source, target.path()),
            &output,
            (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
        )
        .expect("checked");
    }

    /// What a page says of atomos to a search engine, a preview card and the
    /// structured data: what builds immutable Linux systems, never "Debian
    /// systems" -- Debian is its base, not what it is.
    fn told_what_it_is(page: &str) {
        let told: Vec<&str> = page
            .lines()
            .filter(|line| {
                ["<title>", "<meta ", "<script type=\"application/ld+json\">"]
                    .iter()
                    .any(|tag| line.trim_start().starts_with(tag))
            })
            .collect();
        assert!(told.len() > 10, "{told:?}");
        for line in told {
            assert!(
                !line.to_ascii_lowercase().contains("debian system"),
                "{line}"
            );
        }
    }

    #[test]
    fn the_website_is_built_with_the_manual_beneath_it_and_a_release_to_download() {
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let source = plain(Path::new(manual::SOURCE));
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        manual::rendered_for(&source, &target.path().join("manual/diagrams"));
        // A release is published: built for its address, dated, with its
        // Impressum. Every build is a draft, so that a figure the site
        // waits for does not stop this test of the task.
        let impressum = target.path().join("impressum.txt");
        std::fs::write(&impressum, "A publisher\nA street 1\n\nA line").expect("written");
        let site = |into: Option<PathBuf>, release: Option<PathBuf>| {
            let published = release.is_some();
            run(
                &Task::Site {
                    what: SiteTask::Build {
                        into,
                        manual: None,
                        release,
                        url: published.then(|| "https://example.org/".to_owned()),
                        date: published.then(|| "2026-12-21".to_owned()),
                        impressum: published.then(|| impressum.clone()),
                        draft: true,
                    },
                },
                (&source, target.path()),
                &output,
                (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
            )
        };
        // The manual is built first, where the site takes it from.
        let unbuilt = site(None, None).expect_err("no manual built");
        assert!(
            atomos_error::said(&unbuilt)
                .contains("it is no manual `cargo xtask manual build` built"),
            "{}",
            atomos_error::said(&unbuilt)
        );
        run(
            &Task::Manual {
                what: ManualTask::Build { into: None },
            },
            (&source, target.path()),
            &output,
            (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
        )
        .expect("the manual built");
        let release = site::tests::released();
        site(None, Some(release.path().to_owned())).expect("built");
        let built = target.path().join("site").join(site::PUBLIC);
        let start = std::fs::read_to_string(built.join("index.html")).expect("the start page");
        assert!(start.contains("<h1 id=\"hero-title\""), "{start}");
        assert!(
            start.contains("atomos 0.1.0-nightly.1"),
            "the release's version: {start}"
        );
        let download = std::fs::read_to_string(built.join("download/index.html")).expect("a page");
        assert!(download.contains("0.1.0-nightly.1"), "{download}");
        told_what_it_is(&start);
        told_what_it_is(&download);
        // Titled with the site's claim, the start page's heading.
        assert!(
            start.contains(
                "<title>atomos builds every machine you run as a signed, tested, immutable Linux \
                 system</title>"
            ),
            "{start}"
        );
        assert!(
            download.contains("releases/0.1.0-nightly.1/atomos-0.1.0-nightly.1.provenance.json"),
            "{download}"
        );
        assert!(built.join("manual/index.html").is_file());
        assert!(!built.join("manual").join(manual::BUILT).exists());
        assert!(built.join("releases/0.1.0-nightly.1/SHA256SUMS").is_file());
        // The pages built followed, as the manual's are: no link of the site
        // leads nowhere, and nothing is loaded from another site.
        run(
            &Task::Manual {
                what: ManualTask::Verify {
                    pages: Some(built.clone()),
                },
            },
            (&source, target.path()),
            &output,
            (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
        )
        .expect("followed");
        // Without a release, where it is told: the download page says that
        // none is published yet and how one comes to be there, names the
        // files every release holds, and offers nothing to download but the
        // key.
        let elsewhere = target.path().join("elsewhere");
        site(Some(elsewhere.clone()), None).expect("built");
        let download =
            std::fs::read_to_string(elsewhere.join("public/download/index.html")).expect("a page");
        assert!(
            download.contains("<code>atomos-&lt;version&gt;.provenance.json</code>"),
            "{download}"
        );
        assert!(
            download.contains("No release is published yet. What exists today is the release key"),
            "{download}"
        );
        assert!(!download.contains("Download the package"), "{download}");
        // A site built into the manual it is built with would empty it.
        let into = site(Some(target.path().join("manual")), None).expect_err("refused");
        assert!(
            atomos_error::said(&into).contains("it holds the manual the site is built with"),
            "{}",
            atomos_error::said(&into)
        );
    }

    #[test]
    fn the_decisions_the_sites_claims_rest_on_are_pinned_in_its_sources() {
        let workspace = site::tests::workspace();
        let target = tempfile::tempdir().expect("a directory of the test's own");
        run(
            &Task::Site {
                what: SiteTask::Update,
            },
            (&workspace.path().join("manual"), target.path()),
            &Output::new(false),
            (
                &oracles::tests::registry(false),
                &nothing,
                &crate::pdf_lab::Lab::pinned(),
            ),
        )
        .expect("pinned");
        let lock =
            std::fs::read_to_string(workspace.path().join("site/claims.lock")).expect("written");
        assert!(lock.ends_with(&format!(
            "\n0001-a {}\n",
            hex::encode(atomos_cryptography::digest::sha256(b"a decision"))
        )));
    }

    #[test]
    fn the_oracles_are_pinned_in_the_workspace_and_laid_out_where_told_or_in_the_target() {
        // The workspace above the manual's directory, as `manual/` is in
        // the repository.
        let workspace = oracles::tests::workspace("greeting\n");
        let source = workspace.path().join("manual");
        let target = oracles::tests::directory();
        let output = Output::new(false);
        let task = |what| Task::Oracle { what };
        let places = (source.as_path(), target.path());
        let installing = oracles::tests::registry(true);
        let archive = oracles::tests::archive;
        run(
            &task(OracleTask::Update),
            places,
            &output,
            (&installing, &archive, &crate::pdf_lab::Lab::pinned()),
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
                &task(OracleTask::Update),
                places,
                &output,
                (&installing, &nothing, &crate::pdf_lab::Lab::pinned())
            ),
            Err(Error::Oracles(oracles::Error::Unasked(_)))
        ));

        // By default, the workspace's list into the target directory.
        let lay = |lock, into| Task::Oracle {
            what: OracleTask::Build { lock, into },
        };
        run(
            &lay(None, None),
            places,
            &output,
            (&installing, &archive, &crate::pdf_lab::Lab::pinned()),
        )
        .expect("laid out");
        let laid: Vec<_> = std::fs::read_dir(target.path().join(oracles::LAID))
            .expect("laid out in the target directory")
            .collect();
        assert_eq!(laid.len(), 1);
        // Told where: the list named, into the directory named.
        let elsewhere = workspace.path().join("elsewhere.lock");
        moved(
            Name::path(&lock),
            Name::path(&elsewhere),
            Existing::Replaced,
        )
        .expect("moved");
        let into = workspace.path().join("laid");
        run(
            &lay(Some(elsewhere), Some(into.clone())),
            places,
            &output,
            (&installing, &archive, &crate::pdf_lab::Lab::pinned()),
        )
        .expect("laid out");
        assert_eq!(std::fs::read_dir(&into).expect("laid out there").count(), 1);
        assert!(matches!(
            run(
                &lay(None, None),
                places,
                &output,
                (&installing, &archive, &crate::pdf_lab::Lab::pinned())
            ),
            Err(Error::Oracles(oracles::Error::File { .. }))
        ));
    }

    #[test]
    fn the_wayland_code_is_updated_in_the_workspace_above_the_manual() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let source = workspace.path().join("manual");
        let root = workspace.path().join(wayland::CRATE);
        wayland::tests::protocols_crate(&root, "9.0.0");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let places = (source.as_path(), target.path());
        let task = |what| Task::Protocol { what };
        let download = wayland::tests::serving(wayland::tests::LISTING);
        for _ in 0..2 {
            // Once to the newest release, and once finding it pinned.
            run(
                &task(ProtocolTask::Update),
                places,
                &output,
                (&registry, &download, &crate::pdf_lab::Lab::pinned()),
            )
            .expect("updated");
        }
        assert!(
            std::fs::read_to_string(root.join("protocols/pins.yaml"))
                .expect("written")
                .contains("version: 9.1.0\n")
        );
        assert!(
            root.join(atomos_wayland_scanner::pins::GENERATED)
                .join("mod.rs")
                .is_file()
        );
        std::fs::remove_file(root.join("protocols/pins.yaml")).expect("removed");
        assert!(matches!(
            run(
                &task(ProtocolTask::Update),
                places,
                &output,
                (&registry, &download, &crate::pdf_lab::Lab::pinned())
            ),
            Err(Error::Wayland(_))
        ));
    }

    #[test]
    fn the_generated_files_are_written_and_checked_in_the_workspace_above_the_manual() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        crate::generated::tests::workspace(workspace.path());
        let source = workspace.path().join("manual");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let places = (source.as_path(), target.path());
        let generate = |check, driver: &[&str]| {
            run(
                &Task::Generate {
                    check,
                    names: Vec::new(),
                    driver: driver.iter().map(|name| (*name).to_owned()).collect(),
                },
                places,
                &output,
                (&registry, &nothing, &crate::pdf_lab::Lab::pinned()),
            )
        };
        // Without the driver's names, its row is of no generator.
        let alone = generate(true, &[]);
        assert!(
            matches!(
                &alone,
                Err(Error::Generated(crate::generated::Error::Registry(wrong)))
                    if wrong == &["docs/host-tools.md names `cargo xtask file regenerate host-tools`, \
                                   which is no generator"]
            ),
            "{alone:?}"
        );
        let generate = |check| generate(check, &["host-tools"]);
        let checked = generate(true);
        assert!(
            matches!(
                checked,
                Err(Error::Generated(crate::generated::Error::Differs(_)))
            ),
            "{checked:?}"
        );
        generate(false).expect("written");
        generate(false).expect("nothing left to write");
        generate(true).expect("as generated");
        assert!(workspace.path().join("docs/requirements.md").is_file());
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
        let program = target.join("debug/atomos-manual-build");
        built(&program);
        assert_eq!(target_of(&program, None).expect("found"), target);
        // Built with `--target`: within the target directory, never above it.
        let crossed = target.join("x86_64-unknown-linux-gnu/release/atomos-manual-build");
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
        let crossed = target.join("x86_64-unknown-linux-gnu/debug/atomos-manual-build");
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
        let copied = directory.path().join("usr/local/bin/atomos-manual-build");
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
        assert!(target_of(Path::new("atomos-manual-build"), None).is_err());
    }

    #[test]
    fn an_error_is_said_with_every_cause_under_it() {
        let error = manual::Error::File {
            doing: "reading",
            path: "manual/book.toml".into(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert_eq!(atomos_error::said(&error), "reading manual/book.toml: gone");
    }

    /// Verifies: REQ-PDF-49. Technique: scenario.
    /// Oracle: the program's dispatch -- `pdf-lab` is the lab's task, on
    /// the lab it is handed, its error the program's.
    #[test]
    fn the_pdf_corpus_s_tasks_run_on_the_lab_they_are_handed() {
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let lab = crate::pdf_lab::Lab {
            corpus: "not a table".to_owned(),
            ..crate::pdf_lab::Lab::pinned()
        };
        let refused = run(
            &super::Task::PdfLab {
                what: super::PdfLabTask::Fill { into: None },
            },
            (&plain(Path::new(manual::SOURCE)), target.path()),
            &Output::new(false),
            (&oracles::tests::registry(false), &nothing, &lab),
        )
        .expect_err("a corpus table that does not read");
        assert!(
            matches!(
                refused,
                super::Error::PdfLab(crate::pdf_lab::Error::Manifest(_))
            ),
            "{refused:?}"
        );
    }

    /// The task `words` ask, as this program reads them by the tree of
    /// `cargo xtask`; none for a command of the driver's own.
    fn asked(words: &[&str]) -> Option<Task> {
        let words: Vec<std::ffi::OsString> = words.iter().map(std::ffi::OsString::from).collect();
        let read = atomos_arguments::read(
            &super::PROGRAM,
            &words,
            &atomos_arguments::Environment::default(),
        );
        let Ok(atomos_arguments::Asked::Run(invocation)) = read else {
            panic!("{words:?}: {read:?}");
        };
        super::task_of(&invocation).expect("read as the tree declares it")
    }

    /// Verifies: CLI-001, CLI-025, CLI-072. Technique: partition, each
    /// command of the manual, the desktop and the website with no flag and
    /// with each of its flags, `-v` before and after the words. Oracle:
    /// specification (the lane's brief: `manual verify` the former `check`,
    /// with `--pages` the former `links`, `site update` the former `pin`, a
    /// flag not given the task's own default, the address's default the
    /// placeholder).
    #[test]
    fn every_command_of_the_manual_and_the_website_is_read_as_the_task_it_names() {
        use super::DesktopTask;
        let path = |path: &str| Some(PathBuf::from(path));
        let manual = |what| Some(Task::Manual { what });
        assert_eq!(
            asked(&["manual", "build"]),
            manual(ManualTask::Build { into: None })
        );
        assert_eq!(
            asked(&["-v", "manual", "build", "--into", "d"]),
            manual(ManualTask::Build { into: path("d") })
        );
        assert_eq!(
            asked(&["manual", "verify", "-v"]),
            manual(ManualTask::Verify { pages: None })
        );
        assert_eq!(
            asked(&["manual", "verify", "--pages=d"]),
            manual(ManualTask::Verify { pages: path("d") })
        );
        assert_eq!(
            asked(&["desktop", "build", "--into", "d"]),
            Some(Task::Desktop {
                what: DesktopTask::Build { into: path("d") }
            })
        );
        assert_eq!(
            asked(&["site", "build"]),
            Some(Task::Site {
                what: SiteTask::Build {
                    into: None,
                    manual: None,
                    release: None,
                    url: Some(site::PLACEHOLDER.to_owned()),
                    date: None,
                    impressum: None,
                    draft: false,
                }
            })
        );
        assert_eq!(
            asked(&[
                "site",
                "build",
                "--into",
                "s",
                "--manual",
                "m",
                "--release",
                "r",
                "--url",
                "https://example.org/",
                "--date",
                "2026-12-27",
                "--impressum",
                "i.txt",
                "--draft",
            ]),
            Some(Task::Site {
                what: SiteTask::Build {
                    into: path("s"),
                    manual: path("m"),
                    release: path("r"),
                    url: Some("https://example.org/".to_owned()),
                    date: Some("2026-12-27".to_owned()),
                    impressum: path("i.txt"),
                    draft: true,
                }
            })
        );
        assert_eq!(
            asked(&["site", "update"]),
            Some(Task::Site {
                what: SiteTask::Update
            })
        );
    }

    /// Verifies: CLI-001, CLI-025. Technique: partition, each command of
    /// the oracles, the protocols, the corpus and the seeds with no flag
    /// and with each of its flags. Oracle: specification (the lane's brief:
    /// `oracle update` and `build` the former `oracles pin` and `lay`,
    /// `protocol update` the former `wayland update`, `corpus regenerate`,
    /// `corpus build` and `seed build` the former `pdf-lab survey`, `fill`
    /// and `seeds`, a flag not given the task's own default).
    #[test]
    fn every_command_of_the_pinned_inputs_is_read_as_the_task_it_names() {
        use super::PdfLabTask;
        let path = |path: &str| Some(PathBuf::from(path));
        assert_eq!(
            asked(&["oracle", "update"]),
            Some(Task::Oracle {
                what: OracleTask::Update
            })
        );
        assert_eq!(
            asked(&["oracle", "build"]),
            Some(Task::Oracle {
                what: OracleTask::Build {
                    lock: None,
                    into: None
                }
            })
        );
        assert_eq!(
            asked(&["oracle", "build", "--lock", "l", "--into", "d"]),
            Some(Task::Oracle {
                what: OracleTask::Build {
                    lock: path("l"),
                    into: path("d")
                }
            })
        );
        assert_eq!(
            asked(&["protocol", "update"]),
            Some(Task::Protocol {
                what: ProtocolTask::Update
            })
        );
        let lab = |what| Some(Task::PdfLab { what });
        assert_eq!(
            asked(&["corpus", "regenerate"]),
            lab(PdfLabTask::Survey { into: None })
        );
        assert_eq!(
            asked(&["corpus", "regenerate", "-o", "t.tsv"]),
            lab(PdfLabTask::Survey {
                into: path("t.tsv")
            })
        );
        assert_eq!(
            asked(&["corpus", "build", "--into", "d"]),
            lab(PdfLabTask::Fill { into: path("d") })
        );
        assert_eq!(
            asked(&["seed", "build"]),
            lab(PdfLabTask::Seeds { store: None })
        );
        assert_eq!(
            asked(&["seed", "build", "--store", "d"]),
            lab(PdfLabTask::Seeds { store: path("d") })
        );
    }

    /// Verifies: CLI-006, STD-STRUCT-15. Technique: partition, both verbs,
    /// with no generator and none of the driver's, and with several of
    /// each. Oracle: specification (the hand-over of `cargo xtask file`:
    /// `verify` checks and writes nothing, the names in their order).
    #[test]
    fn the_driver_s_hand_over_of_the_generated_files_is_read_in_its_order() {
        assert_eq!(
            asked(&["__generate", "regenerate"]),
            Some(Task::Generate {
                check: false,
                names: Vec::new(),
                driver: Vec::new(),
            })
        );
        assert_eq!(
            asked(&[
                "__generate",
                "verify",
                "--driver",
                "host-tools",
                "--driver",
                "page",
                "wayland",
                "s3",
            ]),
            Some(Task::Generate {
                check: true,
                names: vec!["wayland".to_owned(), "s3".to_owned()],
                driver: vec!["host-tools".to_owned(), "page".to_owned()],
            })
        );
    }

    /// Verifies: CLI-001. Technique: partition, a command of the driver's
    /// own of each depth. Oracle: specification (the lane's brief: this
    /// program runs only the commands declared beside the manual's).
    #[test]
    fn a_command_of_the_driver_s_own_is_no_task_of_this_program() {
        for words in [&["validate"][..], &["stage", "list"], &["format"]] {
            assert_eq!(asked(words), None, "{words:?}");
        }
    }
}
