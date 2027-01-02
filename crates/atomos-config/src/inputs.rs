// SPDX-License-Identifier: Apache-2.0

//! Level three of the check step: the inputs the configuration refers to.
//!
//! Levels one and two ask whether the file is well formed and whether it
//! contradicts itself. Both are questions about the text. This one is not: it
//! resolves every path the configuration names and looks at it, so that a typo
//! in a source path fails in seconds rather than after dpkg has run.
//!
//! `atomos validate` is therefore deliberately not a pure text check. It
//! answers the question **"would this build run through, here and now"**.
//!
//! There is no switch to skip it, not even a loud one. A skip that reports
//! itself is still a skip, and the whole value of this level is that it
//! answers a question about the machine rather than about the text.
//!
//! What it does not do is read the bytes. A file can be there and still not
//! be readable, or be a socket; the build finds that out by reading, with the
//! engine's own reader, and `validate` runs that reader too before it says
//! anything. One reader, so the two cannot disagree about what a source is.
//!
//! It is also where a source is held to the project (D-20261224-1424-2): a
//! relative source whose links lead out of the configuration's directory is
//! refused, whatever mode it declares. And where a copy without a declared
//! mode is judged by what Git records of its source ([`Recorded`]; the
//! coordinator's ruling of 2027-01-01 on archreview-r186 R186-8, roadmap
//! M2.42): a file the index of its checkout holds, and a directory it holds
//! a file below, are the project's as Git records them, whatever the umask
//! they were checked out under made of their modes on disk -- `0600` and
//! `0700` under a person's `077`. A source Git does not record is held to
//! the one thing Git's mode, `0644` or `0755`, may never do: widen what it
//! withholds -- one private on disk, a file not everybody may read, a
//! directory not everybody may enter, declares its mode.
//!
//! The boundary that stays: [`crate::project::read`],
//! [`crate::project::image`], [`crate::project::assemble_every`] and
//! [`crate::expectations::derive`] remain pure and touch no filesystem. §13
//! requires a byte-identical expectation set from the same configuration, so
//! nothing here may reach the derivation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_git_object::index::Index;
use atomos_git_object::object::Mode;
use atomos_syscall_process::bounded;

use crate::error::{Error, Invalid, Location};
use crate::schema::Config;

/// Check every input the configuration names against the filesystem.
///
/// `config_path` is the configuration file itself; relative sources resolve
/// against its directory, because a configuration and the files it ships
/// travel together. `project_path` is its project's file, where it is a
/// machine of one: a test the project writes names its files' sources
/// relative to that file (roadmap M3.151).
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub fn check(
    config: &Config,
    config_path: &Path,
    project_path: Option<&Path>,
) -> Result<(), Error> {
    let base = directory_of(config_path);
    let display = config_path.display().to_string();
    // The project's directory: its file's, or the machine's own where it is
    // a project of one.
    let project = directory_of(project_path.unwrap_or(config_path));
    let recorded = Recorded::default();

    for input in read_by_the_build(config, config_path, project_path) {
        let file = match input {
            Input::Copied { file, .. } => file,
            Input::Laid { named_in, file, .. } => {
                placed(named_in, &file, &recorded)?;
                continue;
            }
            // A request's file is looked at where the test is read: one
            // regular file, which `atomos test` alone reads (Q-146). A
            // document and a dashboard are read with what names them: a
            // copy's documents held to the bytes it takes ([`attached`]),
            // a service's dashboards below.
            Input::Sent { .. } | Input::Document { .. } | Input::Dashboard { .. } => continue,
        };
        let resolved = source(config_path, &file.from.value);
        let location = Location {
            line: file.from.defined.line(),
            column: file.from.defined.column(),
        };

        let found = match Found::at(&resolved) {
            Ok(found) => found,
            Err(error) => {
                return Err(Invalid {
                    path: display,
                    location,
                    field: "files.from".to_owned(),
                    problem: "the source is not there".to_owned(),
                    expected: "a readable file of the project".to_owned(),
                    found: format!("{}: {}", resolved.display(), atomos_error::said(&error)),
                    remedy: "paths are relative to the configuration file. This is checked \
                             before anything is built, so the build has not started"
                        .to_owned(),
                }
                .at());
            }
        };
        let metadata = &found.metadata;

        if metadata.is_dir() != file.is_recursive() {
            let (problem, expected, remedy) = if metadata.is_dir() {
                (
                    "the source is a directory and the copy is not recursive",
                    "a file, or `recursive: true` and a `dot_files` answer",
                    "a directory is copied only when it is asked for. Inferring it from the \
                     source would turn one file into a thousand the day a path changes, and \
                     the configuration would read the same before and after",
                )
            } else {
                (
                    "a recursive copy of something that is not a directory",
                    "a directory, or the copy written without `recursive`",
                    "one file is one file; `recursive` has nothing to walk",
                )
            };
            return Err(Invalid {
                path: display,
                location,
                field: "files.from".to_owned(),
                problem: problem.to_owned(),
                expected: expected.to_owned(),
                found: format!("{}", resolved.display()),
                remedy: remedy.to_owned(),
            }
            .at());
        }

        within_the_project(
            &display,
            (base, location),
            (&file.from, "files.from"),
            &found,
        )?;
        if file.mode.is_none() {
            undeclared(&display, (location, "files.mode"), &found, &recorded)?;
        }
        let copied = if file.is_recursive() {
            check_tree(
                &display,
                (location, project),
                (&resolved, &found.place),
                (file, &recorded),
            )?
        } else {
            if std::fs::symlink_metadata(&resolved).is_ok_and(|metadata| metadata.is_symlink()) {
                inside_the_project(&display, location, project, &resolved)?;
            }
            vec![resolved]
        };
        if !file.security_documents.is_empty() {
            attached(&display, (base, location), file, &copied)?;
        }
    }

    // Each service's people's dashboards, read and checked as hostile
    // input (decision 0278 section 7), beside the file that names them.
    let domain = config.domain.as_ref().map(|domain| domain.value.as_str());
    for observed in crate::observation::Observed::services(
        config.name.value.as_reference(),
        &display,
        &config.services,
    ) {
        crate::observation::dashboards::read(&observed, "services", base, domain)?;
    }

    Ok(())
}

/// A source the build reads on the build machine, as the configuration
/// names it: what [`check`] looks at, and what a version of the project
/// holds where it is inside the project (decision 0375) -- one list, so
/// that the two cannot disagree.
#[derive(Debug, Clone)]
pub enum Input<'a> {
    /// A copy's source (`files`), relative to the machine's own file.
    Copied {
        /// The file that names it.
        named_in: &'a Path,
        /// The copy.
        file: &'a crate::schema::FileCopy,
    },
    /// A test's file's source (roadmap M3.151), relative to the file that
    /// names the test: its project's, or the machine's own.
    Laid {
        /// The file that names it.
        named_in: &'a Path,
        /// The claim of the test, `tests:<name>`, or of the step among a
        /// test's steps it is a file of, `tests:<name>/<number>`
        /// ([`Test::checks`](crate::schema::operator_tests::Test::checks)).
        claim: String,
        /// The file.
        file: crate::schema::operator_tests::TestFile,
    },
    /// The file a test's request carries as its content (`body`, roadmap
    /// M3.150), relative to the file that names the test, which `atomos
    /// test` reads when it tests the machine.
    Sent {
        /// The file that names it.
        named_in: &'a Path,
        /// The file, as the test, or its step, writes it.
        body: String,
    },
    /// A supplier's security document of a copy or of a workload's image
    /// (`security_documents`, decision 0281), relative to the file that
    /// names it, read whole by the check, a link to it followed.
    Document {
        /// The file that names it.
        named_in: &'a Path,
        /// The document, as the file writes it.
        from: &'a str,
    },
    /// A dashboard people wrote for a service or a workload (`dashboards`,
    /// decision 0278 section 7), relative to the file that names it, read
    /// whole by the check, a link to it followed.
    Dashboard {
        /// The file that names it.
        named_in: &'a Path,
        /// The dashboard, as the file writes it.
        from: &'a str,
    },
}

impl Input<'_> {
    /// The file that names the source, whose directory it is relative to.
    #[must_use]
    pub fn named_in(&self) -> &Path {
        match self {
            Self::Copied { named_in, .. }
            | Self::Laid { named_in, .. }
            | Self::Sent { named_in, .. }
            | Self::Document { named_in, .. }
            | Self::Dashboard { named_in, .. } => named_in,
        }
    }

    /// The source, as the configuration writes it.
    #[must_use]
    pub fn from(&self) -> &str {
        match self {
            Self::Copied { file, .. } => &file.from.value,
            Self::Laid { file, .. } => &file.from.value,
            Self::Sent { body, .. } => body,
            Self::Document { from, .. } | Self::Dashboard { from, .. } => from,
        }
    }

    /// Whether the build walks it as a tree, and if so whether names
    /// beginning with a dot come along; none where it reads one thing, a
    /// link as itself.
    #[must_use]
    pub fn walked(&self) -> Option<bool> {
        match self {
            Self::Copied { file, .. } if file.is_recursive() => {
                Some(file.dot_files.as_ref().is_some_and(|answer| answer.value))
            }
            Self::Copied { .. }
            | Self::Laid { .. }
            | Self::Sent { .. }
            | Self::Document { .. }
            | Self::Dashboard { .. } => None,
        }
    }

    /// Whether a link at it is followed to the file it leads to, which is
    /// read whole: a document's and a dashboard's are; a copy's source and
    /// a test's file are taken as they are, a link as a link.
    #[must_use]
    pub fn followed(&self) -> bool {
        match self {
            Self::Document { .. } | Self::Dashboard { .. } => true,
            Self::Copied { .. } | Self::Laid { .. } | Self::Sent { .. } => false,
        }
    }
}

/// Every source of `config` the build reads on the build machine, read
/// from `config_path` -- the machine's own file -- and `project_path`, its
/// project's, where it is a machine of one: every copy's with its security
/// documents, each service's dashboards, then each test's files' and the
/// file its request carries. What the project's own file names beside
/// them is [`read_for_the_project`]'s.
pub fn read_by_the_build<'a>(
    config: &'a Config,
    config_path: &'a Path,
    project_path: Option<&'a Path>,
) -> impl Iterator<Item = Input<'a>> {
    let copied =
        config.files.iter().flat_map(move |file| {
            std::iter::once(Input::Copied {
                named_in: config_path,
                file,
            })
            .chain(file.security_documents.iter().map(move |document| {
                Input::Document {
                    named_in: config_path,
                    from: &document.value,
                }
            }))
        });
    let dashboards = config
        .services
        .iter()
        .flat_map(|service| &service.dashboards)
        .map(move |dashboard| Input::Dashboard {
            named_in: config_path,
            from: &dashboard.value,
        });
    // Each check of a test is asked of the machine: the test itself, or
    // every step of it that asks, by the one rule that makes its claim.
    let tested = config
        .tests
        .iter()
        .flat_map(crate::schema::operator_tests::Test::checks)
        .flat_map(move |check| {
            let check = check.into_owned();
            let named_in = named_in(&check, config_path, project_path);
            let claim = format!("tests:{}", check.name.value);
            let sent = check.body.map(|body| Input::Sent {
                named_in,
                body: body.value,
            });
            check
                .files
                .into_iter()
                .map(move |file| Input::Laid {
                    named_in,
                    claim: claim.clone(),
                    file,
                })
                .chain(sent)
        });
    copied.chain(dashboards).chain(tested)
}

/// Every file the project's own file `project_path` names for the check to
/// read, beside what each machine's build reads ([`read_by_the_build`]):
/// each workload's dashboards and its image's security documents, relative
/// to the project's file.
pub fn read_for_the_project<'a>(
    project: &'a crate::project::Project,
    project_path: &'a Path,
) -> impl Iterator<Item = Input<'a>> {
    project.workloads.iter().flat_map(move |workload| {
        let dashboards = workload
            .dashboards
            .iter()
            .map(move |dashboard| Input::Dashboard {
                named_in: project_path,
                from: &dashboard.value,
            });
        let documents = workload
            .security_documents
            .iter()
            .map(move |document| Input::Document {
                named_in: project_path,
                from: &document.value,
            });
        dashboards.chain(documents)
    })
}

/// A test's file's source (roadmap M3.151) -- or a step's, a check among a
/// test's steps -- as `atomos test` reads it from
/// the configuration it has just read: never from the image, whose world
/// names the test's claim and the place alone, so that nothing of a test's
/// sources ships (Q-146).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSource {
    /// The test's claim, `tests:<name>`, or its step's,
    /// `tests:<name>/<number>`.
    pub claim: String,
    /// The path on the machine it is placed at.
    pub to: String,
    /// The directory of the file that names the test, which `from` is
    /// relative to.
    pub directory: PathBuf,
    /// Its source, as that file writes it.
    pub from: String,
}

/// Every test's file's source of `config`, read from `config_path` -- the
/// machine's own file -- and `project_path`, its project's, where it is a
/// machine of one: as [`check`] looks at them, from [`read_by_the_build`].
#[must_use]
pub fn test_sources(
    config: &Config,
    config_path: &Path,
    project_path: Option<&Path>,
) -> Vec<TestSource> {
    read_by_the_build(config, config_path, project_path)
        .filter_map(|input| match input {
            Input::Laid {
                named_in,
                claim,
                file,
            } => Some(TestSource {
                claim,
                to: file.to.value,
                directory: directory_of(named_in).to_owned(),
                from: file.from.value,
            }),
            Input::Copied { .. }
            | Input::Sent { .. }
            | Input::Document { .. }
            | Input::Dashboard { .. } => None,
        })
        .collect()
}

/// The file that names `test`: its project's, `project_path`, for a test
/// the project writes, and the machine's own, `config_path`, otherwise.
fn named_in<'a>(
    test: &crate::schema::operator_tests::Test,
    config_path: &'a Path,
    project_path: Option<&'a Path>,
) -> &'a Path {
    project_path
        .filter(|_| test.in_the_project)
        .unwrap_or(config_path)
}

/// The directory of the file `path`, which the sources it names are
/// relative to: a file named without a directory is in `.`, whose parent is
/// the empty path rather than none -- and the empty path resolves to
/// nothing.
fn directory_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// A test's file's source (roadmap M3.151), as a copy's is looked at: there,
/// one file, and declaring its mode where Git does not record it and Git's
/// mode would widen what it withholds -- relative to `named_in`, the file
/// that names it, judged by what `recorded` says Git records.
fn placed(
    named_in: &Path,
    file: &crate::schema::operator_tests::TestFile,
    recorded: &Recorded,
) -> Result<(), Error> {
    let base = directory_of(named_in);
    let display = named_in.display().to_string();
    let resolved = resolve(base, &file.from.value);
    let location = Location {
        line: file.from.defined.line(),
        column: file.from.defined.column(),
    };
    let found = Found::at(&resolved).map_err(|error| {
        Invalid {
            path: display.clone(),
            location,
            field: "tests.files.from".to_owned(),
            problem: "the source is not there".to_owned(),
            expected: "a readable file of the project".to_owned(),
            found: format!("{}: {}", resolved.display(), atomos_error::said(&error)),
            remedy: "paths are relative to the file that names the test. This is checked \
                     before anything is built, so the build has not started"
                .to_owned(),
        }
        .at()
    })?;
    // The file named itself, never followed: what `atomos test` lays.
    if !found.copied.is_file() {
        return Err(Invalid {
            path: display,
            location,
            field: "tests.files.from".to_owned(),
            problem: "a test's file whose source is no regular file".to_owned(),
            expected: "a regular file: a test places one at a time, as it is".to_owned(),
            found: format!("{}", resolved.display()),
            remedy: "name the file itself -- not a directory, a link or a pipe -- and write an \
                     entry of the test's `files` for each file it needs, each with its own `to`"
                .to_owned(),
        }
        .at());
    }
    within_the_project(
        &display,
        (base, location),
        (&file.from, "tests.files.from"),
        &found,
    )?;
    if file.mode.is_none() {
        undeclared(&display, (location, "tests.files.mode"), &found, recorded)?;
    }
    Ok(())
}

/// What a source is, and where the copy really reads it.
struct Found {
    /// What the path leads to, a link followed: what says whether it is a
    /// file or a tree.
    metadata: std::fs::Metadata,
    /// What the copy takes: for a tree its root, where a link named leads;
    /// for one file the file itself, not followed, since a link named is
    /// copied as a link and its mode is nobody's.
    copied: std::fs::Metadata,
    /// Where it is, every link on the way resolved: for a tree its root, for
    /// one file the directory it is in, with its own name.
    place: PathBuf,
}

impl Found {
    /// Look at a source, where the build will read it.
    ///
    /// One look, failing as one: whatever about a source cannot be looked at,
    /// it is not there for the build either.
    fn at(resolved: &Path) -> Result<Self, std::io::Error> {
        let metadata = std::fs::metadata(resolved)?;
        let (copied, place) = if metadata.is_dir() {
            (metadata.clone(), std::fs::canonicalize(resolved)?)
        } else {
            // The directories above a named file are resolved by the
            // operating system, as for every program; the file itself is
            // not, and neither is its name.
            let above = resolved
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            (
                std::fs::symlink_metadata(resolved)?,
                std::fs::canonicalize(above)?.join(resolved.file_name().unwrap_or_default()),
            )
        };
        Ok(Self {
            metadata,
            copied,
            place,
        })
    }
}

/// A source whose links lead out of the project, refused whatever mode it
/// declares (D-20261224-1424-2, Nick, 2026-12-24 14:24): a relative path
/// that leads out is the absolute path level one refuses, written another
/// way, so it is refused as that one is -- judged by [`inside`], where the
/// links lead, not by the spelling. A tree's root is followed, as the copy
/// walks it; one file named is not, as the copy takes a link as a link;
/// nothing in a tree is followed, so nothing in it is anywhere but below
/// its root.
fn within_the_project(
    display: &str,
    (base, location): (&Path, Location),
    (from, field): (&atomos_yaml::Spanned<String>, &str),
    found: &Found,
) -> Result<(), Error> {
    let written = from.value.strip_prefix("./").unwrap_or(&from.value);
    let Err(outside) = inside(base, Path::new(written), found.metadata.is_dir()) else {
        return Ok(());
    };
    Err(Invalid {
        path: display.to_owned(),
        location,
        field: field.to_owned(),
        problem: "a source whose links lead out of the project".to_owned(),
        expected: "a file of the project, by its path from the configuration file, every link \
                   on its way relative and inside the project"
            .to_owned(),
        found: format!("from: {:?}: {}", from.value, atomos_error::said(&outside)),
        remedy: crate::schema::files::INSIDE_THE_PROJECT.to_owned(),
    }
    .at())
}

/// Why a path is not inside the directory it is named from ([`inside`]).
#[derive(Debug, thiserror::Error)]
pub enum Outside {
    /// The path itself is absolute: it names the build machine's file.
    #[error("{} is an absolute path, a file of the build machine", path.display())]
    Rooted {
        /// The path.
        path: PathBuf,
    },
    /// A link on the way names an absolute path: where it leads depends on
    /// the computer the project lies on -- inside its checkout on one,
    /// elsewhere or nowhere on the next.
    #[error(
        "the link {} names {}, an absolute path, which leads wherever the computer it is built \
         on has that path",
        link.display(),
        target.display()
    )]
    Absolute {
        /// The link, as it lies below the directory.
        link: PathBuf,
        /// What it names.
        target: PathBuf,
    },
    /// The path, or a link on the way, climbs above the directory.
    #[error("{} climbs above the directory it is named from", at.display())]
    Above {
        /// The link that climbs, as it lies below the directory, or the
        /// path where it climbs itself.
        at: PathBuf,
    },
    /// More links on the way than the kernel follows before `ELOOP`.
    #[error("{} is reached through more than {} links", at.display(), LINKS)]
    Loop {
        /// Where the last was met.
        at: PathBuf,
    },
    /// A place on the way cannot be read: whether it is a link, and where
    /// it leads, is not known.
    #[error("{} cannot be read", at.display())]
    Unread {
        /// The place, as it lies below the directory.
        at: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// The links the kernel follows on one path before it says `ELOOP`
/// (`path_resolution(7)`).
const LINKS: usize = 40;

/// Where `relative` lies below `base`, every link on its way resolved one
/// component at a time, as the kernel resolves a path under
/// `RESOLVE_BENEATH` (openat2(2)) -- the rule a variable's file is opened
/// by (`atomos_engine::variables`), so that every reader of a project's
/// file holds one rule (D-20261224-1424-2): a link naming an absolute
/// path, and a `..` or a link climbing above `base`, are refused, whether
/// or not they would end inside the project's checkout on this computer,
/// since where they end depends on the computer. The last component is
/// followed only where `follow_last` says (a tree's root, a document read
/// through its link); a component that is not there ends the walk, and the
/// read that follows says so.
///
/// # Errors
///
/// [`Outside`], saying which link or which climb.
pub fn inside(base: &Path, relative: &Path, follow_last: bool) -> Result<PathBuf, Outside> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::io::ErrorKind;
    use std::path::Component;

    /// The parts of `path` a walk takes, `.` passed over.
    fn parts(path: &Path) -> Vec<OsString> {
        path.components()
            .filter_map(|component| match component {
                Component::Normal(part) => Some(part.to_owned()),
                Component::ParentDir => Some("..".into()),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => None,
            })
            .collect()
    }

    if relative.has_root() {
        return Err(Outside::Rooted {
            path: relative.to_owned(),
        });
    }
    let mut pending: VecDeque<OsString> = parts(relative).into();
    let mut reached = PathBuf::new();
    let mut links = 0;
    // The last link followed, which a climb above is its doing.
    let mut through: Option<PathBuf> = None;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            if !reached.pop() {
                return Err(Outside::Above {
                    at: through.unwrap_or_else(|| relative.to_owned()),
                });
            }
            continue;
        }
        let here = reached.join(&part);
        if pending.is_empty() && !follow_last {
            reached = here;
            continue;
        }
        let target = match std::fs::read_link(base.join(&here)) {
            Ok(target) => target,
            // No link here, or nothing at all: the read that follows says
            // what it is.
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidInput | ErrorKind::NotFound | ErrorKind::NotADirectory
                ) =>
            {
                reached = here;
                continue;
            }
            Err(source) => return Err(Outside::Unread { at: here, source }),
        };
        links += 1;
        if links > LINKS {
            return Err(Outside::Loop { at: here });
        }
        if target.has_root() {
            return Err(Outside::Absolute { link: here, target });
        }
        for part in parts(&target).into_iter().rev() {
            pending.push_front(part);
        }
        through = Some(here);
    }
    Ok(base.join(reached))
}

/// A copy without a declared mode whose source Git does not record and its
/// owner keeps from somebody on disk ([`withheld`]), refused so that the
/// copy does not give it to everybody without a word: a mode not written is
/// Git's, `0644` or `0755`, and for a source Git does not record that rule
/// rests on the source keeping nothing private Git's mode would open. A
/// source Git records -- a file its checkout's index holds, a directory it
/// holds a file below -- is the project's as Git records it, and is never
/// refused for its mode on disk ([`Recorded`]). A tree's root is judged
/// here, everything below it in [`check_tree`].
fn undeclared(
    display: &str,
    (location, field): (Location, &str),
    found: &Found,
    recorded: &Recorded,
) -> Result<(), Error> {
    let Some(mode) = withheld(&found.copied) else {
        return Ok(());
    };
    match recorded.of(&found.place, &found.copied) {
        Tracking::File { .. } | Tracking::Directory => Ok(()),
        Tracking::Untracked(untracked) => Err(private(
            display,
            (location, field),
            (&found.place, &found.copied, mode),
            &untracked,
        )),
    }
}

/// What Git's mode grants everybody of a file: reading it (`0644` and
/// `0755` alike).
const FILE_GRANTS: u32 = 0o444;

/// What Git's mode grants everybody of a directory: listing it and entering
/// it (`0755`).
const DIRECTORY_GRANTS: u32 = 0o555;

/// A source's mode, when its owner keeps from somebody what a copy without a
/// declared mode would grant everybody: [`FILE_GRANTS`] of a file,
/// [`DIRECTORY_GRANTS`] of a directory.
///
/// The test is the widening itself, and it is the strict one: a group-only
/// `0640` is refused with `0600`, since nothing on disk tells a file meant
/// for one group from a checkout under umask 027, and of the two mistakes a
/// refusal is the one that is seen. A checkout under 002 or 022 -- `0664` and
/// `0644`, `0775` and `0755` -- is never refused, nor is a link, whose own
/// mode grants everything and means nothing.
fn withheld(metadata: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = metadata.permissions().mode() & 0o7777;
    let grants = if metadata.is_dir() {
        DIRECTORY_GRANTS
    } else {
        FILE_GRANTS
    };
    (mode & grants != grants).then_some(mode)
}

/// The refusal of a source Git does not record, private on disk, copied
/// without a declared mode: the source at `path`, what is there and its
/// mode on disk, and why Git records nothing of it.
fn private(
    display: &str,
    (location, field): (Location, &str),
    (path, metadata, mode): (&Path, &std::fs::Metadata, u32),
    untracked: &Untracked,
) -> Error {
    let (what, git, recorded, added) = if metadata.is_dir() {
        (
            "directory",
            "0755",
            "no file below it",
            "add a file below it to Git",
        )
    } else {
        (
            "file",
            "0644, or 0755 where its owner may execute it",
            "nothing of it, or no one version of it where a merge of it stopped",
            "add it to Git",
        )
    };
    let (unrecorded, mend) = match untracked {
        Untracked::Outside => ("it lies in no Git checkout".to_owned(), added),
        Untracked::Unrecorded => (format!("its checkout's index records {recorded}"), added),
        Untracked::Unread(why) => (
            format!(
                "its checkout's index was not read, so nothing of the checkout counts as \
                 recorded: {}",
                atomos_error::said(why.as_ref())
            ),
            "mend what keeps its checkout's index from being read",
        ),
    };
    Invalid {
        path: display.to_owned(),
        location,
        field: field.to_owned(),
        problem: "a source private on disk without a declared mode".to_owned(),
        expected: "a `mode`, octal and quoted: \"0600\", \"0640\"".to_owned(),
        found: format!("{} is a {what} at {mode:04o} on disk", path.display()),
        remedy: format!(
            "this {what} is private on disk; declare the mode you mean, or {mend}. A \
             source Git records is taken as Git records it, whatever its mode on disk; Git \
             records nothing of this one -- {unrecorded} -- so its mode on disk is all there \
             is to judge it by. A mode not written is Git's, {git}, and the copy would open \
             to everybody in the image what its owner keeps from somebody here"
        ),
    }
    .at()
}

/// The most bytes of a checkout's index that are read: an index of the
/// largest repositories Git serves holds a few hundred thousand paths, and
/// a hundred bytes or so each (`gitformat-index(5)`: 62 bytes and the
/// path); one larger is no index of a project, and is refused by its size
/// before it is read.
const INDEX_BYTES: usize = 256 << 20;

/// The most bytes of a `.git` file that are read: one line naming a
/// directory, a path no longer than the kernel takes.
const GIT_FILE_BYTES: usize = 8 << 10;

/// What Git records of the project's sources (the coordinator's ruling of
/// 2027-01-01 on archreview-r186 R186-8; roadmap M2.42): a person's
/// checkout is judged by the executable bit Git records of a file, never by
/// what the umask it was checked out under made of its modes on disk.
///
/// A source is looked up in the checkout it lies in: the nearest directory at
/// or above it -- above a file, at or above a directory -- that holds `.git`, a
/// Git directory or a file that names one, as the top of a worktree of another
/// checkout's and of a submodule holds ([`atomos_git_object::index::gitdir`]),
/// the top and each of its Git's files the user's the process acts as
/// ([`Recorded::held_to`]). That checkout's index is read once, at most 256 MiB
/// of it ([`Index::read`]), and the source looked up in it by its path below
/// the checkout's top: a file by the mode the index records of it, a directory
/// by whether it records a file below it. An index that is not there records
/// nothing; one that cannot be read, or is refused -- another's, cut short,
/// changed, a split or a sparse index, one of SHA-256 names -- records nothing
/// either, and every source of its checkout is judged as one Git does not
/// record, by its mode on disk: the refusal of one private there says why
/// ([`Untracked::Unread`]). No `git` is run, and what the index records of a
/// file's object is not read: the content is the checkout's, changed since it
/// was added or not.
///
/// One for one reading of the project: the input check makes one for its
/// run, and the build's sources one for the build
/// (`atomos_modulekit::sources`), each shared by all who read through it.
/// Its places are canonical paths -- absolute, every link resolved -- as
/// the index names a path of the checkout.
#[derive(Debug)]
pub struct Recorded {
    /// The user a checkout's Git is held to: the one the process acts as.
    user: u32,
    /// What was looked up so far.
    looked: Mutex<Looked>,
}

impl Default for Recorded {
    /// What Git records, as the user the process acts as reads it
    /// (`geteuid(2)`).
    fn default() -> Self {
        Self::held_to(atomos_syscall::process::geteuid().as_raw())
    }
}

/// What [`Recorded`] has looked up so far.
#[derive(Debug, Default)]
struct Looked {
    /// Each directory looked at, and the top of the checkout it lies in,
    /// where it lies in one.
    tops: BTreeMap<PathBuf, Option<PathBuf>>,
    /// Each checkout's top, and its index as it was read.
    indexes: BTreeMap<PathBuf, Result<Arc<Index>, Arc<IndexUnread>>>,
}

/// What Git records of one place.
#[derive(Debug, Clone)]
pub enum Tracking {
    /// A file the index of its checkout holds as a file, not executable
    /// (`100644`) or executable (`100755`).
    File {
        /// Whether the index records it executable.
        executable: bool,
    },
    /// A directory the index of its checkout holds a file below.
    Directory,
    /// Nothing Git records, and why.
    Untracked(Untracked),
}

/// Why Git records nothing of a place.
#[derive(Debug, Clone)]
pub enum Untracked {
    /// It lies in no checkout: no directory above it holds `.git`.
    Outside,
    /// Its checkout's index holds nothing of it: not the path, one version
    /// of it -- a merge of it stopped --, or not as what it is on disk (a
    /// link or a submodule where a file is); for a directory, no file below
    /// it.
    Unrecorded,
    /// Its checkout's index was not read, and records nothing.
    Unread(Arc<IndexUnread>),
}

/// Why a checkout's index was not read, and records nothing.
#[derive(Debug, thiserror::Error)]
pub enum IndexUnread {
    /// A file of the checkout's Git -- its `.git` file, its Git directory
    /// or its index -- cannot be read.
    #[error("{} cannot be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: Unread,
    },
    /// A place of the checkout's Git -- its top, its `.git`, its Git
    /// directory or its index -- belongs to another than the user who reads
    /// it.
    #[error(
        "{} belongs to user {owner}, not to user {user}, who reads it: as Git takes no \
         repository of another's, it is not taken",
        path.display()
    )]
    Another {
        /// The place.
        path: PathBuf,
        /// Its owner's user id.
        owner: u32,
        /// The user id the reading process acts as.
        user: u32,
    },
    /// Its `.git` file or its index is none Git's reader takes.
    #[error("{} is refused", path.display())]
    Refused {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_git_object::Error,
    },
}

impl Recorded {
    /// What Git records, as the user `user` reads it: a checkout's top, its
    /// `.git`, its Git directory and its index taken only where each is
    /// that user's.
    #[must_use]
    pub fn held_to(user: u32) -> Self {
        Self {
            user,
            looked: Mutex::default(),
        }
    }

    /// What Git records of the place `place`, a canonical path, which is
    /// what `metadata` says it is: a directory by what the index holds
    /// below it, anything else as a file.
    #[must_use]
    pub fn of(&self, place: &Path, metadata: &std::fs::Metadata) -> Tracking {
        if metadata.is_dir() {
            self.directory(place)
        } else {
            self.file(place)
        }
    }

    /// What Git records of the file at `place`, a canonical path.
    #[must_use]
    pub fn file(&self, place: &Path) -> Tracking {
        // The root alone has no directory above it, and is none Git records.
        let directory = place.parent().unwrap_or(place);
        self.looked_up(directory, place, |index, path| match index.recorded(path) {
            Some(Mode::File) => Tracking::File { executable: false },
            Some(Mode::Executable) => Tracking::File { executable: true },
            Some(Mode::Link | Mode::Submodule | Mode::Tree) | None => {
                Tracking::Untracked(Untracked::Unrecorded)
            }
        })
    }

    /// What Git records of the directory at `place`, a canonical path.
    #[must_use]
    pub fn directory(&self, place: &Path) -> Tracking {
        self.looked_up(place, place, |index, path| {
            if index.holds_below(path) {
                Tracking::Directory
            } else {
                Tracking::Untracked(Untracked::Unrecorded)
            }
        })
    }

    /// `place` looked up in the index of the checkout the directory `from`
    /// lies in, as `judged` judges its path below the checkout's top.
    fn looked_up(
        &self,
        from: &Path,
        place: &Path,
        judged: impl FnOnce(&Index, &[u8]) -> Tracking,
    ) -> Tracking {
        use std::os::unix::ffi::OsStrExt as _;

        let index = {
            let mut looked = self.looked.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(top) = looked.top(from) else {
                return Tracking::Untracked(Untracked::Outside);
            };
            let index = looked
                .indexes
                .entry(top.clone())
                .or_insert_with(|| index_of(&top, self.user).map(Arc::new).map_err(Arc::new))
                .clone();
            index.map(|index| (top, index))
        };
        match index {
            Ok((top, index)) => judged(
                &index,
                place
                    .strip_prefix(&top)
                    .unwrap_or(place)
                    .as_os_str()
                    .as_bytes(),
            ),
            Err(unread) => Tracking::Untracked(Untracked::Unread(unread)),
        }
    }
}

impl Looked {
    /// The top of the checkout the directory `directory`, a canonical path,
    /// lies in: the nearest directory at or above it that holds `.git`.
    fn top(&mut self, directory: &Path) -> Option<PathBuf> {
        let mut passed = Vec::new();
        let mut top = None;
        for above in directory.ancestors().filter(|above| above.is_absolute()) {
            if let Some(known) = self.tops.get(above) {
                top.clone_from(known);
                break;
            }
            passed.push(above.to_owned());
            if std::fs::symlink_metadata(above.join(".git")).is_ok() {
                top = Some(above.to_owned());
                break;
            }
        }
        for above in passed {
            self.tops.insert(above, top.clone());
        }
        top
    }
}

/// The index of the checkout whose top is `top`, read: from the Git
/// directory its `.git` is or names, empty where that directory holds none.
///
/// Each of them -- the checkout's top, its `.git`, the Git directory and the
/// index -- is taken only where it belongs to `user`, the user the process
/// acts as, as Git itself takes a repository only of its user's
/// (`safe.directory`, after CVE-2022-24765): a `.git` another put in a
/// directory above the project, one everybody may write to, would
/// otherwise say what of a person's private files their copy opens to
/// everybody in the image.
fn index_of(top: &Path, user: u32) -> Result<Index, IndexUnread> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    // A place of the checkout's Git, as the kernel says it is: there, and
    // the user's.
    let held = |path: &Path, metadata: std::io::Result<std::fs::Metadata>| {
        let metadata = metadata.map_err(Unread::Io).map_err(unread_at(path))?;
        if metadata.uid() == user {
            Ok(metadata)
        } else {
            Err(IndexUnread::Another {
                path: path.to_owned(),
                owner: metadata.uid(),
                user,
            })
        }
    };
    held(top, std::fs::metadata(top))?;
    let dot_git = top.join(".git");
    held(&dot_git, std::fs::symlink_metadata(&dot_git))?;
    let directory = if std::fs::metadata(&dot_git).is_ok_and(|metadata| metadata.is_dir()) {
        dot_git
    } else {
        let file = read_at_most(&dot_git, GIT_FILE_BYTES).map_err(unread_at(&dot_git))?;
        let named =
            atomos_git_object::index::gitdir(&file).map_err(|source| IndexUnread::Refused {
                path: dot_git.clone(),
                source,
            })?;
        top.join(std::ffi::OsStr::from_bytes(named))
    };
    held(&directory, std::fs::metadata(&directory))?;
    let path = directory.join("index");
    match std::fs::metadata(&path) {
        // A repository nothing was added to yet has no index.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Index::default()),
        metadata => held(&path, metadata)?,
    };
    let bytes = read_at_most(&path, INDEX_BYTES).map_err(unread_at(&path))?;
    Index::read(&bytes).map_err(|source| IndexUnread::Refused { path, source })
}

/// What turns a file of the checkout's Git at `path` that was not read into
/// the reason its index records nothing.
fn unread_at(path: &Path) -> impl FnOnce(Unread) -> IndexUnread + '_ {
    move |source| IndexUnread::Unread {
        path: path.to_owned(),
        source,
    }
}

/// Walk a directory that is about to be copied whole, `root` -- at the
/// canonical path `place` --, for anything in it that would land where the
/// hardening lives (Q-099): something deep in the tree landing there is the
/// same switch as a copy named there, out of sight. And, for a copy without
/// a declared mode, for anything Git does not record that is private on
/// disk ([`withheld`]), which Git's mode would open -- judged by what
/// `recorded` says Git records, as [`undeclared`] judges the root.
///
/// Symbolic links are not followed. A link inside the tree is copied as a
/// link; following one would let a tree pull in whatever it points at, which
/// is the class of surprise `..` is refused for. A link that leads out of
/// the project -- followed as the kernel follows it -- is refused
/// ([`inside_the_project`]).
///
/// What it answers is every regular file the copy takes, in path order:
/// the bytes a document of the copy's is held to ([`attached`]).
fn check_tree(
    display: &str,
    (location, project): (Location, &Path),
    (root, place): (&Path, &Path),
    (file, recorded): (&crate::schema::FileCopy, &Recorded),
) -> Result<Vec<PathBuf>, Error> {
    let dot_files = file.dot_files.as_ref().is_some_and(|answer| answer.value);

    let mut copied = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory)
            .map_err(|error| unreadable(display, location, &directory, &error))?;

        // Sorted, so that which file a message names does not depend on the
        // order a filesystem happened to hand them over (§13). The metadata
        // comes from the entry rather than from a second look, which is both
        // cheaper and the only form that does not follow a symbolic link.
        let mut children: Vec<(PathBuf, std::fs::Metadata)> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| unreadable(display, location, &directory, &error))?;
            let path = entry.path();
            let metadata = entry
                .metadata()
                .map_err(|error| unreadable(display, location, &path, &error))?;
            children.push((path, metadata));
        }
        children.sort_by(|(a, _), (b, _)| a.cmp(b));

        for (child, metadata) in children {
            let name = child
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if !dot_files && name.starts_with('.') {
                continue;
            }
            // Where it lands: the copy's own place was refused before this,
            // and something deep in the tree landing where the hardening lives
            // is the same switch, out of sight (Q-099) -- a file or a link
            // above systemd's directories too, where a directory is none.
            let landing =
                Path::new(&file.to.value).join(child.strip_prefix(root).unwrap_or(&child));
            let landing_as = if metadata.is_dir() {
                crate::schema::files::where_the_hardening_lives
            } else {
                crate::schema::files::where_no_file_lands
            };
            if let Some(place) = landing_as(&landing.to_string_lossy()) {
                return Err(crate::schema::files::out_of_the_hardening(
                    display,
                    location,
                    "files.from",
                    format!("{} would land at {}", child.display(), landing.display()),
                    place,
                ));
            }
            if crate::schema::files::a_key_file_in_a_home(&landing.to_string_lossy()) {
                return Err(crate::schema::files::grants_nothing(
                    display,
                    location,
                    "files.from",
                    format!("{} would land at {}", child.display(), landing.display()),
                ));
            }
            if file.mode.is_none()
                && let Some(mode) = withheld(&metadata)
                && let Tracking::Untracked(untracked) = recorded.of(
                    &place.join(child.strip_prefix(root).unwrap_or(&child)),
                    &metadata,
                )
            {
                return Err(private(
                    display,
                    (location, "files.mode"),
                    (&child, &metadata, mode),
                    &untracked,
                ));
            }
            if metadata.is_symlink() {
                inside_the_project(display, location, project, &child)?;
            }
            if metadata.is_dir() {
                pending.push(child);
            } else if metadata.is_file() {
                copied.push(child);
            }
        }
    }
    copied.sort();
    Ok(copied)
}

/// A copy's security documents (decision 0281, R3; roadmap M4.105), each
/// resolved as its `from` is against `base`, read by its content and held to
/// the bytes the copy takes, `copied` -- the one file, or each regular file
/// of the tree: refused where it is no document of a format read, names no
/// subject, or names the SHA-256 of other bytes and not of these.
/// `location` is the copy's own, where a file of it cannot be read.
fn attached(
    display: &str,
    (base, location): (&Path, Location),
    file: &crate::schema::FileCopy,
    copied: &[PathBuf],
) -> Result<(), Error> {
    use atomos_security_documents::evidence::Digest;

    let mut subject = std::collections::BTreeSet::new();
    for path in copied {
        let unread = |error: std::io::Error| unreadable(display, location, path, &error);
        // A link is copied as a link: it holds no bytes of its own that a
        // document could name, and the image never holds its target's.
        if std::fs::symlink_metadata(path)
            .map_err(unread)?
            .is_symlink()
        {
            continue;
        }
        let digest = std::fs::File::open(path)
            .and_then(Digest::read)
            .map_err(unread)?;
        subject.insert(digest);
    }
    held_to(
        (display, base),
        (Subject::Copy, &file.security_documents),
        &subject,
    )
}

/// A workload's security documents (decision 0281, R3; roadmap M4.105),
/// each resolved against `base`, the directory of the project's file
/// `display`, as its `dashboards` are, read by its content and held to the
/// digest its `image` is pinned by: refused where it is no document of a
/// format read, names no subject, or names the SHA-256 of another image.
///
/// # Errors
///
/// [`Error::Invalid`] at the document's line: one that cannot be read, is
/// of no format read, names another SHA-256 than the image's digest, or
/// whose statements name neither the image nor a component a bill of its
/// declares.
pub fn workload_documents(
    display: &str,
    base: &Path,
    workload: &crate::schema::workloads::Workload,
) -> Result<(), Error> {
    let pinned = match atomos_oci::reference::Reference::read(&workload.image.value) {
        Ok(atomos_oci::reference::Reference {
            version: atomos_oci::reference::Version::Digest(digest),
            ..
        }) => digest
            .strip_prefix("sha256:")
            .and_then(|hex| hex.parse().ok()),
        // Refused before, as the schema reads it (`workloads.image`): an
        // image is pinned by a SHA-256 alone.
        Ok(_) | Err(_) => None,
    };
    held_to(
        (display, base),
        (Subject::Image, &workload.security_documents),
        &pinned.into_iter().collect(),
    )
}

/// What a subject's security documents speak of: what a copy brings in, or
/// the image a workload runs -- each held by the one check ([`held_to`]),
/// and named as itself where it refuses one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subject {
    /// A copy of `files`.
    Copy,
    /// A workload's image, by its digest.
    Image,
}

impl Subject {
    /// The field its documents are written in.
    fn field(self) -> &'static str {
        match self {
            Self::Copy => "files.security_documents",
            Self::Image => "workloads.security_documents",
        }
    }

    /// It, as a refusal names it: "the copy", "the image".
    fn it(self) -> &'static str {
        match self {
            Self::Copy => "the copy",
            Self::Image => "the image",
        }
    }

    /// Where a document's path is resolved from.
    fn resolved(self) -> &'static str {
        match self {
            Self::Copy => "paths are relative to the configuration file, as a copy's `from` is",
            Self::Image => {
                "paths are relative to the project's file, as a workload's `dashboards` are"
            }
        }
    }

    /// The document of the right bytes, as a refusal of another's expects
    /// it, of the subject's digests `subject`.
    fn expected(
        self,
        subject: &std::collections::BTreeSet<atomos_security_documents::evidence::Digest>,
    ) -> String {
        let one = subject
            .first()
            .map_or_else(String::new, ToString::to_string);
        match (self, subject.len()) {
            (Self::Copy, 0) => "a document naming no SHA-256: the copy holds no file whose bytes \
                                one could name -- it is a link, or a tree of no file"
                .to_owned(),
            (Self::Copy, 1) => {
                format!("a document naming the SHA-256 of the bytes copied, sha256:{one}, or none")
            }
            (Self::Copy, files) => {
                format!("a document naming the SHA-256 of one of the {files} files copied, or none")
            }
            (Self::Image, _) => {
                format!("a document naming the image's digest, sha256:{one}, or none")
            }
        }
    }
}

/// The security documents `documents` of `subject`, written in the file
/// `display` and resolved against `base`, each read by its content and held
/// to the subject's digests `digests`, and each of statements held to speak
/// for it ([`each_speaks_for_the_subject`]).
fn held_to(
    (display, base): (&str, &Path),
    (subject, documents): (Subject, &[atomos_yaml::Spanned<String>]),
    digests: &std::collections::BTreeSet<atomos_security_documents::evidence::Digest>,
) -> Result<(), Error> {
    use atomos_security_documents::attachment;
    use atomos_security_documents::evidence::Integrity;

    let mut named = Vec::new();
    let mut read_documents = Vec::new();
    for document in documents {
        let refused = |problem: &str, expected: String, found: String, remedy: &str| {
            refusal(
                (display, subject),
                document,
                problem,
                (expected, found),
                remedy,
            )
        };
        let resolved = security_document(base, &document.value);
        // Where its links lead, as a copy's source is judged
        // (D-20261224-1424-2): a document is read through every link, so
        // its whole path is held to the directory it is named from. One
        // that is not there is said by the read below.
        let written = document.value.strip_prefix("./").unwrap_or(&document.value);
        if let Err(outside) = inside(base, Path::new(written), true) {
            return Err(refused(
                "a document whose links lead out of the project",
                "a file of the project, by its path from the file that names it, every link on \
                 its way relative and inside the project"
                    .to_owned(),
                format!("{}: {}", resolved.display(), atomos_error::said(&outside)),
                crate::schema::files::INSIDE_THE_PROJECT,
            ));
        }
        let bytes = read_at_most(&resolved, attachment::BYTES).map_err(|unread| {
            refused(
                "the document cannot be read",
                "a readable file of a supplier's document in the project".to_owned(),
                format!("{}: {}", resolved.display(), atomos_error::said(&unread)),
                subject.resolved(),
            )
        })?;
        let read = attachment::read(&bytes).map_err(|error| {
            refused(
                &format!(
                    "a document atomos does not read beside what {} brings in",
                    match subject {
                        Subject::Copy => "a copy",
                        Subject::Image => "a workload's image",
                    }
                ),
                format!("{}, naming what it describes", attachment::FORMATS),
                format!("{}: {}", resolved.display(), atomos_error::said(&error)),
                &format!(
                    "a supplier's bill of materials, its statements on vulnerabilities, or a \
                     scanner's SARIF log of its results are attached as they were written: \
                     whatever else the file is, it says nothing the advisory step can hold to \
                     {}",
                    subject.it()
                ),
            )
        })?;
        if let Integrity::Refused { named, .. } = read.integrity(digests) {
            return Err(refused(
                &format!("a document about other bytes than {}'s", subject.it()),
                subject.expected(digests),
                format!("{} names sha256:{named}", resolved.display()),
                match subject {
                    Subject::Copy => {
                        "what it says is said of other bytes -- the release before, \
                         typically: attach the supplier's document of the release the copy \
                         takes"
                    }
                    Subject::Image => {
                        "what it says is said of another image -- the version before, \
                         typically: attach the supplier's document of the version the \
                         workload is pinned to"
                    }
                },
            ));
        }
        named.push((document, resolved));
        read_documents.push(read);
    }
    each_speaks_for_the_subject((display, subject), digests, (&named, &read_documents))
}

/// Each of a subject's documents of statements, `documents` -- each as
/// `named` names it at its line and where it is -- held to the subject
/// whose bytes are `digests`: a statement speaks for the subject, or for a
/// component one of its bills declares, and a document none of whose
/// statements speaks for either names no subject of its (decision 0281,
/// R4).
fn each_speaks_for_the_subject(
    (display, subject): (&str, Subject),
    digests: &std::collections::BTreeSet<atomos_security_documents::evidence::Digest>,
    (named, documents): (
        &[(&atomos_yaml::Spanned<String>, PathBuf)],
        &[atomos_security_documents::attachment::Document],
    ),
) -> Result<(), Error> {
    use atomos_security_documents::attachment;

    let scoped = attachment::Subject { digests, documents };
    let (stated, unscoped) = scoped.stated();
    for ((document, resolved), one) in named.iter().zip(documents) {
        // A document is the one stated of by its bytes' digest; one that
        // names a part of the subject no bill declares speaks of it too.
        let sha256 = one.origin().sha256;
        let speaks = stated
            .iter()
            .any(|said| said.document.origin().sha256 == sha256)
            || unscoped
                .iter()
                .any(|said| said.within_subject && said.document.origin().sha256 == sha256);
        if one.referenced() == attachment::Referenced::ExploitabilityStatement && !speaks {
            return Err(refusal(
                (display, subject),
                document,
                &format!("statements that name no subject of {}'s", subject.it()),
                (
                    match subject {
                        Subject::Copy => {
                            "statements whose products are the bytes copied, by their \
                             SHA-256, or components a bill of the copy's declares"
                        }
                        Subject::Image => {
                            "statements whose products are the image, by its digest, or \
                             components a bill of the image's declares"
                        }
                    }
                    .to_owned(),
                    format!(
                        "{}: none of its statements names {} or a component of it",
                        resolved.display(),
                        subject.it()
                    ),
                ),
                "a statement speaks for what it names and nothing else (decision 0281, R4): \
                 attach the bill that declares the components it names, or the supplier's \
                 statements on this release",
            ));
        }
    }
    Ok(())
}

/// The refusal of the security document `document` of `subject`, at its
/// line in the file `display`: its `problem`, what was `(expected, found)`,
/// and the `remedy`.
fn refusal(
    (display, subject): (&str, Subject),
    document: &atomos_yaml::Spanned<String>,
    problem: &str,
    (expected, found): (String, String),
    remedy: &str,
) -> Error {
    Invalid {
        path: display.to_owned(),
        location: Location {
            line: document.defined.line(),
            column: document.defined.column(),
        },
        field: subject.field().to_owned(),
        problem: problem.to_owned(),
        expected,
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// Where the security document a copy or a workload names `named` is:
/// resolved against `base`, the directory of the file that names it, as a
/// copy's `from` is -- the one way the check, the build's record and the
/// advisory step find it, each reading it by [`read_at_most`] (roadmap
/// M4.105).
#[must_use]
pub fn security_document(base: &Path, named: &str) -> PathBuf {
    resolve(base, named)
}

/// Why [`read_at_most`] read no file.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// It cannot be opened or read.
    #[error("it cannot be read")]
    Io(#[source] std::io::Error),
    /// It is no regular file: a directory, a device, a pipe, which may
    /// never end.
    #[error("no regular file")]
    NotAFile,
    /// It holds more bytes than are read of it.
    #[error("more than the {0} bytes it is read to")]
    Larger(usize),
}

/// The bytes of the regular file at `path`, `most` of them at most: refused
/// where it is no regular file and where it holds more, read through the
/// one bounded read (`atomos_syscall_process::bounded`), never past one
/// byte beyond `most`. A document named through a link is the file the link
/// leads to. What a document of a supplier's or a build's record is read
/// by, wherever it is read: the check, the build and the advisory step
/// alike, so that what one takes no other refuses.
///
/// # Errors
///
/// [`Unread`]: it cannot be opened or read, is no regular file, or holds
/// more than `most` bytes.
pub fn read_at_most(path: &Path, most: usize) -> Result<Vec<u8>, Unread> {
    if !std::fs::metadata(path).map_err(Unread::Io)?.is_file() {
        return Err(Unread::NotAFile);
    }
    match bounded::read_file(path, u64::try_from(most).unwrap_or(u64::MAX)) {
        Err(bounded::Error::Longer { .. }) => Err(Unread::Larger(most)),
        read => read.map_err(|error| Unread::Io(error.into())),
    }
}

/// The link `link`, which the build copies as a link, refused where it lies
/// in the project's directory `project` and leads out of it -- followed as
/// the kernel follows it, through every link on the way
/// ([`crate::links`]): a version of the project holds a link inside it
/// alone, so that the link means the same wherever the project is checked
/// out, and a project that builds always has a version (decision 0375). A
/// link that lies outside the project is no version's, and no business of
/// this rule.
fn inside_the_project(
    display: &str,
    location: Location,
    project: &Path,
    link: &Path,
) -> Result<(), Error> {
    match led_out(project, link) {
        Ok(None) => Ok(()),
        Ok(Some(target)) => Err(Invalid {
            path: display.to_owned(),
            location,
            field: "files.from".to_owned(),
            problem: "a link that leads out of the project".to_owned(),
            expected: "a link to a place inside the project's directory".to_owned(),
            found: format!(
                "{} is a link to {target:?}, which leads out of the project",
                link.display()
            ),
            remedy: "the build copies a link as a link, and a version of the project holds a \
                     link inside it alone, so that it means the same wherever the project is \
                     checked out. Copy what it leads to into the project and link to it there, \
                     or name what it leads to as a source of its own"
                .to_owned(),
        }
        .at()),
        Err(error) => Err(unreadable(display, location, link, &error)),
    }
}

/// The target of the link `link`, where it lies in the project's directory
/// `project` and leads out of it; none otherwise.
fn led_out(project: &Path, link: &Path) -> Result<Option<String>, std::io::Error> {
    let root = std::path::absolute(project).unwrap_or_default();
    let link_at = std::path::absolute(link).unwrap_or_default();
    let Ok(relative) = link_at.strip_prefix(&root) else {
        return Ok(None);
    };
    let relative = relative.to_string_lossy();
    let directory = relative
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    // Where the link lies, through the links on the way to it.
    if crate::links::leads("", directory, crate::links::on_disk(&root))?
        == crate::links::Leads::Outside
    {
        return Ok(None);
    }
    let target = std::fs::read_link(link)?.to_string_lossy().into_owned();
    if target.starts_with('/') {
        return Ok(Some(target));
    }
    let from_the_project = if directory.is_empty() {
        target.clone()
    } else {
        format!("{directory}/{target}")
    };
    let leads = crate::links::leads("", &from_the_project, crate::links::on_disk(&root))?;
    Ok((leads == crate::links::Leads::Outside).then_some(target))
}

/// Something in the tree the build cannot look at.
///
/// One shape for every such failure, because they are one problem: the build
/// copies what it can see, and anything it cannot see becomes a missing file
/// or an empty directory in the image rather than an error the operator could
/// have acted on.
fn unreadable(display: &str, location: Location, path: &Path, error: &std::io::Error) -> Error {
    Invalid {
        path: display.to_owned(),
        location,
        field: "files.from".to_owned(),
        problem: "something inside the tree cannot be read".to_owned(),
        expected: "every directory and entry under the source readable".to_owned(),
        found: format!("{}: {}", path.display(), atomos_error::said(&error)),
        remedy: "the build copies what it can see. What it cannot see would become a missing \
                 file or an empty directory in the image, which is a worse answer than this one"
            .to_owned(),
    }
    .at()
}

/// Where the configuration at `config_path` takes the source its `files:`
/// entry declares, `declared`, from: as the build reads it -- relative to
/// the configuration's directory, the one place a source is (level one
/// refuses an absolute one and a `..`).
#[must_use]
pub fn source(config_path: &Path, declared: &str) -> PathBuf {
    resolve(directory_of(config_path), declared)
}

/// Resolve a declared source against the configuration's directory: level
/// one refused an absolute path and anything containing `..`, so nothing
/// here leaves it by its spelling -- on that check alone, since joining an
/// absolute path gives that path; where links lead is judged by
/// [`check`] and, for a security document, by [`held_to`].
///
/// A leading `./` is dropped, because the resolved path goes into an error
/// message and `config/./motd` reads like a mistake in the tool rather than
/// in the file.
fn resolve(base: &Path, declared: &str) -> PathBuf {
    base.join(declared.strip_prefix("./").unwrap_or(declared))
}
