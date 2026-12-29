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
//! mode is held to the one thing Git's mode, `0644` or `0755`, may never do:
//! widen what its source withholds -- one private on disk, a file not
//! everybody may read, a directory not everybody may enter, declares its
//! mode.
//!
//! The boundary that stays: [`crate::project::read`],
//! [`crate::project::image`], [`crate::project::assemble_every`] and
//! [`crate::expectations::derive`] remain pure and touch no filesystem. §13
//! requires a byte-identical expectation set from the same configuration, so
//! nothing here may reach the derivation.

use std::path::{Path, PathBuf};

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

    for file in &config.files {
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
            undeclared(&display, location, "files.mode", &found)?;
        }
        let copied = if file.is_recursive() {
            check_tree(&display, location, &resolved, file)?
        } else {
            vec![resolved]
        };
        if !file.security_documents.is_empty() {
            attached(&display, (base, location), file, &copied)?;
        }
    }

    for test in config
        .tests
        .iter()
        .flat_map(crate::schema::operator_tests::Test::checks)
    {
        let named_in = named_in(&test, config_path, project_path);
        for file in &test.files {
            placed(named_in, file)?;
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
/// machine of one: as [`check`] looks at them.
#[must_use]
pub fn test_sources(
    config: &Config,
    config_path: &Path,
    project_path: Option<&Path>,
) -> Vec<TestSource> {
    config
        .tests
        .iter()
        .flat_map(crate::schema::operator_tests::Test::checks)
        .flat_map(|test| {
            let directory = directory_of(named_in(&test, config_path, project_path)).to_owned();
            test.files
                .iter()
                .map(|file| TestSource {
                    claim: format!("tests:{}", test.name.value),
                    to: file.to.value.clone(),
                    directory: directory.clone(),
                    from: file.from.value.clone(),
                })
                .collect::<Vec<_>>()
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
/// one file, and declaring its mode where Git's would widen what it
/// withholds -- relative to `named_in`, the file that names it.
fn placed(named_in: &Path, file: &crate::schema::operator_tests::TestFile) -> Result<(), Error> {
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
        undeclared(&display, location, "tests.files.mode", &found)?;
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

/// A copy without a declared mode whose source its owner keeps from
/// somebody on disk ([`withheld`]), refused so that the copy does not give
/// it to everybody without a word: a mode not written is Git's, `0644` or
/// `0755`, and that rule rests on the source keeping nothing private Git's
/// mode would open. A tree's root is judged here, everything below it in
/// [`check_tree`].
fn undeclared(display: &str, location: Location, field: &str, found: &Found) -> Result<(), Error> {
    match withheld(&found.copied) {
        Some(mode) => Err(private(
            display,
            (location, field),
            &found.place,
            &found.copied,
            mode,
        )),
        None => Ok(()),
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

/// The refusal of a source private on disk, copied without a declared mode.
fn private(
    display: &str,
    (location, field): (Location, &str),
    path: &Path,
    metadata: &std::fs::Metadata,
    mode: u32,
) -> Error {
    let (what, git) = if metadata.is_dir() {
        ("directory", "0755")
    } else {
        ("file", "0644, or 0755 where its owner may execute it")
    };
    Invalid {
        path: display.to_owned(),
        location,
        field: field.to_owned(),
        problem: "a source private on disk without a declared mode".to_owned(),
        expected: "a `mode`, octal and quoted: \"0600\", \"0640\"".to_owned(),
        found: format!("{} is a {what} at {mode:04o} on disk", path.display()),
        remedy: format!(
            "this {what} is private on disk; declare the mode you mean. A mode not written \
             is Git's, {git}, and the copy would open to everybody in the image what its \
             owner keeps from somebody here. A checkout under umask 002 or 022 never meets \
             this; one under 027 does, and is checked out again under 022 or declares its \
             modes"
        ),
    }
    .at()
}

/// Walk a directory that is about to be copied whole, for anything in it
/// that would land where the hardening lives (Q-099): something deep in the
/// tree landing there is the same switch as a copy named there, out of sight.
/// And, for a copy without a declared mode, for anything private on disk
/// ([`withheld`]), which Git's mode would open.
///
/// Symbolic links are not followed. A link inside the tree is copied as a
/// link; following one would let a tree pull in whatever it points at, which
/// is the class of surprise `..` is refused for.
///
/// What it answers is every regular file the copy takes, in path order:
/// the bytes a document of the copy's is held to ([`attached`]).
fn check_tree(
    display: &str,
    location: Location,
    root: &Path,
    file: &crate::schema::FileCopy,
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
            {
                return Err(private(
                    display,
                    (location, "files.mode"),
                    &child,
                    &metadata,
                    mode,
                ));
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
/// where it is no regular file and where it holds more, never read past one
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
    use std::io::Read as _;
    if !std::fs::metadata(path).map_err(Unread::Io)?.is_file() {
        return Err(Unread::NotAFile);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1))
                .read_to_end(&mut bytes)
        })
        .map_err(Unread::Io)?;
    if bytes.len() > most {
        return Err(Unread::Larger(most));
    }
    Ok(bytes)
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
