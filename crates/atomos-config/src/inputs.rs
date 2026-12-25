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
//! It is also where a copy without a declared mode is held to the one thing
//! Git's mode, `0644` or `0755`, may never do: widen what its source
//! withholds. A relative source whose links lead out of the configuration's
//! directory, and one private on disk -- a file not everybody may read, a
//! directory not everybody may enter -- declare their mode.
//!
//! The boundary that stays: [`crate::project::read`],
//! [`crate::project::machine`], [`crate::project::assemble_every`] and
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
    // The project's directory: its file's, or the machine's own where it is
    // a project of one.
    let project = directory_of(project_path.unwrap_or(config_path));

    for input in read_by_the_build(config, config_path, project_path) {
        let file = match input {
            Input::Copied { file, .. } => file,
            Input::Laid { named_in, file, .. } => {
                placed(named_in, file)?;
                continue;
            }
            // Looked at where the test is read: one regular file, which
            // `atomos test` alone reads (Q-146).
            Input::Sent { .. } => continue,
        };
        let resolved = source(config_path, &file.from.value);
        let location = Location {
            line: file.from.defined.line(),
            column: file.from.defined.column(),
        };

        let found = match Found::at(base, &resolved) {
            Ok(found) => found,
            Err(error) => {
                return Err(Invalid {
                    path: display,
                    location,
                    field: "files.from".to_owned(),
                    problem: "the source is not there".to_owned(),
                    expected: "a readable file on the build machine".to_owned(),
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

        if file.mode.is_none() {
            undeclared(&display, location, (&file.from, "files.mode"), &found)?;
        }
        if file.is_recursive() {
            check_tree(&display, (location, project), &resolved, file)?;
        } else if std::fs::symlink_metadata(&resolved).is_ok_and(|metadata| metadata.is_symlink()) {
            inside_the_project(&display, location, project, &resolved)?;
        }
    }

    Ok(())
}

/// A source the build reads on the build machine, as the configuration
/// names it: what [`check`] looks at, and what a version of the project
/// holds where it is inside the project (decision 0375) -- one list, so
/// that the two cannot disagree.
#[derive(Debug, Clone, Copy)]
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
        /// The test.
        test: &'a crate::schema::operator_tests::Test,
        /// The test's file.
        file: &'a crate::schema::operator_tests::TestFile,
    },
    /// The file a test's request carries as its content (`body`, roadmap
    /// M3.150), relative to the file that names the test, which `atomos
    /// test` reads when it tests the machine.
    Sent {
        /// The file that names it.
        named_in: &'a Path,
        /// The file, as the test writes it.
        body: &'a str,
    },
}

impl Input<'_> {
    /// The file that names the source, whose directory it is relative to.
    #[must_use]
    pub fn named_in(&self) -> &Path {
        match self {
            Self::Copied { named_in, .. }
            | Self::Laid { named_in, .. }
            | Self::Sent { named_in, .. } => named_in,
        }
    }

    /// The source, as the configuration writes it.
    #[must_use]
    pub fn from(&self) -> &str {
        match self {
            Self::Copied { file, .. } => &file.from.value,
            Self::Laid { file, .. } => &file.from.value,
            Self::Sent { body, .. } => body,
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
            Self::Copied { .. } | Self::Laid { .. } | Self::Sent { .. } => None,
        }
    }
}

/// Every source of `config` the build reads on the build machine, read
/// from `config_path` -- the machine's own file -- and `project_path`, its
/// project's, where it is a machine of one: every copy's, then each test's
/// files' and the file its request carries.
pub fn read_by_the_build<'a>(
    config: &'a Config,
    config_path: &'a Path,
    project_path: Option<&'a Path>,
) -> impl Iterator<Item = Input<'a>> {
    let copied = config.files.iter().map(move |file| Input::Copied {
        named_in: config_path,
        file,
    });
    let tested = config.tests.iter().flat_map(move |test| {
        let named_in = named_in(test, config_path, project_path);
        let laid = test.files.iter().map(move |file| Input::Laid {
            named_in,
            test,
            file,
        });
        let sent = test.body.iter().map(move |body| Input::Sent {
            named_in,
            body: &body.value,
        });
        laid.chain(sent)
    });
    copied.chain(tested)
}

/// A test's file's source (roadmap M3.151), as `atomos test` reads it from
/// the configuration it has just read: never from the image, whose world
/// names the test's claim and the place alone, so that nothing of a test's
/// sources ships (Q-146).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSource {
    /// The test's claim, `tests:<name>`.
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
                test,
                file,
            } => Some(TestSource {
                claim: format!("tests:{}", test.name.value),
                to: file.to.value.clone(),
                directory: directory_of(named_in).to_owned(),
                from: file.from.value.clone(),
            }),
            Input::Copied { .. } | Input::Sent { .. } => None,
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
    let found = Found::at(base, &resolved).map_err(|error| {
        Invalid {
            path: display.clone(),
            location,
            field: "tests.files.from".to_owned(),
            problem: "the source is not there".to_owned(),
            expected: "a readable file on the build machine".to_owned(),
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
    if file.mode.is_none() {
        undeclared(&display, location, (&file.from, "tests.files.mode"), &found)?;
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
    /// The configuration's directory, resolved the same way.
    project: PathBuf,
}

impl Found {
    /// Look at a source, where the build will read it.
    ///
    /// One look, failing as one: whatever about a source cannot be looked at,
    /// it is not there for the build either.
    fn at(base: &Path, resolved: &Path) -> Result<Self, std::io::Error> {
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
            project: std::fs::canonicalize(base)?,
        })
    }
}

/// The two cases in which a copy without a declared mode would widen what its
/// source withholds, refused before anything is built.
///
/// A mode not written is Git's, `0644` or `0755`, and that rule rests on two
/// things the text cannot show: that Git holds the source, and that the
/// source keeps nothing private Git's mode would open. A relative `from`
/// whose links lead out of the configuration's directory is the absolute
/// path level two refuses, written another way, so it is refused as that
/// one is -- judged where the links lead, not by its spelling. A source its
/// owner keeps from somebody on disk ([`withheld`]) is refused so that the
/// copy does not give it to everybody without a word. A tree's root is judged
/// here, everything below it in [`check_tree`]: nothing in a tree is followed,
/// so nothing in it is anywhere but below its root.
fn undeclared(
    display: &str,
    location: Location,
    (from, field): (&atomos_yaml::Spanned<String>, &str),
    found: &Found,
) -> Result<(), Error> {
    if !found.place.starts_with(&found.project) {
        return Err(Invalid {
            path: display.to_owned(),
            location,
            field: field.to_owned(),
            problem: "a source outside the project without a declared mode".to_owned(),
            expected: "a `mode`, octal and quoted: \"0600\", \"0644\"".to_owned(),
            found: format!(
                "from: {:?} leads to {}, outside {}, and no `mode`",
                from.value,
                found.place.display(),
                found.project.display()
            ),
            remedy: crate::schema::files::OUTSIDE_THE_PROJECT.to_owned(),
        }
        .at());
    }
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
/// is the class of surprise `..` is refused for. A link that leads out of
/// the project -- followed as the kernel follows it -- is refused
/// ([`inside_the_project`]).
fn check_tree(
    display: &str,
    (location, project): (Location, &Path),
    root: &Path,
    file: &crate::schema::FileCopy,
) -> Result<(), Error> {
    let dot_files = file.dot_files.as_ref().is_some_and(|answer| answer.value);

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
            // is the same switch, out of sight (Q-099).
            let landing =
                Path::new(&file.to.value).join(child.strip_prefix(root).unwrap_or(&child));
            if let Some(place) =
                crate::schema::files::where_the_hardening_lives(&landing.to_string_lossy())
            {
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
            if metadata.is_symlink() {
                inside_the_project(display, location, project, &child)?;
            }
            if metadata.is_dir() {
                pending.push(child);
            }
        }
    }
    Ok(())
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
/// the configuration's directory, an absolute path as written.
#[must_use]
pub fn source(config_path: &Path, declared: &str) -> PathBuf {
    resolve(directory_of(config_path), declared)
}

/// Resolve a declared source against the configuration's directory.
///
/// An absolute path is taken as written. Level one already rejected anything
/// containing `..`, so nothing here can climb out.
///
/// A leading `./` is dropped, because the resolved path goes into an error
/// message and `config/./motd` reads like a mistake in the tool rather than
/// in the file.
fn resolve(base: &Path, declared: &str) -> PathBuf {
    let trimmed = declared.strip_prefix("./").unwrap_or(declared);
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return path.to_path_buf();
    }
    base.join(path)
}
