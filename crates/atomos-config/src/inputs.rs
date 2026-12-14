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
//! The boundary that stays: [`crate::project::read`],
//! [`crate::project::machine`], [`crate::project::assemble_every`] and
//! [`crate::expectations::derive`] remain pure and touch no filesystem. §13
//! requires a byte-identical expectation set from the same configuration, so
//! nothing here may reach the derivation.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::error::{Error, Invalid, Location};
use crate::schema::Config;

/// Check every input the configuration names against the filesystem.
///
/// `config_path` is the configuration file itself; relative sources resolve
/// against its directory, because a configuration and the files it ships
/// travel together.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub fn check(config: &Config, config_path: &Path) -> Result<(), Error> {
    let base = config_path.parent().unwrap_or(Path::new("."));
    let display = config_path.display().to_string();

    for file in &config.files {
        let resolved = resolve(base, &file.from.value);
        let location = Location {
            line: file.from.defined.line(),
            column: file.from.defined.column(),
        };

        let metadata = match std::fs::metadata(&resolved) {
            Ok(metadata) => metadata,
            Err(error) => {
                return Err(Invalid {
                    path: display,
                    location,
                    field: "files.from".to_owned(),
                    problem: "the source is not there".to_owned(),
                    expected: "a readable file on the build machine".to_owned(),
                    found: format!("{}: {}", resolved.display(), atomos_journal::said(&error)),
                    remedy: "paths are relative to the configuration file. This is checked \
                             before anything is built, so the build has not started"
                        .to_owned(),
                }
                .at());
            }
        };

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

        if file.is_recursive() {
            check_tree(&display, location, &resolved, file)?;
            continue;
        }

        // The one case where an inherited default is genuinely dangerous. An
        // explicit setuid mode is visible in the configuration and reviewable;
        // an inherited one reaches the image without appearing anywhere.
        if file.mode.is_none() && metadata.mode() & 0o6000 != 0 {
            let bits = metadata.mode() & 0o7777;
            return Err(Invalid {
                path: display,
                location,
                field: "files.from".to_owned(),
                problem: "the source carries setuid or setgid and no mode is declared".to_owned(),
                expected: "an explicit `mode`, or a source without those bits".to_owned(),
                found: format!("{} is mode {bits:04o}", resolved.display()),
                remedy: "a privilege bit must not reach the image by inheritance. Write the \
                         mode you mean -- including the bit, if you mean it"
                    .to_owned(),
            }
            .at());
        }
    }

    Ok(())
}

/// Walk a directory that is about to be copied whole.
///
/// The same question as for a single file, asked of everything the copy will
/// bring: a privilege bit that reaches the image by inheritance is worse
/// buried in a tree than it is on its own, because nobody reading the
/// configuration can see how many files it covers.
///
/// Symbolic links are not followed. A link inside the tree is copied as a
/// link; following one would let a tree pull in whatever it points at, which
/// is the class of surprise `..` is refused for.
fn check_tree(
    display: &str,
    location: Location,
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
            if metadata.is_dir() {
                pending.push(child);
                continue;
            }
            if file.mode.is_none() && metadata.mode() & 0o6000 != 0 {
                let bits = metadata.mode() & 0o7777;
                return Err(Invalid {
                    path: display.to_owned(),
                    location,
                    field: "files.from".to_owned(),
                    problem: "something in the tree carries setuid or setgid and no mode is \
                              declared"
                        .to_owned(),
                    expected: "an explicit `mode`, or a tree without those bits".to_owned(),
                    found: format!("{} is mode {bits:04o}", child.display()),
                    remedy: "a privilege bit must not reach the image by inheritance, and \
                             buried in a tree it is worse: nobody reading the configuration \
                             can see how many files the copy covers"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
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
        found: format!("{}: {}", path.display(), atomos_journal::said(&error)),
        remedy: "the build copies what it can see. What it cannot see would become a missing \
                 file or an empty directory in the image, which is a worse answer than this one"
            .to_owned(),
    }
    .at()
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
