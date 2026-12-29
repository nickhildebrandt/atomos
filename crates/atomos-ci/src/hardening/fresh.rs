// SPDX-License-Identifier: Apache-2.0

//! Whether a program in cargo's target directory was built from the tree
//! as it is: cargo's own rule, read from what cargo wrote beside it. For
//! every artefact it builds, cargo writes a dep-info file beside it
//! (`<program>.d`, in Make's form, the Cargo Book's "Dep-info files"): the
//! artefact, a colon, and every file of the workspace's packages it was
//! built from. Cargo builds a package anew where one of those is newer than
//! what it built; a program older than one of them is one cargo would build
//! anew -- one the effect stage of this run did not build, because the run
//! held no effect stage, or the stage skipped its build -- and is refused,
//! naming the file. A program the build did not change keeps its time, and
//! is fresh: a rule of the effect stage's start would refuse it.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// A dep-info file out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of the dep-info is no `<artefact>: <file>...`")]
pub struct Malformed {
    /// The line, counted from one.
    pub line: usize,
}

/// The files `text`, a dep-info file, says its artefacts were built from,
/// each once, in its order: each line `<artefact>: <file> <file> ...`, a
/// space in a path written `\ `; an empty line and a `#` comment say none.
///
/// # Errors
///
/// [`Malformed`]: a line that names no artefact before its colon.
pub fn read(text: &str) -> Result<Vec<PathBuf>, Malformed> {
    let mut out: Vec<PathBuf> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let words = words(line);
        // The artefact, named, and its colon.
        let Some((_, files)) = words
            .split_first()
            .filter(|(artefact, _)| artefact.len() >= 2 && artefact.ends_with(':'))
        else {
            return Err(Malformed { line: index + 1 });
        };
        for file in files {
            let path = PathBuf::from(file);
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// The words of `line`, split at a space that is not escaped, `\ ` read
/// as a space and `\\` as a backslash.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\\' if matches!(characters.peek(), Some(' ' | '\\')) => {
                word.extend(characters.next());
            }
            ' ' | '\t' => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            other => word.push(other),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// Why a program is not as the tree is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stale {
    /// A file it was built from changed after it was built.
    Newer(PathBuf),
    /// A file it was built from is gone.
    Gone(PathBuf),
}

impl std::fmt::Display for Stale {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Newer(path) => write!(formatter, "{} changed after it was built", path.display()),
            Self::Gone(path) => write!(
                formatter,
                "{}, which it was built from, is gone",
                path.display()
            ),
        }
    }
}

/// Why freshness could not be told.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The program's or its dep-info's file could not be read.
    #[error("{} could not be read", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Its dep-info is out of its form.
    #[error("{} is no dep-info", path.display())]
    Malformed {
        /// The file.
        path: PathBuf,
        /// Where.
        #[source]
        source: Malformed,
    },
}

/// The dep-info file cargo writes beside `program`.
#[must_use]
pub fn dep_info(program: &Path) -> PathBuf {
    let mut named = program.as_os_str().to_owned();
    named.push(".d");
    PathBuf::from(named)
}

/// Whether `program` is older than a file its dep-info names, or names one
/// gone: the first such, in the dep-info's order; none for a program as
/// fresh as cargo would leave it.
///
/// # Errors
///
/// [`Unread`]: the program's time or its dep-info could not be read, or
/// the dep-info is out of its form.
pub fn stale(program: &Path) -> Result<Option<Stale>, Unread> {
    let modified = |path: &Path| {
        std::fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .map_err(|source| Unread::File {
                path: path.to_owned(),
                source,
            })
    };
    let built: SystemTime = modified(program)?;
    let listing = dep_info(program);
    let text = std::fs::read_to_string(&listing).map_err(|source| Unread::File {
        path: listing.clone(),
        source,
    })?;
    let files = read(&text).map_err(|source| Unread::Malformed {
        path: listing.clone(),
        source,
    })?;
    for file in files {
        match std::fs::metadata(&file).and_then(|metadata| metadata.modified()) {
            Ok(changed) if changed > built => return Ok(Some(Stale::Newer(file))),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Some(Stale::Gone(file)));
            }
            Err(source) => return Err(Unread::File { path: file, source }),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use super::{Malformed, Stale, Unread, dep_info, read, stale};

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning -- one
    /// artefact, two, a path with an escaped space and a backslash, a file
    /// named twice, an empty line, a line of no artefact. Oracle: the Cargo
    /// Book's dep-info form (Make's rule, `\ ` for a space).
    #[test]
    fn the_sources_are_every_file_the_dep_info_names_once() {
        let text = "/t/release/atomos: /w/src/main.rs /w/a\\ b.rs /w/c\\\\d.rs\n\n\
                    /t/release/atomos.dwp: /w/src/main.rs /w/e.rs\n";
        assert_eq!(
            read(text),
            Ok(["/w/src/main.rs", "/w/a b.rs", "/w/c\\d.rs", "/w/e.rs"]
                .map(PathBuf::from)
                .to_vec())
        );
        assert_eq!(read("/t/x:\n"), Ok(Vec::new()));
        // Spaces and tabs between the words, more than one, say no word.
        assert_eq!(
            read(" /t/x:  /w/a.rs\t\t/w/b.rs \n"),
            Ok(["/w/a.rs", "/w/b.rs"].map(PathBuf::from).to_vec())
        );
        assert_eq!(read("# a comment\n"), Ok(Vec::new()));
        assert_eq!(read("/t/x /w/a.rs\n"), Err(Malformed { line: 1 }));
        assert_eq!(read("\n: /w/a.rs\n"), Err(Malformed { line: 2 }));
        assert_eq!(
            dep_info(Path::new("/t/release/atomos")),
            PathBuf::from("/t/release/atomos.d")
        );
    }

    /// `path` with its modification time `seconds` after the epoch.
    fn timed(path: &Path, seconds: u64) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .expect("opened")
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
            .expect("timed");
    }

    /// Verifies: REQ-CI-6094. Technique: boundary values over a source's
    /// time against the program's -- older, the same second, newer -- and
    /// error guessing: a source gone, a dep-info missing or out of form.
    /// Oracle: cargo's freshness -- an artefact is built anew where a file
    /// it was built from is newer than it.
    #[test]
    fn a_program_older_than_a_file_it_was_built_from_is_stale() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let program = root.join("atomos");
        let source = root.join("main.rs");
        std::fs::write(&program, "").expect("written");
        std::fs::write(&source, "").expect("written");
        std::fs::write(
            dep_info(&program),
            format!("{}: {}\n", program.display(), source.display()),
        )
        .expect("written");
        timed(&program, 2_000_000);
        for (at, fresh) in [(1_999_999, true), (2_000_000, true), (2_000_001, false)] {
            timed(&source, at);
            assert_eq!(
                stale(&program).expect("told"),
                (!fresh).then(|| Stale::Newer(source.clone())),
                "{at}"
            );
        }
        std::fs::remove_file(&source).expect("removed");
        let gone = stale(&program).expect("told");
        assert_eq!(gone, Some(Stale::Gone(source.clone())));
        assert!(
            gone.map(|why| why.to_string())
                .is_some_and(|said| said.contains("is gone"))
        );
        // A file whose time cannot be read for another cause than its
        // absence -- a path through a file -- is no verdict either way.
        std::fs::write(
            dep_info(&program),
            format!("{}: {}/inside\n", program.display(), program.display()),
        )
        .expect("written");
        assert!(matches!(stale(&program), Err(Unread::File { .. })));
        std::fs::write(dep_info(&program), "no artefact\n").expect("written");
        assert!(matches!(stale(&program), Err(Unread::Malformed { .. })));
        std::fs::remove_file(dep_info(&program)).expect("removed");
        assert!(matches!(stale(&program), Err(Unread::File { .. })));
        std::fs::remove_file(&program).expect("removed");
        assert!(matches!(stale(&program), Err(Unread::File { .. })));
    }
}
