// SPDX-License-Identifier: Apache-2.0

//! What the site counts in the repository at every build: the crates, their
//! lines of Rust and their tests, the programs, the fuzz targets, the
//! decisions and the measurements, the modules, the example projects, and
//! the crates that forbid `unsafe` code. Counted from the
//! files themselves, so that no number on a page is older than the build
//! that wrote it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::{Error, failed};

/// What was counted, each number as a page shows it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Facts {
    /// The workspace's crates: the directories beneath `crates/` with a
    /// `Cargo.toml` ([`crate_directories`]).
    pub(super) crates: usize,
    /// The lines of every `.rs` file beneath `crates/`.
    pub(super) rust_lines: usize,
    /// The `#[test]` functions among them, property tests included.
    pub(super) tests: usize,
    /// The fuzz targets, `fuzz/targets/*.rs`.
    pub(super) fuzz_targets: usize,
    /// The recorded decisions, `docs/decisions/<number>-*.md`.
    pub(super) decisions: usize,
    /// The measurements, `docs/measurements/<number>-*.md`.
    pub(super) measurements: usize,
    /// The crates whose every root, `src/lib.rs` and `src/main.rs`, says
    /// `#![forbid(unsafe_code)]`.
    pub(super) safe_crates: usize,
    /// The crates that build a program, with a `src/main.rs`.
    pub(super) programs: usize,
    /// The modules a machine is described with, each with its page in
    /// `docs/modules/` but the directory's `README.md`.
    pub(super) modules: usize,
    /// The example projects, each a directory of `examples/` with its
    /// `atomos.project.yaml`.
    pub(super) examples: usize,
}

/// Every crate's directory beneath `crates`, the workspace's directory of
/// crates, in the order of their paths: each outermost directory that
/// holds a `Cargo.toml`, found by descending through the directories that
/// hold none -- the crates directly in `crates` before the repository's
/// move (roadmap M3.82), under their places after it. Its folder's name is
/// its package's.
///
/// # Errors
///
/// A directory that could not be listed, as `failed` makes the error of
/// its path.
pub(crate) fn crate_directories<E>(
    crates: &Path,
    failed: &impl Fn(&Path, std::io::Error) -> E,
) -> Result<Vec<PathBuf>, E> {
    let entries = std::fs::read_dir(crates).map_err(|source| failed(crates, source))?;
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(entry.map_err(|source| failed(crates, source))?.path());
    }
    paths.sort();
    let mut found = Vec::new();
    for path in paths {
        if path.join("Cargo.toml").is_file() {
            found.push(path);
        } else if path.is_dir() {
            found.extend(crate_directories(&path, failed)?);
        }
    }
    Ok(found)
}

/// The repository at `workspace`, counted.
pub(super) fn counted(workspace: &Path) -> Result<Facts, Error> {
    let crates = crate_directories(&workspace.join("crates"), &|path, source| {
        failed("listing", path)(source)
    })?;
    let mut sources = Vec::new();
    for directory in &crates {
        sources.extend(
            beneath(directory, "rs")?
                .into_iter()
                .map(|source| (directory, source)),
        );
    }
    let (mut rust_lines, mut tests) = (0, 0);
    // Each crate's roots, and whether each forbids `unsafe` code.
    let mut roots: BTreeMap<&Path, Vec<bool>> = BTreeMap::new();
    for (directory, source) in &sources {
        let text = super::read(source)?;
        rust_lines += text.lines().count();
        tests += text.lines().filter(|line| line.trim() == "#[test]").count();
        if ["src/lib.rs", "src/main.rs"]
            .iter()
            .any(|root| directory.join(root) == *source)
        {
            roots.entry(directory.as_path()).or_default().push(
                text.lines()
                    .any(|line| line.trim() == "#![forbid(unsafe_code)]"),
            );
        }
    }
    let safe_crates = roots
        .values()
        .filter(|forbidding| forbidding.iter().all(|forbids| *forbids))
        .count();
    let modules = listed(&workspace.join("docs/modules"))?
        .iter()
        .filter(|path| {
            path.extension().is_some_and(|found| found == "md")
                && path.file_name().is_some_and(|name| name != "README.md")
        })
        .count();
    Ok(Facts {
        programs: crates
            .iter()
            .filter(|directory| directory.join("src/main.rs").is_file())
            .count(),
        modules,
        examples: listed(&workspace.join("examples"))?
            .iter()
            .filter(|directory| directory.join("atomos.project.yaml").is_file())
            .count(),
        crates: crates.len(),
        rust_lines,
        tests,
        fuzz_targets: named(&workspace.join("fuzz/targets"), "rs", false)?,
        decisions: named(&workspace.join("docs/decisions"), "md", true)?,
        measurements: named(&workspace.join("docs/measurements"), "md", true)?,
        safe_crates,
    })
}

/// The entries of `directory`, in the order of their names.
fn listed(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let entries = std::fs::read_dir(directory).map_err(failed("listing", directory))?;
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(entry.map_err(failed("listing", directory))?.path());
    }
    paths.sort();
    Ok(paths)
}

/// Every file beneath `directory`, at any depth, whose extension is
/// `extension`.
fn beneath(directory: &Path, extension: &str) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    for path in listed(directory)? {
        if path.is_dir() {
            found.extend(beneath(&path, extension)?);
        } else if path.extension().is_some_and(|found| found == extension) {
            found.push(path);
        }
    }
    Ok(found)
}

/// How many files of `directory` have the extension `extension` -- and,
/// where `numbered`, a name that starts with four digits and a hyphen, as
/// a decision's and a measurement's does.
fn named(directory: &Path, extension: &str, numbered: bool) -> Result<usize, Error> {
    Ok(listed(directory)?
        .iter()
        .filter(|path| path.extension().is_some_and(|found| found == extension))
        .filter(|path| {
            !numbered
                || path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.len() > 5
                            && name[..4].bytes().all(|byte| byte.is_ascii_digit())
                            && name.as_bytes()[4] == b'-'
                    })
        })
        .count())
}

/// `number` as a page writes it: its thousands set apart by commas, as
/// British English does.
pub(super) fn grouped(number: usize) -> String {
    let digits = number.to_string();
    let mut said = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            said.push(',');
        }
        said.push(digit);
    }
    said
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Facts, counted, grouped};
    use crate::site::Error;

    /// `contents` written at `path` beneath `root`, its directories made.
    fn put(root: &Path, path: &str, contents: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("its directory")).expect("made");
        std::fs::write(path, contents).expect("written");
    }

    #[test]
    fn a_workspace_is_counted_from_its_files() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let root = workspace.path();
        put(root, "crates/one/Cargo.toml", "");
        put(
            root,
            "crates/one/src/lib.rs",
            "#![forbid(unsafe_code)]\n#[test]\nfn a() {}\n",
        );
        put(
            root,
            "crates/one/src/main.rs",
            "  #![forbid(unsafe_code)]\n",
        );
        put(
            root,
            "crates/one/tests/deep/more.rs",
            "#[test]\nfn b() {}\n",
        );
        put(root, "crates/one/data/notes.txt", "#[test]\n");
        put(root, "crates/two/Cargo.toml", "");
        put(root, "crates/two/src/lib.rs", "#![forbid(unsafe_code)]\n");
        put(root, "crates/two/src/main.rs", "fn main() {}\n");
        put(root, "crates/three/Cargo.toml", "");
        put(root, "crates/stray/src/lib.rs", "#[test]\n");
        put(root, "fuzz/targets/read_a.rs", "");
        put(root, "fuzz/targets/read_b.rs", "");
        put(root, "fuzz/targets/README.md", "");
        put(root, "docs/decisions/0001-a.md", "");
        put(root, "docs/decisions/README.md", "");
        put(root, "docs/decisions/12-short.md", "");
        put(root, "docs/measurements/0001-a.md", "");
        put(root, "docs/measurements/0002-b.md", "");
        put(root, "docs/measurements/0003_c.md", "");
        put(root, "docs/modules/README.md", "");
        put(root, "docs/modules/ssh.md", "");
        put(root, "docs/modules/ssh.txt", "");
        put(root, "examples/office/atomos.project.yaml", "");
        put(root, "examples/notes/README.md", "");
        assert_eq!(
            counted(root).expect("counted"),
            Facts {
                crates: 3,
                rust_lines: 8,
                tests: 2,
                fuzz_targets: 2,
                decisions: 1,
                measurements: 2,
                safe_crates: 1,
                programs: 2,
                modules: 1,
                examples: 1,
            }
        );
    }

    /// Requirement: the site counts every crate wherever it lies, directly
    /// under `crates/` before the repository's move and under its place
    /// after it (roadmap M3.82). Technique: equivalence partitioning (a
    /// crate flat, under a domain, under a component; a fixture's manifest
    /// beneath a crate; a place's own file). Oracle: the files laid.
    #[test]
    fn a_crate_is_counted_flat_or_under_its_place() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let root = workspace.path();
        put(root, "crates/one/Cargo.toml", "");
        put(root, "crates/one/src/lib.rs", "#![forbid(unsafe_code)]\n");
        put(root, "crates/foundation/two/Cargo.toml", "");
        put(root, "crates/foundation/two/src/main.rs", "fn main() {}\n");
        put(
            root,
            "crates/foundation/two/tests/fixtures/inner/Cargo.toml",
            "",
        );
        put(root, "crates/desktop/apps/clocks/three/Cargo.toml", "");
        put(
            root,
            "crates/desktop/apps/clocks/three/src/lib.rs",
            "#[test]\nfn a() {}\n",
        );
        put(root, "crates/desktop/apps/clocks/README.md", "");
        for directory in [
            "fuzz/targets",
            "docs/decisions",
            "docs/measurements",
            "docs/modules",
            "examples",
        ] {
            std::fs::create_dir_all(root.join(directory)).expect("made");
        }
        let facts = counted(root).expect("counted");
        assert_eq!(
            (
                facts.crates,
                facts.programs,
                facts.safe_crates,
                facts.tests,
                facts.rust_lines
            ),
            (3, 1, 1, 1, 4)
        );
    }

    #[test]
    fn a_directory_that_cannot_be_listed_or_a_file_read_is_named() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let Err(Error::File { doing, path, .. }) = counted(workspace.path()) else {
            panic!("refused");
        };
        assert_eq!((doing, path), ("listing", workspace.path().join("crates")));
        // A source that is no text.
        put(workspace.path(), "crates/one/Cargo.toml", "");
        put(workspace.path(), "crates/one/src/lib.rs", "");
        std::fs::write(workspace.path().join("crates/one/src/lib.rs"), [0xff, 0xfe])
            .expect("written");
        assert!(matches!(
            counted(workspace.path()),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
    }

    #[test]
    fn a_number_is_said_with_its_thousands_apart() {
        for (number, said) in [
            (0, "0"),
            (999, "999"),
            (1_000, "1,000"),
            (761_898, "761,898"),
            (1_234_567, "1,234,567"),
        ] {
            assert_eq!(grouped(number), said);
        }
    }
}
