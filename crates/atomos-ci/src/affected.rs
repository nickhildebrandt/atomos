// SPDX-License-Identifier: Apache-2.0

//! The crates whose tests a change reaches (F11, the owner's decision of
//! 2026-12-08; roadmap M0.27 and M0.87; REQ-CI-485, REQ-CI-486): the
//! affected stage's selection, ported from `ci/affected.py`, deleted with
//! the port (decision 0200's slice CI-6).
//!
//! A change touches some crates. Their tests, and the tests of every crate
//! that depends on one of them, decide whether it is good -- normal, build
//! and development dependencies alike, as cargo's `cargo metadata --no-deps`
//! lists them -- which is what lets a bisect stop at the commit that broke
//! a test.
//!
//! A change outside a crate belongs to the crates that read it: each
//! crate's Rust is read for the paths it names outside the crate by its
//! string literals ([`atomos_conformance::reads`]), resolved as the
//! compiler resolves `include_str!` and `include_bytes!`, from the file,
//! and as a test resolves every other path, from the crate ([`named`]).
//! A path a crate's test code reads -- a file of its `tests/`, or an item a
//! test build alone compiles, `#[cfg(test)]` or `#[test]`, which cargo
//! compiles into the crate's own unit-test program alone -- is that
//! crate's alone; one its library, its programs or its build script read
//! is every crate's that depends on it too. A crate that names the
//! repository's root, or climbs from its directory without naming where
//! it goes, is refused ([`Error::Rooted`]): nothing could be told of it.
//! What every build is built with -- the workspace's manifest and lock,
//! the toolchain, cargo's configuration -- is every crate's ([`EVERY`]);
//! prose and the pipeline, which their own stages check, are no crate's
//! ([`PROSE`]) but where a crate reads them: what a crate reads is its
//! own, prose or not.
//!
//! The change is what [`crate::repository::changed`] reads against a base
//! the caller resolved ([`crate::base::resolved`]): a change with no base
//! is refused before anything is selected, never taken for every crate.
//! The affected stage's tests job ([`crate::test_steps`]) and the first answer
//! ([`crate::first_answer`]) ask the one selection, [`selected`], and so
//! read a change alike: a file moved at its old path as at its new. The
//! counts stage ([`crate::counts`]), which reads the change itself, asks
//! the same selection of it ([`reaching`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use atomos_output::Output;

use crate::base;
use crate::deps::metadata;
use crate::process::Program;
use crate::repository;

/// The task: `cargo xtask affected [<root>]`.
pub const TASK: &str = "affected";

/// What is no crate's unless a crate reads it: the stages that read these
/// -- docs, deps, the contract -- run in every tier anyway; a crate's read
/// of one ([`reached`] matches reads first) selects that crate.
pub const PROSE: [&str; 5] = [
    "docs/planning/",
    "docs/measurements/",
    "docs/decisions/",
    "docs/QUESTIONS.md",
    "ci/",
];

/// What every crate is built with: a change to one is a change to all.
pub const EVERY: [&str; 4] = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/"];

/// A crate of the workspace, as the selection reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its directory, from the repository's root.
    pub directory: String,
    /// The crates of the workspace it depends on, of every kind, by name.
    pub uses: BTreeSet<String>,
}

/// The workspace's crates, by name.
pub type Members = BTreeMap<String, Member>;

/// What each crate's sources read outside it, by the crate's name: each
/// path, from the root, with whether the crates that depend on it read it
/// too -- named outside its test code.
pub type Reads = BTreeMap<String, BTreeSet<(String, bool)>>;

/// The crates a change reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Every crate: the change touches what every build is built with, or
    /// a place under `crates/` no crate holds.
    Every,
    /// These crates, by name; none where no crate's test reads what
    /// changed.
    Crates(BTreeSet<String>),
}

/// Why the crates a change reaches could not be said.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The change has no base to compare with.
    #[error(transparent)]
    Baseless(#[from] base::Baseless),
    /// Git could not say what changed, or which files the crates hold.
    #[error("Git could not say what changed since the base, or what the crates hold")]
    Git(#[from] repository::Error),
    /// Cargo could not say the workspace's crates.
    #[error("cargo could not say the workspace's crates")]
    Members(#[from] metadata::Error),
    /// A crate's Rust file is none the compiler lexes.
    #[error("{path} is no Rust the compiler lexes: {why}")]
    Unread {
        /// The file, from the root.
        path: String,
        /// What the lexer said.
        why: String,
    },
    /// Places that name the repository's root, or climb to it from their
    /// crate, each `<file>:<line>`.
    #[error(
        "{} names the repository's root, or climbs to it: name the paths it reads beneath it, \
         so that a change to one tests it (M0.27)",
        .0.join(", ")
    )]
    Rooted(Vec<String>),
}

/// The repository path `text`, a literal of the file `source` of the crate
/// in `krate` -- both from the root -- names outside its crate: `.` for
/// the root itself; none where it names none -- no `..` in it, a place
/// outside the repository, a place of its own crate, or nothing named
/// after the `..` but the root (a link's target, a template's start).
/// A path `include_str!` or `include_bytes!` reads (`included`) is
/// resolved from the file, every other from the crate.
#[must_use]
pub fn named(included: bool, text: &str, source: &str, krate: &str) -> Option<String> {
    // From the crate's directory, written before it: `concat!` and
    // `format!` with `CARGO_MANIFEST_DIR`, a `{..}` or nothing before the
    // `/`.
    fn climbing(rest: &str) -> Option<&str> {
        rest.strip_prefix('/')
            .filter(|after| after.starts_with("../"))
    }
    let text = text
        .strip_prefix('{')
        .and_then(|rest| rest.split_once('}'))
        .and_then(|(_, after)| climbing(after))
        .or_else(|| climbing(text))
        .unwrap_or(text);
    if !text.starts_with("../") {
        return None;
    }
    // A template names the directory its placeholder is in.
    let text = match text.find('{') {
        Some(brace) => {
            let before = &text[..brace];
            &before[..before.rfind('/').map_or(0, |slash| slash + 1)]
        }
        None => text,
    };
    let base = if included {
        Path::new(source).parent().unwrap_or_else(|| Path::new(""))
    } else {
        Path::new(krate)
    };
    let path = normalised(&base.join(text));
    if path.starts_with("..") || path == krate || path.starts_with(&format!("{krate}/")) {
        return None;
    }
    if text
        .trim_matches(|character| character == '.' || character == '/')
        .is_empty()
        && path != "."
    {
        return None;
    }
    Some(path)
}

/// `path` with its `.` taken out and each `..` taking the name before it,
/// as a path is read without the file system: `.` for none, a `..` with
/// nothing before it kept.
fn normalised(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|last| last != "..") {
                    parts.pop();
                } else {
                    parts.push("..".to_owned());
                }
            }
            Component::Normal(name) => parts.push(name.to_string_lossy().into_owned()),
        }
    }
    if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

/// The name of the crate `path` lies in -- the member whose directory
/// holds it, the deepest where one holds another, wherever under `crates/`
/// it is -- or none.
#[must_use]
pub fn crate_of<'m>(path: &str, members: &'m Members) -> Option<&'m str> {
    members
        .iter()
        .filter(|(_, member)| {
            path.strip_prefix(member.directory.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|(name, member)| (member.directory.len(), *name))
        .map(|(name, _)| name.as_str())
}

/// The crates a change to `paths` reaches among `members`, whose sources
/// read `reads`: the crate a path is in and each crate that reads it, and
/// every crate that depends on one whose library or build reads it.
#[must_use]
pub fn reached(paths: &[String], members: &Members, reads: &Reads) -> Selection {
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut alone: BTreeSet<String> = BTreeSet::new();
    for path in paths {
        // The crates that read it first: prose a crate's test reads -- the
        // roadmap, a list of ci/ -- is that crate's like any file.
        for (name, read) in reads {
            for (read_path, shared) in read {
                if path == read_path
                    || path
                        .strip_prefix(read_path.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    if *shared {
                        touched.insert(name.clone());
                    } else {
                        alone.insert(name.clone());
                    }
                }
            }
        }
        if PROSE.iter().any(|prose| path.starts_with(prose)) {
            continue;
        }
        if EVERY.iter().any(|every| path.starts_with(every)) {
            return Selection::Every;
        }
        if path.split('/').next() == Some("crates") {
            // A path under crates/ in no crate -- a domain's folder, a
            // crate gone -- could be any crate's.
            let Some(name) = crate_of(path, members) else {
                return Selection::Every;
            };
            touched.insert(name.to_owned());
        }
    }
    let mut users: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (name, member) in members {
        for used in &member.uses {
            users
                .entry(used.as_str())
                .or_default()
                .insert(name.as_str());
        }
    }
    let mut pending: Vec<String> = touched.iter().cloned().collect();
    while let Some(name) = pending.pop() {
        for user in users.get(name.as_str()).into_iter().flatten() {
            if touched.insert((*user).to_owned()) {
                pending.push((*user).to_owned());
            }
        }
    }
    touched.extend(alone);
    Selection::Crates(touched)
}

/// What the Rust of each of `members` in `files` -- each file's path from
/// the root with its bytes -- reads outside its crate ([`Reads`]), and the
/// places that name the repository's root or climb to it, each
/// `<file>:<line>`. A file of a module of a test declared out of line --
/// `#[cfg(test)] mod tests;` -- and the files of its modules are test code
/// whole ([`test_files`]).
///
/// # Errors
///
/// [`Error::Unread`]: a file is no Rust the compiler lexes.
pub fn reads<'f>(
    files: impl IntoIterator<Item = (&'f str, &'f [u8])>,
    members: &Members,
) -> Result<(Reads, Vec<String>), Error> {
    let mut found: Reads = members
        .keys()
        .map(|name| (name.clone(), BTreeSet::new()))
        .collect();
    let mut rooted = Vec::new();
    let mut lexed = Vec::new();
    for (source, bytes) in files {
        let rust = Path::new(source)
            .extension()
            .is_some_and(|extension| extension == "rs");
        let Some((name, member)) = crate_of(source, members)
            .filter(|_| rust)
            .and_then(|name| members.get_key_value(name))
        else {
            continue;
        };
        let unread = |why: String| Error::Unread {
            path: source.to_owned(),
            why,
        };
        let text = std::str::from_utf8(bytes).map_err(|why| unread(why.to_string()))?;
        let read =
            atomos_conformance::reads::of(text).map_err(|why| unread(atomos_error::said(&why)))?;
        lexed.push((source, name, &member.directory, read));
    }
    let (test_files, test_directories) = test_files(
        lexed
            .iter()
            .map(|(source, _, _, read)| (*source, read.test_modules.as_slice())),
    );
    for (source, name, directory, read) in &lexed {
        let in_tests = source
            .strip_prefix(directory.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            .and_then(|within| within.split('/').next())
            == Some("tests")
            || test_files.contains(*source)
            || test_directories
                .iter()
                .any(|tested| source.starts_with(tested.as_str()));
        rooted.extend(read.climbs.iter().map(|line| format!("{source}:{line}")));
        for literal in &read.literals {
            match named(literal.included, &literal.text, source, directory).as_deref() {
                Some(".") => rooted.push(format!("{source}:{}", literal.line)),
                Some(path) => {
                    let shared = !in_tests && !literal.tests;
                    found
                        .entry((*name).clone())
                        .or_default()
                        .insert((path.to_owned(), shared));
                }
                None => {}
            }
        }
    }
    Ok((found, rooted))
}

/// The files of the modules of a test that `declared` -- each file's path
/// from the root with the modules of a test it declares out of line --
/// declare, as rustc finds a module's file: `<name>.rs` or
/// `<name>/mod.rs` in the directory of the declaring file where that file
/// is a crate's root or a `mod.rs` (`lib.rs`, `main.rs`, `build.rs`,
/// `src/bin/*.rs`), else in the directory named after it; below the
/// modules declared in line around the declaration; or the file its `path`
/// attribute names from the declaring file's directory, where it stands
/// in no module in line. Besides, each such module's directory, with a
/// `/` after it, whose files are its modules' and test code too. A path a
/// module of a test could have but no file of `declared` has is left out.
#[must_use]
pub fn test_files<'f>(
    declared: impl IntoIterator<Item = (&'f str, &'f [atomos_conformance::reads::TestModule])>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let declared: Vec<_> = declared.into_iter().collect();
    let sources: BTreeSet<&str> = declared.iter().map(|(source, _)| *source).collect();
    let mut files = BTreeSet::new();
    let mut directories = BTreeSet::new();
    for (source, modules) in &declared {
        let file = Path::new(source);
        let parent = file.parent().unwrap_or_else(|| Path::new(""));
        let root_like = file.file_name().is_some_and(|name| {
            ["lib.rs", "main.rs", "mod.rs", "build.rs"]
                .iter()
                .any(|root| name == *root)
        }) || parent.ends_with("src/bin");
        let base = if root_like {
            parent.to_path_buf()
        } else {
            parent.join(file.file_stem().unwrap_or_default())
        };
        for module in *modules {
            if let Some(path) = &module.path {
                let named = normalised(&parent.join(path));
                if module.within.is_empty() && sources.contains(named.as_str()) {
                    files.insert(named);
                }
                continue;
            }
            let directory = module
                .within
                .iter()
                .fold(base.clone(), |directory, each| directory.join(each))
                .join(&module.name);
            for candidate in [directory.with_extension("rs"), directory.join("mod.rs")] {
                let candidate = normalised(&candidate);
                if sources.contains(candidate.as_str()) {
                    files.insert(candidate);
                }
            }
            directories.insert(format!("{}/", normalised(&directory)));
        }
    }
    (files, directories)
}

/// The workspace's crates at `root`, as `cargo` says them without
/// resolving a graph: each crate's directory from the root, as cargo read
/// its manifest, and the crates of the workspace it depends on.
///
/// # Errors
///
/// [`Error::Members`]: cargo could not be asked, refused or answered out of
/// its form.
pub fn members(root: &Path, cargo: &Program) -> Result<Members, Error> {
    let said = metadata::members(root, "the workspace", cargo)?;
    let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let workspace = real(Path::new(&said.workspace_root));
    let names: BTreeSet<&str> = said
        .members()
        .map(|package| package.name.as_str())
        .collect();
    Ok(said
        .members()
        .map(|package| {
            let manifest = real(Path::new(&package.manifest_path));
            let directory = manifest
                .parent()
                .and_then(|directory| directory.strip_prefix(&workspace).ok())
                .map_or_else(PathBuf::new, Path::to_path_buf);
            let uses = package
                .dependencies
                .iter()
                .filter(|dependency| names.contains(dependency.name.as_str()))
                .map(|dependency| dependency.name.clone())
                .collect();
            (
                package.name.clone(),
                Member {
                    directory: directory.to_string_lossy().into_owned(),
                    uses,
                },
            )
        })
        .collect())
}

/// The crates the change since `base` -- a commit, as Git names one --
/// reaches in the repository at `root`, and the paths of the change: every
/// file the working tree changes against the base, staged or not, at its
/// old path and its new where it moved, and every file Git does not track
/// yet and does not ignore ([`repository::changed`]), selected among the
/// workspace's crates by what their sources read ([`reached`]). The one
/// selection of the affected stage and of a first answer
/// ([`crate::first_answer`]), cargo the one the driver starts.
///
/// # Errors
///
/// Git or cargo could not answer; a crate's file is no Rust; a crate names
/// the repository's root ([`Error::Rooted`]).
pub fn selected(root: &Path, base: &str) -> Result<(Selection, Vec<String>), Error> {
    of(root, base, &Program::cargo())
}

/// [`selected`], the workspace's crates said by `cargo`.
///
/// # Errors
///
/// As [`selected`]'s.
fn of(root: &Path, base: &str, cargo: &Program) -> Result<(Selection, Vec<String>), Error> {
    let paths = repository::changed(root, base)?;
    Ok((among(root, &paths, cargo)?, paths))
}

/// The crates the paths `changed` of the repository at `root` reach, as
/// [`selected`] selects them: the selection of a change its caller has
/// read already -- the counts stage's, which reads the change for its own
/// words too ([`crate::counts`]).
///
/// # Errors
///
/// As [`selected`]'s, but for the base.
pub fn reaching(root: &Path, changed: &[String]) -> Result<Selection, Error> {
    among(root, changed, &Program::cargo())
}

/// The crates `paths` reach among the workspace's at `root`, said by
/// `cargo`, by what their sources read ([`reached`]).
///
/// # Errors
///
/// As [`selected`]'s, but for the base.
fn among(root: &Path, paths: &[String], cargo: &Program) -> Result<Selection, Error> {
    let members = members(root, cargo)?;
    let files = repository::working(root, &["crates/"])?;
    let reads = unrooted(reads(files.under(&[""]), &members)?)?;
    Ok(reached(paths, &members, &reads))
}

/// The reads of [`reads`]' answer `read`, where no place of a crate names
/// the repository's root or climbs to it.
///
/// # Errors
///
/// [`Error::Rooted`], naming each such place.
fn unrooted(read: (Reads, Vec<String>)) -> Result<Reads, Error> {
    let (reads, rooted) = read;
    if rooted.is_empty() {
        Ok(reads)
    } else {
        Err(Error::Rooted(rooted))
    }
}

/// `cargo xtask affected [<root>]`: the crates the change since its base
/// reaches in the repository at `<root>` -- the working directory where
/// none is given -- the base resolved as every run resolves it
/// ([`base::resolved`], `ATOMOS_AFFECTED_BASE` first): on standard output,
/// a crate's name a line, `*` alone for every crate, nothing for none;
/// or why they could not be said, and 1.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    let Some(root) = root_of(arguments) else {
        output.error("affected takes the repository at most: cargo xtask affected [<root>]");
        return ExitCode::from(crate::task::USAGE);
    };
    let named = std::env::var(base::VARIABLE).ok();
    answered(root, named.as_deref(), &Program::cargo(), output)
}

/// The repository `arguments` name: the working directory where they
/// name none; none where they name more than one.
fn root_of(arguments: &[String]) -> Option<&Path> {
    match arguments {
        [] => Some(Path::new(".")),
        [root] => Some(Path::new(root)),
        _ => None,
    }
}

/// [`main`]'s answer for the repository at `root`, its base the one
/// `named` names, else Git's history's, its crates said by `cargo`.
fn answered(root: &Path, named: Option<&str>, cargo: &Program, output: &Output) -> ExitCode {
    let selection = base::resolved(root, named)
        .map_err(Error::from)
        .and_then(|base| of(root, base.compared(), cargo))
        .map(|(selection, _)| selection);
    match selection {
        Ok(selection) => {
            output.answer(&said(&selection));
            ExitCode::SUCCESS
        }
        Err(Error::Baseless(baseless)) => {
            output.error(&baseless.reported());
            ExitCode::FAILURE
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// `selection` as `cargo xtask affected` says it: a crate a line, `*`
/// alone for every crate.
#[must_use]
pub fn said(selection: &Selection) -> String {
    match selection {
        Selection::Every => "*\n".to_owned(),
        Selection::Crates(crates) => crates.iter().fold(String::new(), |mut said, name| {
            said.push_str(name);
            said.push('\n');
            said
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{Member, Members, Reads, Selection, crate_of, named, reached, reads, said};

    /// A workspace of four, as [`super::members`] reads one: c uses b in
    /// its tests alone (a development dependency), b uses a, and d stands
    /// apart; c and d lie in their domains' folders, as the repository's
    /// move (M3.82) lays every crate.
    fn shape() -> Members {
        [
            ("crate-a", "crates/a", &[][..]),
            ("crate-b", "crates/b", &["crate-a"][..]),
            ("crate-c", "crates/desktop/apps/c/crate-c", &["crate-b"][..]),
            ("crate-d", "crates/foundation/crate-d", &[][..]),
        ]
        .into_iter()
        .map(|(name, directory, uses)| {
            (
                name.to_owned(),
                Member {
                    directory: directory.to_owned(),
                    uses: uses.iter().map(|used| (*used).to_owned()).collect(),
                },
            )
        })
        .collect()
    }

    /// What [`shape`]'s crates read outside themselves: a's tests a
    /// document and a page of the plan, a's library a list of ci/, b's
    /// library the examples, and d's tests a's fixtures.
    fn read() -> Reads {
        [
            (
                "crate-a",
                vec![
                    ("docs/boot/testd.md", false),
                    ("ci/oracles.tsv", true),
                    ("docs/planning/milestones.md", false),
                ],
            ),
            ("crate-b", vec![("examples", true)]),
            ("crate-c", vec![]),
            ("crate-d", vec![("crates/a/tests/fixtures", false)]),
        ]
        .into_iter()
        .map(|(name, paths)| {
            (
                name.to_owned(),
                paths
                    .into_iter()
                    .map(|(path, shared)| (path.to_owned(), shared))
                    .collect(),
            )
        })
        .collect()
    }

    /// The crates named.
    fn crates(names: &[&str]) -> Selection {
        Selection::Crates(names.iter().map(|name| (*name).to_owned()).collect())
    }

    /// Verifies: REQ-CI-485. Technique: decision table over where a path
    /// lies -- in a crate, a test of one, a domain's folder, a place a
    /// crate's library or its tests read, prose, prose a crate reads, what
    /// every build reads, a place of crates/ no crate holds -- the first
    /// selection's fixed cases, which it asked itself before every answer,
    /// and those mended since (FIXED). Oracle: its answers, kept as each
    /// case's second column; for the mended, the crate that reads the path.
    #[test]
    fn a_change_selects_the_crates_the_first_selection_selected() {
        let fixed: [(&[&str], Option<&[&str]>); 20] = [
            (
                &["crates/a/src/lib.rs"],
                Some(&["crate-a", "crate-b", "crate-c"]),
            ),
            (&["crates/b/tests/x.rs"], Some(&["crate-b", "crate-c"])),
            (
                &[
                    "crates/desktop/apps/c/crate-c/src/main.rs",
                    "crates/foundation/crate-d/Cargo.toml",
                ],
                Some(&["crate-c", "crate-d"]),
            ),
            (
                &[
                    "docs/planning/roadmap.md",
                    "docs/QUESTIONS.md",
                    "ci/run-all.sh",
                ],
                Some(&[]),
            ),
            (
                &[
                    "docs/decisions/0001-x.md",
                    "crates/foundation/crate-d/src/lib.rs",
                ],
                Some(&["crate-d"]),
            ),
            (
                &["crates/foundation/crate-d/tests/fixtures/x/Cargo.toml"],
                Some(&["crate-d"]),
            ),
            (&["Cargo.lock"], None),
            (&["rust-toolchain.toml"], None),
            (
                &["examples/office/gw01.atomos.yaml"],
                Some(&["crate-b", "crate-c"]),
            ),
            (&["examples"], Some(&["crate-b", "crate-c"])),
            (&["examplesmore/x.yaml"], Some(&[])),
            (&["docs/boot/testd.md"], Some(&["crate-a"])),
            (&["docs/boot/other.md", "fuzz/fuzz_targets/x.rs"], Some(&[])),
            (
                &["crates/a/tests/fixtures/one.yaml"],
                Some(&["crate-a", "crate-b", "crate-c", "crate-d"]),
            ),
            (&["crates/gone/src/lib.rs"], None),
            (&["crates/foundation/README.md"], None),
            (&["crates/Cargo.toml"], None),
            (&[], Some(&[])),
            // FIXED (review of 6b, finding 1): prose and ci/ a crate reads
            // select that crate -- its library's read its dependants too --
            // where the first selection passed them over as no crate's.
            (
                &["ci/oracles.tsv"],
                Some(&["crate-a", "crate-b", "crate-c"]),
            ),
            (
                &["docs/planning/milestones.md", "ci/run-all.sh"],
                Some(&["crate-a"]),
            ),
        ];
        for (paths, want) in fixed {
            let paths: Vec<String> = paths.iter().map(|path| (*path).to_owned()).collect();
            let want = want.map_or(Selection::Every, crates);
            assert_eq!(reached(&paths, &shape(), &read()), want, "{paths:?}");
        }
    }

    /// Verifies: REQ-CI-484. Technique: boundary -- two crates touched, the
    /// one a user of the other. Oracle: the closure over the crates' users:
    /// each crate selected once, a user touched already taken as it is.
    #[test]
    fn a_crate_touched_and_used_by_another_touched_is_selected_once() {
        let paths = ["crates/a/src/lib.rs", "crates/b/src/lib.rs"].map(str::to_owned);
        assert_eq!(
            reached(&paths, &shape(), &read()),
            crates(&["crate-a", "crate-b", "crate-c"])
        );
    }

    /// Verifies: REQ-CI-485. Technique: equivalence partitioning over what
    /// a literal names, from a file of `crates/a` -- an inclusion resolved
    /// from its file, a path from the crate, a template's directory, a
    /// placeholder before the crate's directory, the root, another crate,
    /// a place outside the repository, a place of the crate's own, no
    /// climb. Oracle: the first selection's fixed cases (NAMED), its
    /// answers kept.
    #[test]
    fn a_literal_names_the_path_the_first_selection_resolved() {
        let fixed: [(bool, &str, &str, Option<&str>); 14] = [
            (
                true,
                "../../../../docs/boot/testd.md",
                "crates/a/src/x/y.rs",
                Some("docs/boot/testd.md"),
            ),
            (
                false,
                "../../docs/boot/testd.md",
                "crates/a/src/x/y.rs",
                Some("docs/boot/testd.md"),
            ),
            (
                false,
                "/../../docs/warnings/README.md",
                "crates/a/tests/w.rs",
                Some("docs/warnings/README.md"),
            ),
            (
                false,
                "../../examples",
                "crates/a/tests/e.rs",
                Some("examples"),
            ),
            (
                false,
                "../../docs/modules/{name}.md",
                "crates/a/tests/m.rs",
                Some("docs/modules"),
            ),
            (
                false,
                "{}/../../fuzz/corpus/read_deb/seed-{form}.deb",
                "crates/a/src/d.rs",
                Some("fuzz/corpus/read_deb"),
            ),
            (false, "../b/src", "crates/a/build.rs", Some("crates/b/src")),
            // Written in two, so that the selection does not read this
            // case of its own as a read of the repository's root.
            (
                false,
                concat!("..", "/.."),
                "crates/a/tests/c.rs",
                Some("."),
            ),
            (false, "../{mount}", "crates/a/src/b.rs", None),
            (false, "../", "crates/a/tests/c.rs", None),
            (
                false,
                "../run/systemd",
                "crates/a/tests/c.rs",
                Some("crates/run/systemd"),
            ),
            (false, "../../../etc", "crates/a/tests/c.rs", None),
            (true, "../data/zone.tab", "crates/a/src/c.rs", None),
            (false, "docs/boot/testd.md", "crates/a/tests/c.rs", None),
        ];
        for (included, text, source, want) in fixed {
            assert_eq!(
                named(included, text, source, "crates/a").as_deref(),
                want,
                "{text} in {source}"
            );
        }
    }

    /// Verifies: REQ-CI-6154. Technique: equivalence partitioning over
    /// where a crate's literal stands -- its library, its `tests/`, an
    /// item of its library under `#[cfg(test)]`, a `#[test]` function of
    /// its library -- and a change to what it reads. Oracle: cargo's
    /// rule -- a test build of the crate alone compiles its `tests/` and
    /// its library's test items, so a change to what they read reaches its
    /// tests alone, and one to what its library reads its dependents'
    /// too.
    #[test]
    fn a_read_in_a_test_item_of_a_library_is_its_crate_s_alone() {
        let files: [(&str, &[u8]); 4] = [
            (
                "crates/a/src/lib.rs",
                b"pub const L: &str = include_str!(\"../../../docs/l.md\");\n",
            ),
            (
                "crates/a/tests/t.rs",
                b"#[test]\nfn t() { let _ = \"../../docs/t.md\"; }\n",
            ),
            (
                "crates/a/src/seed.rs",
                b"#[cfg(test)]\nfn seed() -> &'static str { \"../../fuzz/corpus/a\" }\n",
            ),
            (
                "crates/a/src/one.rs",
                b"#[test]\nfn one() { let _ = \"../../docs/one.md\"; }\n",
            ),
        ];
        let (found, rooted) = reads(files, &shape()).expect("read");
        assert!(rooted.is_empty(), "{rooted:?}");
        assert_eq!(
            found["crate-a"],
            [
                ("docs/l.md", true),
                ("docs/one.md", false),
                ("docs/t.md", false),
                ("fuzz/corpus/a", false),
            ]
            .into_iter()
            .map(|(path, shared)| (path.to_owned(), shared))
            .collect::<BTreeSet<_>>()
        );
        for (path, want) in [
            ("docs/l.md", crates(&["crate-a", "crate-b", "crate-c"])),
            ("fuzz/corpus/a/seed-1", crates(&["crate-a"])),
            ("docs/t.md", crates(&["crate-a"])),
            ("docs/one.md", crates(&["crate-a"])),
        ] {
            assert_eq!(
                reached(&[path.to_owned()], &shape(), &found),
                want,
                "{path}"
            );
        }
    }

    /// Verifies: REQ-CI-6154. Technique: equivalence partitioning over
    /// where a module of a test declared out of line lies -- `tests.rs`
    /// beside a crate's root, `tests.rs` of a `mod.rs`, a file its `path`
    /// attribute names, `<file>/<name>.rs` of a file that is no root, a
    /// module below such a module, `<name>/mod.rs` of a program's root in
    /// `src/bin`, one within a module in line -- beside a module of no test
    /// and a module of a test whose file is not there. Oracle: rustc's
    /// reference (modules, the `path` attribute) for where each file is,
    /// and cargo's rule that a test build alone compiles it: what each such
    /// file reads is its crate's alone; what the module of no test reads is
    /// its dependants' too. FIXED (review of 6b, finding 2): the first
    /// selection counted these files' reads as every dependant's.
    #[test]
    fn a_read_in_a_module_of_a_test_declared_out_of_line_is_its_crate_s_alone() {
        let files: [(&str, &[u8]); 13] = [
            (
                "crates/a/src/lib.rs",
                b"#[cfg(test)]\nmod tests;\nmod plain;\nmod net;\nmod x;\nmod hardening;\n\
                  #[cfg(test)]\nmod gone;\nmod outer { #[cfg(test)] mod deep; }\n",
            ),
            (
                "crates/a/src/tests.rs",
                b"const M: &str = \"../../docs/modules/{name}.md\";\n",
            ),
            (
                "crates/a/src/plain.rs",
                b"const P: &str = \"../../docs/p.md\";\n",
            ),
            (
                "crates/a/src/net.rs",
                b"#[cfg(test)]\n#[path = \"net_tests.rs\"]\nmod tests;\n",
            ),
            (
                "crates/a/src/net_tests.rs",
                b"const N: &str = \"../../docs/n.md\";\n",
            ),
            ("crates/a/src/x.rs", b"#[cfg(test)]\nmod t;\n"),
            ("crates/a/src/x/t.rs", b"mod more;\n"),
            (
                "crates/a/src/x/t/more.rs",
                b"const X: &str = \"../../docs/x.md\";\n",
            ),
            (
                "crates/a/src/hardening/mod.rs",
                b"#[cfg(test)]\nmod tests;\n",
            ),
            (
                "crates/a/src/hardening/tests.rs",
                b"const H: &str = \"../../docs/planning/roadmap.md\";\n",
            ),
            (
                "crates/a/src/outer/deep.rs",
                b"const D: &str = \"../../docs/d.md\";\n",
            ),
            ("crates/a/src/bin/tool.rs", b"#[cfg(test)]\nmod checks;\n"),
            (
                "crates/a/src/bin/checks/mod.rs",
                b"const C: &str = \"../../docs/c.md\";\n",
            ),
        ];
        let (found, rooted) = reads(files, &shape()).expect("read");
        assert!(rooted.is_empty(), "{rooted:?}");
        assert_eq!(
            found["crate-a"],
            [
                ("docs/c.md", false),
                ("docs/d.md", false),
                ("docs/modules", false),
                ("docs/n.md", false),
                ("docs/p.md", true),
                ("docs/planning/roadmap.md", false),
                ("docs/x.md", false),
            ]
            .into_iter()
            .map(|(path, shared)| (path.to_owned(), shared))
            .collect::<BTreeSet<_>>()
        );
        for (path, want) in [
            ("docs/modules/a.md", crates(&["crate-a"])),
            ("docs/planning/roadmap.md", crates(&["crate-a"])),
            ("docs/p.md", crates(&["crate-a", "crate-b", "crate-c"])),
        ] {
            assert_eq!(
                reached(&[path.to_owned()], &shape(), &found),
                want,
                "{path}"
            );
        }
    }

    /// Verifies: REQ-CI-486. Technique: fault injection -- a crate that
    /// names the repository's root, and one that climbs from its directory
    /// without naming where; a file that does not lex. Oracle: each said
    /// by its file and line; the file that does not lex refused by name.
    #[test]
    fn a_crate_that_names_the_root_or_climbs_to_it_is_said_by_its_place() {
        let files: [(&str, &[u8]); 3] = [
            (
                "crates/a/tests/c.rs",
                b"fn f() {\n    let _ = \"../..\";\n}\n",
            ),
            (
                "crates/b/src/lib.rs",
                b"fn r() { Path::new(env!(\"CARGO_MANIFEST_DIR\")).parent(); }\n",
            ),
            ("crates/b/README.md", b"\"../..\""),
        ];
        let (_, rooted) = reads(files, &shape()).expect("read");
        assert_eq!(rooted, ["crates/a/tests/c.rs:2", "crates/b/src/lib.rs:1"]);
        let unlexed: [(&str, &[u8]); 1] = [("crates/a/src/lib.rs", b"fn f() { \"open\n")];
        let refused = reads(unlexed, &shape()).expect_err("refused");
        assert!(
            atomos_error::said(&refused).starts_with("crates/a/src/lib.rs is no Rust"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-CI-485. Technique: equivalence partitioning of a
    /// path -- from the root, from here, climbing within, climbing past
    /// its start, naming nothing. Oracle: a path read without the file
    /// system, as POSIX resolves `.` and `..` lexically.
    #[test]
    fn a_path_is_read_without_the_file_system() {
        for (path, read) in [
            ("/crates/a/./b", "crates/a/b"),
            ("./a/../b", "b"),
            ("../../docs", "../../docs"),
            ("a/../..", ".."),
            (".", "."),
        ] {
            assert_eq!(
                super::normalised(std::path::Path::new(path)),
                read,
                "{path}"
            );
        }
    }

    /// Verifies: REQ-CI-485. Technique: equivalence partitioning -- no
    /// place names the root, two do. Oracle: the first selection's
    /// refusal (M0.27): the reads where none does, else each place named.
    #[test]
    fn a_crate_that_names_the_root_refuses_the_selection_by_its_places() {
        assert_eq!(super::unrooted((read(), Vec::new())).expect("read"), read());
        let refused = super::unrooted((read(), vec!["a.rs:1".to_owned(), "b.rs:2".to_owned()]))
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "a.rs:1, b.rs:2 names the repository's root, or climbs to it: name the paths it \
             reads beneath it, so that a change to one tests it (M0.27)"
        );
    }

    /// Verifies: REQ-CI-484. Technique: equivalence partitioning of the
    /// task's arguments -- none, one, two -- and of its answer: a base had
    /// and cargo not started, no repository, a change of every crate.
    /// Oracle: the task's usage -- the working directory where none is
    /// named, a repository at most -- its failure, said, with 1, and its
    /// answer, `*` for every crate.
    #[test]
    fn the_task_reads_one_repository_at_most_and_fails_where_cargo_cannot_say_its_crates() {
        use std::path::Path;

        assert_eq!(super::root_of(&[]), Some(Path::new(".")));
        assert_eq!(super::root_of(&["r".to_owned()]), Some(Path::new("r")));
        assert_eq!(super::root_of(&["r".to_owned(), "s".to_owned()]), None);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(directory.path(), &["-b", "develop"]);
        let (output, kept) = atomos_output::Output::kept(false);
        let code = super::answered(
            directory.path(),
            None,
            &crate::process::Program::new("/nonexistent/cargo"),
            &output,
        );
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
        assert!(
            kept.status()
                .contains("cargo could not say the workspace's crates"),
            "{}",
            kept.status()
        );
        let code = |code: std::process::ExitCode| format!("{code:?}");
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(
            code(super::main(&["r".to_owned(), "s".to_owned()], &output)),
            code(std::process::ExitCode::from(crate::task::USAGE))
        );
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().display().to_string();
        assert_eq!(
            code(super::main(&[outside], &output)),
            code(std::process::ExitCode::FAILURE)
        );
        assert!(
            kept.status()
                .contains("affected takes the repository at most")
                && kept
                    .status()
                    .contains("the change has no base to compare with"),
            "{}",
            kept.status()
        );
        // A crate of the repository's own, nothing committed: all of it the
        // change, its manifest among what every crate is built with.
        std::fs::write(
            directory.path().join("Cargo.toml"),
            "[package]\nname = \"atomos-affected-fixture\"\nversion = \"0.1.0\"\n\
             edition = \"2024\"\n\n[workspace]\n",
        )
        .expect("written");
        std::fs::create_dir_all(directory.path().join("src")).expect("made");
        std::fs::write(directory.path().join("src/lib.rs"), "").expect("written");
        let (output, kept) = atomos_output::Output::kept(false);
        let answer = super::answered(
            directory.path(),
            None,
            &crate::process::Program::cargo(),
            &output,
        );
        assert_eq!(
            code(answer),
            code(std::process::ExitCode::SUCCESS),
            "{}",
            kept.status()
        );
        assert_eq!(kept.answered(), "*\n");
    }

    /// Verifies: REQ-CI-485. Technique: example -- a workspace of two
    /// crates as cargo says it, the first using the second and a crate of
    /// the registry. Oracle: `cargo metadata`'s form: each crate's
    /// directory from the workspace's root, and the crates of the
    /// workspace it uses alone.
    #[test]
    fn the_members_are_read_from_what_cargo_says() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cargo = directory.path().join("cargo");
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\ncat <<'EOF'\n\
             {\"packages\":[{\"id\":\"a\",\"name\":\"crate-a\",\"version\":\"0.1.0\",\
             \"source\":null,\"manifest_path\":\"/w/crates/a/Cargo.toml\",\"dependencies\":[\
             {\"name\":\"crate-b\"},{\"name\":\"serde\"}]},\
             {\"id\":\"b\",\"name\":\"crate-b\",\"version\":\"0.1.0\",\"source\":null,\
             \"manifest_path\":\"/w/crates/b/Cargo.toml\"}],\
             \"workspace_members\":[\"a\",\"b\"],\"workspace_root\":\"/w\",\
             \"target_directory\":\"/w/target\"}\nEOF\n",
            0o755,
        );
        let members =
            super::members(directory.path(), &crate::process::Program::new(&cargo)).expect("read");
        assert_eq!(
            members,
            Members::from([
                (
                    "crate-a".to_owned(),
                    Member {
                        directory: "crates/a".to_owned(),
                        uses: BTreeSet::from(["crate-b".to_owned()]),
                    }
                ),
                (
                    "crate-b".to_owned(),
                    Member {
                        directory: "crates/b".to_owned(),
                        uses: BTreeSet::new(),
                    }
                ),
            ])
        );
    }

    /// Verifies: REQ-CI-485. Technique: example. Oracle: the first
    /// selection's output -- a crate a line, `*` alone for every crate,
    /// nothing for none.
    #[test]
    fn a_selection_is_said_a_crate_a_line() {
        assert_eq!(said(&Selection::Every), "*\n");
        assert_eq!(said(&crates(&["b", "a"])), "a\nb\n");
        assert_eq!(said(&crates(&[])), "");
        assert_eq!(crate_of("crates/a/x", &shape()), Some("crate-a"));
        assert_eq!(crate_of("crates/ab/x", &shape()), None);
    }

    /// A workspace of `count` crates, each using the crates of `uses` by
    /// their numbers below its own.
    fn generated(uses: &[Vec<usize>]) -> Members {
        uses.iter()
            .enumerate()
            .map(|(number, used)| {
                (
                    format!("crate-{number}"),
                    Member {
                        directory: format!("crates/c{number}"),
                        uses: used
                            .iter()
                            .filter(|each| **each < number)
                            .map(|each| format!("crate-{each}"))
                            .collect(),
                    },
                )
            })
            .collect()
    }

    /// The crates that reach `start` by their uses, it among them: its
    /// reverse dependants, by a search of its own.
    fn dependants(members: &Members, start: &str) -> BTreeSet<String> {
        let mut found: BTreeSet<String> = BTreeSet::from([start.to_owned()]);
        loop {
            let more: Vec<String> = members
                .iter()
                .filter(|(name, member)| {
                    !found.contains(*name) && member.uses.iter().any(|used| found.contains(used))
                })
                .map(|(name, _)| name.clone())
                .collect();
            if more.is_empty() {
                return found;
            }
            found.extend(more);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-485. Technique: property over generated
        /// workspaces of up to twelve crates and their uses, and a change
        /// to one crate's file. Oracle: the crate and its reverse
        /// dependants, by a search of the test's own: exactly those.
        #[test]
        fn a_change_to_a_crate_selects_exactly_it_and_its_reverse_dependants(
            uses in proptest::collection::vec(proptest::collection::vec(0usize..12, 0..4), 1..12),
            pick in 0usize..12,
        ) {
            let members = generated(&uses);
            let chosen = pick % uses.len();
            let changed = vec![format!("crates/c{chosen}/src/lib.rs")];
            let none: Reads = BTreeMap::new();
            prop_assert_eq!(
                reached(&changed, &members, &none),
                Selection::Crates(dependants(&members, &format!("crate-{chosen}")))
            );
        }
    }
}
