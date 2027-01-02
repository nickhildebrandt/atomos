// SPDX-License-Identifier: Apache-2.0

//! What the mutation stage judges in stage 2: each commit of the block on
//! its own, and its verdict's key (the coordinator's ruling of 2026-12-24 on
//! foldq's line: "the commit is the unit judged").
//!
//! **The units.** A block's change since its base is the commits between
//! the base and `HEAD`, oldest first, and the change not yet committed --
//! the working tree against `HEAD`, made a commit of its own for the run
//! ([`units`]). Each unit's change is the core's lines it changed against
//! its parent alone -- a file that moved within the core against the file
//! it was --, so that a fold of seventeen blocks is seventeen
//! changes, each judged within the stage's bound by itself, never one
//! change of all of them; and its mutants are built and tested at the
//! unit's own tree.
//!
//! **The key.** A verdict on a unit counts only while what decided it is
//! unchanged ([`key`]): Git's name of a text that holds
//!
//! - the mutants chosen: each core file the unit changed and the lines of
//!   its new text it changed (`git diff -U0`'s `+<line>,<count>`), which
//!   with the files' text are exactly the mutants `cargo mutants
//!   --in-diff` makes;
//! - the code mutated and the tests that judged it: Git's names of the
//!   trees of each crate the changed files are in and of every crate of
//!   the workspace it depends on, of any kind -- its own tests, its
//!   dependencies' code and their test helpers among them;
//! - what decides how they are built: the workspace's `Cargo.toml`,
//!   `.cargo/config.toml`, `Cargo.lock`, `.cargo/mutants.toml` and
//!   `rust-toolchain.toml` ([`DECIDING`]);
//! - what makes the mutants and how it is run and judged: the version of
//!   cargo-mutants `ci/tools.tsv` pins ([`pinned`]), whose new operators
//!   are new mutants, every argument the stage hands it, and the version
//!   of the stage's rules of what a run's results come to ([`judging`]);
//! - what those crates read from beyond their trees: every path of the
//!   repository the crates' sources name by a path that climbs out of a
//!   directory (`"../../../docs/boot/testd.md"` from a file,
//!   `concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh")` from the
//!   crate), Git's name of what the commit holds there ([`climbing`]) --
//!   the documents, examples and other crates atomos-config's tests read
//!   among them; a path that climbs to the repository's root alone names
//!   all of it.
//!
//! Each is read from the unit's own commit. A rebase or a fold that leaves
//! all of it as it was leaves the key; anything else in it moves the key,
//! and the unit runs again. What is not in the key is what no build and no
//! test of the crates can read by a path they name: a path they build at
//! run time from parts no string holds a climb of -- `join("..")` after
//! `join("..")` -- is the one way past it, which the crates of the core
//! do not take (2026-12-27), and stage 3, which takes no verdict of the record,
//! runs every mutant of the core again.
//!
//! **The record** is the gate's own ([`super::recorded`]): a file the gate
//! names to the stage and keeps where no commit, and no one who writes
//! one, reaches. A unit whose every mutant was caught is written there by
//! its key; a unit whose key is found there is taken as passed and not run
//! again. A key is never said: what is written into the record is what the
//! stage measured, never what a person was told to write.
//!
//! **What a key cannot see.** A unit is judged at its own commit's tree.
//! A later commit of the block that weakens or deletes the tests of an
//! earlier commit's crate, and changes no line of the core, leaves the
//! earlier commit's verdict standing; and a later commit that adds the
//! test an earlier commit's survivor asks for does not clear it -- the
//! earlier commit is mended, or the block cut anew. Stage 3, which runs
//! every mutant of the core at the tip, catches both.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use super::recorded::Key;
use crate::deps::metadata::Metadata;
use crate::process::Program;

/// The files besides the crates' trees that decide a crate's mutants: the
/// workspace's manifest -- its lints, profiles and shared dependencies --
/// cargo's configuration, the versions every crate is built with, the
/// mutants cargo-mutants leaves out, and the toolchain.
pub const DECIDING: [&str; 5] = [
    "Cargo.toml",
    ".cargo/config.toml",
    "Cargo.lock",
    ".cargo/mutants.toml",
    "rust-toolchain.toml",
];

/// How long a question to Git may take.
const ASKED_WITHIN: Duration = Duration::from_mins(5);

/// What the subject of the commit made of the change not yet committed
/// says.
pub const UNCOMMITTED: &str = "the change not yet committed";

/// A unit the stage judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// The commit whose tree is judged.
    pub commit: String,
    /// Its one parent, which its change is measured from.
    pub parent: String,
    /// How a person knows it: its commit's short name and subject, or
    /// [`UNCOMMITTED`].
    pub said: String,
}

/// A file of the core a unit changed, and what of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    /// Its path, from the repository's root.
    pub path: String,
    /// The lines of its new text the change wrote, each as Git's hunk
    /// header says it: its first line and how many, none for a hunk that
    /// only took lines away (its count nought).
    pub lines: Vec<(u64, u64)>,
}

/// Why what decides a change's mutants cannot be told.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undecided {
    /// A changed file in no member's directory: no crate's tests are the
    /// ones its mutants are given.
    #[error(
        "{0} is in no crate of the workspace at the commit, so what decides its mutants cannot be \
         told"
    )]
    Crateless(String),
}

/// Why Git's answer could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// A path Git quoted: one with a character it escapes, which the core's
    /// list never holds.
    #[error("git diff names a path it quoted, {0}, which no file of the core's list is")]
    Quoted(String),
    /// A line that is no line of a diff's header where one is expected.
    #[error("git diff wrote {0:?} where a file's header or a hunk was to come")]
    Line(String),
    /// A commit's record of `git log` out of its form.
    #[error("git log wrote a record out of its form: {0:?}")]
    Logged(String),
}

/// Why a unit or its key could not be told.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Git could not be run.
    #[error("{program} could not be run")]
    Run {
        /// The program, as a person types it.
        program: String,
        /// Why.
        #[source]
        source: atomos_syscall_process::supervision::Error,
    },
    /// Git refused.
    #[error("{program} failed: {said}")]
    Refused {
        /// The program, as a person types it.
        program: String,
        /// What it said.
        said: String,
    },
    /// What Git said could not be read.
    #[error("what git said could not be read")]
    Unread(#[from] Unread),
    /// A commit of the range has more than one parent: its own change is
    /// no one diff.
    #[error(
        "{0} is a merge: the mutation stage judges each commit's change against its one parent, \
         and a merge has no one change -- a block is a line of commits"
    )]
    Merge(String),
    /// A commit of the range has no parent: the repository's first, whose
    /// change has nothing to be measured from.
    #[error(
        "{0} has no parent: the mutation stage judges each commit's change against its one \
         parent, and a first commit has none -- a base is a commit the block parted from"
    )]
    Root(String),
    /// Git named an object as no key is named.
    #[error("git hash-object named the key {0:?}, which is no name of an object")]
    Unnamed(String),
}

/// `git`, with `arguments`, in `root` with `environment`, its standard
/// input `input` where given: what it said on its standard output, where it
/// ended well ([`indexed`], with the repository's own index).
///
/// # Errors
///
/// Git could not be run, or refused.
fn git(
    root: &Path,
    environment: &[(String, String)],
    arguments: &[&str],
    input: Option<String>,
) -> Result<String, Error> {
    indexed(root, environment, None, arguments, input)
}

/// `git`, with `arguments`, in `root` with `environment` -- none of the
/// variables that point Git at another repository, working tree or index
/// ([`crate::repository::LOCATING`]) taken from the caller's environment
/// or from `environment` -- and the index `index` where one is given, its
/// standard input `input` where given: what it said on its standard
/// output, where it ended well.
///
/// # Errors
///
/// Git could not be run, or refused.
fn indexed(
    root: &Path,
    environment: &[(String, String)],
    index: Option<&Path>,
    arguments: &[&str],
    input: Option<String>,
) -> Result<String, Error> {
    let locating = |name: &str| crate::repository::LOCATING.contains(&name);
    let alone = crate::repository::LOCATING.into_iter().fold(
        Program::new("git").args(arguments).current_dir(root),
        Program::env_remove,
    );
    let mut program = environment
        .iter()
        .filter(|(name, _)| !locating(name))
        .fold(alone, |program, (name, value)| program.env(name, value));
    if let Some(index) = index {
        program = program.env("GIT_INDEX_FILE", index);
    }
    if let Some(input) = input {
        program = program.input(input);
    }
    let said = program.output(ASKED_WITHIN).map_err(|source| Error::Run {
        program: program.said(),
        source,
    })?;
    if said.exit.success() {
        Ok(String::from_utf8_lossy(&said.output).into_owned())
    } else {
        Err(Error::Refused {
            program: program.said(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

/// The separator of `git log`'s fields in [`logged`]'s form.
const FIELD: char = '\u{1f}';

/// The separator of `git log`'s records in [`logged`]'s form.
const RECORD: char = '\u{1e}';

/// The form [`logged`] reads, as `git log --format` takes it: the commit,
/// its parents, its short name and subject.
const LOG_FORMAT: &str = "--format=%H%x1f%P%x1f%h %s%x1e";

/// The commits `git log` wrote in the form the stage asks it for -- the
/// commit, its parents, its short name and subject, each apart -- `said`,
/// as units.
///
/// # Errors
///
/// [`Error::Unread`] where a record is out of its form; [`Error::Merge`]
/// where a commit has more than one parent, or none.
pub fn logged(said: &str) -> Result<Vec<Unit>, Error> {
    let mut units = Vec::new();
    for record in said.split(RECORD) {
        let record = record.trim_start_matches('\n');
        if record.is_empty() {
            continue;
        }
        let fields: Vec<&str> = record.split(FIELD).collect();
        let [commit, parents, said] = fields.as_slice() else {
            return Err(Unread::Logged(record.to_owned()).into());
        };
        let parents: Vec<&str> = parents.split_whitespace().collect();
        let parent = match parents.as_slice() {
            [parent] => parent,
            [] => return Err(Error::Root((*commit).to_owned())),
            _ => return Err(Error::Merge((*commit).to_owned())),
        };
        units.push(Unit {
            commit: (*commit).to_owned(),
            parent: (*parent).to_owned(),
            said: (*said).to_owned(),
        });
    }
    Ok(units)
}

/// The units of the change since `base` in the checkout at `root`: each
/// commit after `base` to `HEAD`, oldest first, then the change not yet
/// committed where the working tree holds one -- made a commit of its own,
/// its parent `HEAD`, through an index of its own in `scratch`, so that the
/// checkout's own index is never written.
///
/// # Errors
///
/// Git could not say the range or write the working tree; a commit of the
/// range is a merge.
pub fn units(
    root: &Path,
    environment: &[(String, String)],
    base: &str,
    scratch: &Path,
) -> Result<Vec<Unit>, Error> {
    let range = format!("{base}..HEAD");
    let mut units = logged(&git(
        root,
        environment,
        &["log", "--reverse", "--topo-order", LOG_FORMAT, &range, "--"],
        None,
    )?)?;
    let head = git(root, environment, &["rev-parse", "--verify", "HEAD"], None)?
        .trim()
        .to_owned();
    let tree = worktree(root, environment, scratch)?;
    let committed = git(
        root,
        environment,
        &["rev-parse", "--verify", "HEAD^{tree}"],
        None,
    )?;
    if tree != committed.trim() {
        let commit = git(
            root,
            environment,
            &[
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "commit-tree",
                &tree,
                "-p",
                &head,
                "-m",
                UNCOMMITTED,
            ],
            None,
        )?;
        units.push(Unit {
            commit: commit.trim().to_owned(),
            parent: head,
            said: UNCOMMITTED.to_owned(),
        });
    }
    Ok(units)
}

/// Git's name of the tree the working tree at `root` holds -- every file
/// but those `.gitignore` names, each as it is now -- written through an
/// index of its own in `scratch`, begun from `HEAD`'s tree with no file's
/// times in it, so that every file is read again: an index copied from the
/// checkout's would carry the times it was written at, by which Git takes
/// a file changed in the same second as unchanged (gitformat-index(5),
/// "racy Git") -- found by this module's tests.
///
/// # Errors
///
/// Git could not be asked.
pub fn worktree(
    root: &Path,
    environment: &[(String, String)],
    scratch: &Path,
) -> Result<String, Error> {
    let index = Some(scratch.join("index"));
    let index = index.as_deref();
    indexed(root, environment, index, &["read-tree", "HEAD"], None)?;
    indexed(root, environment, index, &["add", "--all", "--", "."], None)?;
    Ok(indexed(root, environment, index, &["write-tree"], None)?
        .trim()
        .to_owned())
}

/// The change `unit` made of the core's `paths`, as `git diff` writes it
/// with `arguments` before the paths, in the checkout at `root`. A file
/// that was of the core at the unit's parent and moved within it is read
/// against the file it was ([`moved`]): its change is the lines the unit
/// wrote, not the whole of it. A file that is of the core only since it
/// moved is new to it, and all of it is its change.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub fn change(
    root: &Path,
    environment: &[(String, String)],
    unit: &Unit,
    paths: &[&str],
    arguments: &[&str],
) -> Result<String, Error> {
    let moved = moved(root, environment, unit, paths)?;
    let mut words = vec!["diff", "--no-ext-diff", "--no-color"];
    if moved.is_empty() {
        words.push("--no-renames");
    } else {
        words.extend(RENAMES);
    }
    words.extend_from_slice(arguments);
    words.extend([unit.parent.as_str(), unit.commit.as_str(), "--"]);
    words.extend_from_slice(paths);
    words.extend(moved.iter().map(String::as_str));
    git(root, environment, &words, None)
}

/// Git told to pair a file taken away with the added one it went to,
/// however many there are: at least half of its lines the same, Git's own
/// measure, said so that no configuration of a person's moves it.
const RENAMES: [&str; 2] = ["--find-renames=50%", "-l0"];

/// The files `unit` moved within the core, each by the path it had: of the
/// core by the list its parent holds, gone from `paths`, and paired by Git
/// with a file of `paths`. None where the parent holds no list, or one out
/// of its form: every file is then read whole, the stricter way.
///
/// # Errors
///
/// Git could not be asked, or refused the comparison.
fn moved(
    root: &Path,
    environment: &[(String, String)],
    unit: &Unit,
    paths: &[&str],
) -> Result<Vec<String>, Error> {
    let list = format!("{}:{}", unit.parent, super::CORE);
    let before = match git(root, environment, &["show", &list], None) {
        Ok(text) => text,
        Err(Error::Refused { .. }) => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let now: BTreeSet<&str> = paths.iter().copied().collect();
    let gone: BTreeSet<&str> = super::core(&before)
        .unwrap_or_default()
        .into_iter()
        .filter(|path| !now.contains(path))
        .collect();
    if gone.is_empty() {
        return Ok(Vec::new());
    }
    let mut words = vec!["diff", "--name-status", "-z", "--diff-filter=R"];
    words.extend(RENAMES);
    words.extend([unit.parent.as_str(), unit.commit.as_str(), "--"]);
    words.extend_from_slice(paths);
    words.extend(gone.iter().copied());
    let said = git(root, environment, &words, None)?;
    // A record a pair: how alike they are, the old path, the new one.
    let fields: Vec<&str> = said.split_terminator('\0').collect();
    Ok(fields
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|[_, was, is]| gone.contains(was) && now.contains(is))
        .map(|[_, was, _]| (*was).to_owned())
        .collect())
}

/// The files a diff written with `-U0 --no-prefix` changed, and the lines
/// of each one's new text it wrote, in its order; a file the diff took
/// away named by its old path, with the lines nought of its hunks. A
/// file's header is read from its `diff --git` line to its first hunk, so
/// that a line a hunk took away or wrote is never read as one, whatever it
/// begins with.
///
/// # Errors
///
/// [`Unread`]: a path Git quoted, a path of nothing, a binary file, a hunk
/// of no file, or a hunk's header out of its form.
pub fn selected(diff: &str) -> Result<Vec<Changed>, Unread> {
    let mut files: Vec<Changed> = Vec::new();
    // Within a file's header: the old path its `---` named, and whether
    // its `+++` named the file the hunks after it are of.
    let mut header: Option<(Option<&str>, bool)> = None;
    let mut hunks_of: Option<usize> = None;
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            header = Some((None, false));
            hunks_of = None;
        } else if let Some(said) = line.strip_prefix("@@ ") {
            let unread = || Unread::Line(line.to_owned());
            let lines = hunk(said).ok_or_else(unread)?;
            header = None;
            hunks_of
                .and_then(|index| files.get_mut(index))
                .ok_or_else(unread)?
                .lines
                .push(lines);
        } else if let Some((old, named)) = header.as_mut() {
            if let Some(path) = line.strip_prefix("--- ") {
                *old = Some(path);
            } else if let Some(path) = line.strip_prefix("+++ ") {
                let path = match (path, *old) {
                    ("/dev/null", Some(old)) => old,
                    (path, _) => path,
                };
                if path.starts_with('"') {
                    return Err(Unread::Quoted(path.to_owned()));
                }
                if path.is_empty() || *named {
                    return Err(Unread::Line(line.to_owned()));
                }
                *named = true;
                hunks_of = Some(files.len());
                files.push(Changed {
                    path: path.to_owned(),
                    lines: Vec::new(),
                });
            } else if line.starts_with("Binary files ") {
                return Err(Unread::Line(line.to_owned()));
            }
        }
        // Anything else is a line of a hunk, or of a header no file's.
    }
    Ok(files)
}

/// The new text's first line and count a hunk's header after its `@@ `
/// says -- `-<a>[,<b>] +<c>[,<d>] @@`, a count left out being one.
fn hunk(header: &str) -> Option<(u64, u64)> {
    let mut words = header.split(' ');
    let _old = words.next()?.strip_prefix('-')?;
    let new = words.next()?.strip_prefix('+')?;
    if words.next() != Some("@@") {
        return None;
    }
    let figure = |text: &str| -> Option<u64> {
        let read: u64 = text.parse().ok()?;
        (read.to_string() == text).then_some(read)
    };
    match new.split_once(',') {
        Some((first, count)) => Some((figure(first)?, figure(count)?)),
        None => Some((figure(new)?, 1)),
    }
}

/// A crate of the workspace, and the trees its mutants are decided by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closure {
    /// Its package's name.
    pub name: String,
    /// Its directory, from the repository's root.
    pub directory: String,
    /// Its directory and those of every crate of the workspace it depends
    /// on, of any kind, from the repository's root; its own first, the
    /// others in their order.
    pub trees: Vec<String>,
}

/// Every member of the workspace `workspace`, whose root is `root`, with
/// its closure, in the order of the members.
#[must_use]
pub fn closures(workspace: &Metadata, root: &Path) -> Vec<Closure> {
    let directory = |id: &str| {
        workspace.package(id).and_then(|package| {
            Path::new(&package.manifest_path)
                .parent()
                .and_then(|parent| parent.strip_prefix(root).ok())
                .map(|relative| relative.to_string_lossy().into_owned())
        })
    };
    let edges: BTreeMap<&str, Vec<&str>> = workspace
        .resolve
        .nodes
        .iter()
        .filter(|node| workspace.is_member(&node.id))
        .map(|node| {
            let members = node
                .deps
                .iter()
                .map(|edge| edge.pkg.as_str())
                .filter(|id| workspace.is_member(id))
                .collect();
            (node.id.as_str(), members)
        })
        .collect();
    workspace
        .workspace_members
        .iter()
        .filter_map(|id| {
            let own = directory(id)?;
            let mut seen = BTreeSet::from([id.as_str()]);
            let mut waiting = VecDeque::from([id.as_str()]);
            let mut trees = vec![own.clone()];
            while let Some(next) = waiting.pop_front() {
                for dependency in edges.get(next).into_iter().flatten() {
                    if seen.insert(dependency) {
                        waiting.push_back(dependency);
                        trees.extend(directory(dependency));
                    }
                }
            }
            trees[1..].sort();
            Some(Closure {
                name: workspace.package(id)?.name.clone(),
                directory: own,
                trees,
            })
        })
        .collect()
}

/// The trees the mutants of `changed` are decided by, from `closures`: the
/// closure of each crate a changed file is in -- the member whose
/// directory holds it deepest -- together, each once, in their order.
///
/// # Errors
///
/// [`Undecided::Crateless`] for a changed file in no member's directory:
/// what decides its mutants cannot be told.
pub fn deciding_trees(closures: &[Closure], changed: &[Changed]) -> Result<Vec<String>, Undecided> {
    let mut trees = BTreeSet::new();
    for file in changed {
        let owner = closures
            .iter()
            .filter(|closure| file.path.starts_with(&format!("{}/", closure.directory)))
            .max_by_key(|closure| closure.directory.len())
            .ok_or_else(|| Undecided::Crateless(file.path.clone()))?;
        trees.extend(owner.trees.iter().cloned());
    }
    Ok(trees.into_iter().collect())
}

/// The paths of the repository the sources at `revision` name by a path
/// that climbs out of their directory, as `git grep -z -o` wrote them --
/// `<revision>:<file>`, a NUL, and the path from its opening quote, a line
/// each: each path taken from the file's own directory, where `include_str!`
/// reads from, and from its crate's -- the tree of `trees` that holds the
/// file deepest -- where a test runs and where `env!("CARGO_MANIFEST_DIR")`
/// names, a `/` before the climb then, or `{}/` where `format!` puts it
/// there -- what follows a `{` within the path is left out, the directory
/// before it named whole. Each that stays in the repository
/// and lies outside `trees` is named, the repository's root itself (`""`)
/// where a path climbs to it alone. A line out of that form names the
/// root: what a source reads cannot be told, so it may be anything.
#[must_use]
pub fn climbing(said: &str, revision: &str, trees: &[String]) -> BTreeSet<String> {
    let prefix = format!("{revision}:");
    let mut named = BTreeSet::new();
    for line in said.lines() {
        let Some((file, path)) = line
            .split_once('\0')
            .and_then(|(name, path)| Some((name.strip_prefix(&prefix)?, path.strip_prefix('"')?)))
        else {
            named.insert(String::new());
            continue;
        };
        let directory = file.rsplit_once('/').map_or("", |(directory, _)| directory);
        let owner = trees
            .iter()
            .filter(|tree| file.starts_with(&format!("{tree}/")))
            .max_by_key(|tree| tree.len());
        // `format!("{}/../..", env!("CARGO_MANIFEST_DIR"))`: the crate's.
        let path = path
            .strip_prefix('{')
            .and_then(|path| path.split_once('}'))
            .map_or(path, |(_, path)| path);
        let (path, bases) = match path.strip_prefix('/') {
            Some(path) => (path, vec![owner.map_or(directory, String::as_str)]),
            None => (
                path,
                [Some(directory), owner.map(String::as_str)]
                    .into_iter()
                    .flatten()
                    .collect(),
            ),
        };
        named.extend(bases.into_iter().filter_map(|base| resolved(base, path)));
    }
    named.retain(|path| {
        !trees
            .iter()
            .any(|tree| path == tree || path.starts_with(&format!("{tree}/")))
    });
    named
}

/// `path` taken from the directory `base`, both from the repository's
/// root, `.` and `..` resolved by their names alone: none where it climbs
/// out of the repository.
fn resolved(base: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// The program that makes the mutants, as the host's tools name it.
pub const MUTANTS: &str = "cargo-mutants";

/// The version the host's tools list `tools` pins [`MUTANTS`] at, read by
/// the list's one reader ([`crate::tools::read`]): `-` where no row names
/// it, or the list is out of its form, so that no verdict is kept or taken
/// by a version nobody can say.
#[must_use]
pub fn pinned(tools: &str) -> String {
    crate::tools::read(tools)
        .ok()
        .and_then(|tools| tools.into_iter().find(|tool| tool.name == MUTANTS))
        .and_then(|tool| tool.version)
        .unwrap_or_else(|| "-".to_owned())
}

/// How the stage judges a unit's mutants, as its key holds it: the
/// arguments it hands cargo-mutants -- its change's file, its shard of the
/// mutants and its results' directory written as what they stand for,
/// which differ from run to run and copy to copy, and decide nothing; the
/// copy's share of the processors (`--jobserver-tasks`) as it is, as it
/// can decide how long a mutant's tests take -- and the version of its
/// rules of what a run's results come to ([`super::JUDGING`]).
#[must_use]
pub fn judging() -> [(&'static str, String, String); 2] {
    let arguments = super::arguments(
        &super::Scope::Changed {
            base: String::new(),
        },
        &[],
        Path::new("<change>"),
        super::Part { index: 0, count: 1 },
        Path::new("<results>"),
    );
    let arguments: Vec<String> = arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    [
        ("run", "arguments".to_owned(), arguments.join(" ")),
        ("run", "judging".to_owned(), super::JUDGING.to_string()),
    ]
}

/// The text a key is Git's name of: a line each for each file `changed`
/// and its lines, each of `objects` -- a path and Git's name of what the
/// revision holds there, `-` for nothing -- under its kind.
#[must_use]
pub fn key_text(changed: &[Changed], objects: &[(&str, String, String)]) -> String {
    let mut text = String::new();
    for file in changed {
        let lines: Vec<String> = file
            .lines
            .iter()
            .map(|(first, count)| format!("{first},{count}"))
            .collect();
        let _ = writeln!(text, "change\t{}\t{}", file.path, lines.join(" "));
    }
    for (kind, path, object) in objects {
        let _ = writeln!(text, "{kind}\t{path}\t{object}");
    }
    text
}

/// The key of a verdict on the mutants of `changed` at `revision` in the
/// checkout at `root`, their crates' closures `trees` (module
/// documentation, "The key").
///
/// # Errors
///
/// Git could not be asked, refused, or named the key as no object.
pub fn key(
    root: &Path,
    environment: &[(String, String)],
    revision: &str,
    trees: &[String],
    changed: &[Changed],
) -> Result<Key, Error> {
    let mut asked: Vec<(&str, String)> = trees.iter().map(|tree| ("tree", tree.clone())).collect();
    asked.extend(DECIDING.iter().map(|file| ("file", (*file).to_owned())));
    if !trees.is_empty() {
        // `git grep` ends 1 where nothing matched: none named.
        let mut words = vec![
            "grep",
            "-I",
            "-z",
            "-o",
            "-E",
            "\"(\\{[A-Za-z0-9_]*\\})?/?\\.\\./[A-Za-z0-9_./-]*",
            revision,
            "--",
        ];
        words.extend(trees.iter().map(String::as_str));
        let named = match git(root, environment, &words, None) {
            Ok(said) => said,
            Err(Error::Refused { said, .. }) if said.is_empty() => String::new(),
            Err(error) => return Err(error),
        };
        asked.extend(
            climbing(&named, revision, trees)
                .into_iter()
                .map(|path| ("named", path)),
        );
    }
    let mut input = String::new();
    for (_, path) in &asked {
        let _ = writeln!(input, "{revision}:{path}");
    }
    let said = git(
        root,
        environment,
        &["cat-file", "--batch-check=%(objectname)"],
        Some(input),
    )?;
    let answers: Vec<&str> = said.lines().collect();
    let objects: Vec<(&str, String, String)> = asked
        .iter()
        .zip(answers.iter().chain(std::iter::repeat(&"")))
        .filter_map(|((kind, path), answer)| {
            let object = if answer.ends_with(" missing") || answer.is_empty() {
                "-".to_owned()
            } else {
                (*answer).to_owned()
            };
            // A path a source names that the revision does not hold is no
            // file it reads from the repository: no line of the key.
            (*kind != "named" || object != "-").then(|| (*kind, path.clone(), object))
        })
        .collect();
    // The program that makes the mutants, at the version the host's tools
    // pin at the revision, and how the stage runs it.
    let tools = match git(
        root,
        environment,
        &[
            "cat-file",
            "-p",
            &format!("{revision}:{}", atomos_conformance::tools::LIST),
        ],
        None,
    ) {
        // A revision whose tools list is not there pins no version.
        Err(Error::Refused { .. }) => String::new(),
        said => said?,
    };
    let mut objects = objects;
    objects.push(("tool", MUTANTS.to_owned(), pinned(&tools)));
    objects.extend(judging());
    let named = git(
        root,
        environment,
        &["hash-object", "--stdin"],
        Some(key_text(changed, &objects)),
    )?;
    let named = named.trim();
    Key::read(named).ok_or_else(|| Error::Unnamed(named.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Changed, Closure, Error, UNCOMMITTED, Undecided, Unit, Unread, change, climbing, closures,
        deciding_trees, judging, key, key_text, logged, pinned, selected, units,
    };
    use crate::deps::metadata;

    /// Git asked `arguments` in `root`, held to succeed: what it said.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::command("git")
            .args(arguments)
            .current_dir(root)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "{arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// `files` written in the repository at `root` -- each its path and
    /// text -- and committed with `message`: the commit's name.
    fn committed(root: &Path, files: &[(&str, &str)], message: &str) -> String {
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(&path, text).expect("written");
        }
        git(root, &["add", "--all"]);
        git(
            root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=",
                "commit",
                "-qm",
                message,
            ],
        );
        git(root, &["rev-parse", "HEAD"])
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of a
    /// diff's files -- one changed, one added, one taken away, a hunk that
    /// only took lines away, a count left out, a mode changed alone, lines
    /// of a hunk that look like a header -- and of what is out of its form:
    /// a quoted path, a path of nothing or two, a binary file, a hunk of
    /// no file, a header out of its form. Oracle: git-diff(1)'s unified format with `-U0`, a
    /// hunk's `+<line>[,<count>]` its new text's lines, a count left out
    /// being one.
    #[test]
    fn a_diff_s_files_and_the_lines_it_wrote_are_read() {
        let diff = "diff --git crates/a/src/x.rs crates/a/src/x.rs\n\
                    index 1111111..2222222 100644\n\
                    --- crates/a/src/x.rs\n\
                    +++ crates/a/src/x.rs\n\
                    @@ -3 +3 @@ fn one() {\n\
                    -    1\n\
                    +    2\n\
                    @@ -10,2 +9,0 @@\n\
                    -a\n\
                    -b\n\
                    @@ -20,0 +19,4 @@\n\
                    +c\n\
                    diff --git crates/a/src/new.rs crates/a/src/new.rs\n\
                    new file mode 100644\n\
                    --- /dev/null\n\
                    +++ crates/a/src/new.rs\n\
                    @@ -0,0 +1,2 @@\n\
                    +x\n\
                    diff --git crates/a/src/gone.rs crates/a/src/gone.rs\n\
                    deleted file mode 100644\n\
                    --- crates/a/src/gone.rs\n\
                    +++ /dev/null\n\
                    @@ -1,5 +0,0 @@\n\
                    -y\n\
                    --- not a header\n\
                    +++ nor this\n\
                    -Binary files are a line too\n\
                    diff --git crates/a/x crates/a/x\n\
                    old mode 100644\n\
                    new mode 100755\n";
        assert_eq!(
            selected(diff),
            Ok(vec![
                Changed {
                    path: "crates/a/src/x.rs".to_owned(),
                    lines: vec![(3, 1), (9, 0), (19, 4)],
                },
                Changed {
                    path: "crates/a/src/new.rs".to_owned(),
                    lines: vec![(1, 2)],
                },
                Changed {
                    path: "crates/a/src/gone.rs".to_owned(),
                    lines: vec![(0, 0)],
                },
            ])
        );
        assert_eq!(selected(""), Ok(Vec::new()));
        assert_eq!(selected("+++ x\nBinary files x\n"), Ok(Vec::new()));
        assert_eq!(
            selected("diff --git x x\n--- \"a b\"\n+++ \"a b\"\n"),
            Err(Unread::Quoted("\"a b\"".to_owned()))
        );
        for wrong in [
            "@@ -1 +1 @@\n",
            "diff --git x x\n+++ x\n@@ -1 +1 @@\ndiff --git y y\n@@ -1 +1 @@\n",
            "diff --git x x\n+++ \n",
            "diff --git x x\n+++ x\n+++ y\n",
            "diff --git x x\n+++ x\nBinary files a and b differ\n",
            "diff --git x x\n+++ x\n@@ -1 +1\n",
            "diff --git x x\n+++ x\n@@ 1 +1 @@\n",
            "diff --git x x\n+++ x\n@@ -1 1 @@\n",
            "diff --git x x\n+++ x\n@@ -1 +01 @@\n",
            "diff --git x x\n+++ x\n@@ -1 +1,x @@\n",
            "diff --git x x\n+++ x\n@@ -1\n",
        ] {
            assert!(matches!(selected(wrong), Err(Unread::Line(_))), "{wrong:?}");
        }
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of `git
    /// log`'s records -- two commits, a merge, a first commit, a record out
    /// of its form. Oracle: the form the module
    /// asks Git for; a merge or a commit of no parent has no one change.
    #[test]
    fn git_log_s_records_are_the_units() {
        let said = "\naaa\u{1f}ppp\u{1f}aaa1 feat: one\u{1e}\n\
                    bbb\u{1f}aaa\u{1f}bbb1 fix: two\u{1e}\n";
        let read = logged(said).expect("read");
        assert_eq!(
            read,
            [
                Unit {
                    commit: "aaa".to_owned(),
                    parent: "ppp".to_owned(),
                    said: "aaa1 feat: one".to_owned(),
                },
                Unit {
                    commit: "bbb".to_owned(),
                    parent: "aaa".to_owned(),
                    said: "bbb1 fix: two".to_owned(),
                },
            ]
        );
        assert!(matches!(
            logged("ccc\u{1f}p q\u{1f}c\u{1e}"),
            Err(Error::Merge(commit)) if commit == "ccc"
        ));
        assert!(matches!(
            logged("ccc\u{1f}\u{1f}c\u{1e}"),
            Err(Error::Root(commit)) if commit == "ccc"
        ));
        assert!(matches!(
            logged("ccc\u{1f}p\u{1e}"),
            Err(Error::Unread(Unread::Logged(_)))
        ));
    }

    /// Verifies: REQ-CI-6101. Technique: equivalence partitioning of a path
    /// a source names -- from its file's directory, from its crate's, from
    /// the crate's by `CARGO_MANIFEST_DIR` (a `/` first), to a file, to a
    /// directory, back into the crates' trees, to the root alone, out of
    /// the repository, through `.` or `..`; a line out of its form. Oracle:
    /// the module's key -- what the crates read beyond their trees, by a
    /// path that climbs out of them, and the whole repository where what
    /// is read cannot be told.
    #[test]
    fn a_path_that_climbs_out_of_a_crate_names_what_it_reads() {
        let trees = ["crates/a".to_owned(), "crates/b".to_owned()];
        let named = |lines: &[&str]| -> Vec<String> {
            let said = lines
                .iter()
                .fold(String::new(), |said, line| said + "HEAD:" + line + "\n");
            climbing(&said, "HEAD", &trees).into_iter().collect()
        };
        assert_eq!(
            named(&["crates/a/tests/t.rs\0\"../../../docs/boot/testd.md"]),
            ["docs/boot/testd.md"]
        );
        // From the crate's directory, where a test runs: a sibling crate.
        assert_eq!(
            named(&["crates/a/src/x/y.rs\0\"../c/data/k.asc"]),
            ["crates/c/data/k.asc"]
        );
        assert_eq!(
            named(&["crates/a/src/lib.rs\0\"/../../ci/a.sh"]),
            ["ci/a.sh"]
        );
        assert_eq!(
            named(&["crates/a/src/lib.rs\0\"/../../samples/"]),
            ["samples"]
        );
        assert_eq!(
            named(&["crates/a/tests/t.rs\0\"{}/../../fuzz/seeds/"]),
            ["fuzz/seeds"]
        );
        // Written in two, so that the repository's move, which writes each
        // climb to a place of its own anew, leaves the case as it is.
        assert_eq!(named(&[concat!("crates/a/src/lib.rs\0\"/..", "/..")]), [""]);
        assert_eq!(
            named(&["crates/a/src/lib.rs\0\"/../b/tests/x"]),
            Vec::<String>::new()
        );
        assert_eq!(
            named(&["crates/a/src/lib.rs\0\"/../../../x"]),
            Vec::<String>::new()
        );
        assert_eq!(
            named(&["crates/a/src/lib.rs\0\"/../../docs/./x"]),
            ["docs/x"]
        );
        assert_eq!(named(&["crates/a/src/lib.rs\0\"/../../docs/../ci"]), ["ci"]);
        assert_eq!(named(&["crates/a/src/lib.rs\0\"/../c/x"]), ["crates/c/x"]);
        // A line Git did not write so: the whole repository.
        assert_eq!(named(&["crates/a/src/lib.rs:\"/../c/x"]), [""]);
        assert_eq!(
            climbing("OTHER:crates/a/x.rs\0\"../x\n", "HEAD", &trees),
            [String::new()].into()
        );
        assert_eq!(
            climbing("HEAD:crates/a/x.rs\0../x\n", "HEAD", &trees),
            [String::new()].into()
        );
        assert!(climbing("", "HEAD", &trees).is_empty());
    }

    /// The fixture's workspace: `a` depends on `b`, `c` on nothing, and a
    /// registry crate that is no member.
    fn workspace() -> metadata::Metadata {
        let package = |name: &str, source: &str| {
            format!(
                r#"{{"id": "{name} 1", "name": "{name}", "version": "0.1.0", "source": {source},
                     "manifest_path": "/r/crates/{name}/Cargo.toml"}}"#
            )
        };
        let text = format!(
            r#"{{"packages": [{}, {}, {}, {}], "workspace_members": ["a 1", "b 1", "c 1"],
                "resolve": {{"nodes": [
                {{"id": "a 1", "deps": [{{"pkg": "b 1", "name": "b", "dep_kinds": [{{"kind": null}}]}}, {{"pkg": "serde 1", "name": "serde", "dep_kinds": [{{"kind": null}}]}}]}},
                {{"id": "b 1"}}, {{"id": "c 1"}}, {{"id": "serde 1"}}
            ]}}}}"#,
            package("a", "null"),
            package("b", "null"),
            package("c", "null"),
            package("serde", r#""registry""#),
        );
        metadata::read(text.as_bytes()).expect("the fixture's form")
    }

    /// Verifies: REQ-CI-6101, REQ-CI-328. Technique: equivalence
    /// partitioning of the files a change holds -- in a crate with
    /// dependencies, in one without, in two, none, one in no crate. Oracle: the module's
    /// key -- each crate's own tree and its members' closure, once each.
    #[test]
    fn a_change_is_decided_by_its_crates_closures() {
        let closures = closures(&workspace(), Path::new("/r"));
        assert_eq!(
            closures,
            [
                Closure {
                    name: "a".to_owned(),
                    directory: "crates/a".to_owned(),
                    trees: vec!["crates/a".to_owned(), "crates/b".to_owned()],
                },
                Closure {
                    name: "b".to_owned(),
                    directory: "crates/b".to_owned(),
                    trees: vec!["crates/b".to_owned()],
                },
                Closure {
                    name: "c".to_owned(),
                    directory: "crates/c".to_owned(),
                    trees: vec!["crates/c".to_owned()],
                },
            ]
        );
        let changed = |paths: &[&str]| -> Vec<Changed> {
            paths
                .iter()
                .map(|path| Changed {
                    path: (*path).to_owned(),
                    lines: Vec::new(),
                })
                .collect()
        };
        assert_eq!(
            deciding_trees(&closures, &changed(&["crates/a/src/x.rs"])),
            Ok(vec!["crates/a".to_owned(), "crates/b".to_owned()])
        );
        assert_eq!(
            deciding_trees(
                &closures,
                &changed(&["crates/b/src/y.rs", "crates/c/src/z.rs"])
            ),
            Ok(vec!["crates/b".to_owned(), "crates/c".to_owned()])
        );
        assert_eq!(deciding_trees(&closures, &[]), Ok(Vec::new()));
        // A file in no member's directory: what decides it cannot be told.
        assert_eq!(
            deciding_trees(
                &closures,
                &changed(&["crates/a/src/x.rs", "crates/ab/src/x.rs"])
            ),
            Err(Undecided::Crateless("crates/ab/src/x.rs".to_owned()))
        );
        assert_eq!(
            deciding_trees(&[], &changed(&["ci/x.rs"])),
            Err(Undecided::Crateless("ci/x.rs".to_owned()))
        );
    }

    /// Verifies: REQ-CI-6101. Technique: specification of the key's text.
    /// Oracle: the module's definition -- a change line a file, its lines;
    /// a line each object, its kind, path and Git's name of it.
    #[test]
    fn a_key_s_text_holds_the_change_and_each_object() {
        let changed = [Changed {
            path: "crates/a/src/x.rs".to_owned(),
            lines: vec![(3, 1), (9, 0)],
        }];
        assert_eq!(
            key_text(
                &changed,
                &[
                    ("tree", "crates/a".to_owned(), "1111".to_owned()),
                    ("file", "Cargo.lock".to_owned(), "-".to_owned()),
                ]
            ),
            "change\tcrates/a/src/x.rs\t3,1 9,0\ntree\tcrates/a\t1111\nfile\tCargo.lock\t-\n"
        );
        assert_eq!(key_text(&[], &[]), "");
    }

    /// Verifies: REQ-CI-6101. Technique: specification of how the stage
    /// runs and judges a unit, as its key holds it. Oracle: the arguments a
    /// copy hands cargo-mutants ([`super::super::arguments`]) -- every one
    /// that decides, the copy's share of the processors among them, the
    /// change's file, shard and results written as what they stand for --
    /// and the version of the stage's rules ([`super::super::JUDGING`]): a
    /// change of either moves every key.
    #[test]
    fn the_key_holds_every_argument_the_stage_hands_cargo_mutants_and_its_rules() {
        let [arguments, rules] = judging();
        assert_eq!(
            arguments,
            (
                "run",
                "arguments".to_owned(),
                "mutants --in-place --workspace --in-diff <change> --shard 0/1 --sharding \
                 round-robin --no-shuffle --timeout-multiplier 5 --jobserver-tasks 2 --output \
                 <results>"
                    .to_owned()
            )
        );
        assert_eq!(
            rules,
            (
                "run",
                "judging".to_owned(),
                super::super::JUDGING.to_string()
            )
        );
    }

    /// Verifies: REQ-CI-6101. Technique: partition of the host's tools list
    /// -- cargo-mutants' row, none, a row cut short. Oracle: ci/tools.tsv's
    /// columns, the kind, the name, the version.
    #[test]
    fn the_key_holds_the_version_cargo_mutants_is_pinned_at() {
        assert_eq!(
            pinned("# a comment\ncargo\tcargo-mutants\t27.1.0\tmutation\tx.rs\twhy\n"),
            "27.1.0"
        );
        assert_eq!(pinned("cargo\tother\t1\tmutation\tx.rs\twhy\n"), "-");
        // A list out of its form says no version, whatever its rows name.
        assert_eq!(pinned("cargo\tcargo-mutants\n"), "-");
        assert_eq!(
            pinned("cargo\tcargo-mutants\t27.1.0\tmutation\tx.rs\twhy\nno row\n"),
            "-"
        );
        assert_eq!(pinned(""), "-");
    }

    /// Verifies: REQ-CI-6101, REQ-CI-328. Technique: metamorphic -- one
    /// change's key at commits that change, each, one thing beside it:
    /// what the crates read nothing of, another crate, what they read,
    /// their tests, the lock, another tool's pin, cargo-mutants' pin, the
    /// change's own lines. Oracle: the ruling of 2026-12-24 --
    /// a verdict counts only while the mutated code and the tests that
    /// judged it are unchanged; the key moves with anything that decides
    /// the mutants, and with nothing else.
    #[test]
    fn a_key_holds_while_what_decides_the_verdict_is_unchanged() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let first = committed(
            root,
            &[
                ("Cargo.toml", "[workspace]\n"),
                ("Cargo.lock", "version = 4\n"),
                ("crates/a/src/lib.rs", "pub fn one() -> u8 { 1 }\n"),
                (
                    "crates/a/tests/t.rs",
                    "const D: &str = include_str!(\"../../../docs/a.md\");\n",
                ),
                ("crates/c/src/lib.rs", ""),
                ("docs/a.md", "read\n"),
                ("docs/b.md", "not read\n"),
                (
                    "ci/tools.tsv",
                    "cargo\tcargo-mutants\t27.1.0\tmutation\tx.rs\twhy\ncargo\tother\t1\tmutation\tx.rs\twhy\n",
                ),
            ],
            "the first",
        );
        let trees = ["crates/a".to_owned()];
        let changed = vec![Changed {
            path: "crates/a/src/lib.rs".to_owned(),
            lines: vec![(1, 1)],
        }];
        let keyed = |revision: &str, changed: &[Changed]| {
            key(root, &[], revision, &trees, changed).expect("a key")
        };
        let at_first = keyed(&first, &changed);
        assert_eq!(at_first.as_text().len(), 40);
        for (files, holds) in [
            (&[("docs/b.md", "changed\n")][..], true),
            (&[("crates/c/src/lib.rs", "changed")], true),
            (&[("docs/a.md", "changed\n")], false),
            (
                &[(
                    "crates/a/tests/t.rs",
                    "const D: &str = include_str!(\"../../../docs/a.md\"); // x\n",
                )],
                false,
            ),
            (&[("Cargo.lock", "version = 4\n# x\n")], false),
            (
                &[(
                    "ci/tools.tsv",
                    "cargo\tcargo-mutants\t27.1.0\tmutation\tx.rs\twhy\ncargo\tother\t2\tmutation\tx.rs\twhy\n",
                )],
                true,
            ),
            (
                &[(
                    "ci/tools.tsv",
                    "cargo\tcargo-mutants\t27.2.0\tmutation\tx.rs\twhy\ncargo\tother\t1\tmutation\tx.rs\twhy\n",
                )],
                false,
            ),
        ] {
            let commit = committed(root, files, "one thing beside");
            assert_eq!(keyed(&commit, &changed) == at_first, holds, "{files:?}");
            git(root, &["reset", "-q", "--hard", &first]);
        }
        let other = vec![Changed {
            path: "crates/a/src/lib.rs".to_owned(),
            lines: vec![(1, 2)],
        }];
        assert_ne!(keyed(&first, &other), at_first);
        // A revision whose tools list is not there: keyed still, and not as
        // one that pins cargo-mutants.
        std::fs::remove_file(root.join("ci/tools.tsv")).expect("removed");
        let untooled = committed(root, &[], "no tools list");
        assert_ne!(keyed(&untooled, &changed), at_first);
        git(root, &["reset", "-q", "--hard", &first]);
        // A crate whose sources name nothing beyond it, and no crate at
        // all: keys still, of what there is.
        assert_ne!(
            key(root, &[], &first, &["crates/c".to_owned()], &changed).expect("a key"),
            at_first
        );
        assert!(key(root, &[], &first, &[], &[]).is_ok());
        // A revision the repository does not hold: Git's refusal.
        assert!(matches!(
            key(root, &[], "no-such-revision", &trees, &changed),
            Err(Error::Refused { .. })
        ));
    }

    /// Verifies: REQ-CI-265. Technique: equivalence partitioning of a
    /// commit that moves files -- of the core before and after, unchanged
    /// and with one line written; of the core only since it moved; moved
    /// beyond half of its lines; no list, and one out of its form, at its
    /// parent; and a commit that moves none. Oracle: the move of the
    /// repository into its domains' folders (roadmap M3.82) writes no line
    /// of the core but the paths it names, so its mutants are those
    /// lines'; what was never of the core was never judged.
    #[test]
    fn a_file_moved_within_the_core_is_changed_where_its_lines_are() {
        let text = |last: &str| {
            let lines: Vec<String> = (0..20).map(|line| format!("fn f{line}() {{}}\n")).collect();
            lines.concat() + last
        };
        let (kept, other) = (text("// a\n"), text("// b\n"));
        let core = |paths: &[&str]| {
            let rows: Vec<String> = (paths.iter())
                .map(|path| format!("{path}\tit decides\n"))
                .collect();
            format!("path\twhy\n{}", rows.concat())
        };
        let now = [
            "crates/x/a.rs",
            "crates/x/b.rs",
            "crates/x/c.rs",
            "crates/x/d.rs",
        ];
        // What the unit of a move changed, its parent's list `list`.
        let moved = |list: Option<String>| {
            let directory = tempfile::tempdir().expect("a directory");
            let root = directory.path();
            git(root, &["init", "-q"]);
            let mut files = vec![
                ("crates/a.rs", kept.as_str()),
                ("crates/b.rs", other.as_str()),
                ("crates/c.rs", "fn only() {}\n"),
                ("crates/d.rs", "fn one() {}\nfn two() {}\n"),
            ];
            if let Some(list) = &list {
                files.push((super::super::CORE, list));
            }
            let parent = committed(root, &files, "the base");
            git(root, &["rm", "-rq", "crates"]);
            let written = other.replace("fn f7()", "fn g7()");
            let commit = committed(
                root,
                &[
                    (now[0], &kept),
                    (now[1], &written),
                    (now[2], "fn only() {}\n"),
                    (now[3], "fn three() {}\nfn four() {}\nfn five() {}\n"),
                    (super::super::CORE, &core(&now)),
                ],
                "the move",
            );
            let unit = Unit {
                commit: commit.clone(),
                parent,
                said: String::new(),
            };
            // A commit that moves nothing reads as it did.
            let still = committed(root, &[(now[0], &written)], "one line");
            let after = Unit {
                commit: still,
                parent: commit,
                said: String::new(),
            };
            let read = |unit: &Unit| {
                let diff = change(root, &[], unit, &now, &["-U0", "--no-prefix"]).expect("a diff");
                selected(&diff)
                    .expect("its form")
                    .into_iter()
                    .map(|changed| (changed.path, changed.lines))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                read(&after),
                [(now[0].to_owned(), vec![(8, 1), (21, 1)])],
                "a commit that moves nothing"
            );
            read(&unit)
        };
        let whole = |path: &str, lines: u64| (path.to_owned(), vec![(1, lines)]);
        // c.rs was not of the core; d.rs was, and is another file now.
        let listed = core(&["crates/a.rs", "crates/b.rs", "crates/d.rs"]);
        assert_eq!(
            moved(Some(listed)),
            [
                (now[1].to_owned(), vec![(8, 1)]),
                whole(now[2], 1),
                whole(now[3], 3),
            ]
        );
        let each = [
            whole(now[0], 21),
            whole(now[1], 21),
            whole(now[2], 1),
            whole(now[3], 3),
        ];
        assert_eq!(moved(None), each, "no list at the parent");
        assert_eq!(
            moved(Some("nothing\n".to_owned())),
            each,
            "a list out of its form"
        );
    }

    /// Verifies: REQ-CI-265. Technique: state transitions of a block --
    /// commits after its base, a change not yet committed (a file among it
    /// changed at its size and time), none, a merge in its range, an
    /// environment that points Git elsewhere. Oracle:
    /// the ruling of 2026-12-24 -- each commit is a
    /// unit, its change against its one parent; the working tree's change a
    /// unit of its own; the checkout's own index untouched.
    #[test]
    fn units_are_the_commits_then_the_change_not_yet_committed() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let scratch = tempfile::tempdir().expect("a directory");
        git(root, &["init", "-q"]);
        let base = committed(root, &[("a.rs", "1\n")], "the base");
        let one = committed(root, &[("a.rs", "2\n")], "fix: one");
        git(
            root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "fix: two",
            ],
        );
        let two = git(root, &["rev-parse", "HEAD"]);
        let read = units(root, &[], &base, scratch.path()).expect("units");
        assert_eq!(
            read.iter()
                .map(|unit| (unit.commit.as_str(), unit.parent.as_str()))
                .collect::<Vec<_>>(),
            [(one.as_str(), base.as_str()), (two.as_str(), one.as_str())]
        );
        // An environment that points Git elsewhere is not taken.
        let elsewhere = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"]
            .map(|name| (name.to_owned(), "/nonexistent".to_owned()));
        assert_eq!(
            units(root, &elsewhere, &base, scratch.path()).expect("units"),
            read
        );
        assert!(read[0].said.ends_with(" fix: one"), "{:?}", read[0].said);
        // A change not yet committed: a unit of its own, after them, its
        // parent HEAD, the checkout's index as it was.
        // `a.rs` changed as Git's index cannot tell: its size and its time
        // as they were.
        let written = std::fs::metadata(root.join("a.rs"))
            .and_then(|metadata| metadata.modified())
            .expect("a time");
        std::fs::write(root.join("a.rs"), "3\n").expect("written");
        std::fs::File::options()
            .write(true)
            .open(root.join("a.rs"))
            .and_then(|file| file.set_modified(written))
            .expect("its time set back");
        std::fs::write(root.join("b.rs"), "new\n").expect("written");
        let index = std::fs::read(root.join(".git/index")).expect("the index");
        let read = units(root, &[], &base, scratch.path()).expect("units");
        assert_eq!(read.len(), 3);
        let uncommitted = &read[2];
        assert_eq!(
            (uncommitted.parent.as_str(), uncommitted.said.as_str()),
            (two.as_str(), UNCOMMITTED)
        );
        assert_eq!(
            git(root, &["show", &format!("{}:a.rs", uncommitted.commit)]),
            "3"
        );
        assert_eq!(
            git(root, &["show", &format!("{}:b.rs", uncommitted.commit)]),
            "new"
        );
        assert_eq!(
            std::fs::read(root.join(".git/index")).expect("the index"),
            index
        );
        // Nothing after the base: no unit.
        git(root, &["checkout", "-q", "--", "a.rs"]);
        std::fs::remove_file(root.join("b.rs")).expect("removed");
        assert_eq!(
            units(root, &[], &two, scratch.path()).expect("units"),
            Vec::new()
        );
        // A merge in the range has no one change.
        git(root, &["checkout", "-q", "-b", "side", &base]);
        committed(root, &[("c.rs", "c\n")], "the side");
        git(
            root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=",
                "merge",
                "-q",
                "--no-edit",
                &two,
            ],
        );
        assert!(matches!(
            units(root, &[], &base, scratch.path()),
            Err(Error::Merge(_))
        ));
        // A base Git does not know: its refusal.
        assert!(matches!(
            units(root, &[], "no-such-base", scratch.path()),
            Err(Error::Refused { .. })
        ));
    }
}
