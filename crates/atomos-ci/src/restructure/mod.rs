// SPDX-License-Identifier: Apache-2.0

//! The repository's move into its domain folders, as an exact transform of
//! a tree (`cargo xtask layout`, `build layout`, `validate layout` and
//! `build branch`; roadmap M3.82 and M3.83, decemberplan
//! §3.4 item 2, decision 0200): the transform S, every crate into its
//! place ([`structure`]), and T, every inline test module into a file of
//! its own ([`tests_modules`]), each a pure function from one tree to
//! another with its inverse, so that the move is made by the program alone
//! and no hand edits it afterwards. Its commands are declared here in the
//! tree of `cargo xtask` ([`crate::task::grammar`]).
//!
//! The map is the members' declarations (`[package.metadata.atomos]`,
//! [`map`]); every path a text says is rewritten by the rules of the move
//! ([`text`]). What the move must not change is checked on the trees
//! themselves ([`verify`]: V1 to V4 and V13) and on what they build
//! ([`compare`]: V5, V6 and V11), the research's checks (`repo-structure.md`
//! §6.3). A branch begun before the move is carried by the same transforms
//! ([`carry`]): the move of each of its commits, less the move of its base,
//! laid onto the move's commit.
//!
//! - `cargo xtask layout show <steps>` -- the map, the
//!   modules left and the checks, on the checkout, which nothing changes;
//! - `build layout <steps> [--into <directory>]` -- the
//!   transform written into a new directory, the checkout left as it is, or
//!   without `--into` into the checkout, which must hold exactly its index;
//!   nothing is written unless every check of the trees holds;
//! - `validate layout <steps> --before <checkout> --after <checkout> [V5]
//!   [V6] [V11]` -- V5, V6 and V11 between two checkouts, the one after made
//!   by the steps named, or those checks named;
//! - `layout why <steps> <file>...` -- the files named, outside the
//!   repository, rewritten by the maps of the steps named as the move
//!   rewrites its own: the coordination's briefs, tables and runners;
//! - `build branch --branch <branch> --onto <move> <steps>` -- a branch
//!   rebased onto the move's parent carried onto the move's commit, written
//!   to `refs/carried/<branch>`.
//!
//! `<steps>` is `--structure` (S), `--tests` (T), or both: every command
//! names its steps, none has a default (the coordinator's ruling of
//! 2026-12-30: the day is S alone, and a command that took both unnamed
//! would make or read the wrong move silently). The program is temporary:
//! it goes once no branch begun before the move is left, by the day its
//! row of `ci/temporary-code.tsv` says, which the lists' rule C-LISTS-1
//! holds (roadmap M3.251).
//!
//! Exit: 0 every check held, 1 one failed, a file could not be read or
//! written, or a branch could not be carried, 3 usage.

pub mod carry;
pub mod compare;
pub mod lexer;
pub mod map;
pub mod structure;
pub mod tests_modules;
pub mod text;
pub mod tree;
pub mod verify;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::{Outcome, Output};
use atomos_task_grammar::restructure::{
    AFTER, BRANCH, BUILD_LAYOUT, Check, LAYOUT_SHOW, LAYOUT_WHY, STRUCTURE, TESTS, VALIDATE_LAYOUT,
};

use crate::task::grammar::{BEFORE, DRY_RUN, INTO, ONTO};
use crate::task::{self, Misread};
use map::Map;
use tests_modules::Left;
use tree::Tree;

/// Whether the move's rules read the text of the file at `path`: every
/// file but the fuzz targets' corpora, which are inputs, the locks, which
/// the move leaves as they are ([`structure::LOCKS`]), and this
/// program's own files, before the move and after it, whose paths are its
/// test data and must stay what they say for as long as it carries
/// branches over the move.
#[must_use]
pub fn rewritable(path: &str) -> bool {
    let own = path.starts_with("crates/") && path.contains("/atomos-ci/src/restructure/");
    !own && !path.starts_with("fuzz/corpus/") && !structure::LOCKS.contains(&path)
}

/// The steps of the move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Steps {
    /// S: every crate into its place.
    pub structure: bool,
    /// T: every inline test module into its own file.
    pub tests: bool,
}

/// A tree, and what the move made of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restructured {
    /// The tree before.
    pub before: Tree,
    /// After T, where T is taken; the tree before otherwise.
    pub split: Tree,
    /// After S, where S is taken.
    pub after: Tree,
    /// T's map: the files T moved.
    pub tests: Map,
    /// S's map: every crate's folder to its place.
    pub structure: Map,
    /// The test modules T left, each with why.
    pub left: Vec<Left>,
    /// Each climb that names nothing the tree holds, rewritten
    /// root-relative: T's, then S's.
    pub climbs: Vec<text::Climb>,
    /// The steps taken.
    pub steps: Steps,
}

/// `before` moved by `steps`: T, then S.
///
/// # Errors
///
/// The structure's map could not be made.
pub fn restructured(before: Tree, steps: Steps) -> Result<Restructured, map::Refused> {
    let (split, tests, left) = if steps.tests {
        tests_modules::split(&before)
    } else {
        (before.clone(), Map::default(), Vec::new())
    };
    let structure = if steps.structure {
        Map::of(&split)?
    } else {
        Map::default()
    };
    let after = if steps.structure {
        structure::moved(&split, &structure)
    } else {
        split.clone()
    };
    // Read in the tree before the move, so that each is said by the file
    // and line a person reads before it: one T's map rewrites and S's too
    // is said once, as S writes what T left of it.
    let mut climbs: Vec<text::Climb> = text::climbs(&before, &tests)
        .into_iter()
        .map(|climb| text::Climb {
            after: text::relocated(&structure, &climb.after),
            ..climb
        })
        .collect();
    for climb in text::climbs(&before, &structure) {
        if !climbs.iter().any(|said| {
            (&said.path, said.line, &said.before) == (&climb.path, climb.line, &climb.before)
        }) {
            climbs.push(climb);
        }
    }
    Ok(Restructured {
        before,
        split,
        after,
        tests,
        structure,
        left,
        climbs,
        steps,
    })
}

/// A command of the move, read: `layout show`, `layout why`, `build
/// layout`, `validate layout` or `build branch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// The map, the modules left and the checks, said.
    Plan(Steps),
    /// The transform written: into the checkout, or into a new directory.
    Apply(Steps, Option<PathBuf>),
    /// V5, V6 and V11 between two checkouts, the one after made by the
    /// steps, or those named.
    Compare(Steps, PathBuf, PathBuf, Vec<&'static str>),
    /// Files outside the repository rewritten by the maps of the steps --
    /// or, rehearsed, each that would be said.
    Paths(Steps, Vec<PathBuf>, bool),
    /// A branch carried over the move.
    Carry(carry::Request),
}

/// The command `invocation` names, one of the move's.
///
/// # Errors
///
/// [`Misread`]: the tree and the reading disagree.
pub fn command_of(invocation: &Invocation) -> Result<Command, Misread> {
    let named = invocation.command();
    // The tree refuses a command that names no step: none has a default.
    let steps = Steps {
        structure: invocation.flag(&STRUCTURE),
        tests: invocation.flag(&TESTS),
    };
    Ok(if std::ptr::eq(named, &raw const LAYOUT_SHOW) {
        Command::Plan(steps)
    } else if std::ptr::eq(named, &raw const BUILD_LAYOUT) {
        Command::Apply(steps, task::optional(invocation, &INTO)?)
    } else if std::ptr::eq(named, &raw const VALIDATE_LAYOUT) {
        Command::Compare(
            steps,
            task::required(invocation, &BEFORE)?,
            task::required(invocation, &AFTER)?,
            task::operands::<Check>(invocation, 0)?
                .into_iter()
                .map(|check| check.0)
                .collect(),
        )
    } else if std::ptr::eq(named, &raw const LAYOUT_WHY) {
        Command::Paths(
            steps,
            task::operands(invocation, 0)?,
            invocation.flag(&DRY_RUN),
        )
    } else {
        // `build branch`, the last command of the move's.
        Command::Carry(carry::Request {
            branch: task::required(invocation, &BRANCH)?,
            onto: task::required(invocation, &ONTO)?,
            steps,
        })
    })
}

atomos_error::error! {
    /// Why a command could not be carried out.
    #[derive(Debug)]
    pub enum Error {
        /// The repository's index could not be read.
        #[error("the repository could not be read")]
        Repository(#[from] crate::repository::Error),
        /// No workspace's root at or above the directory the command ran in.
        #[error("{} is in no workspace: run the move in the repository", .0.display())]
        Workspace(PathBuf),
        /// A tree could not be read or written.
        #[error("a tree could not be read or written")]
        Tree(#[from] tree::Error),
        /// The structure's map could not be made.
        #[error("the structure's map could not be made")]
        Map(#[from] map::Refused),
        /// The checkout holds other than its index: the move is made on the
        /// tree the next commit would be, and nothing beside it.
        #[error(
            "the checkout differs from its index at {0}: commit or remove what is not the index's first"
        )]
        Unclean(String),
        /// The directory to write into is there already.
        #[error("{} is there already: the move writes into a new directory", .0.display())]
        Occupied(PathBuf),
        /// A check failed: nothing was written.
        #[error("a check of the move failed, so nothing was written")]
        Failed,
        /// cargo fmt could not format the tree the move wrote.
        #[error("cargo fmt could not format the tree the move wrote: {0}")]
        Formatted(String),
        /// A file to rewrite could not be read or written.
        #[error("{} could not be read or written", .0.display())]
        File(PathBuf, #[source] std::io::Error),
        /// A branch could not be carried over the move.
        #[error("the branch could not be carried over the move")]
        Carry(#[from] carry::Error),
    }
}

/// A command of the move, as the tree read it: what the process exits
/// with.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let command = command_of(invocation)?;
    let here = std::env::current_dir().unwrap_or_default();
    Ok(exited(carried_out(&command, &here, output), output))
}

/// What the process exits with after `carried`, a command carried out,
/// its error said.
fn exited(carried: Result<bool, Error>, output: &Output) -> ExitCode {
    match carried {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// `command` carried out in the checkout `here` is in: whether every check
/// held.
///
/// # Errors
///
/// What [`Error`] says.
pub fn carried_out(command: &Command, here: &Path, output: &Output) -> Result<bool, Error> {
    match command {
        Command::Plan(steps) => {
            let root = workspace(here)?;
            let restructured = restructured(Tree::read(&root)?, *steps)?;
            Ok(said(&restructured, output))
        }
        Command::Apply(steps, into) => {
            let root = workspace(here)?;
            let before = Tree::read(&root)?;
            if into.is_none() {
                clean(&root, &before)?;
            }
            let restructured = restructured(before, *steps)?;
            if !said(&restructured, output) {
                return Err(Error::Failed);
            }
            let written = if let Some(into) = into {
                if into.exists() {
                    return Err(Error::Occupied(into.clone()));
                }
                restructured.after.write(into, &Tree::new())?;
                into.clone()
            } else {
                restructured.after.write(&root, &restructured.before)?;
                root
            };
            formatted(&written)?;
            Ok(true)
        }
        Command::Compare(steps, before, after, only) => {
            Ok(compare::compared(*steps, (before, after), only, output))
        }
        Command::Paths(steps, files, rehearsal) => {
            let root = workspace(here)?;
            let restructured = restructured(Tree::read(&root)?, *steps)?;
            // Nothing outside is rewritten by a move that would not be made.
            if !verify::checked(&restructured)
                .iter()
                .all(|check| check.held)
            {
                return Err(Error::Failed);
            }
            for file in rewritten_outside(&restructured, files, *rehearsal)? {
                if *rehearsal {
                    output.answer(&format!("would rewrite {}\n", file.display()));
                }
            }
            Ok(true)
        }
        Command::Carry(request) => {
            let root = crate::repository::root_of(here, crate::repository::Git::Alone(None))
                .map_err(carry::Error::Repository)?;
            let directories = atomos_directories::Directories::of_this_process();
            let scratch =
                crate::repository::scratch(directories.base(atomos_directories::Base::Cache))?;
            let carried = carry::carried(&root, request, &scratch, output)?;
            output.note(&format!(
                "{} carried: {} commit(s), {} is {}",
                request.branch,
                carried.commits.len(),
                carried.reference,
                carried.head
            ));
            if let Some(worktree) = &carried.staged {
                output.note(&format!(
                    "its last commit is the work staged in {}, to be taken back into the index",
                    worktree.display()
                ));
            }
            if !carried.climbs.is_empty() {
                output.note(&format!(
                    "{} climbing path(s) the branch brought rewritten root-relative, each said with its commit above: read each before the branch lands",
                    carried.climbs.len()
                ));
            }
            Ok(true)
        }
    }
}

/// The workspace's root `here` is in: the nearest directory at or above it
/// whose manifest declares the workspace. Read from the files alone, so
/// that a copy without Git -- a build machine's -- is moved as a checkout
/// is.
fn workspace(here: &Path) -> Result<PathBuf, Error> {
    here.ancestors()
        .find(|directory| {
            std::fs::read_to_string(directory.join("Cargo.toml"))
                .is_ok_and(|manifest| manifest.lines().any(|line| line.trim() == "[workspace]"))
        })
        .map(Path::to_owned)
        .ok_or_else(|| Error::Workspace(here.to_owned()))
}

/// The workspace written at `root` formatted as the lint stage holds it,
/// by `cargo fmt --all`: a test module's body one indentation less, and a
/// line whose paths grew, are broken by rustfmt where they were not. The
/// one step of the move that is no pure function of the tree, and the
/// last; [`verify`]'s checks read the trees before it, the build's checks
/// ([`compare`]) after.
fn formatted(root: &Path) -> Result<(), Error> {
    let program = crate::process::Program::cargo()
        .args(["fmt", "--all"])
        .current_dir(root);
    let said = program.output(std::time::Duration::from_mins(20));
    let said = said.map_err(|error| Error::Formatted(atomos_error::said(&error)))?;
    if said.exit.success() {
        Ok(())
    } else {
        Err(Error::Formatted(
            String::from_utf8_lossy(&said.errors).trim().to_owned(),
        ))
    }
}

/// Whether the checkout at `root`, read as `before`, holds exactly its
/// index.
fn clean(root: &Path, before: &Tree) -> Result<(), Error> {
    let index = crate::repository::index(root, &[""])?;
    let read = before.conformance();
    let mut paths: Vec<&str> = index.under(&[""]).map(|(path, _)| path).collect();
    paths.extend(index.links_under(&[""]));
    let mut ours: Vec<&str> = before.paths().collect();
    paths.sort_unstable();
    ours.sort_unstable();
    if let Some(differs) = paths
        .iter()
        .zip(&ours)
        .find(|(a, b)| a != b)
        .map(|(a, _)| *a)
    {
        return Err(Error::Unclean(differs.to_owned()));
    }
    if paths.len() != ours.len() {
        return Err(Error::Unclean(format!(
            "{} paths against {}",
            ours.len(),
            paths.len()
        )));
    }
    if let Some((path, _)) = index
        .under(&[""])
        .find(|(path, bytes)| read.file(path) != Some(*bytes))
    {
        return Err(Error::Unclean(path.to_owned()));
    }
    Ok(())
}

/// The files `files`, outside the repository, rewritten as the move
/// rewrites a text that is no record: its root-relative paths, by T's map,
/// then by S's; which of them the move changes -- each written, or none
/// where it is rehearsed. Every one is read before any is written, so that
/// one that cannot be read leaves them all as they were.
fn rewritten_outside<'f>(
    restructured: &Restructured,
    files: &'f [PathBuf],
    rehearsal: bool,
) -> Result<Vec<&'f Path>, Error> {
    let mut read = Vec::with_capacity(files.len());
    for file in files {
        let text =
            std::fs::read_to_string(file).map_err(|error| Error::File(file.clone(), error))?;
        read.push((file, text));
    }
    let tests = text::Rewriter::new(&restructured.tests, &restructured.before);
    let structure = text::Rewriter::new(&restructured.structure, &restructured.split);
    let mut changed = Vec::new();
    for (file, text) in read {
        let written = structure.rewrite(
            &tests.rewrite(&text, "outside", "outside"),
            "outside",
            "outside",
        );
        if written == text {
            continue;
        }
        if !rehearsal {
            std::fs::write(file, written).map_err(|error| Error::File(file.clone(), error))?;
        }
        changed.push(file.as_path());
    }
    Ok(changed)
}

/// What the move made of a tree, said: its maps' sizes, the modules T
/// left, and each check: whether every check held.
fn said(restructured: &Restructured, output: &Output) -> bool {
    let crates = restructured
        .structure
        .moves()
        .filter(|(before, _)| before.starts_with("crates/"))
        .count();
    output.note(&format!(
        "{crates} crate(s) to their places; {} file(s) moved by the tests' move; {} test module(s) left in their files",
        restructured.tests.moves().count(),
        restructured.left.len()
    ));
    for left in &restructured.left {
        output.relayed(format!("  left  {left}"));
    }
    let (count, each) = climbs_said(&restructured.climbs);
    output.note(&count);
    for climb in &each {
        output.relayed(climb);
    }
    let mut held = true;
    for check in verify::checked(restructured) {
        held &= check.held;
        output.outcome(
            if check.held {
                Outcome::Held
            } else {
                Outcome::Failed
            },
            &format!("{} {}", check.name, check.holds),
            "",
        );
        for found in &check.found {
            output.relayed(format!("        {found}"));
        }
    }
    held
}

/// What the move says of the climbs it rewrote root-relative
/// ([`text::Climb`]): their count, then each with its file, line, and the
/// token before and after, for a person to read before the move.
fn climbs_said(climbs: &[text::Climb]) -> (String, Vec<String>) {
    (
        format!(
            "{} climbing path(s) naming nothing the tree holds rewritten root-relative: read each before the move",
            climbs.len()
        ),
        climbs
            .iter()
            .map(|climb| format!("  climb  {climb}"))
            .collect(),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::OsString;
    use std::path::Path;
    use std::process::ExitCode;

    use atomos_arguments::{Asked, Environment, Refusal, Why};
    use atomos_output::Output;

    use super::tree::{Entry, Tree};
    use super::{Command, Error, Steps, carried_out, carry, climbs_said, command_of, exited};
    use crate::task::grammar::PROGRAM;

    /// The files of a workspace of three members, each declaring its place,
    /// with a lock, tests inline, a leaf folder and a dead link.
    pub(crate) const WORKSPACE: &[(&str, &str)] = &[
        (".gitignore", "/target/\n"),
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\n    \"crates/atomos-gamma\",\n    \"crates/atomos-alpha\",\n    \"crates/atomos-beta\",\n]\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace.dependencies]\natomos-alpha = { path = \"crates/atomos-alpha\" }\n",
        ),
        (
            "Cargo.lock",
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"atomos-alpha\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"atomos-beta\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"atomos-gamma\"\nversion = \"0.1.0\"\ndependencies = [\n \"atomos-alpha\",\n]\n",
        ),
        (
            "crates/atomos-alpha/Cargo.toml",
            "[package]\nname = \"atomos-alpha\"\nversion.workspace = true\nedition.workspace = true\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
        ),
        (
            "crates/atomos-alpha/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! Alpha, said in [the page].\n//!\n//! [the page]: ../../../docs/x.md\n\nmod leaf;\n\n/// One.\n#[must_use]\npub fn one() -> u8 {\n    leaf::one()\n}\n\n#[cfg(test)]\nmod tests {\n    use super::one;\n\n    #[test]\n    fn it_is_one() {\n        assert_eq!(one(), 1);\n    }\n}\n",
        ),
        (
            "crates/atomos-alpha/src/leaf/mod.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! A leaf in a folder.\n\n/// One.\npub(crate) fn one() -> u8 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_is_one() {\n        assert_eq!(super::one(), 1);\n    }\n}\n",
        ),
        (
            "crates/atomos-beta/Cargo.toml",
            "[package]\nname = \"atomos-beta\"\nversion.workspace = true\nedition.workspace = true\n\n[package.metadata.atomos]\ndomain = \"tools\"\n",
        ),
        (
            "crates/atomos-beta/src/main.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! Beta.\n\nfn main() {\n    println!(\"atomos_beta\");\n}\n",
        ),
        (
            "crates/atomos-gamma/Cargo.toml",
            "[package]\nname = \"atomos-gamma\"\nversion.workspace = true\nedition.workspace = true\n\n[package.metadata.atomos]\ndomain = \"cli\"\n\n[dependencies]\natomos-alpha = { workspace = true }\n",
        ),
        (
            "crates/atomos-gamma/src/main.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! Gamma.\n\nfn main() {\n    println!(\"{}\", atomos_alpha::one());\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_runs() {\n        assert_eq!(atomos_alpha::one(), 1);\n    }\n}\n",
        ),
        (
            "docs/x.md",
            "See `crates/atomos-alpha/src/lib.rs`; `crates/foundation/atomos-alpha` is where it goes, and `crates/atomos-alpha/src/leaf/mod.rs` is a leaf.\n",
        ),
    ];

    /// `files` written under `root`.
    pub(crate) fn written(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        }
    }

    /// Git asked in `root`.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    const BOTH: Steps = Steps {
        structure: true,
        tests: true,
    };

    /// Verifies: REQ-CI-597. Technique: scenario. Oracle: specification.
    /// The move rewrites a climb that names nothing the tree holds as the
    /// root-relative path it holds, and says it and how many there are,
    /// with its file and line; a climb that resolves is not said.
    #[test]
    fn the_move_says_each_climb_it_rewrote_root_relative() {
        let mut tree: Tree = WORKSPACE
            .iter()
            .map(|(path, text)| ((*path).to_owned(), Entry::file(text.as_bytes())))
            .collect();
        tree.insert(
            "ci/x.sh",
            Entry::file(
                "set -eu\ncat ../crates/atomos-alpha/nothing\ncat ../docs/x.md\ncat ../../crates/atomos-alpha/proptest-regressions/lib.txt\n",
            ),
        );
        // A regressions file both maps move: T's beside its tests, S's with
        // its crate. A climb naming it is read by both, and said once.
        tree.insert(
            "crates/atomos-alpha/proptest-regressions/lib.txt",
            Entry::file("cc 00\n"),
        );
        // One in an inline test module, which T writes into a file of its
        // own: said by the file and line it has before the move.
        let lib = "crates/atomos-alpha/src/lib.rs";
        let text = tree.text(lib).expect("alpha's library").replace(
            "        assert_eq!(one(), 1);\n",
            "        assert_eq!(one(), 1);\n        let _ = \"../crates/atomos-gamma/nothing\";\n",
        );
        assert!(text.contains("atomos-gamma/nothing"), "{text}");
        tree.insert(lib, Entry::file(text));
        let restructured = super::restructured(tree, BOTH).expect("moved");
        assert_eq!(
            restructured.after.text("ci/x.sh"),
            Some(
                "set -eu\ncat ../crates/foundation/atomos-alpha/nothing\ncat ../docs/x.md\ncat ../../crates/foundation/atomos-alpha/proptest-regressions/tests.txt\n"
            )
        );
        assert!(
            restructured
                .after
                .text("crates/foundation/atomos-alpha/src/tests.rs")
                .is_some_and(|tests| tests.contains("\"../crates/cli/atomos-gamma/nothing\"")),
            "{:?}",
            restructured
                .after
                .text("crates/foundation/atomos-alpha/src/tests.rs")
        );
        let (count, each) = climbs_said(&restructured.climbs);
        assert_eq!(
            count,
            "3 climbing path(s) naming nothing the tree holds rewritten root-relative: read each before the move"
        );
        assert_eq!(
            each,
            [
                "  climb  ci/x.sh:4: ../../crates/atomos-alpha/proptest-regressions/lib.txt -> ../../crates/foundation/atomos-alpha/proptest-regressions/tests.txt",
                "  climb  ci/x.sh:2: ../crates/atomos-alpha/nothing -> ../crates/foundation/atomos-alpha/nothing",
                "  climb  crates/atomos-alpha/src/lib.rs:22: ../crates/atomos-gamma/nothing -> ../crates/cli/atomos-gamma/nothing",
            ]
        );
    }

    /// Verifies: REQ-CI-597, REQ-CI-598. Technique: scenario. Oracle: specification.
    /// The move planned, written into a new directory, refused into one
    /// that is there, and written into its checkout only where the
    /// checkout holds its index.
    #[test]
    fn the_move_is_planned_and_written_where_it_may_be() {
        let (output, _kept) = Output::kept(false);
        let root = tempfile::tempdir().expect("a directory");
        written(root.path(), WORKSPACE);
        // A climb naming nothing, said by the plan and written root-relative.
        written(
            root.path(),
            &[("ci/x.sh", "set -eu\ncat ../crates/atomos-alpha/nothing\n")],
        );
        assert!(carried_out(&Command::Plan(BOTH), root.path(), &output).expect("planned"));
        for alone in [
            Steps {
                structure: true,
                tests: false,
            },
            Steps {
                structure: false,
                tests: true,
            },
        ] {
            assert!(carried_out(&Command::Plan(alone), root.path(), &output).is_ok());
        }
        let scratch = tempfile::tempdir().expect("a directory");
        let into = scratch.path().join("after");
        let apply = Command::Apply(BOTH, Some(into.clone()));
        assert!(carried_out(&apply, &root.path().join("crates"), &output).expect("written"));
        for made in [
            "crates/foundation/atomos-alpha/src/tests.rs",
            "crates/foundation/atomos-alpha/src/leaf/tests.rs",
            "crates/tools/atomos-beta/src/main.rs",
            "crates/cli/atomos-gamma/src/tests.rs",
        ] {
            assert!(into.join(made).is_file(), "{made}");
        }
        assert_eq!(
            std::fs::read_to_string(into.join("ci/x.sh")).expect("read"),
            "set -eu\ncat ../crates/foundation/atomos-alpha/nothing\n"
        );
        assert!(matches!(
            carried_out(&apply, root.path(), &output),
            Err(Error::Occupied(_))
        ));
        // In place: the checkout must hold its index.
        let in_place = Command::Apply(BOTH, None);
        assert!(matches!(
            carried_out(&in_place, root.path(), &output),
            Err(Error::Repository(_))
        ));
        atomos_testkit::repository::made(root.path(), &[]);
        git(root.path(), &["add", "."]);
        std::fs::write(root.path().join("docs/x.md"), "changed\n").expect("written");
        assert!(matches!(
            carried_out(&in_place, root.path(), &output),
            Err(Error::Unclean(_))
        ));
        git(root.path(), &["add", "."]);
        std::fs::write(root.path().join("untracked"), "x").expect("written");
        assert!(matches!(
            carried_out(&in_place, root.path(), &output),
            Err(Error::Unclean(_))
        ));
        std::fs::remove_file(root.path().join("untracked")).expect("removed");
        // An untracked file that sorts among the tracked ones.
        std::fs::write(root.path().join("a-untracked"), "x").expect("written");
        assert!(matches!(
            carried_out(&in_place, root.path(), &output),
            Err(Error::Unclean(_))
        ));
        std::fs::remove_file(root.path().join("a-untracked")).expect("removed");
        std::fs::remove_file(root.path().join("docs/x.md")).expect("removed");
        assert!(matches!(
            carried_out(&in_place, root.path(), &output),
            Err(Error::Unclean(_))
        ));
        git(root.path(), &["add", "."]);
        assert!(carried_out(&in_place, root.path(), &output).expect("moved in place"));
        assert!(
            root.path()
                .join("crates/cli/atomos-gamma/src/tests.rs")
                .is_file()
        );
        assert!(!root.path().join("crates/atomos-gamma").exists());
    }

    /// Verifies: REQ-CI-597. Technique: fault-injection. Oracle: specification.
    /// Nothing is written where a check fails, where no workspace is, or
    /// where cargo fmt cannot read the tree written.
    #[test]
    fn the_move_refuses_what_it_cannot_make_exact() {
        let (output, _kept) = Output::kept(false);
        let nowhere = tempfile::tempdir().expect("a directory");
        assert!(matches!(
            carried_out(&Command::Plan(BOTH), nowhere.path(), &output),
            Err(Error::Workspace(_))
        ));
        let unmapped = tempfile::tempdir().expect("a directory");
        written(
            unmapped.path(),
            &[("Cargo.toml", "[workspace]\nmembers = []\n")],
        );
        assert!(matches!(
            carried_out(
                &Command::Paths(BOTH, vec![nowhere.path().join("brief.md")], false),
                unmapped.path(),
                &output
            ),
            Err(Error::Map(_))
        ));
        let root = tempfile::tempdir().expect("a directory");
        written(root.path(), WORKSPACE);
        // A program beside its crate's library keeps its tests. The library
        // names `src/twig/mod.rs` before T makes it, for the leaf `twig.rs`
        // whose tests T moves: the inverse reads the name as the leaf joined
        // back, and so cannot give the line back (V3).
        written(
            root.path(),
            &[
                (
                    "crates/atomos-gamma/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! Gamma's library.\n\nmod twig;\n\n/// Where the twig would be, were it a folder.\n#[must_use]\npub fn twig() -> &'static str {\n    \"src/twig/mod.rs\"\n}\n",
                ),
                (
                    "crates/atomos-gamma/src/twig.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A twig.\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_grows() {}\n}\n",
                ),
            ],
        );
        assert!(!carried_out(&Command::Plan(BOTH), root.path(), &output).expect("planned"));
        let into = nowhere.path().join("after");
        assert!(matches!(
            carried_out(
                &Command::Apply(BOTH, Some(into.clone())),
                root.path(),
                &output
            ),
            Err(Error::Failed)
        ));
        assert!(!into.exists());
        let outside = nowhere.path().join("brief.md");
        std::fs::write(&outside, "crates/atomos-alpha\n").expect("written");
        assert!(matches!(
            carried_out(
                &Command::Paths(BOTH, vec![outside.clone()], false),
                root.path(),
                &output
            ),
            Err(Error::Failed)
        ));
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            "crates/atomos-alpha\n"
        );
        let broken = tempfile::tempdir().expect("a directory");
        written(broken.path(), WORKSPACE);
        written(
            broken.path(),
            &[("crates/atomos-gamma/src/main.rs", "fn main( {\n")],
        );
        assert!(matches!(
            carried_out(
                &Command::Apply(
                    Steps {
                        structure: true,
                        tests: false
                    },
                    Some(into)
                ),
                broken.path(),
                &output
            ),
            Err(Error::Formatted(_))
        ));
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    /// A file outside the repository is rewritten as the move rewrites its
    /// own; one unread is said.
    #[test]
    fn a_file_outside_is_rewritten_by_the_move_s_maps() {
        let (output, _kept) = Output::kept(false);
        let root = tempfile::tempdir().expect("a directory");
        written(root.path(), WORKSPACE);
        let outside = tempfile::tempdir().expect("a directory");
        let brief = outside.path().join("brief.md");
        let kept = outside.path().join("kept.md");
        std::fs::write(
            &brief,
            "Read crates/atomos-beta/src/main.rs and atomos_beta.\n",
        )
        .expect("written");
        std::fs::write(&kept, "Nothing moved here.\n").expect("written");
        // Rehearsed: the file the move would rewrite said, none written.
        let (rehearsing, kept_said) = Output::kept(false);
        let rehearsed = Command::Paths(BOTH, vec![brief.clone(), kept.clone()], true);
        assert!(carried_out(&rehearsed, root.path(), &rehearsing).expect("rehearsed"));
        assert_eq!(
            kept_said.answered(),
            format!("would rewrite {}\n", brief.display())
        );
        assert_eq!(
            std::fs::read_to_string(&brief).expect("read"),
            "Read crates/atomos-beta/src/main.rs and atomos_beta.\n"
        );
        let paths = Command::Paths(BOTH, vec![brief.clone(), kept.clone()], false);
        assert!(carried_out(&paths, root.path(), &output).expect("rewritten"));
        assert_eq!(
            std::fs::read_to_string(&brief).expect("read"),
            "Read crates/tools/atomos-beta/src/main.rs and atomos_beta.\n"
        );
        assert_eq!(
            std::fs::read_to_string(&kept).expect("read"),
            "Nothing moved here.\n"
        );
        let missing = Command::Paths(BOTH, vec![outside.path().join("missing")], false);
        assert!(matches!(
            carried_out(&missing, root.path(), &output),
            Err(Error::File(..))
        ));
        // One file unread leaves every other as it was: each is read before
        // any is written.
        std::fs::write(&brief, "Read crates/atomos-beta/src/main.rs.\n").expect("written");
        let one_missing = Command::Paths(
            BOTH,
            vec![brief.clone(), outside.path().join("missing")],
            false,
        );
        assert!(matches!(
            carried_out(&one_missing, root.path(), &output),
            Err(Error::File(..))
        ));
        assert_eq!(
            std::fs::read_to_string(&brief).expect("read"),
            "Read crates/atomos-beta/src/main.rs.\n"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition (S alone, S and T).
    /// Oracle: specification.
    /// A file outside is rewritten by the maps of the steps named: a leaf
    /// module T makes a folder stays a leaf under S alone, and becomes its
    /// folder's `mod.rs` under both.
    #[test]
    fn a_file_outside_is_rewritten_by_the_maps_of_the_steps_named() {
        let (output, _kept) = Output::kept(false);
        let root = tempfile::tempdir().expect("a directory");
        written(root.path(), WORKSPACE);
        written(
            root.path(),
            &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! Alpha.\n\nmod twig;\n\n/// One.\n#[must_use]\npub fn one() -> u8 {\n    twig::one()\n}\n",
                ),
                (
                    "crates/atomos-alpha/src/twig.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A twig.\n\n/// One.\npub(crate) fn one() -> u8 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_is_one() {\n        assert_eq!(super::one(), 1);\n    }\n}\n",
                ),
            ],
        );
        let outside = tempfile::tempdir().expect("a directory");
        let brief = outside.path().join("brief.md");
        for (steps, said) in [
            (
                Steps {
                    structure: true,
                    tests: false,
                },
                "crates/foundation/atomos-alpha/src/twig.rs\n",
            ),
            (BOTH, "crates/foundation/atomos-alpha/src/twig/mod.rs\n"),
        ] {
            std::fs::write(&brief, "crates/atomos-alpha/src/twig.rs\n").expect("written");
            let paths = Command::Paths(steps, vec![brief.clone()], false);
            assert!(carried_out(&paths, root.path(), &output).expect("rewritten"));
            assert_eq!(std::fs::read_to_string(&brief).expect("read"), said);
        }
    }

    /// `words` after `cargo xtask` read by its tree, then by the move's
    /// handler: the command, or the tree's refusal with the usage status.
    fn read(words: &[&str]) -> Result<Command, Refusal> {
        let given: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &given, &Environment::default()) {
            Ok(Asked::Run(invocation)) => Ok(command_of(&invocation)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))),
            Ok(other) => panic!("{words:?} asked {other:?}"),
            Err(error) => {
                assert_eq!(error.status, 3, "{words:?}");
                Err(error.refusal)
            }
        }
    }

    /// Verifies: REQ-CI-597, REQ-ARG-6 (the move's commands in the tree of
    /// `cargo xtask`, decision 0285). Technique: partition (each command, each
    /// step named, --into given and not, the checks named and none).
    /// Oracle: specification.
    #[test]
    fn the_command_line_is_read() {
        assert_eq!(
            read(&["layout", "show", "--structure", "--tests"]),
            Ok(Command::Plan(BOTH))
        );
        assert_eq!(
            read(&["layout", "show", "--tests"]),
            Ok(Command::Plan(Steps {
                structure: false,
                tests: true
            }))
        );
        assert_eq!(
            read(&["build", "layout", "--structure", "--into", "x"]),
            Ok(Command::Apply(
                Steps {
                    structure: true,
                    tests: false
                },
                Some("x".into())
            ))
        );
        assert_eq!(
            read(&["build", "layout", "--structure", "--tests"]),
            Ok(Command::Apply(BOTH, None))
        );
        assert_eq!(
            read(&[
                "validate",
                "layout",
                "--tests",
                "--structure",
                "--before",
                "a",
                "--after",
                "b"
            ]),
            Ok(Command::Compare(BOTH, "a".into(), "b".into(), Vec::new()))
        );
        assert_eq!(
            read(&[
                "validate",
                "layout",
                "V6",
                "--after",
                "b",
                "V5",
                "--before",
                "a",
                "V1",
                "--structure",
                "--tests"
            ]),
            Ok(Command::Compare(
                BOTH,
                "a".into(),
                "b".into(),
                vec!["V6", "V5", "V11"]
            )),
            "V1 is a prefix of V11 alone"
        );
        assert!(matches!(
            read(&[
                "validate",
                "layout",
                "--structure",
                "--before",
                "a",
                "--after",
                "b",
                "V7"
            ]),
            Err(Refusal::InvalidArgument {
                why: Why::Choices { .. },
                ..
            })
        ));
        assert_eq!(
            read(&["layout", "why", "--structure", "--tests", "a", "b"]),
            Ok(Command::Paths(BOTH, vec!["a".into(), "b".into()], false))
        );
        assert_eq!(
            read(&["layout", "why", "-n", "--structure", "--tests", "a"]),
            Ok(Command::Paths(BOTH, vec!["a".into()], true))
        );
    }

    /// Verifies: REQ-CI-597, REQ-ARG-6. Technique: partition (a refusal of
    /// each kind, each end of a command). Oracle: specification. What no
    /// command of the move takes is refused, and a command that fails, or
    /// does not hold, ends with the failure's status.
    #[test]
    fn a_line_no_command_takes_is_refused_and_a_failure_ends_as_one() {
        assert_eq!(read(&["layout"]), Err(Refusal::MissingCommand));
        assert!(matches!(
            read(&["layout", "move"]),
            Err(Refusal::UnknownCommand { .. })
        ));
        assert!(matches!(
            read(&["layout", "show", "--structure", "--into", "x"]),
            Err(Refusal::Scan(_))
        ));
        assert!(matches!(
            read(&["build", "layout", "--into"]),
            Err(Refusal::Scan(_))
        ));
        assert_eq!(
            read(&["validate", "layout", "--structure", "--before", "a"]),
            Err(Refusal::Missing(vec!["--after".to_owned()]))
        );
        assert_eq!(
            read(&["layout", "why", "--structure"]),
            Err(Refusal::MissingOperand("FILE"))
        );
        let exit = |code: ExitCode| format!("{code:?}");
        let (output, _kept) = Output::kept(false);
        let missing = Command::Compare(
            BOTH,
            "/nonexistent/before".into(),
            "/nonexistent/after".into(),
            Vec::new(),
        );
        assert_eq!(
            exit(exited(
                carried_out(&missing, Path::new("/"), &output),
                &output
            )),
            exit(ExitCode::FAILURE)
        );
        assert_eq!(exit(exited(Ok(true), &output)), exit(ExitCode::SUCCESS));
        assert_eq!(exit(exited(Ok(false), &output)), exit(ExitCode::FAILURE));
        assert_eq!(
            exit(exited(Err(Error::Failed), &output)),
            exit(ExitCode::FAILURE)
        );
    }

    /// Verifies: REQ-CI-597, REQ-CI-599, REQ-ARG-6. Technique: partition (S,
    /// T, both; the steps before the operands and after them). Oracle:
    /// specification.
    /// `validate layout` and `layout why` read the steps as `build layout`
    /// reads them, wherever the command line names them.
    #[test]
    fn the_comparison_and_the_files_outside_read_the_steps_named() {
        let structure = Steps {
            structure: true,
            tests: false,
        };
        let tests = Steps {
            structure: false,
            tests: true,
        };
        for (flags, steps) in [
            (&["--structure"][..], structure),
            (&["--tests"], tests),
            (&["--structure", "--tests"], BOTH),
        ] {
            let compare = Ok(Command::Compare(steps, "a".into(), "b".into(), vec!["V5"]));
            let between = ["--before", "a", "--after", "b", "V5"];
            let paths = Ok(Command::Paths(steps, vec!["a".into()], false));
            for (command, operands, read_as) in [
                (["validate", "layout"], &between[..], compare),
                (["layout", "why"], &["a"], paths),
            ] {
                assert_eq!(read(&[&command[..], flags, operands].concat()), read_as);
                assert_eq!(read(&[&command[..], operands, flags].concat()), read_as);
            }
        }
    }

    /// Verifies: REQ-CI-597, REQ-CI-599, REQ-CI-624. Technique: partition
    /// (each command without a step, its other words whole). Oracle:
    /// specification -- every command names its steps, none has a default,
    /// and the refusal says the steps there are.
    #[test]
    fn every_command_names_its_steps() {
        for line in [
            &["layout", "show"][..],
            &["build", "layout"],
            &["build", "layout", "--into", "x"],
            &["validate", "layout", "--before", "a", "--after", "b"],
            &["validate", "layout", "--before", "a", "--after", "b", "V5"],
            &["layout", "why", "a"],
            &["layout", "why", "-n", "a"],
            &["build", "branch", "--branch", "b", "--onto", "m"],
        ] {
            assert_eq!(
                read(line),
                Err(Refusal::Missing(vec![
                    "--structure".to_owned(),
                    "--tests".to_owned()
                ])),
                "{line:?}"
            );
        }
    }

    /// Verifies: REQ-CI-624, REQ-ARG-6. Technique: partition. Oracle:
    /// specification. The carry's command line: the branch, the move's
    /// commit after `--onto` and the steps, and each line it refuses.
    #[test]
    fn the_carry_s_command_line_is_read() {
        let carry = |branch: &str, onto: &str, steps: Steps| {
            Ok(Command::Carry(carry::Request {
                branch: branch.to_owned(),
                onto: onto.to_owned(),
                steps,
            }))
        };
        assert_eq!(
            read(&[
                "build",
                "branch",
                "--branch",
                "b",
                "--onto",
                "m",
                "--structure",
                "--tests"
            ]),
            carry("b", "m", BOTH)
        );
        assert_eq!(
            read(&["build", "branch", "--tests", "--onto", "m", "--branch", "b"]),
            carry(
                "b",
                "m",
                Steps {
                    structure: false,
                    tests: true
                }
            )
        );
        // The last one given counts, as in every GNU program.
        assert_eq!(
            read(&[
                "build",
                "branch",
                "--structure",
                "--tests",
                "--branch",
                "b",
                "--onto",
                "m",
                "--onto",
                "n"
            ]),
            carry("b", "n", BOTH)
        );
        for (line, missing) in [
            (&["build", "branch"][..], "--branch"),
            (
                &["build", "branch", "--structure", "--onto", "m"],
                "--branch",
            ),
            (
                &["build", "branch", "--structure", "--branch", "b"],
                "--onto",
            ),
        ] {
            assert_eq!(
                read(line),
                Err(Refusal::Missing(vec![missing.to_owned()])),
                "{line:?}"
            );
        }
        for refused in [
            &["build", "branch", "--branch", "b", "--onto"][..],
            &[
                "build", "branch", "--branch", "b", "--onto", "m", "--into", "x",
            ],
        ] {
            assert!(
                matches!(read(refused), Err(Refusal::Scan(_))),
                "{refused:?}"
            );
        }
        assert!(matches!(
            read(&[
                "build",
                "branch",
                "b",
                "--structure",
                "--branch",
                "b",
                "--onto",
                "m"
            ]),
            Err(Refusal::ExtraOperand(_))
        ));
    }

    /// Verifies: REQ-ARG-4 (the choice of checks is the comparison's).
    /// Technique: exhaustive. Oracle: specification
    /// ([`atomos_task_grammar::restructure::CHECKS`], each read through the
    /// command).
    #[test]
    fn the_checks_named_are_the_comparisons() {
        for check in atomos_task_grammar::restructure::CHECKS {
            assert_eq!(
                read(&[
                    "validate",
                    "layout",
                    "--structure",
                    "--tests",
                    "--before",
                    "a",
                    "--after",
                    "b",
                    check
                ]),
                Ok(Command::Compare(BOTH, "a".into(), "b".into(), vec![check]))
            );
        }
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    /// The move reads every file's text but the corpora, the locks and its
    /// own program's, wherever the program lies.
    #[test]
    fn the_move_leaves_the_corpora_the_locks_and_its_own_program_unread() {
        for unread in [
            "fuzz/corpus/read_x/1",
            "Cargo.lock",
            "fuzz/Cargo.lock",
            "crates/atomos-ci/src/restructure/text.rs",
            "crates/tools/atomos-ci/src/restructure/map/tests.rs",
        ] {
            assert!(!super::rewritable(unread), "{unread}");
        }
        for read in [
            "crates/atomos-ci/src/rules.rs",
            "docs/restructure/atomos-ci/src/restructure/x.md",
            "Cargo.toml",
        ] {
            assert!(super::rewritable(read), "{read}");
        }
    }
}
