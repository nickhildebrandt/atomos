// SPDX-License-Identifier: Apache-2.0

//! The machine tests a change reaches (REQ-CI-6222; roadmap M0.704): the
//! QEMU tests -- the targets of the effect stage's suite,
//! [`Suite::Acceptance`] -- that see what a change changed, named before a
//! landing and run first, beside the crates the affected stage's selection
//! takes ([`crate::affected`]).
//!
//! Cargo's graph does not hold the way a program reaches a machine. A
//! machine test boots an image `atomos` lays from the programs the release
//! builds, each by its row of `crates/atomos-programs/programs.tsv`, and no
//! test target depends on the crate of a program it boots: `atomos-cli`,
//! whose QEMU target draws Files, does not depend on `atomos-files`. So a
//! change to a program named no machine test that sees it -- a menu's
//! changed place reached `develop` that way (open red b065cc3ec5) -- and a
//! landing's security modules were named from a list kept by hand, which
//! missed `pcr7` in cut 3. What a test sees is read from its code instead
//! ([`atomos_conformance::calls::reach`]): every item its body names,
//! through its own module, the helpers of its target and the libraries of
//! other crates, each with the string literals it writes, the crates its
//! paths name and the file it lies in. A test sees
//!
//! - a **program** whose name (`atomos-files`) or identifier
//!   (`de.ts13.atomos.Files`) a literal it reaches writes as a word of its
//!   own ([`programs_in`]) -- the table's constant of a program
//!   (`atomos_programs::FILES`) writes its name, and the constants of the
//!   programs it needs, which a test that names it reaches too;
//! - a **crate** an item it reaches is of, or a path of it names;
//! - a **file** an item it reaches lies in, or a literal it reaches names
//!   by its name ([`names_file`]): a reference picture by its name.
//!
//! A change reaches each program whose package the affected selection
//! takes -- what a program is built from is cargo's graph again --, each
//! crate whose own sources it changes (not its tests), and each path it
//! changes. A program no machine test sees is reached through the programs
//! that need it, which start it.
//!
//! A change **names** a test that sees it through an item few machine tests
//! reach -- at most [`SHARED_BY_AT_MOST`]: the test itself, the helper of
//! its own (`acceptance::clicks`, which opens Files's context menu) --, so
//! that the test that looks at what changed is named, not each that
//! passes it on the way. What a test sees only through an item more tests
//! reach -- the desktop's boot every desktop test passes through, the test
//! daemon every machine runs, the QEMU harness, `atomos_error` -- reaches
//! it **through a shared part**: those run in the effect stage after a
//! landing, after the named ones. A change of what every build reads --
//! the lock, the toolchain -- reaches every test the same way.
//!
//! What the reading cannot see is the call graph's
//! ([`atomos_conformance::calls`]): chiefly a method called on a value of
//! another crate's type. A program, a crate or a file seen only that way is
//! seen by none of the tests that call it so; a crate's own paths name it
//! all the same.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_conformance::Tree;
use atomos_conformance::calls::Seen;
use atomos_output::Output;
use atomos_task_grammar::bench::BASE;
use atomos_task_grammar::machine_tests::PROGRAMS;

use crate::affected::{self, Selection};
use crate::process::Program as Cargo;
use crate::suites::{self, Suite};
use crate::task::{Misread, grammar, optional};

/// The most machine tests that may reach an item for what it names to be
/// near each of them, and a change to it to name them: it tells a helper of
/// a test's own -- `acceptance::clicks`, reached by one -- from a part a
/// group of tests passes through -- the desktop's boot, reached by some
/// thirty. What a landing runs because of it is held by the count of
/// [`NAMED_AT_MOST`], not by this.
pub const SHARED_BY_AT_MOST: usize = 8;

/// The most machine tests a change to one program alone may name, which
/// the property of every program's sight holds the tree to: three rounds of
/// the machines the effect stage boots at once on a build VM -- a third as
/// many as its threads (`acceptance_jobs`), 21 of 64 -- so that what a
/// landing runs because of one program takes three rounds at most beside
/// its start set's two.
pub const NAMED_AT_MOST: usize = 63;

/// The crate of the programs' table, whose items the reading goes into
/// only through a program's constant: a function of it that reads the
/// whole table (`program`, `desktop`) would make every test that asks it
/// see every program.
pub const TABLE: &str = "atomos-programs";

/// A program of atomos's table, or a tool a machine's test runs, as the
/// reading knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Its name, as it is installed.
    pub name: String,
    /// The package that builds it.
    pub package: String,
    /// Its application identifier, where it has one.
    pub identifier: Option<String>,
    /// The programs it needs, by their names.
    pub needs: Vec<String>,
}

impl Program {
    /// Every program and every tool a machine's test runs of the table the
    /// driver is built with -- the tree's own, which the table's test holds
    /// to every manifest ([`atomos_programs::PROGRAMS`],
    /// [`atomos_programs::TESTED_TOOLS`]).
    #[must_use]
    pub fn table() -> Vec<Self> {
        let programs = atomos_programs::PROGRAMS.iter().map(|program| Self {
            name: program.name.to_owned(),
            package: program.package.to_owned(),
            identifier: program.identifier.map(|identifier| identifier.to_string()),
            needs: program
                .needs
                .iter()
                .map(|needed| needed.name.to_owned())
                .collect(),
        });
        let tools = atomos_programs::TESTED_TOOLS.iter().map(|tool| Self {
            name: tool.name.to_owned(),
            package: tool.package.to_owned(),
            identifier: None,
            needs: Vec::new(),
        });
        programs.chain(tools).collect()
    }
}

/// What a machine test sees.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sight {
    /// A program, by its name.
    Program(String),
    /// A crate, by its directory's name.
    Crate(String),
    /// A file, by its path from the repository's root.
    File(String),
}

impl fmt::Display for Sight {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(name) => write!(formatter, "program {name}"),
            Self::Crate(name) => write!(formatter, "crate {name}"),
            Self::File(path) => write!(formatter, "file {path}"),
        }
    }
}

/// A machine test, and what it sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// Its target: its crate's directory and the target's name,
    /// `atomos-cli/qemu`.
    pub target: String,
    /// Its name as libtest names it, `desktop_session::<test>`.
    pub name: String,
    /// What the items few tests reach name ([`SHARED_BY_AT_MOST`]).
    pub near: Seen,
    /// What the items more tests reach name.
    pub shared: Seen,
    /// The programs the literals of `near` name.
    pub near_programs: BTreeSet<String>,
    /// The programs the literals of `shared` name.
    pub shared_programs: BTreeSet<String>,
}

impl Test {
    /// Whether it sees `sight` through an item few tests reach (`near`), or
    /// through one more reach.
    fn sees(&self, sight: &Sight, near: bool) -> bool {
        let (seen, programs) = if near {
            (&self.near, &self.near_programs)
        } else {
            (&self.shared, &self.shared_programs)
        };
        match sight {
            Sight::Program(name) => programs.contains(name),
            Sight::Crate(name) => seen.crates.contains(name),
            Sight::File(path) => {
                seen.files.contains(path)
                    || (!Path::new(path)
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
                        && seen
                            .literals
                            .iter()
                            .any(|literal| names_file(literal, path)))
            }
        }
    }
}

/// The programs of `programs` the literal `text` names: each whose name or
/// identifier stands in it as a word of its own -- neither a letter, a
/// digit nor `_` before or after it, and no longer program's name or
/// identifier standing there -- so that `app-de.ts13.atomos.Files.service`
/// and `/usr/bin/atomos-files` name Files, `atomos-files-thumbnailer` and
/// `de.ts13.atomos.FilesExtra` do not.
#[must_use]
pub fn programs_in(text: &str, programs: &[Program]) -> BTreeSet<String> {
    let mut words: Vec<(&str, &str)> = programs
        .iter()
        .flat_map(|program| {
            std::iter::once((program.name.as_str(), program.name.as_str())).chain(
                program
                    .identifier
                    .as_deref()
                    .map(|identifier| (identifier, program.name.as_str())),
            )
        })
        .collect();
    // The longest first: at a place where two begin, the longer one stands.
    words.sort_by_key(|(word, _)| std::cmp::Reverse(word.len()));
    let bytes = text.as_bytes();
    let joins =
        |at: Option<&u8>| at.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    let mut found = BTreeSet::new();
    for at in 0..bytes.len() {
        if at > 0 && joins(bytes.get(at - 1)) {
            continue;
        }
        let standing = words
            .iter()
            .find(|(word, _)| text.get(at..).is_some_and(|rest| rest.starts_with(word)));
        if let Some((word, program)) = standing
            && !joins(bytes.get(at + word.len()))
        {
            found.insert((*program).to_owned());
        }
    }
    found
}

/// Whether the literal `text` names the file at `path`: its file's name,
/// that name up to its first `.` -- a reference picture written by its
/// name, `files-actions-menu` for `files-actions-menu.ppm.gz` --, or a
/// path its path ends with.
#[must_use]
pub fn names_file(text: &str, path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    !text.is_empty()
        && (name == text
            || name.split('.').next() == Some(text)
            || path
                .strip_suffix(text)
                .is_some_and(|before| before.ends_with('/')))
}

/// The machine tests of the test targets `targets` -- each its target as
/// [`Test::target`] says it, and its root's file -- in `tree`, with what
/// each sees of `programs`, near where at most [`SHARED_BY_AT_MOST`] of
/// them reach an item.
///
/// # Errors
///
/// A Rust file of the crates the reading cannot parse, each said.
pub fn read(
    tree: &Tree,
    targets: &[(String, String)],
    programs: &[Program],
) -> Result<Vec<Test>, Vec<atomos_conformance::Finding>> {
    let constants: BTreeSet<String> = programs
        .iter()
        .map(|program| atomos_programs::constant(&program.name))
        .collect();
    let enters = |krate: &str, name: &str| krate != TABLE || constants.contains(name);
    let roots: Vec<&str> = targets.iter().map(|(_, root)| root.as_str()).collect();
    // Each literal read once: the tests share most of theirs.
    let mut said: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut named = |seen: &Seen| -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for literal in &seen.literals {
            let programs = said
                .entry(literal.clone())
                .or_insert_with(|| programs_in(literal, programs));
            found.extend(programs.iter().cloned());
        }
        found
    };
    let target_of: BTreeMap<&str, &str> = targets
        .iter()
        .map(|(target, root)| (root.as_str(), target.as_str()))
        .collect();
    let mut tests = Vec::new();
    for reach in atomos_conformance::calls::reach(tree, &roots, enters, SHARED_BY_AT_MOST)? {
        let target = target_of
            .get(reach.root.as_str())
            .copied()
            .unwrap_or_default();
        tests.push(Test {
            target: target.to_owned(),
            name: reach.test,
            near_programs: named(&reach.near),
            shared_programs: named(&reach.shared),
            near: reach.near,
            shared: reach.shared,
        });
    }
    Ok(tests)
}

/// What a change reaches that a machine test can see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// It changes what every build reads, as the affected selection says
    /// ([`Selection::Every`]): it reaches every machine test, the ones that
    /// see its sights named all the same.
    pub every: bool,
    /// What it reaches that names a test that sees it near, in the order a
    /// test is asked for it: the programs, the crates, the files.
    pub sights: Vec<Sight>,
    /// The programs it reaches through a library more than
    /// [`SHARED_BY_AT_MOST`] of them are built from: a test that sees one
    /// is reached through a shared part, never named by it.
    pub wide: Vec<Sight>,
}

impl Change {
    /// What a change of the paths `changed`, whose affected selection is
    /// `selection`, reaches of `programs`: each crate whose own sources a
    /// path lies in -- beneath its directory, not in its `tests/`,
    /// `benches/` or `examples/` -- and each program it builds; each other
    /// program whose package the selection takes, a library of it
    /// changed, where at most [`SHARED_BY_AT_MOST`] are so taken, else
    /// [`Change::wide`]; and each path.
    #[must_use]
    pub fn of(changed: &[String], selection: &Selection, programs: &[Program]) -> Self {
        let crates: BTreeSet<&str> = changed
            .iter()
            .filter_map(|path| {
                // A file beneath a crate's directory: a file directly in
                // `crates/` is no crate's.
                let krate = atomos_conformance::domains::in_crate(path)
                    .filter(|krate| !krate.within.is_empty())?;
                let test = ["tests/", "benches/", "examples/"]
                    .iter()
                    .any(|beside| krate.within.starts_with(beside));
                (!test).then_some(krate.folder)
            })
            .collect();
        let program = |program: &Program| Sight::Program(program.name.clone());
        let mut sights: Vec<Sight> = programs
            .iter()
            .filter(|program| crates.contains(program.package.as_str()))
            .map(program)
            .collect();
        let taken: Vec<Sight> = match selection {
            Selection::Every(_) => Vec::new(),
            Selection::Crates(taken) => programs
                .iter()
                .filter(|program| {
                    taken.contains_key(&program.package)
                        && !crates.contains(program.package.as_str())
                })
                .map(program)
                .collect(),
        };
        let wide = if taken.len() > SHARED_BY_AT_MOST {
            taken
        } else {
            sights.extend(taken);
            Vec::new()
        };
        sights.extend(
            crates
                .into_iter()
                .map(|krate| Sight::Crate(krate.to_owned())),
        );
        sights.extend(changed.iter().map(|path| Sight::File(path.clone())));
        Self {
            every: matches!(selection, Selection::Every(_)),
            sights,
            wide,
        }
    }
}

/// How a change reaches a machine test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tier {
    /// It names the test: the test sees what it changed through an item at
    /// most [`SHARED_BY_AT_MOST`] tests reach.
    Named,
    /// It reaches the test through an item more tests reach, or as a change
    /// every build reads.
    Shared,
}

impl Tier {
    /// The word a line of the task's answer begins with.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Named => "named",
            Self::Shared => "shared",
        }
    }
}

/// A machine test a change reaches, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    /// The test.
    pub test: String,
    /// Its target.
    pub target: String,
    /// How the change reaches it.
    pub tier: Tier,
    /// What of the change it sees, where one thing is: none for a change
    /// every build reads.
    pub sight: Option<Sight>,
}

/// The machine tests of `tests` a change that reaches `change` reaches,
/// the named ones first, each tier in the tests' order: what the affected
/// stage says, the effect stage runs first and a landing runs before it.
#[must_use]
pub fn reached(tests: &[Test], change: &Change, programs: &[Program]) -> Vec<Reached> {
    let seen_near = |sight: &Sight| tests.iter().filter(|test| test.sees(sight, true)).count();
    let sights = through_needers(&change.sights, programs, &seen_near);
    let mut named = Vec::new();
    let mut shared = Vec::new();
    for test in tests {
        let reach = |sight: Option<&Sight>, tier: Tier| Reached {
            test: test.name.clone(),
            target: test.target.clone(),
            tier,
            sight: sight.cloned(),
        };
        let seen = |sight: &&Sight| test.sees(sight, true) || test.sees(sight, false);
        if let Some(sight) = sights.iter().find(|sight| test.sees(sight, true)) {
            named.push(reach(Some(sight), Tier::Named));
        } else if let Some(sight) = sights.iter().chain(&change.wide).find(seen) {
            shared.push(reach(Some(sight), Tier::Shared));
        } else if change.every {
            shared.push(reach(None, Tier::Shared));
        }
    }
    named.extend(shared);
    named
}

/// For each program of `programs`, in their order, the machine tests of
/// `tests` a change to it alone reaches -- to its crate's own sources,
/// which build it --, the named ones first ([`reached`]): what the table of
/// a landing's figures and the property of every program's sight read.
#[must_use]
pub fn by_program(tests: &[Test], programs: &[Program]) -> Vec<(String, Vec<Reached>)> {
    programs
        .iter()
        .map(|program| {
            let change = Change {
                every: false,
                sights: vec![
                    Sight::Program(program.name.clone()),
                    Sight::Crate(program.package.clone()),
                ],
                wide: Vec::new(),
            };
            (program.name.clone(), reached(tests, &change, programs))
        })
        .collect()
}

/// The lines `cargo xtask __machine-tests --programs` answers for `each`,
/// [`by_program`]'s: a head, then a program a line -- its name, how many
/// tests a change to it names and reaches through a shared part, and the
/// named ones, tab-separated.
#[must_use]
pub fn told_by_program(each: &[(String, Vec<Reached>)]) -> String {
    let mut text =
        String::from("# program, tests named, tests reached through a shared part, the named\n");
    for (program, reached) in each {
        let named: Vec<String> = reached
            .iter()
            .filter(|one| one.tier == Tier::Named)
            .map(|one| format!("{}/{}", one.target, one.test))
            .collect();
        writeln!(
            text,
            "{program}\t{}\t{}\t{}",
            named.len(),
            reached.len() - named.len(),
            named.join(" ")
        )
        .unwrap_or_default();
    }
    text
}

/// `sights`, and for each program among them no machine test sees near
/// (`seen_by`), the programs that need it -- which start it -- and so on
/// until one is seen, each once.
fn through_needers(
    sights: &[Sight],
    programs: &[Program],
    seen_by: &dyn Fn(&Sight) -> usize,
) -> Vec<Sight> {
    let mut all: Vec<Sight> = sights.to_vec();
    let mut open: Vec<String> = sights
        .iter()
        .filter_map(|sight| match sight {
            Sight::Program(name) => Some(name.clone()),
            Sight::Crate(_) | Sight::File(_) => None,
        })
        .collect();
    while let Some(name) = open.pop() {
        if seen_by(&Sight::Program(name.clone())) > 0 {
            continue;
        }
        for needer in programs
            .iter()
            .filter(|program| program.needs.contains(&name))
        {
            let sight = Sight::Program(needer.name.clone());
            if !all.contains(&sight) {
                all.push(sight);
                open.push(needer.name.clone());
            }
        }
    }
    all
}

/// The machine test targets of the repository at `root`, as [`read`] takes
/// them: each test target of [`Suite::Acceptance`] that cargo's metadata
/// and its head give it ([`suites::asked`]), its crate's folder -- its
/// package's name, flat or in its place -- with its name, and its root's
/// file.
///
/// # Errors
///
/// Cargo could not say the targets.
pub fn targets(root: &Path, cargo: &Cargo, index: &Tree) -> Result<Vec<(String, String)>, Error> {
    let inventory = suites::asked(root, cargo, index)?;
    Ok(inventory
        .units
        .iter()
        .filter(|unit| unit.suite == Suite::Acceptance && unit.what == "test")
        .filter_map(|unit| {
            let file = inventory
                .roots
                .get(&(unit.package.clone(), unit.name.clone()))?;
            Some((labelled(file, &unit.name)?, file.clone()))
        })
        .collect())
}

/// The label of the test target `name` whose root is the file at `root`:
/// its crate's folder -- its package's name, flat or in its place
/// ([`atomos_conformance::domains::in_crate`]) -- and its name,
/// `atomos-cli/qemu`; none for a root of no crate's.
fn labelled(root: &str, name: &str) -> Option<String> {
    let krate = atomos_conformance::domains::in_crate(root)?;
    Some(format!("{}/{name}", krate.folder))
}

atomos_error::error! {
    /// Why the machine tests could not be said.
    #[derive(Debug)]
    pub enum Error {
        /// The base could not be resolved.
        #[error("the change's base could not be found")]
        Baseless(#[from] crate::base::Baseless),
        /// The repository has no commit before the change.
        #[error("the change has no commit to compare with: {0}")]
        NoCommit(String),
        /// The affected selection could not be made.
        #[error("the affected selection could not be made")]
        Affected(#[from] affected::Error),
        /// The repository, or its index, could not be read.
        #[error("the repository could not be read")]
        Repository(#[from] crate::repository::Error),
        /// Cargo could not say the targets.
        #[error("the machine test targets could not be asked of cargo")]
        Targets(#[from] suites::Error),
        /// The work tree holds changes its `HEAD` does not, which the answer,
        /// headed by `HEAD`, would pass for its own.
        #[error("the work tree holds changes HEAD does not: {}", .0.join(", "))]
        Dirty(Vec<String>),
        /// A file of the crates could not be parsed.
        #[error("what the tests reach could not be read: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
        Unread(Vec<atomos_conformance::Finding>),
    }
}

/// The lines `cargo xtask __machine-tests` answers for `reached`, the change
/// from `base` to `head`: a head naming both commits, then a test a line --
/// its tier, its target, its name and what of the change it sees,
/// tab-separated.
#[must_use]
pub fn told(base: &str, head: &str, reached: &[Reached]) -> String {
    let mut text = format!(
        "# the machine tests the change {base}..{head} reaches: tier, target, test, what it sees\n"
    );
    for each in reached {
        let sight = each
            .sight
            .as_ref()
            .map_or_else(|| "what every build reads".to_owned(), ToString::to_string);
        writeln!(
            text,
            "{}\t{}\t{}\t{sight}",
            each.tier.word(),
            each.target,
            each.test
        )
        .unwrap_or_default();
    }
    text
}

/// The machine tests the change of the repository whose top is `root` (an
/// absolute path, as [`crate::repository::root`] says it) reaches since
/// its base -- the commit `named` names, or where none is named the one
/// Git's history says ([`crate::base::resolved`]) -- with the base and the
/// commit at `HEAD`, which is the change's whole: a work tree that holds
/// more is refused. Cargo asked as `cargo` for the machine test targets
/// ([`targets`]), the crates' Rust read from the index.
///
/// # Errors
///
/// [`Error`]'s cases.
pub fn of_change(
    root: &Path,
    named: Option<&str>,
    cargo: &Cargo,
) -> Result<(String, String, Vec<Reached>), Error> {
    let resolved = crate::base::resolved(root, named)?;
    let Some(base) = resolved.commit().map(str::to_owned) else {
        return Err(Error::NoCommit(resolved.to_string()));
    };
    let head = crate::base::resolved(root, Some("HEAD"))?
        .compared()
        .to_owned();
    let dirty = crate::repository::changed(root, &head)?;
    if !dirty.is_empty() {
        return Err(Error::Dirty(dirty));
    }
    let (selection, changed) = affected::selected(root, &base, &crate::flakes::target(root))?;
    let (tests, programs) = of_tree(root, cargo)?;
    let change = Change::of(&changed, &selection, &programs);
    Ok((base, head, reached(&tests, &change, &programs)))
}

/// The machine tests of the repository whose top is `root` (an absolute
/// path, as [`crate::repository::root`] says it), read from its index
/// with what each sees of the table's programs ([`Program::table`]), and
/// the programs: cargo asked as `cargo` for the machine test targets
/// ([`targets`]).
///
/// # Errors
///
/// The index could not be read, cargo could not say the targets, or a
/// file of the crates could not be parsed.
pub fn of_tree(root: &Path, cargo: &Cargo) -> Result<(Vec<Test>, Vec<Program>), Error> {
    let index = crate::repository::index(root, &["crates"])?;
    let targets = targets(root, cargo, &index)?;
    let programs = Program::table();
    let tests = read(&index, &targets, &programs).map_err(Error::Unread)?;
    Ok((tests, programs))
}

/// `cargo xtask __machine-tests [--repository <DIRECTORY>] [--base
/// <COMMIT>]`: the machine tests the change of the repository named, or
/// here, reaches since the base `--base` names, or else
/// [`crate::base::VARIABLE`]'s base or Git's ([`told`]); and `--programs`,
/// the tests a change to each program alone reaches ([`told_by_program`]).
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let root = optional::<PathBuf>(invocation, &grammar::REPOSITORY)?
        .unwrap_or_else(|| PathBuf::from("."));
    Ok(if invocation.flag(&PROGRAMS) {
        by_program_told(&root, output)
    } else {
        let base: Option<String> = optional(invocation, &BASE)?;
        change_told(&root, base.as_deref(), output)
    })
}

/// `cargo xtask __machine-tests`, for the repository at `root` and the
/// base `base` names, or else [`crate::base::VARIABLE`]'s.
fn change_told(root: &Path, base: Option<&str>, output: &Output) -> ExitCode {
    let named = base
        .map(str::to_owned)
        .or_else(|| std::env::var(crate::base::VARIABLE).ok());
    let answered = crate::repository::root(root)
        .map_err(Error::from)
        .and_then(|root| of_change(&root, named.as_deref(), &Cargo::cargo()));
    match answered {
        Ok((base, head, reached)) => {
            output.answer(&told(&base, &head, &reached));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&format!(
                "the machine tests could not be said: {}",
                atomos_error::said(&error)
            ));
            ExitCode::FAILURE
        }
    }
}

/// `cargo xtask __machine-tests --programs`, for the repository at `root`.
fn by_program_told(root: &Path, output: &Output) -> ExitCode {
    let read = crate::repository::root(root)
        .map_err(Error::from)
        .and_then(|root| of_tree(&root, &Cargo::cargo()));
    match read {
        Ok((tests, programs)) => {
            output.answer(&told_by_program(&by_program(&tests, &programs)));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&format!(
                "the machine tests could not be read: {}",
                atomos_error::said(&error)
            ));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::path::Path;

    use atomos_conformance::Tree;

    use super::{
        Change, Program, Reached, SHARED_BY_AT_MOST, Sight, Test, Tier, names_file, programs_in,
        reached, read,
    };
    use crate::affected::{self, Selection};

    /// A program of the cases' own.
    fn program(name: &str, identifier: Option<&str>, needs: &[&str]) -> Program {
        Program {
            name: name.to_owned(),
            package: name.to_owned(),
            identifier: identifier.map(str::to_owned),
            needs: needs.iter().map(|need| (*need).to_owned()).collect(),
        }
    }

    /// The cases' programs: Files, which needs its thumbnailer, which no
    /// test names; and the test daemon every machine runs.
    fn programs() -> Vec<Program> {
        vec![
            program(
                "atomos-files",
                Some("de.ts13.atomos.Files"),
                &["atomos-files-thumbnailer"],
            ),
            program("atomos-files-thumbnailer", None, &[]),
            program("atomos-testd", None, &[]),
        ]
    }

    /// A machine test target's files: a module of its own for Files, one
    /// that names a crate's path, one that names a reference picture, and
    /// more tests than [`SHARED_BY_AT_MOST`] that pass through the boot
    /// helper, which names the test daemon, and one that names it itself.
    fn machine() -> Tree {
        let mut many = String::new();
        for at in 0..=SHARED_BY_AT_MOST {
            writeln!(
                many,
                "#[test]\nfn boots_{at}() {{ crate::acceptance::booted(); }}"
            )
            .expect("written");
        }
        many.push_str("#[test]\nfn asks_testd() { let _ = \"atomos-testd.service\"; }\n");
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "crates/atomos-m/tests/qemu.rs",
                "#![cfg(feature = \"qemu\")]\nmod acceptance;\n\
                 #[path = \"qemu/desktop.rs\"]\nmod desktop;\n\
                 #[path = \"qemu/sealed.rs\"]\nmod sealed;\n\
                 #[path = \"qemu/many.rs\"]\nmod many;\n",
            ),
            (
                "crates/atomos-m/tests/qemu/desktop.rs",
                "#[test]\nfn opens_files() { crate::acceptance::files::opened(); }\n\
                 #[test]\nfn holds_the_menu() { crate::acceptance::held(\"files-actions-menu\"); }\n",
            ),
            (
                "crates/atomos-m/tests/qemu/sealed.rs",
                "#[test]\nfn seals() { let _ = atomos_image::sealed(); }\n",
            ),
            ("crates/atomos-m/tests/qemu/many.rs", many.as_str()),
            (
                "crates/atomos-m/tests/acceptance/mod.rs",
                "pub(crate) mod files;\n\
                 pub(crate) fn booted() { let _ = \"/usr/lib/atomos/atomos-testd\"; }\n\
                 pub(crate) fn held(name: &str) { let _ = name; }\n",
            ),
            (
                "crates/atomos-m/tests/acceptance/files.rs",
                "pub(crate) fn opened() { let _ = \"app-de.ts13.atomos.Files.service\"; }\n",
            ),
            ("crates/atomos-image/src/lib.rs", "pub fn sealed() {}\n"),
        ] {
            tree.insert(path, text.as_bytes());
        }
        tree
    }

    /// The fixture's tests, read with `programs`.
    fn tests_of(programs: &[Program]) -> Vec<Test> {
        read(
            &machine(),
            &[(
                "atomos-m/qemu".to_owned(),
                "crates/atomos-m/tests/qemu.rs".to_owned(),
            )],
            programs,
        )
        .expect("read")
    }

    /// Every crate taken, as the lock's change takes them.
    fn every() -> Selection {
        Selection::Every(affected::Every {
            path: "Cargo.lock".to_owned(),
            why: affected::Why::Maker,
        })
    }

    /// The crates `names` taken, each as holding the change.
    fn crates_of(names: impl IntoIterator<Item = String>) -> Selection {
        Selection::Crates(
            names
                .into_iter()
                .map(|name| {
                    let cause = affected::Cause {
                        path: "crates/x".to_owned(),
                        reach: affected::Reach::Holds,
                    };
                    (name, cause)
                })
                .collect(),
        )
    }

    /// The named tests and those reached through a shared part of what a
    /// change of `paths`, whose selection takes `crates`, reaches.
    fn tiers(
        tests: &[Test],
        programs: &[Program],
        paths: &[&str],
        crates: &[&str],
    ) -> [Vec<String>; 2] {
        let paths: Vec<String> = paths.iter().map(|path| (*path).to_owned()).collect();
        let selection = crates_of(crates.iter().map(|name| (*name).to_owned()));
        let change = Change::of(&paths, &selection, programs);
        let all = reached(tests, &change, programs);
        let of = |tier: Tier| {
            all.iter()
                .filter(|each| each.tier == tier)
                .map(|each| each.test.clone())
                .collect::<Vec<_>>()
        };
        [of(Tier::Named), of(Tier::Shared)]
    }

    /// Verifies: REQ-CI-6222. Technique: scenario with a breaker -- a
    /// program's row and no cargo edge from the test target to its crate,
    /// then the row taken away. Oracle: the module's rule: a change to a
    /// program's crate names the machine test that looks at it.
    #[test]
    fn a_program_s_row_names_the_machine_test_that_looks_at_it_without_a_cargo_edge() {
        let programs = programs();
        let tests = tests_of(&programs);
        let changed = ["crates/atomos-files/src/window/mod.rs"];
        assert_eq!(
            tiers(&tests, &programs, &changed, &["atomos-files"]),
            [vec!["desktop::opens_files".to_owned()], Vec::new()]
        );
        // The breaker: the row taken out, nothing names the test.
        let without: Vec<Program> = programs
            .iter()
            .filter(|program| program.name != "atomos-files")
            .cloned()
            .collect();
        let tests = tests_of(&without);
        assert_eq!(
            tiers(&tests, &without, &changed, &["atomos-files"]),
            [Vec::<String>::new(), Vec::new()]
        );
    }

    /// Verifies: REQ-CI-6222. Technique: partition of what a change
    /// reaches -- a program no test sees, reached through the program that
    /// needs it; a program every boot passes through, reached by more tests
    /// than the bound, and named by one test itself; a crate a test's path
    /// names; a reference picture a literal names; a test's own file; what
    /// every build reads. Oracle: the module's rule.
    #[test]
    fn a_change_names_what_sees_it_and_reaches_the_rest_through_what_they_share() {
        let programs = programs();
        let tests = tests_of(&programs);
        let opens = vec!["desktop::opens_files".to_owned()];
        assert_eq!(
            tiers(
                &tests,
                &programs,
                &["crates/atomos-files-thumbnailer/src/main.rs"],
                &["atomos-files-thumbnailer"]
            ),
            [opens.clone(), Vec::new()]
        );
        let boots: Vec<String> = (0..=SHARED_BY_AT_MOST)
            .map(|at| format!("many::boots_{at}"))
            .collect();
        assert_eq!(
            tiers(
                &tests,
                &programs,
                &["crates/atomos-testd/src/lib.rs"],
                &["atomos-testd"]
            ),
            [vec!["many::asks_testd".to_owned()], boots]
        );
        assert_eq!(
            tiers(
                &tests,
                &programs,
                &["crates/atomos-image/src/lib.rs"],
                &["atomos-image", "atomos-m"]
            ),
            [vec!["sealed::seals".to_owned()], Vec::new()]
        );
        assert_eq!(
            tiers(
                &tests,
                &programs,
                &["crates/atomos-m/tests/golden/files-actions-menu.ppm.gz"],
                &["atomos-m"]
            ),
            [vec!["desktop::holds_the_menu".to_owned()], Vec::new()]
        );
        assert_eq!(
            tiers(
                &tests,
                &programs,
                &["crates/atomos-m/tests/qemu/sealed.rs"],
                &["atomos-m"]
            ),
            [vec!["sealed::seals".to_owned()], Vec::new()]
        );
        // What every build reads reaches every test, naming none.
        let every = Change::of(&["Cargo.lock".to_owned()], &every(), &programs);
        let all = reached(&tests, &every, &programs);
        assert_eq!(all.len(), tests.len());
        assert!(
            all.iter()
                .all(|each| each.tier == Tier::Shared && each.sight.is_none())
        );
        // How each is reached, as the task says it.
        let told = super::told(
            "abc",
            "def",
            &[
                Reached {
                    test: "desktop::opens_files".to_owned(),
                    target: "atomos-m/qemu".to_owned(),
                    tier: Tier::Named,
                    sight: Some(Sight::Program("atomos-files".to_owned())),
                },
                Reached {
                    test: "sealed::seals".to_owned(),
                    target: "atomos-m/qemu".to_owned(),
                    tier: Tier::Named,
                    sight: Some(Sight::Crate("atomos-image".to_owned())),
                },
                Reached {
                    test: "many::boots_0".to_owned(),
                    target: "atomos-m/qemu".to_owned(),
                    tier: Tier::Shared,
                    sight: Some(Sight::File("crates/x/src/lib.rs".to_owned())),
                },
                all[0].clone(),
            ],
        );
        assert_eq!(
            told,
            format!(
                "# the machine tests the change abc..def reaches: tier, target, test, what it sees\n\
                 named\tatomos-m/qemu\tdesktop::opens_files\tprogram atomos-files\n\
                 named\tatomos-m/qemu\tsealed::seals\tcrate atomos-image\n\
                 shared\tatomos-m/qemu\tmany::boots_0\tfile crates/x/src/lib.rs\n\
                 shared\tatomos-m/qemu\t{}\twhat every build reads\n",
                all[0].test
            )
        );
    }

    /// Verifies: REQ-CI-6222. Technique: partition over where a crate
    /// lies: flat, in a domain, in a component. Oracle: the module's rule
    /// and the domains' layout (roadmap M3.82) -- a change to a program's
    /// crate names the program wherever the crate lies, a change to its
    /// tests alone none, a file directly in `crates/` no crate, and a test
    /// target is labelled by its crate's folder.
    #[test]
    fn a_program_s_crate_is_read_flat_or_in_its_place() {
        let programs = programs();
        for place in ["", "foundation/", "desktop/apps/files/"] {
            let source = format!("crates/{place}atomos-files/src/lib.rs");
            let change = Change::of(&[source], &crates_of(Vec::new()), &programs);
            assert!(
                change
                    .sights
                    .contains(&Sight::Program("atomos-files".to_owned())),
                "{place}: {:?}",
                change.sights
            );
            let test = format!("crates/{place}atomos-image/tests/x.rs");
            let change = Change::of(
                std::slice::from_ref(&test),
                &crates_of(Vec::new()),
                &programs,
            );
            assert_eq!(change.sights, [Sight::File(test)], "{place}");
            assert_eq!(
                super::labelled(
                    &format!("crates/{place}atomos-cli/tests/qemu/main.rs"),
                    "qemu"
                ),
                Some("atomos-cli/qemu".to_owned()),
                "{place}"
            );
        }
        assert_eq!(super::labelled("ci/qemu.rs", "qemu"), None);
        let beside = "crates/rustfmt.toml".to_owned();
        let change = Change::of(
            std::slice::from_ref(&beside),
            &crates_of(Vec::new()),
            &programs,
        );
        assert_eq!(change.sights, [Sight::File(beside)]);
    }

    /// Verifies: REQ-CI-6222. Technique: partition -- a crate's tests alone;
    /// a change every build reads beside a crate's; a library more programs
    /// than the bound are built from, and one as many as the bound. Oracle:
    /// the module's rule.
    #[test]
    fn a_change_every_build_reads_names_what_sees_the_rest_and_a_wide_library_names_none() {
        let programs = programs();
        let tests = tests_of(&programs);
        // A crate's tests are no crate a test sees: only their files.
        let change = Change::of(
            &["crates/atomos-image/tests/x.rs".to_owned()],
            &crates_of(Vec::new()),
            &programs,
        );
        assert_eq!(
            change.sights,
            [Sight::File("crates/atomos-image/tests/x.rs".to_owned())]
        );
        let both = Change::of(
            &[
                "Cargo.lock".to_owned(),
                "crates/atomos-files/src/lib.rs".to_owned(),
            ],
            &every(),
            &programs,
        );
        let all = reached(&tests, &both, &programs);
        assert_eq!(all.len(), tests.len());
        assert_eq!(
            all[0].sight,
            Some(Sight::Program("atomos-files".to_owned()))
        );
        assert_eq!(
            all.iter()
                .filter(|each| each.tier == Tier::Named)
                .map(|each| each.test.as_str())
                .collect::<Vec<_>>(),
            ["desktop::opens_files"]
        );
        // A library more programs than the bound are built from reaches
        // the tests that see one of them through a shared part alone; one
        // fewer, and it names them.
        let mut wider = programs.clone();
        let libraries: Vec<String> = (0..SHARED_BY_AT_MOST)
            .map(|at| format!("atomos-built-{at}"))
            .collect();
        wider.extend(libraries.iter().map(|name| program(name, None, &[])));
        let mut taken: BTreeSet<String> = libraries.iter().cloned().collect();
        taken.extend(["atomos-files".to_owned(), "atomos-shared".to_owned()]);
        let library = ["crates/atomos-shared/src/lib.rs".to_owned()];
        let wide = Change::of(&library, &crates_of(taken.clone()), &wider);
        assert_eq!(wide.wide.len(), SHARED_BY_AT_MOST + 1);
        assert_eq!(
            reached(&tests, &wide, &wider),
            [Reached {
                test: "desktop::opens_files".to_owned(),
                target: "atomos-m/qemu".to_owned(),
                tier: Tier::Shared,
                sight: Some(Sight::Program("atomos-files".to_owned())),
            }]
        );
        taken.retain(|name| name != "atomos-built-0");
        let narrow = Change::of(&library, &crates_of(taken), &wider);
        assert_eq!(narrow.wide, Vec::new());
        assert_eq!(
            reached(&tests, &narrow, &wider)
                .iter()
                .map(|each| (each.test.as_str(), each.tier.clone()))
                .collect::<Vec<_>>(),
            [("desktop::opens_files", Tier::Named)]
        );
    }

    /// Verifies: REQ-CI-6222. Technique: partition (a name in a path and
    /// in a unit's name, an identifier in a unit's name, a longer program's
    /// name and identifier at the same place, a name inside a longer word,
    /// none). Oracle: the module's rule of a word of its own.
    #[test]
    fn a_literal_names_a_program_by_its_name_or_identifier_as_a_word_of_its_own() {
        let programs = vec![
            program("atomos-files", Some("de.ts13.atomos.Files"), &[]),
            program("atomos-files-thumbnailer", None, &[]),
            program("atomos-clocks", Some("de.ts13.atomos.Clocks"), &[]),
            program(
                "atomos-clocks-alarms",
                Some("de.ts13.atomos.Clocks.Alarms"),
                &[],
            ),
        ];
        let named =
            |text: &str| -> Vec<String> { programs_in(text, &programs).into_iter().collect() };
        assert_eq!(named("/usr/bin/atomos-files"), ["atomos-files"]);
        assert_eq!(named("atomos-files.service"), ["atomos-files"]);
        assert_eq!(named("app-de.ts13.atomos.Files.service"), ["atomos-files"]);
        assert_eq!(
            named("atomos-files-thumbnailer"),
            ["atomos-files-thumbnailer"]
        );
        assert_eq!(
            named("de.ts13.atomos.Clocks.Alarms and de.ts13.atomos.Clocks"),
            ["atomos-clocks", "atomos-clocks-alarms"]
        );
        assert_eq!(named("de.ts13.atomos.FilesExtra"), Vec::<String>::new());
        assert_eq!(named("xatomos-files atomos-files_x"), Vec::<String>::new());
        assert_eq!(named(""), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6222. Technique: partition (a file's name, its
    /// name to its first dot, a path it ends with; a part of a name, a
    /// path's middle, nothing). Oracle: the module's rule.
    #[test]
    fn a_literal_names_a_file_by_its_name_or_a_path_it_ends_with() {
        let path = "crates/m/tests/golden/desktop/files-actions-menu.ppm.gz";
        for (text, names) in [
            ("files-actions-menu.ppm.gz", true),
            ("files-actions-menu", true),
            ("desktop/files-actions-menu.ppm.gz", true),
            ("menu", false),
            ("actions-menu.ppm.gz", false),
            ("golden/desktop", false),
            ("", false),
        ] {
            assert_eq!(names_file(text, path), names, "{text}");
        }
    }

    /// The crates each security module of a landing proves, as QA confirmed
    /// them for the list the landing's start set kept by hand (2026-12-30),
    /// with the three crates that list missed of `pcr7`'s (cut 3).
    const PROVEN: &[(&str, &[&str])] = &[
        (
            "signer",
            &["atomos-device-signer", "atomos-signer", "atomos-tpm"],
        ),
        (
            "pcr7",
            &[
                "atomos-attestation",
                "atomos-cryptography",
                "atomos-image",
                "atomos-qemu",
            ],
        ),
        ("sandboxed", &["atomos-qemu"]),
        ("protection", &["atomos-config"]),
        ("sealed", &["atomos-init", "atomos-tpm", "atomos-fat"]),
        ("floor", &["atomos-update", "atomos-tpm", "atomos-init"]),
        ("vault_opened", &["atomos-keyring", "atomos-vault"]),
        (
            "vault_sealed",
            &[
                "atomos-keyring",
                "atomos-tpm",
                "atomos-vault",
                "atomos-init",
            ],
        ),
    ];

    /// Verifies: REQ-CI-6222. Technique: scenario on the real tree -- the
    /// paths of 728800a5dd5, Files's menu opened from the keyboard at its
    /// item, which no cargo edge took to a machine test, and a change to
    /// each crate a security module proves ([`PROVEN`]), which reaches it,
    /// and names `pcr7` for its four. Oracle: the
    /// finding of foldtrainmends (open red b065cc3ec5): the desktop
    /// session's test that opens Files's menu sees Files; QA's pairs.
    #[test]
    fn files_s_menu_names_the_desktop_session_and_pcr7_s_crates_name_pcr7() {
        let (tests, programs) = real();
        let root =
            crate::repository::root(Path::new(env!("CARGO_MANIFEST_DIR"))).expect("the repository");
        // The tests a change of `paths` reaches, by the selection the
        // affected stage makes of them (`affected::selected`'s: the
        // workspace's crates and what their files read, where none names
        // the root), each its tier with its target and name.
        let members = affected::members(&root, &crate::process::Program::cargo())
            .expect("the workspace's crates");
        let working = crate::repository::working(&root, &["crates/"]).expect("the crates' files");
        let (reads, rooted) =
            affected::reads(working.under(&[""]), &members).expect("the crates' reads");
        assert_eq!(
            rooted,
            Vec::<String>::new(),
            "the affected stage refuses the tree"
        );
        let reaching = |paths: &[String]| -> Vec<(Tier, String)> {
            let selection =
                affected::reached(paths, &members, &reads, &std::collections::BTreeMap::new());
            reached(tests, &Change::of(paths, &selection, programs), programs)
                .into_iter()
                .map(|each| (each.tier, format!("{} {}", each.target, each.test)))
                .collect()
        };
        let files = [
            "crates/atomos-files/src/window/mod.rs".to_owned(),
            "crates/atomos-files/tests/window/browsing.rs".to_owned(),
        ];
        let pairs: Vec<(&str, &str)> = PROVEN
            .iter()
            .flat_map(|(module, crates)| crates.iter().map(move |krate| (*module, *krate)))
            .collect();
        let answers: Vec<Vec<(Tier, String)>> = pairs
            .iter()
            .map(|(_, krate)| vec![format!("crates/{krate}/src/lib.rs")])
            .chain(std::iter::once(files.to_vec()))
            .map(|paths| reaching(&paths))
            .collect();
        let names = |answer: &[(Tier, String)], tier: Option<Tier>, module: &str| {
            answer.iter().any(|(each, test)| {
                tier.as_ref().is_none_or(|tier| each == tier)
                    && test.contains(&format!("/qemu {module}::"))
            })
        };
        assert!(answers.last().is_some_and(|answer| names(
            answer,
            Some(Tier::Named),
            "desktop_session"
        )));
        // Every crate QA paired with a module reaches it, named or through
        // a shared part; pcr7's are named.
        let missed: Vec<&(&str, &str)> = pairs
            .iter()
            .zip(&answers)
            .filter(|((module, _), answer)| {
                !names(answer, None, module)
                    || (*module == "pcr7" && !names(answer, Some(Tier::Named), module))
            })
            .map(|(pair, _)| pair)
            .collect();
        assert_eq!(missed, Vec::<&(&str, &str)>::new());
    }

    /// A repository of a workspace whose one member's QEMU target looks at
    /// Files, its library `library`, and of a fuzz project, its files
    /// committed.
    fn repository(library: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let lock = |name: &str| {
            format!(
                "# This file is automatically @generated by Cargo.\n# It is not intended for \
                 manual editing.\nversion = 4\n\n[[package]]\nname = \"{name}\"\nversion = \
                 \"0.1.0\"\n"
            )
        };
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-m\"]\n".to_owned(),
            ),
            ("Cargo.lock", lock("atomos-m")),
            (
                "crates/atomos-m/Cargo.toml",
                "[package]\nname = \"atomos-m\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [features]\nqemu = []\n\n[[test]]\nname = \"qemu\"\nrequired-features = \
                 [\"qemu\"]\n"
                    .to_owned(),
            ),
            ("crates/atomos-m/src/lib.rs", library.to_owned()),
            (
                "crates/atomos-m/tests/qemu.rs",
                "#[test]\nfn opens_files() { let _ = \"app-de.ts13.atomos.Files.service\"; }\n"
                    .to_owned(),
            ),
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"atomos-fuzz\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [workspace]\n"
                    .to_owned(),
            ),
            ("fuzz/Cargo.lock", lock("atomos-fuzz")),
            ("fuzz/src/lib.rs", String::new()),
        ] {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        }
        atomos_testkit::repository::made(root, &[]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "--no-verify", "-m", "first"]);
        directory
    }

    /// Git asked in `root`, which must agree.
    fn git(root: &Path, arguments: &[&str]) {
        let said = crate::process::Program::new("git")
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    }

    /// What `cargo xtask __machine-tests` answers with `arguments`, and how
    /// it exits.
    fn asked(arguments: &[&str]) -> (String, String) {
        let mut words: Vec<std::ffi::OsString> = vec!["xtask".into(), "__machine-tests".into()];
        words.extend(arguments.iter().map(std::ffi::OsString::from));
        let (output, kept) = atomos_output::Output::kept(false);
        let exit = crate::task::dispatch(words, &output);
        (format!("{exit:?}"), kept.answered())
    }

    /// Verifies: REQ-CI-6222. Technique: scenario on a repository of its
    /// own -- a change since its base, and the table of every program --
    /// with fault injection: a selection that fails, a repository without a
    /// commit, none at all, a work tree that holds more than its commit, a
    /// workspace and a fuzz project cargo cannot read, a file that does
    /// not parse, and words out of the task's form. Oracle: the task's
    /// statement of its lines and its statuses.
    #[test]
    fn the_task_says_the_machine_tests_a_change_reaches_or_why_it_cannot() {
        let failure = format!("{:?}", std::process::ExitCode::FAILURE);
        let success = format!("{:?}", std::process::ExitCode::SUCCESS);
        let made = repository("");
        let root = made.path();
        let base = base_of(root);
        let base = base.as_str();
        std::fs::create_dir_all(root.join("crates/atomos-files/src")).expect("made");
        std::fs::write(root.join("crates/atomos-files/src/lib.rs"), "").expect("written");
        committed(root);
        let head = base_of(root);
        let place = root.display().to_string();
        assert_eq!(
            asked(&["--repository", &place, "--base", base]),
            (
                success.clone(),
                format!(
                    "# the machine tests the change {base}..{head} reaches: tier, target, test, what \
                     it sees\nnamed\tatomos-m/qemu\topens_files\tprogram atomos-files\n"
                )
            )
        );
        let (exit, table) = asked(&["--programs", "--repository", &place]);
        assert_eq!(exit, success);
        assert!(
            table.contains("\natomos-files\t1\t0\tatomos-m/qemu/opens_files\n"),
            "{table}"
        );
        assert!(table.contains("\natomos-weather\t0\t0\t\n"), "{table}");
        // The words out of form, and a place that is no repository.
        let usage = format!("{:?}", std::process::ExitCode::from(crate::task::USAGE));
        assert_eq!(asked(&[&place]).0, usage);
        assert_eq!(asked(&["--programs", "--base", base]).0, usage);
        let outside = tempfile::tempdir().expect("a directory of the test's own");
        let elsewhere = outside.path().display().to_string();
        assert_eq!(
            asked(&["--repository", &elsewhere, "--base", base]).0,
            failure
        );
        assert_eq!(
            asked(&["--programs", "--repository", &elsewhere]).0,
            failure
        );
        // Each way it cannot be said.
        let cargo = crate::process::Program::cargo();
        let said = |result: Result<(String, String, Vec<Reached>), super::Error>| {
            atomos_error::said(&result.expect_err("refused"))
        };
        assert!(said(super::of_change(root, Some("nowhere"), &cargo)).contains("base"));
        let unborn = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(unborn.path(), &[]);
        assert!(said(super::of_change(unborn.path(), None, &cargo)).contains("no commit"));
        // A crate that climbs to the repository's root, which the
        // selection refuses.
        let failing = repository("pub const ROOT: &str = \"../..\";\n");
        assert!(
            said(super::of_change(
                failing.path(),
                Some(base_of(failing.path()).as_str()),
                &cargo
            ))
            .contains("affected selection")
        );
        // A change HEAD does not hold is refused, not passed for HEAD's.
        std::fs::write(root.join("crates/atomos-files/src/more.rs"), "").expect("written");
        let dirty = said(super::of_change(root, Some(base), &cargo));
        assert!(
            dirty.contains("HEAD does not") && dirty.contains("crates/atomos-files/src/more.rs"),
            "{dirty}"
        );
        // A workspace cargo cannot read: the selection, which asks cargo
        // for the workspace's crates first, refuses it; the fuzz targets'
        // project, which it does not ask, leaves the targets unsaid.
        std::fs::write(root.join("Cargo.toml"), "[workspace\n").expect("written");
        committed(root);
        assert!(said(super::of_change(root, Some(base), &cargo)).contains("affected selection"));
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-m\"]\n",
        )
        .expect("written");
        let fuzz = root.join("fuzz/Cargo.toml");
        let project = std::fs::read_to_string(&fuzz).expect("read");
        std::fs::write(&fuzz, "[package\n").expect("written");
        committed(root);
        assert!(said(super::of_change(root, Some(base), &cargo)).contains("targets"));
        std::fs::write(&fuzz, project).expect("written");
        // A file that lexes but does not parse: the selection reads its
        // tokens alone.
        std::fs::write(
            root.join("crates/atomos-m/tests/qemu.rs"),
            "fn f() { let }\n",
        )
        .expect("written");
        committed(root);
        assert!(said(super::of_change(root, Some(base), &cargo)).contains("what the tests reach"));
    }

    /// Every file of the work tree at `root` committed.
    fn committed(root: &Path) {
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "--no-verify", "-m", "next"]);
    }

    /// The commit at `root`'s `HEAD`.
    fn base_of(root: &Path) -> String {
        let said = crate::process::Program::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("git ran");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    }

    /// The programs an image carries, or a machine's test runs, that no
    /// machine test names, one a row.
    const UNSEEN: &str = "ci/unseen-programs.tsv";

    /// Verifies: REQ-CI-6222. Technique: property over the real table --
    /// every program an image carries or a machine's test runs, and every
    /// row of the list of those none names. Oracle: specification -- each
    /// is named by a machine test a change to it alone reaches, or the list
    /// says it, and the list says no other.
    #[test]
    fn every_program_a_machine_runs_is_seen_or_said_unseen() {
        let (tests, programs) = real();
        let on_machines = atomos_programs::PROGRAMS
            .iter()
            .filter(|program| program.reach != atomos_programs::Reach::BuiltOnly)
            .map(|program| program.name)
            .chain(atomos_programs::TESTED_TOOLS.iter().map(|tool| tool.name));
        let named: BTreeSet<String> = super::by_program(tests, programs)
            .into_iter()
            .filter(|(_, reached)| reached.iter().any(|each| each.tier == Tier::Named))
            .map(|(program, _)| program)
            .collect();
        let unseen: BTreeSet<String> = on_machines
            .filter(|name| !named.contains(*name))
            .map(str::to_owned)
            .collect();
        let root =
            crate::repository::root(Path::new(env!("CARGO_MANIFEST_DIR"))).expect("the repository");
        let said: BTreeSet<String> = std::fs::read_to_string(root.join(UNSEEN))
            .expect("the list")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split('\t').next())
            .map(str::to_owned)
            .collect();
        assert_eq!(said, unseen);
        // And none names more than three rounds of the machines the effect
        // stage boots at once on a build VM.
        let most = super::by_program(tests, programs)
            .into_iter()
            .map(|(program, reached)| {
                let named = reached.iter().filter(|each| each.tier == Tier::Named);
                (named.count(), program)
            })
            .max();
        assert!(
            most.as_ref()
                .is_some_and(|(named, _)| *named <= super::NAMED_AT_MOST),
            "{most:?}"
        );
    }

    /// The real tree's machine tests, read from its index once, and the
    /// table's programs.
    fn real() -> &'static (Vec<Test>, Vec<Program>) {
        static REAL: std::sync::OnceLock<(Vec<Test>, Vec<Program>)> = std::sync::OnceLock::new();
        REAL.get_or_init(|| {
            let root = crate::repository::root(Path::new(env!("CARGO_MANIFEST_DIR")))
                .expect("the repository");
            super::of_tree(&root, &crate::process::Program::cargo()).expect("the real tree")
        })
    }
}
