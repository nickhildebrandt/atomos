// SPDX-License-Identifier: Apache-2.0

//! Where each program the oracle groups run comes from: the preflight's
//! proof that `ci/tools.tsv` declares everything the mechanism and flakes
//! stages need (the owner, 2026-12-20: one list; roadmap M0.250).
//!
//! An oracle group of `ci/oracles.tsv` names the programs its tests ask,
//! and a group whose program the machine lacks is skipped by name -- which
//! fails the run. A machine set up from the list alone must therefore have
//! every one of them, and the list is only true where each comes from a
//! package it brings. So before a run of either stage, each program, file
//! and Python module a group needs is found on the machine and traced to
//! the Debian package that installed it, by dpkg's own records:
//!
//! - **found**: a program along `PATH`, or at the path the group writes; a
//!   file at its path; a module among Debian's Python modules
//!   (`/usr/lib/python3/dist-packages`);
//! - **owned**: the packages whose file lists (`/var/lib/dpkg/info/*.list`,
//!   one of each architecture each is installed for) hold the path -- a
//!   directory is every one's that lists it, any of which serves -- as
//!   written, or with `/usr` put on or taken off, the two places a merged
//!   `/usr` gives one file -- else the package that owns where its symbolic
//!   link points, link by link; a command of the alternatives system
//!   (`/etc/alternatives/<name>`) is owned by every package its record
//!   offers it from (`/var/lib/dpkg/alternatives/<name>`), any of which
//!   serves, and a link of it that has no record of its own is followed on;
//! - **declared**: the package is one every Debian system holds --
//!   essential, or of priority required -- or a package row of the list
//!   for the stages, or one they need (`Pre-Depends` and `Depends`, of each
//!   relationship the first alternative installed, as apt takes it), so
//!   that installing the rows brings it. A package of priority important
//!   is no default: a minimal system, a container's, holds none.
//!
//! What is not found, owned or declared is said with the groups that need
//! it, and the run starts no job: the row to add is a package the message
//! names. The kernel's interfaces (`/proc`, `/sys`) are no package's; a
//! file of dpkg's own records (`/var/lib/dpkg/info/<package>.<what>`) is
//! that package's. A program no package owns is declared only as the
//! program of a `cargo` or `program` row, or as cargo itself, which the
//! list's base brings (`docs/host-tools.md`). A package whose relationships
//! do not read brings nothing: the tracing can only name too much, never
//! pass too much.
//!
//! A group whose programs are pinned (`pinned`, decision 0077) looks for
//! them first among the packages `ci/oracles/packages` pins, laid out over
//! the machine's own: a need of it the machine does not have is the pinned
//! environment's, and the group's own run fails where that lacks it; one
//! the machine has is declared also where a pinned package installed it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use atomos_conformance::oracles::groups::{self, Group, Need, Row};
use atomos_conformance::tools::Kind;
use atomos_debian::status;

use crate::model::Stage;
use crate::tools::Tool;

/// The stages that run the oracle groups: the mechanism stage, and the
/// flakes stage, which runs them again.
pub const STAGES: [Stage; 2] = [Stage::Mechanism, Stage::Flakes];

/// The packages the pinned oracle groups' programs are laid out from, from
/// the repository's root (decision 0077).
pub const PINNED: &str = "ci/oracles/packages";

/// Where dpkg keeps a package's records: `<package>.list`, its files, among
/// them.
const RECORDS: &str = "/var/lib/dpkg/info";

/// Where the alternatives system keeps what offers each of its commands.
const ALTERNATIVES: &str = "/var/lib/dpkg/alternatives";

/// Where it lays each command's link.
const ALTERNATIVE_LINKS: &str = "/etc/alternatives";

/// Where Debian's Python modules are.
const MODULES: &str = "/usr/lib/python3/dist-packages";

/// The kernel's interfaces, which no package installs.
const KERNEL: [&str; 2] = ["/proc", "/sys"];

/// What the list's base brings before any row: cargo, by rustup.
const BASE: [&str; 1] = ["cargo"];

/// The package of Debian's that brings [`BASE`] where rustup is Debian's
/// own, as the README's first step installs it. No row names it: a machine
/// whose rustup came from rustup.rs needs no second one.
const BASE_PACKAGE: &str = "rustup";

/// The links followed from a program to its file, at most.
const HOPS: usize = 16;

/// How the machine's files are looked at: this machine's, or a test's.
pub trait Look {
    /// The text of the file at `path`; none where there is no file to be
    /// read.
    fn text(&self, path: &Path) -> Option<String>;
    /// Whether anything is at `path`, its links followed.
    fn exists(&self, path: &Path) -> bool;
    /// Where the symbolic link at `path` points, as it is written; none
    /// where `path` is no link.
    fn link(&self, path: &Path) -> Option<PathBuf>;
}

/// This machine's files.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThisMachine;

impl Look for ThisMachine {
    fn text(&self, path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn link(&self, path: &Path) -> Option<PathBuf> {
        std::fs::read_link(path).ok()
    }
}

/// What an oracle group needs that the list does not declare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undeclared {
    /// The need, as the list writes it: `nmap`, `file=<path>`,
    /// `python3/<module>`.
    pub need: String,
    /// The groups that need it, as `<crate>` or `<crate> (<filter>)`.
    pub groups: Vec<String>,
    /// Why it is not declared: not on the machine, owned by no package, or
    /// the package it comes from, which no row brings.
    pub why: String,
}

atomos_error::error! {
    /// Why the machine's packages, or the groups held to them, could not be
    /// read.
    #[derive(Debug)]
    pub enum Error {
        /// A list of the repository could not be read.
        #[error("{path} could not be read")]
        List {
            /// The list: the oracle groups, or the pinned packages.
            path: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// dpkg's status could not be read.
        #[error("{} could not be read", status::PATH)]
        Unread,
        /// dpkg's status is not one dpkg writes.
        #[error("dpkg's status does not read")]
        Status(#[source] status::Error),
        /// The oracle groups' list declares no columns, or others than its
        /// reader reads: no group of it could be traced.
        #[error(
            "{} does not read, so no oracle group's needs are traced", groups::ORACLES
        )]
        Groups(#[source] atomos_tsv::Undeclared),
    }
}

/// What of an oracle group's needs is traced to a package: a program, a
/// file or a module; never `pinned` or `network`, which name none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Traced<'a> {
    /// A program, by its name or its whole path.
    Program(&'a str),
    /// A file a test reads.
    File(&'a str),
    /// A module of Python's.
    Module(&'a str),
}

impl<'a> Traced<'a> {
    /// The need traced, where `need` names something on the machine.
    fn of(need: Need<'a>) -> Option<Self> {
        match need {
            Need::Program(program) => Some(Self::Program(program)),
            Need::File(file) => Some(Self::File(file)),
            Need::Module(module) => Some(Self::Module(module)),
            Need::Pinned | Need::Network => None,
        }
    }

    /// The word of the list it is.
    fn word(self) -> String {
        match self {
            Self::Program(program) => program.to_owned(),
            Self::File(file) => format!("file={file}"),
            Self::Module(module) => format!("python3/{module}"),
        }
    }
}

/// A package installed, as dpkg's status says it.
#[derive(Debug, Clone, Default)]
struct Installed {
    /// The architectures it is installed for, each with a file list.
    architectures: BTreeSet<String>,
    /// Whether every Debian system holds it.
    default: bool,
    /// What it needs: each relationship's alternatives, by name, in the
    /// order written.
    needs: Vec<Vec<String>>,
}

/// The machine's packages: each installed, and the packages each name --
/// its own, or a virtual one -- is had by.
#[derive(Debug, Default)]
struct Packages {
    /// Every package installed and settled, by its name.
    installed: BTreeMap<String, Installed>,
    /// The packages installed that answer to each name.
    named: BTreeMap<String, BTreeSet<String>>,
}

impl Packages {
    /// The packages of dpkg's status `text`. A package installed for more
    /// than one architecture is one package of each; one whose
    /// relationships do not read needs nothing and provides nothing.
    fn read(text: &str) -> Result<Self, status::Error> {
        let mut packages = Self::default();
        for package in status::read(text)? {
            if !package.status.settled() {
                continue;
            }
            let needs: Vec<Vec<String>> = package
                .needs()
                .unwrap_or_default()
                .into_iter()
                .map(|relation| {
                    relation
                        .alternatives
                        .into_iter()
                        .map(|alternative| alternative.name)
                        .collect()
                })
                .collect();
            for name in package
                .names()
                .unwrap_or_else(|_| vec![package.name.to_owned()])
            {
                packages
                    .named
                    .entry(name)
                    .or_default()
                    .insert(package.name.to_owned());
            }
            let installed = packages
                .installed
                .entry(package.name.to_owned())
                .or_default();
            installed
                .architectures
                .extend(package.architecture().map(str::to_owned));
            installed.default |= package.simple("Essential") == Some("yes")
                || package.simple("Priority") == Some("required");
            installed.needs.extend(needs);
        }
        Ok(packages)
    }

    /// The package a relationship on `name` is had by, as a fresh machine
    /// would have it: the installed package of that name; else, for a
    /// virtual name, its one installed provider. A virtual name several
    /// installed packages provide brings none of them: which one apt takes
    /// on a fresh machine is not this machine's to say (a hand-installed
    /// `gawk` beside the required `mawk`, both providing `awk`).
    fn had_by(&self, name: &str) -> Option<(&String, &Installed)> {
        if let Some(own) = self.installed.get_key_value(name) {
            return Some(own);
        }
        let mut providers = self.named.get(name)?.iter();
        let (Some(only), None) = (providers.next(), providers.next()) else {
            return None;
        };
        self.installed.get_key_value(only.as_str())
    }

    /// Every package `roots` and the defaults bring: those installed, and
    /// of each relationship of one of them the first alternative had by a
    /// package ([`Packages::had_by`]), as far as it goes.
    fn brought(&self, roots: &[&str]) -> BTreeSet<String> {
        let mut brought: BTreeSet<String> = BTreeSet::new();
        let mut next: Vec<(&String, &Installed)> = self
            .installed
            .iter()
            .filter(|(_, installed)| installed.default)
            .chain(
                roots
                    .iter()
                    .filter_map(|root| self.installed.get_key_value(*root)),
            )
            .collect();
        while let Some((name, installed)) = next.pop() {
            if !brought.insert(name.clone()) {
                continue;
            }
            for alternatives in &installed.needs {
                next.extend(
                    alternatives
                        .iter()
                        .find_map(|alternative| self.had_by(alternative)),
                );
            }
        }
        brought
    }
}

/// Every path a package installed holds, with every package whose file list
/// holds it -- a directory is each one's that lists it: dpkg's file lists,
/// read through `look`.
fn owners(packages: &Packages, look: &dyn Look) -> BTreeMap<PathBuf, BTreeSet<String>> {
    let mut owners = BTreeMap::new();
    for (name, installed) in &packages.installed {
        // A package of one architecture keeps `<name>.list`; one of
        // several, `<name>:<architecture>.list` of each.
        let lists = std::iter::once(format!("{name}.list")).chain(
            installed
                .architectures
                .iter()
                .map(|architecture| format!("{name}:{architecture}.list")),
        );
        for list in lists.filter_map(|list| look.text(&Path::new(RECORDS).join(list))) {
            for path in list.lines() {
                owners
                    .entry(PathBuf::from(path))
                    .or_insert_with(BTreeSet::new)
                    .insert(name.clone());
            }
        }
    }
    owners
}

/// `path` and its twin under a merged `/usr`: `/usr/bin/x` and `/bin/x`.
fn twins(path: &Path) -> [PathBuf; 2] {
    let twin = path.strip_prefix("/usr").map_or_else(
        |_| Path::new("/usr").join(path.strip_prefix("/").unwrap_or(path)),
        |rest| Path::new("/").join(rest),
    );
    [path.to_owned(), twin]
}

/// `path` with `.` and `..` taken out, as written: no link followed.
fn tidied(path: &Path) -> PathBuf {
    let mut tidied = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                tidied.pop();
            }
            Component::CurDir => {}
            other => tidied.push(other),
        }
    }
    tidied
}

/// Who installed what a group needs at `path`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Owner {
    /// The kernel's interface.
    Kernel,
    /// These packages, any of which serves: one, every package whose file
    /// list holds a directory, or every package that offers a command of
    /// the alternatives system.
    Packages(BTreeSet<String>),
    /// No package.
    Nobody,
}

/// Who installed `path`, following its links.
fn owner(path: &Path, owners: &BTreeMap<PathBuf, BTreeSet<String>>, look: &dyn Look) -> Owner {
    if KERNEL.iter().any(|kernel| path.starts_with(kernel)) {
        return Owner::Kernel;
    }
    // A record of dpkg's own is the package's it records.
    if let Ok(record) = path.strip_prefix(RECORDS)
        && let Some((name, _)) = record.to_str().and_then(|record| record.rsplit_once('.'))
        && let Some(package) = name.split(':').next()
        && !package.is_empty()
    {
        return Owner::Packages(BTreeSet::from([package.to_owned()]));
    }
    let mut at = tidied(path);
    for _ in 0..HOPS {
        if let Some(packages) = twins(&at).iter().find_map(|twin| owners.get(twin)) {
            return Owner::Packages(packages.clone());
        }
        // A command with a record of its own; a link of a command without
        // one -- a follower of another's -- is followed on.
        if let Ok(command) = at.strip_prefix(ALTERNATIVE_LINKS)
            && let offering @ Owner::Packages(_) = offered(command, owners, look)
        {
            return offering;
        }
        let Some(target) = look.link(&at) else {
            break;
        };
        at = tidied(&at.parent().unwrap_or(Path::new("/")).join(target));
    }
    Owner::Nobody
}

/// Every package that offers `command` of the alternatives system: the
/// owners of the paths its record lists after its head -- each offer's
/// file and the files that follow it.
fn offered(command: &Path, owners: &BTreeMap<PathBuf, BTreeSet<String>>, look: &dyn Look) -> Owner {
    let record = look
        .text(&Path::new(ALTERNATIVES).join(command))
        .unwrap_or_default();
    let packages: BTreeSet<String> = record
        .split_once("\n\n")
        .map_or("", |(_, offers)| offers)
        .lines()
        .filter(|line| line.starts_with('/'))
        .filter_map(|line| {
            twins(Path::new(line))
                .iter()
                .find_map(|twin| owners.get(twin))
        })
        .flatten()
        .cloned()
        .collect();
    if packages.is_empty() {
        Owner::Nobody
    } else {
        Owner::Packages(packages)
    }
}

/// Whether the machine `look` reads has `need` -- a program along the
/// directories of `path` or at its whole path, a file, a module of
/// Python's -- as the preflight finds it: the one finding of
/// a need, which the oracle groups' runs ask too
/// ([`crate::test_steps::oracles`]). `pinned` and `network` name nothing, and
/// are had.
#[must_use]
pub fn had(need: Need<'_>, path: &[PathBuf], look: &dyn Look) -> bool {
    Traced::of(need).is_none_or(|traced| found(traced, path, look).is_some())
}

/// Where `need` is on the machine; none where it is not.
fn found(need: Traced<'_>, path: &[PathBuf], look: &dyn Look) -> Option<PathBuf> {
    match need {
        Traced::Program(program) if program.starts_with('/') => {
            Some(PathBuf::from(program)).filter(|at| look.exists(at))
        }
        Traced::Program(program) => path
            .iter()
            .map(|directory| directory.join(program))
            .find(|at| look.exists(at)),
        Traced::File(file) => {
            let at = PathBuf::from(file);
            // The kernel's interface is no file a setup can give.
            (look.exists(&at) || KERNEL.iter().any(|kernel| at.starts_with(kernel))).then_some(at)
        }
        Traced::Module(module) => [
            Path::new(MODULES).join(module),
            Path::new(MODULES).join(format!("{module}.py")),
        ]
        .into_iter()
        .find(|at| look.exists(at)),
    }
}

/// What the list declares for the stages run, and who installed each
/// path of the machine.
struct Declared<'a> {
    /// Every path a package installed holds, with the package.
    owners: BTreeMap<PathBuf, BTreeSet<String>>,
    /// The packages the defaults and the rows bring.
    brought: BTreeSet<String>,
    /// The packages the pinned groups' programs are laid out from.
    pinned: BTreeSet<&'a str>,
    /// The programs of the rows no package installs, and the base's.
    programs: BTreeSet<&'a str>,
    /// The stages, as a sentence names them.
    stages: String,
}

/// Why `need`, found at `at`, is not declared by `declared` for a group
/// pinned or not; none where it is.
fn judge(
    need: Traced<'_>,
    at: &Path,
    pinned: bool,
    declared: &Declared<'_>,
    look: &dyn Look,
) -> Option<String> {
    match owner(at, &declared.owners, look) {
        Owner::Kernel => None,
        Owner::Packages(offering)
            if offering.iter().any(|package| {
                declared.brought.contains(package)
                    || (pinned && declared.pinned.contains(package.as_str()))
            }) =>
        {
            None
        }
        Owner::Packages(offering) => Some(format!(
            "{} comes from {}, which neither Debian's defaults nor a package row for {} bring: add its row to {}",
            at.display(),
            offering.into_iter().collect::<Vec<_>>().join(" or "),
            declared.stages,
            atomos_conformance::tools::LIST,
        )),
        Owner::Nobody if matches!(need, Traced::Program(program) if declared.programs.contains(program)) => {
            None
        }
        Owner::Nobody => Some(format!(
            "{} is no file of a Debian package, and no row of {} installs it",
            at.display(),
            atomos_conformance::tools::LIST,
        )),
    }
}

/// `stages`, as a sentence names them.
fn stages_said(stages: &[Stage]) -> String {
    let words: Vec<&str> = stages.iter().map(|stage| stage.word()).collect();
    format!(
        "the {} stage{}",
        words.join(" and "),
        if words.len() > 1 { "s" } else { "" }
    )
}

/// A need of a group, with the group as a message names it and whether it
/// is pinned.
struct Wanted<'a> {
    /// The need.
    need: Traced<'a>,
    /// The group: `<crate>` or `<crate> (<filter>)`.
    group: String,
    /// Whether the group's programs are pinned.
    pinned: bool,
}

/// The groups of `list`, the list's text; a row that is no group is
/// C-TESTCODE-4's to say.
///
/// # Errors
///
/// [`Error::Groups`]: its header declares no columns, or others, so that
/// the preflight cannot say what the groups need -- said here, not passed
/// over as a list of no groups, since the lint stage that refuses it too
/// need not be in the same run.
fn listed(list: &str) -> Result<Vec<Group>, Error> {
    Ok(groups::rows(list)
        .map_err(Error::Groups)?
        .into_iter()
        .filter_map(|row| match row {
            Row::Group(group) => Some(group),
            Row::Malformed(_) => None,
        })
        .collect())
}

/// What `groups`, the list's groups, need traced, in order.
fn wanted(groups: &[Group]) -> Vec<Wanted<'_>> {
    let mut wanted = Vec::new();
    for group in groups {
        let named = if group.filter.is_empty() {
            group.crate_name.clone()
        } else {
            format!("{} ({})", group.crate_name, group.filter)
        };
        let pinned = group.pinned();
        wanted.extend(
            group
                .needs()
                .into_iter()
                .filter_map(Traced::of)
                .map(|need| Wanted {
                    need,
                    group: named.clone(),
                    pinned,
                }),
        );
    }
    wanted
}

/// What of the oracle groups of `groups`, the list's text, the machine
/// `look` reads lacks or does not have from a package Debian's defaults,
/// the rows of `tools` for `stages` -- or, for a pinned group, the
/// packages of `pinned`, its list's text -- bring, programs looked for
/// along `path`. Nothing where `stages` runs no oracle group, or no group
/// needs anything traced; dpkg's status is read only then.
///
/// # Errors
///
/// The groups' list does not read ([`Error::Groups`]), or dpkg's status,
/// which `look` reads, cannot be read or does not read.
pub fn undeclared(
    groups: &str,
    pinned: &str,
    tools: &[Tool],
    stages: &[Stage],
    path: &[PathBuf],
    look: &dyn Look,
) -> Result<Vec<Undeclared>, Error> {
    let running: Vec<Stage> = STAGES
        .into_iter()
        .filter(|stage| stages.contains(stage))
        .collect();
    let listed = listed(groups)?;
    let wanted = wanted(&listed);
    if running.is_empty() || wanted.is_empty() {
        return Ok(Vec::new());
    }
    let status = look.text(Path::new(status::PATH)).ok_or(Error::Unread)?;
    let packages = Packages::read(&status).map_err(Error::Status)?;
    let rows: Vec<&Tool> = tools
        .iter()
        .filter(|tool| running.iter().all(|stage| tool.stages.contains(stage)))
        .collect();
    let roots: Vec<&str> = rows
        .iter()
        .filter(|tool| tool.kind == Kind::Package)
        .map(|tool| tool.name.as_str())
        .chain([BASE_PACKAGE])
        .collect();
    let declared = Declared {
        owners: owners(&packages, look),
        brought: packages.brought(&roots),
        pinned: pinned
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect(),
        programs: rows
            .iter()
            .filter(|tool| matches!(tool.kind, Kind::Cargo | Kind::Program))
            .map(|tool| tool.program())
            .chain(BASE)
            .collect(),
        stages: stages_said(&running),
    };
    // Each need judged once -- a pinned group's apart from another's --
    // with every group that needs it.
    let mut judged: BTreeMap<(String, bool), Undeclared> = BTreeMap::new();
    for one in wanted {
        let word = one.need.word();
        if let Some(known) = judged.get_mut(&(word.clone(), one.pinned)) {
            known.groups.push(one.group);
            continue;
        }
        let why = match found(one.need, path, look) {
            Some(at) => judge(one.need, &at, one.pinned, &declared, look),
            // The pinned environment's to have.
            None if one.pinned => None,
            None => Some("not on this machine".to_owned()),
        };
        judged.insert(
            (word.clone(), one.pinned),
            Undeclared {
                need: word,
                groups: vec![one.group],
                why: why.unwrap_or_default(),
            },
        );
    }
    let mut undeclared: Vec<Undeclared> = Vec::new();
    for one in judged.into_values().filter(|one| !one.why.is_empty()) {
        match undeclared.iter_mut().find(|known| known.need == one.need) {
            Some(known) => known.groups.extend(one.groups),
            None => undeclared.push(one),
        }
    }
    Ok(undeclared)
}

/// What a run whose oracle groups need `undeclared` says, before any job.
#[must_use]
pub fn said(undeclared: &[Undeclared]) -> String {
    headed(undeclared, ", so the run starts no job")
}

/// What a setup says of `undeclared`, each with why and the groups that
/// need it, before its closing lines name them.
#[must_use]
pub fn noted(undeclared: &[Undeclared]) -> String {
    headed(undeclared, "")
}

/// A heading -- how many of `undeclared` there are, and `then` -- and a
/// line under it for each: what it is, why it is not declared, the groups
/// that need it.
fn headed(undeclared: &[Undeclared], then: &str) -> String {
    let mut said = format!(
        "{} thing(s) the oracle groups of {} run are not declared in {}{then}:",
        undeclared.len(),
        groups::ORACLES,
        atomos_conformance::tools::LIST,
    );
    for one in undeclared {
        let _ = write!(
            said,
            "\n  {}: {}; needed by {}",
            one.need,
            one.why,
            one.groups.join(", ")
        );
    }
    said
}

/// [`undeclared`] for the repository at `root` and this machine, its
/// programs looked for along this process's `PATH`.
///
/// # Errors
///
/// [`Error`]: the oracle groups, the pinned packages or dpkg's status do
/// not read.
pub fn undeclared_here(
    root: &Path,
    tools: &[Tool],
    stages: &[Stage],
) -> Result<Vec<Undeclared>, Error> {
    if !STAGES.iter().any(|stage| stages.contains(stage)) {
        return Ok(Vec::new());
    }
    let list = |path: &'static str| {
        std::fs::read_to_string(root.join(path)).map_err(|source| Error::List { path, source })
    };
    let path: Vec<PathBuf> = std::env::var_os("PATH")
        .map_or_else(Vec::new, |path| std::env::split_paths(&path).collect());
    undeclared(
        &list(groups::ORACLES)?,
        &list(PINNED)?,
        tools,
        stages,
        &path,
        &ThisMachine,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use super::{
        Error, HOPS, Look, PINNED, Packages, ThisMachine, Undeclared, groups, said, tidied,
        undeclared, undeclared_here,
    };
    use crate::model::Stage;
    use crate::tools::Tool;

    /// A machine of a test's own: its files' texts, the directories they
    /// lie in, and its symbolic links.
    #[derive(Default)]
    struct Fake {
        files: BTreeMap<PathBuf, String>,
        links: BTreeMap<PathBuf, PathBuf>,
    }

    impl Fake {
        fn file(mut self, path: &str, text: &str) -> Self {
            self.files.insert(PathBuf::from(path), text.to_owned());
            self
        }

        fn linked(mut self, path: &str, target: &str) -> Self {
            self.links
                .insert(PathBuf::from(path), PathBuf::from(target));
            self
        }
    }

    impl Look for Fake {
        fn text(&self, path: &Path) -> Option<String> {
            self.files.get(path).cloned()
        }

        fn exists(&self, path: &Path) -> bool {
            // Each link the path passes through followed, a directory's
            // as a file's, as the kernel resolves a path.
            let mut at = tidied(path);
            for _ in 0..HOPS {
                if self.files.keys().any(|file| file.starts_with(&at)) {
                    return true;
                }
                let Some((link, target)) = self.links.iter().find(|(link, _)| at.starts_with(link))
                else {
                    return false;
                };
                let rest = at.strip_prefix(link).unwrap_or(Path::new("")).to_owned();
                at = tidied(
                    &link
                        .parent()
                        .unwrap_or(Path::new("/"))
                        .join(target)
                        .join(rest),
                );
            }
            false
        }

        fn link(&self, path: &Path) -> Option<PathBuf> {
            self.links.get(path).cloned()
        }
    }

    /// A paragraph of dpkg's status: installed, with `more` fields.
    fn installed(name: &str, more: &str) -> String {
        format!("Package: {name}\nStatus: install ok installed\n{more}\n\n")
    }

    /// The pinned packages' list.
    const PINNED_LIST: &str = "# The pinned.\n\nkea\n";

    /// The status of the machine below: its packages, as dpkg writes it.
    fn status() -> String {
        [
            installed("coreutils", "Essential: yes\nPriority: required"),
            installed("mawk", "Priority: required\nProvides: awk"),
            installed("gawk", "Priority: optional\nProvides: awk"),
            installed("iproute2", "Priority: important"),
            installed("nmap", "Priority: optional"),
            installed("kea", "Priority: optional"),
            installed(
                "groff",
                "Priority: optional\nDepends: groff-base (>= 1.23), libc6",
            ),
            installed("groff-base", "Priority: optional"),
            installed("libc6", "Priority: optional\nArchitecture: amd64"),
            installed("libc6", "Priority: optional\nArchitecture: i386"),
            installed("kbd", "Priority: optional"),
            installed("azure-vm-utils", "Priority: optional"),
            installed("python3-jinja2", "Priority: optional"),
            installed(
                "chromium",
                "Priority: optional\nDepends: fonts | fonts-other",
            ),
            installed("fonts-a", "Priority: optional\nProvides: fonts"),
            installed("fonts-b", "Priority: optional\nProvides: fonts-other"),
            installed("clang-19", "Priority: optional"),
            installed("fontconfig", "Priority: optional"),
            installed("odd", "Priority: optional\nDepends: )(\nProvides: )("),
            "Package: ghost\nStatus: deinstall ok config-files\n\n".to_owned(),
        ]
        .concat()
    }

    /// The machine every case below reads, and the list it is held to.
    fn machine() -> (Fake, Vec<Tool>) {
        let machine = Fake::default()
            .file("/var/lib/dpkg/status", &status())
            .file(
                "/var/lib/dpkg/info/coreutils.list",
                "/usr\n/usr/bin\n/usr/bin/sort\n",
            )
            .file(
                "/var/lib/dpkg/info/mawk.list",
                "/usr/bin/mawk\n/usr/share/man/man1/mawk.1.gz\n",
            )
            .file("/var/lib/dpkg/info/gawk.list", "/usr/bin/gawk\n")
            .file("/var/lib/dpkg/info/iproute2.list", "/usr/sbin/ip\n")
            .file("/var/lib/dpkg/info/nmap.list", "/usr/bin/nmap\n")
            .file("/var/lib/dpkg/info/kea.list", "/usr/sbin/kea-dhcp4\n")
            .file("/var/lib/dpkg/info/groff.list", "/usr/share/doc/groff\n")
            .file("/var/lib/dpkg/info/groff-base.list", "/usr/bin/groff\n")
            .file(
                "/var/lib/dpkg/info/libc6:amd64.list",
                "/lib64/ld-linux-x86-64.so.2\n",
            )
            .file("/var/lib/dpkg/info/libc6:i386.list", "/lib/ld-linux.so.2\n")
            .file(
                "/var/lib/dpkg/info/kbd.list",
                "/bin/loadkeys\n/usr/share/keymaps\n",
            )
            // A package that lists a directory another lists too.
            .file(
                "/var/lib/dpkg/info/azure-vm-utils.list",
                "/usr/share/keymaps\n/usr/share/vendor\n",
            )
            .file(
                "/var/lib/dpkg/info/python3-jinja2.list",
                "/usr/lib/python3/dist-packages/jinja2\n",
            )
            .file("/var/lib/dpkg/info/chromium.list", "/usr/bin/chromium\n")
            .file("/var/lib/dpkg/info/fonts-a.list", "/usr/share/fonts/a\n")
            .file("/var/lib/dpkg/info/fonts-b.list", "/usr/share/fonts/b\n")
            .file(
                "/var/lib/dpkg/info/clang-19.list",
                "/usr/lib/llvm-19/bin/clang\n",
            )
            .file("/var/lib/dpkg/info/fontconfig.list", "/usr/bin/fc-cache\n")
            .file("/var/lib/dpkg/info/fontconfig.postinst", "#!/bin/sh\n")
            .file("/var/lib/dpkg/info/odd.list", "/usr/bin/odd\n")
            .file("/var/lib/dpkg/info/ghost.list", "/usr/bin/ghost\n")
            .file(
                "/var/lib/dpkg/alternatives/awk",
                "auto\n/usr/bin/awk\nnawk\n/usr/bin/nawk\n\n\
                 /usr/bin/gawk\n10\n/usr/bin/gawk\n\
                 /usr/bin/mawk\n5\n/usr/bin/mawk\n",
            )
            .file("/usr/bin/sort", "")
            .file("/usr/bin/mawk", "")
            .file("/usr/bin/gawk", "")
            .file("/usr/sbin/ip", "")
            .file("/usr/bin/nmap", "")
            .file("/usr/sbin/kea-dhcp4", "")
            .file("/usr/bin/groff", "")
            .file("/usr/bin/loadkeys", "")
            .file("/usr/share/keymaps", "")
            .file("/usr/share/vendor", "")
            .file("/usr/bin/chromium", "")
            .file("/usr/share/fonts/a", "")
            .file("/usr/share/fonts/b", "")
            .file("/usr/bin/odd", "")
            .file("/usr/bin/ghost", "")
            .file("/usr/lib/llvm-19/bin/clang", "")
            .file("/usr/lib/python3/dist-packages/jinja2/__init__.py", "")
            .file("/usr/lib64/ld-linux-x86-64.so.2", "")
            .file("/usr/lib/ld-linux.so.2", "")
            .file("/usr/local/bin/stray", "")
            .file("/home/ada/.cargo/bin/cargo", "")
            .file("/home/ada/.cargo/bin/cargo-deny", "")
            .linked("/lib64", "usr/lib64")
            .linked("/lib", "usr/lib")
            .linked("/usr/bin/awk", "/etc/alternatives/awk")
            .linked("/etc/alternatives/awk", "/usr/bin/gawk")
            // A follower of awk's: no record of its own.
            .linked("/usr/bin/nawk", "/etc/alternatives/nawk")
            .linked("/etc/alternatives/nawk", "/usr/bin/mawk")
            .linked("/usr/bin/clang-19", "../lib/llvm-19/bin/./clang");
        let tools = crate::tools::read(
            "package\tgroff\t-\ttests\tci/host-setup.sh\tmanual pages\n\
             package\tkbd\t-\ttests\tci/host-setup.sh\tkeymaps\n\
             package\tpython3-jinja2\t-\ttests\tci/host-setup.sh\tJinja\n\
             package\tchromium\t-\ttests,docbuild\tci/host-setup.sh\tthe browser\n\
             package\tclang-19\t-\tdeps\tci/host-setup.sh\tthe binding\n\
             package\tnot-here\t-\ttests\tci/host-setup.sh\tnot installed\n\
             cargo\tcargo-deny\t0.20.2\tdeps,tests\tci/host-setup.sh\tlicences\n",
        )
        .expect("read");
        (machine, tools)
    }

    /// Programs along the person's path.
    fn path() -> Vec<PathBuf> {
        ["/home/ada/.cargo/bin", "/usr/local/bin", "/usr/bin"]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }

    /// What `groups` lacks for the mechanism stage, as each need, its
    /// groups and why.
    fn lacked(groups: &str) -> Vec<(String, Vec<String>, String)> {
        let (machine, tools) = machine();
        undeclared(
            groups,
            PINNED_LIST,
            &tools,
            &[Stage::Mechanism],
            &path(),
            &machine,
        )
        .expect("read")
        .into_iter()
        .map(|one| (one.need, one.groups, one.why))
        .collect()
    }

    /// Why `path`, of `package`, is named for the mechanism stage.
    fn of_no_row(path: &str, package: &str) -> String {
        format!(
            "{path} comes from {package}, which neither Debian's defaults nor a package row \
             for the mechanism stage bring: add its row to ci/tools.tsv"
        )
    }

    /// Verifies: REQ-CI-787. Technique: partition (each way a need is
    /// declared). Oracle: specification (Debian's defaults and a row's
    /// package, or one it needs, declare it).
    #[test]
    fn what_debian_installs_everywhere_and_what_a_row_brings_is_declared() {
        // Essential and required packages; a row's package; a package a
        // row needs; one a row needs through a virtual package; a file
        // found under its twin of a merged /usr; a link to a row's file;
        // a module of Python's; a command of the alternatives system, one
        // of whose offers is required, and a follower of it that has no
        // record of its own; a file of either architecture a package is
        // installed for; the kernel's interface; the base's cargo and a
        // cargo row's program, which no package installs; a pinned
        // group's program the machine has from a pinned package, and one
        // it does not have at all.
        let groups = "# The groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                      atomos-a\tsort groff loadkeys chromium /usr/share/fonts/a\twhy a\n\
                      atomos-b\tpython3/jinja2 awk nawk file=/proc/sys/x /lib64/ld-linux-x86-64.so.2 /lib/ld-linux.so.2\tfilter: b_\twhy b\n\
                      atomos-c\tcargo cargo-deny network\twhy c\n\
                      atomos-d\tpinned /usr/sbin/kea-dhcp4 unbound /usr/sbin/absent\twhy d\n\
                      atomos-e\t\tnot a group\n";
        assert_eq!(lacked(groups), []);
    }

    /// Verifies: REQ-CI-787. Technique: example (the machine the README's
    /// first step makes: Debian's rustup, and no cargo of the person's).
    /// Oracle: specification (the list's base is Git, a C compiler, rustup
    /// and OpenSSL's development files; what its rustup owns is declared).
    #[test]
    fn a_cargo_of_debian_s_own_rustup_is_the_base_s() {
        let (machine, tools) = machine();
        let machine = machine
            .file(
                "/var/lib/dpkg/status",
                &(status() + &installed("rustup", "Priority: optional")),
            )
            .file(
                "/var/lib/dpkg/info/rustup.list",
                "/usr/bin/cargo\n/usr/bin/rustup\n",
            )
            .file("/usr/bin/cargo", "");
        let groups = "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                      atomos-a\tcargo nmap\twhy a\n";
        let named: Vec<String> = undeclared(
            groups,
            PINNED_LIST,
            &tools,
            &[Stage::Mechanism],
            &[PathBuf::from("/usr/bin")],
            &machine,
        )
        .expect("read")
        .into_iter()
        .map(|one| one.need)
        .collect();
        // The judge still names what no row brings beside it.
        assert_eq!(named, ["nmap"]);
    }

    /// Verifies: REQ-CI-787. Technique: partition (a directory a row's
    /// package lists and a package of no row lists too; one the package of
    /// no row alone lists). Oracle: specification (a directory is every
    /// package's that lists it, any of which serves; the one that alone
    /// lists it named).
    #[test]
    fn a_directory_is_every_package_s_that_lists_it_and_one_brought_serves() {
        let groups = "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                      atomos-a\t/usr/share/keymaps\twhy a\n\
                      atomos-b\t/usr/share/vendor\twhy b\n";
        assert_eq!(
            lacked(groups),
            [(
                "/usr/share/vendor".to_owned(),
                vec!["atomos-b".to_owned()],
                of_no_row("/usr/share/vendor", "azure-vm-utils"),
            )]
        );
    }

    /// Verifies: REQ-CI-787. Technique: partition (a package of no row,
    /// of another stage's row, of priority important, of a second
    /// alternative, of dpkg's record, of a package whose relationships do
    /// not read; in a group pinned and not). Oracle: specification (the
    /// path, the package and every group named).
    #[test]
    fn what_no_row_brings_is_named_with_its_package_and_every_group_needing_it() {
        let groups = "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tnmap sort /usr/sbin/ip\twhy a\n\
                      atomos-b\tnmap /usr/bin/clang-19\tfilter: b_\twhy b\n\
                      atomos-c\tfile=/var/lib/dpkg/info/fontconfig.postinst /usr/share/fonts/b odd\twhy c\n\
                      atomos-d\tpinned nmap\twhy d\n";
        assert_eq!(
            lacked(groups),
            [
                (
                    "/usr/bin/clang-19".to_owned(),
                    vec!["atomos-b (b_)".to_owned()],
                    // A row of another stage's alone does not bring it.
                    of_no_row("/usr/bin/clang-19", "clang-19"),
                ),
                (
                    // Of priority important: no default.
                    "/usr/sbin/ip".to_owned(),
                    vec!["atomos-a".to_owned()],
                    of_no_row("/usr/sbin/ip", "iproute2"),
                ),
                (
                    // The second alternative of a row's need, not taken.
                    "/usr/share/fonts/b".to_owned(),
                    vec!["atomos-c".to_owned()],
                    of_no_row("/usr/share/fonts/b", "fonts-b"),
                ),
                (
                    "file=/var/lib/dpkg/info/fontconfig.postinst".to_owned(),
                    vec!["atomos-c".to_owned()],
                    of_no_row("/var/lib/dpkg/info/fontconfig.postinst", "fontconfig"),
                ),
                (
                    "nmap".to_owned(),
                    vec![
                        "atomos-a".to_owned(),
                        "atomos-b (b_)".to_owned(),
                        "atomos-d".to_owned()
                    ],
                    of_no_row("/usr/bin/nmap", "nmap"),
                ),
                (
                    // Its relationships do not read: it is still read,
                    // and brings nothing.
                    "odd".to_owned(),
                    vec!["atomos-c".to_owned()],
                    of_no_row("/usr/bin/odd", "odd"),
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-787. Technique: partition (each kind of need
    /// absent, and a file of no package). Oracle: specification (each
    /// named, why said).
    #[test]
    fn what_is_missing_or_of_no_package_is_named() {
        let groups = "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tabsent /usr/bin/absent file=/etc/absent python3/absent\twhy\n\
                      atomos-b\tstray ghost\twhy b\n";
        let lacked = lacked(groups);
        let whys: Vec<(&str, &str)> = lacked
            .iter()
            .map(|(need, _, why)| (need.as_str(), why.as_str()))
            .collect();
        let nobody = |path: &str| {
            format!("{path} is no file of a Debian package, and no row of ci/tools.tsv installs it")
        };
        assert_eq!(
            whys,
            [
                ("/usr/bin/absent", "not on this machine"),
                ("absent", "not on this machine"),
                ("file=/etc/absent", "not on this machine"),
                ("ghost", nobody("/usr/bin/ghost").as_str()),
                ("python3/absent", "not on this machine"),
                ("stray", nobody("/usr/local/bin/stray").as_str()),
            ]
        );
    }

    /// Verifies: REQ-CI-787. Technique: partition (an offer no row
    /// brings; a record that lists none, and a link of it to nowhere).
    /// Oracle: specification (any brought offer serves, none is named).
    #[test]
    fn a_command_of_the_alternatives_system_no_brought_package_offers_is_named() {
        let (machine, tools) = machine();
        let machine = machine
            .file(
                "/var/lib/dpkg/alternatives/editor",
                "auto\n/usr/bin/editor\n\n/usr/bin/gawk\n10\n",
            )
            .file("/var/lib/dpkg/alternatives/pager", "auto\n/usr/bin/pager\n")
            .file("/usr/bin/less", "")
            .linked("/usr/bin/editor", "/etc/alternatives/editor")
            .linked("/etc/alternatives/editor", "/usr/bin/gawk")
            .linked("/usr/bin/pager", "/etc/alternatives/pager")
            .linked("/etc/alternatives/pager", "/usr/bin/less");
        let found = undeclared(
            "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\teditor pager\twhy\n",
            PINNED_LIST,
            &tools,
            &[Stage::Mechanism],
            &path(),
            &machine,
        )
        .expect("read");
        assert_eq!(
            found
                .iter()
                .map(|one| (one.need.as_str(), one.why.as_str()))
                .collect::<Vec<_>>(),
            [
                ("editor", of_no_row("/usr/bin/editor", "gawk").as_str()),
                (
                    "pager",
                    "/usr/bin/pager is no file of a Debian package, and no row of ci/tools.tsv installs it"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-787. Technique: decision-table (the mechanism
    /// stage planned, the flakes stage planned, a row of each). Oracle:
    /// specification (a row declares for every oracle stage planned).
    #[test]
    fn only_the_stages_that_run_the_oracle_groups_are_held_and_the_rows_of_both() {
        let (machine, tools) = machine();
        let groups =
            "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tnmap\twhy\n";
        for stages in [&[][..], &[Stage::Affected, Stage::Coverage]] {
            assert_eq!(
                undeclared(groups, PINNED_LIST, &tools, stages, &path(), &machine).expect("read"),
                []
            );
        }
        // No need to trace: nothing read, not even dpkg's status.
        assert_eq!(
            undeclared(
                "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tpinned network\twhy\n",
                "",
                &[],
                &[Stage::Mechanism],
                &path(),
                &Fake::default()
            )
            .expect("nothing read"),
            []
        );
        // A row of the mechanism stage alone does not declare for the
        // flakes stage too.
        let mechanism =
            crate::tools::read("package\tnmap\t-\tmechanism\tci/host-setup.sh\tscans\n")
                .expect("read");
        let held = |stages: &[Stage]| {
            undeclared(groups, PINNED_LIST, &mechanism, stages, &path(), &machine)
                .expect("read")
                .into_iter()
                .map(|one| one.why)
                .collect::<Vec<_>>()
        };
        assert_eq!(held(&[Stage::Mechanism]), Vec::<String>::new());
        assert_eq!(
            held(&[Stage::Mechanism, Stage::Flakes]),
            [
                "/usr/bin/nmap comes from nmap, which neither Debian's defaults nor a package row for the mechanism and flakes stages bring: add its row to ci/tools.tsv"
            ]
        );
        assert_eq!(held(&[Stage::Flakes]).len(), 1);
    }

    /// Verifies: REQ-CI-787. Technique: fault-injection (a list whose
    /// header declares no columns, and one declaring others). Oracle:
    /// specification (the preflight says what it could not read, never a
    /// list of no groups).
    #[test]
    fn a_groups_list_that_does_not_read_is_an_error_and_said() {
        for groups in [
            "atomos-a\tgit\twhy\n",
            "# kind: data\n# columns:\tcrate\tprograms\twhy\natomos-a\tgit\twhy\n",
        ] {
            let error = undeclared(
                groups,
                "",
                &[],
                &[Stage::Mechanism],
                &path(),
                &Fake::default(),
            )
            .expect_err("unread");
            assert!(
                matches!(error, Error::Groups(_)),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                atomos_error::said(&error).starts_with("ci/oracles.tsv does not read"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// Verifies: REQ-CI-787. Technique: fault-injection (no status, and a
    /// status dpkg does not write). Oracle: specification (an error, said
    /// with its cause).
    #[test]
    fn a_status_that_is_missing_or_not_dpkg_s_is_an_error_and_said() {
        let held = |machine: &Fake| {
            undeclared(
                "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tgit\twhy\n",
                "",
                &[],
                &[Stage::Mechanism],
                &path(),
                machine,
            )
            .expect_err("unread")
        };
        let error = held(&Fake::default());
        assert!(
            matches!(error, Error::Unread),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            atomos_error::said(&error),
            "/var/lib/dpkg/status could not be read"
        );
        let error = held(&Fake::default().file("/var/lib/dpkg/status", "Package: git\n"));
        assert!(
            matches!(error, Error::Status(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            atomos_error::said(&error).split(':').next(),
            Some("dpkg's status does not read")
        );
    }

    /// Verifies: REQ-CI-787. Technique: partition. Oracle: specification
    /// (each need, why and its groups on a line).
    #[test]
    fn what_is_undeclared_is_said_each_on_a_line() {
        let said = said(&[Undeclared {
            need: "nmap".to_owned(),
            groups: vec!["atomos-a".to_owned(), "atomos-b (b_)".to_owned()],
            why: "not on this machine".to_owned(),
        }]);
        assert_eq!(
            said,
            "1 thing(s) the oracle groups of ci/oracles.tsv run are not declared in ci/tools.tsv, \
             so the run starts no job:\n  nmap: not on this machine; needed by atomos-a, atomos-b (b_)"
        );
    }

    /// Verifies: REQ-CI-787. Technique: partition (a file, a directory, a
    /// link, nothing). Oracle: specification (the file system's own
    /// answers).
    #[test]
    fn this_machine_is_looked_at_through_its_files() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("file");
        std::fs::write(&file, "text").expect("written");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink("file", &link).expect("linked");
        let look = ThisMachine;
        assert_eq!(look.text(&file).as_deref(), Some("text"));
        assert_eq!(look.text(directory.path()), None);
        assert!(look.exists(&link) && look.exists(directory.path()));
        assert!(!look.exists(&directory.path().join("none")));
        assert_eq!(look.link(&link), Some(PathBuf::from("file")));
        assert_eq!(look.link(&file), None);
    }

    /// Verifies: REQ-CI-787. Technique: fault-injection (each list
    /// missing). Oracle: specification (no oracle stage reads nothing; a
    /// missing list is an error naming it).
    #[test]
    fn the_repository_s_lists_are_read_and_none_where_no_oracle_stage_runs() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        assert_eq!(
            undeclared_here(root, &[], &[Stage::Affected]).expect("nothing read"),
            []
        );
        let missing = |path: &str| {
            let error = undeclared_here(root, &[], &[Stage::Flakes]).expect_err("no list");
            assert!(
                matches!(&error, Error::List { path: named, .. } if *named == path),
                "{}",
                atomos_error::said(&error)
            );
        };
        missing(groups::ORACLES);
        std::fs::create_dir_all(root.join("ci/oracles")).expect("made");
        std::fs::write(
            root.join(groups::ORACLES),
            "# no group\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n",
        )
        .expect("written");
        missing(PINNED);
        std::fs::write(root.join(PINNED), "# none pinned\n").expect("written");
        // No group: nothing traced, whatever this machine holds.
        assert_eq!(
            undeclared_here(root, &[], &[Stage::Flakes]).expect("read"),
            []
        );
    }

    /// Verifies: REQ-CI-787. Technique: boundary (a package reached again:
    /// from a second package, and a default from a package it brought; a
    /// root not installed; a second alternative not taken; a cycle). Oracle: specification (apt's
    /// closure: each package once, the first alternative installed).
    #[test]
    fn what_the_rows_bring_is_each_package_reached_once() {
        let packages = Packages::read(
            &[
                installed("base", "Priority: required\nDepends: shared"),
                installed("row-a", "Priority: optional\nDepends: shared"),
                installed("row-b", "Priority: optional\nDepends: shared | other"),
                installed("shared", "Priority: optional\nDepends: base, row-a"),
                installed("other", "Priority: optional"),
                installed("apart", "Priority: optional"),
            ]
            .concat(),
        )
        .expect("dpkg's status");
        let brought = packages.brought(&["row-b", "not-installed"]);
        assert_eq!(
            brought.iter().map(String::as_str).collect::<Vec<_>>(),
            ["base", "row-a", "row-b", "shared"]
        );
    }

    /// Verifies: REQ-CI-787. Technique: decision table (a name a package
    /// has itself and another provides; a virtual name of one installed
    /// provider; one of two, the first required, the second put there by
    /// hand; a name nothing installed has). Oracle: specification (what
    /// apt would install on a fresh machine: the package of the name, the
    /// sole provider, and of two providers neither).
    #[test]
    fn a_relationship_brings_the_package_of_its_name_or_a_sole_provider() {
        let packages = Packages::read(
            &[
                installed("mawk", "Priority: required\nProvides: awk"),
                installed("gawk", "Priority: optional\nProvides: awk"),
                installed("pager", "Priority: optional"),
                installed("less", "Priority: optional\nProvides: pager"),
                installed("fonts-a", "Priority: optional\nProvides: fonts"),
                installed(
                    "row",
                    "Priority: optional\nDepends: awk, pager, fonts, nothing-installed",
                ),
            ]
            .concat(),
        )
        .expect("dpkg's status");
        assert_eq!(
            packages
                .brought(&["row"])
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["fonts-a", "mawk", "pager", "row"]
        );
    }

    /// Verifies: REQ-CI-787. Technique: partition (`.` leading a relative
    /// path, `.` and `..` inside one, `..` at the root, a plain path). Oracle: specification (the path as written,
    /// with no link followed).
    #[test]
    fn a_path_is_tidied_as_written() {
        for (path, tidy) in [
            ("./bin", "bin"),
            ("/usr/./bin/../sbin/ip", "/usr/sbin/ip"),
            ("/../bin", "/bin"),
            ("/usr/bin/sort", "/usr/bin/sort"),
        ] {
            assert_eq!(tidied(Path::new(path)), Path::new(tidy), "{path}");
        }
    }

    /// Verifies: REQ-CI-6157. Technique: partition of a need -- a program
    /// along the path, one at its whole path, one on neither, a file, a
    /// module of Python's, `pinned` and `network`. Oracle: the preflight's
    /// finding, which an oracle group asks too: had where it is found;
    /// `pinned` and `network` name nothing, and are had.
    #[test]
    fn a_need_is_had_where_the_preflight_finds_it() {
        use atomos_conformance::oracles::groups::Need;

        let (machine, _) = machine();
        let path = [PathBuf::from("/usr/sbin"), PathBuf::from("/usr/bin")];
        let had = |need| super::had(need, &path, &machine);
        assert!(had(Need::Program("nmap")));
        assert!(had(Need::Program("/usr/sbin/ip")));
        assert!(!had(Need::Program("absent")));
        assert!(had(Need::File("/usr/share/keymaps")));
        assert!(!had(Need::File("/usr/share/absent")));
        assert!(had(Need::Module("jinja2")));
        assert!(!had(Need::Module("absent")));
        assert!(had(Need::Pinned));
        assert!(had(Need::Network));
    }
}
