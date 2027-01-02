// SPDX-License-Identifier: Apache-2.0

//! The crates whose tests a change reaches (F11, the owner's decision of
//! 2026-12-08; roadmap M0.27, M0.87 and M0.641; REQ-CI-484, REQ-CI-486,
//! REQ-CI-6154, REQ-CI-6194 to REQ-CI-6196): the affected stage's
//! selection, ported from `ci/affected.py`, deleted with the port
//! (decision 0200's slice CI-6).
//!
//! A change touches some crates. Their tests, and the tests of every crate
//! built from one of them as cargo builds it, decide whether it is good --
//! which is what lets a bisect stop at the commit that broke a test. What a
//! crate is built from is cargo's graph on the one engine of graphs
//! ([`crate::deps::closure`]): its
//! dependencies of every kind, as cargo's `cargo metadata --no-deps` lists
//! them, and theirs built in -- normal and of a build script -- followed
//! down; a development edge is followed one step, from the crate whose
//! tests depend on it, never from a crate that depends on that one, since
//! cargo builds a dependency's library and never its tests.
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
//! is every crate's built from it too. A crate that names the repository's
//! root, or climbs from its directory without naming where it goes, is
//! refused ([`Error::Rooted`]): nothing could be told of it. Prose and the
//! pipeline, which their own stages check, are no crate's but where a crate
//! reads them: what a crate reads is its own, prose or not.
//!
//! **What every build is built with.** The toolchain's pin and Cargo's
//! configuration are every crate's
//! ([`crate::verdict::base::BUILD_MAKERS`]). The lock and the workspace's
//! manifest ([`LOCK`], [`MANIFEST`]) are the members' whose resolved
//! closure differs between the base and the tree: both graphs asked of
//! cargo with every feature on, from their locks, offline, the base's laid
//! out by Git beneath the run's target directory ([`PLACE`]), and compared
//! by cargo's graph ([`crate::deps::closure::differing`]) -- a member added
//! differs by itself, and every member built from it by it too. Of the
//! manifest, the parts the graph shows ([`SHOWN`]) are judged so; a
//! profile's settings for one package (`[profile.<name>.package.<name>]`)
//! reach that package's members and those built from it; every other part
//! -- a profile's own settings, the lints -- is every crate's, said by its
//! keys ([`Why::Unshown`]). Where what the base resolves cannot be read --
//! a crate its lock pins that this machine's registry does not hold, its
//! manifest, its place -- the selection falls back to every crate, said with
//! the reason in the stage's line and in the run's evidence
//! ([`Why::Unresolved`]), never a crate left out.
//!
//! **Why each crate is taken** ([`Cause`]): the changed path that made the
//! selection take it, and how it reaches the crate -- the crate holds it,
//! reads it, is built from what differs in the lock or from a package a
//! profile override names, or is built from a crate taken for that path.
//! The affected stage's log says it ([`told`]), and the run's evidence keeps
//! it as an event ([`Reached`]), so that a run's reach can be read from its
//! record.
//!
//! The change is what [`crate::repository::changed`] reads against a base
//! the caller resolved ([`crate::base::resolved`]): a change with no base
//! is refused before anything is selected, never taken for every crate.
//! The affected stage's tests job ([`crate::test_steps`]) and the first answer
//! ([`crate::first_answer`]) ask the one selection, [`selected`], and so
//! read a change alike: a file moved at its old path as at its new. The
//! lint stage asks its reading of the crates ([`readable`]) of the index
//! ([`lint`], roadmap M0.767, REQ-CI-6245), so that a crate that names the
//! root fails the stage 1 that brings it, not every selection after it
//! lands. The counts stage ([`crate::counts`]), which reads the change
//! itself, asks the same selection of it ([`reaching`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_cargo_workspace::document::Unread;
use atomos_conformance::Tree;
use atomos_graph::Relation;
use atomos_output::Output;

use crate::base;
use crate::deps::closure;
use crate::deps::metadata::{self, Metadata, Whole};
use crate::process::Program;
use crate::repository;
use crate::run::Outcome;
use crate::task::{Misread, grammar, optional};
use crate::verdict::base::{LAID_WITHIN, Place, moved_maker};

/// The lock, whose change is judged by the graphs.
pub const LOCK: &str = "Cargo.lock";

/// The workspace's manifest, whose change is judged part by part.
pub const MANIFEST: &str = "Cargo.toml";

/// The parts of the workspace's manifest the resolved graph shows, each by
/// its keys' names: the members, the dependencies they inherit and the
/// fields of their packages, and the patches and replacements of sources. A
/// change at or below one is judged by the graphs. The resolver is not
/// among them: `cargo metadata` says one union of each package's features,
/// where the resolver decides whether a build script's and a development
/// dependency's features are built into the normal build too.
pub const SHOWN: [&[&str]; 7] = [
    &["workspace", "members"],
    &["workspace", "exclude"],
    &["workspace", "default-members"],
    &["workspace", "dependencies"],
    &["workspace", "package"],
    &["patch"],
    &["replace"],
];

/// The name of the place beneath the run's target directory the base's
/// tree is laid out in ([`Place`]): `<target>/ci-base/selection`.
pub const PLACE: &str = "selection";

/// A crate of the workspace, as the selection reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its directory, from the repository's root.
    pub directory: String,
    /// The crates of the workspace it depends on, by name, each with how:
    /// built in where any of its declarations is normal or of its build
    /// script, of development where every one is.
    pub uses: BTreeMap<String, Relation>,
}

/// The workspace's crates, by name.
pub type Members = BTreeMap<String, Member>;

/// What each crate's sources read outside it, by the crate's name: each
/// path, from the root, with whether the crates built from it read it too
/// -- named outside its test code.
pub type Reads = BTreeMap<String, BTreeSet<(String, bool)>>;

/// The crates a change reaches.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Selection {
    /// Every crate, for the path named.
    Every(Every),
    /// These crates, by name, each with why it is taken; none where no
    /// crate's test reads what changed.
    Crates(BTreeMap<String, Cause>),
}

impl Selection {
    /// The crates taken, by name; none for every crate.
    #[must_use]
    pub fn crates(&self) -> Option<BTreeSet<String>> {
        match self {
            Self::Every(_) => None,
            Self::Crates(crates) => Some(crates.keys().cloned().collect()),
        }
    }
}

/// Why a change reaches every crate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Every {
    /// The changed path that made the selection take every crate.
    pub path: String,
    /// How it reaches every crate.
    pub why: Why,
}

/// How a path reaches every crate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    /// It says how every crate is built: the toolchain's pin, Cargo's
    /// configuration.
    Maker,
    /// It lies under `crates/` and in no crate: a domain's folder, a crate
    /// gone.
    Unheld,
    /// It is the workspace's manifest, changed in this part, by its keys,
    /// which the resolved graph does not show.
    Unshown(String),
    /// It is the lock or the workspace's manifest, and what the base
    /// resolves could not be read -- its manifest, none where nothing is
    /// before the change, its place, its graph: why. The fallback, said so in the
    /// stage's line and kept as the reach event's `unresolved`, so that how
    /// often a run falls back can be counted from the runs' evidence.
    Unresolved(String),
}

/// Why a change reaches a crate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Cause {
    /// The changed path that made the selection take it.
    pub path: String,
    /// How it reaches the crate.
    pub reach: Reach,
}

/// How a changed path reaches a crate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reach {
    /// The crate holds it.
    Holds,
    /// The crate's sources read it.
    Reads,
    /// The crate's resolved closure differs: the packages that differ,
    /// `-<name> <version>` the base's, `+<name> <version>` the tree's.
    Resolved(BTreeSet<String>),
    /// The crate is built from a package whose profile settings changed,
    /// or is it: the part that changed, by its keys.
    Profiled(String),
    /// The crate is built from this crate, taken for the same path.
    Through(String),
}

/// The word the event of a run's evidence that keeps a selection is named
/// by ([`Reached`]).
pub const REACHED: &str = "reach";

/// The event of a run's evidence that keeps a selection:
/// `{"event":"reach","base":...,"selection":...}`, its job added by the run
/// as it writes the job's events into its own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Reached {
    /// Always [`REACHED`].
    pub event: String,
    /// The commit the change is compared with, or `the start`.
    pub base: String,
    /// What it reaches, and why.
    pub selection: Selection,
}

impl Reached {
    /// The event of `selection`, the change since `base`.
    #[must_use]
    pub fn of(selection: &Selection, base: &str) -> Self {
        Self {
            event: REACHED.to_owned(),
            base: base.to_owned(),
            selection: selection.clone(),
        }
    }

    /// The event as a line of the run's events, its line feed after it.
    ///
    /// # Errors
    ///
    /// [`Error::Unsaid`]: what `atomos-json` answered, which an event of
    /// names never makes.
    pub fn line(&self) -> Result<String, Error> {
        atomos_json::to_string(self)
            .map(|line| line + "\n")
            .map_err(Error::Unsaid)
    }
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
    /// Cargo could not say the tree's resolved graph: a lock that lags its
    /// manifests, a manifest it refuses.
    #[error("cargo could not say what the tree resolves")]
    Graph(#[source] metadata::Error),
    /// The tree's workspace manifest could not be read.
    #[error("the workspace's manifest {} could not be read", path.display())]
    Unopened {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The workspace's manifest, the base's or the tree's, is no TOML.
    #[error("the workspace's manifest, the base's or the tree's, is no TOML")]
    Manifest(#[source] atomos_cargo_workspace::Error),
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
    /// The selection's event could not be written as JSON.
    #[error("the selection's event could not be written as JSON")]
    Unsaid(#[source] atomos_json::Error),
}

/// Why the base's graph could not be read, said in [`Why::Unresolved`].
#[derive(Debug, thiserror::Error)]
pub enum Unbased {
    /// The place could not be made, or its lock opened.
    #[error("{} could not be made or locked", place.display())]
    Unlocked {
        /// The place.
        place: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Another run holds the place.
    #[error("another run holds {}", .0.display())]
    Held(PathBuf),
    /// Git could not lay the base's tree out.
    #[error("the base's tree could not be laid out")]
    Unlaid(#[source] repository::Error),
    /// Cargo could not say the base's graph, with why its lock could not
    /// be fetched first, where it could not.
    #[error(
        "cargo could not say the base's graph{}",
        fetched.as_ref().map_or_default(|why| format!(" after its lock could not be fetched ({why})"))
    )]
    Graph {
        /// Why `cargo fetch` of the base's lock failed, where it did.
        fetched: Option<String>,
        /// Why the graph could not be said.
        #[source]
        source: metadata::Error,
    },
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

/// Why a change to `paths` reaches every crate among `members`, where it
/// does: the first that says how every crate is built
/// ([`crate::verdict::base::BUILD_MAKERS`]), else the first under `crates/`
/// in no crate.
#[must_use]
pub fn everything(paths: &[String], members: &Members) -> Option<Every> {
    if let Some(maker) = moved_maker(paths) {
        return Some(Every {
            path: maker.clone(),
            why: Why::Maker,
        });
    }
    // A path under crates/ in no crate -- a domain's folder, a crate gone
    // -- could be any crate's.
    paths
        .iter()
        .find(|path| path.split('/').next() == Some("crates") && crate_of(path, members).is_none())
        .map(|path| Every {
            path: path.clone(),
            why: Why::Unheld,
        })
}

/// The crates a change to `paths` reaches among `members`, whose sources
/// read `reads`, beside `resolved`, the members the lock and the
/// workspace's manifest reach ([`resolution`]), each of them whole: every
/// crate where [`everything`] says so; else the crate a path is in and
/// each crate that reads it, the members `resolved` names, and every crate
/// built from a crate a path is in, or from one whose library or build
/// reads it, as cargo builds it ([`closure::reaching`]) -- each with the
/// first of its causes, in that order.
#[must_use]
pub fn reached(
    paths: &[String],
    members: &Members,
    reads: &Reads,
    resolved: &BTreeMap<String, Cause>,
) -> Selection {
    if let Some(every) = everything(paths, members) {
        return Selection::Every(every);
    }
    let mut causes: BTreeMap<String, Cause> = BTreeMap::new();
    // The crates whose dependents' builds reach it too.
    let mut beneath: BTreeSet<String> = BTreeSet::new();
    for path in paths {
        if let Some(name) = crate_of(path, members) {
            causes.entry(name.to_owned()).or_insert_with(|| Cause {
                path: path.clone(),
                reach: Reach::Holds,
            });
            beneath.insert(name.to_owned());
        }
    }
    // Then the crates that read it: prose a crate's test reads -- the
    // roadmap, a list of ci/ -- is that crate's like any file.
    for path in paths {
        for (name, read) in reads {
            for (read_path, shared) in read {
                if path == read_path
                    || path
                        .strip_prefix(read_path.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    causes.entry(name.clone()).or_insert_with(|| Cause {
                        path: path.clone(),
                        reach: Reach::Reads,
                    });
                    if *shared {
                        beneath.insert(name.clone());
                    }
                }
            }
        }
    }
    // What the lock and the manifest reach is whole already: a member
    // whose tests alone are built from what differs is no change of its
    // library, which its dependants build.
    for (name, cause) in resolved {
        causes.entry(name.clone()).or_insert_with(|| cause.clone());
    }
    let built = closure::made(
        members.keys().cloned(),
        members.iter().flat_map(|(name, member)| {
            member
                .uses
                .iter()
                .map(|(used, relation)| (name.clone(), *relation, used.clone()))
        }),
    );
    // Each seed has its cause already: the first it is built from is told.
    let through: Vec<(String, Cause)> = closure::reaching(&built, &beneath)
        .into_iter()
        .filter_map(|(name, held)| {
            let through = held.into_iter().next()?;
            let path = causes.get(&through)?.path.clone();
            let reach = Reach::Through(through);
            Some((name, Cause { path, reach }))
        })
        .collect();
    for (name, cause) in through {
        causes.entry(name).or_insert(cause);
    }
    Selection::Crates(causes)
}

/// The parts `parts` of the workspace's manifest a change made -- each by
/// its keys' names, as [`atomos_cargo_workspace::document::differing`]
/// says them -- sorted by what judges them: whether one the resolved graph
/// shows changed ([`SHOWN`]), and the packages whose profile settings
/// changed, each with the first part that names it.
///
/// # Errors
///
/// [`Why::Unshown`], naming the first part neither the graph shows nor a
/// package's profile settings are: every crate.
pub fn sorted(parts: &[Vec<String>]) -> Result<(bool, BTreeMap<String, String>), Every> {
    let mut shown = false;
    let mut profiled: BTreeMap<String, String> = BTreeMap::new();
    for part in parts {
        let names: Vec<&str> = part.iter().map(String::as_str).collect();
        if SHOWN.iter().any(|shown| names.starts_with(shown)) {
            shown = true;
            continue;
        }
        // `[profile.<name>.package.<spec>]`: a package's settings, `*`
        // every package but the members.
        match names.as_slice() {
            ["profile", _, "package", spec, ..] if *spec != "*" => {
                profiled
                    .entry(specified(spec).to_owned())
                    .or_insert_with(|| said_part(part));
            }
            _ => {
                return Err(Every {
                    path: MANIFEST.to_owned(),
                    why: Why::Unshown(said_part(part)),
                });
            }
        }
    }
    Ok((shown, profiled))
}

/// The name of the package `spec`, a package ID specification, names
/// (The Cargo Book, "Package ID Specifications"): `<name>`,
/// `<name>@<version>`, `<name>:<version>`, or a source's URL with the name
/// after its `#` -- `<url>#<name>@<version>` -- or, where only a version
/// follows or no `#` at all, its path's last part (`<url>#<version>`).
#[must_use]
pub fn specified(spec: &str) -> &str {
    let (url, fragment) = match spec.split_once('#') {
        Some((url, fragment)) => (Some(url), fragment),
        None if spec.contains('/') => (Some(spec), ""),
        None => (None, spec),
    };
    let name = fragment.split(['@', ':']).next().unwrap_or(fragment);
    // A package's name begins with a letter, a version with a digit.
    match url {
        Some(url) if !name.starts_with(|first: char| first.is_ascii_alphabetic()) => {
            url.trim_end_matches('/').rsplit('/').next().unwrap_or(url)
        }
        _ => name,
    }
}

/// A part of a TOML document, `names` its keys': dotted, a key that is no
/// bare key quoted, as TOML writes it.
#[must_use]
pub fn said_part(names: &[String]) -> String {
    names
        .iter()
        .map(|name| {
            let bare = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
            if bare {
                name.clone()
            } else {
                format!("{name:?}")
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// The members of the workspace of `tree`, its graph, that `packages`
/// reach -- by name, each with the part of the manifest that changed its
/// settings -- each with its cause: a member that is such a package, or
/// whose test build is built from one ([`closure::of`]).
#[must_use]
pub fn profiled(tree: &Metadata, packages: &BTreeMap<String, String>) -> BTreeMap<String, Cause> {
    let built = closure::graph(tree);
    let names: BTreeMap<&str, &str> = tree
        .packages
        .iter()
        .map(|package| (package.id.as_str(), package.name.as_str()))
        .collect();
    tree.workspace_members
        .iter()
        .filter_map(|member| {
            let name = names.get(member.as_str())?;
            let mut reached = closure::of(&built, member);
            reached.insert(member.clone());
            let part = reached
                .iter()
                .filter_map(|id| packages.get(*names.get(id.as_str())?))
                .min()?;
            let reach = Reach::Profiled(part.clone());
            Some((
                (*name).to_owned(),
                Cause {
                    path: MANIFEST.to_owned(),
                    reach,
                },
            ))
        })
        .collect()
}

/// The members of the tree's workspace whose resolved closure differs
/// between two graphs of it, `base` and `tree` ([`closure::differing`]),
/// each with its cause, the changed `path`. A member the base alone has is
/// no crate to test: a member built from it differs by its own edges.
#[must_use]
pub fn resolved(base: &Whole, tree: &Whole, path: &str) -> BTreeMap<String, Cause> {
    let members: BTreeSet<&str> = tree
        .metadata
        .packages
        .iter()
        .filter(|package| tree.metadata.workspace_members.contains(&package.id))
        .map(|package| package.name.as_str())
        .collect();
    closure::differing(base, tree)
        .into_iter()
        .filter(|(name, _)| members.contains(name.as_str()))
        .map(|(name, packages)| {
            let reach = Reach::Resolved(packages);
            (
                name,
                Cause {
                    path: path.to_owned(),
                    reach,
                },
            )
        })
        .collect()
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
/// its manifest, and the crates of the workspace it depends on, each with
/// how.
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
            let mut uses: BTreeMap<String, Relation> = BTreeMap::new();
            for dependency in package
                .dependencies
                .iter()
                .filter(|dependency| names.contains(dependency.name.as_str()))
            {
                let relation = closure::relation(dependency.kind.as_deref() != Some("dev"));
                uses.entry(dependency.name.clone())
                    .and_modify(|held| *held = closure::joined(*held, relation))
                    .or_insert(relation);
            }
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
/// workspace's crates by what their sources read and what the lock and the
/// workspace's manifest reach ([`reached`], [`resolution`]), the base's
/// tree laid out beneath `target`, the caller's target directory, where the
/// graphs are asked. The one selection of the affected stage and of a
/// first answer ([`crate::first_answer`]), cargo the one the driver starts.
///
/// # Errors
///
/// Git or cargo could not answer of the tree; a crate's file is no Rust;
/// a crate names the repository's root ([`Error::Rooted`]); a workspace
/// manifest is no TOML.
pub fn selected(root: &Path, base: &str, target: &Path) -> Result<(Selection, Vec<String>), Error> {
    of(root, base, &Program::cargo(), target)
}

/// The workspace's crates at `root`, as `cargo` says them ([`members`]),
/// and what each reads outside itself in `files` -- the crates' files, each
/// path from the root with its bytes ([`reads`]): the one reading of the
/// crates, which the selection makes of the working directory
/// ([`selected`]) and the lint stage asks of the index ([`lint`]).
///
/// # Errors
///
/// As [`members`]' and [`reads`]'; [`Error::Rooted`] where a crate names
/// the repository's root or climbs to it, naming each such place.
pub fn readable(root: &Path, files: &Tree, cargo: &Program) -> Result<(Members, Reads), Error> {
    let members = members(root, cargo)?;
    let reads = unrooted(reads(files.under(&[""]), &members)?)?;
    Ok((members, reads))
}

/// [`selected`], the workspace's crates said by `cargo`.
///
/// # Errors
///
/// As [`selected`]'s.
fn of(
    root: &Path,
    base: &str,
    cargo: &Program,
    target: &Path,
) -> Result<(Selection, Vec<String>), Error> {
    let paths = repository::changed(root, base)?;
    Ok((among(root, base, &paths, cargo, target)?, paths))
}

/// The crates the paths `changed`, the change since `base`, of the
/// repository at `root` reach, as [`selected`] selects them, the base's
/// graph laid out beneath `target`: the selection of a change its caller
/// has read already -- the counts stage's, which reads the change for its
/// own words too ([`crate::counts`]).
///
/// # Errors
///
/// As [`selected`]'s.
pub fn reaching(
    root: &Path,
    base: &str,
    changed: &[String],
    target: &Path,
) -> Result<Selection, Error> {
    among(root, base, changed, &Program::cargo(), target)
}

/// The crates `paths`, the change since `base`, reach among the
/// workspace's at `root`, said by `cargo`: by what their sources read,
/// and by the lock and the workspace's manifest, the base's graph laid out
/// beneath `target` ([`reached`], [`resolution`]).
///
/// # Errors
///
/// As [`selected`]'s.
fn among(
    root: &Path,
    base: &str,
    paths: &[String],
    cargo: &Program,
    target: &Path,
) -> Result<Selection, Error> {
    let files = repository::working(root, &["crates/"])?;
    let (members, reads) = readable(root, &files, cargo)?;
    if let Some(every) = everything(paths, &members) {
        return Ok(Selection::Every(every));
    }
    Ok(match resolution(root, base, cargo, target, paths)? {
        Ok(resolved) => reached(paths, &members, &reads, &resolved),
        Err(every) => Selection::Every(every),
    })
}

/// The members a change to the lock or to the workspace's manifest among
/// `paths` reaches, the change since `base` -- a commit, as Git names one
/// -- in the repository at `root`, each with its cause: none where it
/// changes neither. Of the manifest,
/// its parts are read against the base's ([`sorted`]); where the lock or a
/// part the resolved graph shows changed, the tree's graph and the base's
/// -- laid out beneath `target` ([`based`]) -- are compared
/// ([`resolved`]); where a package's profile settings changed, its users
/// are found in the tree's graph ([`profiled`]).
///
/// # Errors
///
/// What the tree's side met: its manifest unread or no TOML, the tree's
/// graph unsaid. Every crate, `Err` within `Ok`, where a part the graph
/// does not show changed, or the base's manifest or graph could not be
/// read -- none where nothing is before the change, the base the empty
/// tree ([`Why::Unresolved`]).
pub fn resolution(
    root: &Path,
    base: &str,
    cargo: &Program,
    target: &Path,
    paths: &[String],
) -> Result<Result<BTreeMap<String, Cause>, Every>, Error> {
    let lock = paths.iter().any(|path| path == LOCK);
    let manifest = paths.iter().any(|path| path == MANIFEST);
    if !lock && !manifest {
        return Ok(Ok(BTreeMap::new()));
    }
    let path = if lock { LOCK } else { MANIFEST };
    let unresolved = |why: String| {
        Err(Every {
            path: path.to_owned(),
            why: Why::Unresolved(why),
        })
    };
    let (shown, packages) = if manifest {
        let parts = match manifest_parts(root, base)? {
            Ok(parts) => parts,
            Err(why) => {
                return Ok(Err(Every {
                    path: path.to_owned(),
                    why,
                }));
            }
        };
        match sorted(&parts) {
            Ok(sorted) => sorted,
            Err(every) => return Ok(Err(every)),
        }
    } else {
        (false, BTreeMap::new())
    };
    let mut causes = BTreeMap::new();
    let mut graph: Option<Metadata> = None;
    if lock || shown {
        let tree = metadata::whole(root, "the tree", cargo).map_err(Error::Graph)?;
        let before = match based(root, base, cargo, target) {
            Ok(before) => before,
            Err(why) => return Ok(unresolved(atomos_error::said(&why))),
        };
        causes = resolved(&before, &tree, path);
        graph = Some(tree.metadata);
    }
    if !packages.is_empty() {
        let tree = match graph {
            Some(tree) => tree,
            None => metadata::asked(root, "the tree", cargo, None).map_err(Error::Graph)?,
        };
        for (name, cause) in profiled(&tree, &packages) {
            causes.entry(name).or_insert(cause);
        }
    }
    Ok(Ok(causes))
}

/// The parts of the workspace's manifest at `root` that differ from the
/// base's, the commit `commit`'s ([`atomos_cargo_workspace::document::differing`]);
/// within `Ok`, why the base's could not be read -- Git could not give it,
/// or it is no TOML ([`Why::Unresolved`]).
///
/// # Errors
///
/// The tree's could not be read, or is no TOML.
fn manifest_parts(root: &Path, commit: &str) -> Result<Result<Vec<Vec<String>>, Why>, Error> {
    let path = root.join(MANIFEST);
    let tree = std::fs::read_to_string(&path).map_err(|source| Error::Unopened {
        path: path.clone(),
        source,
    })?;
    let based = match repository::objects(root, &[format!("{commit}:{MANIFEST}")]) {
        Ok(based) => based.concat(),
        Err(unread) => return Ok(Err(Why::Unresolved(atomos_error::said(&unread)))),
    };
    match atomos_cargo_workspace::document::differing(&String::from_utf8_lossy(&based), &tree) {
        Ok(parts) => Ok(Ok(parts)),
        Err(Unread::Base(unread)) => Ok(Err(Why::Unresolved(format!(
            "the base's manifest is no TOML: {}",
            atomos_error::said(&unread)
        )))),
        Err(Unread::Tree(unread)) => Err(Error::Manifest(unread)),
    }
}

/// How long the base's lock is fetched for at most ([`based`]): the
/// registry the gate fills for the tree's lock holds most of it already,
/// and a fetch that outlasts it leaves the graph to say whether it holds
/// enough.
pub const FETCHED_WITHIN: std::time::Duration = std::time::Duration::from_mins(5);

/// The graph of the base's workspace, the commit `commit` of the
/// repository at `root`, its tree laid out by Git in the place [`PLACE`]
/// beneath `target` -- only the files that differ from what was laid there
/// before written again -- the place held while it is laid out and asked.
/// Before the graph is asked offline, the base's lock is fetched, within
/// [`FETCHED_WITHIN`] (the coordinator's ruling of 2026-12-29 21:18): the
/// gate fills the machine's registry for the tree's lock alone, and a crate
/// only the base's pins would make every run of a lock change fall back to
/// every crate. A fetch that fails is no fault of its own -- the registry
/// may hold the crates already -- but is said where the graph then fails.
///
/// # Errors
///
/// [`Unbased`]: the place could not be made or held, the tree laid out, or
/// cargo could not say the graph -- a crate the base's lock pins that the
/// machine's registry does not hold and the fetch did not bring.
pub fn based(root: &Path, commit: &str, cargo: &Program, target: &Path) -> Result<Whole, Unbased> {
    let place = Place::of(target, PLACE);
    let unlocked = |source| Unbased::Unlocked {
        place: place.directory.clone(),
        source,
    };
    std::fs::create_dir_all(&place.directory).map_err(unlocked)?;
    let lock = crate::sweep::lock::opened(&place.lock(), true).map_err(unlocked)?;
    let _held = crate::sweep::lock::tried(lock, crate::sweep::lock::Kind::Exclusive)
        .map_err(unlocked)?
        .ok_or_else(|| Unbased::Held(place.directory.clone()))?;
    repository::laid(root, commit, (&place.tree(), &place.index()), LAID_WITHIN)
        .map_err(Unbased::Unlaid)?;
    let fetched = fetched(&place.tree(), cargo, FETCHED_WITHIN);
    metadata::whole(&place.tree(), "the base", cargo)
        .map_err(|source| Unbased::Graph { fetched, source })
}

/// Why `cargo fetch` of the workspace at `tree`, within `within`, did not
/// fill the registry with what its lock pins; none where it did.
fn fetched(tree: &Path, cargo: &Program, within: std::time::Duration) -> Option<String> {
    match cargo.clone().arg("fetch").current_dir(tree).output(within) {
        Ok(said) if said.exit.success() => None,
        Ok(said) => Some(format!(
            "cargo fetch failed: {}",
            String::from_utf8_lossy(&said.errors).trim()
        )),
        Err(unrun) => Some(atomos_error::said(&unrun)),
    }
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

/// The lint stage's job `selection` (REQ-CI-6245): the selection's reading
/// of the crates ([`readable`]) asked of the index of the repository at
/// `root` -- the tree the next commit would be, as every rule of the stage
/// reads it -- with no change, so that a read that would refuse every
/// selection fails the stage 1 that brings it; its lines written to `log`.
#[must_use]
pub fn lint(root: &Path, log: File) -> Outcome {
    let (lines, outcome) = linted(root, &Program::cargo());
    crate::run::written(log, &lines);
    outcome
}

/// What [`lint`] writes and how the job comes out, the crates said by
/// `cargo`.
fn linted(root: &Path, cargo: &Program) -> (Vec<String>, Outcome) {
    judged(
        &repository::index(root, &["crates/"])
            .map_err(Error::from)
            .and_then(|files| readable(root, &files, cargo)),
    )
}

/// The lines and the outcome of the selection's reading `read`: passed
/// where it reads every crate; each place that names the root failed, the
/// place first on its line, with how it is mended; any other failure with
/// what it said.
fn judged(read: &Result<(Members, Reads), Error>) -> (Vec<String>, Outcome) {
    match read {
        Ok((members, _)) => (
            vec![format!(
                "  ok    the tests a change runs can be chosen on this tree: none of its {} \
                 crates names the repository's root (M0.27)",
                members.len()
            )],
            Outcome::Passed,
        ),
        Err(Error::Rooted(places)) => {
            let mut lines: Vec<String> = places
                .iter()
                .map(|place| {
                    format!("  FAIL  {place} names the repository's root, or climbs to it")
                })
                .collect();
            lines.push(
                "        the affected stage chooses no test of any change on a tree it refuses: \
                 name each path read beneath the root, or read it where it lies, in the crate \
                 that owns it (M0.27)"
                    .to_owned(),
            );
            (
                lines,
                Outcome::Failed(format!(
                    "the tests a change runs cannot be chosen on this tree: {} refused",
                    places.len()
                )),
            )
        }
        Err(error) => {
            let why = format!(
                "the tests a change runs could not be chosen: {}",
                atomos_error::said(error)
            );
            (vec![format!("  FAIL  {why}")], Outcome::Failed(why))
        }
    }
}

/// `cargo xtask __affected [--repository <DIRECTORY>]`: the crates the
/// change since its base reaches in the repository named -- the working
/// directory's where none is -- the base resolved as every run resolves it
/// ([`base::resolved`], `ATOMOS_AFFECTED_BASE` first): on standard output,
/// a crate's name a line, `*` alone for every crate, nothing for none,
/// and why each is taken as notes ([`told`]); or why they could not be
/// said, and 1. The base's tree is laid out beneath `<root>/target`.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let root = optional::<PathBuf>(invocation, &grammar::REPOSITORY)?
        .unwrap_or_else(|| PathBuf::from("."));
    let named = std::env::var(base::VARIABLE).ok();
    Ok(answered(&root, named.as_deref(), &Program::cargo(), output))
}

/// [`run`]'s answer for the repository at `root`, its base the one
/// `named` names, else Git's history's, its crates said by `cargo`.
fn answered(root: &Path, named: Option<&str>, cargo: &Program, output: &Output) -> ExitCode {
    let selection = base::resolved(root, named)
        .map_err(Error::from)
        .and_then(|base| {
            let since = base.commit().unwrap_or("the start").to_owned();
            of(root, base.compared(), cargo, &crate::flakes::target(root))
                .map(|(selected, _)| (selected, since))
        });
    match selection {
        Ok((selection, since)) => {
            for line in told(&selection, &since) {
                output.note(&line);
            }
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

/// `selection` as `cargo xtask __affected` says it: a crate a line, `*`
/// alone for every crate.
#[must_use]
pub fn said(selection: &Selection) -> String {
    match selection {
        Selection::Every(_) => "*\n".to_owned(),
        Selection::Crates(crates) => crates.keys().fold(String::new(), |mut said, name| {
            said.push_str(name);
            said.push('\n');
            said
        }),
    }
}

/// `selection`, the change since `since`, as the affected stage's log says
/// it, a line each: every crate, with the path that made it and how; none;
/// or the crates taken, then a line for each path and way it reaches them,
/// with the crates it took that way -- for the lock, the packages that
/// differ in their closure.
#[must_use]
pub fn told(selection: &Selection, since: &str) -> Vec<String> {
    match selection {
        Selection::Every(Every { path, why }) => vec![format!(
            "affected tests: {path} changed since {since}, {}: every crate",
            match why {
                Why::Maker => "which every crate is built with".to_owned(),
                Why::Unheld => "which lies under crates/ in no crate".to_owned(),
                Why::Unshown(part) => format!("in {part}, which the resolved graph does not show"),
                Why::Unresolved(why) => {
                    format!(
                        "but what the base resolves could not be read ({why}), so it falls back"
                    )
                }
            }
        )],
        Selection::Crates(crates) if crates.is_empty() => vec![format!(
            "affected tests: nothing changed since {since} that a crate's test reads"
        )],
        Selection::Crates(crates) => {
            let mut ways: BTreeMap<String, Vec<&str>> = BTreeMap::new();
            for (name, Cause { path, reach }) in crates {
                let how = match reach {
                    Reach::Holds => "in it".to_owned(),
                    Reach::Reads => "read by its sources".to_owned(),
                    Reach::Resolved(packages) => format!(
                        "its resolved closure differs in {}",
                        packages
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                    Reach::Profiled(part) => {
                        format!("{part} sets how it or what it is built from builds")
                    }
                    Reach::Through(through) => format!("built from {through}"),
                };
                ways.entry(format!("{path}, {how}")).or_default().push(name);
            }
            let mut lines = vec![format!(
                "affected tests since {since}: {}",
                crates
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            )];
            lines.extend(
                ways.into_iter()
                    .map(|(way, names)| format!("  {way}: {}", names.join(" "))),
            );
            lines
        }
    }
}
#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_graph::Relation;
    use proptest::prelude::*;

    use super::{
        Cause, Every, Member, Members, Reach, Reached, Reads, Selection, Why, crate_of, named,
        reached, reads, said, said_part, sorted, told,
    };
    use crate::deps::closure::{BUILT_IN, DEVELOPMENT};
    use crate::kept_cases::tests::written;
    use crate::run::Outcome;
    use crate::test_steps::tests::git;

    /// A workspace of four, as [`super::members`] reads one: c uses b in
    /// its tests alone (a development dependency), b uses a, and d stands
    /// apart; c and d lie in their domains' folders, as the repository's
    /// move (M3.82) lays every crate.
    fn shape() -> Members {
        workspace(&[
            ("crate-a", "crates/a", &[]),
            ("crate-b", "crates/b", &[("crate-a", BUILT_IN)]),
            (
                "crate-c",
                "crates/desktop/apps/c/crate-c",
                &[("crate-b", DEVELOPMENT)],
            ),
            ("crate-d", "crates/foundation/crate-d", &[]),
        ])
    }

    /// A crate of a workspace a test makes: its name, its directory, and
    /// the crates it uses, each with how.
    type Made<'a> = (&'a str, &'a str, &'a [(&'a str, Relation)]);

    /// A workspace of the crates `each` names ([`Made`]).
    fn workspace(each: &[Made<'_>]) -> Members {
        each.iter()
            .map(|(name, directory, uses)| {
                (
                    (*name).to_owned(),
                    Member {
                        directory: (*directory).to_owned(),
                        uses: uses
                            .iter()
                            .map(|(used, kind)| ((*used).to_owned(), *kind))
                            .collect(),
                    },
                )
            })
            .collect()
    }

    /// The crates [`reached`] takes of [`shape`] for a change to `paths`,
    /// nothing else reached: none for every crate.
    fn picked(paths: &[&str]) -> Option<BTreeSet<String>> {
        let paths: Vec<String> = paths.iter().map(|path| (*path).to_owned()).collect();
        reached(&paths, &shape(), &read(), &BTreeMap::new()).crates()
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
    fn crates(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: REQ-CI-485. Technique: decision table over where a path
    /// lies -- in a crate, a test of one, a domain's folder, a place a
    /// crate's library or its tests read, prose, prose a crate reads, what
    /// every build reads, a place of crates/ no crate holds -- the first
    /// selection's fixed cases, which it asked itself before every answer,
    /// and those mended since (FIXED). Oracle: its answers, kept as each
    /// case's second column; for the mended, the crate that reads the path,
    /// and for the lock what the graphs say ([`super::resolution`]), here
    /// nothing.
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
                    "docs/planning/roadmap/M0.md",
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
            // FIXED (lockclosure, M0.641): the lock is judged by the graphs,
            // which reach nothing here, where the first selection took every
            // crate.
            (&["Cargo.lock"], Some(&[])),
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
            assert_eq!(picked(paths), want.map(crates), "{paths:?}");
        }
    }

    /// Verifies: REQ-CI-484. Technique: boundary -- two crates touched, the
    /// one a user of the other. Oracle: the closure over the crates' users:
    /// each crate selected once, a user touched already taken as it is.
    #[test]
    fn a_crate_touched_and_used_by_another_touched_is_selected_once() {
        assert_eq!(
            picked(&["crates/a/src/lib.rs", "crates/b/src/lib.rs"]),
            Some(crates(&["crate-a", "crate-b", "crate-c"]))
        );
    }

    /// Verifies: REQ-CI-6194. Technique: boundary over a development
    /// edge -- `tested` tests with `lib`, `app` builds `tested` in. Oracle:
    /// cargo's build model (The Cargo Book, development dependencies "are
    /// not propagated to other packages which depend on this package"):
    /// a change to `lib` reaches `tested`'s tests and never `app`'s, which
    /// never link `lib`; each said with the path and the crate it is built
    /// from.
    #[test]
    fn a_development_edge_reaches_the_tests_that_use_it_and_not_their_dependants() {
        let members = workspace(&[
            ("lib", "crates/lib", &[]),
            ("tested", "crates/tested", &[("lib", DEVELOPMENT)]),
            ("app", "crates/app", &[("tested", BUILT_IN)]),
        ]);
        let changed = ["crates/lib/src/lib.rs".to_owned()];
        let cause = |reach: Reach| Cause {
            path: changed[0].clone(),
            reach,
        };
        assert_eq!(
            reached(&changed, &members, &BTreeMap::new(), &BTreeMap::new()),
            Selection::Crates(BTreeMap::from([
                ("lib".to_owned(), cause(Reach::Holds)),
                ("tested".to_owned(), cause(Reach::Through("lib".to_owned()))),
            ]))
        );
    }

    /// A graph of the workspace [`lock_members`] names, at `root`, as
    /// `cargo metadata` says it, the registry's `ext` at `version` with
    /// `features`, used by `a`, and by `e` where `e_uses` says; the member
    /// `absent` names, and every edge to it, left out.
    fn lock_graph(
        root: &str,
        (version, features): (&str, &str),
        e_uses: bool,
        absent: &str,
    ) -> crate::deps::metadata::Whole {
        let mut packages = vec![
            ("crate-a", "0.1.0", true, ""),
            ("crate-b", "0.1.0", true, ""),
            ("crate-c", "0.1.0", true, ""),
            ("crate-d", "0.1.0", true, ""),
            ("crate-e", "0.1.0", true, ""),
            ("ext", version, false, features),
        ];
        let mut edges = vec![
            ("crate-a", "ext", BUILT_IN),
            ("crate-b", "crate-a", BUILT_IN),
            ("crate-c", "crate-b", DEVELOPMENT),
            ("crate-d", "crate-c", BUILT_IN),
        ];
        if e_uses {
            edges.push(("crate-e", "ext", BUILT_IN));
        }
        packages.retain(|(name, ..)| *name != absent);
        edges.retain(|(from, to, _)| *from != absent && *to != absent);
        crate::deps::metadata::read_whole(
            crate::deps::closure::tests::said_graph(root, &packages, &edges).as_bytes(),
        )
        .expect("read")
    }

    /// The members of [`lock_graph`], as `cargo metadata --no-deps` gives
    /// them: b builds a in, c tests with b, d builds c in, e apart.
    fn lock_members() -> Members {
        workspace(&[
            ("crate-a", "crates/crate-a", &[]),
            ("crate-b", "crates/crate-b", &[("crate-a", BUILT_IN)]),
            ("crate-c", "crates/crate-c", &[("crate-b", DEVELOPMENT)]),
            ("crate-d", "crates/crate-d", &[("crate-c", BUILT_IN)]),
            ("crate-e", "crates/crate-e", &[]),
        ])
    }

    /// Verifies: REQ-CI-6195. Technique: decision table over a change of
    /// the lock -- nothing resolved otherwise, a third-party package's
    /// version moved under one member, under two, its features changed.
    /// Oracle: cargo's build model over the two graphs: the members whose
    /// test build is built from what differs -- the member that resolves
    /// it, those that build it in and those whose tests do -- and no
    /// other; each said with the lock and the packages that differ.
    #[test]
    fn a_lock_change_reaches_the_members_whose_resolved_closure_differs() {
        let base = lock_graph("/base", ("1.0.1", ""), false, "");
        let chosen = |tree: &crate::deps::metadata::Whole| {
            let resolved = super::resolved(&base, tree, super::LOCK);
            reached(
                &[super::LOCK.to_owned()],
                &lock_members(),
                &BTreeMap::new(),
                &resolved,
            )
        };
        assert_eq!(
            chosen(&lock_graph("/tree", ("1.0.1", ""), false, "")),
            Selection::Crates(BTreeMap::new())
        );
        // `crate-a`'s node names ext by its version: every member built
        // from it differs by both.
        let cause = Cause {
            path: "Cargo.lock".to_owned(),
            reach: Reach::Resolved(crates(&[
                "+crate-a 0.1.0",
                "+ext 1.0.2",
                "-crate-a 0.1.0",
                "-ext 1.0.1",
            ])),
        };
        assert_eq!(
            chosen(&lock_graph("/tree", ("1.0.2", ""), false, "")),
            Selection::Crates(
                ["crate-a", "crate-b", "crate-c"]
                    .map(|name| (name.to_owned(), cause.clone()))
                    .into()
            )
        );
        assert_eq!(
            chosen(&lock_graph("/tree", ("1.0.2", ""), true, "")).crates(),
            Some(crates(&["crate-a", "crate-b", "crate-c", "crate-e"]))
        );
        assert_eq!(
            chosen(&lock_graph("/tree", ("1.0.1", "\"std\""), false, "")).crates(),
            Some(crates(&["crate-a", "crate-b", "crate-c"]))
        );
        // A member new to the tree is reached, and what is built from it:
        // `crate-b` builds it in, `crate-c`'s tests build `crate-b` in;
        // `crate-d` builds `crate-c`'s library, never its tests.
        let tree = lock_graph("/tree", ("1.0.1", ""), false, "");
        let without = |absent: &str| lock_graph("/base", ("1.0.1", ""), false, absent);
        let reached = |base: &crate::deps::metadata::Whole, tree: &crate::deps::metadata::Whole| {
            super::resolved(base, tree, super::LOCK)
                .into_keys()
                .collect::<Vec<_>>()
        };
        assert_eq!(reached(&without("crate-e"), &tree), ["crate-e"]);
        assert_eq!(
            reached(&without("crate-a"), &tree),
            ["crate-a", "crate-b", "crate-c"]
        );
        // A member gone from the tree is no crate to test, and nothing is
        // built from it any more.
        assert_eq!(
            reached(&tree, &lock_graph("/tree", ("1.0.1", ""), false, "crate-e")),
            Vec::<String>::new()
        );
    }

    /// The parts named, each by its keys' names split at the dots.
    fn parts(parts: &[&str]) -> Vec<Vec<String>> {
        parts
            .iter()
            .map(|part| part.split('.').map(str::to_owned).collect())
            .collect()
    }

    /// Verifies: REQ-CI-6195. Technique: decision table over the part of
    /// the workspace's manifest that changed -- what the resolved graph
    /// shows (members, inherited dependencies, packages' fields, patches),
    /// a package's profile settings by name and by every form of a package
    /// ID specification, every package's (`*`), a profile's own setting,
    /// the lints, the resolver, the whole `workspace` table. Oracle: Cargo's manifest format (The
    /// Cargo Book, "The Manifest Format", "Profiles", "Overrides"): what
    /// `cargo metadata` shows is judged by the graphs; an override's
    /// package by its users; every other part, which changes every build
    /// unseen by the graph, every crate, named by its keys.
    #[test]
    fn a_manifest_change_is_judged_by_the_part_it_changes() {
        assert_eq!(
            sorted(&parts(&[
                "workspace.members",
                "workspace.dependencies.serde.features",
                "workspace.package.edition",
                "patch.crates-io.x.path",
            ])),
            Ok((true, BTreeMap::new()))
        );
        let mut profiles = parts(&[
            "profile.dev.package.syn.opt-level",
            "profile.dev.package.syn.debug",
        ]);
        profiles.insert(
            1,
            ["profile", "release", "package", "ext@1.0.1", "debug"]
                .map(str::to_owned)
                .to_vec(),
        );
        assert_eq!(
            sorted(&profiles),
            Ok((
                false,
                BTreeMap::from([
                    (
                        "ext".to_owned(),
                        "profile.release.package.\"ext@1.0.1\".debug".to_owned()
                    ),
                    (
                        "syn".to_owned(),
                        "profile.dev.package.syn.opt-level".to_owned()
                    ),
                ])
            ))
        );
        for (part, said) in [
            ("profile.dev.opt-level", "profile.dev.opt-level"),
            (
                "profile.dev.package.*.opt-level",
                "profile.dev.package.\"*\".opt-level",
            ),
            (
                "profile.dev.build-override.opt-level",
                "profile.dev.build-override.opt-level",
            ),
            (
                "workspace.lints.rust.unsafe_code",
                "workspace.lints.rust.unsafe_code",
            ),
            ("workspace", "workspace"),
            ("workspace.resolver", "workspace.resolver"),
        ] {
            assert_eq!(
                sorted(&parts(&["workspace.members", part])),
                Err(Every {
                    path: "Cargo.toml".to_owned(),
                    why: Why::Unshown(said.to_owned()),
                }),
                "{part}"
            );
        }
        assert_eq!(
            said_part(&[String::new(), "a b".to_owned()]),
            "\"\".\"a b\""
        );
        // Every form of a package ID specification names its package.
        let index = "https://github.com/rust-lang/crates.io-index";
        let specs = [
            ("regex".to_owned(), "regex"),
            ("regex@1.4".to_owned(), "regex"),
            ("regex:1.4.3".to_owned(), "regex"),
            (format!("{index}#regex"), "regex"),
            (format!("{index}#regex@1.4.3"), "regex"),
            (format!("registry+{index}#regex@1.4.3"), "regex"),
            (
                "https://github.com/rust-lang/cargo#0.52.0".to_owned(),
                "cargo",
            ),
            (
                "https://github.com/rust-lang/cargo#cargo-platform@0.1.2".to_owned(),
                "cargo-platform",
            ),
            ("file:///path/to/my/project/foo".to_owned(), "foo"),
            ("file:///path/to/my/project/foo/#1.1.8".to_owned(), "foo"),
        ];
        for (spec, name) in &specs {
            assert_eq!(super::specified(spec), *name, "{spec}");
        }
    }

    /// Verifies: REQ-CI-6195. Technique: equivalence partitioning over the
    /// package a profile override names -- one a member's closure holds,
    /// a member itself, one no member is built from. Oracle: cargo's
    /// profile overrides ("Overrides": the settings of the package named,
    /// wherever it is built) over the build model: every member built from
    /// it, the member it is, and no other.
    #[test]
    fn a_profile_override_reaches_the_members_built_from_its_package() {
        let tree = lock_graph("/tree", ("1.0.1", ""), false, "").metadata;
        let part = |package: &str| format!("profile.dev.package.{package}.opt-level");
        let reached = |package: &str| {
            super::profiled(
                &tree,
                &BTreeMap::from([(package.to_owned(), part(package))]),
            )
        };
        assert_eq!(
            reached("ext").into_keys().collect::<Vec<_>>(),
            ["crate-a", "crate-b", "crate-c"]
        );
        assert_eq!(
            reached("crate-c"),
            BTreeMap::from([
                (
                    "crate-c".to_owned(),
                    Cause {
                        path: "Cargo.toml".to_owned(),
                        reach: Reach::Profiled(part("crate-c")),
                    }
                ),
                (
                    "crate-d".to_owned(),
                    Cause {
                        path: "Cargo.toml".to_owned(),
                        reach: Reach::Profiled(part("crate-c")),
                    }
                ),
            ])
        );
        assert_eq!(reached("nothing"), BTreeMap::new());
    }

    /// Verifies: REQ-CI-6196. Technique: equivalence partitioning over how
    /// a selection reaches its crates -- every crate by each of its four
    /// reasons; a crate held, read, resolved, profiled and built from
    /// another. Oracle: the specification of the log (REQ-CI-6196): the
    /// path that made each crate taken, how, and for the lock the packages
    /// that differ; the event of the run's evidence read back as written.
    #[test]
    fn the_log_and_the_evidence_name_each_crate_s_cause() {
        let every = |path: &str, why: Why| {
            told(
                &Selection::Every(Every {
                    path: path.to_owned(),
                    why,
                }),
                "abc",
            )
        };
        assert_eq!(
            [
                every("rust-toolchain.toml", Why::Maker),
                every("crates/gone/x", Why::Unheld),
                every(
                    "Cargo.toml",
                    Why::Unshown("workspace.lints.rust.x".to_owned())
                ),
                every("Cargo.lock", Why::Unresolved("cargo refused".to_owned())),
            ]
            .concat(),
            [
                "affected tests: rust-toolchain.toml changed since abc, which every crate is \
                 built with: every crate",
                "affected tests: crates/gone/x changed since abc, which lies under crates/ in no \
                 crate: every crate",
                "affected tests: Cargo.toml changed since abc, in workspace.lints.rust.x, which \
                 the resolved graph does not show: every crate",
                "affected tests: Cargo.lock changed since abc, but what the base resolves could \
                 not be read (cargo refused), so it falls back: every crate",
            ]
        );
        let cause = |path: &str, reach: Reach| Cause {
            path: path.to_owned(),
            reach,
        };
        let selection = Selection::Crates(BTreeMap::from([
            ("a".to_owned(), cause("crates/a/x", Reach::Holds)),
            ("b".to_owned(), cause("docs/b.md", Reach::Reads)),
            (
                "c".to_owned(),
                cause(
                    "Cargo.lock",
                    Reach::Resolved(["-ext 1.0.1", "+ext 1.0.2"].map(str::to_owned).into()),
                ),
            ),
            (
                "d".to_owned(),
                cause(
                    "Cargo.lock",
                    Reach::Resolved(["-ext 1.0.1", "+ext 1.0.2"].map(str::to_owned).into()),
                ),
            ),
            (
                "e".to_owned(),
                cause(
                    "Cargo.toml",
                    Reach::Profiled("profile.dev.package.x.debug".to_owned()),
                ),
            ),
            (
                "f".to_owned(),
                cause("crates/a/x", Reach::Through("a".to_owned())),
            ),
        ]));
        assert_eq!(
            told(&selection, "abc"),
            [
                "affected tests since abc: a b c d e f",
                "  Cargo.lock, its resolved closure differs in +ext 1.0.2 -ext 1.0.1: c d",
                "  Cargo.toml, profile.dev.package.x.debug sets how it or what it is built from \
                 builds: e",
                "  crates/a/x, built from a: f",
                "  crates/a/x, in it: a",
                "  docs/b.md, read by its sources: b",
            ]
        );
        let line = Reached::of(&selection, "abc").line().expect("a line");
        assert!(
            line.starts_with("{\"event\":\"reach\",\"base\":\"abc\","),
            "{line}"
        );
        assert!(line.ends_with('\n'), "{line}");
        let read: Reached = atomos_json::from_str(&line).expect("read back");
        assert_eq!(read, Reached::of(&selection, "abc"));
        // A fallback is kept by its word and the path that fell back, so
        // that the runs' evidence counts them.
        let fallback = Selection::Every(Every {
            path: "Cargo.lock".to_owned(),
            why: Why::Unresolved("cargo refused".to_owned()),
        });
        assert_eq!(
            Reached::of(&fallback, "abc").line().expect("a line"),
            "{\"event\":\"reach\",\"base\":\"abc\",\"selection\":{\"every\":{\"path\":\"Cargo.lock\",\
             \"why\":{\"unresolved\":\"cargo refused\"}}}}\n"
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
    /// tests alone, and one to what its library reads the crates built
    /// from it too.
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
            (
                "docs/l.md",
                Some(crates(&["crate-a", "crate-b", "crate-c"])),
            ),
            ("fuzz/corpus/a/seed-1", Some(crates(&["crate-a"]))),
            ("docs/t.md", Some(crates(&["crate-a"]))),
            ("docs/one.md", Some(crates(&["crate-a"]))),
        ] {
            assert_eq!(
                reached(&[path.to_owned()], &shape(), &found, &BTreeMap::new()).crates(),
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
                b"const H: &str = \"../../docs/planning/roadmap/M0.md\";\n",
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
                ("docs/planning/roadmap/M0.md", false),
                ("docs/x.md", false),
            ]
            .into_iter()
            .map(|(path, shared)| (path.to_owned(), shared))
            .collect::<BTreeSet<_>>()
        );
        for (path, want) in [
            ("docs/modules/a.md", Some(crates(&["crate-a"]))),
            ("docs/planning/roadmap/M0.md", Some(crates(&["crate-a"]))),
            (
                "docs/p.md",
                Some(crates(&["crate-a", "crate-b", "crate-c"])),
            ),
        ] {
            assert_eq!(
                reached(&[path.to_owned()], &shape(), &found, &BTreeMap::new()).crates(),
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

    /// Verifies: REQ-CI-6245. Technique: equivalence partitioning of the
    /// reading's answer -- every crate read, two places that name the root,
    /// a file that does not lex. Oracle: specification: passed, the crates
    /// counted; each place failed first on its line, then how it is
    /// mended; the other failure by what it said.
    #[test]
    fn the_lint_stage_s_selection_passes_a_reading_and_fails_each_rooted_place() {
        let (lines, outcome) = super::judged(&Ok((shape(), read())));
        assert_eq!(
            lines,
            [
                "  ok    the tests a change runs can be chosen on this tree: none of its 4 crates \
                 names the repository's root (M0.27)"
            ]
        );
        assert_eq!(outcome, Outcome::Passed);
        let places = ["crates/a/tests/c.rs:2", "crates/b/src/lib.rs:1"];
        let (lines, outcome) = super::judged(&Err(super::Error::Rooted(
            places.iter().map(|place| (*place).to_owned()).collect(),
        )));
        assert_eq!(lines.len(), 3, "{lines:?}");
        for (line, place) in lines.iter().zip(places) {
            assert_eq!(
                *line,
                format!("  FAIL  {place} names the repository's root, or climbs to it")
            );
        }
        assert!(
            lines[2].starts_with("        the affected stage chooses no test")
                && lines[2].ends_with("in the crate that owns it (M0.27)"),
            "{}",
            lines[2]
        );
        assert_eq!(
            outcome,
            Outcome::Failed(
                "the tests a change runs cannot be chosen on this tree: 2 refused".to_owned()
            )
        );
        let (lines, outcome) = super::judged(&Err(super::Error::Unread {
            path: "crates/a/src/lib.rs".to_owned(),
            why: "unclosed".to_owned(),
        }));
        let why = "the tests a change runs could not be chosen: crates/a/src/lib.rs is no Rust \
                   the compiler lexes: unclosed";
        assert_eq!(lines, [format!("  FAIL  {why}")]);
        assert_eq!(outcome, Outcome::Failed(why.to_owned()));
    }

    /// Verifies: REQ-CI-6245. Technique: scenario with fault injection on
    /// a repository of its own, cargo's answer stood in -- a test that
    /// climbs to the root staged and its fix in the working directory
    /// alone; then the fix staged beside a file that climbs and is not
    /// tracked; a directory that is no repository. Oracle: specification:
    /// the job reads the index, the tree the next commit would be: the
    /// staged climb fails at its file and line, the staged fix passes
    /// whatever lies untracked, and no index fails by what Git said.
    #[test]
    fn the_lint_stage_s_selection_reads_the_index_and_fails_a_staged_climb_at_its_line() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(root.join("crates/a/tests")).expect("made");
        std::fs::write(
            root.join("crates/a/Cargo.toml"),
            "[package]\nname = \"crate-a\"\n",
        )
        .expect("written");
        let cargo = directory.path().join("cargo");
        atomos_testkit::executable::write(
            &cargo,
            format!(
                "#!/bin/sh\ncat <<'EOF'\n\
                 {{\"packages\":[{{\"id\":\"a\",\"name\":\"crate-a\",\"version\":\"0.1.0\",\
                 \"source\":null,\"manifest_path\":\"{root}/crates/a/Cargo.toml\",\
                 \"dependencies\":[]}}],\"workspace_members\":[\"a\"],\
                 \"workspace_root\":\"{root}\",\"target_directory\":\"{root}/target\"}}\nEOF\n",
                root = root.display()
            ),
            0o755,
        );
        let cargo = crate::process::Program::new(&cargo);
        let climbing = "fn f() {\n    let _ = \"../..\";\n}\n";
        std::fs::write(root.join("crates/a/tests/t.rs"), climbing).expect("written");
        git(&root, &["init", "--quiet"]);
        git(&root, &["add", "crates"]);
        std::fs::write(
            root.join("crates/a/tests/t.rs"),
            "fn f() {\n    let _ = \"data\";\n}\n",
        )
        .expect("written");
        let (lines, outcome) = super::linted(&root, &cargo);
        assert_eq!(
            lines.first().map(String::as_str),
            Some("  FAIL  crates/a/tests/t.rs:2 names the repository's root, or climbs to it"),
            "{lines:?}"
        );
        assert_eq!(
            outcome,
            Outcome::Failed(
                "the tests a change runs cannot be chosen on this tree: 1 refused".to_owned()
            )
        );
        git(&root, &["add", "crates"]);
        std::fs::write(root.join("crates/a/tests/s.rs"), climbing).expect("written");
        let (lines, outcome) = super::linted(&root, &cargo);
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        let nowhere = tempfile::tempdir().expect("a directory of the test's own");
        let (lines, outcome) = super::linted(nowhere.path(), &cargo);
        assert!(
            matches!(&outcome, Outcome::Failed(why)
                if why.starts_with("the tests a change runs could not be chosen: Git")),
            "{outcome:?} {lines:?}"
        );
    }

    /// Verifies: REQ-CI-484. Technique: equivalence partitioning of the
    /// task's arguments -- a repository named, an operand -- and of its
    /// answer: a base had and cargo not started, no repository, a change of
    /// every crate. Oracle: the task's usage -- a repository by
    /// `--repository`, no operand -- its failure, said, with 1, and its
    /// answer, `*` for every crate.
    #[test]
    fn the_task_reads_one_repository_at_most_and_fails_where_cargo_cannot_say_its_crates() {
        let dispatched = |words: &[&str], output: &atomos_output::Output| {
            let mut line = vec![std::ffi::OsString::from("cargo xtask"), "__affected".into()];
            line.extend(words.iter().map(std::ffi::OsString::from));
            crate::task::dispatch(line, output)
        };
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
            code(dispatched(&["r"], &output)),
            code(std::process::ExitCode::from(crate::task::USAGE))
        );
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().display().to_string();
        assert_eq!(
            code(dispatched(&["--repository", &outside], &output)),
            code(std::process::ExitCode::FAILURE)
        );
        assert!(
            kept.status()
                .contains("the change has no base to compare with"),
            "{}",
            kept.status()
        );
        // A crate of the repository's own, nothing committed: all of it the
        // change, compared with the empty tree, whose manifest cannot be
        // read -- every crate.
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

    /// The lock of the workspace at `root` written anew by cargo, offline.
    fn relocked(root: &std::path::Path) {
        let said = crate::process::Program::new(
            std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()),
        )
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output(atomos_testkit::timeout::Timeout::Build.duration())
        .expect("cargo ran");
        assert!(said.exit.success(), "{said:?}");
    }

    /// The selection of the change in the repository at `root` since its
    /// last commit, the base's tree laid out beneath `target`.
    fn since_head(root: &std::path::Path, target: &std::path::Path) -> Selection {
        let base = crate::base::resolved(root, Some("HEAD")).expect("a base");
        super::of(
            root,
            base.compared(),
            &crate::process::Program::cargo(),
            target,
        )
        .expect("selected")
        .0
    }

    /// The manifest of the workspace [`laid_repository`] lays out.
    const CLOSURE_MANIFEST: &str = "[workspace]\nmembers = [\"crates/a\", \"crates/b\", \
                                    \"crates/c\", \"crates/d\"]\nexclude = [\"vendor/ext\"]\n\
                                    resolver = \"3\"\n";

    /// The manifest of the package `atomos-closure-<name>`, `more` after
    /// its own table.
    fn package(name: &str, more: &str) -> String {
        format!(
            "[package]\nname = \"atomos-closure-{name}\"\nversion = \"0.1.0\"\n\
             edition = \"2024\"\n\n{more}"
        )
    }

    /// A repository at `root` of four members -- b builds a in, c tests
    /// with b, d builds c in -- and `atomos-closure-ext`, a package beside
    /// them a uses, at 1.0.1, its lock written and all of it committed.
    fn laid_repository(root: &std::path::Path) {
        for (path, text) in [
            ("Cargo.toml", CLOSURE_MANIFEST.to_owned()),
            (
                "vendor/ext/Cargo.toml",
                package("ext", "").replace("0.1.0", "1.0.1"),
            ),
            (
                "crates/a/Cargo.toml",
                package(
                    "a",
                    "[dependencies]\natomos-closure-ext = { path = \"../../vendor/ext\" }\n",
                ),
            ),
            (
                "crates/b/Cargo.toml",
                package(
                    "b",
                    "[dependencies]\natomos-closure-a = { path = \"../a\" }\n",
                ),
            ),
            (
                "crates/c/Cargo.toml",
                package(
                    "c",
                    "[dev-dependencies]\natomos-closure-b = { path = \"../b\" }\n",
                ),
            ),
            (
                "crates/d/Cargo.toml",
                package(
                    "d",
                    "[dependencies]\natomos-closure-c = { path = \"../c\" }\n",
                ),
            ),
        ] {
            written(root, path, &text);
        }
        for path in ["vendor/ext", "crates/a", "crates/b", "crates/c", "crates/d"] {
            written(root, &format!("{path}/src/lib.rs"), "");
        }
        relocked(root);
        git(root, &["init", "-q", "-b", "develop"]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "first"]);
    }

    /// Verifies: REQ-CI-6195. Technique: scenario over a repository of
    /// four members -- b builds a in, c tests with b, d builds c in -- and
    /// `ext`, a package beside them a uses: its version moved, the lock
    /// written anew; a profile override of `ext`; the lints changed; the
    /// base's place held by another run. Oracle: cargo's own graphs of the
    /// base and the tree (`cargo metadata`), and its build model: the
    /// members whose test build is built from `ext` -- a, b, and c through
    /// its tests -- and never d, whose library never links b; every crate
    /// where the manifest changes what no graph shows, or the base cannot
    /// be read, said why.
    #[test]
    fn a_repository_s_lock_change_selects_the_members_built_from_what_moved() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let target = directory.path().join("target");
        let manifest = CLOSURE_MANIFEST;
        laid_repository(&root);
        // `ext` moved, the lock written anew: what is built from it.
        written(
            &root,
            "vendor/ext/Cargo.toml",
            &package("ext", "").replace("0.1.0", "1.0.2"),
        );
        relocked(&root);
        let cause = Cause {
            path: "Cargo.lock".to_owned(),
            reach: Reach::Resolved(crates(&[
                "+atomos-closure-a 0.1.0",
                "+atomos-closure-ext 1.0.2",
                "-atomos-closure-a 0.1.0",
                "-atomos-closure-ext 1.0.1",
            ])),
        };
        assert_eq!(
            since_head(&root, &target),
            Selection::Crates(
                ["atomos-closure-a", "atomos-closure-b", "atomos-closure-c"]
                    .map(|name| (name.to_owned(), cause.clone()))
                    .into()
            )
        );
        assert!(
            target.join("ci-base/selection/tree/Cargo.lock").is_file(),
            "the base laid out beneath the target directory"
        );
        // Another run holds the place: every crate, said why.
        let held = crate::sweep::lock::tried(
            crate::sweep::lock::opened(&target.join("ci-base/selection/lock"), true)
                .expect("opened"),
            crate::sweep::lock::Kind::Exclusive,
        )
        .expect("locked")
        .expect("held");
        let refused = since_head(&root, &target);
        assert!(
            matches!(
                &refused,
                Selection::Every(Every { path, why: Why::Unresolved(why) })
                    if path == "Cargo.lock" && why.starts_with("another run holds ")
            ),
            "{refused:?}"
        );
        drop(held);
        git(&root, &["add", "."]);
        git(&root, &["commit", "-q", "-m", "moved"]);
        // A profile override of `ext`: its users, by the tree's graph.
        let profiled =
            format!("{manifest}\n[profile.dev.package.atomos-closure-ext]\nopt-level = 1\n");
        written(&root, "Cargo.toml", &profiled);
        assert_eq!(
            since_head(&root, &target).crates(),
            Some(crates(&[
                "atomos-closure-a",
                "atomos-closure-b",
                "atomos-closure-c"
            ]))
        );
        // The lints, which no graph shows: every crate.
        written(
            &root,
            "Cargo.toml",
            &format!("{manifest}\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n"),
        );
        assert_eq!(
            since_head(&root, &target),
            Selection::Every(Every {
                path: "Cargo.toml".to_owned(),
                why: Why::Unshown("workspace.lints.rust.unsafe_code".to_owned()),
            })
        );
    }

    /// Verifies: REQ-CI-6195. Technique: fault injection over the fetch of
    /// the base's lock -- it fails and the registry holds the crates, it
    /// fails and the graph fails too, cargo cannot be started. Oracle: the
    /// coordinator's ruling of 2026-12-29 21:18: the base's lock is fetched
    /// within a time limit before its graph is asked, a fetch that fails
    /// takes nothing away where the registry holds what the lock pins, and
    /// where the graph fails after it the reason names both.
    #[test]
    fn the_base_s_lock_is_fetched_and_a_failed_fetch_is_said_where_the_graph_fails() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let target = directory.path().join("target");
        laid_repository(&root);
        let real = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        // A cargo that cannot reach the network, and one whose graph fails
        // as well.
        let offline = directory.path().join("offline-cargo");
        atomos_testkit::executable::write(
            &offline,
            format!(
                "#!/bin/sh\nfor argument in \"$@\"; do\n  [ \"$argument\" = fetch ] && \
                 {{ echo 'error: the network is not reached' >&2; exit 101; }}\ndone\n\
                 exec '{real}' \"$@\"\n"
            ),
            0o755,
        );
        let broken = directory.path().join("broken-cargo");
        atomos_testkit::executable::write(
            &broken,
            "#!/bin/sh\necho 'error: the network is not reached' >&2\nexit 101\n",
            0o755,
        );
        let based = |cargo: &std::path::Path| {
            super::based(
                &root,
                "HEAD",
                &crate::process::Program::cargo_at(cargo),
                &target,
            )
        };
        let whole = based(&offline).expect("the registry holds what the base pins");
        assert!(
            whole
                .entries
                .keys()
                .any(|id| id.contains("atomos-closure-ext")),
            "{:?}",
            whole.entries.keys()
        );
        let refused = based(&broken).expect_err("no graph");
        assert!(
            matches!(&refused, super::Unbased::Graph { fetched: Some(why), .. }
                if why == "cargo fetch failed: error: the network is not reached"),
            "{refused:?}"
        );
        let why = atomos_error::said(&refused);
        assert!(
            why.starts_with(
                "cargo could not say the base's graph after its lock could not be fetched ("
            ),
            "{why}"
        );
        assert!(
            super::fetched(
                &root,
                &crate::process::Program::new(directory.path().join("absent")),
                super::FETCHED_WITHIN
            )
            .is_some()
        );
    }

    /// Verifies: REQ-CI-6195. Technique: error guessing over the two
    /// manifests the change is judged by -- the tree's no TOML, the tree's
    /// gone, the base's no TOML, a base Git cannot give one of. Oracle: the
    /// specification's split of fault (REQ-CI-6195): what the tree's side
    /// meets fails the selection, what the base's meets takes every crate,
    /// said why.
    #[test]
    fn a_manifest_unread_fails_the_tree_and_takes_every_crate_for_the_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let target = directory.path().join("target");
        laid_repository(&root);
        written(&root, "Cargo.toml", "[workspace\n");
        assert!(matches!(
            super::manifest_parts(&root, "HEAD"),
            Err(super::Error::Manifest(_))
        ));
        std::fs::remove_file(root.join("Cargo.toml")).expect("removed");
        assert!(matches!(
            super::manifest_parts(&root, "HEAD"),
            Err(super::Error::Unopened { .. })
        ));
        written(&root, "Cargo.toml", CLOSURE_MANIFEST);
        assert!(matches!(
            super::manifest_parts(&root, "refs/heads/none"),
            Ok(Err(Why::Unresolved(_)))
        ));
        // A place that cannot be made -- a file where its directory goes.
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, "").expect("written");
        assert!(matches!(
            super::based(&root, "HEAD", &crate::process::Program::cargo(), &blocked),
            Err(super::Unbased::Unlocked { .. })
        ));
        // A profile override beside a part the graph shows: the graphs
        // agree, the override's users are found in the tree's.
        let widened = CLOSURE_MANIFEST.replace(
            "exclude = [\"vendor/ext\"]",
            "exclude = [\"vendor/ext\", \"vendor/none\"]",
        );
        written(
            &root,
            "Cargo.toml",
            &format!("{widened}\n[profile.dev.package.atomos-closure-a]\nopt-level = 1\n"),
        );
        assert_eq!(
            since_head(&root, &target).crates(),
            Some(crates(&[
                "atomos-closure-a",
                "atomos-closure-b",
                "atomos-closure-c"
            ]))
        );
        // A base whose manifest is no TOML, the tree's whole again.
        written(&root, "Cargo.toml", "[workspace\n");
        git(&root, &["commit", "-q", "-a", "-m", "broken"]);
        written(&root, "Cargo.toml", CLOSURE_MANIFEST);
        let unread = since_head(&root, &target);
        assert!(
            matches!(
                &unread,
                Selection::Every(Every { path, why: Why::Unresolved(why) })
                    if path == "Cargo.toml" && why.starts_with("the base's manifest is no TOML: ")
            ),
            "{unread:?}"
        );
    }

    /// Verifies: REQ-CI-6194. Technique: example -- a workspace of two
    /// crates as cargo says it, the first using the second in its tests
    /// and its build script and a crate of the registry, the second the
    /// first in its tests alone. Oracle: `cargo metadata`'s form: each
    /// crate's directory from the workspace's root, and the crates of the
    /// workspace it uses alone, built in where any declaration is, of
    /// development where every one is.
    #[test]
    fn the_members_are_read_from_what_cargo_says() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cargo = directory.path().join("cargo");
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\ncat <<'EOF'\n\
             {\"packages\":[{\"id\":\"a\",\"name\":\"crate-a\",\"version\":\"0.1.0\",\
             \"source\":null,\"manifest_path\":\"/w/crates/a/Cargo.toml\",\"dependencies\":[\
             {\"name\":\"crate-b\",\"kind\":\"dev\"},{\"name\":\"crate-b\",\"kind\":\"build\"},\
             {\"name\":\"serde\"}]},\
             {\"id\":\"b\",\"name\":\"crate-b\",\"version\":\"0.1.0\",\"source\":null,\
             \"manifest_path\":\"/w/crates/b/Cargo.toml\",\"dependencies\":[\
             {\"name\":\"crate-a\",\"kind\":\"dev\"}]}],\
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
                        uses: BTreeMap::from([("crate-b".to_owned(), BUILT_IN)]),
                    }
                ),
                (
                    "crate-b".to_owned(),
                    Member {
                        directory: "crates/b".to_owned(),
                        uses: BTreeMap::from([("crate-a".to_owned(), DEVELOPMENT)]),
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
        let every = Selection::Every(Every {
            path: "rust-toolchain.toml".to_owned(),
            why: Why::Maker,
        });
        assert_eq!(said(&every), "*\n");
        assert_eq!(every.crates(), None);
        let held = |path: &str| Cause {
            path: path.to_owned(),
            reach: Reach::Holds,
        };
        let some = Selection::Crates(BTreeMap::from([
            ("b".to_owned(), held("crates/b/x")),
            ("a".to_owned(), held("crates/a/x")),
        ]));
        assert_eq!(said(&some), "a\nb\n");
        assert_eq!(said(&Selection::Crates(BTreeMap::new())), "");
        assert_eq!(crate_of("crates/a/x", &shape()), Some("crate-a"));
        assert_eq!(crate_of("crates/ab/x", &shape()), None);
    }

    /// A workspace of `count` crates, each using the crates of `uses` by
    /// their numbers -- below its own or not, as development dependencies
    /// may lead back -- each built in or of development.
    fn generated(uses: &[Vec<(usize, bool)>]) -> Members {
        uses.iter()
            .enumerate()
            .map(|(number, used)| {
                let mut kinds: BTreeMap<String, Relation> = BTreeMap::new();
                for (each, built_in) in used {
                    let kind = if *built_in && *each < number {
                        BUILT_IN
                    } else {
                        DEVELOPMENT
                    };
                    if *each != number {
                        kinds
                            .entry(format!("crate-{each}"))
                            .and_modify(|held| *held = crate::deps::closure::joined(*held, kind))
                            .or_insert(kind);
                    }
                }
                (
                    format!("crate-{number}"),
                    Member {
                        directory: format!("crates/c{number}"),
                        uses: kinds,
                    },
                )
            })
            .collect()
    }

    /// The crates whose test build `start` reaches as cargo builds it, it
    /// among them: every crate that builds it in, followed up, and then
    /// every crate whose development dependency is one of those -- by a
    /// search of the test's own, from the other end than the closure's.
    fn dependants(members: &Members, start: &str) -> BTreeSet<String> {
        let mut built: BTreeSet<String> = BTreeSet::from([start.to_owned()]);
        loop {
            let more: Vec<String> = members
                .iter()
                .filter(|(name, member)| {
                    !built.contains(*name)
                        && member
                            .uses
                            .iter()
                            .any(|(used, kind)| *kind == BUILT_IN && built.contains(used))
                })
                .map(|(name, _)| name.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            built.extend(more);
        }
        let tested: Vec<String> = members
            .iter()
            .filter(|(_, member)| member.uses.keys().any(|used| built.contains(used)))
            .map(|(name, _)| name.clone())
            .collect();
        built.extend(tested);
        built
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6194. Technique: property over generated
        /// workspaces of up to twelve crates and their uses of both kinds,
        /// development ones leading anywhere, and a change to one crate's
        /// file. Oracle: cargo's build model searched by the test from the
        /// changed crate up: the crate, every crate that builds it in,
        /// followed up, and the crates whose tests depend on one of those --
        /// exactly those, never a dependant of a crate reached by its tests
        /// alone.
        #[test]
        fn a_change_to_a_crate_selects_exactly_what_cargo_builds_from_it(
            uses in proptest::collection::vec(
                proptest::collection::vec((0usize..12, any::<bool>()), 0..4),
                1..12,
            ),
            pick in 0usize..12,
        ) {
            let members = generated(&uses);
            let chosen = pick % uses.len();
            let changed = vec![format!("crates/c{chosen}/src/lib.rs")];
            let none: Reads = BTreeMap::new();
            prop_assert_eq!(
                reached(&changed, &members, &none, &BTreeMap::new()).crates(),
                Some(dependants(&members, &format!("crate-{chosen}")))
            );
        }
    }
}
