// SPDX-License-Identifier: Apache-2.0

//! The packages a change touched since its base (the rulescost2 block;
//! the coordinator's ruling of 2026-12-29, measurement 0220): a tool that
//! judges each package of the workspace from that package's own files --
//! rustfmt, and cargo-machete where a run asks for its job by name (`cargo
//! xtask __job deps/machete`; the commit tier plans it no more) -- judges
//! in the commit tier only the packages the change touched, and the others
//! stand on the base's verdict.
//!
//! The change is the tree against its base ([`based`]): the run's own base
//! ([`crate::base::resolved`], the one every other comparing job of the run
//! takes) where the gate names it, in [`crate::base::GREEN`], as a commit
//! whose own stage 1 is recorded green -- it judged every package with the
//! same tools, so its verdict stands for them (the coordinator's ruling
//! D-R30-1 (d) of 2026-12-30); else the newest of the tree's ancestors that
//! is a commit of `develop` (`git merge-base HEAD develop`), which is green
//! for the tools: nothing lands on it but through stage 1. A package is
//! touched where a file under its directory differs from the base --
//! added, changed, removed, or renamed, which is a removal and an addition
//! -- or where a `#[path]` of its Rust reaches a file out of its directory
//! that differs: rustfmt follows the attribute, and formats no file
//! `include!` names. Only a tree with a staged or changed file is judged so
//! -- a block's; a clean tree, HEAD as it stands, is a commit judged -- a
//! train's, a landing's tip, a contributor's -- and judged whole, by
//! itself, with no variable to remember. Every package is judged too where
//! the change touches a file the job reads for every package ([`Reads`]),
//! and where there is no such base. The workspace's manifest is read by
//! the keys a job reads of it ([`Key`]), compared as the one reader of a
//! manifest parses them at the base and in the tree: a package that enters
//! the set is judged, and every other table of it moves nothing. The job's
//! log says first which of the two it was, against which base and why that
//! one, and what the manifest moved. Stages 2 and 3, and the feature and
//! release tiers, judge every package.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_cargo_workspace::manifest::Manifest;

use crate::base;
use crate::repository;

/// The workspace's manifest, from the root.
pub const MANIFEST: &str = "Cargo.toml";

/// A package of the workspace: its name, and its directory from the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Its name, as `cargo -p` takes it.
    pub name: String,
    /// Its directory from the workspace's root, with no `/` at its end.
    pub directory: String,
}

atomos_error::error! {
    /// Why the workspace's packages could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// A manifest could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The manifest.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A manifest is no manifest Cargo reads.
        #[error("{} is no manifest the driver reads", path.display())]
        Unmanifested {
            /// The manifest.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_cargo_workspace::Error,
        },
        /// The workspace's members could not be found.
        #[error("the workspace's members could not be found")]
        Members(#[from] atomos_cargo_workspace::members::Error),
    }
}

/// Every member of the workspace whose root `root` is, by the manifests in
/// it, in Cargo's order; a member with no `[package]` name is none.
///
/// # Errors
///
/// A manifest could not be read or is none; the members could not be
/// found.
pub fn members(root: &Path) -> Result<Vec<Package>, Error> {
    let manifest = |path: PathBuf| {
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Unread {
            path: path.clone(),
            source,
        })?;
        atomos_cargo_workspace::manifest::read(&text)
            .map_err(|source| Error::Unmanifested { path, source })
    };
    let workspace = manifest(root.join(MANIFEST))?;
    let mut packages = Vec::new();
    for directory in atomos_cargo_workspace::members::found(root, &workspace)? {
        let read = manifest(root.join(&directory).join(MANIFEST))?;
        if let Some(name) = read.name {
            packages.push(Package {
                name,
                directory: directory.to_string_lossy().trim_end_matches('/').to_owned(),
            });
        }
    }
    Ok(packages)
}

/// The package of `packages` whose directory holds the file at `path`, from
/// the root -- the innermost where one package's lies in another's -- as
/// the workspace's manifests lay them, flat or in a place after the move
/// (roadmap M3.82); none for a path of no package's.
#[must_use]
pub fn home<'p>(packages: &'p [Package], path: &str) -> Option<&'p Package> {
    packages
        .iter()
        .filter(|package| {
            path.strip_prefix(package.directory.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|package| package.directory.len())
}

/// What a job reads for every package beside each package's own files,
/// which, changed, makes it judge every package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reads {
    /// Files by their path from the root.
    pub files: &'static [&'static str],
    /// Files by their name, at any depth out of every package: a
    /// configuration a tool looks for in every directory above a file.
    pub named: &'static [&'static str],
    /// Directories, each ending in `/`, every file beneath which the job
    /// reads for every package: a crate of its own code, whose modules it
    /// may gain.
    pub directories: &'static [&'static str],
    /// Whether a package's Rust may read files out of its directory by
    /// `#[path]`: rustfmt follows the attribute, cargo-machete reads no
    /// file by it.
    pub follows_paths: bool,
    /// The keys of the workspace's manifest the job reads, where the
    /// manifest is not among `files`: each moved judges what [`Key`] says,
    /// and every other table of it -- `[workspace.dependencies]`,
    /// `[profile.*]`, `[workspace.lints]`, `[workspace.metadata]` -- moves
    /// nothing the job judges; a manifest the one reader refuses, a
    /// `[patch.*]` among it, judges every package.
    pub keys: &'static [Key],
}

/// A key of the workspace's manifest a job reads, compared between the
/// base and the tree as the one reader of a manifest parses it
/// (`atomos_cargo_workspace::manifest`), never as bytes or lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// `[workspace.package]`'s `edition`, which every member that writes
    /// `edition.workspace = true` is read in: moved, every package is
    /// judged.
    Edition,
    /// The package set, `[workspace]`'s `members` and `exclude`: a package
    /// that enters it is judged, whether or not a file of its own changed;
    /// one that leaves it needs nothing.
    Members,
}

impl Key {
    /// The key as the manifest writes it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Edition => "[workspace.package].edition",
            Self::Members => "[workspace].members and exclude",
        }
    }
}

/// What a run names of its base: the base the gate hands every comparing
/// job ([`base::VARIABLE`]), and the commit the gate says is recorded green
/// ([`base::GREEN`]); none of either is none given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Given<'a> {
    /// The run's base, as named.
    pub named: Option<&'a str>,
    /// The commit whose own stage 1 the gate found recorded green.
    pub green: Option<&'a str>,
    /// The commit of develop the gate found clear of an open red of
    /// `deps/shipped` ([`base::SHIPPED_CLEAR`]).
    pub clear: Option<&'a str>,
}

impl<'a> Given<'a> {
    /// What the run `within` names of its base for a job that judges only
    /// what the change touched: the commit tier's; none in the other tiers,
    /// which judge the whole tree.
    #[must_use]
    pub fn of_run(within: &'a crate::task::Within) -> Option<Self> {
        (within.tier == crate::model::Tier::Commit).then_some(Self {
            named: within.base.as_deref(),
            green: within.handed.green.as_deref(),
            clear: within.handed.clear.as_deref(),
        })
    }
}

/// The base a change is judged against, and why that one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Against {
    /// The commit, in full.
    pub commit: String,
    /// Why it is the base: the run's, recorded green, or develop's, and
    /// why not the run's.
    pub why: String,
    /// Whether it is the run's base the gate named recorded green, every
    /// job of its own stage 1 passed.
    pub green: bool,
}

impl Against {
    /// The base said: its commit, short, and why it is the base.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{}, {}",
            self.commit.get(..12).unwrap_or(&self.commit),
            self.why
        )
    }
}

/// What a job's tree is judged as: every package, and why, or the
/// packages it touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// Every package, for the reason said.
    Whole(String),
    /// The packages the change touched since `base`, in the order the
    /// packages were given; `standing` the others, on the base's verdict.
    Packages {
        /// The base, and why it is.
        base: Against,
        /// The packages judged.
        judged: Vec<Package>,
        /// How many stand on the base's verdict.
        standing: usize,
        /// What the change moved of the workspace's manifest's keys the job
        /// reads, said; none where it left the manifest as it was.
        manifest: Option<String>,
    },
}

impl Judged {
    /// What a job's log says of it.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Whole(why) => format!("        every package judged: {why}"),
            Self::Packages {
                base,
                judged,
                standing,
                manifest,
            } => format!(
                "        {} package(s) judged: the tree has staged or changed files, judged \
                 against {}; {standing} stand on its verdict{}",
                judged.len(),
                base.said(),
                manifest
                    .as_ref()
                    .map_or_else(String::new, |said| format!("; {said}"))
            ),
        }
    }
}

/// How a job reads the change: the index, as its files are written out
/// for it ([`crate::deps`]), or the working tree, files Git does not track
/// but does not ignore among them (rustfmt's `cargo fmt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// The index.
    Index,
    /// The working tree.
    WorkingTree,
}

atomos_error::error! {
    /// Why what a change touched could not be read, or judges every package.
    #[derive(Debug)]
    pub enum Unjudged {
        /// No commit of develop is an ancestor of HEAD.
        #[error(
            "the tree has no ancestor on develop -- no branch develop, no commit, or no history shared with it"
        )]
        Baseless,
        /// The tree is a commit as it stands, judged whole.
        #[error("the tree is clean, HEAD's commit as it stands (its newest ancestor on develop: {0})")]
        Clean(String),
        /// Git could not say what was asked.
        #[error("{what} could not be read")]
        Unread {
            /// What was asked.
            what: &'static str,
            /// Why.
            #[source]
            source: repository::Error,
        },
        /// The workspace's manifest of one side could not be read from Git.
        #[error("the workspace's manifest {which} could not be read by its keys")]
        ManifestUnread {
            /// Which side: `at <commit>`, or `of the tree`.
            which: String,
            /// Why.
            #[source]
            source: repository::Error,
        },
        /// The workspace's manifest of the working tree could not be read.
        #[error("the workspace's manifest of the tree could not be read by its keys")]
        ManifestUnopened(#[source] std::io::Error),
        /// The one reader of a manifest refuses one side's.
        #[error("the workspace's manifest {which} could not be read by its keys")]
        ManifestRefused {
            /// Which side: `at <commit>`, or `of the tree`.
            which: String,
            /// Why.
            #[source]
            source: atomos_cargo_workspace::Error,
        },
        /// The manifest is a package's too, whose every key its files are
        /// read by.
        #[error(
            "the change touches {MANIFEST}, the workspace's manifest and a package's, which the job \
             reads whole"
        )]
        PackageManifest,
        /// The edition the workspace gives its members moved.
        #[error(
            "the change moves [workspace.package].edition of {MANIFEST} ({before} to {after}), which \
             every package that inherits it is read in"
        )]
        EditionMoved {
            /// The base's, or `none`.
            before: String,
            /// The tree's, or `none`.
            after: String,
        },
        /// The members before the change could not be found.
        #[error("the workspace's members before the change could not be found")]
        MembersUnfound(#[source] atomos_cargo_workspace::members::Error),
    }
}

/// What the commit tier judges of `packages` of the repository at `root`,
/// for a job that `reads` so, reading the change as `reading` says, against
/// the base `given` leads to ([`based`]): every package, and why, where
/// what the change touched could not be read.
#[must_use]
pub fn judged(
    root: &Path,
    packages: &[Package],
    reads: &Reads,
    reading: Reading,
    given: Given<'_>,
) -> Judged {
    judging(root, packages, reads, reading, given)
        .unwrap_or_else(|why| Judged::Whole(atomos_error::said(&why)))
}

/// The base the change of the tree at `root`, read as `reading` says, is
/// judged against, where a job judges only what it touched: the run's own
/// base ([`base::resolved`] of `given`'s name) where `given` names that
/// very commit as recorded green, else the newest of HEAD's ancestors on
/// develop, saying why not the run's.
///
/// # Errors
///
/// Why the tree is judged whole, said: it is clean, a commit as it stands;
/// it has no ancestor on develop; Git could not say what was asked.
pub fn based(root: &Path, reading: Reading, given: Given<'_>) -> Result<Against, Unjudged> {
    basing(root, reading, given)
}

/// What [`based`] answers, or why it cannot.
fn basing(root: &Path, reading: Reading, given: Given<'_>) -> Result<Against, Unjudged> {
    let asked = |what: &'static str, arguments: &[&str]| {
        repository::asked(root, arguments, None).map_err(|source| Unjudged::Unread { what, source })
    };
    let develop = asked("develop", &["merge-base", "HEAD", "refs/heads/develop"])
        .map_err(|_| Unjudged::Baseless)?;
    let develop = String::from_utf8_lossy(&develop).trim().to_owned();
    // A clean tree -- HEAD as it stands, no tracked file staged or changed
    // -- is a commit judged: a train's, a landing's tip, a contributor's.
    if asked(
        "what the tree changes against HEAD",
        &diffed(reading == Reading::Index, "HEAD"),
    )?
    .is_empty()
    {
        return Err(Unjudged::Clean(
            develop.get(..12).unwrap_or(&develop).to_owned(),
        ));
    }
    let on_develop = |why: String| Against {
        commit: develop.clone(),
        why: format!("its newest ancestor on develop: {why}"),
        green: false,
    };
    let Some(green) = given.green.filter(|green| !green.is_empty()) else {
        return Ok(on_develop(format!(
            "no base named recorded green ({})",
            base::GREEN
        )));
    };
    let commit = format!("{green}^{{commit}}");
    let Ok(named) = asked(
        "the commit named recorded green",
        &["rev-parse", "--verify", "--quiet", &commit],
    ) else {
        return Ok(on_develop(format!(
            "{} names {green}, no commit",
            base::GREEN
        )));
    };
    let named = String::from_utf8_lossy(&named).trim().to_owned();
    let short = named.get(..12).unwrap_or(&named).to_owned();
    Ok(match base::resolved(root, given.named) {
        Ok(resolved) if resolved.commit() == Some(named.as_str()) => Against {
            why: format!(
                "the run's base ({}), its own stage 1 recorded green ({})",
                base::VARIABLE,
                base::GREEN
            ),
            commit: named,
            green: true,
        },
        Ok(resolved) => on_develop(format!(
            "{} names {short}, which is not the run's base ({})",
            base::GREEN,
            resolved.compared().get(..12).unwrap_or(resolved.compared())
        )),
        Err(baseless) => on_develop(format!(
            "{} names {short}, and the run's base is none: {}",
            base::GREEN,
            atomos_error::said(&baseless)
        )),
    })
}

/// What [`judged`] judges, or why it could not.
fn judging(
    root: &Path,
    packages: &[Package],
    reads: &Reads,
    reading: Reading,
    given: Given<'_>,
) -> Result<Judged, Unjudged> {
    let asked = |what: &'static str, arguments: &[&str]| {
        repository::asked(root, arguments, None).map_err(|source| Unjudged::Unread { what, source })
    };
    let base = basing(root, reading, given)?;
    let cached = reading == Reading::Index;
    let mut changed: BTreeSet<String> = repository::names(&asked(
        "the change since its base",
        &diffed(cached, &base.commit),
    )?)
    .into_iter()
    .collect();
    if reading == Reading::WorkingTree {
        let untracked = asked(
            "the files Git does not track",
            &["ls-files", "-z", "--others", "--exclude-standard"],
        )?;
        changed.extend(repository::names(&untracked));
    }
    let manifest = if changed.contains(MANIFEST) && !reads.files.contains(&MANIFEST) {
        Some(manifested(
            root,
            reads.keys,
            &base.commit,
            reading,
            packages,
        )?)
    } else {
        None
    };
    let pattern = "path[[:space:]]*=[[:space:]]*\"[^\"]*\"";
    let grep = [
        "grep",
        "--no-color",
        "-z",
        "-o",
        "-E",
        pattern,
        "--",
        "*.rs",
    ];
    let reaching = if reads.follows_paths {
        matched(repository::asked(root, &grep, None))?
    } else {
        Vec::new()
    };
    Ok(of_change(
        packages,
        reads,
        &base,
        &changed,
        &reaching,
        manifest.as_ref(),
    ))
}

/// What a change moved of the workspace's manifest's keys a job reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Manifested {
    /// The keys moved.
    moved: Vec<Key>,
    /// The directories of the packages that entered the set.
    entering: BTreeSet<String>,
}

/// What the change of the repository at `root` moved of the workspace's
/// manifest's `keys` since `base`, the tree read as `reading` says,
/// `packages` the tree's members: or why every package is judged -- a
/// manifest either side cannot be read, the edition moved, or the set's
/// members before cannot be found.
fn manifested(
    root: &Path,
    keys: &[Key],
    base: &str,
    reading: Reading,
    packages: &[Package],
) -> Result<Manifested, Unjudged> {
    let at = format!("at {}", base.get(..12).unwrap_or(base));
    let blob = |object: String, which: &str| {
        repository::asked(root, &["cat-file", "blob", &object], None)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|source| Unjudged::ManifestUnread {
                which: which.to_owned(),
                source,
            })
    };
    let tree = "of the tree";
    let before = blob(format!("{base}:{MANIFEST}"), &at)?;
    let after = match reading {
        Reading::Index => blob(format!(":{MANIFEST}"), tree)?,
        Reading::WorkingTree => {
            std::fs::read_to_string(root.join(MANIFEST)).map_err(Unjudged::ManifestUnopened)?
        }
    };
    let read = |text: &str, which: &str| {
        atomos_cargo_workspace::manifest::read(text).map_err(|source| Unjudged::ManifestRefused {
            which: which.to_owned(),
            source,
        })
    };
    let before = read(&before, &at)?;
    let after = read(&after, tree)?;
    let moved = moved(keys, &before, &after)?;
    let entering = if moved.contains(&Key::Members) {
        let found = atomos_cargo_workspace::members::found(root, &standing(root, &before))
            .map_err(Unjudged::MembersUnfound)?;
        let before: BTreeSet<String> = found
            .iter()
            .map(|directory| directory.to_string_lossy().trim_end_matches('/').to_owned())
            .collect();
        packages
            .iter()
            .filter(|package| !before.contains(&package.directory))
            .map(|package| package.directory.clone())
            .collect()
    } else {
        BTreeSet::new()
    };
    Ok(Manifested { moved, entering })
}

/// The keys of `keys` the manifest `before` and `after` hold apart, in
/// their order; or why every package is judged: the edition moved, or the
/// manifest is a package's too, whose every key its own files are read by.
fn moved(keys: &[Key], before: &Manifest, after: &Manifest) -> Result<Vec<Key>, Unjudged> {
    if before.name.is_some() || after.name.is_some() {
        return Err(Unjudged::PackageManifest);
    }
    let mut moved = Vec::new();
    for key in keys {
        let apart = match key {
            Key::Edition => before.edition != after.edition,
            Key::Members => before.members != after.members || before.excluded != after.excluded,
        };
        if apart && *key == Key::Edition {
            let said = |edition: &Option<String>| edition.as_deref().unwrap_or("none").to_owned();
            return Err(Unjudged::EditionMoved {
                before: said(&before.edition),
                after: said(&after.edition),
            });
        }
        if apart {
            moved.push(*key);
        }
    }
    Ok(moved)
}

/// The manifest `before`, its `members` as they may still be found in the
/// repository at `root`: an entry that names one directory, and no
/// pattern, whose manifest is gone from the tree is a package that left
/// the set, which needs nothing, and Cargo would refuse to find it.
fn standing(root: &Path, before: &Manifest) -> Manifest {
    let mut standing = before.clone();
    standing.members.retain(|member| {
        member.contains(['*', '?', '[']) || root.join(member).join(MANIFEST).is_file()
    });
    standing
}

/// What `git grep` for the `#[path]`s said, `said`, as the files and the
/// values it found ([`reaches`]): none where it found none, ending with 1
/// and saying nothing.
fn matched(said: Result<Vec<u8>, repository::Error>) -> Result<Vec<(String, String)>, Unjudged> {
    match said {
        Ok(said) => Ok(reaches(&said)),
        Err(repository::Error::Refused { said, .. }) if said.is_empty() => Ok(Vec::new()),
        Err(source) => Err(Unjudged::Unread {
            what: "the paths the packages' Rust reaches",
            source,
        }),
    }
}

/// `git diff`'s arguments for the names of what differs from `against`:
/// the index's where `cached`, else the working tree's.
fn diffed(cached: bool, against: &str) -> Vec<&str> {
    let mut arguments = vec!["diff"];
    if cached {
        arguments.push("--cached");
    }
    arguments.extend(["--name-only", "-z", "--no-renames", against, "--"]);
    arguments
}

/// The packages `changed` since `base` touched, of `packages`, for a job
/// that `reads` so; `reaching` each file of Rust with a `#[path]` value
/// that climbs out of its directory, by the file's path and the value;
/// `manifest` what the change moved of the workspace manifest's keys the
/// job reads, where it changed the manifest and the job reads it by its
/// keys. A configuration the job reads by its name, changed inside a
/// package, touches every package under its directory, those nested in it
/// too, as the tool takes the nearest one above each file. A `#[path]`
/// touches its package where a changed file is one it may name from its
/// file's directory or its module's ([`reached`]), or from a module
/// declared inside the file, at any depth: one whose path ends with the
/// value's own part ([`named_by`]). A package that entered the set is
/// touched.
fn of_change(
    packages: &[Package],
    reads: &Reads,
    base: &Against,
    changed: &BTreeSet<String>,
    reaching: &[(String, String)],
    manifest: Option<&Manifested>,
) -> Judged {
    if changed.is_empty() {
        return Judged::Whole(format!(
            "the tree holds no change since its base {}",
            base.said()
        ));
    }
    for path in changed {
        let name = path.rsplit('/').next().unwrap_or(path);
        let shared = reads.files.contains(&path.as_str())
            || reads
                .directories
                .iter()
                .any(|directory| path.starts_with(directory))
            || (reads.named.contains(&name) && home(packages, path).is_none());
        if shared {
            return Judged::Whole(format!(
                "the change touches {path}, which the job reads for every package"
            ));
        }
    }
    let mut touched: BTreeSet<&str> = changed
        .iter()
        .filter_map(|path| home(packages, path).map(|package| package.name.as_str()))
        .collect();
    for path in changed {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        if reads.named.contains(&name) {
            touched.extend(
                packages
                    .iter()
                    .filter(|package| package.directory.starts_with(&format!("{directory}/")))
                    .map(|package| package.name.as_str()),
            );
        }
    }
    for (file, value) in reaching {
        let Some(package) = home(packages, file) else {
            continue;
        };
        let tail = named_by(value);
        if reached(file, value)
            .iter()
            .any(|target| changed.contains(target))
            || changed
                .iter()
                .any(|path| path == tail || path.ends_with(&format!("/{tail}")))
        {
            touched.insert(&package.name);
        }
    }
    let entering: Vec<&Package> = packages
        .iter()
        .filter(|package| {
            manifest.is_some_and(|manifest| manifest.entering.contains(&package.directory))
        })
        .collect();
    touched.extend(entering.iter().map(|package| package.name.as_str()));
    let judged: Vec<Package> = packages
        .iter()
        .filter(|package| touched.contains(package.name.as_str()))
        .cloned()
        .collect();
    Judged::Packages {
        base: base.clone(),
        standing: packages.len() - judged.len(),
        judged,
        manifest: manifest.map(|manifest| manifest_said(reads, manifest, &entering)),
    }
}

/// What the job's log says of what a change moved of the workspace's
/// manifest, `manifest`, for a job that `reads` so: each key it reads that
/// moved and the packages `entering` the set it made judged, or that it
/// moved none of them.
fn manifest_said(reads: &Reads, manifest: &Manifested, entering: &[&Package]) -> String {
    let read: Vec<&str> = reads.keys.iter().map(|key| key.said()).collect();
    if manifest.moved.is_empty() {
        return format!(
            "{MANIFEST} changed, and none of the keys the job reads of it moved ({})",
            if read.is_empty() {
                "none".to_owned()
            } else {
                read.join(", ")
            }
        );
    }
    let moved: Vec<&str> = manifest.moved.iter().map(|key| key.said()).collect();
    let names: Vec<&str> = entering
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    format!(
        "{MANIFEST} moved {}: {} package(s) entering the set judged{}",
        moved.join(", "),
        names.len(),
        if names.is_empty() {
            String::new()
        } else {
            format!(" ({})", names.join(", "))
        }
    )
}

/// The `#[path]` values `git grep -z -o` said, `said`, that climb out of
/// their file's directory -- `..` in them, or a `/` first -- each with its
/// file. Read as text, a string that only looks like such an attribute
/// counts too: its target is judged as one would be.
fn reaches(said: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(said)
        .lines()
        .filter_map(|line| {
            let (file, matched) = line.split_once('\0')?;
            let value = matched.split('"').nth(1)?;
            (value.starts_with('/') || value.contains(".."))
                .then(|| (file.to_owned(), value.to_owned()))
        })
        .collect()
}

/// The files from the root a `#[path]` of `value` in the Rust file `file`
/// may name: relative to the file's directory, or to the directory of its
/// module's own files, as rustc takes it for a module declared inside a
/// file that is no module's root; none that climbs above the root.
fn reached(file: &str, value: &str) -> Vec<String> {
    let directory = file.rsplit_once('/').map_or("", |(directory, _)| directory);
    let stem = file
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_suffix(".rs"))
        .unwrap_or_default();
    let mut from = vec![directory.to_owned()];
    if !matches!(stem, "mod" | "lib" | "main") && !stem.is_empty() {
        from.push(if directory.is_empty() {
            stem.to_owned()
        } else {
            format!("{directory}/{stem}")
        });
    }
    from.iter().filter_map(|from| normal(from, value)).collect()
}

/// The part of a `#[path]` `value` that names a file below where it
/// climbs to: `value` without its leading `.` and `..`. A module declared
/// inside a file takes its `#[path]` from a directory below the file's own,
/// as deep as it nests, which the file's text alone does not say; so a
/// file whose path ends with this part is one the value may name.
fn named_by(value: &str) -> &str {
    let mut rest = value;
    while let Some(after) = rest.strip_prefix("../").or_else(|| rest.strip_prefix("./")) {
        rest = after;
    }
    rest
}

/// `value` taken from the directory `from`, both from the root, its `.`
/// and `..` resolved: none where it starts at `/` -- out of the
/// repository -- or climbs above the root.
fn normal(from: &str, value: &str) -> Option<String> {
    if value.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = from.split('/').filter(|part| !part.is_empty()).collect();
    for part in value.split('/') {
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

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use atomos_cargo_workspace::manifest::Manifest;

    use super::{
        Against, Given, Judged, Key, Package, Reading, Reads, matched, normal, of_change, reached,
        reaches,
    };

    const READS: Reads = Reads {
        files: &["Cargo.toml", "rust-toolchain.toml"],
        named: &["rustfmt.toml"],
        directories: &["tools/own/"],
        follows_paths: true,
        keys: &[],
    };

    /// The keys of the workspace's manifest rustfmt reads.
    const KEYS: &[Key] = &[Key::Edition, Key::Members];

    /// A base of the tests' own, develop's.
    fn base() -> Against {
        Against {
            commit: "base".to_owned(),
            why: "its newest ancestor on develop".to_owned(),
            green: false,
        }
    }

    fn packages() -> Vec<Package> {
        ["a", "b", "c"]
            .iter()
            .map(|name| Package {
                name: format!("atomos-{name}"),
                directory: format!("crates/atomos-{name}"),
            })
            .collect()
    }

    fn judged(changed: &[&str], reaching: &[(&str, &str)]) -> Judged {
        let changed: BTreeSet<String> = changed.iter().map(|path| (*path).to_owned()).collect();
        let reaching: Vec<(String, String)> = reaching
            .iter()
            .map(|(file, value)| ((*file).to_owned(), (*value).to_owned()))
            .collect();
        of_change(&packages(), &READS, &base(), &changed, &reaching, None)
    }

    fn names(judged: &Judged) -> Vec<String> {
        match judged {
            Judged::Whole(why) => vec![format!("whole: {why}")],
            Judged::Packages { judged, .. } => {
                judged.iter().map(|package| package.name.clone()).collect()
            }
        }
    }

    /// Verifies: REQ-CI-499 (the packages a change touched). Technique:
    /// partition, over a workspace of three packages and the paths a
    /// change may touch. Oracle: specification -- a package is judged
    /// where a file of its own or one its `#[path]` reaches changed, every
    /// package where a file the job reads for all changed or nothing did.
    #[test]
    fn the_packages_a_change_touched_are_judged_and_a_shared_file_judges_every_one() {
        // Partition: a package's own file; a file in no package that no
        // package reads; a shared file by its path; a configuration by
        // its name out of every package, and inside one; a file a
        // package's #[path] reaches, out of its directory or in another's;
        // a removed package's file; no change at all.
        assert_eq!(
            names(&judged(&["crates/atomos-a/src/lib.rs"], &[])),
            ["atomos-a"]
        );
        assert_eq!(
            names(&judged(&["docs/x.md", "crates/atomos-b/Cargo.toml"], &[])),
            ["atomos-b"]
        );
        assert_eq!(
            names(&judged(&["crates/gone/src/lib.rs"], &[])),
            Vec::<String>::new()
        );
        for shared in [
            "Cargo.toml",
            "rust-toolchain.toml",
            "crates/rustfmt.toml",
            "tools/own/src/new.rs",
        ] {
            assert_eq!(
                names(&judged(&[shared, "crates/atomos-a/src/lib.rs"], &[])),
                [format!(
                    "whole: the change touches {shared}, which the job reads for every package"
                )]
            );
        }
        assert_eq!(
            names(&judged(&["crates/atomos-c/rustfmt.toml"], &[])),
            ["atomos-c"]
        );
        let reaching = [("crates/atomos-c/src/lib.rs", "../../../shared/x.rs")];
        assert_eq!(names(&judged(&["shared/x.rs"], &reaching)), ["atomos-c"]);
        assert_eq!(
            names(&judged(&["shared/y.rs"], &reaching)),
            Vec::<String>::new()
        );
        let across = [
            ("crates/atomos-c/src/lib.rs", "../../atomos-a/x.rs"),
            ("tools/build.rs", "../crates/atomos-b/x.rs"),
        ];
        assert_eq!(
            names(&judged(&["crates/atomos-a/x.rs"], &across)),
            ["atomos-a", "atomos-c"]
        );
        assert_eq!(
            names(&judged(&[], &[])),
            ["whole: the tree holds no change since its base base, its newest ancestor on develop"]
        );
        assert!(matches!(
            judged(&["crates/atomos-a/src/lib.rs"], &[]),
            Judged::Packages { standing: 2, .. }
        ));
        // A module declared inside lib.rs, `mod m { #[path = ...] mod x; }`,
        // takes its path from crates/atomos-c/src/m: crates/shared/x.rs.
        let inline = [("crates/atomos-c/src/lib.rs", "../../../shared/x.rs")];
        assert_eq!(
            names(&judged(&["crates/shared/x.rs"], &inline)),
            ["atomos-c"]
        );
    }

    /// Verifies: REQ-CI-499 (a package nested in another). Technique:
    /// partition, a configuration changed in the outer package, in the
    /// inner, and out of both. Oracle: specification -- the tool takes
    /// the nearest configuration above each file, so a change to one
    /// touches every package under its directory.
    #[test]
    fn a_configuration_changed_in_a_package_touches_the_packages_nested_in_it() {
        let packages: Vec<Package> = [("outer", "crates/outer"), ("inner", "crates/outer/inner")]
            .iter()
            .map(|(name, directory)| Package {
                name: (*name).to_owned(),
                directory: (*directory).to_owned(),
            })
            .collect();
        let judged = |changed: &str| {
            let changed: BTreeSet<String> = [changed.to_owned()].into();
            names(&of_change(&packages, &READS, &base(), &changed, &[], None))
        };
        assert_eq!(judged("crates/outer/rustfmt.toml"), ["outer", "inner"]);
        assert_eq!(judged("crates/outer/inner/rustfmt.toml"), ["inner"]);
        assert_eq!(judged("crates/outer/src/lib.rs"), ["outer"]);
        assert_eq!(super::named_by("./../.././x/../y.rs"), "x/../y.rs");
    }

    /// Verifies: REQ-CI-499 (the package a file lies in). Technique:
    /// partition over where a package lies: flat, in a domain, in a
    /// component, and a name another begins with. Oracle: the domains'
    /// layout (roadmap M3.82) -- a file is its package's wherever the
    /// manifests lay the package, and no other's.
    #[test]
    fn a_file_is_its_package_s_flat_or_in_its_place() {
        let packages: Vec<Package> = [
            ("atomos-a", "crates/atomos-a"),
            ("atomos-b", "crates/foundation/atomos-b"),
            ("atomos-c", "crates/desktop/apps/clocks/atomos-c"),
        ]
        .iter()
        .map(|(name, directory)| Package {
            name: (*name).to_owned(),
            directory: (*directory).to_owned(),
        })
        .collect();
        let home = |path: &str| super::home(&packages, path).map(|package| package.name.as_str());
        assert_eq!(home("crates/atomos-a/src/lib.rs"), Some("atomos-a"));
        assert_eq!(
            home("crates/foundation/atomos-b/Cargo.toml"),
            Some("atomos-b")
        );
        assert_eq!(
            home("crates/desktop/apps/clocks/atomos-c/tests/window.rs"),
            Some("atomos-c")
        );
        assert_eq!(home("crates/foundation/atomos-bb/src/lib.rs"), None);
        assert_eq!(home("crates/desktop/apps/clocks/po/LINGUAS"), None);
        assert_eq!(home("crates/foundation/atomos-b"), None);
    }

    /// Verifies: REQ-CI-499. Technique: partition of what `git grep`
    /// said. Oracle: specification -- a match read, nothing matched none,
    /// any other refusal the paths unread, which judges every package.
    #[test]
    fn what_the_search_for_paths_said_is_read_or_unread() {
        let refused = |said: &str| {
            Err(crate::repository::Error::Refused {
                asked: "git grep".to_owned(),
                said: said.to_owned(),
            })
        };
        assert_eq!(
            matched(Ok(b"crates/x/src/lib.rs\0path = \"../y.rs\"\n".to_vec())).ok(),
            Some(vec![(
                "crates/x/src/lib.rs".to_owned(),
                "../y.rs".to_owned()
            )])
        );
        assert_eq!(matched(refused("")).ok(), Some(Vec::new()));
        assert!(matches!(
            matched(refused("fatal: bad pattern")),
            Err(super::Unjudged::Unread { .. })
        ));
    }

    /// Verifies: REQ-CI-499. Technique: partition of a workspace's
    /// manifests. Oracle: specification -- each member named by its
    /// package, a member with no name none, a manifest unread or no
    /// manifest an error.
    #[test]
    fn the_members_are_read_from_the_manifests() {
        let root = tempfile::tempdir().expect("a directory");
        let write = |path: &str, text: &str| {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("the directory");
            std::fs::write(path, text).expect("the file");
        };
        assert!(matches!(
            super::members(root.path()),
            Err(super::Error::Unread { .. })
        ));
        write("Cargo.toml", "[workspace\n");
        assert!(matches!(
            super::members(root.path()),
            Err(super::Error::Unmanifested { .. })
        ));
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n",
        );
        write("crates/a/Cargo.toml", "[package]\nname = \"a\"\n");
        write("crates/b/Cargo.toml", "[lib]\npath = \"x.rs\"\n");
        let members = super::members(root.path()).expect("the members");
        assert_eq!(
            members
                .iter()
                .map(|package| (package.name.as_str(), package.directory.as_str()))
                .collect::<Vec<_>>(),
            [("a", "crates/a")]
        );
    }

    /// Git asked in `directory`, which must agree; a commit by a name of
    /// the test's own and no address.
    pub(crate) fn git(directory: &std::path::Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(directory)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(said.status.success(), "{said:?}");
    }

    /// Verifies: REQ-CI-499 (which trees are judged whole). Technique:
    /// state-transition over a repository: no commit, no branch develop, a
    /// clean tree, a staged change, a change in the working tree alone, a
    /// file Git does not track, a `#[path]` that climbs to a changed file.
    /// Oracle: specification -- a tree with a staged or changed file is
    /// judged by the packages it touched since develop, every other whole,
    /// each saying why.
    #[test]
    fn a_clean_tree_is_judged_whole_and_a_changed_one_by_what_it_touched() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        let said = |reading| {
            names(&super::judged(
                root,
                &packages(),
                &READS,
                reading,
                Given::default(),
            ))
        };
        git(root, &["init", "-q", "-b", "main"]);
        assert!(said(Reading::Index)[0].contains("no ancestor on develop"));
        write("crates/atomos-a/src/lib.rs", "pub fn f() {}\n");
        write("shared/x.rs", "pub fn g() {}\n");
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "main"]);
        assert!(said(Reading::Index)[0].contains("no ancestor on develop"));
        git(root, &["branch", "develop"]);
        assert!(said(Reading::Index)[0].contains("the tree is clean"));
        assert!(said(Reading::WorkingTree)[0].contains("the tree is clean"));
        // No #[path] in any file yet: Git's search finds none.
        write("crates/atomos-a/src/lib.rs", "pub fn g() {}\n");
        assert_eq!(said(Reading::WorkingTree), ["atomos-a"]);
        assert!(said(Reading::Index)[0].contains("the tree is clean"));
        git(root, &["add", "."]);
        assert_eq!(said(Reading::Index), ["atomos-a"]);
        // A package whose #[path] climbs to a file of no package, on
        // develop; the file changed alone.
        write(
            "crates/atomos-c/src/lib.rs",
            "#[path = \"../../../shared/x.rs\"]\nmod x;\n",
        );
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "block"]);
        git(root, &["branch", "-f", "develop"]);
        write("shared/x.rs", "pub fn h() {}\n");
        write("crates/atomos-b/src/lib.rs", "pub fn f() {}\n");
        assert_eq!(said(Reading::WorkingTree), ["atomos-b", "atomos-c"]);
        let unfollowed = Reads {
            follows_paths: false,
            ..READS
        };
        assert_eq!(
            names(&super::judged(
                root,
                &packages(),
                &unfollowed,
                Reading::WorkingTree,
                Given::default(),
            )),
            ["atomos-b"]
        );
    }

    /// Verifies: REQ-CI-499 (a `#[path]` out of a package). Technique:
    /// boundary, over values that stay, climb, climb above the root and
    /// start at `/`. Oracle: specification -- the file a module's path
    /// names, from its file's directory or its module's own.
    #[test]
    fn a_path_reaches_from_its_file_s_directory_or_its_module_s() {
        assert_eq!(
            reached("crates/x/src/lib.rs", "../../y/a.rs"),
            ["crates/y/a.rs"]
        );
        assert_eq!(
            reached("crates/x/src/net.rs", "../z.rs"),
            ["crates/x/z.rs", "crates/x/src/z.rs"]
        );
        assert_eq!(reached("build.rs", "x/../y.rs"), ["y.rs", "build/y.rs"]);
        assert_eq!(normal("a", "../../b"), None);
        assert_eq!(normal("a", "/etc/b"), None);
        assert_eq!(normal("a/b", "./../c"), Some("a/c".to_owned()));
        assert_eq!(
            reaches(b"crates/x/src/lib.rs\0path = \"../y.rs\"\ncrates/x/src/lib.rs\0path = \"y.rs\"\nno match\n"),
            [("crates/x/src/lib.rs".to_owned(), "../y.rs".to_owned())]
        );
    }

    /// Verifies: REQ-CI-499 (manifestreads: the workspace's manifest read by
    /// its keys). Technique: partition over the keys a job reads and the
    /// two manifests -- neither moved, the members moved, the edition
    /// moved, a manifest that is a package's too. Oracle: specification --
    /// the keys moved in the job's order, or why every package is judged,
    /// and the line that says them.
    #[test]
    fn the_keys_a_job_reads_are_compared_as_parsed() {
        use atomos_cargo_workspace::manifest::read;
        let manifest = |text: &str| read(text).expect("a manifest");
        let before = manifest(
            "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.package]\nedition = \"2024\"\n",
        );
        let keys = KEYS;
        let moved = |keys: &[Key], before: &Manifest, after: &Manifest| {
            super::moved(keys, before, after).map_err(|why| atomos_error::said(&why))
        };
        // Written otherwise, parsed alike: nothing moved.
        let same = manifest(
            "[workspace]\nmembers = [ \"crates/*\" ]\npackage.edition = \"2024\"\n\n[profile.dev]\nopt-level = 1\n",
        );
        assert_eq!(moved(keys, &before, &same), Ok(Vec::new()));
        let members = manifest(
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"x\"]\n\n[workspace.package]\nedition = \"2024\"\n",
        );
        assert_eq!(moved(keys, &before, &members), Ok(vec![Key::Members]));
        assert_eq!(moved(&[Key::Edition], &before, &members), Ok(Vec::new()));
        let edition = manifest("[workspace]\nmembers = [\"crates/*\"]\n");
        assert_eq!(
            moved(keys, &before, &edition),
            Err(
                "the change moves [workspace.package].edition of Cargo.toml (2024 to none), which \
                 every package that inherits it is read in"
                    .to_owned()
            )
        );
        let package = manifest("[package]\nname = \"root\"\n\n[workspace]\n");
        assert!(
            moved(keys, &before, &package)
                .is_err_and(|why| why.contains("the workspace's manifest and a package's"))
        );
        // The lines a job's log says.
        let reads = Reads {
            files: &["rust-toolchain.toml"],
            keys,
            ..READS
        };
        let entering = [Package {
            name: "atomos-e".to_owned(),
            directory: "crates/atomos-e".to_owned(),
        }];
        let moved = super::Manifested {
            moved: vec![Key::Members],
            entering: std::iter::once("crates/atomos-e".to_owned()).collect(),
        };
        assert_eq!(
            super::manifest_said(&reads, &moved, &entering.iter().collect::<Vec<_>>()),
            "Cargo.toml moved [workspace].members and exclude: 1 package(s) entering the set \
             judged (atomos-e)"
        );
        assert_eq!(
            super::manifest_said(&READS, &super::Manifested::default(), &[]),
            "Cargo.toml changed, and none of the keys the job reads of it moved (none)"
        );
        let judged = of_change(
            &packages(),
            &reads,
            &base(),
            &std::iter::once("Cargo.toml".to_owned()).collect(),
            &[],
            Some(&super::Manifested {
                moved: vec![Key::Members],
                entering: std::iter::once("crates/atomos-b".to_owned()).collect(),
            }),
        );
        assert_eq!(names(&judged), ["atomos-b"]);
        assert!(judged.said().ends_with(
            "; Cargo.toml moved [workspace].members and exclude: 1 package(s) entering the set \
             judged (atomos-b)"
        ));
    }

    /// Verifies: REQ-CI-499 (manifestreads: a manifest the reader cannot
    /// read judges every package). Technique: fault injection over a
    /// repository -- the base's manifest refused by the one reader, the
    /// index's gone, the members before not to be found; and the index
    /// read as the job reads it. Oracle: specification -- every package,
    /// saying which manifest and why; a member gone from the set and from
    /// the tree needs nothing.
    #[test]
    fn a_manifest_the_reader_cannot_read_judges_every_package() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        let reads = Reads {
            files: &[],
            named: &[],
            directories: &[],
            follows_paths: false,
            keys: &[Key::Edition, Key::Members],
        };
        let manifest = "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-gone\"]\n";
        write("Cargo.toml", manifest);
        for name in ["atomos-a", "atomos-gone"] {
            write(
                &format!("crates/{name}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\n"),
            );
        }
        git(root, &["init", "-q", "-b", "develop"]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "develop"]);
        let said = |reading| {
            let packages = super::members(root).expect("the members");
            names(&super::judged(
                root,
                &packages,
                &reads,
                reading,
                Given::default(),
            ))
        };
        // A member gone from the set and the tree, read from the index.
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-a\"]\n",
        );
        git(root, &["rm", "-q", "-r", "crates/atomos-gone"]);
        git(root, &["add", "Cargo.toml"]);
        assert_eq!(said(Reading::Index), Vec::<String>::new());
        // The index holds no manifest: every package.
        git(root, &["rm", "-q", "--cached", "Cargo.toml"]);
        assert!(
            said(Reading::Index)[0]
                .contains("the workspace's manifest of the tree could not be read by its keys"),
            "{:?}",
            said(Reading::Index)
        );
        git(root, &["add", "Cargo.toml"]);
        // The members before cannot be found: a pattern Cargo reads none of.
        git(root, &["reset", "-q", "--hard", "HEAD"]);
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/[x\"]\n",
        );
        git(root, &["commit", "-q", "-am", "a pattern of none"]);
        write("Cargo.toml", manifest);
        assert!(
            said(Reading::WorkingTree)[0]
                .contains("the workspace's members before the change could not be found"),
            "{:?}",
            said(Reading::WorkingTree)
        );
        // The base's manifest refused by the one reader: every package.
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-a\"]\n\n[patch.crates-io]\n",
        );
        git(root, &["commit", "-q", "-am", "a patch"]);
        write("Cargo.toml", manifest);
        let whole = said(Reading::WorkingTree);
        assert!(
            whole[0].contains("the workspace's manifest at ")
                && whole[0].contains("could not be read by its keys"),
            "{whole:?}"
        );
        // No manifest at the base at all: every package.
        git(root, &["rm", "-q", "-f", "Cargo.toml"]);
        git(root, &["commit", "-q", "-m", "no manifest"]);
        write("Cargo.toml", manifest);
        git(root, &["add", "Cargo.toml"]);
        let whole = said(Reading::WorkingTree);
        assert!(
            whole[0].contains("the workspace's manifest at ")
                && whole[0].contains("could not be read by its keys"),
            "{whole:?}"
        );
        // An entry of one directory whose manifest is gone from the tree is
        // a member that left; a pattern is kept.
        let standing = super::standing(
            root,
            &atomos_cargo_workspace::manifest::read(
                "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/none\", \"crates/*\"]\n",
            )
            .expect("read"),
        );
        assert_eq!(standing.members, ["crates/atomos-a", "crates/*"]);
    }

    /// Requirement: REQ-CI-499, REQ-CI-6271 (manifestreads): the base the
    /// gate found recorded green and the findings of its stage 1, which the
    /// commit tier's narrow jobs and its rules are handed. Technique:
    /// equivalence partitions (both named, the findings named by nothing,
    /// another tier). Oracle: the variables the gate sets
    /// ([`crate::base`]).
    #[test]
    fn a_job_is_handed_the_base_recorded_green_and_its_findings_in_the_commit_tier() {
        let green = |findings: &'static str, tier: &'static str| {
            crate::task::Within::of(move |name| match name {
                "ATOMOS_CI_TIER" => Some(tier.into()),
                "ATOMOS_CI_STRICT" => Some("0".into()),
                "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
                "ATOMOS_CI_HISTORY" => Some("/history".into()),
                "ATOMOS_CI_DRIVER" => Some("/driver".into()),
                crate::base::VARIABLE | crate::base::GREEN => Some("line".into()),
                crate::base::SHIPPED_CLEAR => Some("develop".into()),
                crate::base::FINDINGS => Some(findings.into()),
                _ => None,
            })
            .expect("within a run")
        };
        let handed = green("/gate/findings", "commit");
        assert_eq!(handed.handed.green.as_deref(), Some("line"));
        assert_eq!(handed.handed.clear.as_deref(), Some("develop"));
        assert_eq!(
            handed.handed.findings.as_deref(),
            Some(std::path::Path::new("/gate/findings"))
        );
        assert_eq!(green("", "commit").handed.findings, None);
        assert_eq!(
            crate::touched::Given::of_run(&handed).map(|given| (
                given.named,
                given.green,
                given.clear
            )),
            Some((Some("line"), Some("line"), Some("develop")))
        );
        assert!(crate::touched::Given::of_run(&green("", "feature")).is_none());
    }
}
