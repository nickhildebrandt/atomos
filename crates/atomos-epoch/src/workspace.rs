// SPDX-License-Identifier: Apache-2.0

//! The workspace's crates as a build links them: every package the lock
//! pins and what each depends on -- a crate of the workspace taken only at
//! what its own `[dependencies]` name, since the lock lists its tests' and
//! its build script's crates beside them -- on the one dependency model's
//! engine (decision 0159).
//!
//! A crate is the workspace's when the workspace's manifest gives it a
//! `path` in `[workspace.dependencies]`; any other crate comes from a
//! registry, pinned by the lock, and is taken into an epoch by its version,
//! source and checksum ([`atomos_cargo_workspace::lock::Package::pinned`]).
//!
//! The workspace's own manifest is taken into an epoch by what it can
//! change of what a crate compiles to ([`Workspace::manifest`]): every
//! table and key of it, in one spelling, but those that say only which
//! crates the workspace has and where, or which lints it denies
//! ([`unframed`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_cargo::Unread;
use atomos_cargo_workspace::lock::Lock;
use atomos_cargo_workspace::manifest::Manifest;
use atomos_graph::{Builder, Direction, Graph, Relation, Strength};

use crate::{Error, built};

/// The workspace's manifest and lock, read.
#[derive(Debug)]
pub struct Workspace {
    /// The workspace's directory, as the build script reaches it.
    root: PathBuf,
    /// The workspace's manifest.
    manifest: Manifest,
    /// The directories of the workspace's members, as Cargo finds them
    /// from its manifest ([`atomos_cargo_workspace::members`]).
    members: Vec<PathBuf>,
    /// The lock.
    lock: Lock,
    /// The lock's packages, by their place in it, each to what a build of
    /// it links.
    graph: Graph<usize>,
    /// The directory of each crate of the workspace, by its package's name.
    ours: BTreeMap<String, PathBuf>,
    /// What each crate of the workspace links, by its package's name: the
    /// names its `[dependencies]` give.
    linked: BTreeMap<String, Vec<String>>,
    /// The root of each such crate's library, from its directory, by its
    /// package's name.
    libraries: BTreeMap<String, PathBuf>,
    /// The workspace's manifest as an epoch takes it in: its canonical form
    /// without what [`unframed`] leaves out.
    framed: String,
    /// The files whose change changes what this says: the manifests --
    /// every member's, whose features cargo unifies -- and the lock.
    watched: Vec<PathBuf>,
}

/// The crates beneath some crates, themselves among them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Foundation {
    /// The crates of the workspace, by their packages' names.
    pub ours: BTreeSet<String>,
    /// The crates from a registry or a repository, each as the lock pins
    /// it, in the lock's order.
    pub pinned: Vec<String>,
    /// Every crate of both, as its name and version, `name version`: how
    /// the resolved features name it ([`atomos_cargo::resolved`]).
    pub versions: BTreeSet<String>,
}

impl Workspace {
    /// The workspace whose manifest and lock are in `root`.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] for a file that cannot be read, [`Error::Cargo`]
    /// for a manifest or the lock the readings refuse, and
    /// [`Error::Unpinned`] for a dependency the lock does not pin exactly
    /// once.
    pub fn read(root: &Path) -> Result<Self, Error> {
        let manifest_path = root.join("Cargo.toml");
        let lock_path = root.join("Cargo.lock");
        let text = text_of(&manifest_path)?;
        let refused = |why| Error::Cargo {
            path: manifest_path.clone(),
            why,
        };
        let manifest = atomos_cargo_workspace::manifest::read(&text).map_err(refused)?;
        let framed =
            atomos_cargo_workspace::manifest::canonical(&text, &unframed).map_err(refused)?;
        let lock = atomos_cargo_workspace::lock::read(&text_of(&lock_path)?).map_err(|why| {
            Error::Cargo {
                path: lock_path.clone(),
                why,
            }
        })?;
        let members = atomos_cargo_workspace::members::found(root, &manifest).map_err(|why| {
            Error::Members {
                path: manifest_path.clone(),
                why,
            }
        })?;
        let mut watched = vec![manifest_path, lock_path];
        watched.extend(
            members
                .iter()
                .map(|member| root.join(member).join("Cargo.toml")),
        );

        let ours: BTreeMap<String, PathBuf> = manifest
            .places
            .iter()
            .map(|(name, place)| (manifest.package(name).to_owned(), root.join(place)))
            .collect();
        let mut linked = BTreeMap::new();
        let mut libraries = BTreeMap::new();
        for package in &lock.packages {
            // A crate of the workspace that no crate depends on -- a
            // program, a test harness -- has no entry there, and nothing
            // that links it to reach it by: what it links is never asked.
            let Some(place) = ours.get(&package.name).filter(|_| package.source.is_none()) else {
                continue;
            };
            let path = place.join("Cargo.toml");
            let member = manifest_of(&path)?;
            libraries.insert(package.name.clone(), PathBuf::from(member.library_root()));
            linked.insert(package.name.clone(), member.linked);
            watched.push(path);
        }

        let mut builder = Builder::new();
        for (at, package) in lock.packages.iter().enumerate() {
            builder.node(at);
            let links: Option<BTreeSet<&str>> = linked
                .get(&package.name)
                .filter(|_| package.source.is_none())
                .map(|names: &Vec<String>| {
                    names.iter().map(|name| manifest.package(name)).collect()
                });
            for dependency in &package.dependencies {
                let Some(to) = lock.resolve(dependency) else {
                    return Err(Error::Unpinned {
                        package: package.name.clone(),
                        dependency: dependency.clone(),
                    });
                };
                if links
                    .as_ref()
                    .is_none_or(|links| links.contains(lock.packages[to].name.as_str()))
                {
                    builder
                        .node(to)
                        .edge(at, Relation::Requires(Strength::Hard), to, "");
                }
            }
        }
        let graph = built(builder, root)?;
        Ok(Self {
            root: root.to_path_buf(),
            manifest,
            members,
            lock,
            graph,
            ours,
            linked,
            libraries,
            framed,
            watched,
        })
    }

    /// The workspace's manifest as an epoch takes it in: every value it
    /// sets, in one spelling, but those [`unframed`] leaves out
    /// ([`atomos_cargo_workspace::manifest::canonical`]).
    #[must_use]
    pub fn manifest(&self) -> &str {
        &self.framed
    }

    /// The root of a crate of the workspace's library, from its directory,
    /// by its package's name: `[lib]`'s `path`, or Cargo's `src/lib.rs`.
    /// None for a crate that is not the workspace's.
    #[must_use]
    pub fn library(&self, package: &str) -> Option<&Path> {
        self.libraries.get(package).map(PathBuf::as_path)
    }

    /// The workspace's directory, as the build script reaches it.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The files whose change changes what this says: the manifests and
    /// the lock.
    #[must_use]
    pub fn watched(&self) -> &[PathBuf] {
        &self.watched
    }

    /// The directories of the workspace's members, as Cargo finds them
    /// from its manifest.
    #[must_use]
    pub fn members(&self) -> &[PathBuf] {
        &self.members
    }

    /// The package a name a crate links under is.
    #[must_use]
    pub fn package<'a>(&'a self, linked: &'a str) -> &'a str {
        self.manifest.package(linked)
    }

    /// Where a crate of the workspace is, by its package's name.
    #[must_use]
    pub fn place(&self, package: &str) -> Option<&Path> {
        self.ours.get(package).map(PathBuf::as_path)
    }

    /// What a crate of the workspace links: the names its `[dependencies]`
    /// give. None for a crate that is not the workspace's.
    #[must_use]
    pub fn linked(&self, package: &str) -> Option<&[String]> {
        self.linked.get(package).map(Vec::as_slice)
    }

    /// The crates `packages` link, directly or through another, and they
    /// themselves.
    #[must_use]
    pub fn foundation(&self, packages: &BTreeSet<String>) -> Foundation {
        let starts: Vec<_> = self
            .lock
            .packages
            .iter()
            .enumerate()
            .filter(|(_, package)| packages.contains(&package.name))
            .filter_map(|(at, _)| self.graph.node(&at))
            .collect();
        let mut foundation = Foundation::default();
        let mut reached: Vec<usize> = self
            .graph
            .closure(&starts, Direction::Dependencies, |_| true)
            .into_iter()
            .map(|node| self.graph[node])
            .collect();
        reached.sort_unstable();
        for at in reached {
            let package = &self.lock.packages[at];
            foundation
                .versions
                .insert(format!("{} {}", package.name, package.version));
            if package.source.is_some() {
                foundation.pinned.push(package.pinned());
            } else {
                foundation.ours.insert(package.name.clone());
            }
        }
        foundation
    }
}

/// Whether the key of the workspace's manifest at `path` -- its keys from
/// the root -- beside the keys `beside` of its table is left out of every
/// epoch: each says only which crates
/// the workspace has, where they are, or which lints it denies, none of
/// which changes what a crate compiles to.
///
/// - `[workspace]`'s `members` and `exclude`: which crates the workspace
///   builds. A member's manifest can change the features cargo resolves in
///   a crate beneath an epoch, and an epoch takes those in as resolved,
///   and the manifests whole while they are not written anew.
/// - The `path` and the `version` of an entry of `[workspace.dependencies]`
///   that has a `path`: where a crate of the workspace is, and the version
///   Cargo holds that crate's own to, which selects nothing -- the crate is
///   the one at the path. Where it is beneath an epoch, the epoch takes in
///   each of its files by its path, its manifest with its version among
///   them; the entry's other keys -- its `features`, its
///   `default-features`, its `package` -- are taken in. An entry of a path
///   and a version alone is a table every key of which is left out, and is
///   left out with it. A registry's crate's `version` is taken in.
/// - `[workspace.lints]`: which lints the compiler and Clippy deny, which
///   changes what is refused, never what is compiled.
///
/// Every other key is taken in, a table no epoch knows among them: the
/// profiles, `[workspace.package]`, `resolver`, a registry's crate's entry.
/// It is a list of what is left out, never of what is taken in, so that a
/// table Cargo grows is taken in until it is shown to change nothing.
#[must_use]
pub fn unframed(path: &[&str], beside: &[&str]) -> bool {
    matches!(path, ["workspace", "members" | "exclude" | "lints"])
        || matches!(path, ["workspace", "dependencies", _, "path" | "version"])
            && beside.contains(&"path")
}

/// A file of the workspace, as text.
fn text_of(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| {
        Error::Unread(Unread {
            path: path.to_path_buf(),
            source,
        })
    })
}

/// What a manifest of the workspace says of the crates a build links.
fn manifest_of(path: &Path) -> Result<Manifest, Error> {
    atomos_cargo_workspace::manifest::read(&text_of(path)?).map_err(|why| Error::Cargo {
        path: path.to_path_buf(),
        why,
    })
}
