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
        let manifest = manifest_of(&manifest_path)?;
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
        for package in &lock.packages {
            // A crate of the workspace that no crate depends on -- a
            // program, a test harness -- has no entry there, and nothing
            // that links it to reach it by: what it links is never asked.
            let Some(place) = ours.get(&package.name).filter(|_| package.source.is_none()) else {
                continue;
            };
            let path = place.join("Cargo.toml");
            linked.insert(package.name.clone(), manifest_of(&path)?.linked);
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
            watched,
        })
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
