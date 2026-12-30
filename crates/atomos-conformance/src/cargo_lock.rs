// SPDX-License-Identifier: Apache-2.0

//! `Cargo.lock` as a graph: the edges between the packages that the
//! workspace's one reader of a lock, [`atomos_cargo::lock`], reads and
//! resolves -- the versions a lock pins (§5d rule 1's fuzz lock), and what
//! a direct dependency resolves to and brings (C-DEPS-1).
//!
//! A lock's graph is what the lock holds: every package of every platform
//! and every feature, each with the packages it depends on, each entry of
//! those by its name, by its version where the lock holds two, and by its
//! source where two of one version come from two. A package without a
//! `source` is a path package -- a member, or a crate the fuzz targets
//! reach by its path -- and the graph's roots are those.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atomos_cargo::lock::{self, Lock};

use crate::manifests;

/// A lock's graph.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Graph {
    /// Its packages, in the lock's order.
    lock: Lock,
    /// The packages each depends on, by their place in the lock: an entry
    /// the lock does not resolve to one package -- a lock Cargo would
    /// refuse, which the deps stage's `--locked` refuses -- passed over.
    edges: Vec<Vec<usize>>,
}

/// What a direct dependency resolves to in its lock, and what it brings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolved {
    /// The versions our crates' edges to it resolve to, in order.
    pub(crate) versions: BTreeSet<String>,
    /// How many packages of the lock would leave its graph were every edge
    /// from a crate of ours to it cut: itself, and what it alone brings.
    pub(crate) unique: usize,
    /// How many packages it depends on, directly or not, itself not
    /// counted.
    pub(crate) transitive: usize,
}

impl Graph {
    /// The graph of the lock `text`.
    ///
    /// # Errors
    ///
    /// What [`atomos_cargo::lock::read`] refuses: a line cargo would not
    /// write, a list left open, a package without its name or version.
    pub(crate) fn read(text: &str) -> Result<Self, lock::Malformed> {
        let lock = lock::read(text)?;
        let edges = lock
            .packages
            .iter()
            .map(|package| {
                package
                    .dependencies
                    .iter()
                    .filter_map(|named| lock.resolve(named))
                    .collect()
            })
            .collect();
        Ok(Self { lock, edges })
    }

    /// The graph of the lock at `path` of `tree`: None where the tree has
    /// none, and what keeps it from being read said as a finding's message
    /// with its line.
    ///
    /// # Errors
    ///
    /// The file is no UTF-8, or the reader refuses it.
    pub(crate) fn of(tree: &crate::Tree, path: &str) -> Option<Result<Self, (usize, String)>> {
        let bytes = tree.file(path)?;
        Some(match std::str::from_utf8(bytes) {
            Err(_) => Err((0, format!("{path} is no UTF-8"))),
            Ok(text) => Self::read(text).map_err(|refused| {
                (
                    refused.line(),
                    format!(
                        "{path} is no lock Cargo writes: {}",
                        atomos_error::said(&refused)
                    ),
                )
            }),
        })
    }

    /// Whether the package at `index` is a path package, one of ours.
    fn ours(&self, index: usize) -> bool {
        self.lock.packages[index].source.is_none()
    }

    /// Every package of the lock by its name, with the names of the
    /// packages it depends on directly: a name the lock pins at two
    /// versions has what both depend on.
    pub(crate) fn direct(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut direct: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (package, edges) in self.lock.packages.iter().zip(&self.edges) {
            direct.entry(package.name.clone()).or_default().extend(
                edges
                    .iter()
                    .map(|&next| self.lock.packages[next].name.clone()),
            );
        }
        direct
    }

    /// Every version of every package the lock pins, by its name.
    pub(crate) fn versions(&self) -> BTreeMap<&str, BTreeSet<&str>> {
        let mut versions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for package in &self.lock.packages {
            versions
                .entry(&package.name)
                .or_default()
                .insert(&package.version);
        }
        versions
    }

    /// The packages reached from the path packages, each edge from a path
    /// package to a package named `cut` left out.
    fn reached(&self, cut: Option<&str>) -> BTreeSet<usize> {
        let roots = (0..self.lock.packages.len())
            .filter(|&index| self.ours(index))
            .collect();
        self.walk(roots, |index, next| {
            !self.ours(index) || Some(self.lock.packages[next].name.as_str()) != cut
        })
    }

    /// The names of the packages that every package named `name` reaches
    /// in this lock, those among them: what a crate is built and tested
    /// with, everything beneath it.
    pub(crate) fn beneath(&self, name: &str) -> BTreeSet<&str> {
        let roots = (0..self.lock.packages.len())
            .filter(|&index| self.lock.packages[index].name == name)
            .collect();
        self.walk(roots, |_, _| true)
            .into_iter()
            .map(|index| self.lock.packages[index].name.as_str())
            .collect()
    }

    /// The names of the packages the path package `name` holds in its
    /// graph -- itself, and every package it depends on, directly or not,
    /// of every platform and feature the lock holds, an edge from another
    /// path package followed where `followed` says, given the two
    /// packages' names: a member's dev-dependencies are its own tests', and
    /// no dependent's -- each written as a path of Rust begins with it
    /// (`gdk_pixbuf` for `gdk-pixbuf`): None where the lock holds no path
    /// package of that name.
    pub(crate) fn held_by(
        &self,
        name: &str,
        followed: impl Fn(&str, &str) -> bool,
    ) -> Option<BTreeSet<String>> {
        let packages = &self.lock.packages;
        let root =
            (0..packages.len()).find(|&index| self.ours(index) && packages[index].name == name)?;
        let reached = self.walk(BTreeSet::from([root]), |index, next| {
            index == root
                || !self.ours(index)
                || followed(&packages[index].name, &packages[next].name)
        });
        Some(
            reached
                .into_iter()
                .map(|index| packages[index].name.replace('-', "_"))
                .collect(),
        )
    }

    /// The packages reached from `roots`, the roots among them, an edge
    /// from a package to the next taken where `through` says, given their
    /// places in the lock.
    fn walk(
        &self,
        roots: BTreeSet<usize>,
        through: impl Fn(usize, usize) -> bool,
    ) -> BTreeSet<usize> {
        let mut reached = roots;
        let mut waiting: VecDeque<usize> = reached.iter().copied().collect();
        while let Some(index) = waiting.pop_front() {
            for &next in &self.edges[index] {
                if through(index, next) && reached.insert(next) {
                    waiting.push_back(next);
                }
            }
        }
        reached
    }

    /// What `name`, a direct dependency, resolves to and brings in this
    /// lock: None where no path package depends on it.
    pub(crate) fn resolved(&self, name: &str) -> Option<Resolved> {
        let mut versions = BTreeSet::new();
        let mut targets = BTreeSet::new();
        for index in (0..self.lock.packages.len()).filter(|&index| self.ours(index)) {
            for &next in &self.edges[index] {
                let package = &self.lock.packages[next];
                if package.name == name {
                    versions.insert(package.version.clone());
                    targets.insert(next);
                }
            }
        }
        if targets.is_empty() {
            return None;
        }
        let all = self.reached(None);
        let left = self.reached(Some(name));
        let unique = all.difference(&left).count();
        let mut beneath = BTreeSet::new();
        let mut waiting: VecDeque<usize> = targets.iter().copied().collect();
        while let Some(index) = waiting.pop_front() {
            for &next in &self.edges[index] {
                if !targets.contains(&next) && beneath.insert(next) {
                    waiting.push_back(next);
                }
            }
        }
        Some(Resolved {
            versions,
            unique,
            transitive: beneath.len(),
        })
    }
}

/// The key Cargo counts versions compatible by, written as a version's
/// leading parts: the major from 1 on (`1`), the minor below 1.0 (`0.22`),
/// the patch below 0.1 (`0.0.5`); None for a version of no `major.minor.patch`
/// shape.
pub(crate) fn compatible(version: &str) -> Option<String> {
    let (major, minor, patch) = manifests::compatibility(version)?;
    Some(if major > 0 {
        major.to_string()
    } else if minor > 0 {
        format!("0.{minor}")
    } else {
        format!("0.0.{patch}")
    })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{Graph, compatible};

    /// A lock of `packages`, each its name, version, whether it has a
    /// source, and the entries of its dependencies.
    fn lock(packages: &[(&str, &str, bool, &[&str])]) -> String {
        let mut text = String::from("version = 4\n");
        for (name, version, sourced, dependencies) in packages {
            let _ = write!(
                text,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
            );
            if *sourced {
                text.push_str(
                    "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
                );
            }
            // As cargo writes the list: a dependency a line, and none where
            // there is none.
            if !dependencies.is_empty() {
                text.push_str("dependencies = [\n");
                for named in *dependencies {
                    let _ = writeln!(text, " \"{named}\",");
                }
                text.push_str("]\n");
            }
        }
        text
    }

    /// Verifies: CONTRIBUTING.md §5d rule 3 -- the replacement's crate
    /// builds its tests once: it depends on no copy of itself, as a
    /// development dependency that only turns on its own `fault-injection`
    /// would (the review of replacementonce, finding 7; its tests inject
    /// under `cfg(test)` instead). Technique: a test of the repository
    /// itself, both locks. Oracle: specification -- the package's
    /// dependencies do not name it.
    #[test]
    fn the_replacement_s_crate_depends_on_no_copy_of_itself() {
        const CRATE: &str = "atomos-syscall-process";
        for (lock, text) in [
            (
                "Cargo.lock",
                std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")),
            ),
            (
                "fuzz/Cargo.lock",
                std::fs::read_to_string(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../fuzz/Cargo.lock"
                )),
            ),
        ] {
            let text = text.expect("the lock");
            let read = atomos_cargo::lock::read(&text).expect("a lock");
            let package = read
                .packages
                .iter()
                .find(|package| package.name == CRATE)
                .expect("the crate locked");
            assert!(
                package.dependencies.iter().all(|dependency| dependency
                    .split(' ')
                    .next()
                    .is_none_or(|name| name != CRATE)),
                "{lock}: {CRATE} depends on itself"
            );
        }
    }

    /// Verifies: REQ-CI-59. Technique: partition (a path package whose
    /// graph goes two levels down, through a cycle and through another
    /// path package whose edge is not followed from it, that path package
    /// itself, a package that is no path package's, a name the lock does
    /// not hold). Oracle: specification -- a path package's graph, each
    /// name as a path of Rust begins with it.
    #[test]
    fn a_path_package_holds_every_package_beneath_it_by_its_word_in_rust() {
        let graph = Graph::read(&lock(&[
            ("atomos-a", "0.1.0", false, &["gdk-pixbuf", "atomos-b"]),
            ("gdk-pixbuf", "0.20.0", true, &["glib-sys"]),
            ("glib-sys", "0.20.0", true, &["gdk-pixbuf"]),
            ("atomos-b", "0.1.0", false, &["atomos-c"]),
            ("atomos-c", "0.1.0", false, &[]),
        ]))
        .expect("a lock");
        let beneath = |name: &str| {
            graph
                .held_by(name, |from, to| (from, to) != ("atomos-b", "atomos-c"))
                .map(|names| names.into_iter().collect::<Vec<_>>())
        };
        // atomos-b's edge to atomos-c, not followed from another package,
        // is followed from atomos-b itself.
        assert_eq!(
            beneath("atomos-a"),
            Some(vec![
                "atomos_a".to_owned(),
                "atomos_b".to_owned(),
                "gdk_pixbuf".to_owned(),
                "glib_sys".to_owned()
            ])
        );
        assert_eq!(
            beneath("atomos-b"),
            Some(vec!["atomos_b".to_owned(), "atomos_c".to_owned()])
        );
        assert_eq!(beneath("gdk-pixbuf"), None, "no path package");
        assert_eq!(beneath("atomos-d"), None, "not in the lock");
    }

    /// Verifies: REQ-DEP-21. Technique: partition (a crate alone behind
    /// the dependency, one shared with another, the dependency reached
    /// through another). Oracle: specification -- the packages that leave
    /// the graph when every edge of ours to it is cut.
    #[test]
    fn a_dependency_brings_alone_only_what_no_other_path_reaches() {
        let graph = Graph::read(&lock(&[
            ("atomos-a", "0.1.0", false, &["x", "y"]),
            ("x", "1.0.0", true, &["only-x", "shared"]),
            ("y", "1.0.0", true, &["shared"]),
            ("only-x", "1.0.0", true, &[]),
            ("shared", "1.0.0", true, &[]),
        ]))
        .expect("a lock");
        let x = graph.resolved("x").expect("x is ours");
        assert_eq!(x.unique, 2, "x and only-x leave; shared stays through y");
        assert_eq!(x.transitive, 2, "only-x and shared are beneath x");
        assert_eq!(
            x.versions.into_iter().collect::<Vec<_>>(),
            ["1.0.0".to_owned()]
        );
        let shared = Graph::read(&lock(&[
            ("atomos-a", "0.1.0", false, &["x", "shared"]),
            ("x", "1.0.0", true, &["shared"]),
            ("shared", "1.0.0", true, &[]),
        ]))
        .expect("a lock")
        .resolved("shared")
        .expect("shared is ours");
        assert_eq!(shared.unique, 0, "x still brings it");
        assert_eq!(shared.transitive, 0);
    }

    /// Verifies: REQ-DEP-21. Technique: boundary (a name in two versions,
    /// named with its version; a name no path package depends on). Oracle:
    /// specification -- Cargo's entries name a package by its version where
    /// the lock holds two.
    #[test]
    fn an_entry_with_its_version_resolves_to_that_version_alone() {
        let graph = Graph::read(&lock(&[
            ("atomos-a", "0.1.0", false, &["syn 3.0.1"]),
            ("syn", "3.0.1", true, &[]),
            ("syn", "2.0.9", true, &[]),
            ("macro", "1.0.0", true, &["syn 2.0.9"]),
        ]))
        .expect("a lock");
        let syn = graph.resolved("syn").expect("syn is ours");
        assert_eq!(
            syn.versions.into_iter().collect::<Vec<_>>(),
            ["3.0.1".to_owned()]
        );
        assert_eq!(graph.resolved("macro"), None, "no path package names it");
        assert!(Graph::read("[[package]\n").is_err(), "no lock, no graph");
        let mut tree = crate::Tree::new();
        tree.insert("Cargo.lock", [0xff_u8].as_slice());
        assert_eq!(
            Graph::of(&tree, "Cargo.lock"),
            Some(Err((0, "Cargo.lock is no UTF-8".to_owned())))
        );
        assert_eq!(Graph::of(&tree, "fuzz/Cargo.lock"), None);
        // A bare name where the lock holds two versions names neither, as
        // Cargo never writes it so.
        let twice = Graph::read(&lock(&[
            ("atomos-a", "0.1.0", false, &["dup"]),
            ("dup", "1.0.0", true, &[]),
            ("dup", "2.0.0", true, &[]),
        ]))
        .expect("a lock");
        assert_eq!(twice.resolved("dup"), None);
    }

    /// Verifies: REQ-DEP-21. Technique: partition (a name in two
    /// versions, a name in one; a package without its version, refused).
    /// Oracle: specification -- the lock's packages by name, read by the
    /// workspace's one reader, which refuses a package it cannot place.
    #[test]
    fn a_lock_s_versions_are_its_packages_by_name() {
        let graph = Graph::read(&lock(&[
            ("a", "1.0.0", true, &[]),
            ("a", "2.0.0", true, &[]),
            ("b", "0.3.0", true, &[]),
        ]))
        .expect("a lock");
        let read = graph.versions();
        assert_eq!(
            read["a"].iter().copied().collect::<Vec<_>>(),
            ["1.0.0", "2.0.0"]
        );
        assert_eq!(read["b"].iter().copied().collect::<Vec<_>>(), ["0.3.0"]);
        let refused =
            Graph::read("version = 4\n\n[[package]]\nname = \"b\"\n").expect_err("refused");
        assert_eq!(refused.line(), 4);
    }

    /// Verifies: REQ-DEP-21. Technique: boundary (two packages of one name
    /// and one version from two sources, each named by its source).
    /// Oracle: specification -- Cargo names such a package by its source,
    /// and the entry resolves to that one alone.
    #[test]
    fn an_entry_with_its_source_resolves_to_that_source_alone() {
        let text = "version = 4\n\n\
                    [[package]]\nname = \"atomos-a\"\nversion = \"0.1.0\"\n\
                    dependencies = [\n \"x 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\",\n]\n\n\
                    [[package]]\nname = \"x\"\nversion = \"1.0.0\"\n\
                    source = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"y\",\n]\n\n\
                    [[package]]\nname = \"x\"\nversion = \"1.0.0\"\n\
                    source = \"git+https://github.com/rust-lang/x#0123456789abcdef\"\n\n\
                    [[package]]\nname = \"y\"\nversion = \"1.0.0\"\n\
                    source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let x = Graph::read(text)
            .expect("a lock")
            .resolved("x")
            .expect("x is ours");
        assert_eq!(x.transitive, 1, "the first source's x, which brings y");
        assert_eq!(
            x.unique, 2,
            "that x and y leave; the second x was never reached"
        );
    }

    /// Verifies: REQ-DEP-21. Technique: partition over Cargo's three
    /// kinds of compatibility. Oracle: specification (Cargo's semver
    /// compatibility).
    #[test]
    fn the_compatibility_key_is_the_leading_part_cargo_compares() {
        assert_eq!(compatible("4.6.7").as_deref(), Some("4"));
        assert_eq!(compatible("0.22.11").as_deref(), Some("0.22"));
        assert_eq!(compatible("0.0.5").as_deref(), Some("0.0.5"));
        assert_eq!(compatible("1.0.0-rc.1").as_deref(), Some("1"));
        assert_eq!(compatible("4.6").as_deref(), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEP-21. Technique: property, metamorphic (a
        /// chain of crates behind one dependency, then a second root
        /// edge to a crate of the chain). Oracle: invariants -- what a
        /// dependency brings alone is at most itself and what is beneath
        /// it, and a second path to a crate beneath it keeps that crate
        /// and all below it in the graph.
        #[test]
        fn what_a_dependency_brings_alone_is_bounded_by_what_it_reaches(
            length in 1usize..12,
            joined in 0usize..12,
        ) {
            let names: Vec<String> = (0..length).map(|at| format!("c{at}")).collect();
            let mut packages: Vec<(String, Vec<String>)> = Vec::new();
            for (at, name) in names.iter().enumerate() {
                let next: Vec<String> = names.get(at + 1).into_iter().cloned().collect();
                packages.push((name.clone(), next));
            }
            let chain = |root: Vec<String>| {
                let mut all: Vec<(&str, &str, bool, Vec<&str>)> =
                    vec![("atomos-a", "0.1.0", false, root.iter().map(String::as_str).collect())];
                for (name, next) in &packages {
                    all.push((name, "1.0.0", true, next.iter().map(String::as_str).collect()));
                }
                let borrowed: Vec<(&str, &str, bool, &[&str])> = all
                    .iter()
                    .map(|(name, version, sourced, next)| (*name, *version, *sourced, next.as_slice()))
                    .collect();
                Graph::read(&lock(&borrowed)).expect("a lock")
            };
            let alone = chain(vec!["c0".to_owned()]).resolved("c0").expect("c0 is ours");
            prop_assert_eq!(alone.unique, length);
            prop_assert_eq!(alone.transitive, length - 1);
            prop_assert!(alone.unique <= alone.transitive + 1);
            let joined = joined % length;
            if joined > 0 {
                let both = chain(vec!["c0".to_owned(), format!("c{joined}")])
                    .resolved("c0")
                    .expect("c0 is ours");
                prop_assert_eq!(both.unique, joined);
                prop_assert_eq!(both.transitive, alone.transitive);
            }
        }
    }
}
