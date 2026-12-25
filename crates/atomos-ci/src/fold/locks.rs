// SPDX-License-Identifier: Apache-2.0

//! A Cargo lock merged package by package: the base, ours and theirs, each
//! read whole ([`read`]), and every package -- a name, a version and a
//! source, which together are one package however many versions of its
//! name the lock holds -- merged three ways.
//!
//! - A package one side added is added; one side deleted, and the other
//!   left as the base had it, deleted; deleted on one side and changed on
//!   the other, a conflict.
//! - A package both kept is merged field by field: its source and checksum
//!   as the three-way merge takes a value, its dependencies as a set -- one
//!   either side added is added, one either side took away is taken away.
//! - What a package depends on is read as the package it names, never as
//!   the words: `"io-lifetimes"` in a lock that holds one version of it is
//!   the same package as `"io-lifetimes 1.0.11"` in one that holds two, and
//!   the merged lock names it as Cargo does for the packages it holds --
//!   the name alone where one version of it is there, the version where
//!   more, the source where one version comes from two.
//! - A package depended on that the merged lock does not hold -- one side
//!   took it away, the other added a dependency on it -- is a conflict.
//!
//! The lock is written as Cargo writes it (version 4): the packages in the
//! order of their names, versions and sources, each dependency list in the
//! order of what it says. `cargo metadata --locked` holds the result to
//! Cargo's own resolution (`cargo xtask fold check`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;

/// A package's identity: its name, version and source.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Id {
    /// Its name.
    pub name: String,
    /// Its version, as written.
    pub version: String,
    /// Where it comes from; none for a member of the workspace.
    pub source: Option<String>,
}

impl Ord for Id {
    /// Cargo's order of packages: by name, by version as semantic
    /// versioning orders them, by source.
    fn cmp(&self, other: &Self) -> Ordering {
        self.name
            .cmp(&other.name)
            .then_with(|| semantic(&self.version, &other.version))
            // Versions semantic versioning holds equal but written apart --
            // `1.02.0` and `1.2.0` -- are two packages still.
            .then_with(|| self.version.cmp(&other.version))
            .then_with(|| self.source.cmp(&other.source))
    }
}

impl PartialOrd for Id {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.name, self.version)
    }
}

/// One package of a lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Which.
    pub id: Id,
    /// The checksum of its archive, for a package of a registry.
    pub checksum: Option<String>,
    /// What it depends on.
    pub dependencies: BTreeSet<Id>,
}

/// A lock: what comes before its first package, and its packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    /// The comment and the format's version, as written.
    pub head: String,
    /// Every package, in Cargo's order.
    pub packages: BTreeMap<Id, Package>,
}

/// What is not a lock as Cargo writes one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line the lock's reader cannot place (`atomos_cargo::lock`).
    #[error("it is not read as a lock")]
    Unread(#[source] atomos_cargo::lock::Error),
    /// A line before the first package that is no comment and no
    /// version of the format.
    #[error(
        "line {line}, {text:?}, stands before the first package and is no comment or version of the format"
    )]
    Head {
        /// Its number, from one.
        line: usize,
        /// What it says.
        text: String,
    },
    /// A field Cargo never writes: one it would have to escape, or a name
    /// or version that a dependency's name could not be read back from.
    #[error("{package} holds {text:?}, which Cargo writes in no lock")]
    Unwritable {
        /// The package.
        package: String,
        /// The field's text.
        text: String,
    },
    /// A package written twice.
    #[error("{0} is written twice")]
    Twice(String),
    /// A dependency that names no package of the lock, or more than one.
    #[error("{package} depends on \"{named}\", which names no one package of the lock")]
    Unresolved {
        /// The package that depends.
        package: String,
        /// What it names.
        named: String,
    },
}

/// The lock `text` holds: read as the build scripts read one
/// (`atomos_cargo::lock`, the workspace's one reader of a lock), each
/// dependency resolved to the package it names.
///
/// # Errors
///
/// A line the reader cannot place, a package written twice, and a
/// dependency that names no one package of the lock.
pub fn read(text: &str) -> Result<Lock, Error> {
    let read = atomos_cargo::lock::read(text).map_err(Error::Unread)?;
    let head = text
        .match_indices("[[package]]")
        .find(|(at, _)| *at == 0 || text[..*at].ends_with('\n'))
        .map_or(text, |(at, _)| &text[..at])
        .to_owned();
    // The head is Cargo's comment, the format's version and the space
    // after them, and nothing else: it is written back as it was.
    for (number, line) in head.lines().enumerate() {
        let version = line.strip_prefix("version = ").is_some_and(|version| {
            !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit())
        });
        if !(line.is_empty() || line.starts_with('#') || version) {
            return Err(Error::Head {
                line: number + 1,
                text: line.to_owned(),
            });
        }
    }
    let id = |package: &atomos_cargo::lock::Package| Id {
        name: package.name.clone(),
        version: package.version.clone(),
        source: package.source.clone(),
    };
    let mut packages = BTreeMap::new();
    for package in &read.packages {
        let plain = |text: &str| {
            !text
                .chars()
                .any(|c| c == '"' || c == '\\' || c.is_control())
        };
        let bare = |text: &str| {
            plain(text)
                && !text
                    .chars()
                    .any(|c| c.is_whitespace() || c == '(' || c == ')')
        };
        let fields = [
            (&package.name, bare(&package.name)),
            (&package.version, bare(&package.version)),
        ]
        .into_iter()
        .chain(
            package
                .source
                .iter()
                .chain(&package.checksum)
                .map(|text| (text, plain(text))),
        );
        for (text, fine) in fields {
            if !fine {
                return Err(Error::Unwritable {
                    package: id(package).to_string(),
                    text: text.clone(),
                });
            }
        }
        let mut dependencies = BTreeSet::new();
        for named in &package.dependencies {
            let at = read.resolve(named).ok_or_else(|| Error::Unresolved {
                package: id(package).to_string(),
                named: named.clone(),
            })?;
            dependencies.insert(id(&read.packages[at]));
        }
        let package = Package {
            id: id(package),
            checksum: package.checksum.clone(),
            dependencies,
        };
        if let Some(twice) = packages.insert(package.id.clone(), package) {
            return Err(Error::Twice(twice.id.to_string()));
        }
    }
    Ok(Lock { head, packages })
}

/// `lock` as Cargo writes it.
#[must_use]
pub fn written(lock: &Lock) -> String {
    let mut versions: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
    for id in lock.packages.keys() {
        *versions
            .entry(&id.name)
            .or_default()
            .entry(&id.version)
            .or_default() += 1;
    }
    // A dependency as Cargo names it, and in its order: by name, then by
    // the version as written where one is, then the source.
    let named = |id: &Id| -> (String, Option<String>, Option<String>) {
        let of_name = versions.get(id.name.as_str());
        let sources = of_name
            .and_then(|of_name| of_name.get(id.version.as_str()))
            .copied()
            .unwrap_or_default();
        if sources > 1 {
            (id.name.clone(), Some(id.version.clone()), id.source.clone())
        } else if of_name.is_some_and(|of_name| of_name.len() > 1) {
            (id.name.clone(), Some(id.version.clone()), None)
        } else {
            (id.name.clone(), None, None)
        }
    };
    let mut blocks = Vec::with_capacity(lock.packages.len());
    for package in lock.packages.values() {
        let mut block = format!(
            "[[package]]\nname = \"{}\"\nversion = \"{}\"\n",
            package.id.name, package.id.version
        );
        if let Some(source) = &package.id.source {
            let _ = writeln!(block, "source = \"{source}\"");
        }
        if let Some(checksum) = &package.checksum {
            let _ = writeln!(block, "checksum = \"{checksum}\"");
        }
        if !package.dependencies.is_empty() {
            let mut dependencies: Vec<_> = package.dependencies.iter().map(named).collect();
            dependencies.sort();
            block.push_str("dependencies = [\n");
            for (name, version, source) in dependencies {
                let mut said = name;
                if let Some(version) = version {
                    said.push(' ');
                    said.push_str(&version);
                }
                if let Some(source) = source {
                    let _ = write!(said, " ({source})");
                }
                let _ = writeln!(block, " \"{said}\",");
            }
            block.push_str("]\n");
        }
        blocks.push(block);
    }
    format!("{}{}", lock.head, blocks.join("\n"))
}

/// The merge of `ours` and `theirs`, both changed from `base`: the lock,
/// or every package that could not be merged, with why.
///
/// # Errors
///
/// Every conflict, a sentence each.
pub fn merged(base: &Lock, ours: &Lock, theirs: &Lock) -> Result<Lock, Vec<String>> {
    let mut conflicts = Vec::new();
    let mut packages = BTreeMap::new();
    let ids: BTreeSet<&Id> = base
        .packages
        .keys()
        .chain(ours.packages.keys())
        .chain(theirs.packages.keys())
        .collect();
    for id in ids {
        let (b, o, t) = (
            base.packages.get(id),
            ours.packages.get(id),
            theirs.packages.get(id),
        );
        let package = match (b, o, t) {
            (_, Some(o), Some(t)) => Some(package(id, b, o, t, &mut conflicts)),
            (Some(b), Some(kept), None) | (Some(b), None, Some(kept)) => {
                if kept != b {
                    let (deleted, changed) = if o.is_some() {
                        ("theirs", "ours")
                    } else {
                        ("ours", "theirs")
                    };
                    conflicts.push(format!(
                        "{id}: {deleted} took it out of the lock, and {changed} changed it"
                    ));
                }
                None
            }
            (None, Some(added), None) | (None, None, Some(added)) => Some(added.clone()),
            (_, None, None) => None,
        };
        if let Some(package) = package {
            packages.insert(id.clone(), package);
        }
    }
    conflicts.extend(moved_apart(base, ours, theirs));
    for package in packages.values() {
        for dependency in &package.dependencies {
            if !packages.contains_key(dependency) {
                conflicts.push(format!(
                    "{}: it depends on {dependency}, which the merged lock no longer holds",
                    package.id
                ));
            }
        }
    }
    if conflicts.is_empty() {
        Ok(Lock {
            head: ours.head.clone(),
            packages,
        })
    } else {
        Err(conflicts)
    }
}

/// Every name both sides moved from one version of the base's to versions
/// of their own, apart: `zeroize` 1.9.0 taken to 1.9.2 by ours and to
/// 1.9.1 by theirs. Each side's version is one it added, so the merge
/// would keep both; which one the workspace takes is a person's to say.
/// A name one side moved and the other left at the base's version is no
/// such conflict: the base's version, held by one side alone, is taken
/// out, and the moved one kept.
fn moved_apart(base: &Lock, ours: &Lock, theirs: &Lock) -> Vec<String> {
    let names = |lock: &Lock| -> BTreeMap<String, BTreeSet<Id>> {
        let mut names: BTreeMap<String, BTreeSet<Id>> = BTreeMap::new();
        for id in lock.packages.keys() {
            names.entry(id.name.clone()).or_default().insert(id.clone());
        }
        names
    };
    let (base, ours, theirs) = (names(base), names(ours), names(theirs));
    let none = BTreeSet::new();
    let mut conflicts = Vec::new();
    for (name, held) in &base {
        let (o, t) = (
            ours.get(name).unwrap_or(&none),
            theirs.get(name).unwrap_or(&none),
        );
        let left: Vec<&Id> = held
            .iter()
            .filter(|id| !o.contains(*id) && !t.contains(*id))
            .collect();
        let own = |side: &BTreeSet<Id>, other: &BTreeSet<Id>| -> Vec<String> {
            side.iter()
                .filter(|id| !held.contains(*id) && !other.contains(*id))
                .map(|id| id.version.clone())
                .collect()
        };
        let (to_ours, to_theirs) = (own(o, t), own(t, o));
        if let Some(from) = left.first()
            && !to_ours.is_empty()
            && !to_theirs.is_empty()
        {
            conflicts.push(format!(
                "{name}: ours moved it from {} to {}, and theirs to {}",
                from.version,
                to_ours.join(", "),
                to_theirs.join(", ")
            ));
        }
    }
    conflicts
}

/// A package both sides hold, merged field by field.
fn package(
    id: &Id,
    base: Option<&Package>,
    ours: &Package,
    theirs: &Package,
    conflicts: &mut Vec<String>,
) -> Package {
    let empty = BTreeSet::new();
    let base_checksum = base.map_or(&None, |base| &base.checksum);
    let checksum = super::merge::settled(base_checksum, &ours.checksum, &theirs.checksum)
        .cloned()
        .unwrap_or_else(|| {
            conflicts.push(format!(
                "{id}: both sides changed its checksum, differently"
            ));
            ours.checksum.clone()
        });
    let base_dependencies = base.map_or(&empty, |base| &base.dependencies);
    let dependencies = ours
        .dependencies
        .union(&theirs.dependencies)
        .filter(|dependency| {
            let kept = |side: &BTreeSet<Id>| side.contains(*dependency);
            !kept(base_dependencies) || (kept(&ours.dependencies) && kept(&theirs.dependencies))
        })
        .cloned()
        .collect();
    Package {
        id: id.clone(),
        checksum,
        dependencies,
    }
}

/// Two versions in semantic versioning's order: the numbers, then a
/// pre-release before its release and its identifiers one by one, then
/// the build metadata as written.
#[must_use]
pub fn semantic(a: &str, b: &str) -> Ordering {
    let parts = |version: &'_ str| -> (Vec<u64>, Option<String>, String) {
        let (version, build) = version.split_once('+').unwrap_or((version, ""));
        let (numbers, pre) = match version.split_once('-') {
            Some((numbers, pre)) => (numbers, Some(pre.to_owned())),
            None => (version, None),
        };
        let numbers = numbers
            .split('.')
            .map(|number| number.parse().unwrap_or_default())
            .collect();
        (numbers, pre, build.to_owned())
    };
    let (a_numbers, a_pre, a_build) = parts(a);
    let (b_numbers, b_pre, b_build) = parts(b);
    a_numbers
        .cmp(&b_numbers)
        .then_with(|| match (&a_pre, &b_pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => pre_release(a, b),
        })
        .then_with(|| a_build.cmp(&b_build))
}

/// Two pre-releases in semantic versioning's order: identifier by
/// identifier, a number below a word, numbers by their value, and a
/// shorter list before a longer that it begins.
fn pre_release(a: &str, b: &str) -> Ordering {
    for (a, b) in a.split('.').zip(b.split('.')) {
        let order = match (a.parse::<u64>(), b.parse::<u64>()) {
            (Ok(a), Ok(b)) => a.cmp(&b),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => a.cmp(b),
        };
        if order.is_ne() {
            return order;
        }
    }
    a.split('.').count().cmp(&b.split('.').count())
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::prelude::*;

    use super::{Error, merged, read, semantic, written};

    const HEAD: &str = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n";
    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

    /// A lock of `packages`: each a name, a version and what it depends
    /// on, as written.
    fn lock(packages: &[(&str, &str, &[&str])]) -> String {
        let blocks: Vec<String> = packages
            .iter()
            .map(|(name, version, dependencies)| {
                let mut block = format!(
                    "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{REGISTRY}\"\nchecksum = \"{name}{version}\"\n"
                );
                if !dependencies.is_empty() {
                    block.push_str("dependencies = [\n");
                    for dependency in *dependencies {
                        block.push_str(&[" \"", dependency, "\",\n"].concat());
                    }
                    block.push_str("]\n");
                }
                block
            })
            .collect();
        format!("{HEAD}{}", blocks.join("\n"))
    }

    fn merge(base: &str, ours: &str, theirs: &str) -> Result<String, Vec<String>> {
        let read = |text: &str| read(text).expect("a lock");
        merged(&read(base), &read(ours), &read(theirs)).map(|lock| written(&lock))
    }

    #[test]
    fn the_workspace_s_own_locks_are_read_and_written_byte_for_byte() {
        for path in [
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"),
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/Cargo.lock"),
        ] {
            let text = std::fs::read_to_string(path).expect("the lock");
            let lock = read(&text).expect("read");
            assert!(lock.packages.len() > 100, "{path}");
            assert_eq!(written(&lock), text, "{path}");
        }
    }

    /// Verifies: REQ-CI-511. Technique: partition. Oracle: specification.
    #[test]
    fn a_package_added_on_each_side_is_kept_and_every_version_of_a_name_too() {
        let base = lock(&[("a", "1.0.0", &["io"]), ("io", "1.0.11", &[])]);
        let ours = lock(&[
            ("a", "1.0.0", &["io 1.0.11"]),
            ("b", "1.0.0", &["io 2.0.3"]),
            ("io", "1.0.11", &[]),
            ("io", "2.0.3", &[]),
        ]);
        let theirs = lock(&[
            ("a", "1.0.0", &["io"]),
            ("c", "1.0.0", &["io"]),
            ("io", "1.0.11", &[]),
        ]);
        assert_eq!(
            merge(&base, &ours, &theirs),
            Ok(lock(&[
                ("a", "1.0.0", &["io 1.0.11"]),
                ("b", "1.0.0", &["io 2.0.3"]),
                ("c", "1.0.0", &["io 1.0.11"]),
                ("io", "1.0.11", &[]),
                ("io", "2.0.3", &[]),
            ]))
        );
    }

    /// Verifies: REQ-CI-511. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_package_one_side_took_out_and_the_other_left_is_taken_out() {
        let base = lock(&[("a", "1.0.0", &["old"]), ("old", "0.1.0", &[])]);
        let ours = lock(&[("a", "1.0.0", &[])]);
        let theirs = lock(&[
            ("a", "1.0.0", &["old"]),
            ("new", "1.0.0", &[]),
            ("old", "0.1.0", &[]),
        ]);
        assert_eq!(
            merge(&base, &ours, &theirs),
            Ok(lock(&[("a", "1.0.0", &[]), ("new", "1.0.0", &[])]))
        );
        assert_eq!(merge(&base, &theirs, &ours), merge(&base, &ours, &theirs));
        // Taken out on both sides, it is out.
        assert_eq!(
            merge(&base, &ours, &lock(&[("a", "1.0.0", &[])])),
            Ok(lock(&[("a", "1.0.0", &[])]))
        );
    }

    /// Verifies: REQ-CI-511. Technique: decision-table. Oracle: specification.
    ///
    /// QA's fold of 2026-12-22: ours moved `zeroize` from the base's 1.9.0
    /// to 1.9.2, theirs left it at 1.9.0 and changed the lock elsewhere.
    /// The moved version is kept, and the base's, held by theirs alone,
    /// is taken out with every dependency on it.
    #[test]
    fn a_version_one_side_moved_is_kept_and_the_base_s_left_by_the_other_goes() {
        let base = lock(&[
            ("a", "1.0.0", &["zeroize"]),
            ("b", "1.0.0", &[]),
            ("zeroize", "1.9.0", &[]),
        ]);
        let ours = lock(&[
            ("a", "1.0.0", &["zeroize"]),
            ("b", "1.0.0", &[]),
            ("zeroize", "1.9.2", &[]),
        ]);
        let theirs = lock(&[
            ("a", "1.0.0", &["zeroize"]),
            ("b", "1.0.0", &["zeroize"]),
            ("c", "1.0.0", &[]),
            ("zeroize", "1.9.0", &[]),
        ]);
        let moved = lock(&[
            ("a", "1.0.0", &["zeroize"]),
            ("b", "1.0.0", &[]),
            ("c", "1.0.0", &[]),
            ("zeroize", "1.9.2", &[]),
        ]);
        let theirs_unmoved = lock(&[
            ("a", "1.0.0", &["zeroize"]),
            ("b", "1.0.0", &[]),
            ("c", "1.0.0", &[]),
            ("zeroize", "1.9.0", &[]),
        ]);
        assert_eq!(merge(&base, &ours, &theirs_unmoved), Ok(moved.clone()));
        assert_eq!(merge(&base, &theirs_unmoved, &ours), Ok(moved));
        // A dependency the side left at the base's version added names the
        // version taken out: Cargo is to resolve it again, and a person to
        // read it.
        assert_eq!(
            merge(&base, &ours, &theirs),
            Err(vec![
                "b 1.0.0: it depends on zeroize 1.9.0, which the merged lock no longer holds"
                    .to_owned()
            ])
        );
    }

    /// Verifies: REQ-CI-511. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_version_both_sides_moved_apart_is_a_conflict() {
        let base = lock(&[("a", "1.0.0", &["zeroize"]), ("zeroize", "1.9.0", &[])]);
        let ours = lock(&[("a", "1.0.0", &["zeroize"]), ("zeroize", "1.9.2", &[])]);
        let theirs = lock(&[("a", "1.0.0", &["zeroize"]), ("zeroize", "1.9.1", &[])]);
        assert_eq!(
            merge(&base, &ours, &theirs),
            Err(vec![
                "zeroize: ours moved it from 1.9.0 to 1.9.2, and theirs to 1.9.1".to_owned()
            ])
        );
        assert_eq!(
            merge(&base, &theirs, &ours),
            Err(vec![
                "zeroize: ours moved it from 1.9.0 to 1.9.1, and theirs to 1.9.2".to_owned()
            ])
        );
        // Moved alike, it is one move.
        assert_eq!(merge(&base, &ours, &ours), Ok(ours.clone()));
    }

    #[test]
    fn a_package_taken_out_on_one_side_and_changed_on_the_other_is_a_conflict() {
        let base = lock(&[("a", "1.0.0", &[]), ("old", "0.1.0", &[])]);
        let ours = lock(&[("a", "1.0.0", &[])]);
        let theirs = lock(&[("a", "1.0.0", &[]), ("old", "0.1.0", &["a"])]);
        assert_eq!(
            merge(&base, &ours, &theirs),
            Err(vec![
                "old 0.1.0: ours took it out of the lock, and theirs changed it".to_owned()
            ])
        );
        assert_eq!(
            merge(&base, &theirs, &ours),
            Err(vec![
                "old 0.1.0: theirs took it out of the lock, and ours changed it".to_owned()
            ])
        );
    }

    /// Verifies: REQ-CI-511. Technique: partition. Oracle: specification.
    #[test]
    fn a_dependency_on_a_package_the_merge_took_out_is_a_conflict() {
        let base = lock(&[("a", "1.0.0", &[]), ("old", "0.1.0", &[])]);
        let ours = lock(&[("a", "1.0.0", &[])]);
        let theirs = lock(&[("a", "1.0.0", &["old"]), ("old", "0.1.0", &[])]);
        assert_eq!(
            merge(&base, &ours, &theirs),
            Err(vec![
                "a 1.0.0: it depends on old 0.1.0, which the merged lock no longer holds"
                    .to_owned()
            ])
        );
    }

    /// Verifies: REQ-CI-511. Technique: decision-table. Oracle: specification.
    #[test]
    fn dependencies_merge_as_sets_and_checksums_as_values() {
        let base = lock(&[
            ("a", "1.0.0", &["b", "c"]),
            ("b", "1", &[]),
            ("c", "1", &[]),
            ("d", "1", &[]),
        ]);
        let ours = lock(&[
            ("a", "1.0.0", &["c", "d"]),
            ("b", "1", &[]),
            ("c", "1", &[]),
            ("d", "1", &[]),
        ]);
        let theirs = lock(&[
            ("a", "1.0.0", &["b"]),
            ("b", "1", &[]),
            ("c", "1", &[]),
            ("d", "1", &[]),
        ]);
        assert_eq!(
            merge(&base, &ours, &theirs),
            Ok(lock(&[
                ("a", "1.0.0", &["d"]),
                ("b", "1", &[]),
                ("c", "1", &[]),
                ("d", "1", &[])
            ]))
        );
        let changed = |checksum: &str| {
            base.replace(
                "checksum = \"a1.0.0\"",
                &format!("checksum = \"{checksum}\""),
            )
        };
        assert_eq!(
            merge(&base, &changed("x"), &changed("y")),
            Err(vec![
                "a 1.0.0: both sides changed its checksum, differently".to_owned()
            ])
        );
        assert_eq!(merge(&base, &changed("x"), &base), Ok(changed("x")));
    }

    /// Verifies: REQ-CI-511. Technique: partition. Oracle: specification.
    #[test]
    fn dependencies_each_side_added_to_one_package_are_both_kept() {
        // The fold of 2026-12-22: both sides gave the fuzz targets' package
        // a dependency of its own, and a merge that took one side's block
        // lost the other's, which `--locked` then refused.
        let base = lock(&[("fuzz", "0.1.0", &["x"]), ("x", "1", &[])]);
        let ours = lock(&[
            ("fuzz", "0.1.0", &["polkit-agent-model", "x"]),
            ("polkit-agent-model", "0.1.0", &[]),
            ("x", "1", &[]),
        ]);
        let theirs = lock(&[
            ("fuzz", "0.1.0", &["x", "yaml"]),
            ("x", "1", &[]),
            ("yaml", "0.1.0", &[]),
        ]);
        assert_eq!(
            merge(&base, &ours, &theirs),
            Ok(lock(&[
                ("fuzz", "0.1.0", &["polkit-agent-model", "x", "yaml"]),
                ("polkit-agent-model", "0.1.0", &[]),
                ("x", "1", &[]),
                ("yaml", "0.1.0", &[]),
            ]))
        );
    }

    /// Verifies: REQ-CI-511. Technique: partition. Oracle: specification.
    #[test]
    fn a_package_both_added_is_one_and_its_dependencies_both_sides_gave() {
        let base = lock(&[("x", "1", &[])]);
        let ours = lock(&[("n", "1", &["x"]), ("x", "1", &[])]);
        let theirs = lock(&[("n", "1", &[]), ("x", "1", &[])]);
        assert_eq!(merge(&base, &ours, &theirs), Ok(ours.clone()));
    }

    #[test]
    fn one_version_from_two_sources_is_named_with_its_source() {
        let text = format!(
            "{HEAD}[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\n \"x 1.0.0 (git+https://example.invalid/x)\",\n \"x 1.0.0 ({REGISTRY})\",\n]\n\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"git+https://example.invalid/x\"\n\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"{REGISTRY}\"\n"
        );
        let lock = read(&text).expect("read");
        assert_eq!(written(&lock), text);
    }

    #[test]
    fn what_is_no_lock_is_refused_with_why() {
        assert!(matches!(
            read(&format!("{HEAD}[[metadata]]\n")),
            Err(Error::Unread(_))
        ));
        assert_eq!(
            read("version = 4\nname = \"x\"\n"),
            Err(Error::Head {
                line: 2,
                text: "name = \"x\"".to_owned()
            })
        );
        let twice = lock(&[("a", "1", &[]), ("a", "1", &[])]);
        assert_eq!(read(&twice), Err(Error::Twice("a 1".to_owned())));
        let unresolved = lock(&[("a", "1", &["b"])]);
        assert_eq!(
            read(&unresolved),
            Err(Error::Unresolved {
                package: "a 1".to_owned(),
                named: "b".to_owned(),
            })
        );
        assert_eq!(
            Error::Unresolved {
                package: "a 1".to_owned(),
                named: "b".to_owned(),
            }
            .to_string(),
            "a 1 depends on \"b\", which names no one package of the lock"
        );
        assert_eq!(
            read(HEAD).map(|lock| (lock.head, lock.packages.len())),
            Ok((HEAD.to_owned(), 0))
        );
    }

    #[test]
    fn a_field_cargo_would_escape_is_refused_and_not_written_unread() {
        let quoted = format!("{HEAD}[[package]]\nname = \"a\\\"b\"\nversion = \"1\"\n");
        let refused = read(&quoted).expect_err("refused");
        assert_eq!(
            refused,
            Error::Unwritable {
                package: "a\"b 1".to_owned(),
                text: "a\"b".to_owned(),
            }
        );
        assert_eq!(
            refused.to_string(),
            "a\"b 1 holds \"a\\\"b\", which Cargo writes in no lock"
        );
        let spaced = format!("{HEAD}[[package]]\nname = \"a\"\nversion = \"1 (x)\"\n");
        assert!(matches!(read(&spaced), Err(Error::Unwritable { .. })));
        let sourced = lock(&[("a", "1", &[])]).replace("crates.io-index", "crates.io\\\\index");
        assert!(matches!(read(&sourced), Err(Error::Unwritable { .. })));
    }

    /// Verifies: REQ-CI-511. Technique: partition. Oracle: specification.
    #[test]
    fn versions_equal_to_semantic_versioning_but_written_apart_are_two_packages() {
        let lock = read(&lock(&[("a", "1.02.0", &[]), ("a", "1.2.0", &[])])).expect("read");
        assert_eq!(lock.packages.len(), 2);
        assert_eq!(read(&written(&lock)), Ok(lock));
    }

    #[test]
    fn versions_are_in_semantic_versioning_s_order() {
        assert_eq!(semantic("0.9.0", "0.10.0"), Ordering::Less);
        assert_eq!(semantic("1.0.0-alpha", "1.0.0"), Ordering::Less);
        assert_eq!(semantic("1.0.0", "1.0.0-alpha"), Ordering::Greater);
        assert_eq!(
            semantic("1.0.0-alpha.1", "1.0.0-alpha.beta"),
            Ordering::Less
        );
        assert_eq!(semantic("1.0.0-beta", "1.0.0-alpha"), Ordering::Greater);
        assert_eq!(semantic("1.0.0-beta", "1.0.0-1"), Ordering::Greater);
        assert_eq!(semantic("1.0.0-beta.2", "1.0.0-beta.11"), Ordering::Less);
        assert_eq!(semantic("1.0.0-alpha", "1.0.0-alpha.1"), Ordering::Less);
        assert_eq!(semantic("1.0.0-rc.1", "1.0.0-rc.1"), Ordering::Equal);
        assert_eq!(
            semantic("1.2.3+spec-1.1.0", "1.2.3+spec-1.0.0"),
            Ordering::Greater
        );
    }

    /// A lock of `packages`, each a name and a version of three names and
    /// two versions, each depending on the packages before it that `mask`
    /// picks.
    fn generated(packages: &std::collections::BTreeSet<(u8, u8)>, mask: u64) -> String {
        let ids: Vec<(String, String)> = packages
            .iter()
            .map(|(name, version)| {
                (
                    ["a", "b", "c"][usize::from(*name)].to_owned(),
                    ["1.0.0", "2.0.0"][usize::from(*version)].to_owned(),
                )
            })
            .collect();
        let dependencies: Vec<Vec<String>> = (0..ids.len())
            .map(|at| {
                (0..at)
                    .filter(|before| mask >> ((at * 6 + before) % 64) & 1 == 1)
                    .map(|before| format!("{} {}", ids[before].0, ids[before].1))
                    .collect()
            })
            .collect();
        let named: Vec<Vec<&str>> = dependencies
            .iter()
            .map(|names| names.iter().map(String::as_str).collect())
            .collect();
        let packages: Vec<(&str, &str, &[&str])> = ids
            .iter()
            .zip(&named)
            .map(|((name, version), names)| (name.as_str(), version.as_str(), names.as_slice()))
            .collect();
        lock(&packages)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-511. Technique: property. Oracle: specification.
        #[test]
        fn a_lock_side_left_as_the_base_takes_the_other_lock_whole(
            base in proptest::collection::btree_set((0_u8..3, 0_u8..2), 0..6),
            other in proptest::collection::btree_set((0_u8..3, 0_u8..2), 0..6),
            base_mask in any::<u64>(),
            other_mask in any::<u64>(),
        ) {
            let (base, other) = (generated(&base, base_mask), generated(&other, other_mask));
            let whole = written(&read(&other).expect("generated"));
            prop_assert_eq!(merge(&base, &base, &other), Ok(whole.clone()));
            prop_assert_eq!(merge(&base, &other, &base), Ok(whole));
        }

        #[test]
        fn any_text_is_read_or_refused_without_a_panic(text in "(\\[\\[package\\]\\]\n|name = \"[a-c]\"\n|version = \"[12]\"\n|dependencies = \\[\n|\n| \"[a-c]\",\n|\\]\n){0,24}") {
            if let Ok(lock) = read(&text) {
                let again = read(&written(&lock)).expect("what is written is read");
                prop_assert_eq!(again.packages, lock.packages);
            }
        }
    }
}
