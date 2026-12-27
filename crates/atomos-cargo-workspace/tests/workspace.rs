// SPDX-License-Identifier: Apache-2.0

//! The reader of a manifest, and the lock's one reader (`atomos_cargo::lock`),
//! over this repository's own:
//! the root manifest, every member's, and both locks -- the workspace's and
//! the fuzz targets' -- read whole, and what they say of one another
//! agreeing, as Cargo wrote the locks from the manifests.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_cargo::lock::{self, Lock};
use atomos_cargo_workspace::manifest::{self, Manifest};
use atomos_cargo_workspace::members;

/// The workspace's manifest.
const ROOT_MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");

/// The workspace's lock.
const LOCK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");

/// The fuzz targets' lock.
const FUZZ_LOCK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/Cargo.lock");

/// The folder of the members, every one of which is beneath it (§5d rule
/// 2), named rather than the repository's root, so that a change to a
/// member's manifest tests this (M0.27).
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// The workspace's folder, the members' folder's parent: the root the
/// members are read from, beneath which nothing but the files named above
/// is read.
fn root() -> &'static Path {
    Path::new(CRATES)
        .parent()
        .expect("the members' folder is beneath the root")
}

/// The file at `path`.
fn file(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// The lock at `path`, read.
fn lock_at(path: &Path) -> Lock {
    lock::read(&file(path))
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// The manifest at `path`, read.
fn manifest_at(path: &Path) -> Manifest {
    manifest::read(&file(path))
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// Verifies: REQ-DEP-2, decision 0159. Technique: scenario. Oracle: invariant.
/// Every manifest and lock of the repository is read by the one reader of
/// each, whole, so that an epoch takes in exactly the crates a build links;
/// held to the invariants of Cargo's lock -- every member is pinned as a
/// package without a source, and nothing else is; every dependency the lock
/// names is one package of it; and every crate a member links is among what
/// its package depends on -- with the workspace's places each a member's
/// folder.
#[test]
fn the_repository_s_manifests_and_locks_read_whole_and_agree() {
    let workspace = manifest_at(Path::new(ROOT_MANIFEST));
    let members = members::found(root(), &workspace)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        members.contains(&PathBuf::from("crates/atomos-cargo")),
        "{members:?}"
    );
    let lock = lock_at(Path::new(LOCK));
    let mut names = BTreeSet::new();
    for folder in &members {
        // Every member is a folder of crates/ (§5d rule 2).
        assert!(
            folder.starts_with("crates"),
            "{} is no folder of crates/",
            folder.display()
        );
        let path = root().join(folder).join("Cargo.toml");
        let member = manifest_at(&path);
        let name = member
            .name
            .unwrap_or_else(|| panic!("{} names no package", path.display()));
        let package = lock
            .packages
            .iter()
            .find(|package| package.name == name && package.source.is_none())
            .unwrap_or_else(|| panic!("{name} is not pinned as a member"));
        let depends_on: BTreeSet<&str> = package
            .dependencies
            .iter()
            .map(|dependency| {
                let at = lock
                    .resolve(dependency)
                    .unwrap_or_else(|| panic!("{dependency:?} of {name} is no one package"));
                lock.packages[at].name.as_str()
            })
            .collect();
        for linked in &member.linked {
            let linked = workspace.package(linked);
            assert!(
                depends_on.contains(linked),
                "{name} links {linked}, which its package in the lock does not depend on"
            );
        }
        names.insert(name);
    }
    assert_eq!(
        lock.packages
            .iter()
            .filter(|package| package.source.is_none())
            .map(|package| package.name.clone())
            .collect::<BTreeSet<_>>(),
        names,
        "the members are the lock's packages without a source"
    );
    for place in workspace.places.values() {
        assert!(
            members.contains(place),
            "{} is no member's folder",
            place.display()
        );
    }
    let fuzz = lock_at(Path::new(FUZZ_LOCK));
    for of in [&lock, &fuzz] {
        for package in &of.packages {
            for dependency in &package.dependencies {
                assert!(
                    of.resolve(dependency).is_some(),
                    "{dependency:?} of {} is no one package",
                    package.name
                );
            }
        }
    }
}
