// SPDX-License-Identifier: Apache-2.0

//! The reader of a manifest, and the lock's one reader (`atomos_cargo::lock`),
//! held to Cargo's own reading
//! of the same files, field by field.
//!
//! The oracle is Cargo itself: `tests/fixtures/workspace` is a workspace of
//! two members with what Cargo printed for it beside it, kept unchanged, so
//! that no test starts Cargo (§3). `workspace.toml`, `a.toml` and `b.toml`
//! were laid as `Cargo.toml`, `crates/a/Cargo.toml` and
//! `crates/b/Cargo.toml`, with an empty file at each target's path;
//! `lock.toml` is the `Cargo.lock` that `cargo generate-lockfile --offline`
//! wrote for them, and `metadata.json` what `cargo metadata --format-version
//! 1 --offline --locked` printed (cargo 1.101.0, 2026-12-25), with a Cargo
//! home holding only the four crates the lock pins. The files are named
//! apart from Cargo's, so that no tool over the repository's manifests
//! takes them for a crate of the workspace.
//!
//! The workspace has each form the readers know: a dependency from the
//! workspace by its path, one renamed by the workspace (`deflate-old`, the
//! older of two versions of one crate, so that the lock names its
//! dependencies by name and version), a development and a build
//! dependency, a `[lib]`, two `[[bin]]` targets, and a program's facts in
//! all three of their forms.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_cargo::lock::{self, Lock};
use atomos_cargo_workspace::manifest::{self, Fact, Manifest};
use atomos_json::Value;

/// The workspace's manifest.
const WORKSPACE: &str = include_str!("fixtures/workspace/workspace.toml");

/// Each member's folder and manifest.
const MEMBERS: [(&str, &str); 2] = [
    ("crates/a", include_str!("fixtures/workspace/a.toml")),
    ("crates/b", include_str!("fixtures/workspace/b.toml")),
];

/// The lock Cargo wrote.
const LOCK: &str = include_str!("fixtures/workspace/lock.toml");

/// What `cargo metadata` printed.
const METADATA: &str = include_str!("fixtures/workspace/metadata.json");

/// A package as both name it: name, version and source, none for a path.
type Key = (String, String, Option<String>);

/// What Cargo printed, read.
fn metadata() -> Value {
    atomos_json::from_str(METADATA)
        .unwrap_or_else(|error| panic!("metadata.json: {}", atomos_error::said(&error)))
}

/// The entries of `value`'s `key`, an array.
fn items<'v>(value: &'v Value, key: &str) -> &'v [Value] {
    value[key]
        .as_array()
        .map_or_else(|| panic!("{key} is no array in {value}"), Vec::as_slice)
}

/// The string `value`'s `key` holds.
fn text<'v>(value: &'v Value, key: &str) -> &'v str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is no string in {value}"))
}

/// A package of Cargo's by its key.
fn key_of(package: &Value) -> Key {
    (
        text(package, "name").to_owned(),
        text(package, "version").to_owned(),
        package["source"].as_str().map(str::to_owned),
    )
}

/// A package of the lock by its key.
fn pinned(package: &lock::Package) -> Key {
    (
        package.name.clone(),
        package.version.clone(),
        package.source.clone(),
    )
}

/// Cargo's packages by their ids.
fn by_id(metadata: &Value) -> BTreeMap<&str, &Value> {
    items(metadata, "packages")
        .iter()
        .map(|package| (text(package, "id"), package))
        .collect()
}

/// `path`, absolute as Cargo prints it, below the workspace's root.
fn below_root(metadata: &Value, path: &str) -> PathBuf {
    Path::new(path)
        .strip_prefix(text(metadata, "workspace_root"))
        .map_or_else(
            |_| panic!("{path} is not below the workspace's root"),
            Path::to_path_buf,
        )
}

/// The folder of Cargo's package, below the workspace's root.
fn folder(metadata: &Value, package: &Value) -> PathBuf {
    below_root(metadata, text(package, "manifest_path"))
        .parent()
        .map_or_default(Path::to_path_buf)
}

/// A fact as Cargo's metadata holds it, in the reader's form.
fn fact(value: &Value) -> Fact {
    match value {
        Value::String(said) => Fact::Text(said.clone()),
        Value::Bool(truth) => Fact::Truth(*truth),
        Value::Array(said) => Fact::Texts(
            said.iter()
                .map(|item| {
                    item.as_str()
                        .unwrap_or_else(|| panic!("{item} is no string"))
                        .to_owned()
                })
                .collect(),
        ),
        other => panic!("{other} is of no fact's form"),
    }
}

/// The fixture's lock, read.
fn read_lock() -> Lock {
    lock::read(LOCK).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The manifest `text`, read.
fn read_manifest(text: &str) -> Manifest {
    manifest::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-DEP-2, decision 0159. Technique: differential. Oracle: reference.
/// The lock is read as Cargo reads it -- every package it pins, by name,
/// version and source, and what each depends on -- so that an epoch takes
/// in exactly the crates a build links: held to Cargo's own resolution of
/// the same lock, `cargo metadata`'s packages and its resolve's nodes kept
/// beside the fixture; the members are the packages without a source.
#[test]
fn the_lock_pins_the_packages_and_edges_cargo_resolves_from_it() {
    let lock = read_lock();
    let metadata = metadata();
    let packages = by_id(&metadata);
    let keys: BTreeMap<&str, Key> = packages
        .iter()
        .map(|(id, package)| (*id, key_of(package)))
        .collect();
    let key = |id: &Value| {
        let id = id.as_str().unwrap_or_default();
        keys.get(id)
            .cloned()
            .unwrap_or_else(|| panic!("{id} is no package of Cargo's"))
    };
    assert_eq!(
        lock.packages.iter().map(pinned).collect::<BTreeSet<_>>(),
        keys.values().cloned().collect::<BTreeSet<_>>(),
        "the packages the lock pins"
    );
    assert_eq!(lock.packages.len(), keys.len(), "each pinned once");
    let nodes = items(&metadata["resolve"], "nodes");
    assert_eq!(nodes.len(), lock.packages.len());
    for node in nodes {
        let of = key(&node["id"]);
        let package = lock
            .packages
            .iter()
            .find(|package| pinned(package) == of)
            .unwrap_or_else(|| panic!("{of:?} is not in the lock"));
        let read: BTreeSet<Key> = package
            .dependencies
            .iter()
            .map(|dependency| {
                let at = lock
                    .resolve(dependency)
                    .unwrap_or_else(|| panic!("{dependency:?} of {of:?} is no one package"));
                pinned(&lock.packages[at])
            })
            .collect();
        let resolved: BTreeSet<Key> = items(node, "dependencies").iter().map(key).collect();
        assert_eq!(read, resolved, "what {of:?} depends on");
    }
    let members: BTreeSet<Key> = items(&metadata, "workspace_members")
        .iter()
        .map(key)
        .collect();
    assert_eq!(
        lock.packages
            .iter()
            .filter(|package| package.source.is_none())
            .map(pinned)
            .collect::<BTreeSet<_>>(),
        members,
        "the workspace's members"
    );
    // Cargo writes a checksum for each crate of a registry, and none for a
    // member.
    assert!(
        lock.packages
            .iter()
            .all(|package| package.source.is_some() == package.checksum.is_some()),
        "{lock:?}"
    );
    // The partition the fixture is for: a dependency named by name and
    // version, since two versions of one crate are locked.
    assert!(
        lock.packages
            .iter()
            .flat_map(|package| &package.dependencies)
            .any(|dependency| dependency == "miniz_oxide 0.8.9"),
        "{lock:?}"
    );
}

/// Verifies: REQ-DEP-2, decision 0159. Technique: differential. Oracle: reference.
/// A workspace's manifest says its members, where each crate it gives a
/// path is, and the package each name it renames is, as Cargo reads them:
/// held to `cargo metadata`'s members' folders, and each dependency's
/// `path` and `rename` as the members take them from the workspace.
#[test]
fn the_workspace_s_manifest_says_the_members_places_and_packages_cargo_reads() {
    let root = read_manifest(WORKSPACE);
    let metadata = metadata();
    let packages = by_id(&metadata);
    let members: BTreeSet<PathBuf> = items(&metadata, "workspace_members")
        .iter()
        .map(|id| folder(&metadata, packages[id.as_str().unwrap_or_default()]))
        .collect();
    assert_eq!(
        root.members
            .iter()
            .map(PathBuf::from)
            .collect::<BTreeSet<_>>(),
        members
    );
    let mut places = BTreeMap::new();
    let mut renamed = BTreeMap::new();
    for member in items(&metadata, "workspace_members") {
        let package = packages[member.as_str().unwrap_or_default()];
        for dependency in items(package, "dependencies") {
            let name = text(dependency, "name").to_owned();
            let linked = dependency["rename"].as_str().map(str::to_owned);
            if let Some(path) = dependency["path"].as_str() {
                places.insert(
                    linked.clone().unwrap_or_else(|| name.clone()),
                    below_root(&metadata, path),
                );
            }
            if let Some(linked) = linked {
                renamed.insert(linked, name);
            }
        }
    }
    assert_eq!(root.places, places, "where each crate of a path is");
    assert_eq!(root.packages, renamed, "the package each renamed one is");
    assert_eq!(
        root.name, None,
        "the workspace's own manifest builds nothing"
    );
}

/// Verifies: REQ-DEP-2, decision 0159. Technique: differential. Oracle: reference.
/// A member's manifest says its package's name, its `[[bin]]` targets,
/// the root of its library, what a build of it links and the facts it declares of its program, as
/// Cargo reads them -- the crates linked by the name they are linked under,
/// each the package the workspace names: held to `cargo metadata`'s
/// package of each folder, its name, its targets of kind `bin`, the
/// `src_path` of its target of kind `lib`, its
/// dependencies of no kind (the normal ones) by their `rename` or `name`,
/// and `[package.metadata.atomos]` as `metadata.atomos`.
#[test]
fn each_member_s_manifest_says_what_cargo_reads_of_its_package() {
    let root = read_manifest(WORKSPACE);
    let metadata = metadata();
    for (folder_of, text_of) in MEMBERS {
        let manifest = read_manifest(text_of);
        let package = items(&metadata, "packages")
            .iter()
            // A member is a package without a source; a crate of a
            // registry lies outside the workspace's root.
            .filter(|package| package["source"].is_null())
            .find(|package| folder(&metadata, package) == Path::new(folder_of))
            .unwrap_or_else(|| panic!("Cargo has no package in {folder_of}"));
        assert_eq!(manifest.name.as_deref(), Some(text(package, "name")));
        let binaries: BTreeSet<&str> = items(package, "targets")
            .iter()
            .filter(|target| items(target, "kind").iter().any(|kind| kind == "bin"))
            .map(|target| text(target, "name"))
            .collect();
        assert_eq!(
            manifest
                .binaries
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            binaries,
            "{folder_of}'s programs"
        );
        for library in items(package, "targets")
            .iter()
            .filter(|target| items(target, "kind").iter().any(|kind| kind == "lib"))
        {
            assert_eq!(
                Path::new(folder_of).join(manifest.library_root()),
                below_root(&metadata, text(library, "src_path")),
                "{folder_of}'s library"
            );
        }
        let normal: Vec<&Value> = items(package, "dependencies")
            .iter()
            .filter(|dependency| dependency["kind"].is_null())
            .collect();
        let linked: BTreeSet<&str> = normal
            .iter()
            .map(|dependency| {
                dependency["rename"]
                    .as_str()
                    .unwrap_or_else(|| text(dependency, "name"))
            })
            .collect();
        assert_eq!(
            manifest
                .linked
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            linked,
            "what {folder_of} links"
        );
        for dependency in normal {
            let name = dependency["rename"]
                .as_str()
                .unwrap_or_else(|| text(dependency, "name"));
            assert_eq!(root.package(name), text(dependency, "name"));
        }
        let facts: BTreeMap<String, Fact> = package["metadata"]["atomos"]
            .as_object()
            .map_or_default(|facts| {
                facts
                    .iter()
                    .map(|(key, value)| (key.clone(), fact(value)))
                    .collect()
            });
        assert_eq!(manifest.program, facts, "{folder_of}'s program");
    }
    // The partitions the fixture is for: two programs, a renamed crate, a
    // fact of each form.
    let a = read_manifest(MEMBERS[0].1);
    assert_eq!(a.binaries.len(), 2);
    assert_eq!(root.package("deflate-old"), "miniz_oxide");
    assert!(
        matches!(a.program.get("summary"), Some(Fact::Text(_)))
            && matches!(a.program.get("confined"), Some(Fact::Truth(true)))
            && matches!(a.program.get("paths"), Some(Fact::Texts(paths)) if paths.len() == 2),
        "{:?}",
        a.program
    );
}
