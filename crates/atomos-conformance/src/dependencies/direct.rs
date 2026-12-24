// SPDX-License-Identifier: Apache-2.0

//! What the workspace depends on directly: the members' and the fuzz
//! targets' manifests read for the packages they declare that are no crate
//! of ours, and the kind of table each is declared in. What each resolves
//! to and brings is the lock's ([`crate::lock`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::Tree;
use crate::manifests::{self, toml_of};

/// The workspace's lock.
pub(super) const LOCK: &str = "Cargo.lock";

/// The fuzz targets' lock.
pub(super) const FUZZ_LOCK: &str = "fuzz/Cargo.lock";

/// The fuzz targets' manifest.
pub(super) const FUZZ: &str = "fuzz/Cargo.toml";

/// The kind of table a dependency is declared in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Kind {
    /// `[dependencies]`: built into the crate.
    Normal,
    /// `[build-dependencies]`: run by its build script alone.
    Build,
    /// `[dev-dependencies]`: its tests', examples' and benchmarks' alone.
    Development,
}

impl Kind {
    /// The table of a manifest that declares a dependency of this kind.
    pub(super) fn table(self) -> &'static str {
        match self {
            Self::Normal => "dependencies",
            Self::Build => "build-dependencies",
            Self::Development => "dev-dependencies",
        }
    }
}

/// Every kind, in the order a manifest lists its tables.
const KINDS: [Kind; 3] = [Kind::Normal, Kind::Development, Kind::Build];

/// A direct dependency of the workspace or of the fuzz targets: the
/// package's name, and each crate of ours that declares it, by its package
/// name, with the kinds it declares it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Direct {
    /// The package depended on.
    pub(super) name: String,
    /// Each crate of ours that declares it, with the kinds.
    pub(super) users: BTreeMap<String, BTreeSet<Kind>>,
}

impl Direct {
    /// Whether a member of the workspace builds it into its code: a normal
    /// dependency of a member. The fuzz targets are built for development
    /// alone, whatever their table says.
    pub(super) fn linked(&self, fuzz: &str) -> bool {
        self.users
            .iter()
            .any(|(user, kinds)| user != fuzz && kinds.contains(&Kind::Normal))
    }

    /// Whether a member of the workspace declares it, rather than the fuzz
    /// targets alone: the lock it is read in.
    pub(super) fn of_the_workspace(&self, fuzz: &str) -> bool {
        self.users.keys().any(|user| user != fuzz)
    }
}

/// The workspace's direct dependencies, read from the tree: the packages
/// each member's manifest and the fuzz targets' manifest declare that are
/// no crate of ours, by their package names -- a renamed one by its
/// `package` -- with the fuzz targets' package name. None where the root
/// manifest is no TOML: that is §5's finding, as is a member's manifest
/// that is none, which is passed over here.
pub(super) fn direct(tree: &Tree) -> Option<(Vec<Direct>, String)> {
    let root = toml_of(tree, manifests::ROOT, "").ok()?;
    let inherited = root
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table);
    let mut unread = Vec::new();
    let members = manifests::members(tree, &root, &mut unread);
    let mut manifests: Vec<(String, Option<&toml::Table>)> = members
        .values()
        .map(|member| (format!("{}/Cargo.toml", member.directory), inherited))
        .collect();
    // The fuzz targets are a workspace of their own: nothing inherited.
    manifests.push((FUZZ.to_owned(), None));
    let mut fuzz = String::from("atomos-fuzz");
    let mut found: BTreeMap<String, BTreeMap<String, BTreeSet<Kind>>> = BTreeMap::new();
    for (path, inherited) in manifests {
        let Ok(read) = toml_of(tree, &path, "") else {
            continue;
        };
        let user = manifests::package_name(&read).unwrap_or(&path).to_owned();
        if path == FUZZ {
            fuzz.clone_from(&user);
        }
        for kind in KINDS {
            for package in manifests::packages(&read, inherited, &[kind.table()]) {
                if members.contains_key(&package) || package == user {
                    continue;
                }
                found
                    .entry(package)
                    .or_default()
                    .entry(user.clone())
                    .or_default()
                    .insert(kind);
            }
        }
    }
    // A path dependency of the fuzz targets is a crate of ours: a member.
    found.retain(|name, _| !members.contains_key(name) && *name != fuzz);
    let direct = found
        .into_iter()
        .map(|(name, users)| Direct { name, users })
        .collect();
    Some((direct, fuzz))
}
