// SPDX-License-Identifier: Apache-2.0

//! The programs a release ships, read from the tree: each asset of
//! `atomos-cli`'s Debian package under `target/release/`, with the package
//! of the workspace that builds it -- a `[[bin]]` of its manifest, or its
//! `src/main.rs` where it names none.
//!
//! The `deps` stage holds each of their graphs, as a release builds it --
//! no development dependency, the default features, the target the
//! release is built for -- to the features no shipped program may turn on
//! (`ci/deny-shipped.toml`): clap's `color`, so that `atomos-output`'s
//! `NO_COLOR` and `TERM=dumb` are the one colour policy and `--help` is
//! plain text (decision 0156).

use std::collections::BTreeMap;

use atomos_conformance::Tree;
use atomos_conformance::manifests::toml_of;

/// The manifest whose Debian package says what a release ships.
pub const CLI: &str = "crates/atomos-cli/Cargo.toml";

/// Where a release's programs are built.
const RELEASE: &str = "target/release/";

/// A program a release ships.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Shipped {
    /// The package that builds it.
    pub package: String,
    /// The package's manifest, from the root.
    pub manifest: String,
    /// The program's name.
    pub program: String,
}

/// The rule the shipped programs are read for: decision 0156's.
const RULE: &str = "decision 0156";

/// Why the programs a release ships could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unshipped {
    /// A manifest could not be read.
    #[error("{0}")]
    Unread(String),
    /// An asset names a program no package builds.
    #[error("the Debian package ships {0}, which no package of the workspace builds")]
    Unbuilt(String),
    /// The assets name no program.
    #[error("the Debian package's assets name no program the workspace builds")]
    Nothing,
}

/// Every program the Debian package of `tree` ships, in its assets' order.
///
/// # Errors
///
/// A manifest is no TOML, an asset names a program no package builds, or
/// the assets name none.
pub fn programs(tree: &Tree) -> Result<Vec<Shipped>, Unshipped> {
    // Each program the workspace builds, with its package and manifest.
    let mut built: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (path, _) in tree.under(&["crates/"]) {
        // A crate's own manifest, flat or under its place; never one of a
        // fixture beneath it.
        let Some(directory) = atomos_conformance::domains::in_crate(path)
            .filter(|krate| krate.within == "Cargo.toml")
            .map(|krate| krate.directory)
        else {
            continue;
        };
        let manifest =
            toml_of(tree, path, RULE).map_err(|unread| Unshipped::Unread(unread.message))?;
        let Some(package) = manifest
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        let mut names: Vec<&str> = manifest
            .get("bin")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|target| target.get("name").and_then(toml::Value::as_str))
            .collect();
        if names.is_empty() && tree.file(&format!("{directory}/src/main.rs")).is_some() {
            names.push(package);
        }
        for name in names {
            built.insert(name.to_owned(), (package.to_owned(), path.to_owned()));
        }
    }
    let cli = toml_of(tree, CLI, RULE).map_err(|unread| Unshipped::Unread(unread.message))?;
    let assets = cli
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("deb"))
        .and_then(|deb| deb.get("assets"))
        .and_then(toml::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut shipped = Vec::new();
    for asset in assets {
        let source = match asset {
            toml::Value::Array(fields) => fields.first().and_then(toml::Value::as_str),
            toml::Value::Table(fields) => fields.get("source").and_then(toml::Value::as_str),
            _ => None,
        }
        .unwrap_or_default();
        let Some(name) = source
            .strip_prefix(RELEASE)
            .filter(|name| !name.contains('/'))
        else {
            continue;
        };
        let (package, manifest) = built
            .get(name)
            .ok_or_else(|| Unshipped::Unbuilt(source.to_owned()))?;
        shipped.push(Shipped {
            package: package.clone(),
            manifest: manifest.clone(),
            program: name.to_owned(),
        });
    }
    if shipped.is_empty() {
        return Err(Unshipped::Nothing);
    }
    Ok(shipped)
}

/// The packages of `shipped`, each once, with its manifest, in order.
#[must_use]
pub fn packages(shipped: &[Shipped]) -> Vec<(&str, &str)> {
    let mut packages: Vec<(&str, &str)> = shipped
        .iter()
        .map(|program| (program.package.as_str(), program.manifest.as_str()))
        .collect();
    packages.sort_unstable();
    packages.dedup();
    packages
}

#[cfg(test)]
mod tests {
    use atomos_conformance::Tree;

    use super::{CLI, Shipped, Unshipped, packages, programs};

    /// A tree of the CLI's manifest, whose Debian package's assets are
    /// `assets`, and `others`.
    fn tree(assets: &str, others: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        tree.insert(
            CLI,
            format!("[package]\nname = \"atomos-cli\"\n\n[[bin]]\nname = \"atomos\"\n\n[package.metadata.deb]\nassets = {assets}\n"),
        );
        for (path, text) in others {
            tree.insert(*path, *text);
        }
        tree
    }

    #[test]
    fn a_release_ships_the_programs_its_package_names() {
        // Partition: a [[bin]], a program of its src/main.rs, an asset as a
        // table, an asset that is no program, an asset of neither form;
        // the order is the assets'.
        let tree = tree(
            "[[\"target/release/atomos\", \"usr/bin/\", \"755\"], { source = \"target/release/atomos-init\" }, [\"README.md\", \"usr/share/doc/\"], [\"target/release/x/y\", \"usr/lib/\"], \"target/release/atomos\"]",
            &[
                (
                    "crates/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n",
                ),
                ("crates/atomos-init/src/main.rs", "fn main() {}\n"),
                (
                    "crates/atomos-lib/Cargo.toml",
                    "[package]\nname = \"atomos-lib\"\n",
                ),
                ("crates/atomos-lib/tests/fixture/Cargo.toml", "not read"),
                ("crates/atomos-anonymous/Cargo.toml", "[lib]\n"),
            ],
        );
        let shipped = programs(&tree).expect("read");
        let said: Vec<(&str, &str, &str)> = shipped
            .iter()
            .map(|program| {
                (
                    program.package.as_str(),
                    program.manifest.as_str(),
                    program.program.as_str(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("atomos-cli", CLI, "atomos"),
                (
                    "atomos-init",
                    "crates/atomos-init/Cargo.toml",
                    "atomos-init"
                )
            ]
        );
        assert_eq!(packages(&shipped).len(), 2);
    }

    /// Verifies: decision 0156, roadmap M3.82. Technique: partition (a
    /// program under a flat domain, one under a component, a fixture's
    /// manifest beneath a crate). Oracle: specification (the package that
    /// builds a program is a crate's, wherever the crate lies).
    /// After the move, a program's package is found under its place, with
    /// its manifest's path there, as it is found flat.
    #[test]
    fn a_program_s_package_is_found_under_its_place() {
        let tree = tree(
            "[[\"target/release/atomos-init\", \"usr/bin/\"], [\"target/release/atomos-clocks\", \"usr/bin/\"]]",
            &[
                (
                    "crates/machine/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n",
                ),
                ("crates/machine/atomos-init/src/main.rs", "fn main() {}\n"),
                (
                    "crates/desktop/apps/clocks/atomos-clocks/Cargo.toml",
                    "[package]\nname = \"atomos-clocks\"\n\n[[bin]]\nname = \"atomos-clocks\"\n",
                ),
                (
                    "crates/desktop/apps/clocks/atomos-clocks/tests/fixture/Cargo.toml",
                    "not read",
                ),
            ],
        );
        assert_eq!(
            programs(&tree).expect("read"),
            [
                Shipped {
                    package: "atomos-init".to_owned(),
                    manifest: "crates/machine/atomos-init/Cargo.toml".to_owned(),
                    program: "atomos-init".to_owned(),
                },
                Shipped {
                    package: "atomos-clocks".to_owned(),
                    manifest: "crates/desktop/apps/clocks/atomos-clocks/Cargo.toml".to_owned(),
                    program: "atomos-clocks".to_owned(),
                },
            ]
        );
    }

    /// Verifies: REQ-DEP-8. Technique: partition. Oracle: specification.
    #[test]
    fn what_cannot_be_shipped_is_said() {
        assert_eq!(
            programs(&tree(
                "[[\"target/release/atomos-gone\", \"usr/bin/\"]]",
                &[]
            )),
            Err(Unshipped::Unbuilt("target/release/atomos-gone".to_owned()))
        );
        assert_eq!(programs(&tree("[]", &[])), Err(Unshipped::Nothing));
        assert_eq!(
            programs(&Tree::new()),
            Err(Unshipped::Unread(format!("{CLI} is not there")))
        );
        assert!(programs(&tree("[]", &[("crates/atomos-a/Cargo.toml", "[package\n")])).is_err());
    }
}
