// SPDX-License-Identifier: Apache-2.0

//! Another's code is a dependency as published, or adopted under `crates/`:
//! there is no third way (CONTRIBUTING §5d rule 47, decision 0149).
//!
//! A crate can be put in place of a registry's in three ways, and each is
//! refused where it is written:
//!
//! - a `[patch]` or `[replace]` table of either manifest, in any spelling
//!   TOML allows -- a quoted key, a dotted one, a header with spaces in
//!   it -- as the manifests are parsed, not searched;
//! - a configuration Cargo reads (`.cargo/config.toml`, or `.cargo/config`)
//!   anywhere in the tree, where any cargo run below it would take it,
//!   that holds anything but the keys the repository uses -- read by the
//!   one reader of Cargo's configuration, an allow-list
//!   ([`atomos_cargo::configuration::read`]), so that a `[patch]`, a `paths`
//!   override, a `[source]` replacement and an `include` of another file
//!   that says them are refused as any key Cargo learns later is;
//! - and whatever comes through all the same: a package of either graph
//!   that comes from no registry and is not both a member of the workspace
//!   and a crate under `crates/` -- nor the fuzz targets' own package.
//!   `cargo deny` refuses an unknown registry or Git source, but not a
//!   path. Cargo makes every path dependency inside the workspace's
//!   directory a member, so membership alone would let a copy kept
//!   anywhere in the tree in; a crate under `crates/` that the workspace
//!   excludes is refused as any other.

use std::collections::BTreeSet;
use std::path::Path;

use super::metadata::Metadata;

/// What a manifest may not hold at its top.
pub const MANIFEST_KEYS: [&str; 2] = ["patch", "replace"];

/// The keys of [`MANIFEST_KEYS`] the manifest `text` holds at its top, in
/// order; a text that is no TOML said as its one finding.
#[must_use]
pub fn refused(text: &str) -> Vec<String> {
    match text.parse::<toml::Table>() {
        Ok(table) => MANIFEST_KEYS
            .iter()
            .filter(|key| table.contains_key(**key))
            .map(|key| (*key).to_owned())
            .collect(),
        Err(error) => vec![format!("no TOML ({})", error.message().trim())],
    }
}

/// Whether `path`, from the root, is a configuration Cargo reads.
#[must_use]
pub fn is_configuration(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let directory = path
        .strip_suffix(name)
        .unwrap_or_default()
        .trim_end_matches('/');
    matches!(name, "config" | "config.toml") && directory.rsplit('/').next() == Some(".cargo")
}

/// `path` as the file system resolves it, or as given where it cannot.
fn real(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_owned())
        .to_string_lossy()
        .into_owned()
}

/// The manifests a package built from a path may have: the workspace's
/// members under `crates/` of `root`, and the fuzz targets' own package --
/// not the fuzz workspace's other members, which Cargo makes of any path
/// dependency beneath `fuzz/`.
#[must_use]
pub fn allowed(workspace: &Metadata, root: &Path) -> BTreeSet<String> {
    let under = format!("{}/", real(&root.join("crates")));
    let mut allowed: BTreeSet<String> = workspace
        .packages
        .iter()
        .filter(|package| workspace.is_member(&package.id))
        .map(|package| real(Path::new(&package.manifest_path)))
        .filter(|manifest| manifest.starts_with(&under))
        .collect();
    allowed.insert(real(&root.join("fuzz/Cargo.toml")));
    allowed
}

/// Each package of `metadata` built from a path whose manifest is none of
/// `allowed`, as `name version from manifest`.
#[must_use]
pub fn outsiders(metadata: &Metadata, allowed: &BTreeSet<String>) -> Vec<String> {
    metadata
        .packages
        .iter()
        .filter(|package| {
            package.source.is_none() && !allowed.contains(&real(Path::new(&package.manifest_path)))
        })
        .map(|package| {
            format!(
                "{} {} from {}",
                package.name, package.version, package.manifest_path
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use super::{allowed, is_configuration, outsiders, refused};
    use crate::deps::metadata::{Metadata, Package, Resolve};

    /// Verifies: REQ-CI-540, REQ-DEP-2. Technique: syntax. Oracle: specification.
    ///
    /// The fixed cases of `ci/published-or-adopted.py`: a manifest and the
    /// keys it must be refused for, in every spelling TOML allows.
    #[test]
    fn a_table_is_refused_in_every_spelling() {
        let cases: &[(&str, &[&str])] = &[
            ("[workspace]\nmembers = []\n", &[]),
            ("[patch.crates-io]\na = { path = \"x\" }\n", &["patch"]),
            ("[ \"patch\" . 'crates-io' ]\na.path = \"x\"\n", &["patch"]),
            ("patch.crates-io.a.path = \"x\"\n", &["patch"]),
            ("[replace]\n\"a:1.0.0\" = { path = \"x\" }\n", &["replace"]),
            (
                "[package]\nname = \"patch\"\n[dependencies]\npatch = \"1\"\n",
                &[],
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(refused(text), *expected, "{text:?}");
        }
        assert!(refused("[patch\n")[0].starts_with("no TOML ("));
    }

    /// Verifies: REQ-CI-540, REQ-DEP-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_configuration_is_cargo_s_by_its_place() {
        assert!(is_configuration(".cargo/config.toml"));
        assert!(is_configuration("a/b/.cargo/config"));
        assert!(!is_configuration("a/cargo/config.toml"));
        assert!(!is_configuration(".cargo/config.yaml"));
        assert!(!is_configuration("config.toml"));
    }

    fn package(name: &str, path: &str, member: bool, source: Option<&str>) -> Package {
        Package {
            id: if member {
                name.to_owned()
            } else {
                format!("{name}-other")
            },
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            source: source.map(str::to_owned),
            manifest_path: path.to_owned(),
            license: None,
            license_file: None,
            authors: Vec::new(),
            description: None,
            homepage: None,
            repository: None,
            rust_version: None,
            readme: None,
            categories: Vec::new(),
            links: None,
            dependencies: Vec::new(),
            targets: Vec::new(),
            features: BTreeMap::new(),
            metadata: None,
        }
    }

    fn metadata(members: &[&str], packages: Vec<Package>) -> Metadata {
        Metadata {
            packages,
            workspace_members: members.iter().map(|member| (*member).to_owned()).collect(),
            resolve: Resolve { nodes: Vec::new() },
        }
    }

    /// Verifies: REQ-CI-540, REQ-DEP-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_package_from_a_path_is_a_member_under_crates_or_the_fuzz_targets() {
        // The script's fixed cases, under a root no file system holds, so
        // each path is its own real path.
        let root = Path::new("/nonexistent/atomos-ci-root");
        let workspace = metadata(
            &["a"],
            vec![
                package(
                    "a",
                    "/nonexistent/atomos-ci-root/crates/a/Cargo.toml",
                    true,
                    None,
                ),
                package("b", "/elsewhere/b/Cargo.toml", false, Some("registry+x")),
                package(
                    "c",
                    "/nonexistent/atomos-ci-root/crates/c/Cargo.toml",
                    false,
                    None,
                ),
                package(
                    "d",
                    "/nonexistent/atomos-ci-root/forks/d/Cargo.toml",
                    false,
                    None,
                ),
            ],
        );
        let permitted = allowed(&workspace, root);
        assert_eq!(
            permitted,
            [
                "/nonexistent/atomos-ci-root/crates/a/Cargo.toml",
                "/nonexistent/atomos-ci-root/fuzz/Cargo.toml"
            ]
            .iter()
            .map(|path| (*path).to_owned())
            .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            outsiders(&workspace, &permitted),
            [
                "c 1.0.0 from /nonexistent/atomos-ci-root/crates/c/Cargo.toml",
                "d 1.0.0 from /nonexistent/atomos-ci-root/forks/d/Cargo.toml"
            ]
        );
        // The fuzz targets' own package, and no other member of theirs.
        let fuzz = metadata(
            &["atomos-fuzz", "copy"],
            vec![
                package(
                    "atomos-fuzz",
                    "/nonexistent/atomos-ci-root/fuzz/Cargo.toml",
                    true,
                    None,
                ),
                package(
                    "copy",
                    "/nonexistent/atomos-ci-root/fuzz/vendored/copy/Cargo.toml",
                    true,
                    None,
                ),
                package(
                    "a",
                    "/nonexistent/atomos-ci-root/crates/a/Cargo.toml",
                    false,
                    None,
                ),
            ],
        );
        assert_eq!(
            outsiders(&fuzz, &permitted),
            ["copy 1.0.0 from /nonexistent/atomos-ci-root/fuzz/vendored/copy/Cargo.toml"]
        );
        // A member beneath no allowed place is not allowed.
        let elsewhere = metadata(
            &["v"],
            vec![package(
                "v",
                "/nonexistent/atomos-ci-root/vendored/v/Cargo.toml",
                true,
                None,
            )],
        );
        assert_eq!(allowed(&elsewhere, root).len(), 1);
    }
}
