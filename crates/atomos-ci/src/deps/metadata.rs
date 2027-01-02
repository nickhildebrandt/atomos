// SPDX-License-Identifier: Apache-2.0

//! What Cargo resolved: `cargo metadata --format-version 1`, read into the
//! fields the `deps` stage, the `contract` stage's cryptography audit, the
//! resolved features' generator (`crate::features`), the build directories'
//! sweep and the restructuring's comparison hold -- each package's name,
//! version, source, manifest, licence, categories, `links`, targets,
//! declared dependencies and features, the workspace's members, and the
//! resolved graph's edges, each with the name the dependent calls it by and
//! the kinds it is declared under, and features. The driver's one reader
//! of `cargo metadata` (roadmap M0.296).
//!
//! A graph is asked of Cargo with every feature on, from the lock and
//! offline (`--all-features --locked --offline`): what any build of the
//! workspace could link, never what a manifest's text seems to say, so
//! that an edge counts whatever section, target or feature declares it and
//! through whatever crate it is reached. A caller that reads the members
//! alone asks for them alone ([`members`], `--no-deps --locked --offline`),
//! and Cargo resolves no graph for it. A caller that asks what builds for
//! one platform names it, and Cargo leaves out every edge and package
//! another platform's declaration alone brings in (`--filter-platform`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use atomos_conformance::dependencies::Licences;
use atomos_syscall_process::supervision;
use serde::Deserialize;

use crate::json::Unparsed;
use crate::process::Program;

/// How long Cargo may take to say a graph: about a second on the
/// workspace, offline.
pub(crate) const WITHIN: Duration = Duration::from_secs(300);

/// A package of the graph.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Package {
    /// Cargo's ID of it.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Where it comes from: a registry's or Git's URL; none for a path.
    pub source: Option<String>,
    /// Its manifest, as an absolute path.
    pub manifest_path: String,
    /// Its licence, an SPDX expression, where its manifest says one.
    #[serde(default)]
    pub license: Option<String>,
    /// Its licence's file, as its manifest names it, where it names one.
    #[serde(default)]
    pub license_file: Option<String>,
    /// Its authors, as its manifest lists them.
    #[serde(default)]
    pub authors: Vec<String>,
    /// What its manifest says it is, where it says.
    #[serde(default)]
    pub description: Option<String>,
    /// Its home page, where its manifest names one.
    #[serde(default)]
    pub homepage: Option<String>,
    /// Its repository, where its manifest names one.
    #[serde(default)]
    pub repository: Option<String>,
    /// The oldest release of Rust it builds with, where its manifest says.
    #[serde(default)]
    pub rust_version: Option<String>,
    /// Its README, as cargo names it: the manifest's, or the one cargo
    /// found beside the manifest.
    #[serde(default)]
    pub readme: Option<String>,
    /// The crates.io categories its manifest gives.
    #[serde(default)]
    pub categories: Vec<String>,
    /// The native library it links, where its manifest says `links`.
    #[serde(default)]
    pub links: Option<String>,
    /// Its dependencies as its manifest declares them, of every kind and
    /// target.
    #[serde(default)]
    pub dependencies: Vec<Declaration>,
    /// Its targets: the library, the programs, the tests, the build
    /// script.
    #[serde(default)]
    pub targets: Vec<Target>,
    /// The features it declares, each with what it turns on.
    #[serde(default)]
    pub features: BTreeMap<String, Vec<String>>,
    /// What its manifest's `[package.metadata]` says, where it says
    /// anything: Cargo's place for what a tool knows of a package.
    #[serde(default)]
    pub metadata: Option<Tools>,
}

/// `[package.metadata]`, by the tool each table is for: the one read here
/// is atomos's own.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Tools {
    /// `[package.metadata.atomos]`, the facts of the program the package
    /// builds (CONTRIBUTING §5).
    #[serde(default)]
    pub atomos: Option<Facts>,
}

/// The facts of `[package.metadata.atomos]` the `deps` stage reads.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Facts {
    /// The licence the program is conveyed under, declared where it is not
    /// its crate's own: the copyleft code it links makes it so (CONTRIBUTING
    /// §11).
    #[serde(default)]
    pub licence: Option<String>,
}

impl Package {
    /// The licence its manifest declares its program conveyed under, where
    /// it declares one.
    #[must_use]
    pub fn conveyed(&self) -> Option<&str> {
        self.metadata
            .as_ref()
            .and_then(|tools| tools.atomos.as_ref())
            .and_then(|facts| facts.licence.as_deref())
    }

    /// Whether it builds a program: a target of the kind `bin`.
    #[must_use]
    pub fn is_program(&self) -> bool {
        self.targets
            .iter()
            .any(|target| target.kind.iter().any(|kind| kind == "bin"))
    }

    /// Whether it has a library, which `cargo test --lib` builds: a target
    /// of a library's kind (`lib`, `rlib`, `dylib`, `cdylib`, `staticlib`)
    /// or a procedural macro, wherever its manifest puts its source -- the
    /// one answer the tests job and the first answer ask
    /// ([`crate::test_steps::selection`], [`crate::first_answer::members`]).
    #[must_use]
    pub fn is_library(&self) -> bool {
        self.targets.iter().any(|target| {
            target
                .kind
                .iter()
                .any(|kind| kind.ends_with("lib") || kind == "proc-macro")
        })
    }

    /// Whether it is a procedural macro: compiled for the compiler, its
    /// code in no program it is used for.
    #[must_use]
    pub fn is_procedural_macro(&self) -> bool {
        self.targets
            .iter()
            .any(|target| target.kind.iter().any(|kind| kind == "proc-macro"))
    }
}

/// A dependency as a package's manifest declares it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Declaration {
    /// The package depended on, by its name.
    pub name: String,
    /// The name the manifest gives it, where it renames it.
    #[serde(default)]
    pub rename: Option<String>,
    /// The features the declaration turns on.
    #[serde(default)]
    pub features: Vec<String>,
    /// The versions it accepts, as Cargo writes the requirement: `^1.0`.
    #[serde(default)]
    pub req: String,
    /// `dev` or `build`; none for `[dependencies]`.
    #[serde(default)]
    pub kind: Option<String>,
    /// Whether it is optional, linked only where a feature turns it on.
    #[serde(default)]
    pub optional: bool,
    /// The platform it is declared for, `cfg(unix)`; none for every one.
    #[serde(default)]
    pub target: Option<String>,
}

/// A target of a package.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Target {
    /// Its name.
    pub name: String,
    /// Its kinds: `lib`, `bin`, `test`, `bench`, `example`,
    /// `custom-build`.
    pub kind: Vec<String>,
    /// Its root source file, as an absolute path.
    pub src_path: String,
    /// The features without which Cargo passes it over.
    #[serde(default, rename = "required-features")]
    pub required_features: Vec<String>,
    /// Whether `cargo test` builds and runs it by default.
    #[serde(default)]
    pub test: bool,
    /// Whether `cargo test --doc` runs its documentation's examples.
    #[serde(default)]
    pub doctest: bool,
}

/// A dependency of a node of the resolved graph.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Edge {
    /// The ID of the package depended on.
    pub pkg: String,
    /// The name the dependent's code calls it by.
    pub name: String,
    /// Each kind it is declared under; where Cargo said no section, the
    /// list is empty, and [`Edge::is_built_in`] counts it as built in.
    pub dep_kinds: Vec<Declared>,
}

impl Edge {
    /// Whether what depends builds the package into itself: a normal
    /// dependency or a build script's, not a development one alone -- and,
    /// where Cargo said no section, as though it were.
    #[must_use]
    pub fn is_built_in(&self) -> bool {
        self.dep_kinds.is_empty()
            || self
                .dep_kinds
                .iter()
                .any(|declared| declared.kind.as_deref() != Some("dev"))
    }
}

/// One kind an edge is declared under.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Declared {
    /// `dev` or `build`; none for `[dependencies]`.
    #[serde(default)]
    pub kind: Option<String>,
}

/// A package of the resolved graph, with its edges and its features.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Node {
    /// The package's ID.
    pub id: String,
    /// What it depends on, of every kind.
    #[serde(default)]
    pub deps: Vec<Edge>,
    /// The features Cargo turned on.
    #[serde(default)]
    pub features: Vec<String>,
}

/// The resolved graph.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Resolve {
    /// Every package of it, with its edges.
    pub nodes: Vec<Node>,
}

/// A workspace's graph as Cargo resolved it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Metadata {
    /// Every package.
    pub packages: Vec<Package>,
    /// The IDs of the workspace's members, in Cargo's order of them.
    pub workspace_members: Vec<String>,
    /// The resolved graph.
    pub resolve: Resolve,
}

/// A workspace's members alone, as Cargo says them without resolving a
/// graph (`--no-deps`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Members {
    /// Every member's package.
    pub packages: Vec<Package>,
    /// Their IDs, in Cargo's order of them.
    pub workspace_members: Vec<String>,
    /// The workspace's directory, as an absolute path.
    pub workspace_root: String,
    /// The directory Cargo builds into, as an absolute path, wherever the
    /// configuration put it.
    pub target_directory: String,
}

impl Members {
    /// The members' packages, in Cargo's order of them.
    pub fn members(&self) -> impl Iterator<Item = &Package> {
        self.workspace_members
            .iter()
            .filter_map(|id| self.packages.iter().find(|package| &package.id == id))
    }
}

impl Metadata {
    /// The package whose ID is `id`.
    #[must_use]
    pub fn package(&self, id: &str) -> Option<&Package> {
        self.packages.iter().find(|package| package.id == id)
    }

    /// Whether the package whose ID is `id` is a member.
    #[must_use]
    pub fn is_member(&self, id: &str) -> bool {
        self.workspace_members.iter().any(|member| member == id)
    }
}

atomos_error::error! {
    /// Why Cargo could not say a graph.
    #[derive(Debug)]
    pub enum Error {
        /// Cargo could not be started, or ran past its deadline.
        #[error("cargo metadata could not be asked")]
        Asked(#[from] supervision::Error),
        /// Cargo refused: no lock, a lock that would change, a manifest it
        /// cannot read.
        #[error("cargo metadata could not say what {project} resolves: {said}")]
        Refused {
            /// The project asked about.
            project: String,
            /// Cargo's first error line.
            said: String,
        },
        /// What Cargo said is not its form.
        #[error("cargo metadata's answer for {project} is not in its form")]
        Malformed {
            /// The project asked about.
            project: String,
            /// The kind of the departure and where it is, never the answer's
            /// own words: a graph names private sources, which a log must not
            /// carry (§6).
            #[source]
            fault: Unparsed,
        },
    }
}

/// The graph of `bytes`, `cargo metadata`'s answer.
///
/// # Errors
///
/// The bytes are not that answer's form.
pub fn read(bytes: &[u8]) -> Result<Metadata, atomos_json::Error> {
    atomos_json::from_slice(bytes)
}

/// The licence each package of `graphs` declares, by its name and its
/// version, as Cargo read its manifest: the licence column of the page of
/// the dependency tables, whether the page is written or held to its
/// writing. A package that declares none, by a licence file alone, is left
/// out.
#[must_use]
pub fn licences<'a>(graphs: impl IntoIterator<Item = &'a Metadata>) -> Licences {
    graphs
        .into_iter()
        .flat_map(|graph| &graph.packages)
        .filter_map(|package| {
            let licence = package.license.clone()?;
            Some(((package.name.clone(), package.version.clone()), licence))
        })
        .collect()
}

/// The members of `bytes`, `cargo metadata --no-deps`'s answer.
///
/// # Errors
///
/// The bytes are not that answer's form.
pub fn read_members(bytes: &[u8]) -> Result<Members, atomos_json::Error> {
    atomos_json::from_slice(bytes)
}

/// The graph of the project in `directory` -- the workspace, or the fuzz
/// targets' -- with every feature on, from its lock, offline, as `cargo`
/// says it: of every platform, or where `platform` names a target triple,
/// of what builds for it alone.
///
/// # Errors
///
/// Cargo could not be asked, refused, or answered out of its form.
pub fn asked(
    directory: &Path,
    project: &str,
    cargo: &Program,
    platform: Option<&str>,
) -> Result<Metadata, Error> {
    answer(directory, project, cargo, "--all-features", platform)
}

/// The members of the project in `directory`, from its lock, offline, as
/// `cargo` says them without resolving its graph.
///
/// # Errors
///
/// Cargo could not be asked, refused, or answered out of its form.
pub fn members(directory: &Path, project: &str, cargo: &Program) -> Result<Members, Error> {
    answer(directory, project, cargo, "--no-deps", None)
}

/// What `cargo metadata` says of the project in `directory` asked with
/// `asked` -- the graph with every feature on, or the members alone --
/// from its lock, offline: of every platform, or of what builds for
/// `platform` alone where it names one.
fn answer<T: serde::de::DeserializeOwned>(
    directory: &Path,
    project: &str,
    cargo: &Program,
    asked: &str,
    platform: Option<&str>,
) -> Result<T, Error> {
    let said = said(directory, project, cargo, asked, platform)?;
    atomos_json::from_slice(&said).map_err(|unread| malformed(project, &unread))
}

/// The bytes `cargo metadata` answers for the project in `directory`,
/// asked as [`answer`] asks.
///
/// # Errors
///
/// Cargo could not be asked, or refused.
fn said(
    directory: &Path,
    project: &str,
    cargo: &Program,
    asked: &str,
    platform: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let said = cargo
        .clone()
        .args(["metadata", "--format-version", "1", asked, "--offline"])
        .args(
            platform
                .into_iter()
                .flat_map(|platform| ["--filter-platform", platform]),
        )
        .current_dir(directory)
        .output(WITHIN)?;
    if !said.exit.success() {
        let errors = String::from_utf8_lossy(&said.errors);
        return Err(Error::Refused {
            project: project.to_owned(),
            said: errors
                .lines()
                .find(|line| line.starts_with("error"))
                .unwrap_or_else(|| errors.trim())
                .to_owned(),
        });
    }
    Ok(said.output)
}

/// [`Error::Malformed`] of `project`, for the fault `unread`.
fn malformed(project: &str, unread: &atomos_json::Error) -> Error {
    Error::Malformed {
        project: project.to_owned(),
        fault: Unparsed::of(unread),
    }
}

/// What the workspace's directory is written as in a [`Whole`]'s entries.
pub const WORKSPACE: &str = "{workspace}";

/// A graph as Cargo resolved it, beside each package's entries whole: what
/// two graphs of the same workspace are compared by
/// ([`crate::deps::closure::differing`]), so that a field Cargo says of a package
/// -- its version, edition and features, its manifest's declarations, its
/// targets, its edges -- counts without a field of its own here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole {
    /// The graph, read into its fields.
    pub metadata: Metadata,
    /// Each package's entry and its node's, by its ID, as Cargo said them,
    /// with the workspace's directory written [`WORKSPACE`] wherever it
    /// stands, so that the same package read from two places reads the
    /// same.
    pub entries: BTreeMap<String, Entry>,
}

/// A package's entry and its node's, twice: as the package's own tests are
/// built from it, and as another's build is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Whole: its development dependencies, which its own tests link,
    /// among it.
    pub tested: String,
    /// Without its development dependencies -- their declarations, their
    /// edges -- which no build of another links: a package built into
    /// another builds the same bytes whatever they are.
    pub built: String,
}

/// Whether `declared`, a dependency's declaration in a package's entry or
/// one of an edge's kinds in a node's, is of development.
fn development(declared: &atomos_json::Value) -> bool {
    declared.get("kind").and_then(atomos_json::Value::as_str) == Some("dev")
}

/// `package` and `node`, two entries of one package, as another's build
/// reads them: every development declaration of the package gone, and of
/// the node every edge of development alone, the kinds of an edge of more
/// kinds than development, and the IDs it names.
fn built(
    mut package: atomos_json::Value,
    mut node: atomos_json::Value,
) -> (atomos_json::Value, atomos_json::Value) {
    if let Some(declared) = package
        .get_mut("dependencies")
        .and_then(atomos_json::Value::as_array_mut)
    {
        declared.retain(|declaration| !development(declaration));
    }
    let mut kept: BTreeSet<String> = BTreeSet::new();
    if let Some(edges) = node
        .get_mut("deps")
        .and_then(atomos_json::Value::as_array_mut)
    {
        // An edge of no kind said counts as built in ([`Edge::is_built_in`]).
        edges.retain(|edge| {
            edge.get("dep_kinds")
                .and_then(atomos_json::Value::as_array)
                .is_none_or(|kinds| kinds.is_empty() || !kinds.iter().all(development))
        });
        let kinds = edges.iter_mut().filter_map(|edge| {
            edge.get_mut("dep_kinds")
                .and_then(atomos_json::Value::as_array_mut)
        });
        for kinds in kinds {
            kinds.retain(|kind| !development(kind));
        }
        kept.extend(
            edges
                .iter()
                .filter_map(|edge| edge.get("pkg").and_then(atomos_json::Value::as_str))
                .map(str::to_owned),
        );
    }
    if let Some(named) = node
        .get_mut("dependencies")
        .and_then(atomos_json::Value::as_array_mut)
    {
        named.retain(|id| id.as_str().is_some_and(|id| kept.contains(id)));
    }
    (package, node)
}

/// `cargo metadata`'s answer, each package and node kept whole.
#[derive(Deserialize)]
struct Entries {
    /// Every package's entry.
    packages: Vec<atomos_json::Value>,
    /// The resolved graph's.
    resolve: EntryNodes,
    /// The workspace's directory.
    workspace_root: String,
}

/// The resolved graph's entries, kept whole.
#[derive(Deserialize)]
struct EntryNodes {
    /// Every node's entry.
    nodes: Vec<atomos_json::Value>,
}

/// The graph of `bytes`, `cargo metadata`'s answer, with its entries whole
/// ([`Whole`]).
///
/// # Errors
///
/// The bytes are not that answer's form.
pub fn read_whole(bytes: &[u8]) -> Result<Whole, atomos_json::Error> {
    let metadata: Metadata = atomos_json::from_slice(bytes)?;
    let said: Entries = atomos_json::from_slice(bytes)?;
    // The directory as JSON writes it within a string, its quotes off.
    let root = atomos_json::to_string(&said.workspace_root)?;
    let root = root
        .strip_prefix('"')
        .and_then(|root| root.strip_suffix('"'))
        .unwrap_or(&root);
    // The typed reading names each entry's ID; both read the same lists in
    // the same order.
    let mut nodes: BTreeMap<&str, &atomos_json::Value> = metadata
        .resolve
        .nodes
        .iter()
        .zip(&said.resolve.nodes)
        .map(|(node, entry)| (node.id.as_str(), entry))
        .collect();
    let mut entries = BTreeMap::new();
    for (package, entry) in metadata.packages.iter().zip(said.packages) {
        // A package Cargo resolved no node for -- none in a whole graph --
        // reads as one with no edges.
        let node = nodes
            .remove(package.id.as_str())
            .cloned()
            .unwrap_or(atomos_json::Value::Null);
        let written = |package: &atomos_json::Value, node: &atomos_json::Value| {
            Ok::<_, atomos_json::Error>(
                format!(
                    "{}\n{}",
                    atomos_json::to_string(package)?,
                    atomos_json::to_string(node)?
                )
                .replace(root, WORKSPACE),
            )
        };
        let tested = written(&entry, &node)?;
        let (entry, node) = built(entry, node);
        let built = written(&entry, &node)?;
        entries.insert(package.id.clone(), Entry { tested, built });
    }
    Ok(Whole { metadata, entries })
}

/// The graph of the workspace in `directory` with every feature on, from
/// its lock, offline, as `cargo` says it ([`asked`]), its entries whole
/// ([`Whole`]): `project` names it in a refusal.
///
/// # Errors
///
/// Cargo could not be asked, refused, or answered out of its form.
pub fn whole(directory: &Path, project: &str, cargo: &Program) -> Result<Whole, Error> {
    let said = said(directory, project, cargo, "--all-features", None)?;
    read_whole(&said).map_err(|unread| malformed(project, &unread))
}

#[cfg(test)]
mod tests {
    use super::read;

    #[test]
    fn cargo_s_answer_is_read_into_its_fields() {
        // Partition: a package of a registry and one of a path, a licence
        // said and none; the fields the stage does not hold passed over.
        let said = br#"{
            "packages": [
                {"id": "a 1", "name": "a", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/a/Cargo.toml", "license": "Apache-2.0", "edition": "2024",
                 "categories": ["cryptography"], "links": "a",
                 "dependencies": [{"name": "b", "rename": "c", "features": ["f"], "kind": "build",
                                   "req": "^2", "optional": true, "target": "cfg(unix)"},
                                  {"name": "d", "kind": null, "target": null}],
                 "features": {"g": ["c?/f"]}},
                {"id": "b 2", "name": "b", "version": "2.0.0",
                 "source": "registry+https://github.com/rust-lang/crates.io-index",
                 "manifest_path": "/h/b/Cargo.toml", "license": null}
            ],
            "workspace_members": ["a 1"],
            "resolve": {"nodes": [
                {"id": "a 1", "deps": [{"pkg": "b 2", "name": "b",
                 "dep_kinds": [{"kind": null, "target": null}, {"kind": "build"}]}],
                 "features": ["x"]},
                {"id": "b 2"}
            ], "root": null},
            "version": 1
        }"#;
        let metadata = read(said).expect("its form");
        assert_eq!(metadata.packages[0].license.as_deref(), Some("Apache-2.0"));
        assert_eq!(metadata.packages[1].license, None);
        assert_eq!(metadata.packages[0].source, None);
        assert!(metadata.is_member("a 1") && !metadata.is_member("b 2"));
        assert_eq!(
            metadata
                .package("b 2")
                .map(|package| package.version.as_str()),
            Some("2.0.0")
        );
        assert!(metadata.package("c").is_none());
        assert_eq!(metadata.resolve.nodes[0].deps[0].pkg, "b 2");
        assert_eq!(metadata.resolve.nodes[0].deps[0].name, "b");
        let kinds: Vec<Option<&str>> = metadata.resolve.nodes[0].deps[0]
            .dep_kinds
            .iter()
            .map(|declared| declared.kind.as_deref())
            .collect();
        assert_eq!(kinds, [None, Some("build")]);
        assert_eq!(metadata.packages[0].categories, ["cryptography"]);
        assert_eq!(metadata.packages[0].links.as_deref(), Some("a"));
        let declared = &metadata.packages[0].dependencies;
        assert_eq!(declared[0].name, "b");
        assert_eq!(declared[0].rename.as_deref(), Some("c"));
        assert_eq!(declared[0].features, ["f"]);
        assert_eq!(declared[0].req, "^2");
        assert_eq!(declared[0].kind.as_deref(), Some("build"));
        assert!(declared[0].optional);
        assert_eq!(declared[0].target.as_deref(), Some("cfg(unix)"));
        assert!(declared[1].rename.is_none() && declared[1].features.is_empty());
        assert!(
            declared[1].req.is_empty()
                && declared[1].kind.is_none()
                && !declared[1].optional
                && declared[1].target.is_none()
        );
        assert_eq!(metadata.packages[0].features["g"], ["c?/f"]);
        assert!(
            metadata.packages[1].dependencies.is_empty()
                && metadata.packages[1].features.is_empty()
        );
        assert!(metadata.packages[1].categories.is_empty() && metadata.packages[1].links.is_none());
        assert!(
            metadata.resolve.nodes[1].deps.is_empty()
                && metadata.resolve.nodes[1].features.is_empty()
        );
        assert!(read(b"{\"packages\": []}").is_err());
        // An edge that says not what it is called, or not how it is
        // declared, is no edge of Cargo's: the answer is refused, and no
        // edge passed over unjudged.
        for edge in [
            r#"{"pkg": "b 2", "name": "b"}"#,
            r#"{"pkg": "b 2", "dep_kinds": [{"kind": null}]}"#,
        ] {
            let said = format!(
                r#"{{"packages": [], "workspace_members": [], "resolve": {{"nodes": [{{"id": "a 1", "deps": [{edge}]}}]}}}}"#
            );
            assert!(read(said.as_bytes()).is_err(), "{edge}");
        }
    }

    #[test]
    fn a_program_s_declared_licence_and_its_targets_kinds_are_read() {
        // Requirement: the licence a program's manifest declares it
        // conveyed under is read from `[package.metadata.atomos]`, and a
        // program and a procedural macro are known by their targets
        // (CONTRIBUTING §11). Technique: equivalence partitions -- the
        // fact declared, the table without it, another tool's table alone,
        // Cargo's `null`; a program, a procedural macro, a library.
        // Oracle: the manifests' words, written by hand.
        let said = br#"{
            "packages": [
                {"id": "p", "name": "p", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/p/Cargo.toml",
                 "metadata": {"atomos": {"role": "app", "licence": "GPL-3.0-or-later"}},
                 "targets": [{"name": "p", "kind": ["bin"], "src_path": "/r/p/src/main.rs"}]},
                {"id": "q", "name": "q", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/q/Cargo.toml", "metadata": {"atomos": {"role": "app"}},
                 "targets": [{"name": "q", "kind": ["proc-macro"], "src_path": "/r/q/src/lib.rs"}]},
                {"id": "r", "name": "r", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/r/Cargo.toml", "metadata": {"deb": {"assets": []}},
                 "targets": [{"name": "r", "kind": ["lib"], "src_path": "/r/r/src/lib.rs"}]},
                {"id": "s", "name": "s", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/s/Cargo.toml", "metadata": null}
            ],
            "workspace_members": ["p", "q", "r", "s"],
            "resolve": {"nodes": []}
        }"#;
        let metadata = read(said).expect("its form");
        let conveyed: Vec<Option<&str>> = metadata
            .packages
            .iter()
            .map(super::Package::conveyed)
            .collect();
        assert_eq!(conveyed, [Some("GPL-3.0-or-later"), None, None, None]);
        let kinds: Vec<(bool, bool)> = metadata
            .packages
            .iter()
            .map(|package| (package.is_program(), package.is_procedural_macro()))
            .collect();
        assert_eq!(
            kinds,
            [(true, false), (false, true), (false, false), (false, false)]
        );
    }

    /// Verifies: REQ-CI-6091
    /// Technique: partition -- Cargo's answer without a graph (`"resolve":
    /// null`), its members listed in another order than its packages, and
    /// an answer without the workspace's directory.
    /// Oracle: Cargo's form of `--no-deps`'s answer, written by hand: the
    /// members in `workspace_members`' order, the directory as said.
    #[test]
    fn the_members_alone_are_read_in_cargo_s_order_without_a_graph() {
        let said = br#"{
            "packages": [
                {"id": "b 1", "name": "b", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/b/Cargo.toml"},
                {"id": "a 1", "name": "a", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/a/Cargo.toml"}
            ],
            "workspace_members": ["a 1", "b 1"],
            "workspace_root": "/r",
            "target_directory": "/r/target",
            "resolve": null,
            "version": 1
        }"#;
        let members = super::read_members(said).expect("its form");
        assert_eq!(members.workspace_root, "/r");
        assert_eq!(members.target_directory, "/r/target");
        let names: Vec<&str> = members
            .members()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(names, ["a", "b"]);
        let rootless = br#"{"packages": [], "workspace_members": [], "resolve": null}"#;
        assert_eq!(
            super::read_members(rootless).map_err(|error| error.fault()),
            Err("a value is not what the document holds there")
        );
    }

    /// Verifies: REQ-CI-6195. Technique: equivalence partitioning over the
    /// forms of an entry Cargo says -- a package of no declarations and a
    /// node of no edges, an edge of no kinds said, an edge of development
    /// alone, one of development and normal, a package Cargo resolved no
    /// node for -- and the workspace's directory in both. Oracle: Cargo's
    /// build model (The Cargo Book, "Development dependencies": they "are
    /// not propagated to other packages which depend on this package"): as
    /// another's build reads an entry, only what is development alone is
    /// gone, an edge of no kind counting as built in
    /// ([`super::Edge::is_built_in`]); the directory reads as the one word.
    #[test]
    fn an_entry_as_another_builds_it_leaves_its_development_dependencies_out() {
        let said = br#"{
            "packages": [
                {"id": "a 1", "name": "a", "version": "1.0.0", "source": null, "manifest_path": "/w/a/Cargo.toml",
                 "dependencies": [{"name": "b", "kind": null}, {"name": "t", "kind": "dev"}, {"name": "c", "kind": "dev"}]},
                {"id": "b 1", "name": "b", "version": "1.0.0", "source": null, "manifest_path": "/w/b/Cargo.toml"},
                {"id": "t 1", "name": "t", "version": "1.0.0", "source": null, "manifest_path": "/w/t/Cargo.toml"},
                {"id": "c 1", "name": "c", "version": "1.0.0", "source": null, "manifest_path": "/w/c/Cargo.toml"},
                {"id": "u 1", "name": "u", "version": "1.0.0", "source": null, "manifest_path": "/w/u/Cargo.toml"}
            ],
            "workspace_members": ["a 1"],
            "workspace_root": "/w",
            "resolve": {"nodes": [
                {"id": "a 1", "dependencies": ["b 1", "t 1", "c 1"], "deps": [
                    {"pkg": "b 1", "name": "b", "dep_kinds": [{"kind": null}]},
                    {"pkg": "t 1", "name": "t", "dep_kinds": [{"kind": "dev"}]},
                    {"pkg": "c 1", "name": "c", "dep_kinds": [{"kind": "dev"}, {"kind": null}]}
                ]},
                {"id": "b 1"},
                {"id": "t 1", "deps": []},
                {"id": "c 1", "deps": [{"pkg": "b 1", "name": "b", "dep_kinds": []}]}
            ]}
        }"#;
        let whole = super::read_whole(said).expect("read");
        let a = &whole.entries["a 1"];
        assert!(a.tested.contains(r#""t 1""#), "{}", a.tested);
        assert!(!a.built.contains(r#""t 1""#), "{}", a.built);
        assert!(!a.built.contains(r#""kind":"dev""#), "{}", a.built);
        assert!(
            a.built.contains(r#""b 1""#) && a.built.contains(r#""c 1""#),
            "{}",
            a.built
        );
        assert!(
            a.tested.contains("{workspace}/a/Cargo.toml"),
            "{}",
            a.tested
        );
        for unchanged in ["b 1", "t 1", "c 1", "u 1"] {
            let entry = &whole.entries[unchanged];
            assert_eq!(entry.tested, entry.built, "{unchanged}");
        }
        assert!(whole.entries["u 1"].tested.ends_with("\nnull"));
    }
}
