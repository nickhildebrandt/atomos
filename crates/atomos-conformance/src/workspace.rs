// SPDX-License-Identifier: Apache-2.0

//! The workspace as the index holds it, for the rules that read what a
//! crate is and what it links -- §5's direction, §11's licence headers, the
//! desktop's rulebook: the root manifest and each member's, read as TOML
//! as the `deps` stage's rules read them ([`crate::manifests`]), a member
//! being what `[workspace] members` names and its dependencies every entry
//! of every table of them, a target's and a renamed one's included, by its
//! package.
//!
//! Read from the tree a commit holds rather than asked of `cargo metadata`,
//! which reads the working tree around it (decision 0200): what is judged is
//! what is committed. A manifest that is not there or cannot be read is the
//! `deps` stage's finding, said once there (§5's table of crates); here it
//! leaves the workspace short of that member ([`Workspace::complete`]), and
//! a rule says nothing an unread manifest would change.

use std::collections::{BTreeMap, VecDeque};

use crate::Tree;
use crate::manifests::{ROOT, members, packages, toml_of};

/// The members a build of some roots links, each by its name with a
/// shortest way from one of the roots and the member it is
/// ([`Workspace::ways`]).
pub(crate) type Ways<'a> = BTreeMap<&'a str, (Vec<&'a str>, &'a Member)>;

/// The tables a build links, each with its kind.
const BUILT: &[(&str, &str)] = &[("normal", "dependencies"), ("build", "build-dependencies")];

/// The tables any target links: a build's, and the development
/// dependencies its tests, examples and benchmarks link.
const EVERY: &[(&str, &str)] = &[
    ("normal", "dependencies"),
    ("build", "build-dependencies"),
    ("development", "dev-dependencies"),
];

/// A member of the workspace.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Member {
    /// Its directory, from the repository's root: `crates/atomos-cli`.
    pub(crate) directory: String,
    /// Its package's name.
    pub(crate) name: String,
    /// Its manifest, read.
    manifest: toml::Table,
}

impl Member {
    /// Its manifest's path, from the repository's root.
    pub(crate) fn path(&self) -> String {
        format!("{}/Cargo.toml", self.directory)
    }

    /// Its place in the domain table: its folder's, or before the move its
    /// declaration's ([`crate::domains::place_of`]).
    pub(crate) fn place(&self) -> Option<crate::domains::Place> {
        crate::domains::place_of(&self.directory, &self.name, &self.manifest)
    }

    /// What it declares of its program for atomos's one table of programs:
    /// its `[package.metadata.atomos]`, where it has one.
    pub(crate) fn metadata(&self) -> Option<&toml::Table> {
        self.manifest
            .get("package")?
            .get("metadata")?
            .get("atomos")?
            .as_table()
    }

    /// Whether its manifest declares a binary target of its own, a
    /// `[[bin]]`, beside those Cargo finds by their files.
    pub(crate) fn declares_binaries(&self) -> bool {
        self.manifest.contains_key("bin")
    }
}

/// The workspace: its root manifest and its members, in the order of
/// their names.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Workspace {
    /// The root manifest, where it could be read.
    root: Option<toml::Table>,
    /// Every member whose manifest could be read.
    pub(crate) members: Vec<Member>,
    /// The directories of the members whose manifest could not be read.
    unread: Vec<String>,
    /// Whether every manifest could be read: the root's and each member's.
    pub(crate) complete: bool,
}

impl Workspace {
    /// Whether the root manifest could be read.
    pub(crate) fn has_root(&self) -> bool {
        self.root.is_some()
    }

    /// The member whose package is `name`.
    pub(crate) fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|member| member.name == name)
    }

    /// The member whose directory holds `path`.
    pub(crate) fn holding(&self, path: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|member| within(&member.directory, path))
    }

    /// Whether `path` lies in a member whose manifest could not be read.
    pub(crate) fn is_unread(&self, path: &str) -> bool {
        self.unread.iter().any(|directory| within(directory, path))
    }

    /// The packages `member` depends on, each with its kind -- `normal`
    /// for `[dependencies]`, `build` for `[build-dependencies]`, a target's
    /// alike -- each kind's by name, once each, read by the one reader of a
    /// manifest's dependencies ([`packages`]); the development dependencies,
    /// which no build links, aside.
    pub(crate) fn linked(&self, member: &Member) -> Vec<(&'static str, String)> {
        self.of_tables(member, BUILT)
    }

    /// The packages of the tables `tables` names of `member`'s manifest,
    /// each with its kind, read as [`Self::linked`] reads them.
    fn of_tables(
        &self,
        member: &Member,
        tables: &[(&'static str, &'static str)],
    ) -> Vec<(&'static str, String)> {
        let inherited = self
            .root
            .as_ref()
            .and_then(|root| root.get("workspace"))
            .and_then(|workspace| workspace.get("dependencies"))
            .and_then(toml::Value::as_table);
        tables
            .iter()
            .flat_map(|&(kind, table)| {
                packages(&member.manifest, inherited, &[table])
                    .into_iter()
                    .map(move |package| (kind, package))
            })
            .collect()
    }

    /// The members a build of `member` links ([`Self::linked`]), each the
    /// member itself.
    pub(crate) fn edges<'a>(&'a self, member: &Member) -> Vec<(&'static str, &'a Member)> {
        self.members_of(self.linked(member))
    }

    /// Every member a build of `roots` links by its normal dependencies
    /// ([`Self::edges`]), each with a shortest way from one of them:
    /// breadth first, the roots in their order, each once -- and never past
    /// a member `past` holds, which is neither reached nor followed.
    pub(crate) fn ways<'a>(
        &'a self,
        roots: impl IntoIterator<Item = &'a Member>,
        past: impl Fn(&str) -> bool,
    ) -> Ways<'a> {
        let mut ways: Ways<'a> = BTreeMap::new();
        let mut queue = VecDeque::new();
        for member in roots {
            let name = member.name.as_str();
            ways.insert(name, (vec![name], member));
            queue.push_back(member);
        }
        while let Some(member) = queue.pop_front() {
            for (kind, linked) in self.edges(member) {
                let name = linked.name.as_str();
                if kind != "normal" || ways.contains_key(name) || past(name) {
                    continue;
                }
                let mut way = ways
                    .get(member.name.as_str())
                    .map_or_else(Vec::new, |(way, _)| way.clone());
                way.push(name);
                ways.insert(name, (way, linked));
                queue.push_back(linked);
            }
        }
        ways
    }

    /// The members any target of `member` links: what its build links
    /// ([`Self::edges`]) and what its tests, examples and benchmarks link,
    /// its `[dev-dependencies]` (kind `development`), a target's among
    /// them.
    pub(crate) fn every_edge<'a>(&'a self, member: &Member) -> Vec<(&'static str, &'a Member)> {
        self.members_of(self.of_tables(member, EVERY))
    }

    /// The members among `packages`, each with its kind.
    fn members_of<'a>(
        &'a self,
        packages: Vec<(&'static str, String)>,
    ) -> Vec<(&'static str, &'a Member)> {
        packages
            .into_iter()
            .filter_map(|(kind, package)| self.member(&package).map(|linked| (kind, linked)))
            .collect()
    }

    /// The licence the workspace's crates take unless they say their own:
    /// `[workspace.package] license`.
    pub(crate) fn general_licence(&self) -> Option<&str> {
        self.root
            .as_ref()?
            .get("workspace")?
            .get("package")?
            .get("license")?
            .as_str()
    }

    /// The licence `member` is published under: its own, or the
    /// workspace's where it takes that (`license.workspace = true`) or says
    /// none.
    pub(crate) fn licence<'a>(&'a self, member: &'a Member) -> Option<&'a str> {
        match member
            .manifest
            .get("package")
            .and_then(|package| package.get("license"))
        {
            Some(toml::Value::String(licence)) => Some(licence),
            _ => self.general_licence(),
        }
    }
}

/// Whether `path` lies in `directory`.
fn within(directory: &str, path: &str) -> bool {
    path.strip_prefix(directory)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// The workspace `tree` holds.
pub(crate) fn read(tree: &Tree) -> Workspace {
    let mut workspace = Workspace::default();
    let Ok(root) = toml_of(tree, ROOT, "") else {
        return workspace;
    };
    let mut unreadable = Vec::new();
    let found = members(tree, &root, &mut unreadable);
    workspace.complete = unreadable.is_empty();
    workspace.members = found
        .into_iter()
        .map(|(name, member)| Member {
            directory: member.directory,
            name,
            manifest: member.manifest,
        })
        .collect();
    workspace.unread.extend(
        unreadable
            .iter()
            .filter_map(|finding| finding.path.strip_suffix("/Cargo.toml"))
            .map(str::to_owned),
    );
    workspace.root = Some(root);
    workspace
}

#[cfg(test)]
mod tests {
    use super::{Member, read};
    use crate::Tree;

    /// The edges `edges`, each by its member's name.
    fn named<'a>(edges: Vec<(&'static str, &'a Member)>) -> Vec<(&'static str, &'a str)> {
        edges
            .into_iter()
            .map(|(kind, linked)| (kind, linked.name.as_str()))
            .collect()
    }

    /// A tree of `files`.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// Verifies: REQ-CI-38. Technique: partition. Oracle: specification
    /// (Cargo's workspace: members listed by the root, packages renamed by
    /// `[workspace.dependencies]` or in the entry, a target's tables).
    /// The members are the root's list, each by its package's name; a
    /// crate's edges are the members its dependencies and its build
    /// dependencies name, a target's among them, a renamed one by its
    /// package, once each of a kind, and with its development dependencies
    /// where every target counts; a licence is the member's own or the
    /// workspace's.
    #[test]
    fn the_workspace_is_its_root_s_members_and_their_edges() {
        let workspace = read(&tree(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/b\", \"crates/a\", \"crates/c\"]\n\
                 [workspace.package]\nlicense = \"Apache-2.0\"\n\
                 [workspace.dependencies]\nshort = { package = \"atomos-b\", path = \"crates/b\" }\n",
            ),
            (
                "crates/a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\nlicense.workspace = true\n\
                 [dependencies]\nshort = { workspace = true }\nregex = \"1\"\n\
                 [target.'cfg(unix)'.dependencies]\natomos-b = { workspace = true }\n\
                 [build-dependencies]\nshort = { workspace = true }\n\
                 renamed = { package = \"atomos-c\", path = \"../c\" }\n\
                 [dev-dependencies]\natomos-c = { workspace = true }\n",
            ),
            (
                "crates/b/Cargo.toml",
                "[package]\nname = \"atomos-b\"\nlicense = \"GPL-3.0-or-later\"\n",
            ),
            ("crates/c/Cargo.toml", "[package]\nname = \"atomos-c\"\n"),
        ]));
        assert!(workspace.complete);
        assert!(workspace.has_root());
        let names: Vec<&str> = workspace
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect();
        assert_eq!(names, ["atomos-a", "atomos-b", "atomos-c"]);
        let a = workspace.member("atomos-a").expect("a member");
        assert_eq!(a.path(), "crates/a/Cargo.toml");
        assert_eq!(
            named(workspace.edges(a)),
            [
                ("normal", "atomos-b"),
                ("build", "atomos-b"),
                ("build", "atomos-c")
            ]
        );
        assert_eq!(
            named(workspace.every_edge(a)),
            [
                ("normal", "atomos-b"),
                ("build", "atomos-b"),
                ("build", "atomos-c"),
                ("development", "atomos-c")
            ]
        );
        assert!(
            workspace
                .linked(a)
                .contains(&("normal", "regex".to_owned()))
        );
        assert_eq!(workspace.licence(a), Some("Apache-2.0"));
        let b = workspace.member("atomos-b").expect("a member");
        assert_eq!(workspace.licence(b), Some("GPL-3.0-or-later"));
        let c = workspace.member("atomos-c").expect("a member");
        assert_eq!(workspace.licence(c), Some("Apache-2.0"));
        assert_eq!(
            workspace
                .holding("crates/b/src/lib.rs")
                .map(|member| member.name.as_str()),
            Some("atomos-b")
        );
        assert_eq!(workspace.holding("crates/bc/src/lib.rs"), None);
    }

    /// Verifies: REQ-CI-38. Technique: fault-injection. Oracle: specification
    /// (defect D8: nothing read is no pass).
    /// A root that is not there or cannot be read leaves no workspace; a
    /// member whose manifest is not there, cannot be read or names no
    /// package leaves it short of that member, and its directory unread.
    #[test]
    fn a_manifest_missing_or_unreadable_leaves_the_workspace_short_of_it() {
        let workspace = read(&Tree::new());
        assert!(!workspace.complete);
        assert!(!workspace.has_root());
        assert_eq!(workspace.general_licence(), None);
        let workspace = read(&tree(&[("Cargo.toml", "[workspace\n")]));
        assert!(!workspace.has_root());
        let workspace = read(&tree(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/gone\", \"crates/bad\", \"crates/unnamed\", \"crates/good\"]\n",
            ),
            ("crates/bad/Cargo.toml", "[package\n"),
            ("crates/unnamed/Cargo.toml", "[package]\nversion = \"1\"\n"),
            (
                "crates/good/Cargo.toml",
                "[package]\nname = \"atomos-good\"\n",
            ),
        ]));
        assert!(!workspace.complete);
        assert!(workspace.has_root());
        assert_eq!(workspace.members.len(), 1);
        assert!(workspace.is_unread("crates/bad/src/lib.rs"));
        assert!(workspace.is_unread("crates/unnamed/src/lib.rs"));
        assert!(!workspace.is_unread("crates/good/src/lib.rs"));
        assert_eq!(workspace.licence(&workspace.members[0]), None);
    }
}
