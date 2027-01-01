// SPDX-License-Identifier: Apache-2.0

//! Where every path goes: a set of moves -- a directory or a file, its
//! path before and after -- and the crates a decision renames. The
//! structure's map is read from the members' declarations
//! (`atomos_conformance::domains::declared`, each `Declared::target`), so
//! that nothing but the manifests says where a crate belongs; the tests'
//! map is made by [`super::tests_modules`] from the modules it splits.

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::tree::Tree;

/// Where the fuzz targets are before the move, and after it: the folder
/// cargo-fuzz names (roadmap M3.82). The path before is spelt in two
/// parts, as every path before the move is in the move's own program, so
/// that the move, which rewrites every whole one, leaves its program as it
/// is: it carries branches begun before the move after it.
pub const FUZZ_TARGETS: (&str, &str) = (concat!("fuzz/", "targets"), "fuzz/fuzz_targets");

/// Where paths go, and which crates are renamed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Map {
    /// Each moved path before, and after: a directory, with all below it,
    /// or a file.
    moves: BTreeMap<String, String>,
    /// Each renamed crate's name before, and after.
    renames: BTreeMap<String, String>,
}

atomos_error::error! {
    /// Why the structure's map could not be made.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// Members whose declarations could not be read: the deps stage's
        /// rule C-CRATES-3 says each.
        #[error("the members do not all declare their places: {}", .0.join("; "))]
        Undeclared(Vec<String>),
        /// No member is flat: the tree is no workspace of atomos, or it has
        /// moved already.
        #[error("no member is flat: the tree has no crate left to move")]
        Nothing,
        /// A place the move would write over.
        #[error("{0} is in the tree already, and the move would put a crate there")]
        Occupied(String),
    }
}

impl Map {
    /// The map of `moves` and `renames`.
    #[must_use]
    pub fn new(moves: BTreeMap<String, String>, renames: BTreeMap<String, String>) -> Self {
        Self { moves, renames }
    }

    /// The structure's map of `tree`: every member's directory to its
    /// declared place, the renames its members declare, and the fuzz
    /// targets' folder to cargo-fuzz's name where the tree has it.
    ///
    /// # Errors
    ///
    /// A member whose declaration cannot be read, a tree with none, and a
    /// target that is in the tree already.
    pub fn of(tree: &Tree) -> Result<Self, Refused> {
        let (declared, findings) = atomos_conformance::domains::declared(&tree.conformance());
        if !findings.is_empty() {
            return Err(Refused::Undeclared(
                findings.iter().map(ToString::to_string).collect(),
            ));
        }
        // A member in its place already is no member to move.
        let flat: Vec<_> = declared
            .iter()
            .filter(|member| member.target() != member.directory)
            .collect();
        if flat.is_empty() {
            return Err(Refused::Nothing);
        }
        let mut moves = BTreeMap::new();
        let mut renames = BTreeMap::new();
        for member in flat {
            moves.insert(member.directory.clone(), member.target());
            if let Some(name) = &member.declaration.renamed {
                renames.insert(member.package.clone(), name.clone());
            }
        }
        if tree.is_directory(FUZZ_TARGETS.0) {
            moves.insert(FUZZ_TARGETS.0.to_owned(), FUZZ_TARGETS.1.to_owned());
        }
        if let Some(occupied) = moves.values().find(|target| tree.exists(target)) {
            return Err(Refused::Occupied(occupied.clone()));
        }
        Ok(Self { moves, renames })
    }

    /// The map back: each move and rename the other way.
    #[must_use]
    pub fn inverse(&self) -> Self {
        let flip = |pairs: &BTreeMap<String, String>| {
            pairs
                .iter()
                .map(|(before, after)| (after.clone(), before.clone()))
                .collect()
        };
        Self {
            moves: flip(&self.moves),
            renames: flip(&self.renames),
        }
    }

    /// The moves, each path before and after, in the order of the paths
    /// before.
    pub fn moves(&self) -> impl Iterator<Item = (&str, &str)> {
        self.moves
            .iter()
            .map(|(before, after)| (before.as_str(), after.as_str()))
    }

    /// The renames, each crate's name before and after.
    pub fn renames(&self) -> impl Iterator<Item = (&str, &str)> {
        self.renames
            .iter()
            .map(|(before, after)| (before.as_str(), after.as_str()))
    }

    /// Whether it moves and renames nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.moves.is_empty() && self.renames.is_empty()
    }

    /// The move `path` lies in -- the longest moved path that is `path`
    /// or a directory above it -- as the path before and after.
    #[must_use]
    pub fn moved(&self, path: &str) -> Option<(&str, &str)> {
        let mut end = path.len();
        loop {
            if let Some((before, after)) = self.moves.get_key_value(&path[..end]) {
                return Some((before.as_str(), after.as_str()));
            }
            end = path[..end].rfind('/')?;
        }
    }

    /// Where `path` is after the moves.
    #[must_use]
    pub fn image<'a>(&self, path: &'a str) -> Cow<'a, str> {
        match self.moved(path) {
            Some((before, after)) => Cow::Owned(format!("{after}{}", &path[before.len()..])),
            None => Cow::Borrowed(path),
        }
    }

    /// The crate `name` is after the renames.
    #[must_use]
    pub fn renamed(&self, name: &str) -> Option<&str> {
        self.renames.get(name).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{FUZZ_TARGETS, Map, Refused};
    use crate::restructure::tree::{Entry, Tree};

    fn pairs(list: &[(&str, &str)]) -> BTreeMap<String, String> {
        list.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    fn workspace(members: &[(&str, &str)]) -> Tree {
        let listed: Vec<String> = members
            .iter()
            .map(|(name, _)| format!("\"crates/{name}\""))
            .collect();
        let mut tree = Tree::new();
        tree.insert(
            "Cargo.toml",
            Entry::file(format!("[workspace]\nmembers = [{}]\n", listed.join(", "))),
        );
        for (name, declaration) in members {
            tree.insert(
                format!("crates/{name}/Cargo.toml"),
                Entry::file(format!(
                    "[package]\nname = \"{name}\"\n\n[package.metadata.atomos]\n{declaration}\n"
                )),
            );
        }
        tree
    }

    /// Verifies: REQ-CI-597. Technique: scenario. Oracle: specification.
    #[test]
    fn the_map_is_every_member_to_its_declared_place_and_the_fuzz_targets_to_cargo_fuzz_s_folder() {
        let mut tree = workspace(&[
            ("atomos-alpha", "domain = \"foundation\""),
            (
                "atomos-beta",
                "domain = \"desktop/apps/calculator\"\nrenamed = \"atomos-calculator-beta\"",
            ),
        ]);
        tree.insert(format!("{}/read_x.rs", FUZZ_TARGETS.0), Entry::file("x"));
        let map = Map::of(&tree).unwrap();
        assert_eq!(
            map.moves().collect::<Vec<_>>(),
            [
                ("crates/atomos-alpha", "crates/foundation/atomos-alpha"),
                (
                    "crates/atomos-beta",
                    "crates/desktop/apps/calculator/atomos-calculator-beta"
                ),
                FUZZ_TARGETS,
            ]
        );
        assert_eq!(
            map.renames().collect::<Vec<_>>(),
            [("atomos-beta", "atomos-calculator-beta")]
        );
        assert_eq!(map.renamed("atomos-beta"), Some("atomos-calculator-beta"));
        assert_eq!(map.renamed("atomos-alpha"), None);
        assert_eq!(
            map.image("crates/atomos-alpha/src/lib.rs"),
            "crates/foundation/atomos-alpha/src/lib.rs"
        );
        assert_eq!(
            map.image("crates/atomos-alpha"),
            "crates/foundation/atomos-alpha"
        );
        assert_eq!(
            map.image("crates/atomos-alphabet/x"),
            "crates/atomos-alphabet/x"
        );
        assert_eq!(map.image("docs/x.md"), "docs/x.md");
        let back = map.inverse();
        assert_eq!(
            back.image("crates/foundation/atomos-alpha/src/lib.rs"),
            "crates/atomos-alpha/src/lib.rs"
        );
        assert_eq!(back.renamed("atomos-calculator-beta"), Some("atomos-beta"));
        assert!(!map.is_empty());
        assert!(Map::default().is_empty());
    }

    /// Verifies: REQ-CI-597. Technique: fault-injection. Oracle: specification.
    #[test]
    fn the_map_is_refused_where_a_member_declares_no_place_none_does_or_a_place_is_taken() {
        let undeclared = workspace(&[("atomos-alpha", "")]);
        assert!(matches!(Map::of(&undeclared), Err(Refused::Undeclared(_))));
        let none = workspace(&[]);
        assert_eq!(Map::of(&none), Err(Refused::Nothing));
        let mut taken = workspace(&[("atomos-alpha", "domain = \"foundation\"")]);
        taken.insert("crates/foundation/atomos-alpha/x", Entry::file("x"));
        assert_eq!(
            Map::of(&taken),
            Err(Refused::Occupied(
                "crates/foundation/atomos-alpha".to_owned()
            ))
        );
        for refused in [
            Refused::Undeclared(vec!["x".to_owned()]),
            Refused::Nothing,
            Refused::Occupied("y".to_owned()),
        ] {
            assert_ne!(refused.to_string(), "");
        }
    }

    /// Verifies: REQ-CI-597. Technique: boundary. Oracle: specification.
    #[test]
    fn a_file_moves_alone_and_the_longest_move_wins() {
        let map = Map::new(
            pairs(&[
                ("crates/a", "crates/x/a"),
                ("crates/a/src/b.rs", "crates/a/src/b/mod.rs"),
            ]),
            BTreeMap::new(),
        );
        assert_eq!(map.image("crates/a/src/b.rs"), "crates/a/src/b/mod.rs");
        assert_eq!(map.image("crates/a/src/c.rs"), "crates/x/a/src/c.rs");
        assert_eq!(map.moved("crates"), None);
    }
}
