// SPDX-License-Identifier: Apache-2.0

//! A tree from before the repository's move into its domain folders
//! (roadmap M3.82), read where the rules over a change name each crate now:
//! the move rewrites the paths the rules name, and the trees before it hold
//! every crate flat.

use atomos_conformance::Tree;

/// Places the rules read, each with where its crate lay before the
/// repository's move into its domain folders (roadmap M3.82): what a tree
/// from before the move holds a place of a crate under.
pub(super) struct Places {
    /// Each place as the rules name it, and where it lay flat; none for a
    /// place of no crate, and for a crate that lies flat still.
    places: Vec<(&'static str, Option<String>)>,
}

impl Places {
    /// `places`, each with where it lay.
    pub(super) fn of(places: &[&'static str]) -> Self {
        Self {
            places: places
                .iter()
                .map(|place| (*place, atomos_conformance::domains::flat(place)))
                .collect(),
        }
    }

    /// Every place a tree of the change is read under: each as the rules
    /// name it, and where it lay before the move.
    pub(super) fn asked(&self) -> Vec<&str> {
        self.places
            .iter()
            .flat_map(|(place, flat)| [Some(*place), flat.as_deref()])
            .flatten()
            .collect()
    }

    /// `tree` with each file a place held before the move where the place
    /// is now, but where the tree holds one there already.
    pub(super) fn laid(&self, mut tree: Tree) -> Tree {
        for (place, flat) in &self.places {
            let Some(flat) = flat.as_deref() else {
                continue;
            };
            let moved: Vec<(String, Vec<u8>)> = tree
                .under(&[flat])
                .map(|(path, bytes)| (format!("{place}{}", &path[flat.len()..]), bytes.to_vec()))
                .filter(|(path, _)| tree.file(path).is_none())
                .collect();
            for (path, bytes) in moved {
                tree.insert(path, bytes);
            }
        }
        tree
    }
}

#[cfg(test)]
mod tests {
    use atomos_conformance::Tree;

    use super::Places;

    /// Verifies: CONTRIBUTING §10 (the rules over a change). Technique:
    /// partition of a place -- a crate's file, a crate's directory, a place
    /// of no crate, a crate that lies flat -- over a tree from before the
    /// repository's move, one from after it and one of neither. Oracle: the
    /// domains' layout (roadmap M3.82): what a tree holds of a crate is
    /// found where the rules name the crate now, and a file of the place
    /// itself is never replaced.
    #[test]
    fn a_tree_from_before_the_move_holds_each_crate_where_the_rules_name_it() {
        let places = Places::of(&[
            "crates/foundation/atomos-alpha/src/outstanding.rs",
            "crates/foundation/atomos-beta/src/",
            "crates/atomos-gamma/src/lib.rs",
            "ci/",
        ]);
        assert_eq!(
            places.asked(),
            [
                "crates/foundation/atomos-alpha/src/outstanding.rs",
                "crates/atomos-alpha/src/outstanding.rs",
                "crates/foundation/atomos-beta/src/",
                "crates/atomos-beta/src/",
                "crates/atomos-gamma/src/lib.rs",
                "ci/",
            ]
        );
        let tree = |files: &[(&str, &str)]| {
            let mut tree = Tree::new();
            for (path, text) in files {
                tree.insert(*path, text.as_bytes());
            }
            tree
        };
        let laid = places.laid(tree(&[
            ("crates/atomos-alpha/src/outstanding.rs", "table"),
            ("crates/atomos-beta/src/message/demo.rs", "demo"),
            ("crates/atomos-beta/src/lib.rs", "before"),
            ("crates/foundation/atomos-beta/src/lib.rs", "after"),
            ("ci/legacy.sh", "script"),
        ]));
        for (path, text) in [
            (
                "crates/foundation/atomos-alpha/src/outstanding.rs",
                Some("table"),
            ),
            (
                "crates/foundation/atomos-beta/src/message/demo.rs",
                Some("demo"),
            ),
            ("crates/foundation/atomos-beta/src/lib.rs", Some("after")),
            ("crates/foundation/atomos-alpha/src/lib.rs", None),
            ("ci/legacy.sh", Some("script")),
        ] {
            assert_eq!(laid.file(path), text.map(str::as_bytes), "{path}");
        }
        assert!(places.laid(Tree::new()).is_empty());
    }
}
