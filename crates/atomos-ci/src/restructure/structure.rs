// SPDX-License-Identifier: Apache-2.0

//! Every crate into its domain, and back (the transform S; roadmap M3.82):
//! each path moved by the structure's map, each text rewritten by the
//! move's rules ([`super::text`]), the workspace's members found by globs,
//! and the declarations the map was read from removed, since from now on a
//! crate's folder is its place: one source, before the move and after it.
//! The resolved features' file, derived from the manifests, is derived
//! again for the tree moved to; the locks stay as they are.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;

use atomos_cargo::resolved;
use atomos_cargo_workspace::manifest::PLACE;

use super::map::Map;
use super::text::Rewriter;
use super::tree::{Entry, Tree};

/// The workspace's members after the move: a crate's folder is named as
/// its package and begins with `atomos-`, a domain's, a group's and a
/// component's never do, so that a crate is found at each depth a place
/// has (research `repo-standards.md` §3.2).
pub const GLOBS: [&str; 3] = [
    "crates/*/atomos-*",
    "crates/*/*/atomos-*",
    "crates/*/*/*/atomos-*",
];

/// The section of a member's manifest that declares its place, beside the
/// facts of its program, which stay.
const DECLARATION: &str = "[package.metadata.atomos]";

/// The locks, which name each package but never a member's folder: the
/// move leaves each as it is.
pub const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];

/// `tree` moved by `map`.
#[must_use]
pub fn moved(tree: &Tree, map: &Map) -> Tree {
    let rewriter = Rewriter::new(map, tree);
    // Cargo refuses a glob that finds no member, so only those that find
    // one are listed: found among the manifests' places after the move as
    // the workspace's one reader finds members.
    let manifests: Tree = tree
        .paths()
        .filter(|path| path.ends_with("/Cargo.toml"))
        .map(|path| (map.image(path).into_owned(), Entry::file("")))
        .collect();
    let members: Vec<&str> = GLOBS
        .into_iter()
        .filter(|glob| {
            let listed = atomos_cargo_workspace::manifest::Manifest {
                members: vec![(*glob).to_owned()],
                ..Default::default()
            };
            atomos_cargo_workspace::members::found_in(&Listed(&manifests), &listed)
                .is_ok_and(|found| !found.is_empty())
        })
        .collect();
    let mut moved: Tree = tree
        .iter()
        .map(|(path, entry)| {
            let after = map.image(path).into_owned();
            let manifest = path.strip_suffix("/Cargo.toml").is_some_and(|directory| {
                map.moved(directory)
                    .is_some_and(|(moved, _)| moved == directory)
            });
            let entry = changed(entry, path, |text| {
                let text = if manifest {
                    undeclared(text)
                } else {
                    text.to_owned()
                };
                rewritten(&rewriter, &text, path, &after, &members)
            });
            (after, entry)
        })
        .collect();
    if let Some(path) = features_in(tree) {
        derived(tree, &mut moved, &map.image(path));
    }
    moved
}

/// Whether `path` is the resolved features' file ([`resolved::PATH`]) --
/// read by its crate and its path within it
/// ([`atomos_conformance::domains::in_crate`]), flat or under its place, so
/// that a program built before the move or after it, whose own constant
/// the move rewrites, finds it in either tree.
#[must_use]
pub fn resolved_features(path: &str) -> bool {
    let crate_of = atomos_conformance::domains::in_crate;
    crate_of(resolved::PATH).is_some_and(|file| {
        crate_of(path).is_some_and(|it| it.folder == file.folder && it.within == file.within)
    })
}

/// Where `tree` holds the resolved features' file ([`resolved_features`]).
fn features_in(tree: &Tree) -> Option<&str> {
    tree.paths().find(|path| resolved_features(path))
}

/// The members the structure's map moves: every crate's folder.
#[must_use]
pub fn crates_of(map: &Map) -> Vec<&str> {
    map.moves()
        .map(|(before, _)| before)
        .filter(|path| path.starts_with("crates/"))
        .collect()
}

/// The resolved features' file at `path` of `to`, the tree `from` moved,
/// derived for `to` as its generator derives it from what cargo resolves,
/// which the move leaves as it was (`cargo xtask features regenerate`,
/// `atomos_cargo::resolved`): its roots and rows as they are, and its
/// inputs line the hash of `to`'s manifests and lock where it was the hash
/// of `from`'s ([`hash_of`], each tree's members its own): a fresh file
/// stays fresh, a stale one as stale as it was. A file it cannot read
/// stays as it is. Only the inputs line is written anew, every other byte
/// kept.
fn derived(from: &Tree, to: &mut Tree, path: &str) {
    if let Some(text) = to.text(path)
        && let Ok(said) = resolved::read(text)
        && hash_of(from) == Some(said.inputs)
        && let Some(hash) = hash_of(to)
    {
        // The line read at the file's start as after a line's end.
        let line = |hash: u64| format!("\ninputs\t{hash:016x}\n");
        let written = format!("\n{text}").replacen(&line(said.inputs), &line(hash), 1);
        to.insert(path, Entry::file(&written[1..]));
    }
}

/// The hash of what cargo resolves from in `tree` ([`resolved::hashed`]):
/// its root manifest, its lock and its members' manifests, its members as
/// its root finds them (`members_of`); none where the root cannot be
/// read, or a manifest or the lock is not there.
#[must_use]
pub fn hash_of(tree: &Tree) -> Option<u64> {
    let named: Vec<String> = ["Cargo.toml".to_owned(), "Cargo.lock".to_owned()]
        .into_iter()
        .chain(
            members_of(tree)?
                .iter()
                .map(|member| format!("{member}/Cargo.toml")),
        )
        .collect();
    let mut files = Vec::with_capacity(named.len());
    for name in &named {
        files.push((name.as_bytes(), tree.get(name)?.bytes.as_slice()));
    }
    Some(resolved::hashed(files))
}

/// The members of the workspace `tree`, as Cargo finds them from its root
/// manifest's `members` and `exclude` -- the flat list before the move, the
/// globs after it, whichever tree a carried commit gives -- by the
/// workspace's one reader of them
/// ([`atomos_cargo_workspace::members::found_in`]); none where the root
/// cannot be read or a member holds no manifest.
fn members_of(tree: &Tree) -> Option<Vec<String>> {
    let manifest = atomos_cargo_workspace::manifest::read(tree.text("Cargo.toml")?).ok()?;
    let found = atomos_cargo_workspace::members::found_in(&Listed(tree), &manifest).ok()?;
    Some(
        found
            .iter()
            .map(|member| member.to_string_lossy().into_owned())
            .collect(),
    )
}

/// A tree held in memory, listed as the members are found in it: its root
/// the empty path, each directory one an entry lies below.
struct Listed<'a>(&'a Tree);

impl atomos_cargo_workspace::members::Listing for Listed<'_> {
    fn root(&self) -> &Path {
        Path::new("")
    }

    /// The names below `directory`: none where no entry lies below it, a
    /// file or a path the tree does not hold.
    fn names(&self, directory: &Path) -> Result<Vec<OsString>, atomos_cargo::Unread> {
        // The root's own names are those below the empty path.
        let below = format!("{}/", directory.to_string_lossy());
        let below = below.trim_start_matches('/');
        let names: BTreeSet<OsString> = self
            .0
            .paths()
            .filter_map(|path| path.strip_prefix(below))
            .filter_map(|rest| rest.split('/').next())
            .map(OsString::from)
            .collect();
        Ok(names.into_iter().collect())
    }

    fn is_directory(&self, path: &Path) -> bool {
        self.0.is_directory(&path.to_string_lossy())
    }

    fn is_file(&self, path: &Path) -> bool {
        self.0.get(&path.to_string_lossy()).is_some()
    }
}

/// `tree`, moved by `map`, moved back: the inverse of [`moved`] but for
/// the declarations it removed, which no tree after the move holds, and the
/// members' order, which the globs do not keep: they are listed back in the
/// order of their paths.
#[must_use]
pub fn returned(tree: &Tree, map: &Map) -> Tree {
    let back = map.inverse();
    let rewriter = Rewriter::new(&back, tree);
    let members = crates_of(map);
    let mut returned: Tree = tree
        .iter()
        .map(|(path, entry)| {
            let after = back.image(path).into_owned();
            let entry = changed(entry, path, |text| {
                rewritten(&rewriter, text, path, &after, &members)
            });
            (after, entry)
        })
        .collect();
    if let Some(path) = features_in(&returned).map(str::to_owned) {
        derived(tree, &mut returned, &path);
    }
    returned
}

/// `entry` at `path` with its text changed by `change`, where it has text
/// the move's rules read.
fn changed(entry: &Entry, path: &str, change: impl FnOnce(&str) -> String) -> Entry {
    match entry.text().filter(|_| super::rewritable(path)) {
        Some(text) => Entry {
            kind: entry.kind,
            bytes: change(text).into_bytes(),
        },
        None => entry.clone(),
    }
}

/// `text` of the file at `before`, which goes to `after`, rewritten: the
/// root manifest's members made `members`, and every text by the move's
/// rules.
fn rewritten(
    rewriter: &Rewriter<'_>,
    text: &str,
    before: &str,
    after: &str,
    members: &[&str],
) -> String {
    let text = rewriter.rewrite(text, before, after);
    if before == "Cargo.toml" {
        with_members(&text, members)
    } else {
        text
    }
}

/// `manifest` without its declaration of its place: the key of the place
/// in its section ([`PLACE`]), with the comment lines above it, and
/// the section's header and the blank line after it too where no key of
/// the program's is left in it.
#[must_use]
pub fn undeclared(manifest: &str) -> String {
    let mut kept = String::with_capacity(manifest.len());
    let mut section: Vec<&str> = Vec::new();
    for line in manifest.split_inclusive('\n') {
        let content = line.trim_end();
        if content == DECLARATION {
            section.push(line);
        } else if section.is_empty() {
            kept.push_str(line);
        } else if content.is_empty() {
            kept.push_str(&without_place(&section, line));
            section.clear();
        } else {
            section.push(line);
        }
    }
    if !section.is_empty() {
        kept.push_str(&without_place(&section, ""));
    }
    kept
}

/// `section` -- the header of the declaration and its lines -- and `end`,
/// the blank line after it, without the key of the place and the comment
/// lines above it: nothing where no other key is left.
fn without_place(section: &[&str], end: &str) -> String {
    let (header, lines) = section
        .split_first()
        .map_or(("", &[][..]), |(header, lines)| (*header, lines));
    let mut left = String::new();
    let mut comments = String::new();
    for line in lines {
        let content = line.trim_start();
        let key = content.split('=').next().unwrap_or_default().trim();
        if content.starts_with('#') {
            comments.push_str(line);
        } else if key == PLACE {
            comments.clear();
        } else {
            left.push_str(&comments);
            comments.clear();
            left.push_str(line);
        }
    }
    if left.is_empty() {
        String::new()
    } else {
        format!("{header}{left}{comments}{end}")
    }
}

/// `manifest`, the workspace's root, with its members `members`, a line
/// each, in place of the list it has.
#[must_use]
pub fn with_members(manifest: &str, members: &[&str]) -> String {
    let Some(start) = manifest.find("\nmembers = [\n").map(|at| at + 1) else {
        return manifest.to_owned();
    };
    let Some(length) = manifest[start..].find("\n]\n") else {
        return manifest.to_owned();
    };
    let listed = members.iter().fold(String::new(), |mut listed, member| {
        listed.push_str("    \"");
        listed.push_str(member);
        listed.push_str("\",\n");
        listed
    });
    format!(
        "{}members = [\n{listed}]\n{}",
        &manifest[..start],
        &manifest[start + length + 3..]
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_cargo::resolved::{self, Resolved};

    use super::{GLOBS, hash_of, moved, returned, undeclared, with_members};
    use crate::restructure::map::Map;
    use crate::restructure::tree::{Entry, Tree};

    const ROOT: &str = "[workspace]\nmembers = [\n    \"crates/atomos-b\",\n    \"crates/atomos-a\",\n]\n\n[workspace.dependencies]\natomos-a = { path = \"crates/atomos-a\" }\natomos-b = { path = \"crates/atomos-b\" }\n";

    const LOCK: &str = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"atomos-a\"\nversion = \"0.1.0\"\ndependencies = [\n \"atomos-b\",\n \"zed\",\n]\n\n[[package]]\nname = \"atomos-b\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"zed\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"00\"\n";

    fn tree() -> Tree {
        [
            ("Cargo.toml", ROOT.to_owned()),
            ("Cargo.lock", LOCK.to_owned()),
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\n# Why.\ndomain = \"foundation\"\n\n[dependencies]\natomos-b = { workspace = true }\n".to_owned(),
            ),
            ("crates/atomos-a/src/lib.rs", "//! Uses atomos_b.\npub use atomos_b::x;\n".to_owned()),
            (
                "crates/atomos-b/Cargo.toml",
                "[package]\nname = \"atomos-b\"\n\n[package.metadata.atomos]\ndomain = \"tools\"\n".to_owned(),
            ),
            ("crates/atomos-b/src/lib.rs", "pub fn x() {}\n".to_owned()),
            ("fuzz/targets/read_a.rs", "fn main() {}\n".to_owned()),
            ("fuzz/corpus/read_a/1", "crates/atomos-a".to_owned()),
            ("docs/x.md", "In `crates/atomos-b/src/lib.rs` and `fuzz/targets/`.\n".to_owned()),
        ]
        .into_iter()
        .map(|(path, text): (&str, String)| (path.to_owned(), Entry::file(text)))
        .collect()
    }

    /// Where a tree before the move holds the resolved features' file,
    /// whichever side of the move the constant of this build stands on.
    pub(crate) fn resolved_features_flat() -> String {
        atomos_conformance::domains::flat(resolved::PATH)
            .unwrap_or_else(|| resolved::PATH.to_owned())
    }

    /// The resolved features' file of `inputs`, its roots each with the
    /// rows of `crates`, in the order given.
    fn features(inputs: u64, roots: &[&str], crates: &[&str]) -> String {
        Resolved {
            inputs,
            roots: roots
                .iter()
                .map(|root| {
                    let rows = crates
                        .iter()
                        .map(|name| (format!("{name} 0.1.0"), "-".to_owned()))
                        .collect();
                    ((*root).to_owned(), rows)
                })
                .collect(),
        }
        .written()
        .expect("written")
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification
    /// -- the resolved features are derived from the manifests (`cargo
    /// xtask features regenerate`): a fresh file is fresh after the move,
    /// its rows as they were; the inverse gives it back, fresh for the
    /// manifests it gives back; and a stale file keeps its hash, as stale
    /// as it was, as does a file that is no such file.
    #[test]
    fn the_resolved_features_are_derived_again_for_the_tree_moved_to() {
        let path = resolved_features_flat();
        let map = Map::of(&tree()).unwrap();
        let roots = [
            "workspace",
            "workspace-tests",
            "release",
            "atomos-a",
            "atomos-b",
            "atomos-c",
        ];
        let names = ["atomos-a", "atomos-b", "atomos-c"];
        let mut before = tree();
        let fresh = hash_of(&before).expect("every manifest and the lock");
        before.insert(path.as_str(), Entry::file(features(fresh, &roots, &names)));
        let after = moved(&before, &map);
        let moved_to = map.image(path.as_str());
        assert_eq!(
            after.text(&moved_to),
            Some(
                features(
                    hash_of(&after).expect("every manifest and the lock"),
                    &roots,
                    &names,
                )
                .as_str()
            )
        );
        let back = returned(&after, &map);
        let given_back = hash_of(&back).expect("every manifest and the lock");
        assert_ne!(given_back, fresh, "the declarations are not given back");
        assert_eq!(
            back.text(path.as_str()),
            Some(features(given_back, &roots, &names).as_str())
        );
        before.insert(path.as_str(), Entry::file(features(7, &roots, &names)));
        let stale =
            resolved::read(moved(&before, &map).text(&moved_to).expect("there")).expect("read");
        assert_eq!(stale.inputs, 7);
        before.insert(path.as_str(), Entry::file("no rows\n"));
        assert_eq!(moved(&before, &map).text(&moved_to), Some("no rows\n"));
        let mut without_lock = tree();
        without_lock.remove("Cargo.lock");
        assert_eq!(hash_of(&without_lock), None);
    }

    /// Verifies: REQ-CI-597. Technique: partition (members listed, found by
    /// a glob, a manifest no entry names; a root unread). Oracle:
    /// specification -- the hash is `atomos_cargo::resolved::hashed` of the
    /// root, the lock and the members' manifests as the root finds them.
    #[test]
    fn the_hash_is_of_the_members_the_root_finds_listed_or_by_a_glob() {
        let file = |text: &str| Entry::file(text.to_owned());
        let mut placed = Tree::new();
        placed.insert(
            "Cargo.toml",
            file("[workspace]\nmembers = [\"crates/*/atomos-*\", \"tools/x\"]\n"),
        );
        placed.insert("Cargo.lock", file("version = 4\n"));
        placed.insert(
            "crates/build/atomos-a/Cargo.toml",
            file("[package]\nname = \"atomos-a\"\n"),
        );
        placed.insert("tools/x/Cargo.toml", file("[package]\nname = \"x\"\n"));
        placed.insert(
            "crates/build/helper/Cargo.toml",
            file("[package]\nname = \"helper\"\n"),
        );
        placed.insert("fuzz/Cargo.toml", file("[package]\nname = \"fuzz\"\n"));
        let named = [
            "Cargo.toml",
            "Cargo.lock",
            "crates/build/atomos-a/Cargo.toml",
            "tools/x/Cargo.toml",
        ];
        let expected = resolved::hashed(named.iter().map(|path| {
            (
                path.as_bytes(),
                placed.get(path).expect("there").bytes.as_slice(),
            )
        }));
        assert_eq!(hash_of(&placed), Some(expected));
        placed.insert("Cargo.toml", file("[workspace\n"));
        assert_eq!(hash_of(&placed), None);
    }

    /// Verifies: REQ-CI-597. Technique: partition (a glob's member
    /// excluded; a glob's directory without a manifest). Oracle: Cargo's
    /// rules as the workspace's one reader of members holds them
    /// (`atomos_cargo_workspace::members::found`): a member `exclude`
    /// names is none, and a directory a glob finds without a manifest is
    /// no workspace Cargo loads -- the hash is of the members Cargo finds,
    /// or none.
    #[test]
    fn the_hash_is_of_the_members_cargo_finds_by_the_one_reader() {
        let file = |text: &str| Entry::file(text.to_owned());
        let mut placed = Tree::new();
        placed.insert(
            "Cargo.toml",
            file("[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/skip\"]\n"),
        );
        placed.insert("Cargo.lock", file("version = 4\n"));
        placed.insert("crates/a/Cargo.toml", file("[package]\nname = \"a\"\n"));
        placed.insert(
            "crates/skip/Cargo.toml",
            file("[package]\nname = \"skip\"\n"),
        );
        let named = ["Cargo.toml", "Cargo.lock", "crates/a/Cargo.toml"];
        let expected = resolved::hashed(named.iter().map(|path| {
            (
                path.as_bytes(),
                placed.get(path).expect("there").bytes.as_slice(),
            )
        }));
        assert_eq!(hash_of(&placed), Some(expected));
        placed.insert("crates/empty/README.md", file("no manifest\n"));
        assert_eq!(hash_of(&placed), None);
    }

    /// Verifies: REQ-CI-597. Technique: scenario. Oracle: specification.
    #[test]
    fn every_crate_goes_to_its_place_and_says_so_nowhere_else() {
        let before = tree();
        let map = Map::of(&before).unwrap();
        let after = moved(&before, &map);
        assert_eq!(
            after.paths().collect::<Vec<_>>(),
            [
                "Cargo.lock",
                "Cargo.toml",
                "crates/foundation/atomos-a/Cargo.toml",
                "crates/foundation/atomos-a/src/lib.rs",
                "crates/tools/atomos-b/Cargo.toml",
                "crates/tools/atomos-b/src/lib.rs",
                "docs/x.md",
                "fuzz/corpus/read_a/1",
                "fuzz/targets/read_a.rs",
            ]
        );
        assert_eq!(
            after.text("Cargo.toml"),
            Some(
                "[workspace]\nmembers = [\n    \"crates/*/atomos-*\",\n]\n\n[workspace.dependencies]\natomos-a = { path = \"crates/foundation/atomos-a\" }\natomos-b = { path = \"crates/tools/atomos-b\" }\n"
            )
        );
        assert_eq!(
            after.text("crates/foundation/atomos-a/Cargo.toml"),
            Some(
                "[package]\nname = \"atomos-a\"\n\n[dependencies]\natomos-b = { workspace = true }\n"
            )
        );
        assert_eq!(
            after.text("crates/tools/atomos-b/Cargo.toml"),
            Some("[package]\nname = \"atomos-b\"\n\n")
        );
        assert_eq!(
            after.text("crates/foundation/atomos-a/src/lib.rs"),
            Some("//! Uses atomos_b.\npub use atomos_b::x;\n")
        );
        assert_eq!(
            after.text("docs/x.md"),
            Some("In `crates/tools/atomos-b/src/lib.rs` and `fuzz/targets/`.\n")
        );
        assert_eq!(after.text("fuzz/corpus/read_a/1"), Some("crates/atomos-a"));
        assert_eq!(after.text("Cargo.lock"), Some(LOCK));
        let back = returned(&after, &map);
        let mut expected = before.clone();
        expected.insert(
            "Cargo.toml",
            Entry::file(with_members(ROOT, &["crates/atomos-a", "crates/atomos-b"])),
        );
        for manifest in ["crates/atomos-a/Cargo.toml", "crates/atomos-b/Cargo.toml"] {
            let text = undeclared(before.text(manifest).unwrap());
            expected.insert(manifest, Entry::file(text));
        }
        assert_eq!(back, expected);
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn a_declaration_goes_whole_and_nothing_else() {
        assert_eq!(
            undeclared("[package]\n\n[package.metadata.atomos]\ndomain = \"x\"\n"),
            "[package]\n\n"
        );
        assert_eq!(undeclared("[package]\n"), "[package]\n");
        assert_eq!(
            undeclared(
                "[package]\n\n[package.metadata.atomos]\ncarried = false\n# Where.\n\
                 domain = \"x\"\n# Its program.\nrole = \"app\"\n\n\
                 [dependencies]\n"
            ),
            "[package]\n\n[package.metadata.atomos]\ncarried = false\n# Its program.\n\
             role = \"app\"\n\n[dependencies]\n"
        );
        // The place goes alone: a name declared for the crate beside it is
        // another change's to carry out, and stays for it.
        assert_eq!(
            undeclared(
                "[package]\n\n[package.metadata.atomos]\n# Where.\ndomain = \"x\"\n\
                 # Its name to come.\nrenamed = \"atomos-y\"\n"
            ),
            "[package]\n\n[package.metadata.atomos]\n# Its name to come.\n\
             renamed = \"atomos-y\"\n"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn members_are_replaced_where_the_root_lists_them() {
        assert_eq!(
            with_members("[workspace]\nmembers = [\n    \"a\",\n]\n", &GLOBS[..1]),
            "[workspace]\nmembers = [\n    \"crates/*/atomos-*\",\n]\n"
        );
        assert_eq!(with_members("[workspace]\n", &GLOBS), "[workspace]\n");
        assert_eq!(
            with_members("[workspace]\nmembers = [\n", &GLOBS),
            "[workspace]\nmembers = [\n"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition (flat, placed, another
    /// file of the crate, another crate). Oracle: specification.
    /// The resolved features' file is found by its crate and its path
    /// within it, so that a program built before the move or after it finds
    /// it in either tree.
    #[test]
    fn the_resolved_features_file_is_found_flat_or_placed() {
        use super::resolved_features;
        assert!(resolved_features(resolved::PATH));
        assert!(resolved_features(
            "crates/build/atomos-epoch/data/resolved-features.tsv"
        ));
        assert!(!resolved_features(
            "crates/atomos-epoch/data/release-set.tsv"
        ));
        assert!(!resolved_features(
            "crates/atomos-epochs/data/resolved-features.tsv"
        ));
        assert!(!resolved_features("data/resolved-features.tsv"));
    }
}
