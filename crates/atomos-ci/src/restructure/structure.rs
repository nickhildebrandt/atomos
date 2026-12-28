// SPDX-License-Identifier: Apache-2.0

//! Every crate into its domain, and back (the transform S; roadmap M3.82):
//! each path moved by the structure's map, each text rewritten by the
//! move's rules ([`super::text`]), the workspace's members found by globs,
//! each renamed crate's name changed in both locks, and the declarations
//! the map was read from removed, since from now on a crate's folder is its
//! place: one source, before the move and after it.

use std::collections::BTreeMap;

use atomos_cargo_workspace::manifest::PLACE;

use super::map::Map;
use super::text::Rewriter;
use super::tree::{Entry, Tree};
use crate::fold::locks;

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

/// The locks, whose packages are renamed by name.
pub const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];

/// `tree` moved by `map`.
#[must_use]
pub fn moved(tree: &Tree, map: &Map) -> Tree {
    let rewriter = Rewriter::new(map, tree);
    // Cargo refuses a glob that finds no member, so only those that find
    // one are listed.
    let manifests: Vec<String> = tree
        .paths()
        .filter_map(|path| {
            map.image(path)
                .strip_suffix("/Cargo.toml")
                .map(str::to_owned)
        })
        .collect();
    let members: Vec<&str> = GLOBS
        .into_iter()
        .filter(|glob| manifests.iter().any(|directory| globbed(glob, directory)))
        .collect();
    tree.iter()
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
                rewritten(&rewriter, map, &text, path, &after, &members)
            });
            (after, entry)
        })
        .collect()
}

/// Whether the glob `glob` -- each component a name, or a name's beginning
/// ended by `*` -- finds `directory`.
fn globbed(glob: &str, directory: &str) -> bool {
    let globs: Vec<&str> = glob.split('/').collect();
    let names: Vec<&str> = directory.split('/').collect();
    globs.len() == names.len()
        && globs.iter().zip(&names).all(|(glob, name)| {
            glob.strip_suffix('*')
                .map_or(glob == name, |beginning| name.starts_with(beginning))
        })
}

/// `tree`, moved by `map`, moved back: the inverse of [`moved`] but for
/// the declarations it removed, which no tree after the move holds, and the
/// members' order, which the globs do not keep: they are listed back in the
/// order of their paths.
#[must_use]
pub fn returned(tree: &Tree, map: &Map) -> Tree {
    let back = map.inverse();
    let rewriter = Rewriter::new(&back, tree);
    let members: Vec<&str> = map
        .moves()
        .map(|(before, _)| before)
        .filter(|path| path.starts_with("crates/"))
        .collect();
    tree.iter()
        .map(|(path, entry)| {
            let after = back.image(path).into_owned();
            let entry = changed(entry, path, |text| {
                rewritten(&rewriter, &back, text, path, &after, &members)
            });
            (after, entry)
        })
        .collect()
}

/// `entry` at `path` with its text changed by `change`, where it has text
/// the move's rules read.
fn changed(entry: &Entry, path: &str, change: impl FnOnce(&str) -> String) -> Entry {
    match entry
        .text()
        .filter(|_| super::rewritable(path) || LOCKS.contains(&path))
    {
        Some(text) => Entry {
            kind: entry.kind,
            bytes: change(text).into_bytes(),
        },
        None => entry.clone(),
    }
}

/// `text` of the file at `before`, which goes to `after`, rewritten: a
/// lock's packages renamed, the root manifest's members made `members`,
/// and every other text by the move's rules.
fn rewritten(
    rewriter: &Rewriter<'_>,
    map: &Map,
    text: &str,
    before: &str,
    after: &str,
    members: &[&str],
) -> String {
    if LOCKS.contains(&before) {
        return relocked(text, map);
    }
    let text = rewriter.rewrite(text, before, after);
    if before == "Cargo.toml" {
        with_members(&text, members)
    } else {
        text
    }
}

/// `manifest` without its declaration of its place: the keys of the place
/// in its section ([`PLACE`]), each with the comment lines above it, and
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
/// the blank line after it, without the keys of the place and the comment
/// lines above each: nothing where no other key is left.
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
        } else if PLACE.contains(&key) {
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

/// `lock` with each of `map`'s renamed members renamed, written as Cargo
/// writes it; a lock that holds none of them, or cannot be read, as it is.
#[must_use]
pub fn relocked(lock: &str, map: &Map) -> String {
    let Ok(read) = locks::read(lock) else {
        return lock.to_owned();
    };
    let renamed = |id: &locks::Id| match (&id.source, map.renamed(&id.name)) {
        (None, Some(name)) => locks::Id {
            name: name.to_owned(),
            ..id.clone()
        },
        _ => id.clone(),
    };
    if !read.packages.keys().any(|id| renamed(id) != *id) {
        return lock.to_owned();
    }
    let packages: BTreeMap<locks::Id, locks::Package> = read
        .packages
        .values()
        .map(|package| {
            let package = locks::Package {
                id: renamed(&package.id),
                checksum: package.checksum.clone(),
                dependencies: package.dependencies.iter().map(renamed).collect(),
            };
            (package.id.clone(), package)
        })
        .collect();
    locks::written(&locks::Lock {
        head: read.head,
        packages,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{GLOBS, moved, relocked, returned, undeclared, with_members};
    use crate::restructure::map::{FUZZ_TARGETS, Map};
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
                "[package]\nname = \"atomos-b\"\n\n[package.metadata.atomos]\ndomain = \"tools\"\nrenamed = \"atomos-tools-b\"\n".to_owned(),
            ),
            ("crates/atomos-b/src/lib.rs", "pub fn x() {}\n".to_owned()),
            (&format!("{}/read_a.rs", FUZZ_TARGETS.0), "fn main() {}\n".to_owned()),
            ("fuzz/corpus/read_a/1", "crates/atomos-a".to_owned()),
            ("docs/x.md", format!("In `crates/atomos-b/src/lib.rs` and `{}/`.\n", FUZZ_TARGETS.0)),
        ]
        .into_iter()
        .map(|(path, text): (&str, String)| (path.to_owned(), Entry::file(text)))
        .collect()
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
                "crates/tools/atomos-tools-b/Cargo.toml",
                "crates/tools/atomos-tools-b/src/lib.rs",
                "docs/x.md",
                "fuzz/corpus/read_a/1",
                "fuzz/fuzz_targets/read_a.rs",
            ]
        );
        assert_eq!(
            after.text("Cargo.toml"),
            Some(
                "[workspace]\nmembers = [\n    \"crates/*/atomos-*\",\n]\n\n[workspace.dependencies]\natomos-a = { path = \"crates/foundation/atomos-a\" }\natomos-tools-b = { path = \"crates/tools/atomos-tools-b\" }\n"
            )
        );
        assert_eq!(
            after.text("crates/foundation/atomos-a/Cargo.toml"),
            Some(
                "[package]\nname = \"atomos-a\"\n\n[dependencies]\natomos-tools-b = { workspace = true }\n"
            )
        );
        assert_eq!(
            after.text("crates/tools/atomos-tools-b/Cargo.toml"),
            Some("[package]\nname = \"atomos-tools-b\"\n\n")
        );
        assert_eq!(
            after.text("crates/foundation/atomos-a/src/lib.rs"),
            Some("//! Uses atomos_tools_b.\npub use atomos_tools_b::x;\n")
        );
        assert_eq!(
            after.text("docs/x.md"),
            Some("In `crates/tools/atomos-tools-b/src/lib.rs` and `fuzz/fuzz_targets/`.\n")
        );
        assert_eq!(after.text("fuzz/corpus/read_a/1"), Some("crates/atomos-a"));
        assert!(
            after
                .text("Cargo.lock")
                .unwrap()
                .contains("name = \"atomos-tools-b\"")
        );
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
                 domain = \"x\"\nrenamed = \"atomos-y\"\n# Its program.\nrole = \"app\"\n\n\
                 [dependencies]\n"
            ),
            "[package]\n\n[package.metadata.atomos]\ncarried = false\n# Its program.\n\
             role = \"app\"\n\n[dependencies]\n"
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

    /// Verifies: REQ-CI-597. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_lock_without_a_renamed_member_or_unreadable_stays_as_it_is() {
        let map = Map::new(
            BTreeMap::new(),
            [("atomos-x".to_owned(), "atomos-y".to_owned())].into(),
        );
        assert_eq!(relocked(LOCK, &map), LOCK);
        assert_eq!(relocked("not a lock [[", &map), "not a lock [[");
        let renamed = Map::new(
            BTreeMap::new(),
            [("atomos-a".to_owned(), "atomos-z".to_owned())].into(),
        );
        let lock = relocked(LOCK, &renamed);
        // Cargo's order: the renamed package goes after the others.
        assert!(lock.find("name = \"atomos-b\"") < lock.find("name = \"atomos-z\""));
        assert_eq!(relocked(&lock, &renamed.inverse()), LOCK);
    }
}
