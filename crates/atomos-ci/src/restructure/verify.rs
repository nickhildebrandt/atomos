// SPDX-License-Identifier: Apache-2.0

//! The checks of the move that read the trees alone (research
//! `repo-structure.md` §6.3): V1, every path where the maps put it and no
//! other; V2, how many files moved unchanged; V3, the inverse transform
//! giving the tree back; V4, the locks the same, byte for byte; and V13,
//! no flat path left. The checks that build and run both trees -- V5, V6
//! and V11 -- are [`super::compare`]'s.

use std::collections::BTreeSet;

use atomos_cargo::resolved;

use super::Restructured;
use super::map::Map;
use super::structure::{self, LOCKS};
use super::tests_modules;
use super::text::{self, Form};
use super::tree::Tree;

/// A check's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Its name, `V1` to `V13`.
    pub name: &'static str,
    /// What it holds, as a sentence.
    pub holds: &'static str,
    /// Whether it held.
    pub held: bool,
    /// What it found: each failure, or each difference it allows with its
    /// reason.
    pub found: Vec<String>,
}

/// The checks of `restructured` that read its trees alone.
#[must_use]
pub fn checked(restructured: &Restructured) -> Vec<Check> {
    vec![
        paths(restructured),
        unchanged(restructured),
        inverse(restructured),
        locks(restructured),
        flat(restructured),
    ]
}

/// Where every path of the tree before goes, by the tests' map and then the
/// structure's.
fn image(restructured: &Restructured, path: &str) -> String {
    let split = restructured.tests.image(path);
    restructured.structure.image(&split).into_owned()
}

/// V1: the paths after are the images of the paths before, and the tests'
/// new files moved by the structure's map: nothing lost, nothing else made.
fn paths(restructured: &Restructured) -> Check {
    let kept: BTreeSet<String> = restructured
        .before
        .paths()
        .map(|path| restructured.tests.image(path).into_owned())
        .collect();
    let expected: BTreeSet<String> = restructured
        .before
        .paths()
        .map(|path| image(restructured, path))
        .chain(
            restructured
                .split
                .paths()
                .filter(|path| !kept.contains(*path))
                .map(|path| restructured.structure.image(path).into_owned()),
        )
        .collect();
    let found: BTreeSet<String> = restructured.after.paths().map(str::to_owned).collect();
    let mut wrong: Vec<String> = expected
        .difference(&found)
        .map(|path| format!("{path} is missing"))
        .collect();
    wrong.extend(
        found
            .difference(&expected)
            .map(|path| format!("{path} was made")),
    );
    Check {
        name: "V1",
        holds: "every path is where the maps put it, and no other was made or lost",
        held: wrong.is_empty(),
        found: wrong,
    }
}

/// V2: how many files moved and kept their bytes, how many were changed,
/// and how many the tests' move made: a count, which holds always.
fn unchanged(restructured: &Restructured) -> Check {
    let mut same = 0;
    let mut changed = 0;
    for (path, entry) in restructured.before.iter() {
        if restructured.after.get(&image(restructured, path)) == Some(entry) {
            same += 1;
        } else {
            changed += 1;
        }
    }
    let made = restructured
        .after
        .len()
        .saturating_sub(restructured.before.len());
    Check {
        name: "V2",
        holds: "the files moved unchanged, the files changed and the files made, counted",
        held: true,
        found: vec![format!("{same} unchanged, {changed} changed, {made} made")],
    }
}

/// V3: the inverse transforms give the tree before back, but where it is
/// known they cannot -- each said with its reason: the root's members,
/// listed back in the order of their paths; the declarations the move
/// removes; a folder that held a leaf module alone, joined back as the
/// leaf, its relative paths written from the leaf's place; a module whose
/// tests were in a file of their own before the move, which T leaves and
/// its inverse writes into the module as it writes every one -- given back
/// as the inverse gives back the tree before, at its leaf where its folder
/// held it and its tests alone, and read so for what else differs in it;
/// and a line that said a moved path already, which the inverse reads as
/// moved, in those of its tokens alone.
fn inverse(restructured: &Restructured) -> Check {
    let mut returned = restructured.after.clone();
    if restructured.steps.structure {
        returned = structure::returned(&returned, &restructured.structure);
    }
    if restructured.steps.tests {
        returned = tests_modules::joined(&returned).0;
    }
    let before = &restructured.before;
    // The modules whose tests were in a file of their own already, as the
    // inverse joins them in the tree before.
    let joined_before = restructured
        .steps
        .tests
        .then(|| tests_modules::joined(before).0);
    let identity = Map::default();
    let reader = text::Rewriter::new(&identity, before);
    let news = news(restructured, &returned);
    let mut wrong = Vec::new();
    let mut allowed = Vec::new();
    let paths: BTreeSet<&str> = before.paths().chain(returned.paths()).collect();
    for path in paths {
        let (was, is) = (before.get(path), returned.get(path));
        if was == is {
            continue;
        }
        if joined_before
            .as_ref()
            .is_some_and(|joined| joined.get(path) == is)
        {
            allowed.push(format!(
                "{path}: a module's tests in a file of their own before the move, which the inverse writes into the module"
            ));
            continue;
        }
        // A module whose tests were in a file of their own is read as the
        // inverse writes it, joined, for what else differs in it: at its own
        // path, or at its leaf's where it was a folder of its module and its
        // tests alone, which the inverse joins back as the leaf.
        let was = joined_before
            .as_ref()
            .and_then(|joined| joined.get(path))
            .or(was);
        let (was_text, is_text) = (
            was.and_then(|entry| entry.text()),
            is.and_then(|entry| entry.text()),
        );
        if let (Some(was_text), Some(is_text)) = (was_text, is_text)
            && let Some(reason) = known(
                (restructured, &returned),
                &reader,
                path,
                (was_text, is_text),
                &news,
            )
        {
            allowed.push(format!("{path}: {reason}"));
            continue;
        }
        if let Some(leaf) = path
            .strip_suffix("/mod.rs")
            .map(|folder| format!("{folder}.rs"))
            && is.is_none()
            && joined_as_leaf(before, &returned, &reader, path, &leaf)
        {
            allowed.push(format!(
                "{path}: a folder that held its leaf module alone, joined back as {leaf}"
            ));
            continue;
        }
        if text::extended(path, "rs")
            && was.is_none()
            && joined_as_leaf(
                before,
                &returned,
                &reader,
                &format!("{}/mod.rs", path.trim_end_matches(".rs")),
                path,
            )
        {
            continue;
        }
        wrong.push(match (was, is) {
            (Some(_), None) => format!("{path} is not given back"),
            (None, Some(_)) => format!("{path} is given back and was not there"),
            _ => changed_at(path, was_text, is_text),
        });
    }
    let held = wrong.is_empty();
    wrong.extend(allowed);
    Check {
        name: "V3",
        holds: "the inverse transforms give the tree back, but for what they are known not to",
        held,
        found: wrong,
    }
}

/// `path` given back changed, said with its first changed line where it is
/// text.
fn changed_at(path: &str, was: Option<&str>, is: Option<&str>) -> String {
    let (Some(was), Some(is)) = (was, is) else {
        return format!("{path} is given back changed");
    };
    let mut lines = was.lines().zip(is.lines()).enumerate();
    match lines.find(|(_, (was, is))| was != is) {
        Some((number, (was, is))) => {
            format!("{path}:{} is given back as {is:?}, was {was:?}", number + 1)
        }
        None => format!("{path} is given back with other lines at its end"),
    }
}

/// Why the text `is`, given back at `path` in `returned`, may differ from
/// `was`, the tree's before, read by `reader`: none where it may not.
fn known(
    (restructured, returned): (&Restructured, &Tree),
    reader: &text::Rewriter<'_>,
    path: &str,
    (was, is): (&str, &str),
    news: &[&str],
) -> Option<&'static str> {
    let structure = &restructured.structure;
    if !structure.is_empty() {
        if path == "Cargo.toml" {
            let members: Vec<&str> = structure
                .moves()
                .map(|(before, _)| before)
                .filter(|path| path.starts_with("crates/"))
                .collect();
            return (structure::with_members(was, &members) == is)
                .then_some("its members, listed in the order of their paths");
        }
        let directory = path.strip_suffix("/Cargo.toml").unwrap_or_default();
        if structure
            .moved(directory)
            .is_some_and(|(moved, _)| moved == directory)
            && structure::undeclared(was) == is
        {
            return Some("its declaration of its place, which the move removes");
        }
        // The resolved features, derived again for each tree: fresh before,
        // and given back with the hash of the manifests as the inverse gives
        // them back.
        if structure::resolved_features(path)
            && let (Ok(was), Ok(is)) = (resolved::read(was), resolved::read(is))
            && was.roots == is.roots
            && structure::hash_of(&restructured.before) == Some(was.inputs)
            && structure::hash_of(returned) == Some(is.inputs)
        {
            return Some(
                "its inputs line, the hash of the manifests the inverse gives back without the declarations the move removes",
            );
        }
    }
    let (was_lines, is_lines): (Vec<&str>, Vec<&str>) =
        (was.lines().collect(), is.lines().collect());
    if was_lines.len() != is_lines.len() {
        return None;
    }
    let changed: Vec<(&&str, &&str)> = was_lines
        .iter()
        .zip(&is_lines)
        .filter(|(was, is)| was != is)
        .collect();
    if changed
        .iter()
        .all(|(was, is)| differ_in_news(was, is, news))
    {
        return Some("a line said a moved path before the move, which the inverse reads as moved");
    }
    let dead = changed.iter().all(|(was, is)| {
        let gone: Vec<(usize, &str)> = tokens(was)
            .filter(|(_, token)| {
                token.trim_start_matches('/').starts_with("..") && !is.contains(token)
            })
            .collect();
        !gone.is_empty()
            && gone
                .iter()
                .all(|(at, token)| !reader.names(&was[..*at], token, path))
    });
    dead.then_some("a path that named nothing before the move (a dead link), which reads from the deeper place as the live one the inverse gives back")
}

/// The paths the move made, which a line of the tree before may have said
/// already: where the structure moved, where T moved, and the folders'
/// modules the inverse, `returned`, joins back as their leaves --
/// a folder that held its leaf module alone comes back as the leaf, and so
/// does every path that names its `mod.rs`.
fn news<'a>(restructured: &'a Restructured, returned: &Tree) -> Vec<&'a str> {
    let leaves = restructured.before.paths().filter(|path| {
        path.strip_suffix("/mod.rs").is_some_and(|folder| {
            returned.get(path).is_none() && returned.get(&format!("{folder}.rs")).is_some()
        })
    });
    restructured
        .structure
        .moves()
        .map(|(_, after)| after)
        .chain(restructured.tests.moves().map(|(_, after)| after))
        .chain(leaves)
        .collect()
}

/// Whether `leaf`, as the inverse gives it back, is the folder's module
/// `module` of the tree `before` joined back as its leaf: the same, or with
/// its relative paths written from the leaf's place, as the inverse writes
/// them.
fn joined_as_leaf(
    before: &Tree,
    returned: &Tree,
    reader: &text::Rewriter<'_>,
    module: &str,
    leaf: &str,
) -> bool {
    returned.get(leaf).is_some_and(|given| {
        before.get(module) == Some(given)
            || given.text().is_some_and(|text| {
                before
                    .text(module)
                    .is_some_and(|was| reader.rewrite(was, module, leaf) == text)
            })
    })
}

/// Whether the line `is` differs from `was` in nothing but tokens of `was`
/// that said a moved path (`news`) before the move: the same
/// tokens in the same places, and the text between them the same.
fn differ_in_news(was: &str, is: &str, news: &[&str]) -> bool {
    let was_tokens: Vec<(usize, &str)> = tokens(was).collect();
    let is_tokens: Vec<(usize, &str)> = tokens(is).collect();
    if was_tokens.len() != is_tokens.len() {
        return false;
    }
    let (mut was_end, mut is_end) = (0, 0);
    for ((was_at, was_token), (is_at, is_token)) in was_tokens.into_iter().zip(is_tokens) {
        let news_said = news.iter().any(|new| was_token.contains(new));
        if was[was_end..was_at] != is[is_end..is_at] || (was_token != is_token && !news_said) {
            return false;
        }
        (was_end, is_end) = (was_at + was_token.len(), is_at + is_token.len());
    }
    was[was_end..] == is[is_end..]
}

/// Each token of `line` a path is written in, with where it begins, read
/// as the move reads it ([`text::tokens`]), a sentence's stop no part of
/// it.
fn tokens(line: &str) -> impl Iterator<Item = (usize, &str)> {
    text::tokens(line).map(|(at, token)| (at, token.trim_end_matches('.')))
}

/// V4: each lock the same, byte for byte.
fn locks(restructured: &Restructured) -> Check {
    let mut wrong = Vec::new();
    for lock in LOCKS {
        let (Some(before), Some(after)) =
            (restructured.before.get(lock), restructured.after.get(lock))
        else {
            continue;
        };
        if before.bytes != after.bytes {
            wrong.push(format!("{lock} changed"));
        }
    }
    Check {
        name: "V4",
        holds: "both locks the same, byte for byte",
        held: wrong.is_empty(),
        found: wrong,
    }
}

/// V13: no path is in a folder the structure moved, and no text but a
/// record's names one.
fn flat(restructured: &Restructured) -> Check {
    let map: &Map = &restructured.structure;
    let mut wrong = Vec::new();
    for (path, entry) in restructured.after.iter() {
        if let Some((moved, _)) = map.moved(path) {
            wrong.push(format!("{path} is still in {moved}"));
            continue;
        }
        let Some(text) = entry
            .text()
            .filter(|_| super::rewritable(path) && text::form(path) != Form::Record)
        else {
            continue;
        };
        for line in text::mentions(map, text) {
            wrong.push(format!("{path}:{line} names a path before the move"));
        }
    }
    Check {
        name: "V13",
        holds: "no path is left in a flat crate's folder, and no text but a record's names one",
        held: wrong.is_empty(),
        found: wrong,
    }
}

#[cfg(test)]
mod tests {
    use atomos_cargo::resolved::Resolved;

    use super::{changed_at, checked, differ_in_news, known, tokens};
    use crate::restructure::map::Map;
    use crate::restructure::tree::{Entry, Tree};
    use crate::restructure::{Restructured, Steps};

    fn tree(files: &[(&str, &str)]) -> Tree {
        files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), Entry::file(*text)))
            .collect()
    }

    /// The checks of `after`, made of `before` by `map` without a step:
    /// whatever made it, each check's verdict and what it found.
    fn verdicts(before: Tree, after: Tree, map: Map) -> Vec<(&'static str, bool, Vec<String>)> {
        let restructured = Restructured {
            split: before.clone(),
            before,
            after,
            tests: Map::default(),
            structure: map,
            left: Vec::new(),
            climbs: Vec::new(),
            steps: Steps {
                structure: false,
                tests: false,
            },
        };
        checked(&restructured)
            .into_iter()
            .map(|check| (check.name, check.held, check.found))
            .collect()
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification
    /// -- T moves an inline module alone, and its inverse writes every
    /// module's tests back into the module. A module whose tests were in a
    /// file of their own before the move is left by T and joined by the
    /// inverse, as it is joined in the tree before: V3 names it and holds,
    /// and reads it so for what else differs in it -- here a test that
    /// names the folder T makes; a folder that held its leaf module alone
    /// is joined back as the leaf, its link written from there; while the
    /// module T moved comes back exactly.
    #[test]
    fn a_module_whose_tests_were_in_a_file_of_their_own_is_named_and_holds() {
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\nname = \"a\"\n"),
            (
                "crates/a/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A.\n\nmod b;\nmod c;\n\n#[cfg(test)]\nmod tests;\n",
            ),
            (
                "crates/a/src/tests.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! The tests of a.\n\n#[test]\nfn it() {\n    let _ = \"crates/a/src/b/mod.rs\";\n}\n",
            ),
            (
                "crates/a/src/b.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! B.\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it() {}\n}\n",
            ),
            (
                "crates/a/src/c/mod.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! C, said in [x](../../../../docs/x.md).\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it() {}\n}\n",
            ),
            ("docs/x.md", "x"),
        ]);
        let restructured = crate::restructure::restructured(
            before,
            Steps {
                structure: false,
                tests: true,
            },
        )
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert!(restructured.after.get("crates/a/src/b/tests.rs").is_some());
        let verdicts: Vec<(&str, bool, Vec<String>)> = checked(&restructured)
            .into_iter()
            .map(|check| (check.name, check.held, check.found))
            .collect();
        let named = "a module's tests in a file of their own before the move, which the inverse writes into the module";
        assert_eq!(
            verdicts[2],
            (
                "V3",
                true,
                vec![
                    "crates/a/src/c/mod.rs: a folder that held its leaf module alone, joined back as crates/a/src/c.rs".to_owned(),
                    "crates/a/src/lib.rs: a line said a moved path before the move, which the inverse reads as moved".to_owned(),
                    format!("crates/a/src/tests.rs: {named}"),
                ]
            )
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification
    /// -- a folder that held a module and its tests' file alone before the
    /// move is joined by the inverse as its leaf, as it is joined in the
    /// tree before: the leaf the inverse gives back is read against that
    /// joined leaf for what else differs in it, here a test that said the
    /// folder T makes of another module (continuous/import, 2026-12-29). V3
    /// names the leaf with its reason and holds, where it said the leaf was
    /// not there before.
    #[test]
    fn a_folder_module_s_leaf_is_read_as_joined_before() {
        let licence = "// SPDX-License-Identifier: Apache-2.0\n\n";
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\nname = \"a\"\n"),
            (
                "crates/a/src/lib.rs",
                &format!("{licence}//! A.\n\nmod b;\nmod d;\n"),
            ),
            (
                "crates/a/src/b.rs",
                &format!(
                    "{licence}//! B.\n\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn it() {{}}\n}}\n"
                ),
            ),
            (
                "crates/a/src/d/mod.rs",
                &format!("{licence}//! D.\n\n#[cfg(test)]\nmod tests;\n"),
            ),
            (
                "crates/a/src/d/tests.rs",
                &format!(
                    "{licence}//! Unit tests of `crate::d`.\n\n#[test]\nfn it() {{\n    let _ = \"crates/a/src/b/mod.rs\";\n}}\n"
                ),
            ),
        ]);
        let restructured = crate::restructure::restructured(
            before,
            Steps {
                structure: false,
                tests: true,
            },
        )
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        let v3 = checked(&restructured).swap_remove(2);
        let named = "a module's tests in a file of their own before the move, which the inverse writes into the module";
        assert_eq!(
            (v3.held, v3.found),
            (
                true,
                vec![
                    "crates/a/src/d.rs: a line said a moved path before the move, which the inverse reads as moved".to_owned(),
                    format!("crates/a/src/d/mod.rs: {named}"),
                    format!("crates/a/src/d/tests.rs: {named}"),
                ]
            )
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    /// A link that climbed past everything before the move names a file
    /// from the deeper place after it, which the inverse gives back as the
    /// live link: V3 names it as a dead link and holds.
    #[test]
    fn a_dead_link_given_back_live_is_named() {
        let dead = "see ../../../../docs/x.md\n";
        let linked = "[d](../../../docs/x.md)\n";
        let before = tree(&[
            ("crates/a/src/lib.rs", dead),
            ("crates/a/README.md", linked),
            ("docs/x.md", "x"),
        ]);
        let after = tree(&[
            ("crates/x/a/src/lib.rs", dead),
            ("crates/x/a/README.md", linked),
            ("docs/x.md", "x"),
        ]);
        let map = Map::new([("crates/a".to_owned(), "crates/x/a".to_owned())].into());
        let restructured = Restructured {
            split: before.clone(),
            before,
            after,
            tests: Map::default(),
            structure: map,
            left: Vec::new(),
            climbs: Vec::new(),
            steps: Steps {
                structure: true,
                tests: false,
            },
        };
        let verdicts: Vec<(&str, bool, Vec<String>)> = checked(&restructured)
            .into_iter()
            .map(|check| (check.name, check.held, check.found))
            .collect();
        assert!(verdicts[2].1, "{:?}", verdicts[2].2);
        let dead_link = "a path that named nothing before the move (a dead link), which reads from the deeper place as the live one the inverse gives back";
        assert_eq!(
            verdicts[2].2,
            [
                format!("crates/a/README.md: {dead_link}"),
                format!("crates/a/src/lib.rs: {dead_link}")
            ]
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification --
    /// the resolved features, fresh before the move, are given back fresh
    /// for the manifests the inverse gives back, which lack the
    /// declarations: V3 holds and names the file with that reason; given
    /// back with other rows, or from a file that was stale, no reason
    /// allows it.
    #[test]
    fn the_resolved_features_inputs_line_is_known_and_nothing_else_of_them() {
        let path = crate::restructure::structure::tests::resolved_features_flat();
        let mut before: Tree = crate::restructure::tests::WORKSPACE
            .iter()
            .map(|(path, text)| ((*path).to_owned(), Entry::file(*text)))
            .collect();
        let features = |inputs: u64, name: &str| {
            Resolved {
                inputs,
                roots: vec![(
                    "workspace".to_owned(),
                    vec![(format!("{name} 0.1.0"), "-".to_owned())],
                )],
            }
            .written()
            .expect("written")
        };
        let fresh = crate::restructure::structure::hash_of(&before).expect("hashed");
        let was = features(fresh, "atomos-alpha");
        before.insert(path.as_str(), Entry::file(was.as_str()));
        let restructured = crate::restructure::restructured(
            before,
            Steps {
                structure: true,
                tests: false,
            },
        )
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        let v3 = checked(&restructured).swap_remove(2);
        assert!(v3.held, "{:?}", v3.found);
        assert!(
            v3.found.contains(&format!(
                "{}: its inputs line, the hash of the manifests the inverse gives back without the declarations the move removes",
                path.as_str()
            )),
            "{:?}",
            v3.found
        );
        let identity = Map::default();
        let reader = crate::restructure::text::Rewriter::new(&identity, &restructured.before);
        let returned =
            crate::restructure::structure::returned(&restructured.after, &restructured.structure);
        let given = crate::restructure::structure::hash_of(&returned).expect("hashed");
        let reason = |was: &str, is: &str| {
            known(
                (&restructured, &returned),
                &reader,
                path.as_str(),
                (was, is),
                &[],
            )
        };
        assert!(reason(&was, &features(given, "atomos-alpha")).is_some());
        // Other rows, a file stale before, and one given back with another
        // hash than the manifests' given back: no reason allows them.
        assert_eq!(reason(&was, &features(given, "atomos-beta")), None);
        assert_eq!(
            reason(
                &features(7, "atomos-alpha"),
                &features(given, "atomos-alpha")
            ),
            None
        );
        assert_eq!(reason(&was, &features(12345, "atomos-alpha")), None);
    }

    /// Verifies: REQ-CI-597. Technique: fault-injection. Oracle: specification.
    /// A line that said a moved path before the move is given back with
    /// that path read as moved, which V3 allows in that token alone: a
    /// change anywhere else on the line, or a token more, fails it.
    #[test]
    fn a_line_that_said_a_new_path_is_allowed_that_token_alone() {
        let v3 = |given: &str| {
            let before = tree(&[
                ("crates/a/src/lib.rs", "x"),
                ("docs/a.md", "moved to crates/x/a from b\n"),
            ]);
            let after = tree(&[("crates/x/a/src/lib.rs", "x"), ("docs/a.md", given)]);
            let restructured = Restructured {
                split: before.clone(),
                before,
                after,
                tests: Map::default(),
                structure: Map::new([("crates/a".to_owned(), "crates/x/a".to_owned())].into()),
                left: Vec::new(),
                climbs: Vec::new(),
                steps: Steps {
                    structure: true,
                    tests: false,
                },
            };
            let check = checked(&restructured).swap_remove(2);
            (check.held, check.found)
        };
        assert_eq!(
            v3("moved to crates/x/a from b\n"),
            (
                true,
                vec![
                    "docs/a.md: a line said a moved path before the move, which the inverse reads as moved"
                        .to_owned()
                ]
            )
        );
        for faulted in [
            "moved to crates/x/a from c\n",
            "moved to crates/x/a  from b\n",
        ] {
            let (held, found) = v3(faulted);
            assert!(!held, "{faulted:?}: {found:?}");
            assert!(
                found[0].starts_with("docs/a.md:1 is given back as"),
                "{found:?}"
            );
        }
        assert!(!differ_in_news("a b", "a b c", &["a"]));
    }

    /// Verifies: REQ-CI-597. Technique: fault-injection. Oracle: specification.
    /// A path lost or made, a file given back changed, a lock changed, and
    /// a flat path left are each found.
    #[test]
    fn each_check_finds_what_it_holds_against() {
        let lock = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n";
        let before = tree(&[
            ("gone.rs", "x"),
            ("changed.rs", "a\nb\n"),
            ("longer.rs", "a\n"),
            ("Cargo.lock", lock),
            ("binary", "\u{0}"),
        ]);
        let mut after = tree(&[
            ("made.rs", "x"),
            ("changed.rs", "a\nc\n"),
            ("longer.rs", "a\nb\n"),
            ("Cargo.lock", &lock.replace("1.0.0", "2.0.0")),
            ("crates/a/f", "x"),
            ("docs/y.md", "see crates/a\n"),
        ]);
        after.insert("binary", Entry::file(vec![0, 1]));
        let map = Map::new([("crates/a".to_owned(), "crates/x/a".to_owned())].into());
        let verdicts = verdicts(before, after, map);
        let held: Vec<(&str, bool)> = verdicts
            .iter()
            .map(|(name, held, _)| (*name, *held))
            .collect();
        assert_eq!(
            held,
            [
                ("V1", false),
                ("V2", true),
                ("V3", false),
                ("V4", false),
                ("V13", false)
            ]
        );
        assert_eq!(
            verdicts[0].2,
            [
                "gone.rs is missing",
                "crates/a/f was made",
                "docs/y.md was made",
                "made.rs was made"
            ]
        );
        assert_eq!(verdicts[1].2, ["0 unchanged, 5 changed, 2 made"]);
        assert_eq!(
            verdicts[2].2,
            [
                "Cargo.lock:5 is given back as \"version = \\\"2.0.0\\\"\", was \"version = \\\"1.0.0\\\"\"",
                "binary is given back changed",
                "changed.rs:2 is given back as \"c\", was \"b\"",
                "crates/a/f is given back and was not there",
                "docs/y.md is given back and was not there",
                "gone.rs is not given back",
                "longer.rs is given back with other lines at its end",
                "made.rs is given back and was not there",
            ]
        );
        assert_eq!(verdicts[3].2, ["Cargo.lock changed"]);
        assert_eq!(
            verdicts[4].2,
            [
                "crates/a/f is still in crates/a",
                "docs/y.md:1 names a path before the move"
            ]
        );
        assert_eq!(changed_at("p", None, Some("x")), "p is given back changed");
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    /// The tokens a line's paths are written in, each with where it
    /// begins, a sentence's stop no part of one.
    #[test]
    fn a_line_s_tokens_are_its_paths() {
        let found: Vec<(usize, &str)> = tokens("see ../a/b. and c").collect();
        assert_eq!(found, [(0, "see"), (4, "../a/b"), (12, "and"), (16, "c")]);
    }
}
