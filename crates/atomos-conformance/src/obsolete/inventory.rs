// SPDX-License-Identifier: Apache-2.0

//! The tests of the workspace, by the program cargo builds them into and
//! by the full name libtest knows each by, read from the crates' sources
//! as the compiler resolves modules: each target's root -- `src/lib.rs`,
//! `src/main.rs`, `src/bin/<name>.rs` or `src/bin/<name>/main.rs`,
//! `tests/<name>.rs` or `tests/<name>/main.rs` -- and every module it
//! declares, a file of its own (`#[path]` honoured) or inline; a test is a
//! function whose attribute's last segment is `test`, its full name its
//! modules and its own, as libtest says it, and one a macro's body holds
//! (a `proptest!` block's) is read from the body's tokens. Each test
//! keeps the ids its documentation's `Verifies:` line names.
//!
//! A target is named as cargo names it: by the crate's manifest where it
//! names it -- `[lib]`'s name, a `[[bin]]`'s or a `[[test]]`'s name and
//! path, the package's name for `src/main.rs` -- and by its file
//! otherwise; one the manifest places elsewhere is read from there.
//!
//! What this guarantees, and what it does not: a row names a test read
//! here, and the rule refuses one whose name `--skip` would match in
//! another test read here, or in the source of a program no `#[test]`
//! names -- a target of `harness = false`, whose trials are named by
//! strings ([`Inventory::unseen`]). A test generated otherwise -- by a
//! macro this reader does not expand, in a program that has `#[test]`s
//! besides -- is not seen, and `--skip`, handed to every program, would
//! leave it out too where its name holds the row's: the rule cannot rule
//! that out, and review holds what a macro generates.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, TokenTree};

use crate::Tree;
use crate::lists::identity::{Target, TargetKind};
use crate::syntax::unraw;

/// What a finding of an unreadable file would be filed under: the rule of
/// the lists' debts (CONTRIBUTING §10), whose kind the obsolete list's rows
/// are. Nothing reads it, since a file that does not read holds no test
/// that is seen.
const READER: &str = "C-LISTS-1";

/// How deep modules are followed: deeper than any crate nests.
const DEEPEST: usize = 32;

/// A test the source names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Test {
    /// The ids its `Verifies:` line names.
    pub ids: Vec<String>,
    /// Whether it is `#[ignore]`d: run only by the steps that hand
    /// `--ignored`, the oracles' and the networks', some of which must run
    /// a test.
    pub ignored: bool,
}

/// The tests of one program, each by its full name.
pub type Tests = BTreeMap<String, Test>;

/// Every test program of the workspace, by its crate and its target.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inventory {
    /// Each program's tests.
    pub programs: BTreeMap<(String, Target), Tests>,
    /// The programs whose tests the source does not name: those of no
    /// `#[test]` function -- a target of `harness = false`, whose trials are
    /// named by strings -- each with the text it is read from: every path
    /// and file of its crate's `tests/`, or `src/` for a binary or library.
    pub unseen: BTreeMap<(String, Target), String>,
}

impl Inventory {
    /// The test programs of the crates `tree` holds under `crates/`.
    #[must_use]
    pub fn read(tree: &Tree) -> Self {
        let mut inventory = Self::default();
        // Each program by its root's path: its crate's name, its target and
        // its crate's directory, the crate wherever it lies
        // ([`crate::domains::in_crate`]).
        let mut declared: BTreeMap<String, (String, Target, String)> = BTreeMap::new();
        for (path, bytes) in tree.under(&["crates/"]) {
            if let Some(krate) =
                crate::domains::in_crate(path).filter(|krate| krate.within == "Cargo.toml")
            {
                let text = String::from_utf8_lossy(bytes);
                for (root, target) in manifest_targets(krate.directory, &text) {
                    let named = (krate.folder.to_owned(), target, krate.directory.to_owned());
                    declared.insert(root, named);
                }
            }
        }
        let mut roots: BTreeMap<String, (String, Target, String)> = tree
            .under(&["crates/"])
            .filter_map(|(path, _)| root(path))
            .map(|(name, target, path, directory)| (path, (name, target, directory)))
            .collect();
        // The manifest names what it names, and places what it places.
        for (path, named) in declared {
            if tree.file(&path).is_some() {
                roots.insert(path, named);
            }
        }
        for (path, (name, target, crate_directory)) in roots {
            let mut tests = Tests::new();
            let directory = parent(&path).to_owned();
            walk(tree, &path, &mut Vec::new(), &directory, &mut tests);
            if tests.is_empty() {
                let scope = format!(
                    "{crate_directory}/{}/",
                    if target.kind == TargetKind::Test {
                        "tests"
                    } else {
                        "src"
                    }
                );
                let mut text = String::new();
                for (path, bytes) in tree.under(&[scope.as_str()]) {
                    text.push_str(path);
                    text.push('\n');
                    text.push_str(&String::from_utf8_lossy(bytes));
                    text.push('\n');
                }
                inventory
                    .unseen
                    .insert((name.clone(), target.clone()), text);
            }
            inventory.programs.insert((name, target), tests);
        }
        inventory
    }

    /// The tests of the program of `crate_name` built from `target`.
    #[must_use]
    pub fn program(&self, crate_name: &str, target: &Target) -> Option<&Tests> {
        self.programs.get(&(crate_name.to_owned(), target.clone()))
    }

    /// Each program whose tests the source does not name, said as
    /// `<crate>/<target>`, whose text holds the last segment of `test`'s
    /// full name: a test there might be named so that libtest's or the test
    /// harness's `--skip` of `test` leaves it out too.
    #[must_use]
    pub fn unseen(&self, test: &str) -> Vec<String> {
        let last = test.rsplit("::").next().unwrap_or(test);
        self.unseen
            .iter()
            .filter(|(_, text)| text.contains(last))
            .map(|((crate_name, target), _)| format!("{crate_name}/{target}"))
            .collect()
    }

    /// Every test whose full name holds `name`, as libtest's `--skip`
    /// matches a test: its crate, its target and its full name.
    #[must_use]
    pub fn matching(&self, name: &str) -> Vec<(String, Target, String)> {
        self.programs
            .iter()
            .flat_map(|((crate_name, target), tests)| {
                tests
                    .keys()
                    .filter(|test| test.contains(name))
                    .map(|test| (crate_name.clone(), target.clone(), test.clone()))
            })
            .collect()
    }
}

/// The targets the manifest `text` of the crate in `directory` names, by
/// the path of each one's root: `[lib]`'s name, the package's name for
/// `src/main.rs`, and each `[[bin]]`'s and `[[test]]`'s name at its path --
/// a `[[bin]]` of the package's name without one at `src/main.rs`. A
/// manifest that does not read names nothing.
fn manifest_targets(directory: &str, text: &str) -> Vec<(String, Target)> {
    let Ok(manifest) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let at = |path: &str| format!("{directory}/{}", path.trim_start_matches("./"));
    let named = |table: &toml::Value, key: &str| {
        table
            .get(key)
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
    };
    let package = manifest
        .get("package")
        .and_then(|package| named(package, "name"));
    let mut targets = Vec::new();
    if let Some(package) = &package {
        targets.push((
            at("src/main.rs"),
            Target {
                kind: TargetKind::Bin,
                name: package.clone(),
            },
        ));
        targets.push((
            at("src/lib.rs"),
            Target {
                kind: TargetKind::Lib,
                name: package.replace('-', "_"),
            },
        ));
    }
    if let Some(lib) = manifest.get("lib")
        && let Some(name) = named(lib, "name")
    {
        let path = named(lib, "path").unwrap_or_else(|| "src/lib.rs".to_owned());
        targets.push((
            at(&path),
            Target {
                kind: TargetKind::Lib,
                name,
            },
        ));
    }
    for (section, kind) in [("bin", TargetKind::Bin), ("test", TargetKind::Test)] {
        let entries = manifest.get(section).and_then(toml::Value::as_array);
        for entry in entries.into_iter().flatten() {
            let Some(name) = named(entry, "name") else {
                continue;
            };
            let path = named(entry, "path").or_else(|| {
                (kind == TargetKind::Bin && package.as_ref() == Some(&name))
                    .then(|| "src/main.rs".to_owned())
            });
            if let Some(path) = path {
                targets.push((at(&path), Target { kind, name }));
            }
        }
    }
    targets
}

/// The program `path` is the root of: its crate, its target, the path and
/// its crate's directory, the crate wherever it lies
/// ([`crate::domains::in_crate`]).
fn root(path: &str) -> Option<(String, Target, String, String)> {
    let krate = crate::domains::in_crate(path)?;
    let (crate_name, within) = (krate.folder, krate.within);
    let target = |kind, name: &str| {
        Some((
            crate_name.to_owned(),
            Target {
                kind,
                name: name.to_owned(),
            },
            path.to_owned(),
            krate.directory.to_owned(),
        ))
    };
    match within.split('/').collect::<Vec<_>>().as_slice() {
        ["src", "lib.rs"] => target(TargetKind::Lib, &crate_name.replace('-', "_")),
        ["src", "main.rs"] => target(TargetKind::Bin, crate_name),
        ["src", "bin", file] => target(TargetKind::Bin, file.strip_suffix(".rs")?),
        ["src", "bin", name, "main.rs"] => target(TargetKind::Bin, name),
        ["tests", file] => target(TargetKind::Test, file.strip_suffix(".rs")?),
        ["tests", name, "main.rs"] => target(TargetKind::Test, name),
        _ => None,
    }
}

/// The directory of `path`: what is before its last `/`.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// The tests of the module whose file is `path`, at `modules`, its child
/// modules' files in `directory`, added to `tests`.
/// [`Place::module`] descends no deeper than [`DEEPEST`].
fn walk(tree: &Tree, path: &str, modules: &mut Vec<String>, directory: &str, tests: &mut Tests) {
    let Some(bytes) = tree.file(path) else {
        return;
    };
    let Ok(file) = crate::syntax::read(path, bytes, READER) else {
        return;
    };
    let place = Place {
        tree,
        file: parent(path),
        directory,
    };
    place.items(&file.items, modules, tests);
}

/// Where a module's items are read: the tree, the directory of the file
/// they are in, and that of their child modules' files.
struct Place<'a> {
    tree: &'a Tree,
    file: &'a str,
    directory: &'a str,
}

impl Place<'_> {
    /// The tests of `items`, at `modules`, added to `tests`.
    fn items(&self, items: &[syn::Item], modules: &mut Vec<String>, tests: &mut Tests) {
        for item in items {
            match item {
                syn::Item::Fn(function) if is_test(&function.attrs) => {
                    tests.insert(
                        full_name(modules, &unraw(&function.sig.ident)),
                        Test {
                            ids: verified(&documentation(&function.attrs)),
                            ignored: function
                                .attrs
                                .iter()
                                .any(|attribute| attribute.path().is_ident("ignore")),
                        },
                    );
                }
                syn::Item::Mod(module) => self.module(module, modules, tests),
                syn::Item::Macro(invoked) => {
                    for (name, documentation) in in_tokens(invoked.mac.tokens.clone()) {
                        tests.insert(
                            full_name(modules, &name),
                            Test {
                                ids: verified(&documentation),
                                ignored: false,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
    }

    /// The tests of `module`, a child of the module at `modules`.
    fn module(&self, module: &syn::ItemMod, modules: &mut Vec<String>, tests: &mut Tests) {
        let name = unraw(&module.ident);
        let directory = format!("{}/{name}", self.directory);
        modules.push(name.clone());
        if modules.len() <= DEEPEST {
            if let Some((_, inner)) = &module.content {
                Place {
                    tree: self.tree,
                    file: self.file,
                    directory: &directory,
                }
                .items(inner, modules, tests);
            } else if let Some(at) = path_attribute(&module.attrs) {
                // A file a `#[path]` names owns its directory, as a
                // `mod.rs` does: its children are beside it.
                let path = format!("{}/{at}", self.file);
                let children = parent(&path).to_owned();
                walk(self.tree, &path, modules, &children, tests);
            } else {
                let file = format!("{}/{name}.rs", self.directory);
                let path = if self.tree.file(&file).is_some() {
                    file
                } else {
                    format!("{directory}/mod.rs")
                };
                walk(self.tree, &path, modules, &directory, tests);
            }
        }
        modules.pop();
    }
}

/// Whether `attributes` make a function a test: one whose path's last
/// segment is `test` -- `#[test]`, `#[tokio::test]`.
fn is_test(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute
            .path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "test")
    })
}

/// The path a module's `#[path = "..."]` names, where it has one.
fn path_attribute(attributes: &[syn::Attribute]) -> Option<String> {
    attributes
        .iter()
        .find_map(|attribute| match &attribute.meta {
            syn::Meta::NameValue(pair) if pair.path.is_ident("path") => match &pair.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(text),
                    ..
                }) => Some(text.value()),
                _ => None,
            },
            _ => None,
        })
}

/// The documentation `attributes` hold, its lines joined.
fn documentation(attributes: &[syn::Attribute]) -> String {
    attributes
        .iter()
        .filter_map(|attribute| match &attribute.meta {
            syn::Meta::NameValue(pair) if pair.path.is_ident("doc") => match &pair.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(text),
                    ..
                }) => Some(text.value()),
                _ => None,
            },
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A test's full name: its modules' names and its own, `::` between.
fn full_name(modules: &[String], name: &str) -> String {
    let mut parts = modules.to_vec();
    parts.push(name.to_owned());
    parts.join("::")
}

/// The tests a macro's body `tokens` holds: each function after a
/// `#[test]` attribute, by its name, with the documentation written before
/// it there (`///`, which the body holds as `#[doc = "..."]`).
fn in_tokens(tokens: proc_macro2::TokenStream) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut test = false;
    let mut documentation = Vec::new();
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match &token {
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                if let Some(TokenTree::Group(group)) = tokens.peek()
                    && group.delimiter() == Delimiter::Bracket
                {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    match body.as_slice() {
                        [TokenTree::Ident(word)] if word == "test" => test = true,
                        [TokenTree::Ident(word), TokenTree::Punct(equals), value]
                            if word == "doc" && equals.as_char() == '=' =>
                        {
                            documentation.extend(crate::syntax::string_value(value));
                        }
                        _ => {}
                    }
                    tokens.next();
                }
            }
            TokenTree::Ident(word) if word == "fn" => {
                if let Some(TokenTree::Ident(name)) = tokens.peek()
                    && test
                {
                    found.push((unraw(name), documentation.join("\n")));
                }
                test = false;
                documentation.clear();
            }
            _ => {}
        }
    }
    found
}

/// The ids a test's `documentation` says it verifies: its `Verifies:`
/// line's, bare and separated by `, `, the list ending at the first
/// character that continues no id (decision 0259 §2).
#[must_use]
pub fn verified(documentation: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in documentation.lines() {
        let Some(mut rest) = line.trim().strip_prefix("Verifies:") else {
            continue;
        };
        loop {
            rest = rest.trim_start();
            let end = rest
                .find(|character: char| {
                    !(character.is_ascii_alphanumeric() || character == '-' || character == '.')
                })
                .unwrap_or(rest.len());
            let id = rest[..end].trim_end_matches('.');
            if id.is_empty() {
                break;
            }
            ids.push(id.to_owned());
            match rest[id.len()..].strip_prefix(',') {
                Some(after) => rest = after,
                None => break,
            }
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::{Inventory, verified};
    use crate::Tree;
    use crate::lists::identity::{Target, TargetKind};

    /// A crate of every kind of target, its modules in files, inline, by
    /// `#[path]` and in a macro's body, and a file that does not read.
    fn tree() -> Tree {
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "crates/a-b/src/lib.rs",
                "mod inner;\nmod nested;\n#[path = \"elsewhere/place.rs\"]\nmod placed;\n\
                 #[cfg(any())]\nmod gone;\n#[path = concat!(\"elsewhere/\", \"place.rs\")]\nmod computed;\n\
                 /// Verifies: REQ-A-1, REQ-A-2. Technique: partition.\n#[test]\nfn at_the_root() {}\n\
                 fn not_a_test() {}\n",
            ),
            (
                "crates/a-b/src/inner.rs",
                "#[cfg(test)]\nmod tests {\n    #[tokio::test]\n    async fn r#in_a_module() {}\n\n    \
                 #[test]\n    #[ignore = \"it consults a tool\"]\n    fn consulted() {}\n}\n",
            ),
            (
                "crates/a-b/src/nested/mod.rs",
                "mod deeper;\nproptest::proptest! {\n    #![proptest_config(x)]\n    /// Verifies: REQ-A-3.\n    #[test]\n    fn a_property_the_inventory_reads(x in 0..1) {}\n    #[allow(unused)]\n    fn no_test_of_the_inventory_s_macro() {}\n}\n",
            ),
            (
                "crates/a-b/src/nested/deeper.rs",
                "#[doc = concat!(\"computed\")]\n#[test]\nfn deep() {}\n",
            ),
            ("crates/c-d/src/main.rs", "fn main() {}\n"),
            (
                "crates/a-b/src/elsewhere/place.rs",
                "mod child;\n#[test]\nfn placed_one() {}\n",
            ),
            (
                "crates/a-b/src/elsewhere/child.rs",
                "#[test]\nfn placed_child() {}\n",
            ),
            ("crates/a-b/src/main.rs", "#[test]\nfn of_the_binary() {}\n"),
            (
                "crates/a-b/src/bin/tool.rs",
                "#[test]\nfn of_the_tool() {}\n",
            ),
            (
                "crates/a-b/src/bin/other/main.rs",
                "#[test]\nfn of_the_other() {}\n",
            ),
            (
                "crates/a-b/tests/plan.rs",
                "mod common;\n#[test]\nfn planned() {}\n",
            ),
            (
                "crates/a-b/tests/common/mod.rs",
                "#[test]\nfn shared() {}\n",
            ),
            ("crates/a-b/tests/whole/main.rs", "#[test]\nfn whole() {}\n"),
            ("crates/a-b/tests/broken.rs", "fn (\n"),
            (
                "crates/a-b/tests/trials.rs",
                "fn main() { run(vec![Trial::test(\"mimicked\", it)]) }\n",
            ),
            ("crates/a-b/benches/b.rs", "#[test]\nfn benched() {}\n"),
            ("crates/a-b/README.md", "# a\n"),
        ] {
            tree.insert(path, text);
        }
        tree
    }

    /// The program of `kind` and `name`.
    fn target(kind: TargetKind, name: &str) -> Target {
        Target {
            kind,
            name: name.to_owned(),
        }
    }

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over a
    /// target's roots and a module's forms. Oracle: specification -- the
    /// Rust Reference's module resolution and cargo's target discovery,
    /// libtest's full names.
    #[test]
    fn every_program_s_tests_are_read_by_their_full_names_as_modules_resolve() {
        let inventory = Inventory::read(&tree());
        let names = |kind, name| {
            inventory
                .program("a-b", &target(kind, name))
                .map(|tests| tests.keys().cloned().collect::<Vec<_>>())
        };
        assert_eq!(
            names(TargetKind::Lib, "a_b").expect("the library"),
            [
                "at_the_root",
                "inner::tests::consulted",
                "inner::tests::in_a_module",
                "nested::a_property_the_inventory_reads",
                "nested::deeper::deep",
                "placed::child::placed_child",
                "placed::placed_one",
            ]
        );
        assert_eq!(
            names(TargetKind::Bin, "a-b").expect("the binary"),
            ["of_the_binary"]
        );
        assert_eq!(
            names(TargetKind::Bin, "tool").expect("a binary"),
            ["of_the_tool"]
        );
        assert_eq!(
            names(TargetKind::Bin, "other").expect("a binary"),
            ["of_the_other"]
        );
        assert_eq!(
            names(TargetKind::Test, "plan").expect("a test"),
            ["common::shared", "planned"]
        );
        assert_eq!(names(TargetKind::Test, "whole").expect("a test"), ["whole"]);
        assert_eq!(
            names(TargetKind::Test, "broken").expect("read, empty"),
            Vec::<String>::new()
        );
        assert_eq!(names(TargetKind::Test, "b"), None);
        assert_eq!(inventory.programs.len(), 9);
        // The programs no #[test] names, read by their crate's tests/: a
        // trial's name the source holds is seen, a binary's never is.
        assert_eq!(
            inventory.unseen.keys().cloned().collect::<Vec<_>>(),
            [
                ("a-b".to_owned(), target(TargetKind::Test, "broken")),
                ("a-b".to_owned(), target(TargetKind::Test, "trials")),
                ("c-d".to_owned(), target(TargetKind::Bin, "c-d")),
            ]
        );
        assert_eq!(
            inventory.unseen[&("c-d".to_owned(), target(TargetKind::Bin, "c-d"))],
            "crates/c-d/src/main.rs\nfn main() {}\n\n"
        );
        assert_eq!(
            inventory.unseen("elsewhere::mimicked"),
            ["a-b/test/broken", "a-b/test/trials"]
        );
        assert_eq!(inventory.unseen("of_the_tool"), Vec::<String>::new());
        let library = inventory
            .program("a-b", &target(TargetKind::Lib, "a_b"))
            .expect("the library");
        assert_eq!(library["at_the_root"].ids, ["REQ-A-1", "REQ-A-2"]);
        assert_eq!(
            library["nested::a_property_the_inventory_reads"].ids,
            ["REQ-A-3"]
        );
        assert_eq!(library["nested::deeper::deep"].ids, Vec::<String>::new());
        let ignored: Vec<&String> = library
            .iter()
            .filter(|(_, test)| test.ignored)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(ignored, ["inner::tests::consulted"]);
        assert_eq!(target(TargetKind::Test, "plan").to_string(), "test/plan");
        for kind in [TargetKind::Lib, TargetKind::Bin, TargetKind::Test] {
            assert_eq!(TargetKind::of(kind.word()), Some(kind));
        }
        assert_eq!(TargetKind::of("bench"), None);
    }

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over how
    /// a manifest names a target -- by `[lib]`'s name, a `[[bin]]`'s name at
    /// `src/main.rs` given or of the package's name, a `[[test]]`'s name at
    /// a path of its own or at one no file is, a `[lib]` of a manifest
    /// without a package's name, by nothing -- and a manifest that does not
    /// read. Oracle: specification -- cargo's
    /// target names (the Cargo Book, "Cargo Targets"): a row names a
    /// program as cargo does, never by a name cargo does not have.
    #[test]
    fn a_target_is_named_as_its_manifest_names_it_and_read_where_it_places_it() {
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "crates/e-f/Cargo.toml",
                "[package]\nname = \"e-f\"\n\n[lib]\nname = \"ef\"\n\n[[bin]]\nname = \"atomos\"\n\
                 path = \"src/main.rs\"\n\n[[test]]\nname = \"elsewhere\"\npath = \"checks/elsewhere.rs\"\n\n\
                 [[test]]\nname = \"pathless\"\n\n[[bin]]\npath = \"src/nameless.rs\"\n\n\
                 [[test]]\nname = \"missing\"\npath = \"checks/missing.rs\"\n",
            ),
            ("crates/e-f/src/main.rs", "#[test]\nfn in_main() {}\n"),
            ("crates/e-f/src/lib.rs", "#[test]\nfn in_lib() {}\n"),
            (
                "crates/e-f/checks/elsewhere.rs",
                "#[test]\nfn placed() {}\n",
            ),
            ("crates/e-f/tests/plain.rs", "#[test]\nfn plain() {}\n"),
            (
                "crates/g-h/Cargo.toml",
                "[package]\nname = \"gh-renamed\"\n\n[[bin]]\nname = \"gh-renamed\"\n",
            ),
            ("crates/g-h/src/main.rs", "#[test]\nfn in_main() {}\n"),
            ("crates/g-h/src/lib.rs", "#[test]\nfn in_lib() {}\n"),
            ("crates/i/Cargo.toml", "[[bin\n"),
            ("crates/i/src/main.rs", "#[test]\nfn in_main() {}\n"),
            ("crates/k/Cargo.toml", "[lib]\nname = \"kay\"\n"),
            ("crates/k/src/lib.rs", "#[test]\nfn in_lib() {}\n"),
        ] {
            tree.insert(path, text);
        }
        let inventory = Inventory::read(&tree);
        let programs: Vec<String> = inventory
            .programs
            .keys()
            .map(|(crate_name, target)| format!("{crate_name}/{target}"))
            .collect();
        assert_eq!(
            programs,
            [
                "e-f/lib/ef",
                "e-f/bin/atomos",
                "e-f/test/elsewhere",
                "e-f/test/plain",
                "g-h/lib/gh_renamed",
                "g-h/bin/gh-renamed",
                "i/bin/i",
                "k/lib/kay",
            ]
        );
        assert!(
            inventory
                .program("e-f", &target(TargetKind::Test, "elsewhere"))
                .is_some_and(|tests| tests.contains_key("placed"))
        );
    }

    /// Verifies: REQ-CI-616. Technique: boundary value of the modules'
    /// depth. Oracle: specification -- a module that names its own file
    /// again is read to the depth [`super::DEEPEST`] and no further, each
    /// level's test once.
    #[test]
    fn a_module_that_names_itself_is_read_to_the_deepest_level_and_no_further() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/r/src/lib.rs",
            "#[path = \"lib.rs\"]\nmod again;\n#[test]\nfn looped() {}\n",
        );
        let inventory = Inventory::read(&tree);
        let tests = inventory
            .program("r", &target(TargetKind::Lib, "r"))
            .expect("the library");
        assert_eq!(tests.len(), super::DEEPEST + 1);
        assert!(tests.contains_key("looped"));
        let deepest = format!("{}looped", "again::".repeat(super::DEEPEST));
        assert!(tests.contains_key(&deepest), "{:?}", tests.keys().last());
    }

    /// Verifies: REQ-CI-616. Technique: boundary values of a name inside
    /// another. Oracle: specification -- libtest's `--skip` without
    /// `--exact` matches a test whose full name holds the word.
    #[test]
    fn a_name_matches_every_test_whose_full_name_holds_it() {
        let inventory = Inventory::read(&tree());
        let matched = |name| {
            inventory
                .matching(name)
                .into_iter()
                .map(|(crate_name, target, test)| format!("{crate_name} {target} {test}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            matched("placed"),
            [
                "a-b lib/a_b placed::child::placed_child",
                "a-b lib/a_b placed::placed_one",
            ]
        );
        assert_eq!(matched("at_the_root"), ["a-b lib/a_b at_the_root"]);
        assert_eq!(matched("nothing_of_that_name"), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over a
    /// trace line's forms. Oracle: specification -- 0259 §2's grammar.
    #[test]
    fn a_trace_line_s_ids_end_at_the_first_character_that_continues_none() {
        assert_eq!(
            verified("A test.\n\nVerifies: REQ-CI-24. Technique: x, y. Oracle: z."),
            ["REQ-CI-24"]
        );
        assert_eq!(
            verified(" Verifies: R22.35, STD-SEC-32, SC-2 Technique: x"),
            ["R22.35", "STD-SEC-32", "SC-2"]
        );
        assert_eq!(verified("Verifies:  . Technique"), Vec::<String>::new());
        assert_eq!(verified("verifies nothing"), Vec::<String>::new());
    }
}
