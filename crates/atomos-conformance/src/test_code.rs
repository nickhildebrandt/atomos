// SPDX-License-Identifier: Apache-2.0

//! Which Rust files of the workspace's crates are test code: the one
//! predicate every rule that tells a crate's tests from its product asks
//! (decision 0200; the architecture review of 2026-12-22, round 6, which
//! found six implementations of it disagreeing on four cases).
//!
//! A file is test code where the compiler compiles it only into a test:
//!
//! - it lies under a crate's `tests/`, `benches/` or `examples/`, beside
//!   `src/`, where Cargo finds its test targets;
//! - it says so of itself, an inner `#![cfg(test)]` -- any `cfg` whose
//!   predicate holds only in a test build -- before its first item;
//! - or every module declaration that takes it into a crate passes such a
//!   `cfg` on the way: on the `mod` item itself (`#[cfg(test)] mod tests;`
//!   takes `tests.rs`), on an inline module around it, or in a file that is
//!   test code itself.
//!
//! The module graph is read as the compiler resolves it: `mod name;` in a
//! crate root, a `mod.rs` or a file a `#[path]` named takes `name.rs` or
//! `name/mod.rs` beside it, any other file's from the directory of its own
//! name, and an inline module adds its name to the directory; `#[path]` is
//! joined to the file's directory, or within inline modules to theirs. A
//! directory's name decides nothing: a module under `src/tests/` that a
//! crate declares without a test's `cfg` is its product like any other.
//! A file no declaration takes, or one a `cfg` takes into its product on
//! one path and into its tests on another, is the product's: a rule reads
//! it as the product's, the stricter reading. `#[cfg(any(test, feature =
//! "..."))]` is the product's too, being compiled into it with the feature.
//!
//! What a file holds is read by the rules themselves: an item under
//! `#[test]` or a test's `cfg` within the product's file is a test's
//! ([`syntax::is_test`](crate::syntax)).

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::Tree;
use crate::syntax::{self, is_punct, within_crate};
use crate::unsafety::attribute;

/// Where the workspace's crates are.
pub(crate) const CRATES: &str = "crates/";

/// The test code of a tree's crates, read once from its module graph.
#[derive(Debug, Clone, Default)]
pub(crate) struct TestCode {
    /// Every Rust file of the crates that is test code.
    test: BTreeSet<String>,
}

impl TestCode {
    /// The test code of the crates `tree` holds.
    pub(crate) fn of(tree: &Tree) -> Self {
        let files: BTreeSet<&str> = tree
            .under(&[CRATES])
            .map(|(path, _)| path)
            .filter(|path| syntax::is_rust(path))
            .collect();
        let mut test: BTreeSet<String> = BTreeSet::new();
        let mut read: Vec<(&str, Read)> = Vec::new();
        for (path, bytes) in tree.under(&[CRATES]) {
            if !syntax::is_rust(path) {
                continue;
            }
            if is_beside_the_source(path) {
                test.insert(path.to_owned());
                continue;
            }
            // A file that does not lex is no test code: the rule that
            // reads it says it cannot.
            let Ok((_, tokens)) = syntax::lexed(path, bytes, "") else {
                continue;
            };
            let found = Read::of(tokens);
            if found.whole {
                test.insert(path.to_owned());
            }
            read.push((path, found));
        }
        // The files a `#[path]` takes, whose own modules are beside them.
        let named: BTreeSet<String> = read
            .iter()
            .flat_map(|(path, found)| {
                found
                    .declared
                    .iter()
                    .filter(|declared| declared.named.is_some())
                    .flat_map(|declared| declared.targets(path, false, &files))
            })
            .collect();
        // Each file a declaration takes, with every declaration of it:
        // the file that declares it, and whether a test's `cfg` is passed.
        let mut declarations: BTreeMap<String, Vec<(&str, bool)>> = BTreeMap::new();
        for (path, found) in &read {
            let beside = named.contains(*path);
            for declared in &found.declared {
                for target in declared.targets(path, beside, &files) {
                    declarations
                        .entry(target)
                        .or_default()
                        .push((path, declared.gated));
                }
            }
        }
        // Test code is closed under declaration: a file every declaration
        // of which passes a test's `cfg`, or comes from test code, is test
        // code -- to the fixed point, each round adding to the set.
        loop {
            let more: Vec<String> = declarations
                .iter()
                .filter(|(target, _)| !test.contains(*target))
                .filter(|(_, by)| {
                    by.iter()
                        .all(|(parent, gated)| *gated || test.contains(*parent))
                })
                .map(|(target, _)| target.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            test.extend(more);
        }
        Self { test }
    }

    /// Whether the file at `path` is test code.
    pub(crate) fn is_test_code(&self, path: &str) -> bool {
        self.test.contains(path)
    }

    /// Whether the file at `path` is a crate's product: Rust under its
    /// `src/`, or its build script, and no test code.
    pub(crate) fn is_product(&self, path: &str) -> bool {
        syntax::is_production(path) && !self.is_test_code(path)
    }
}

/// Whether `path` lies in a crate's `tests/`, `benches/` or `examples/`.
fn is_beside_the_source(path: &str) -> bool {
    path.starts_with(CRATES)
        && ["tests/", "benches/", "examples/"]
            .iter()
            .any(|tests| within_crate(path).starts_with(tests))
}

/// What a file says of its modules.
#[derive(Debug, Default)]
struct Read {
    /// Whether an inner attribute makes the whole file a test's.
    whole: bool,
    /// Every `mod name;` it declares.
    declared: Vec<Declared>,
}

/// A module a file declares, `mod name;`.
#[derive(Debug)]
struct Declared {
    /// Its name.
    name: String,
    /// The path its `#[path = "..."]` names.
    named: Option<String>,
    /// The inline modules it is declared within, outermost first.
    within: Vec<String>,
    /// Whether a test's `cfg` is passed on the way to it: on it, or on an
    /// inline module around it.
    gated: bool,
}

impl Declared {
    /// The files of `files` the declaration in the file at `path` takes:
    /// where the compiler looks, as it would, each that the tree holds.
    /// `beside` says the file was taken by a `#[path]` itself, which puts
    /// its own modules beside it.
    fn targets(&self, path: &str, beside: bool, files: &BTreeSet<&str>) -> Vec<String> {
        let (directory, file) = path.rsplit_once('/').unwrap_or(("", path));
        let stem = file.strip_suffix(".rs").unwrap_or(file);
        let owns_its_directory = beside
            || matches!(file, "mod.rs" | "lib.rs" | "main.rs" | "build.rs")
            || directory.ends_with("/src/bin");
        let mut inline: Vec<&str> = vec![directory];
        if !owns_its_directory && (!self.within.is_empty() || self.named.is_none()) {
            inline.push(stem);
        }
        inline.extend(self.within.iter().map(String::as_str));
        let base = inline
            .into_iter()
            .filter(|segment| !segment.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        let candidates = match &self.named {
            Some(named) => joined(&base, named).into_iter().collect(),
            None => vec![
                format!("{base}/{}.rs", self.name),
                format!("{base}/{}/mod.rs", self.name),
            ],
        };
        candidates
            .into_iter()
            .filter(|candidate| files.contains(candidate.as_str()))
            .collect()
    }
}

/// `target`, a path written in a file of `directory`, as the compiler
/// joins it; none for an absolute one or one that climbs above the root.
fn joined(directory: &str, target: &str) -> Option<String> {
    if target.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            name => segments.push(name),
        }
    }
    Some(segments.join("/"))
}

impl Read {
    /// What the tokens of a file say of its modules, read without
    /// recursing into anything but inline modules, and those from a stack.
    fn of(tokens: TokenStream) -> Self {
        let mut read = Self::default();
        let file: Vec<TokenTree> = tokens.into_iter().collect();
        // Its inner attributes, before its first item.
        let mut at = 0;
        while let Some((true, body)) = attribute(&file, at) {
            read.whole |= syntax::is_test_condition_attribute(&body);
            at += 3;
        }
        let mut open: Vec<(Vec<TokenTree>, Vec<String>, bool)> = vec![(file, Vec::new(), false)];
        while let Some((stream, within, gated)) = open.pop() {
            let mut pending: Vec<Vec<TokenTree>> = Vec::new();
            let mut at = 0;
            while at < stream.len() {
                if let Some((inner, body)) = attribute(&stream, at) {
                    if !inner {
                        pending.push(body);
                    }
                    at += if inner { 3 } else { 2 };
                    continue;
                }
                match &stream[at] {
                    TokenTree::Ident(word) if word == "pub" => {
                        at += 1;
                        if matches!(stream.get(at), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                        {
                            at += 1;
                        }
                    }
                    TokenTree::Ident(word) if word == "mod" => {
                        let Some(TokenTree::Ident(name)) = stream.get(at + 1) else {
                            pending.clear();
                            at += 1;
                            continue;
                        };
                        let name = name.to_string();
                        let name = name.strip_prefix("r#").unwrap_or(&name).to_owned();
                        let here = gated
                            || pending
                                .iter()
                                .any(|body| syntax::is_test_condition_attribute(body));
                        match stream.get(at + 2) {
                            Some(TokenTree::Group(group))
                                if group.delimiter() == Delimiter::Brace =>
                            {
                                let mut inner = within.clone();
                                inner.push(name);
                                open.push((group.stream().into_iter().collect(), inner, here));
                            }
                            next if is_punct(next, ';') => read.declared.push(Declared {
                                name,
                                named: pending.iter().find_map(|body| path_named(body)),
                                within: within.clone(),
                                gated: here,
                            }),
                            _ => {}
                        }
                        pending.clear();
                        at += 3;
                    }
                    _ => {
                        pending.clear();
                        at += 1;
                    }
                }
            }
        }
        read
    }
}

/// The path `body`, an attribute's tokens, names, where it is `path = "..."`.
fn path_named(body: &[TokenTree]) -> Option<String> {
    let stream: TokenStream = body.iter().cloned().collect();
    match syn::parse2::<syn::Meta>(stream).ok()? {
        syn::Meta::NameValue(pair) if pair.path.is_ident("path") => match pair.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => Some(text.value()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::TestCode;
    use crate::Tree;

    /// A tree of `files`, each a path and its text.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// A disputed case: what it is, its files, the file asked about, and
    /// whether that file is test code.
    type Disputed = (
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static str,
        bool,
    );

    /// Verifies: REQ-CI-42. Technique: partition (the four cases on which
    /// six implementations disagreed, archreview-r6 strand B, 1.6). Oracle:
    /// specification -- the Rust reference's module resolution and `cfg`.
    #[test]
    fn the_four_disputed_cases_are_test_code_where_a_test_build_alone_compiles_them() {
        let cases: &[Disputed] = &[
            (
                "a module under src/tests/ declared by a test's cfg",
                &[
                    ("crates/a/src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
                    ("crates/a/src/tests/mod.rs", "mod y;\n"),
                    ("crates/a/src/tests/y.rs", "fn f() {}\n"),
                ],
                "crates/a/src/tests/y.rs",
                true,
            ),
            (
                "a module under src/tests/ the product declares",
                &[
                    ("crates/a/src/lib.rs", "mod tests;\n"),
                    ("crates/a/src/tests/mod.rs", "mod y;\n"),
                    ("crates/a/src/tests/y.rs", "fn f() {}\n"),
                ],
                "crates/a/src/tests/y.rs",
                false,
            ),
            (
                "a module declared under cfg(any(test, feature))",
                &[
                    (
                        "crates/a/src/lib.rs",
                        "#[cfg(any(test, feature = \"kms\"))]\nmod scan;\n",
                    ),
                    ("crates/a/src/scan.rs", "fn f() {}\n"),
                ],
                "crates/a/src/scan.rs",
                false,
            ),
            (
                "a tests.rs declared #[cfg(test)] mod tests;",
                &[
                    (
                        "crates/a/src/plan.rs",
                        "fn f() {}\n#[cfg(test)]\nmod tests;\n",
                    ),
                    ("crates/a/src/plan/tests.rs", "fn g() {}\n"),
                ],
                "crates/a/src/plan/tests.rs",
                true,
            ),
            (
                "a file that says #![cfg(test)] of itself",
                &[
                    ("crates/a/src/lib.rs", "mod helper;\n"),
                    ("crates/a/src/helper.rs", "#![cfg(test)]\nfn g() {}\n"),
                ],
                "crates/a/src/helper.rs",
                true,
            ),
        ];
        for (name, files, path, expected) in cases {
            let code = TestCode::of(&tree(files));
            assert_eq!(code.is_test_code(path), *expected, "{name}");
            assert_eq!(code.is_product(path), !*expected, "{name}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition. Oracle: specification
    /// (Cargo's targets; the reference's `#[path]` and inline modules).
    #[test]
    fn a_file_s_place_in_the_module_graph_decides_and_not_its_directory_s_name() {
        let code = TestCode::of(&tree(&[
            // Beside the source: test targets, whatever they hold.
            (
                "crates/a/tests/window.rs",
                "#[path = \"window/act.rs\"]\nmod act;\n",
            ),
            ("crates/a/tests/window/act.rs", "fn f() {}\n"),
            ("crates/a/benches/load.rs", "fn main() {}\n"),
            ("crates/a/examples/show.rs", "fn main() {}\n"),
            // An inline test module that declares a file of its own.
            (
                "crates/a/src/lib.rs",
                "pub(crate) mod plan;\n#[cfg(test)]\nmod tests {\n    mod cases;\n}\n\
                 #[path = \"other/named.rs\"]\npub mod named;\nmod r#loop;\n",
            ),
            ("crates/a/src/tests/cases.rs", "fn f() {}\n"),
            // A file #[path] takes keeps its modules beside it.
            ("crates/a/src/other/named.rs", "#[cfg(test)]\nmod near;\n"),
            ("crates/a/src/other/near.rs", "fn f() {}\n"),
            // A product module: a non-mod-rs file's modules are under its
            // own name, and an inline module's under its name too.
            (
                "crates/a/src/plan.rs",
                "mod step;\nmod inner { #[cfg(test)] mod deep; }\n",
            ),
            ("crates/a/src/plan/step.rs", "fn f() {}\n"),
            ("crates/a/src/plan/inner/deep.rs", "fn f() {}\n"),
            ("crates/a/src/loop.rs", "fn f() {}\n"),
            // Declared into the product on one path, into tests on another.
            (
                "crates/b/src/main.rs",
                "mod twice;\n#[cfg(test)]\n#[path = \"twice.rs\"]\nmod again;\n",
            ),
            ("crates/b/src/twice.rs", "fn f() {}\n"),
            // A file no declaration takes, and one that does not lex.
            ("crates/b/src/orphan.rs", "fn f() {}\n"),
            ("crates/b/src/broken.rs", "fn f() { \"open }\n"),
            ("crates/b/build.rs", "fn main() {}\n"),
            ("crates/b/README.md", "mod x;\n"),
        ]));
        for path in [
            "crates/a/tests/window.rs",
            "crates/a/tests/window/act.rs",
            "crates/a/benches/load.rs",
            "crates/a/examples/show.rs",
            "crates/a/src/tests/cases.rs",
            "crates/a/src/other/near.rs",
            "crates/a/src/plan/inner/deep.rs",
        ] {
            assert!(code.is_test_code(path), "{path} is test code");
            assert!(!code.is_product(path), "{path} is no product");
        }
        for path in [
            "crates/a/src/lib.rs",
            "crates/a/src/plan.rs",
            "crates/a/src/plan/step.rs",
            "crates/a/src/other/named.rs",
            "crates/a/src/loop.rs",
            "crates/b/src/twice.rs",
            "crates/b/src/orphan.rs",
            "crates/b/src/broken.rs",
            "crates/b/build.rs",
        ] {
            assert!(!code.is_test_code(path), "{path} is no test code");
            assert!(code.is_product(path), "{path} is the product");
        }
        assert!(!code.is_product("crates/b/README.md"));
    }

    /// Verifies: REQ-CI-42. Technique: state transition (test code closed
    /// under declaration, to its fixed point). Oracle: specification.
    #[test]
    fn a_chain_of_modules_under_one_test_condition_is_test_code_to_its_end() {
        let code = TestCode::of(&tree(&[
            (
                "crates/a/src/lib.rs",
                "#[cfg(all(test, unix))]\nmod tests;\n",
            ),
            ("crates/a/src/tests.rs", "mod one;\n"),
            ("crates/a/src/tests/one.rs", "mod two;\n"),
            ("crates/a/src/tests/one/two.rs", "pub mod three;\n"),
            ("crates/a/src/tests/one/two/three/mod.rs", "fn f() {}\n"),
            ("crates/a/src/kept.rs", "#![cfg(not(test))]\nfn f() {}\n"),
        ]));
        for path in [
            "crates/a/src/tests.rs",
            "crates/a/src/tests/one.rs",
            "crates/a/src/tests/one/two.rs",
            "crates/a/src/tests/one/two/three/mod.rs",
        ] {
            assert!(code.is_test_code(path), "{path}");
        }
        assert!(!code.is_test_code("crates/a/src/kept.rs"));
        assert!(!code.is_test_code("crates/a/src/lib.rs"));
        // A module's name with neither a body nor a `;` after it declares
        // nothing: the chain ends there.
        let code = TestCode::of(&tree(&[
            ("crates/a/src/lib.rs", "#[cfg(test)]\nmod tests"),
            ("crates/a/src/tests.rs", "fn f() {}\n"),
        ]));
        assert!(!code.is_test_code("crates/a/src/tests.rs"));
    }

    /// Verifies: REQ-CI-42. Technique: boundary. Oracle: specification --
    /// a `#[path]` that leaves the tree, or names nothing it holds, takes
    /// nothing.
    #[test]
    fn a_path_that_climbs_out_or_names_no_file_takes_nothing() {
        assert_eq!(super::joined("crates/a/src", "../../../../x.rs"), None);
        assert_eq!(super::joined("crates/a/src", "/etc/x.rs"), None);
        assert_eq!(
            super::joined("crates/a/src", "./b/../c.rs").as_deref(),
            Some("crates/a/src/c.rs")
        );
        let code = TestCode::of(&tree(&[
            (
                "crates/a/src/lib.rs",
                "#[cfg(test)]\n#[path = \"/etc/x.rs\"]\nmod x;\n#[cfg(test)]\nmod gone;\n\
                 mod;\nmod 1;\n#[path = 1]\n#[cfg(test)]\nmod y;\n",
            ),
            ("crates/a/src/y.rs", "fn f() {}\n"),
        ]));
        assert!(code.is_test_code("crates/a/src/y.rs"));
        assert!(!code.is_test_code("crates/a/src/x.rs"));
    }
}
