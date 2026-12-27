// SPDX-License-Identifier: Apache-2.0

//! What holds each rule: every check of the repository, as it declares the
//! rules it holds in its own definition (decision 0279, section 1, "the
//! mapping lives where it cannot drift").
//!
//! A check is found in its home, and nowhere else:
//!
//! - a rule of this crate, by its id and the ids it verifies;
//! - a check elsewhere in the Rust of the workspace -- a job of the CI's
//!   driver -- by the `Held { id, class }` it writes in its definition;
//! - a test, by the `Verifies:` paragraph of its documentation, read by the
//!   one reader of the trace ([`crate::trace`]): a `#[test]` function --
//!   one a `proptest!` block declares among them -- a
//!   function of a test target that runs its own harness (`harness =
//!   false`, every function of which is the target's to run), and a fuzz
//!   target's `//!`;
//! - a setting of `clippy.toml` or `deny.toml`, by the ids its `reason`
//!   names: `reason = "... (C-PROCESS-4)"`;
//! - a lint of the workspace's `[workspace.lints]`, which Cargo gives no
//!   reason, by the ids the comment at the end of its line names:
//!   `partial_pub_fields = "deny" # C-SURFACE-2`;
//! - a check of the shell's script, by its row of the legacy checks' table
//!   ([`super::legacy`]).
//!
//! What no check holds, review holds, by its row of
//! [`super::tables::REVIEWS`].

use std::collections::BTreeSet;

use syn::visit::Visit;

use super::{legacy, named};
use crate::manifests::{crate_manifests, toml_of};
use crate::syntax::{self, is_rust};
use crate::{CHANGE_RULES, Class, Finding, RULES, Tree, trace};

/// The settings whose reasons name the rules they hold.
pub const SETTINGS: &[&str] = &["clippy.toml", "deny.toml"];

/// The workspace's manifest, whose lints hold rules.
pub const MANIFEST: &str = "Cargo.toml";

/// Where this crate's rules are listed, the place a finding about one of
/// them names.
pub const OWN: &str = "crates/atomos-conformance/src/lib.rs";

/// Where the Rust whose checks and tests hold rules lies.
pub const RUST: &[&str] = &["crates/", "fuzz/targets/"];

/// A check, as the registry names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Check {
    /// A rule of this crate, by its id.
    Rule(&'static str),
    /// A check declared by a `Held` in the Rust at its place.
    Declared,
    /// A test, by its function's name; a fuzz target by its file.
    Test(String),
    /// A setting of `clippy.toml` or `deny.toml`.
    Setting,
    /// A check of the shell's script, by its name.
    Legacy(String),
}

/// A rule an id names as held, where the check that holds it says so.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Holder {
    /// The id as the check writes it.
    pub id: String,
    /// The check.
    pub check: Check,
    /// Its class, where its home says it.
    pub class: Option<Class>,
    /// Where the check names the id: the file, from the repository's root.
    pub path: String,
    /// The line, from one; nought for a rule of this crate.
    pub line: usize,
}

/// Every check of `tree` with the ids it names; each file it cannot read
/// as Rust is a finding of `rule` in `found`. A setting whose reason names
/// no id is said apart, by its place, in `unnamed`.
pub fn read(
    tree: &Tree,
    rule: &'static str,
    found: &mut Vec<Finding>,
    unnamed: &mut Vec<(String, usize)>,
) -> Vec<Holder> {
    let mut holders = own();
    let harnessed = harnessed(tree, rule);
    for (path, file) in syntax::parsed(tree, RUST, |_, path| is_rust(path), rule, found) {
        let mut visitor = Visitor {
            path,
            fuzz_target: path.starts_with("fuzz/targets/"),
            harnessed: harnessed.iter().any(|place| {
                place == path || (place.ends_with('/') && path.starts_with(place.as_str()))
            }),
            holders: Vec::new(),
        };
        if visitor.fuzz_target {
            let named = path.rsplit('/').next().unwrap_or(path).to_owned();
            visitor.traced(&file.attrs, &named, 1);
        }
        visitor.visit_file(&file);
        holders.extend(visitor.holders);
    }
    for setting in SETTINGS {
        if let Some(bytes) = tree.file(setting) {
            settings(
                setting,
                &String::from_utf8_lossy(bytes),
                &mut holders,
                unnamed,
            );
        }
    }
    if let Some(bytes) = tree.file(MANIFEST) {
        lints(&String::from_utf8_lossy(bytes), &mut holders);
    }
    holders.extend(legacy::holders(tree));
    holders.sort();
    holders
}

/// The places of the test targets of `tree`'s crates that run a harness of
/// their own, `harness = false` in their `[[test]]`: a file, or a directory
/// ending in `/` whose every file is the target's modules -- by its `path`,
/// the directory of one that is a `main.rs`, else Cargo's `tests/<name>.rs`
/// and `tests/<name>/`. A manifest that is no TOML is another rule's
/// finding, and names none here.
fn harnessed(tree: &Tree, rule: &'static str) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    for manifest in crate_manifests(tree) {
        let Ok(table) = toml_of(tree, manifest, rule) else {
            continue;
        };
        let directory = manifest.trim_end_matches("Cargo.toml");
        let targets = table.get("test").and_then(toml::Value::as_array);
        for target in targets
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_table)
        {
            if target.get("harness").and_then(toml::Value::as_bool) != Some(false) {
                continue;
            }
            let places = match target.get("path").and_then(toml::Value::as_str) {
                Some(path) => vec![
                    path.strip_suffix("/main.rs")
                        .map_or_else(|| path.to_owned(), |directory| format!("{directory}/")),
                ],
                None => target
                    .get("name")
                    .and_then(toml::Value::as_str)
                    .map_or_else(Vec::new, |name| {
                        vec![format!("tests/{name}.rs"), format!("tests/{name}/")]
                    }),
            };
            files.extend(
                places
                    .into_iter()
                    .map(|place| format!("{directory}{place}")),
            );
        }
    }
    files
}

/// The rules of this crate, by their ids and the ids they verify.
fn own() -> Vec<Holder> {
    RULES
        .iter()
        .map(|rule| (rule.id, rule.verifies, rule.class))
        .chain(
            CHANGE_RULES
                .iter()
                .map(|rule| (rule.id, rule.verifies, rule.class)),
        )
        .flat_map(|(id, verifies, class)| {
            std::iter::once(id)
                .chain(verifies.iter().copied())
                .map(move |named| Holder {
                    id: named.to_owned(),
                    check: Check::Rule(id),
                    class: Some(class),
                    path: OWN.to_owned(),
                    line: 0,
                })
        })
        .collect()
}

/// The ids each `reason = "..."` of the setting `text`, at `path`, names;
/// a reason that names none is said in `unnamed`.
fn settings(path: &str, text: &str, holders: &mut Vec<Holder>, unnamed: &mut Vec<(String, usize)>) {
    for (index, line) in text.lines().enumerate() {
        // A line of comment holds no setting, a reason left there included.
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("reason = ") {
            let value = &rest[at + "reason = ".len()..];
            let Some(close) = value
                .chars()
                .next()
                .filter(|first| matches!(first, '"' | '\''))
            else {
                rest = value;
                continue;
            };
            let (reason, after) = quoted(&value[1..], close);
            let ids = named(&reason);
            if ids.is_empty() {
                unnamed.push((path.to_owned(), index + 1));
            }
            holders.extend(ids.into_iter().map(|id| Holder {
                id,
                check: Check::Setting,
                class: Some(Class::Construction),
                path: path.to_owned(),
                line: index + 1,
            }));
            rest = after;
        }
    }
}

/// The ids each lint of the manifest `text`'s `[workspace.lints]` tables
/// names in the comment that ends its line.
fn lints(text: &str, holders: &mut Vec<Holder>) {
    let mut within = false;
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('[') {
            within = line.starts_with("[workspace.lints.");
            continue;
        }
        let Some((setting, comment)) = line.split_once(" # ") else {
            continue;
        };
        if within && setting.contains(" = ") && !setting.starts_with('#') {
            holders.extend(named(comment).into_iter().map(|id| Holder {
                id,
                check: Check::Setting,
                class: Some(Class::Construction),
                path: MANIFEST.to_owned(),
                line: index + 1,
            }));
        }
    }
}

/// The string `text` opens with, up to its `close`: a basic string's
/// quotation mark, its escapes as written, or a literal string's
/// apostrophe, which knows no escapes (TOML); and what follows it.
fn quoted(text: &str, close: char) -> (String, &str) {
    let mut escaped = false;
    for (at, character) in text.char_indices() {
        if character == close && !escaped {
            return (text[..at].to_owned(), &text[at + 1..]);
        }
        escaped = close == '"' && character == '\\' && !escaped;
    }
    (text.to_owned(), "")
}

/// The visitor that finds a file's checks and tests.
struct Visitor<'p> {
    /// The file.
    path: &'p str,
    /// Whether the file is a fuzz target's.
    fuzz_target: bool,
    /// Whether the file is a test target's that runs its own harness.
    harnessed: bool,
    /// What it found.
    holders: Vec<Holder>,
}

impl Visitor<'_> {
    /// The tests the `proptest!` block `block` declares, a function a test
    /// where its attributes make it one.
    fn proptests(&mut self, block: &syn::Macro) {
        for (attributes, name) in trace::proptest_functions(block) {
            if is_test_function(&attributes) {
                let line = syntax::place(name.span()).0;
                self.traced(&attributes, &name.to_string(), line);
            }
        }
    }

    /// The ids the documentation `attributes` of the test `name`, at
    /// `line`, verifies.
    fn traced(&mut self, attributes: &[syn::Attribute], name: &str, line: usize) {
        for id in trace::read(attributes).ids {
            self.holders.push(Holder {
                id,
                check: Check::Test(name.to_owned()),
                class: None,
                path: self.path.to_owned(),
                line,
            });
        }
    }
}

impl<'ast> Visit<'ast> for Visitor<'_> {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if self.harnessed || is_test_function(&function.attrs) {
            let line = syntax::place(function.sig.ident.span()).0;
            self.traced(&function.attrs, &function.sig.ident.to_string(), line);
        }
        syn::visit::visit_item_fn(self, function);
    }

    fn visit_macro(&mut self, block: &'ast syn::Macro) {
        self.proptests(block);
        syn::visit::visit_macro(self, block);
    }

    fn visit_expr_struct(&mut self, expression: &'ast syn::ExprStruct) {
        let held = expression
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "Held");
        if held {
            for field in &expression.fields {
                let is_id = matches!(&field.member, syn::Member::Named(name) if name == "id");
                if let (
                    true,
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(id),
                        ..
                    }),
                ) = (is_id, &field.expr)
                {
                    self.holders.push(Holder {
                        id: id.value(),
                        check: Check::Declared,
                        class: class_of(&expression.fields),
                        path: self.path.to_owned(),
                        line: syntax::place(id.span()).0,
                    });
                }
            }
        }
        syn::visit::visit_expr_struct(self, expression);
    }
}

/// Whether `attributes` make a function a test: `#[test]` or another
/// test attribute (`#[tokio::test]`), not a `cfg(test)` alone.
fn is_test_function(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute
            .path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "test")
    })
}

/// The class a `Held`'s `class` field names, `Class::Positive`.
fn class_of(
    fields: &syn::punctuated::Punctuated<syn::FieldValue, syn::Token![,]>,
) -> Option<Class> {
    fields.iter().find_map(|field| {
        if !matches!(&field.member, syn::Member::Named(name) if name == "class") {
            return None;
        }
        let syn::Expr::Path(path) = &field.expr else {
            return None;
        };
        let variant = path.path.segments.last()?.ident.to_string();
        match variant.as_str() {
            "Positive" => Some(Class::Positive),
            "Construction" => Some(Class::Construction),
            "TestRegistry" => Some(Class::TestRegistry),
            "Budget" => Some(Class::Budget),
            "Security" => Some(Class::Security),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{Check, harnessed, lints, read, settings};
    use crate::{Class, Tree};

    /// Verifies: C-RULES-2.
    ///
    /// Technique: partition of a reason's forms -- a basic string with an
    /// escaped quotation mark, a literal string, two on one line, one left
    /// in a comment, one that is no string, one naming no rule, one never
    /// closed -- and of a lint's comment, in its table and outside it.
    /// Oracle: TOML's strings and decision 0279, section 1: a setting holds
    /// the rules its reason names, a lint those its comment names.
    #[test]
    fn a_setting_holds_the_rules_its_reason_names_in_either_string() {
        let text = "a = { reason = \"say \\\"so\\\" (C-OURS-1)\" }\n\
                    b = { reason = 'as written \\ (C-OURS-2)' }, c = { reason = \"(C-OURS-3)\" }\n\
                    # d = { reason = \"(C-OURS-4)\" }\n\
                    e = { reason = none }\n\
                    f = { reason = \"nothing named\" }\n\
                    g = { reason = \"never closed (C-OURS-5)\n";
        let (mut holders, mut unnamed) = (Vec::new(), Vec::new());
        settings("clippy.toml", text, &mut holders, &mut unnamed);
        let named: Vec<(String, usize)> = holders
            .into_iter()
            .map(|holder| (holder.id, holder.line))
            .collect();
        assert_eq!(
            named,
            [
                ("C-OURS-1".to_owned(), 1),
                ("C-OURS-2".to_owned(), 2),
                ("C-OURS-3".to_owned(), 2),
                ("C-OURS-5".to_owned(), 6),
            ]
        );
        assert_eq!(unnamed, [("clippy.toml".to_owned(), 5)]);
        let mut holders = Vec::new();
        lints(
            "[workspace.lints.rust]\nunsafe_code = \"deny\" # C-OURS-6\n# x = 1 # C-OURS-7\n\
             [profile.dev]\ny = 1 # C-OURS-8\n",
            &mut holders,
        );
        let named: Vec<(String, usize)> = holders
            .into_iter()
            .map(|holder| (holder.id, holder.line))
            .collect();
        assert_eq!(named, [("C-OURS-6".to_owned(), 2)]);
    }

    /// Verifies: C-RULES-2.
    ///
    /// Technique: exhaustive over the classes a `Held` writes, and its
    /// forms without one: a class that is none, one that is no path, none
    /// written, an id that is no literal. Oracle: decision 0279, section 1:
    /// a check declares each rule it holds by its id and its class.
    #[test]
    fn a_held_says_its_id_and_its_class() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/a/src/lib.rs",
            "const H: &[Held] = &[\n    Held { id: \"C-OURS-1\", class: Class::Positive },\n    \
             Held { id: \"C-OURS-2\", class: Class::Construction },\n    \
             Held { id: \"C-OURS-3\", class: Class::TestRegistry },\n    \
             Held { id: \"C-OURS-4\", class: Class::Budget },\n    \
             Held { id: \"C-OURS-5\", class: Class::Security },\n    \
             Held { id: \"C-OURS-6\", class: Class::Other },\n    \
             Held { id: \"C-OURS-7\", class: class() },\n    \
             Held { id: \"C-OURS-8\" },\n    Held { id: ID, class: Class::Positive },\n];\n",
        );
        let (mut found, mut unnamed) = (Vec::new(), Vec::new());
        let held: Vec<(String, Option<Class>, usize)> =
            read(&tree, "C-RULES-2", &mut found, &mut unnamed)
                .into_iter()
                .filter(|holder| holder.check == Check::Declared)
                .map(|holder| (holder.id, holder.class, holder.line))
                .collect();
        assert_eq!(
            held,
            [
                ("C-OURS-1".to_owned(), Some(Class::Positive), 2),
                ("C-OURS-2".to_owned(), Some(Class::Construction), 3),
                ("C-OURS-3".to_owned(), Some(Class::TestRegistry), 4),
                ("C-OURS-4".to_owned(), Some(Class::Budget), 5),
                ("C-OURS-5".to_owned(), Some(Class::Security), 6),
                ("C-OURS-6".to_owned(), None, 7),
                ("C-OURS-7".to_owned(), None, 8),
                ("C-OURS-8".to_owned(), None, 9),
            ]
        );
        assert!(found.is_empty() && unnamed.is_empty(), "{found:?}");
    }

    /// A tree of the files `files`.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// Verifies: C-RULES-2.
    ///
    /// Technique: partition of what a `proptest!` block holds -- its
    /// configuration, a test with its trace, a function that is no test,
    /// attributes on no function -- and a block that is no list of
    /// functions. Oracle: proptest's grammar of the block (its own
    /// `#![proptest_config]`, then functions each after its attributes) and
    /// decision 0279, section 1: a test holds what its `Verifies:` paragraph
    /// names, wherever it is declared.
    #[test]
    fn a_test_a_proptest_block_declares_holds_what_it_verifies() {
        let tree = tree(&[(
            "crates/a/src/lib.rs",
            "proptest! {\n    #![proptest_config(ProptestConfig::with_cases(8))]\n\n    \
             /// Verifies: C-OURS-1.\n    #[test]\n    fn declared_fixture_property(x in 0..4u8) { let _ = x; }\n\n    \
             /// Verifies: C-OURS-2.\n    fn declared_fixture_function(x: u8) {}\n\n    #[cfg(test)]\n    \
             const X: u8 = 1;\n}\n\nfn outer() {\n    proptest!(fn);\n}\n",
        )]);
        let (mut found, mut unnamed) = (Vec::new(), Vec::new());
        let tests: Vec<(String, Check, usize)> = read(&tree, "C-RULES-2", &mut found, &mut unnamed)
            .into_iter()
            .filter(|holder| matches!(holder.check, Check::Test(_)))
            .map(|holder| (holder.id, holder.check, holder.line))
            .collect();
        assert_eq!(
            tests,
            [(
                "C-OURS-1".to_owned(),
                Check::Test("declared_fixture_property".to_owned()),
                6
            )]
        );
        assert!(found.is_empty() && unnamed.is_empty(), "{found:?}");
    }

    /// Verifies: C-RULES-2.
    ///
    /// Technique: partition of a crate's test targets -- its own harness by
    /// its name, by its path to a file and to a `main.rs` beside its
    /// modules, one with neither, libtest's, and a manifest that is no TOML.
    /// Oracle: Cargo's manifest format (`[[test]]`, `harness`, `path`, and
    /// `tests/<name>.rs` where no path is given) and decision 0279, section
    /// 1: a test holds what its `Verifies:` paragraph names, a function a
    /// harness of the target's own runs as much as a `#[test]`.
    #[test]
    fn a_function_of_a_target_that_runs_its_own_harness_is_a_test() {
        let traced = "/// Verifies: C-OURS-1.\nfn checked() {}\n";
        let tree = tree(&[
            (
                "crates/a/Cargo.toml",
                "[[test]]\nharness = false\nname = \"own\"\n\n[[test]]\nharness = false\n\
                 name = \"placed\"\npath = \"tests/elsewhere/placed.rs\"\n\n[[test]]\n\
                 harness = false\nname = \"domain\"\npath = \"tests/domain.rs\"\n\n[[test]]\n\
                 harness = false\nname = \"tree\"\npath = \"tests/tree/main.rs\"\n\n\
                 [[test]]\nharness = false\n\n[[test]]\nname = \"libtest\"\n",
            ),
            ("crates/a/tests/own.rs", traced),
            ("crates/a/tests/domain.rs", traced),
            ("crates/a/tests/elsewhere/placed.rs", traced),
            ("crates/a/tests/own/part.rs", traced),
            ("crates/a/tests/tree/module.rs", traced),
            ("crates/a/tests/libtest.rs", traced),
            ("crates/b/Cargo.toml", "[[test]\n"),
            ("crates/b/tests/own.rs", traced),
        ]);
        assert_eq!(
            harnessed(&tree, "C-RULES-2")
                .into_iter()
                .collect::<Vec<_>>(),
            [
                "crates/a/tests/domain.rs",
                "crates/a/tests/elsewhere/placed.rs",
                "crates/a/tests/own.rs",
                "crates/a/tests/own/",
                "crates/a/tests/tree/",
            ]
        );
        let (mut found, mut unnamed) = (Vec::new(), Vec::new());
        let tests: Vec<(String, String)> = read(&tree, "C-RULES-2", &mut found, &mut unnamed)
            .into_iter()
            .filter(|holder| holder.check == Check::Test("checked".to_owned()))
            .map(|holder| (holder.id, holder.path))
            .collect();
        assert_eq!(
            tests,
            [
                ("C-OURS-1".to_owned(), "crates/a/tests/domain.rs".to_owned()),
                (
                    "C-OURS-1".to_owned(),
                    "crates/a/tests/elsewhere/placed.rs".to_owned()
                ),
                ("C-OURS-1".to_owned(), "crates/a/tests/own.rs".to_owned()),
                (
                    "C-OURS-1".to_owned(),
                    "crates/a/tests/own/part.rs".to_owned()
                ),
                (
                    "C-OURS-1".to_owned(),
                    "crates/a/tests/tree/module.rs".to_owned()
                ),
            ]
        );
        assert!(found.is_empty() && unnamed.is_empty(), "{found:?}");
    }
}
