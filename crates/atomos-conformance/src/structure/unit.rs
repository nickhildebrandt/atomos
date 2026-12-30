// SPDX-License-Identifier: Apache-2.0

//! A file's unit tests are its `tests` module in a file of their own
//! (CONTRIBUTING §5d rule 29): `#[cfg(test)] mod tests;`, its body in
//! `<module>/tests.rs`, so that an edit to a test rebuilds the test alone
//! and never the crates that depend on the module (measured: 1 crate in
//! 0.43 s against 35 crates in 26 to 31 s, repo-standards §5).
//!
//! A unit test is a function under a test attribute -- `#[test]`, or a
//! runtime's `#[<runtime>::test]` -- or a `proptest!` block; a test module
//! written inline is one too. The rule waits for roadmap M3.83, whose
//! commit moves every inline test module into its `tests.rs`.

use syn::visit::Visit;

use super::{CRATES, Crate, crates};
use crate::manifests::{ROOT, finding};
use crate::syntax;
use crate::{Case, Class, Finding, Pending, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const UNIT: &str = "C-TESTCODE-20";

/// The file a module's unit tests are in.
const TESTS: &str = "tests.rs";

/// The first unit test a file holds outside a `tests.rs`, with its line.
#[derive(Default)]
struct FirstTest {
    found: Option<(usize, &'static str)>,
}

impl FirstTest {
    /// `what` at `span`, where no test was found before it.
    fn saw(&mut self, span: proc_macro2::Span, what: &'static str) {
        if self.found.is_none() {
            self.found = Some((syntax::place(span).0, what));
        }
    }
}

/// Whether `attributes` hold a test attribute: `test`, or a path ending in
/// it.
fn tested(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute
            .path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "test")
    })
}

impl<'ast> Visit<'ast> for FirstTest {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if tested(&function.attrs) {
            self.saw(function.sig.ident.span(), "a test function");
        }
        syn::visit::visit_item_fn(self, function);
    }

    fn visit_item_macro(&mut self, invocation: &'ast syn::ItemMacro) {
        let proptest = invocation
            .mac
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "proptest");
        if proptest {
            self.saw(invocation.mac.bang_token.span, "a proptest! block");
        }
        syn::visit::visit_item_macro(self, invocation);
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if module.content.is_some() && syntax::is_test(&module.attrs) {
            self.saw(module.ident.span(), "a test module written inline");
        }
        syn::visit::visit_item_mod(self, module);
    }
}

/// The one crate whose `main.rs` holds unit tests: PID 1's, whose
/// `main.rs` is its run (rule 29).
const RUN_IN_MAIN: &str = "atomos-init";

/// Whether `file` declares the module `tests` as rule 29 writes it:
/// `#[cfg(test)] mod tests;`, its body in a file of its own.
fn declares_tests(file: &syn::File) -> bool {
    file.items.iter().any(|item| {
        matches!(
            item,
            syn::Item::Mod(module)
                if module.ident == "tests"
                    && module.content.is_none()
                    && syntax::is_test(&module.attrs)
        )
    })
}

/// Why `within`, a `tests.rs` of `member`'s `src/`, is the unit tests of
/// no module, where it is not: a `tests.rs` is the tests of the folder's
/// module, declared by its `mod.rs` -- of the crate root `src/`, by its
/// `lib.rs`, or by the `main.rs` of [`RUN_IN_MAIN`].
fn undeclared(member: &Crate<'_>, within: &str) -> Option<String> {
    let folder = within.strip_suffix(TESTS).unwrap_or(within);
    let mut declarers = if folder == "src/" {
        vec!["lib.rs"]
    } else {
        vec!["mod.rs"]
    };
    if folder == "src/" && member.declared.package == RUN_IN_MAIN {
        declarers.push("main.rs");
    }
    let Some(declarer) = declarers
        .iter()
        .map(|name| format!("{folder}{name}"))
        .find(|path| member.holds(path))
    else {
        return Some(format!(
            "{within} has no {folder}{} to declare it: a module's unit tests are \
             <module>/tests.rs beside its mod.rs, a crate root's src/tests.rs beside its lib.rs, \
             and a main.rs holds none but {RUN_IN_MAIN}'s",
            declarers[0]
        ));
    };
    let bytes = member.bytes(&declarer).unwrap_or_default();
    // A declarer that is no Rust is its own finding, as a file of src/.
    let file = syntax::read(&member.path(&declarer), bytes, UNIT).ok()?;
    (!declares_tests(&file)).then(|| {
        format!(
            "{within} is declared by no #[cfg(test)] mod tests; of {declarer}: a tests.rs is \
             its module's tests, which its module declares"
        )
    })
}

/// C-TESTCODE-20: no file of a crate's `src/` but a `tests.rs` holds a unit
/// test, and each `tests.rs` is the tests its module declares.
fn separate(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for member in crates(tree) {
        for (within, bytes) in &member.files {
            let rust = within.starts_with("src/") && syntax::is_rust(within);
            if !rust {
                continue;
            }
            if within.rsplit('/').next() == Some(TESTS) {
                if let Some(why) = undeclared(&member, within) {
                    found.push(finding(&member.path(within), 0, UNIT, why));
                }
                continue;
            }
            let path = member.path(within);
            let file = match syntax::read(&path, bytes, UNIT) {
                Ok(file) => file,
                Err(unread) => {
                    found.push(unread);
                    continue;
                }
            };
            let mut first = FirstTest::default();
            first.visit_file(&file);
            if let Some((line, what)) = first.found {
                found.push(finding(
                    &path,
                    line,
                    UNIT,
                    format!(
                        "{within} holds {what}: a module's unit tests are its tests module, \
                         #[cfg(test)] mod tests; with its body in <module>/tests.rs"
                    ),
                ));
            }
        }
    }
    found
}

/// The cases' workspace.
const WORKSPACE: (&str, &str) = (ROOT, "[workspace]\nmembers = [\"crates/atomos-alpha\"]\n");

/// The library's manifest.
const ALPHA: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
);

/// C-TESTCODE-20, switched on by the move of the unit tests.
pub(crate) const SEPARATE: Pending = Pending {
    rule: Rule {
        id: UNIT,
        paragraph: "§5d rule 29",
        holds: "a module's unit tests are its tests module in <module>/tests.rs, and no other \
                file of src/ holds one",
        // Each file of src/ matched to the one place of a module's tests.
        class: Class::Positive,
        set: Set::Deps,
        reach: Reach::Tree,
        places: &[ROOT, CRATES],
        reads: Reads::Rust,
        check: separate,
        breakers: &[
            Case {
                name: "a test module written inline",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    (
                        "crates/atomos-alpha/src/lib.rs",
                        "pub fn read() {}\n\n#[cfg(test)]\nmod tests {\n    fn helper() {}\n}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a runtime's test in a module's file",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ("crates/atomos-alpha/src/lib.rs", "mod reading;\n"),
                    (
                        "crates/atomos-alpha/src/reading.rs",
                        "pub fn read() {}\n\n#[gtk::test]\nfn reads() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a property block in a program's root",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    (
                        "crates/atomos-alpha/src/main.rs",
                        "macro_rules! twice {\n    () => {};\n}\n\nfn main() {}\n\nproptest::proptest! {\n}\n\n#[test]\nfn runs() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a leaf module's tests in a folder of its name",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ("crates/atomos-alpha/src/lib.rs", "pub mod reading;\n"),
                    (
                        "crates/atomos-alpha/src/reading.rs",
                        "pub fn read() {}\n\n#[cfg(test)]\nmod tests;\n",
                    ),
                    (
                        "crates/atomos-alpha/src/reading/tests.rs",
                        "#[test]\nfn reads() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a program's root with unit tests",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    (
                        "crates/atomos-alpha/src/main.rs",
                        "fn main() {}\n\n#[cfg(test)]\nmod tests;\n",
                    ),
                    (
                        "crates/atomos-alpha/src/tests.rs",
                        "#[test]\nfn runs() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a tests.rs its module does not declare",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    (
                        "crates/atomos-alpha/src/lib.rs",
                        "pub fn read() {}\n\nmod tests {}\n",
                    ),
                    (
                        "crates/atomos-alpha/src/tests.rs",
                        "#[test]\nfn reads() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a source that is no Rust",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ("crates/atomos-alpha/src/lib.rs", "fn (\n"),
                    (
                        "crates/atomos-alpha/src/tests.rs",
                        "#[test]\nfn reads() {}\n",
                    ),
                ],
                links: &[],
            },
        ],
        passers: &[
            Case {
                name: "a module's and a root's tests each in their tests.rs, and an integration test",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    (
                        "crates/atomos-alpha/src/lib.rs",
                        "pub mod reading;\n\n#[cfg(test)]\nmod tests;\n",
                    ),
                    (
                        "crates/atomos-alpha/src/tests.rs",
                        "#[test]\nfn the_root_reads() {}\n",
                    ),
                    (
                        "crates/atomos-alpha/src/reading/mod.rs",
                        "pub fn read() {}\n\n#[cfg(not(test))]\nmod live {}\n\n#[cfg(test)]\nmod tests;\n",
                    ),
                    (
                        "crates/atomos-alpha/src/reading/tests.rs",
                        "proptest::proptest! {\n}\n\nmod topic {\n    #[test]\n    fn reads() {}\n}\n",
                    ),
                    (
                        "crates/atomos-alpha/tests/suite/main.rs",
                        "#[test]\nfn it_reads_whole() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "PID 1's run with its unit tests",
                files: &[
                    (ROOT, "[workspace]\nmembers = [\"crates/atomos-init\"]\n"),
                    (
                        "crates/atomos-init/Cargo.toml",
                        "[package]\nname = \"atomos-init\"\n\n[package.metadata.atomos]\ndomain = \"machine\"\n",
                    ),
                    (
                        "crates/atomos-init/src/main.rs",
                        "mod mounts;\n\nfn main() {}\n\n#[cfg(test)]\nmod tests;\n",
                    ),
                    ("crates/atomos-init/src/tests.rs", "#[test]\nfn runs() {}\n"),
                ],
                links: &[],
            },
        ],
    },
    row: "M3.83",
    until: "2027-01-31",
    granted: None,
    why: "the files of src/ hold their unit tests inline, as rule 29 asked before, until the \
          move of the unit tests puts each in its module's tests.rs",
};
