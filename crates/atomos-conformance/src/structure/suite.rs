// SPDX-License-Identifier: Apache-2.0

//! A crate's integration tests are one program (CONTRIBUTING §5d, "A
//! crate's folder"): `tests/suite/main.rs`, a module per topic beside it,
//! its helpers in `tests/common/`. A further program is made only for what
//! one process cannot hold -- a test with no harness, a test that needs a
//! feature, a test that changes the process's own state, a test a stage
//! runs by name -- and its `[[test]]` entry says which, in a comment above
//! it. `cargo test` runs the programs one after another, each starting and
//! ending its own pool of threads: one program instead of fourteen ran
//! `atomos-image`'s 319 tests in 1.18 s instead of 1.88 s (repo-standards
//! §5).
//!
//! What `tests/` holds is its programs -- `<test>.rs`, or `<test>/main.rs`
//! with its modules beside it -- and `common/`, `fixtures/`, `golden/` and
//! the kept cases of property tests; the one `#[path]` is the one into
//! `common/`. Both rules wait for roadmap M3.84, whose commit gathers each
//! crate's tests into its suite.

use std::collections::BTreeSet;

use syn::visit::Visit;

use super::{CRATES, Crate, crates};
use crate::manifests::{ROOT, finding};
use crate::syntax;
use crate::{Case, Class, Finding, Pending, Reach, Reads, Rule, Set, Tree};

/// The one-program rule's id.
const ONE: &str = "C-TESTCODE-21";

/// The form rule's id.
const FORM: &str = "C-TESTCODE-22";

/// The one integration-test program of a crate.
const SUITE: &str = "suite";

/// The folders of `tests/` that are no test target: the helpers, the
/// fixtures and the goldens. A property test's kept cases lie beside its
/// file (rule 51).
const FOLDERS: [&str; 3] = ["common", "fixtures", "golden"];

/// The one `#[path]` of `tests/`: a program's helpers.
const COMMON: &str = "../common/mod.rs";

/// The integration-test programs of `member`: each `tests/<test>.rs` and
/// `tests/<test>/main.rs`, by its name, in order.
fn programs(member: &Crate<'_>) -> Vec<String> {
    let mut found: Vec<String> = member
        .files
        .iter()
        .filter_map(|(within, _)| within.strip_prefix("tests/"))
        .filter_map(|file| {
            let folder = file
                .strip_suffix("/main.rs")
                .filter(|name| !name.contains('/') && !FOLDERS.contains(name));
            folder.or_else(|| file.strip_suffix(".rs").filter(|name| !name.contains('/')))
        })
        .map(str::to_owned)
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// The four reasons a further program is made for, each as the comment of
/// its `[[test]]` entry begins: what one process cannot hold.
const REASONS: [&str; 4] = [
    "No harness:",
    "A feature it needs:",
    "The process's own state:",
    "Run by name:",
];

/// Whether `comment`, a line of a manifest from its `#`, begins with one of
/// the four [`REASONS`].
fn gives_reason(comment: &str) -> bool {
    let text = comment.trim_start_matches('#').trim_start();
    REASONS.iter().any(|reason| text.starts_with(reason))
}

/// Whether each `[[test]]` entry of the manifest `text`, in their order,
/// says its reason by a comment that begins with one of the four
/// [`REASONS`]: the comment directly above its header, by its first line,
/// or the one after the header on its line.
fn commented(text: &str) -> Vec<bool> {
    let mut said = Vec::new();
    let mut comment: Option<&str> = None;
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("[[test]]") {
            let after = rest.trim_start();
            said.push(
                comment.is_some_and(gives_reason)
                    || (after.starts_with('#') && gives_reason(after)),
            );
        }
        if line.starts_with('#') {
            comment = comment.or(Some(line));
        } else if !line.is_empty() {
            comment = None;
        }
    }
    said
}

/// Whether the `[[test]]` entry of `member` named `name` gives a reason a
/// further program may be made for: no harness, a feature it needs, or a
/// comment that begins with one of the four [`REASONS`].
fn reasoned(member: &Crate<'_>, text: &str, name: &str) -> bool {
    let entries = member
        .manifest
        .get("test")
        .and_then(toml::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let Some(at) = entries
        .iter()
        .position(|entry| entry.get("name").and_then(toml::Value::as_str) == Some(name))
    else {
        return false;
    };
    let entry = &entries[at];
    let unharnessed = entry.get("harness").and_then(toml::Value::as_bool) == Some(false);
    let featured = entry
        .get("required-features")
        .and_then(toml::Value::as_array)
        .is_some_and(|features| !features.is_empty());
    unharnessed || featured || commented(text).get(at).copied().unwrap_or(false)
}

/// C-TESTCODE-21: a crate's integration tests are its suite, and each further
/// program is declared with its reason.
fn one_target(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for member in crates(tree) {
        let manifest = member.path("Cargo.toml");
        let text = tree
            .file(&manifest)
            .map_or_else(Default::default, String::from_utf8_lossy);
        for program in programs(&member) {
            if program == SUITE || reasoned(&member, &text, &program) {
                continue;
            }
            found.push(finding(
                &manifest,
                0,
                ONE,
                format!(
                    "{} has the integration-test program {program} beside its suite: its tests \
                     are modules of tests/suite/main.rs, or its [[test]] entry gives one of the \
                     four reasons in a comment above it that begins with it -- {}",
                    member.declared.package,
                    REASONS.join(" ")
                ),
            ));
        }
    }
    found
}

/// The `#[path]` attributes of a file, each with its line and its value.
#[derive(Default)]
struct Paths {
    found: Vec<(usize, String)>,
}

impl<'ast> Visit<'ast> for Paths {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        for attribute in &module.attrs {
            if let syn::Meta::NameValue(named) = &attribute.meta
                && named.path.is_ident("path")
            {
                let value = match &named.value {
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(text),
                        ..
                    }) => text.value(),
                    _ => String::new(),
                };
                self.found
                    .push((syntax::place(module.ident.span()).0, value));
            }
        }
        syn::visit::visit_item_mod(self, module);
    }
}

/// C-TESTCODE-22: `tests/` holds programs, their helpers, fixtures, goldens and
/// regression files, and its one `#[path]` is a program's into `common/`.
fn target_form(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for member in crates(tree) {
        // One finding for a folder that is out of place, not one for each
        // of its files.
        let mut misplaced = BTreeSet::new();
        for (within, bytes) in &member.files {
            let Some(file) = within.strip_prefix("tests/") else {
                continue;
            };
            let entry = file.split('/').next().unwrap_or(file);
            // A folder is one of the three, or a program's with its
            // main.rs; a file a program or a property test's kept cases.
            let placed = if file.contains('/') {
                FOLDERS.contains(&entry) || member.holds(&format!("tests/{entry}/main.rs"))
            } else {
                syntax::is_rust(entry) || entry.ends_with(".proptest-regressions")
            };
            if !placed {
                if !misplaced.insert(entry) {
                    continue;
                }
                found.push(finding(
                    &member.path(&format!("tests/{entry}")),
                    0,
                    FORM,
                    format!(
                        "tests/{entry} is no program of tests/, nor its common/, fixtures/ or \
                         golden/: a program with modules is tests/<program>/main.rs, the \
                         modules beside it"
                    ),
                ));
                continue;
            }
            if !syntax::is_rust(within) || entry == "fixtures" || entry == "golden" {
                continue;
            }
            let path = member.path(within);
            let read = match syntax::read(&path, bytes, FORM) {
                Ok(read) => read,
                Err(unread) => {
                    found.push(unread);
                    continue;
                }
            };
            let mut paths = Paths::default();
            paths.visit_file(&read);
            let main = file.ends_with("/main.rs");
            let wrong: Vec<(usize, String)> = paths
                .found
                .into_iter()
                .filter(|(_, value)| !(main && value == COMMON))
                .collect();
            if let Some((line, value)) = wrong.first() {
                found.push(finding(
                    &path,
                    *line,
                    FORM,
                    format!(
                        "{} module(s) found by #[path], the first #[path = {value:?}]: a \
                         program's modules are beside its main.rs, and its one #[path] is \
                         {COMMON:?}, from tests/<program>/main.rs into its helpers",
                        wrong.len()
                    ),
                ));
            }
        }
    }
    found
}

/// The cases' workspace.
const WORKSPACE: (&str, &str) = (ROOT, "[workspace]\nmembers = [\"crates/atomos-alpha\"]\n");

/// The library's manifest, its window program without a harness, its
/// acceptance needing a feature and its namespaces said by a comment.
const ALPHA: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
     [[test]]\nname = \"window\"\nharness = false\n\n\
     [[test]]\nname = \"acceptance\"\nrequired-features = [\"qemu\"]\n\n\
     # The process's own state: it enters namespaces\n# of its own.\n[[test]]\nname = \"namespaces\"\n\n\
     [[test]] # Run by name: the documentation stage runs it.\nname = \"documented\"\n",
);

/// The library's root.
const ALPHA_ROOT: (&str, &str) = ("crates/atomos-alpha/src/lib.rs", "pub fn read() {}\n");

/// The suite, its helpers by the one `#[path]`.
const SUITE_MAIN: (&str, &str) = (
    "crates/atomos-alpha/tests/suite/main.rs",
    "#[path = \"../common/mod.rs\"]\nmod common;\nmod reading;\n",
);

/// C-TESTCODE-21, switched on by the gathering of the tests.
pub(crate) const ONE_TARGET: Pending = Pending {
    rule: Rule {
        id: ONE,
        paragraph: "§5d, a crate's folder",
        holds: "a crate's integration tests are one program, tests/suite/main.rs, and each \
                further program is declared with one of the four reasons",
        // Each crate's programs matched to its suite and its declared reasons.
        class: Class::Positive,
        set: Set::Deps,
        reach: Reach::Tree,
        places: &[ROOT, CRATES],
        reads: Reads::Text,
        check: one_target,
        breakers: &[
            Case {
                name: "a second program with no reason",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ALPHA_ROOT,
                    SUITE_MAIN,
                    (
                        "crates/atomos-alpha/tests/more.rs",
                        "#[test]\nfn it_holds_more() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a second program declared without a reason",
                files: &[
                    WORKSPACE,
                    (
                        "crates/atomos-alpha/Cargo.toml",
                        "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                         [[test]]\nname = \"more\"\nharness = true\nrequired-features = []\n",
                    ),
                    ALPHA_ROOT,
                    SUITE_MAIN,
                    (
                        "crates/atomos-alpha/tests/more/main.rs",
                        "#[test]\nfn it_holds_more() {}\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a second program whose comment names no reason",
                files: &[
                    WORKSPACE,
                    (
                        "crates/atomos-alpha/Cargo.toml",
                        "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                         # Tests.\n[[test]] # Tests of more.\nname = \"more\"\n",
                    ),
                    ALPHA_ROOT,
                    SUITE_MAIN,
                    (
                        "crates/atomos-alpha/tests/more.rs",
                        "#[test]\nfn it_holds_more() {}\n",
                    ),
                ],
                links: &[],
            },
        ],
        passers: &[Case {
            name: "the suite, and a program for each reason",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                SUITE_MAIN,
                (
                    "crates/atomos-alpha/tests/suite/reading.rs",
                    "#[test]\nfn it_reads() {}\n",
                ),
                (
                    "crates/atomos-alpha/tests/common/mod.rs",
                    "pub fn help() {}\n",
                ),
                ("crates/atomos-alpha/tests/window/main.rs", "fn main() {}\n"),
                ("crates/atomos-alpha/tests/acceptance.rs", ""),
                ("crates/atomos-alpha/tests/namespaces.rs", ""),
                ("crates/atomos-alpha/tests/documented.rs", ""),
                ("crates/atomos-alpha/tests/fixtures/plain/input.txt", ""),
            ],
            links: &[],
        }],
    },
    row: "M3.84",
    until: "2027-01-04",
    granted: None,
    why: "the crates' integration tests are a program per file until the gathering of the tests \
          makes each crate's its suite",
};

/// C-TESTCODE-22, switched on by the gathering of the tests.
pub(crate) const TARGET_FORM: Pending = Pending {
    rule: Rule {
        id: FORM,
        paragraph: "§5d, a crate's folder",
        holds: "tests/ holds programs, common/, fixtures/, golden/ and regression files, and its \
                one #[path] is a program's into common/",
        // Each entry of tests/ matched to the written forms.
        class: Class::Positive,
        set: Set::Deps,
        reach: Reach::Tree,
        places: &[ROOT, CRATES],
        reads: Reads::Rust,
        check: target_form,
        breakers: &[
            Case {
                name: "a program's modules in a folder found by #[path]",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ALPHA_ROOT,
                    SUITE_MAIN,
                    (
                        "crates/atomos-alpha/tests/window.rs",
                        "#[path = \"window/rows.rs\"]\nmod rows;\n",
                    ),
                    ("crates/atomos-alpha/tests/window/rows.rs", "fn row() {}\n"),
                ],
                links: &[],
            },
            Case {
                name: "the helpers found by #[path] from a program of one file",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ALPHA_ROOT,
                    (
                        "crates/atomos-alpha/tests/suite.rs",
                        "#[path = \"../common/mod.rs\"]\nmod common;\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a #[path] that names no file",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ALPHA_ROOT,
                    (
                        "crates/atomos-alpha/tests/suite/main.rs",
                        "#[cfg(test)]\n#[path = 1]\nmod common;\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a folder of a program's modules without its main.rs",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ALPHA_ROOT,
                    SUITE_MAIN,
                    (
                        "crates/atomos-alpha/tests/window.rs",
                        "mod columns;\nmod rows;\n",
                    ),
                    (
                        "crates/atomos-alpha/tests/window/columns.rs",
                        "fn column() {}\n",
                    ),
                    ("crates/atomos-alpha/tests/window/rows.rs", "fn row() {}\n"),
                ],
                links: &[],
            },
            Case {
                name: "a file of tests/ that is no program",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ALPHA_ROOT,
                    SUITE_MAIN,
                    ("crates/atomos-alpha/tests/notes.txt", ""),
                ],
                links: &[],
            },
            Case {
                name: "a program that is no Rust",
                files: &[
                    WORKSPACE,
                    ALPHA,
                    ALPHA_ROOT,
                    ("crates/atomos-alpha/tests/suite/main.rs", "mod (\n"),
                ],
                links: &[],
            },
        ],
        passers: &[Case {
            name: "the suite with its modules, its helpers, fixtures, goldens and regressions",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                SUITE_MAIN,
                (
                    "crates/atomos-alpha/tests/suite/reading.rs",
                    "#[test]\nfn it_reads() {}\n",
                ),
                (
                    "crates/atomos-alpha/tests/suite/reading.proptest-regressions",
                    "cc 0\n",
                ),
                (
                    "crates/atomos-alpha/tests/common/mod.rs",
                    "pub fn help() {}\n",
                ),
                (
                    "crates/atomos-alpha/tests/fixtures/plain/input.rs",
                    "not rust (\n",
                ),
                ("crates/atomos-alpha/tests/golden/plain/output.txt", ""),
                ("crates/atomos-alpha/tests/window.rs", "mod rows {}\n"),
            ],
            links: &[],
        }],
    },
    row: "M3.84",
    until: "2027-01-04",
    granted: None,
    why: "the apps' window tests and the command line's acceptance find their modules by \
          #[path] until the gathering of the tests makes each a folder of its own",
};
