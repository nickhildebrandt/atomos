// SPDX-License-Identifier: Apache-2.0

//! §5d rules 20 and 29: a Rust file under a crate's `src/` has at most one
//! test module, `#[cfg(test)] mod tests`, and it is the file's last item;
//! its topics are modules nested inside it, and it imports by name, never
//! `use super::*`. A test outside it is found -- clippy's
//! `tests_outside_test_module` cannot say so, since it fires on every test
//! of an integration test -- and so is a file of tests of its own,
//! `#![cfg(test)]`: its tests are a topic of the module. The name `tests` is
//! reserved for that module: a module, a file or a directory under `src/`
//! named `tests` that is not the `#[cfg(test)] mod tests` is found.
//!
//! The test module is read by its form, word for word: `#[cfg(test)]` on a
//! `mod`, among the attributes right before it. A module of the form
//! declared without its body, `#[cfg(test)] mod tests;`, takes the file
//! `tests.rs` (or `tests/mod.rs`) in the module's directory, as the
//! compiler resolves it; that file is the module, and only its imports are
//! held to the rule -- every file beneath it is under the name `tests`,
//! and found. This is no question of what is test code, which
//! [`TestCode`](crate::test_code) answers for the rules that ask it: that
//! takes in a file under any test's `cfg` and every file such a file
//! declares, where this rule takes the one file of its form and finds the
//! rest.
//!
//! It ports `check_test_modules`, and departs from it where the compiler
//! resolves otherwise than its expressions read: a `mod tests;` of a
//! binary's root, `src/bin/<name>.rs`, or within an inline module, takes
//! its file where the compiler looks for it -- the check looked under
//! `src/bin/<name>/` and passed over the inline modules; an inner
//! `#![cfg(test)]` after another inner attribute is a file of tests too,
//! where the check read only the first; it is found at its own place, not
//! the file's first line; and a test under an attribute with arguments,
//! `#[tokio::test(flavor = "...")]`, is a test, which its expression did
//! not read as one.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::sources;
use crate::syntax::{is_punct, is_test_function_attribute, place, unraw, within_crate};
use crate::test_code::CRATES;
use crate::unsafety::{attribute, is_separator};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-TESTCODE-2";

/// The one name of the test module.
const TESTS: &str = "tests";

/// A place in a file: its line and column, from one.
type Place = (usize, usize);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a file under src/ keeps its tests in one #[cfg(test)] mod tests, its last item, \
            importing by name; the name tests is that module's alone",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): each file's modules have the form the rule
    // writes, matched against it.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[CRATES],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a glob import in a tests.rs the test module declares",
            files: &[
                (
                    "crates/atomos-a/src/plan.rs",
                    "fn f() {}\n#[cfg(test)]\nmod tests;\n",
                ),
                (
                    "crates/atomos-a/src/plan/tests.rs",
                    "use super::*;\n#[test]\nfn the_plan_holds() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan/tests.rs",
                line: 1,
                says: "imports super::* in its test module",
            }]),
        },
        Breaker {
            name: "a module named tests without the cfg, and its file",
            files: &[
                ("crates/atomos-a/src/lib.rs", "pub mod tests;\n"),
                ("crates/atomos-a/src/tests.rs", "pub fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "declares a module named tests that is not under #[cfg(test)]",
                },
                Expected {
                    path: "crates/atomos-a/src/tests.rs",
                    line: 0,
                    says: "is named tests and is no #[cfg(test)] mod tests",
                },
            ]),
        },
        Breaker {
            name: "a file of tests of its own",
            files: &[(
                "crates/atomos-a/src/helper.rs",
                "#![forbid(unsafe_code)]\n#![cfg(test)]\n#[test]\nfn a_helper_helps() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/helper.rs",
                line: 2,
                says: "is a file of tests of its own",
            }]),
        },
        Breaker {
            name: "two test modules, one misnamed",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[cfg(test)]\nmod checks {}\n\n#[cfg(test)]\nmod tests {}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 2,
                    says: "names its test module checks",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 5,
                    says: "has 2 #[cfg(test)] modules (checks, tests)",
                },
            ]),
        },
        Breaker {
            name: "an item after the test module",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[cfg(test)]\nmod tests {}\n\nfn later() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "has items after its test module",
            }]),
        },
        Breaker {
            name: "a glob import in the test module",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f() {}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 5,
                says: "imports super::* in its test module",
            }]),
        },
        Breaker {
            name: "a test outside the test module",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[test]\nfn a_test_strays() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "has a test outside its #[cfg(test)] mod tests",
            }]),
        },
        Breaker {
            name: "a file the lexer refuses",
            files: &[("crates/atomos-a/src/lib.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "one test module, last, topics nested, imports named; tests.rs declared; and \
               tests outside src/",
        files: &[
            (
                "crates/atomos-a/src/lib.rs",
                "//! #[test] in a comment\nmod plan;\nconst S: &str = \"mod tests {}\";\n\n\
                 /// The tests.\n#[cfg(test)]\npub(crate) mod tests {\n    use super::S;\n\n    \
                 mod topic {\n        #[test]\n        fn a_topic_holds() {}\n    }\n}\n",
            ),
            (
                "crates/atomos-a/src/plan.rs",
                "fn f() {}\n#[cfg(test)]\nmod tests;\n",
            ),
            (
                "crates/atomos-a/src/plan/tests.rs",
                "use super::f;\n#[test]\nfn the_plan_holds() {}\n",
            ),
            (
                "crates/atomos-a/tests/run.rs",
                "use super::*;\n#[test]\nfn a_run_ends() {}\nmod tests {}\n",
            ),
        ],
        links: &[],
    }]),
};

/// A module a file declares, `mod name;` or `mod name { .. }`.
#[derive(Debug)]
struct Module {
    /// Its name.
    name: String,
    /// Whether it is written with its body, inline.
    braced: bool,
    /// Whether `#[cfg(test)]` is among the attributes right before it.
    gated: bool,
    /// Where its name is.
    at: Place,
    /// Whether it ends the file: an item of the file's own, and nothing
    /// after it.
    last: bool,
    /// The inline modules it is declared within, outermost first.
    within: Vec<String>,
}

/// What a file says of its test modules.
#[derive(Debug, Default)]
struct Read {
    /// Where an inner `#![cfg(test)]` of the file's makes it a file of
    /// tests of its own.
    whole: Option<Place>,
    /// Every module it declares, in the order of their places.
    modules: Vec<Module>,
    /// Every test's attribute, and whether it is within an inline module
    /// under `#[cfg(test)]`.
    tests: Vec<(Place, bool)>,
    /// Every `use super::*`, and whether it is within an inline module
    /// under `#[cfg(test)]`.
    globs: Vec<(Place, bool)>,
}

/// Whether `body`, an attribute's tokens, is `cfg(test)`, word for word.
fn is_the_test_gate(body: &[TokenTree]) -> bool {
    match body {
        [TokenTree::Ident(name), TokenTree::Group(predicate)]
            if name == "cfg" && predicate.delimiter() == Delimiter::Parenthesis =>
        {
            let predicate: Vec<TokenTree> = predicate.stream().into_iter().collect();
            matches!(predicate.as_slice(), [TokenTree::Ident(test)] if test == "test")
        }
        _ => false,
    }
}

/// Whether `use super::*` starts at `at` of `stream`.
fn is_glob(stream: &[TokenTree], at: usize) -> bool {
    matches!(stream.get(at), Some(TokenTree::Ident(word)) if word == "use")
        && matches!(stream.get(at + 1), Some(TokenTree::Ident(word)) if word == "super")
        && is_separator(stream, at + 2)
        && is_punct(stream.get(at + 4), '*')
}

impl Read {
    /// What the tokens of a file say of its test modules, read from a
    /// stack, however deep its groups nest.
    fn of(tokens: TokenStream) -> Self {
        let mut read = Self::default();
        let file: Vec<TokenTree> = tokens.into_iter().collect();
        let mut at = 0;
        while let Some((true, body)) = attribute(&file, at) {
            if is_the_test_gate(&body) && read.whole.is_none() {
                read.whole = Some(place(file[at].span()));
            }
            at += 3;
        }
        // Each stream to read: its tokens, whether it is within a test
        // module's body, whether it is the file's own, and the inline
        // modules it is within.
        let mut open: Vec<(Vec<TokenTree>, bool, bool, Vec<String>)> =
            vec![(file, false, true, Vec::new())];
        while let Some((stream, inside, top, within)) = open.pop() {
            let mut pending: Vec<Vec<TokenTree>> = Vec::new();
            let mut at = 0;
            while at < stream.len() {
                if let Some((inner, body)) = attribute(&stream, at) {
                    if inner {
                        at += 3;
                        continue;
                    }
                    if is_test_function_attribute(&body) {
                        read.tests.push((place(stream[at].span()), inside));
                    }
                    pending.push(body);
                    at += 2;
                    continue;
                }
                match &stream[at] {
                    TokenTree::Ident(word) if word == "pub" => {
                        at += 1;
                        if matches!(stream.get(at), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                        {
                            at += 1;
                        }
                        continue;
                    }
                    TokenTree::Ident(word) if word == "mod" => {
                        if let Some(TokenTree::Ident(name)) = stream.get(at + 1) {
                            let braced = match stream.get(at + 2) {
                                Some(TokenTree::Group(body))
                                    if body.delimiter() == Delimiter::Brace =>
                                {
                                    Some(body)
                                }
                                next if is_punct(next, ';') => None,
                                _ => {
                                    pending.clear();
                                    at += 1;
                                    continue;
                                }
                            };
                            let gated = pending.iter().any(|body| is_the_test_gate(body));
                            let name = unraw(name);
                            if let Some(body) = braced {
                                let mut inner = within.clone();
                                inner.push(name.clone());
                                open.push((
                                    body.stream().into_iter().collect(),
                                    inside || gated,
                                    false,
                                    inner,
                                ));
                            }
                            read.modules.push(Module {
                                name,
                                braced: braced.is_some(),
                                gated,
                                at: place(stream[at + 1].span()),
                                last: top && at + 3 == stream.len(),
                                within: within.clone(),
                            });
                            pending.clear();
                            at += 3;
                            continue;
                        }
                    }
                    TokenTree::Ident(_) if is_glob(&stream, at) => {
                        read.globs.push((place(stream[at].span()), inside));
                    }
                    TokenTree::Group(group) => {
                        open.push((
                            group.stream().into_iter().collect(),
                            inside,
                            false,
                            within.clone(),
                        ));
                    }
                    _ => {}
                }
                pending.clear();
                at += 1;
            }
        }
        read.modules.sort_by_key(|module| module.at);
        read
    }
}

/// The files a `#[cfg(test)] mod tests;` in the file at `path`, within the
/// inline modules `within`, takes: `tests.rs` and `tests/mod.rs` in the
/// module's directory -- the file's own for a crate's root, a binary's
/// root or a `mod.rs`, and the one of its name beside it for any other.
fn declared_by(path: &str, within: &[String]) -> [String; 2] {
    let (directory, file) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    let mut base = directory.to_owned();
    if !(matches!(stem, "lib" | "main" | "mod") || directory.ends_with("/src/bin")) {
        base = format!("{base}/{stem}");
    }
    for name in within {
        base = format!("{base}/{name}");
    }
    [
        format!("{base}/{TESTS}.rs"),
        format!("{base}/{TESTS}/mod.rs"),
    ]
}

/// The stem of a path's part, as Python's `splitext` takes it: what is
/// before its last `.`, unless that starts it.
fn stem(part: &str) -> &str {
    let leading = part.len() - part.trim_start_matches('.').len();
    match part[leading..].rfind('.') {
        Some(dot) => &part[..leading + dot],
        None => part,
    }
}

/// Whether the file at `path`, under its crate's `src/`, is named `tests`:
/// a directory of its path or the file itself.
fn is_named_tests(path: &str) -> bool {
    within_crate(path)
        .strip_prefix("src/")
        .unwrap_or_default()
        .split('/')
        .any(|part| stem(part) == TESTS)
}

/// Whether `path` is a Rust file of a crate's `src/`.
fn is_source(path: &str) -> bool {
    path.starts_with(CRATES) && within_crate(path).starts_with("src/")
}

/// What the finding of a glob import says, and what to do.
const GLOB: (&str, &str) = (
    "imports super::* in its test module",
    "name what the tests use, use super::{...}",
);

/// A finding of the rule at `at` of the file at `path`: what is wrong
/// there, `said`, and what to do, `mend`.
fn finding(path: &str, (line, column): Place, said: &str, mend: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message: format!("{said}: {mend}"),
    }
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (files, mut findings) = sources(tree, ID, is_source);
    let read: Vec<(&str, Read)> = files
        .into_iter()
        .map(|(path, tokens)| (path, Read::of(tokens)))
        .collect();
    let declared: BTreeSet<String> = read
        .iter()
        .flat_map(|(path, read)| {
            read.modules
                .iter()
                .filter(|module| module.gated && !module.braced && module.name == TESTS)
                .flat_map(|module| declared_by(path, &module.within))
        })
        .collect();
    for (path, read) in &read {
        if declared.contains(*path) {
            let (said, mend) = GLOB;
            findings.extend(
                read.globs
                    .iter()
                    .map(|(at, _)| finding(path, *at, said, mend)),
            );
        } else {
            findings.extend(judged(path, read));
        }
    }
    findings
}

/// Every place of the file at `path`, which no `#[cfg(test)] mod tests;`
/// declares, that breaks the rule, from what it says of its test modules.
fn judged(path: &str, read: &Read) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut found =
        |at: Place, said: &str, mend: &str| findings.push(finding(path, at, said, mend));
    if is_named_tests(path) {
        found(
            (0, 0),
            "is named tests and is no #[cfg(test)] mod tests",
            "the name tests is the test module's alone; name the file for what it holds",
        );
    }
    if let Some(at) = read.whole {
        found(
            at,
            "is a file of tests of its own (#![cfg(test)])",
            "move its tests into the mod tests of the file that declares it, as a module nested \
             there",
        );
        return findings;
    }
    for module in &read.modules {
        if module.name == TESTS && !module.gated {
            found(
                module.at,
                "declares a module named tests that is not under #[cfg(test)]",
                "the name tests is the test module's alone; name the module for what it holds",
            );
        }
    }
    let gated: Vec<&Module> = read.modules.iter().filter(|module| module.gated).collect();
    if let [_, second, ..] = gated.as_slice() {
        let names: Vec<&str> = gated.iter().map(|module| module.name.as_str()).collect();
        found(
            second.at,
            &format!(
                "has {} #[cfg(test)] modules ({})",
                gated.len(),
                names.join(", ")
            ),
            "gather them into the one mod tests, each topic a module nested inside it",
        );
    }
    for module in &gated {
        if module.name != TESTS {
            found(
                module.at,
                &format!("names its test module {}", module.name),
                "call it tests; a topic is a module nested inside it",
            );
        }
    }
    if let Some(module) = gated.last()
        && !module.last
    {
        found(
            module.at,
            "has items after its test module",
            "move the test module to the end of the file",
        );
    }
    for (at, inside) in &read.globs {
        if *inside {
            found(*at, GLOB.0, GLOB.1);
        }
    }
    for (at, inside) in &read.tests {
        if !*inside {
            found(
                *at,
                "has a test outside its #[cfg(test)] mod tests",
                "move it into the file's test module",
            );
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, Read, check, declared_by, stem};
    use crate::Tree;
    use crate::syntax::lexed;

    /// Each finding of `files`, as it is said.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let mut said: Vec<String> = check(&tree).iter().map(ToString::to_string).collect();
        said.sort();
        said
    }

    /// A finding at `at`, saying `said`, as the rule says it.
    fn said(at: &str, said: &str) -> String {
        format!("{at}: {said} (C-TESTCODE-2)")
    }

    /// The finding of a glob import at `at`.
    fn glob(at: &str) -> String {
        said(
            at,
            "imports super::* in its test module: name what the tests use, use super::{...}",
        )
    }

    /// Verifies: REQ-CI-42. Technique: partition (each failure kind of
    /// `check_test_modules`, a breaker each). Oracle: specification --
    /// `check_test_modules`'s findings on the same files, at the module's
    /// name, the attribute or the import.
    #[test]
    fn each_breaker_is_found_as_the_legacy_check_found_it() {
        let lib = "crates/atomos-a/src/lib.rs";
        let expected: Vec<Vec<String>> = vec![
            vec![glob("crates/atomos-a/src/plan/tests.rs:1:1")],
            vec![
                said(
                    &format!("{lib}:1:9"),
                    "declares a module named tests that is not under #[cfg(test)]: the name \
                     tests is the test module's alone; name the module for what it holds",
                ),
                said(
                    "crates/atomos-a/src/tests.rs:0:0",
                    "is named tests and is no #[cfg(test)] mod tests: the name tests is the test \
                     module's alone; name the file for what it holds",
                ),
            ],
            vec![said(
                "crates/atomos-a/src/helper.rs:2:1",
                "is a file of tests of its own (#![cfg(test)]): move its tests into the mod \
                 tests of the file that declares it, as a module nested there",
            )],
            vec![
                said(
                    &format!("{lib}:2:5"),
                    "names its test module checks: call it tests; a topic is a module nested \
                     inside it",
                ),
                said(
                    &format!("{lib}:5:5"),
                    "has 2 #[cfg(test)] modules (checks, tests): gather them into the one mod \
                     tests, each topic a module nested inside it",
                ),
            ],
            vec![said(
                &format!("{lib}:2:5"),
                "has items after its test module: move the test module to the end of the file",
            )],
            vec![glob(&format!("{lib}:5:5"))],
            vec![said(
                &format!("{lib}:1:1"),
                "has a test outside its #[cfg(test)] mod tests: move it into the file's test \
                 module",
            )],
            vec![said(
                &format!("{lib}:0:0"),
                "is no Rust the rule can read (line 1, column 10: cannot parse string into token \
                 stream; the compiler refuses it too)",
            )],
        ];
        let found: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| {
                let mut said: Vec<String> = check(&case.tree())
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                said.sort();
                said
            })
            .collect();
        assert_eq!(found, expected);
    }

    /// Verifies: REQ-CI-42. Technique: partition (a test module nested in
    /// another module, and one in a macro's body; a test in an ungated
    /// module, in a `cfg(all(test, ..))` one and in a nested gated one; a
    /// glob in a gated `;` module's file and outside the tests). Oracle:
    /// specification -- `check_test_modules`'s reading of the masked text.
    #[test]
    fn the_test_module_is_read_by_its_form_at_every_depth() {
        let lib = "crates/atomos-a/src/lib.rs";
        let source = "use super::*;\nmod outer {\n    #[cfg(test)]\n    mod tests {\n        \
                      #[cfg(test)]\n        mod deeper {\n            #[test]\n            \
                      fn a_test_is_inside() {}\n        }\n    }\n}\n\
                      #[cfg(all(test, unix))]\nmod tests {\n    #[tokio::test(flavor = \"x\")]\n    \
                      async\tfn a_test_strays() {}\n}\n";
        let module_note = "declares a module named tests that is not under #[cfg(test)]: the \
                           name tests is the test module's alone; name the module for what it \
                           holds";
        assert_eq!(
            found(&[(lib, source)]),
            [
                said(&format!("{lib}:13:5"), module_note),
                said(
                    &format!("{lib}:14:5"),
                    "has a test outside its #[cfg(test)] mod tests: move it into the file's \
                     test module",
                ),
                said(
                    &format!("{lib}:6:13"),
                    "has 2 #[cfg(test)] modules (tests, deeper): gather them into the one mod \
                     tests, each topic a module nested inside it",
                ),
                said(
                    &format!("{lib}:6:13"),
                    "has items after its test module: move the test module to the end of the \
                     file",
                ),
                said(
                    &format!("{lib}:6:13"),
                    "names its test module deeper: call it tests; a topic is a module nested \
                     inside it",
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (a binary's root, an
    /// inline module, a `mod.rs`, and a file beneath the declared one).
    /// Oracle: specification -- the Rust reference's module resolution.
    #[test]
    fn a_declared_tests_file_is_where_the_compiler_looks_for_it() {
        assert_eq!(
            declared_by("crates/a/src/bin/run.rs", &[]),
            ["crates/a/src/bin/tests.rs", "crates/a/src/bin/tests/mod.rs"]
        );
        assert_eq!(
            declared_by("crates/a/src/plan.rs", &["inner".to_owned()]),
            [
                "crates/a/src/plan/inner/tests.rs",
                "crates/a/src/plan/inner/tests/mod.rs"
            ]
        );
        assert_eq!(declared_by("lib.rs", &[])[0], "/tests.rs");
        let files = [
            (
                "crates/atomos-a/src/bin/run.rs",
                "fn main() {}\n#[cfg(test)]\nmod tests;\n",
            ),
            (
                "crates/atomos-a/src/bin/tests.rs",
                "use super::main;\n#[test]\nfn the_program_runs() {}\n",
            ),
            (
                "crates/atomos-a/src/plan/mod.rs",
                "#[cfg(test)]\npub(crate) mod tests;\n",
            ),
            ("crates/atomos-a/src/plan/tests/mod.rs", "mod topic;\n"),
            ("crates/atomos-a/src/plan/tests/topic.rs", "use super::*;\n"),
        ];
        // The two declared files pass, their imports named; the file the
        // declared one declares in turn is under the name tests, and its
        // glob, being in no test module, is not the glob's finding.
        assert_eq!(
            found(&files),
            [said(
                "crates/atomos-a/src/plan/tests/topic.rs:0:0",
                "is named tests and is no #[cfg(test)] mod tests: the name tests is the test \
                 module's alone; name the file for what it holds",
            )]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (`mod` without a name,
    /// and a name with neither a body nor a `;` after it). Oracle:
    /// specification -- the legacy check's expression `mod (\w+) *[;{]`,
    /// whose attributes stand right before the module.
    #[test]
    fn a_mod_that_declares_no_module_is_none_and_ends_the_attributes() {
        let (_, tokens) = lexed(
            "a.rs",
            b"mod;\n#[cfg(test)]\nmod broken = 1;\nmod after {}\n",
            "\u{a7}0",
        )
        .expect("Rust");
        let read = Read::of(tokens);
        let modules: Vec<(&str, bool, bool)> = read
            .modules
            .iter()
            .map(|module| (module.name.as_str(), module.gated, module.last))
            .collect();
        assert_eq!(modules, [("after", false, true)]);
    }

    /// Verifies: REQ-CI-42. Technique: boundary (Python's `splitext`: a
    /// leading dot, two dots, none). Oracle: specification -- the stem the
    /// legacy check compared with `tests`.
    #[test]
    fn a_part_s_stem_is_what_precedes_its_last_dot() {
        assert_eq!(stem("tests.rs"), "tests");
        assert_eq!(stem("tests"), "tests");
        assert_eq!(stem(".tests"), ".tests");
        assert_eq!(stem("a.tests.rs"), "a.tests");
        assert_eq!(stem("..b.rs"), "..b");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// any text under src/ is read without a panic, and every finding
        /// is of that file.
        #[test]
        fn any_source_is_read_without_a_panic(text in ".{0,300}") {
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/src/lib.rs", text.as_bytes());
            for finding in check(&tree) {
                prop_assert_eq!(finding.path, "crates/atomos-a/src/lib.rs");
            }
        }

        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant --
        /// a file of its crate's tests/, which the rule does not hold,
        /// added to a tree leaves its findings as they were.
        #[test]
        fn a_file_beside_the_source_changes_no_finding(index in 0usize..8) {
            let base = RULE.breakers.all()[index].tree();
            let mut grown = base.clone();
            grown.insert("crates/atomos-a/tests/run.rs", "#[test]\nfn x() {}\nmod tests {}\n");
            prop_assert_eq!(check(&grown), check(&base));
        }
    }
}
