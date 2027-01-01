// SPDX-License-Identifier: Apache-2.0

//! §5d rule 22, a library's error a type of its own crate: a `String` or a
//! `&str` cannot be matched, has no `source()` and carries no place (§6).
//!
//! Outside the tests, no function of a library's `src/` -- a crate with a
//! `src/lib.rs` -- returns a type that holds a `Result<_, String>` or a
//! `Result<_, &str>`: by itself, in `io::Result<Result<..>>`, in the
//! `impl Fn(..) -> Result<..>` it returns, at any depth of its generics.
//! The string is `String`, `std::string::String`, or a shared `str`
//! behind any lifetime. A function is named by itself, or within an impl or
//! a trait by `<Type>::` before it -- the innermost's, its type's last name
//! or the trait's -- and one `ci/string-errors.tsv` lists, by its path and
//! that name, with the slice of `docs/planning/code-structure.md` that
//! gives it a type, passes. `atomos-cli` is the rule's exception, as test
//! code is, and so is a program's own module beside a library: one its
//! `src/main.rs` declares, `mod name;`, and its `src/lib.rs` does not, as
//! atomos-testd's are beside the reader its fuzz target links (§5d rule
//! 4). The list equals the functions that return such an error
//! ([`Listed`]): a row whose function returns none, or is gone, is a
//! finding, so that the list only shrinks, and so is a row without its
//! function or its slice.
//!
//! It ports `check_string_errors`, whose Python read each signature from
//! the text with its comments blanked and its literals masked: the return
//! type after `->`, each `Result<` in it and its two arguments, and the
//! impl or trait block around the function from a line that began with
//! `impl` or `trait`. It reads the signature from the syntax tree, alike in
//! what it finds, and differs where the text was not the code: a `fn` in a
//! macro's tokens it took for a function; an impl or a trait whose head
//! did not begin its line it did not see as an owner, and named a function
//! within it without its type; and a module `src/lib.rs` declares as
//! `pub(crate) mod name;`, or `src/main.rs` as `pub mod name;`, it did not
//! see declared, where the compiler does. A test is what the compiler
//! compiles only into one: an item under `#[test]` or any test's `cfg`,
//! where the Python blanked `#[cfg(test)]` alone, and a file a chain of
//! `cfg`-gated modules takes ([`TestCode`]).
//!
//! [`Listed`]: crate::listed
//! [`TestCode`]: crate::test_code

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::Visit;

use super::{Declared, Place, judged, sources};
use crate::listed::Listed;
use crate::syntax::{self, place, unraw};
use crate::test_code::TestCode;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ERROR-5";

/// The functions that return a string as their error, each with the slice
/// that gives it a type.
const LIST: &str = "ci/string-errors.tsv";

/// A row of the list, as a finding asks for it.
const FORM: &str = "<path>, a tab, the function -- <Type>:: before it in an impl or a trait --, a \
                    tab, the slice of docs/planning/code-structure.md that gives it a type";

/// The crates, and the list.
const PLACES: &[&str] = &["crates/", LIST];

/// The crate whose errors are the operator's text, the rule's exception.
const CLI: &str = "atomos-cli";

/// §5d rule 22, a library's error a type of its own crate.
pub(crate) const STRINGS: Rule = Rule {
    id: ID,
    statement: "outside the tests and atomos-cli, no function of a library's src/ returns a String \
            or a &str as its error but those ci/string-errors.tsv lists, and the list names no \
            other",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): every library function's signature, read
    // from the syntax tree, matched to the list both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a library function that returns a String as its error",
            files: &[(
                "crates/atomos-engine/src/lib.rs",
                "pub fn read(input: &[u8]) -> Result<u8, String> { Err(String::new()) }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/lib.rs",
                line: 1,
                says: "read returns a String or a &str as its error",
            }]),
        },
        Breaker {
            name: "string errors nested, in an impl and in a trait",
            files: &[
                ("crates/atomos-keyring/src/lib.rs", "pub mod keep;\n"),
                (
                    "crates/atomos-keyring/src/keep.rs",
                    "impl<T> Keeper<T> {\n    pub fn hand_over(&self) -> std::io::Result<Result<(), &'static str>> { todo!() }\n}\n\
                     pub trait Fetch {\n    fn fetch(&self) -> Box<dyn Fn(u8) -> Result<u8, std::string::String>>;\n}\n\
                     pub fn wrapped() -> impl Fn() -> Option<Result<(), &str>> { || None }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-keyring/src/keep.rs",
                    line: 2,
                    says: "Keeper::hand_over returns a String or a &str as its error",
                },
                Expected {
                    path: "crates/atomos-keyring/src/keep.rs",
                    line: 5,
                    says: "Fetch::fetch returns a String or a &str as its error",
                },
                Expected {
                    path: "crates/atomos-keyring/src/keep.rs",
                    line: 7,
                    says: "wrapped returns a String or a &str as its error",
                },
            ]),
        },
        Breaker {
            name: "a row whose function returns no string error",
            files: &[
                (
                    "crates/atomos-engine/src/lib.rs",
                    "pub fn read() -> Result<u8, Error> { todo!() }\n",
                ),
                (
                    LIST,
                    "# The list.\ncrates/atomos-engine/src/lib.rs\tread\tslice 5\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/string-errors.tsv",
                line: 2,
                says: "which returns no string error",
            }]),
        },
        Breaker {
            name: "a row without its function or its slice",
            files: &[
                (
                    "crates/atomos-engine/src/lib.rs",
                    "pub fn read() -> Result<u8, String> { todo!() }\n",
                ),
                (LIST, "crates/atomos-engine/src/lib.rs\tread\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/string-errors.tsv",
                line: 1,
                says: "without all of its columns",
            }]),
        },
        Breaker {
            name: "a library's file that does not parse",
            files: &[
                ("crates/atomos-engine/src/lib.rs", "mod a;\n"),
                ("crates/atomos-engine/src/a.rs", "fn {"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/a.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[],
            links: &["crates/atomos-engine/src/lib.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/lib.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "listed functions, typed errors and strings that are no error",
            files: &[
                (
                    "crates/atomos-engine/src/lib.rs",
                    "pub fn read() -> Result<u8, String> { todo!() }\n\
                     impl Store { pub fn put(&self) -> Result<(), &'static str> { todo!() } }\n\
                     pub fn typed() -> Result<String, Error> { todo!() }\n\
                     pub fn text() -> String { String::new() }\n\
                     pub fn three() -> Result<(), String, u8> { todo!() }\n\
                     pub fn mutable() -> Result<(), &'static mut str> { todo!() }\n\
                     pub fn other() -> Result<(), alloc::string::String> { todo!() }\n\
                     pub fn one() -> io::Result<String> { todo!() }\n\
                     pub fn alias() -> MyResult<(), String> { todo!() }\n\
                     pub fn taken(given: Result<(), String>) {}\n\
                     pub fn bounded<T>() where T: Fn() -> Result<(), String> {}\n",
                ),
                (
                    LIST,
                    "crates/atomos-engine/src/lib.rs\tread\tslice 5\n\
                     crates/atomos-engine/src/lib.rs\tStore::put\tslice 5\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "atomos-cli, a program's own module, a program, the tests",
            files: &[
                (
                    "crates/atomos-cli/src/lib.rs",
                    "pub fn f() -> Result<(), String> { todo!() }\n",
                ),
                ("crates/atomos-testd/src/lib.rs", "pub mod framed;\n"),
                (
                    "crates/atomos-testd/src/main.rs",
                    "mod framed;\nmod probe;\n",
                ),
                (
                    "crates/atomos-testd/src/probe.rs",
                    "fn f() -> Result<(), String> { todo!() }\n",
                ),
                (
                    "crates/atomos-testd/src/probe/inner.rs",
                    "fn f() -> Result<(), String> { todo!() }\n",
                ),
                (
                    "crates/atomos-vmd/src/main.rs",
                    "fn f() -> Result<(), String> { todo!() }\n",
                ),
                (
                    "crates/atomos-engine/src/lib.rs",
                    "#[cfg(test)]\nmod tests { fn f() -> Result<(), String> { todo!() } }\n\
                     impl S {\n    #[cfg(test)]\n    fn g() -> Result<(), String> { todo!() }\n}\n",
                ),
                (
                    "crates/atomos-engine/tests/case.rs",
                    "fn f() -> Result<(), String> { todo!() }\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// Every library function of the crates' product that returns a string as
/// its error and is not listed, every row whose function returns none, and
/// every row without its function or its slice.
fn check(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    let (listed, mut findings) = Listed::read(tree, LIST, 2, ID, FORM);
    let mut programs: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let libraries: Vec<(&str, &[u8])> = sources(tree, &code)
        .filter(|(path, _)| is_library(tree, path, &mut programs))
        .collect();
    let mut excepted: Vec<Vec<String>> = Vec::new();
    let (judged, unread) = judged(tree, PLACES, libraries, ID, |path, file| {
        let mut places: Vec<Place> = Vec::new();
        for (owner, signature) in Declared::of(file).functions {
            if !returns_a_string_error(&signature.output) {
                continue;
            }
            let name = if owner.is_empty() {
                unraw(&signature.ident)
            } else {
                format!("{owner}::{}", unraw(&signature.ident))
            };
            if listed.admits(&[path, &name]) {
                excepted.push(vec![path.to_owned(), name]);
                continue;
            }
            let (line, column) = place(signature.fn_token.span);
            places.push((
                line,
                column,
                format!(
                    "{name} returns a String or a &str as its error: return an error of the \
                     crate's own, an enum Error made with thiserror, each variant named for its \
                     condition and saying its cause once"
                ),
            ));
        }
        places
    });
    findings.extend(judged);
    excepted.extend(unread.iter().flat_map(|path| listed.keys_of(path)));
    findings.extend(listed.unused(tree, &excepted, ID, |key| {
        format!(
            "lists {} in {}, which returns no string error",
            key.get(1).map_or("", String::as_str),
            key.first().map_or("", String::as_str)
        )
    }));
    findings
}

/// Whether the file at `path`, a crate's source, is a library's: its crate
/// is not `atomos-cli` and has a `src/lib.rs`, and its module -- the first
/// name under `src/` -- is not a program's own, which `src/main.rs`
/// declares and `src/lib.rs` does not. `programs` keeps each crate's
/// modules of its program, read once.
fn is_library<'a>(
    tree: &Tree,
    path: &'a str,
    programs: &mut BTreeMap<&'a str, BTreeSet<String>>,
) -> bool {
    crate::domains::in_crate(path).is_some_and(|krate| {
        let (name, within) = (krate.directory, krate.within);
        let root = format!("{name}/src/");
        if krate.folder == CLI || tree.file(&format!("{root}lib.rs")).is_none() {
            return false;
        }
        let first = within
            .strip_prefix("src/")
            .unwrap_or(within)
            .split('/')
            .next()
            .unwrap_or_default();
        let module = first.strip_suffix(".rs").unwrap_or(first);
        !programs
            .entry(name)
            .or_insert_with(|| {
                let main = declared(tree, &format!("{root}main.rs"));
                let library = declared(tree, &format!("{root}lib.rs"));
                main.difference(&library).cloned().collect()
            })
            .contains(module)
    })
}

/// The modules the crate root at `path` declares, `mod name;`, at its top;
/// none where the tree holds no such file or it does not parse, which the
/// rule says where it reads it.
fn declared(tree: &Tree, path: &str) -> BTreeSet<String> {
    tree.file(path)
        .and_then(|bytes| syntax::read(path, bytes, ID).ok())
        .map_or_default(|file| {
            file.items
                .iter()
                .filter_map(|item| match item {
                    syn::Item::Mod(module) if module.content.is_none() => {
                        Some(unraw(&module.ident))
                    }
                    _ => None,
                })
                .collect()
        })
}

/// Whether `output`, a function's return type, holds a `Result` of two
/// arguments whose second is a string, at any depth.
fn returns_a_string_error(output: &syn::ReturnType) -> bool {
    let syn::ReturnType::Type(_, kind) = output else {
        return false;
    };
    let mut found = Stringly(false);
    found.visit_type(kind);
    found.0
}

/// Whether a `Result` of a string error is found in a type, visited.
struct Stringly(bool);

impl<'ast> Visit<'ast> for Stringly {
    fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
        if segment.ident == "Result"
            && let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments
            && let [_, syn::GenericArgument::Type(error)] =
                arguments.args.iter().collect::<Vec<_>>().as_slice()
        {
            self.0 |= is_string(error);
        }
        syn::visit::visit_path_segment(self, segment);
    }
}

/// Whether `kind` is a string: `String`, `std::string::String`, or a
/// shared `str` behind any lifetime.
fn is_string(kind: &syn::Type) -> bool {
    let path_is = |kind: &syn::Type, names: &[&[&str]]| match kind {
        syn::Type::Path(path) if path.qself.is_none() && path.path.leading_colon.is_none() => {
            names.iter().any(|names| {
                path.path.segments.len() == names.len()
                    && path
                        .path
                        .segments
                        .iter()
                        .zip(names.iter())
                        .all(|(segment, name)| segment.ident == name && segment.arguments.is_none())
            })
        }
        _ => false,
    };
    match kind {
        syn::Type::Reference(reference) if reference.mutability.is_none() => {
            path_is(&reference.elem, &[&["str"]])
        }
        _ => path_is(kind, &[&["String"], &["std", "string", "String"]]),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{STRINGS, returns_a_string_error};
    use crate::Tree;

    /// What the rule finds in `files`, each finding as it is said.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (STRINGS.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-42. Technique: fault-injection. Oracle:
    /// specification -- one finding for one cause: a listed file the rule
    /// cannot read is said, and its row is not said left over too.
    #[test]
    fn a_listed_file_that_cannot_be_read_is_one_finding() {
        let found = found(&[
            (
                "ci/string-errors.tsv",
                "crates/atomos-a/src/lib.rs\tf\twhy\n",
            ),
            ("crates/atomos-a/src/lib.rs", "fn f() { \"\n"),
        ]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("crates/atomos-a/src/lib.rs:0:0: is no Rust the rule can read"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (each breaker: a function
    /// unlisted, nested and owned, a row unused, a row without its
    /// columns). Oracle: specification -- `check_string_errors`' failures
    /// and actions, each one message, and the list's header for the names.
    #[test]
    fn each_failure_of_the_check_is_said_as_it_said_it() {
        let said = |case: usize| -> Vec<String> {
            (STRINGS.check)(&STRINGS.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-engine/src/lib.rs:1:5: read returns a String or a &str as its \
                 error: return an error of the crate's own, an enum Error made with thiserror, \
                 each variant named for its condition and saying its cause once \
                 (C-ERROR-5)"
            ]
        );
        let named: Vec<String> = said(1)
            .iter()
            .map(|finding| {
                finding
                    .split(" returns ")
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            named,
            [
                "crates/atomos-keyring/src/keep.rs:2:9: Keeper::hand_over",
                "crates/atomos-keyring/src/keep.rs:5:5: Fetch::fetch",
                "crates/atomos-keyring/src/keep.rs:7:5: wrapped",
            ]
        );
        assert_eq!(
            said(2),
            [
                "ci/string-errors.tsv:2:0: lists read in crates/atomos-engine/src/lib.rs, which \
                 returns no string error: take the row out, the list only shrinks \
                 (C-ERROR-5)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "ci/string-errors.tsv:1:0: lists crates/atomos-engine/src/lib.rs without all of \
                 its columns: write <path>, a tab, the function -- <Type>:: before it in an impl \
                 or a trait --, a tab, the slice of docs/planning/code-structure.md that gives \
                 it a type (C-ERROR-5)"
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (the forms a string error
    /// is written in, and the near forms that are none). Oracle:
    /// specification -- the Python's `stringly` expression, matched whole
    /// to a `Result`'s second of two arguments.
    #[test]
    fn a_string_error_is_a_result_s_second_of_two_arguments_a_string() {
        let returns = |text: &str| {
            let item: syn::ItemFn = syn::parse_str(&format!("fn f() {text} {{}}")).expect("a fn");
            returns_a_string_error(&item.sig.output)
        };
        for text in [
            "-> Result<(), String>",
            "-> Result<(), std::string::String>",
            "-> Result<(), &str>",
            "-> Result<(), &'a str>",
            "-> my::Result<(), String,>",
            "-> io::Result<Result<(), String>>",
            "-> Pin<Box<dyn Future<Output = Result<(), String>>>>",
            "-> fn() -> Result<(), &'static str>",
            "-> Result<'a, String>",
        ] {
            assert!(returns(text), "{text}");
        }
        for text in [
            "",
            "-> String",
            "-> Result<String, Error>",
            "-> Result<(), ::std::string::String>",
            "-> Result<(), string::String>",
            "-> Result<(), String<u8>>",
            "-> Result<(), &mut str>",
            "-> Result<(), Box<str>>",
            "-> Result<(), <T as X>::String>",
            "-> Result<(), [String; 1]>",
            "-> Results<(), String>",
        ] {
            assert!(!returns(text), "{text}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (a crate with a library
    /// and a program, a program alone, a file under a module's directory).
    /// Oracle: specification -- a program's own module is one `src/main.rs`
    /// declares and `src/lib.rs` does not.
    #[test]
    fn a_module_both_roots_declare_is_the_library_s() {
        let failing = "pub fn f() -> Result<(), String> { todo!() }\n";
        let found = found(&[
            ("crates/a/src/lib.rs", "pub mod both;\nmod inline {}\n"),
            ("crates/a/src/main.rs", "mod both;\nmod own;\nmod inline;\n"),
            ("crates/a/src/both.rs", failing),
            ("crates/a/src/both/deeper.rs", failing),
            ("crates/a/src/own.rs", failing),
            ("crates/a/src/inline.rs", failing),
            ("crates/b/src/lib.rs", "fn broken( {"),
            ("crates/b/src/main.rs", "mod x;\n"),
            ("crates/b/src/x.rs", failing),
        ]);
        let paths: Vec<&str> = found
            .iter()
            .map(|finding| finding.split(':').next().unwrap_or_default())
            .collect();
        assert_eq!(
            paths,
            [
                "crates/a/src/both.rs",
                "crates/a/src/both/deeper.rs",
                "crates/b/src/lib.rs"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic (a file of the
        /// tests added). Oracle: invariant -- a test's file changes no
        /// finding of the product, and any text read never panics the rule.
        #[test]
        fn a_test_s_file_added_changes_no_finding(text in ".{0,200}") {
            let product = (
                "crates/a/src/lib.rs",
                "pub fn says_its_error_as_text() -> Result<(), String> { todo!() }\n",
            );
            let before = found(&[product]);
            let after = found(&[product, ("crates/a/tests/any.rs", text.as_str())]);
            prop_assert_eq!(before, after);
            let _ = found(&[("crates/a/src/lib.rs", text.as_str())]);
        }
    }
}
