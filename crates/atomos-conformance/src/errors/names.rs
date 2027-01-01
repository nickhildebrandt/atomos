// SPDX-License-Identifier: Apache-2.0

//! §5d rule 16, an error's name: a module's main error type is `Error`, and
//! a further one beside it is named for its condition -- `Unresolved`,
//! `Malformed` -- never with an `Error` suffix: `config::Error`, as std has
//! `io::Error`, rather than `config::ConfigError`.
//!
//! Outside the tests, no type a crate's `src/` declares -- a struct, an
//! enum, a union, a type alias, a trait's associated type or a foreign type
//! -- is named `...Error`, a name longer than `Error` that ends in it. Test
//! code names its own as it likes.
//!
//! It ports `check_error_names`, which matched the words `struct`, `enum`,
//! `union` or `type` and such a name on a line of the code with its
//! comments blanked and its `#[cfg(test)] mod` blocks blank. It differs
//! where that text was not the declaration: the words in a string literal
//! were read as one, and so were an impl's associated type, `type
//! ParseError = ...`, which its trait names and the impl cannot rename, and
//! an item a macro's tokens hold; a name written raw, `r#ParseError`, it
//! did not see; and a type under a test's `cfg` but outside a test module,
//! or in a file a `#[cfg(test)] mod name;` takes, which the text read as
//! the product's, is a test's.

use super::{Declared, Place, judged, sources};
use crate::syntax::{place, unraw};
use crate::test_code::TestCode;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ERROR-3";

/// The crates.
const PLACES: &[&str] = &["crates/"];

/// The name a module's main error has, which a further one does not end in.
const ERROR: &str = "Error";

/// §5d rule 16.
pub(crate) const NAMES: Rule = Rule {
    id: ID,
    statement: "outside the tests, no type of a crate's src/ is named ...Error but Error itself",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): every type's name, read from the syntax
    // tree, against the rule's form of it.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a struct named with an Error suffix",
            files: &[(
                "crates/atomos-config/src/lib.rs",
                "#[derive(Debug, thiserror::Error)]\n#[error(\"x\")]\npub struct ConfigError;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/lib.rs",
                line: 3,
                says: "names a type ConfigError: name the module's main error Error",
            }]),
        },
        Breaker {
            name: "an enum, a union, an alias and a trait's type in a module",
            files: &[
                ("crates/atomos-oci/src/lib.rs", "mod reference;\n"),
                (
                    "crates/atomos-oci/src/reference.rs",
                    "enum ParseError {}\nunion RawError { a: u8 }\ntype ReadError = u8;\n\
                     trait Reads { type FormatError; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-oci/src/reference.rs",
                    line: 1,
                    says: "names a type ParseError",
                },
                Expected {
                    path: "crates/atomos-oci/src/reference.rs",
                    line: 2,
                    says: "names a type RawError",
                },
                Expected {
                    path: "crates/atomos-oci/src/reference.rs",
                    line: 3,
                    says: "names a type ReadError",
                },
                Expected {
                    path: "crates/atomos-oci/src/reference.rs",
                    line: 4,
                    says: "names a type FormatError",
                },
            ]),
        },
        Breaker {
            name: "a type named so in a function's body",
            files: &[(
                "crates/atomos-oci/src/lib.rs",
                "fn f() { struct LocalError; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-oci/src/lib.rs",
                line: 1,
                says: "names a type LocalError",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-oci/src/lib.rs", "struct {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-oci/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[],
            links: &["crates/atomos-oci/src/lib.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-oci/src/lib.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "Error itself, and names that only hold the word",
            files: &[(
                "crates/atomos-config/src/lib.rs",
                "pub enum Error {}\npub struct Unresolved;\nstruct ErrorKind;\n\
                 type Errors = u8;\nimpl std::str::FromStr for Unresolved { \
                 type Err = Error; type ParseError = u8; }\n\
                 // struct CommentError;\nconst S: &str = \"struct TextError\";\n",
            )],
            links: &[],
        },
        Case {
            name: "the tests name theirs as they like",
            files: &[
                (
                    "crates/atomos-config/src/lib.rs",
                    "#[cfg(test)]\nmod tests;\n#[cfg(test)]\nstruct CaseError;\n\
                     #[cfg(test)]\nmod inline { struct InlineError; }\n",
                ),
                ("crates/atomos-config/src/tests.rs", "struct TestError;\n"),
                ("crates/atomos-config/tests/read.rs", "struct ReadError;\n"),
                ("crates/atomos-config/build.rs", "struct BuildError;\n"),
            ],
            links: &[],
        },
    ]),
};

/// Every type of the crates' product named `...Error`.
fn check(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    judged(tree, PLACES, sources(tree, &code), ID, |_, file| {
        Declared::of(file)
            .types
            .into_iter()
            .filter_map(suffixed)
            .collect()
    })
    .0
}

/// The place of `ident`, a type's name, where it is `...Error`.
fn suffixed(ident: &syn::Ident) -> Option<Place> {
    let name = unraw(ident);
    if name.len() <= ERROR.len() || !name.ends_with(ERROR) {
        return None;
    }
    let (line, column) = place(ident.span());
    Some((
        line,
        column,
        format!(
            "names a type {name}: name the module's main error {ERROR}, and one beside it for \
             its condition -- Unresolved, Malformed -- never with an {ERROR} suffix"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::NAMES;
    use crate::Tree;

    /// What the rule finds in `files`, each finding as it is said.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (NAMES.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-42. Technique: partition (each kind of type, each
    /// breaker). Oracle: specification -- `check_error_names`' failure,
    /// `path:line names a type ...Error`, and its action, one message.
    #[test]
    fn each_type_named_with_the_suffix_is_said_at_its_name() {
        let said = |case: usize| -> Vec<String> {
            (NAMES.check)(&NAMES.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-config/src/lib.rs:3:12: names a type ConfigError: name the \
                 module's main error Error, and one beside it for its condition -- Unresolved, \
                 Malformed -- never with an Error suffix (C-ERROR-3)"
            ]
        );
        let places: Vec<String> = said(1)
            .iter()
            .map(|finding| {
                finding
                    .split(": names a type ")
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            places,
            [
                "crates/atomos-oci/src/reference.rs:1:6",
                "crates/atomos-oci/src/reference.rs:2:7",
                "crates/atomos-oci/src/reference.rs:3:6",
                "crates/atomos-oci/src/reference.rs:4:20",
            ]
        );
        assert!(said(2)[0].contains("names a type LocalError"));
        assert!(said(3)[0].contains("is no Rust the rule can read"));
        assert!(said(4)[0].starts_with("crates/atomos-oci/src/lib.rs:0:0: "));
    }

    /// Verifies: REQ-CI-42. Technique: boundary (the name `Error`, one
    /// letter longer, a raw identifier). Oracle: specification -- a name
    /// longer than `Error` that ends in it.
    #[test]
    fn a_name_is_suffixed_only_where_it_is_longer_than_error_and_ends_in_it() {
        let file = |text: &str| found(&[("crates/a/src/lib.rs", text)]);
        assert_eq!(file("struct Error;").len(), 0);
        assert_eq!(file("struct XError;").len(), 1);
        assert_eq!(file("struct r#XError;").len(), 1);
        assert_eq!(file("struct Errorx;").len(), 0);
        assert_eq!(file("struct ERROR;").len(), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic (a file of the
        /// tests added). Oracle: invariant -- a test's file changes no
        /// finding of the product, and any text read never panics the rule.
        #[test]
        fn a_test_s_file_added_changes_no_finding(text in ".{0,200}") {
            let product = ("crates/a/src/lib.rs", "struct AError;\n");
            let before = found(&[product]);
            let after = found(&[product, ("crates/a/tests/any.rs", text.as_str())]);
            prop_assert_eq!(before, after);
            let _ = found(&[("crates/a/src/lib.rs", text.as_str())]);
        }
    }
}
