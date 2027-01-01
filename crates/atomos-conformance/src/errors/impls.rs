// SPDX-License-Identifier: Apache-2.0

//! §5d rules 16 and 22, an error made by its derive: every error type
//! derives `thiserror::Error`, which writes the impl the same way
//! everywhere and says the cause once (§6).
//!
//! Outside the tests, no crate's `src/` implements a trait named `Error` --
//! by any path, `std::error::Error`, `core::error::Error`, a bare `Error`
//! -- by hand, but in a file `ci/hand-written-errors.tsv` lists, each row
//! the file's path and, after a tab, why the derive cannot be used there
//! and what would end the exception. serde's `de::Error` and `ser::Error`
//! are no such trait: a deserializer's error type implements them beside
//! its derive (decision 0126), and they make no error type by hand. The
//! list equals the files that implement one by hand ([`Listed`]): a row
//! whose file implements none any more is a finding, so that the list
//! only shrinks, and so is a row without its reason.
//!
//! It ports `check_error_impls`, which matched `impl`, its generics and a
//! path ending in `Error` before `for` on a line of the code with its
//! comments blanked and its `#[cfg(test)] mod` blocks blank. It differs
//! where that text was not the impl: one whose generics nest, `impl<E:
//! Into<X>> Error for`, whose path starts with `::` or gives the trait
//! generic arguments, `Error<T>`, or whose head runs over two lines, it did
//! not see, and the words in a string literal or in an item a macro's
//! tokens hold it took for one; an impl under a test's `cfg` but outside a
//! test module, or in a file a `#[cfg(test)] mod name;` takes, which the
//! text read as the product's, is a test's. A row with its path and nothing
//! after it is a finding as it was; a row whose path is empty, which the
//! shell passed over, is one too.
//!
//! [`Listed`]: crate::listed

use super::{Declared, Place, judged, sources};
use crate::listed::Listed;
use crate::syntax::place;
use crate::test_code::TestCode;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ERROR-4";

/// The files that implement `Error` by hand, each with its reason.
const LIST: &str = "ci/hand-written-errors.tsv";

/// A row of the list, as a finding asks for it.
const FORM: &str = "<path>, a tab, why the derive cannot be used there and what would end the \
                    exception";

/// The crates, and the list.
const PLACES: &[&str] = &["crates/", LIST];

/// The trait an error implements.
const ERROR: &str = "Error";

/// The modules of serde whose `Error` trait a deserializer's error
/// implements beside its derive.
const SERDE: [&str; 2] = ["de", "ser"];

/// §5d rule 22, an error made by its derive.
pub(crate) const IMPLS: Rule = Rule {
    id: ID,
    statement: "outside the tests, no crate's src/ implements Error by hand but the files \
            ci/hand-written-errors.tsv lists, each with its reason, and the list names no other",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): the impls written by hand, read from the
    // syntax tree, matched to the list both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an impl of std's Error by hand",
            files: &[(
                "crates/atomos-image/src/disk.rs",
                "pub struct TooSmall;\nimpl std::error::Error for TooSmall {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-image/src/disk.rs",
                line: 2,
                says: "implements Error by hand",
            }]),
        },
        Breaker {
            name: "an impl of a bare Error, generic, in a function's body",
            files: &[(
                "crates/atomos-engine/src/watchdog.rs",
                "use std::error::Error;\nfn f() { impl<'a, T: Into<Vec<u8>>> Error for Overran<'a, T> {} }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/watchdog.rs",
                line: 2,
                says: "implements Error by hand",
            }]),
        },
        Breaker {
            name: "a listed file that implements no Error by hand",
            files: &[
                (
                    LIST,
                    "# The list.\ncrates/atomos-jinja/src/error.rs\tno dependency\n",
                ),
                (
                    "crates/atomos-jinja/src/error.rs",
                    "#[derive(thiserror::Error)]\n#[error(\"x\")]\npub struct Error;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/hand-written-errors.tsv",
                line: 2,
                says: "which implements no Error by hand",
            }]),
        },
        Breaker {
            name: "a row without its reason",
            files: &[
                (LIST, "crates/atomos-jinja/src/error.rs\n"),
                (
                    "crates/atomos-jinja/src/error.rs",
                    "pub struct Error;\nimpl core::error::Error for Error {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/hand-written-errors.tsv",
                line: 1,
                says: "without all of its columns",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-jinja/src/error.rs", "impl {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-jinja/src/error.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[],
            links: &["crates/atomos-jinja/src/error.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-jinja/src/error.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the listed file's impl, serde's traits, and a negative impl",
            files: &[
                (LIST, "crates/atomos-jinja/src/error.rs\tno dependency\n"),
                (
                    "crates/atomos-jinja/src/error.rs",
                    "pub struct Error;\nimpl std::error::Error for Error {}\n",
                ),
                (
                    "crates/atomos-yaml/src/error.rs",
                    "impl serde::de::Error for Error {}\nimpl ser::Error for Error {}\n\
                     impl ::serde::de::Error for Error {}\nimpl !Error for Never {}\n\
                     impl std::fmt::Display for Error {}\nimpl Error {}\n\
                     // impl Error for Commented {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the tests implement theirs as they like",
            files: &[
                (
                    "crates/atomos-error/src/lib.rs",
                    "#[cfg(test)]\nmod tests { impl std::error::Error for Repeating {} }\n\
                     #[cfg(test)]\nimpl std::error::Error for Case {}\n",
                ),
                (
                    "crates/atomos-error/tests/said.rs",
                    "impl std::error::Error for Layer {}\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// Every impl of `Error` by hand in the crates' product that the list does
/// not name, every row of the list that names a file without one, and
/// every row without its reason.
fn check(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    let (listed, mut findings) = Listed::read(tree, LIST, 1, ID, FORM);
    let mut excepted: Vec<Vec<String>> = Vec::new();
    let (judged, unread) = judged(tree, PLACES, sources(tree, &code), ID, |path, file| {
        let written: Vec<Place> = Declared::of(file)
            .impls
            .into_iter()
            .filter(|item| implements_error(item))
            .map(|item| {
                let (line, column) = place(item.impl_token.span);
                (
                    line,
                    column,
                    "implements Error by hand: derive thiserror::Error, the message in \
                         #[error(...)], the cause a #[source] field"
                        .to_owned(),
                )
            })
            .collect();
        if !written.is_empty() && listed.admits(&[path]) {
            excepted.push(vec![path.to_owned()]);
            return Vec::new();
        }
        written
    });
    findings.extend(judged);
    excepted.extend(unread.iter().flat_map(|path| listed.keys_of(path)));
    findings.extend(listed.unused(tree, &excepted, ID, |key| {
        format!(
            "lists {}, which implements no Error by hand",
            key.join("\t")
        )
    }));
    findings
}

/// Whether `item`, an impl of a trait, implements a trait named `Error`,
/// serde's `de::Error` and `ser::Error` aside; a negative impl implements
/// nothing.
fn implements_error(item: &syn::ItemImpl) -> bool {
    let Some((path, _)) = &item.trait_ else {
        return false;
    };
    let names: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    let serde = matches!(names.as_slice(), [.., module, last]
        if last == ERROR && SERDE.contains(&module.as_str()));
    item.modifiers.polarity.is_none() && names.last().is_some_and(|last| last == ERROR) && !serde
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{IMPLS, implements_error};
    use crate::Tree;

    /// What the rule finds in `files`, each finding as it is said.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (IMPLS.check)(&tree)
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
                "ci/hand-written-errors.tsv",
                "crates/atomos-a/src/lib.rs\twhy\n",
            ),
            ("crates/atomos-a/src/lib.rs", "fn f() { \"\n"),
        ]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("crates/atomos-a/src/lib.rs:0:0: is no Rust the rule can read"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (each breaker: an impl
    /// unlisted, a row unused, a row without its reason). Oracle:
    /// specification -- `check_error_impls`' failures and actions, each one
    /// message.
    #[test]
    fn each_failure_of_the_check_is_said_as_it_said_it() {
        let said = |case: usize| -> Vec<String> {
            (IMPLS.check)(&IMPLS.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-image/src/disk.rs:2:1: implements Error by hand: derive \
                 thiserror::Error, the message in #[error(...)], the cause a #[source] field \
                 (C-ERROR-4)"
            ]
        );
        assert!(said(1)[0].starts_with("crates/atomos-engine/src/watchdog.rs:2:10: "));
        assert_eq!(
            said(2),
            [
                "ci/hand-written-errors.tsv:2:0: lists crates/atomos-jinja/src/error.rs, which \
                 implements no Error by hand: take the row out, the list only shrinks \
                 (C-ERROR-4)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "ci/hand-written-errors.tsv:1:0: lists crates/atomos-jinja/src/error.rs without \
                 all of its columns: write <path>, a tab, why the derive cannot be used there \
                 and what would end the exception (C-ERROR-4)"
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (the paths a trait is
    /// named by). Oracle: specification -- every trait named `Error`, by any
    /// path, but serde's `de::Error` and `ser::Error`.
    #[test]
    fn every_trait_named_error_counts_but_serde_s_two() {
        let implements = |text: &str| {
            let item: syn::ItemImpl = syn::parse_str(text).expect("an impl");
            implements_error(&item)
        };
        for text in [
            "impl Error for X {}",
            "impl std::error::Error for X {}",
            "impl ::core::error::Error for X {}",
            "impl<T> my::Error for X<T> {}",
            "impl Error<T> for X {}",
        ] {
            assert!(implements(text), "{text}");
        }
        for text in [
            "impl de::Error for X {}",
            "impl serde::ser::Error for X {}",
            "impl !Error for X {}",
            "impl ErrorKind for X {}",
            "impl X {}",
            "impl Error {}",
        ] {
            assert!(!implements(text), "{text}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: state transition (a listed file
    /// that keeps, then loses, its impl). Oracle: specification -- the
    /// list equals the files that implement one by hand.
    #[test]
    fn a_listed_file_passes_while_it_implements_error_and_fails_after() {
        let list = ("ci/hand-written-errors.tsv", "crates/a/src/lib.rs\twhy\n");
        assert_eq!(
            found(&[
                list,
                (
                    "crates/a/src/lib.rs",
                    "impl Error for E {}\nimpl Error for F {}\n"
                )
            ]),
            [] as [String; 0]
        );
        assert_eq!(
            found(&[list, ("crates/a/src/lib.rs", "struct E;\n")]).len(),
            1
        );
        // Unlisted, each impl is said.
        assert_eq!(
            found(&[(
                "crates/a/src/lib.rs",
                "impl Error for E {}\nimpl Error for F {}\n"
            )])
            .len(),
            2
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic (a file of the
        /// tests added). Oracle: invariant -- a test's file changes no
        /// finding of the product, and any text read never panics the rule.
        #[test]
        fn a_test_s_file_added_changes_no_finding(text in ".{0,200}") {
            let product = ("crates/a/src/lib.rs", "impl Error for E {}\n");
            let before = found(&[product]);
            let after = found(&[product, ("crates/a/tests/any.rs", text.as_str())]);
            prop_assert_eq!(before, after);
            let _ = found(&[("crates/a/src/lib.rs", text.as_str())]);
        }
    }
}
