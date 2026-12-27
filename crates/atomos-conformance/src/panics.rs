// SPDX-License-Identifier: Apache-2.0

//! §6: no `unwrap` and no `expect` outside the tests, held by the compiler.
//!
//! A panic is an error with no file, no line and no remedy, and the message
//! §6 asks for is exactly what it skips. Clippy's `unwrap_used` and
//! `expect_used` find every such call on an `Option` or a `Result`, by the
//! type the compiler resolved, however it is written. Neither lint is on by
//! default, and a crate root sets no lint level but §3's (C-FORM-2,
//! decision 0286), so the clippy stage denies both in a pass of its own over
//! the product's code alone -- every library and program of the workspace,
//! compiled without its tests, the test kits excepted (`ci/legacy.sh`,
//! `stage_clippy`) -- in place of the contract stage's scan of the
//! product's files (decision 0259 §14, measurement 0182 §5).
//!
//! An attribute in the code outranks a level the command line sets, so the
//! pass holds only where nothing lifts the lints, and this rule holds that:
//! no attribute of the product's code lifts either -- `allow`, `expect` or
//! `warn` of the lint, by its name or a former one clippy still maps to it
//! (`option_unwrap_used` and its kin), or of clippy's `restriction` group
//! it is in, alone or among other lints, or under a `cfg_attr` -- since §6
//! grants no exception outside the tests. What is the product's code and
//! what a test's is the one reading of the module graph ([`TestCode`]).

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::syntax::{is_test_attribute, lexed};
use crate::test_code::{CRATES, TestCode};
use crate::unsafety::{attribute, links};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-PANIC-1";

/// The lints the clippy stage's pass denies, by their paths.
const LINTS: [&str; 2] = ["clippy::expect_used", "clippy::unwrap_used"];

/// The lints' former names, which clippy still takes for them -- an
/// `expect` of `renamed_and_removed_lints` beside one lifts the lint all
/// the same.
const FORMER: [&str; 4] = [
    "clippy::option_expect_used",
    "clippy::option_unwrap_used",
    "clippy::result_expect_used",
    "clippy::result_unwrap_used",
];

/// The group of clippy's both lints are in, which lifts them too.
const GROUP: &str = "clippy::restriction";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "nothing of the product lifts clippy's unwrap_used or expect_used, which the \
                clippy stage's pass over the product's code denies: the compiler holds the calls \
                outside the tests",
    verifies: &["REQ-CI-42"],
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[CRATES],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a product's file that does not lex",
            files: &[("crates/atomos-a/src/lib.rs", "fn f() { \"open }\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "an expect of the product's that lifts one",
            files: &[
                ("crates/atomos-a/src/lib.rs", "//! A crate.\nmod plan;\n"),
                (
                    "crates/atomos-a/src/plan.rs",
                    "#[expect(clippy::unwrap_used, reason = \"it holds\")]\nfn f() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "lifts clippy::unwrap_used, which \u{a7}6 never lifts outside the tests",
            }]),
        },
        Breaker {
            name: "a module's own allow of the group, under a predicate",
            files: &[
                ("crates/atomos-a/src/lib.rs", "//! A crate.\nmod plan;\n"),
                (
                    "crates/atomos-a/src/plan.rs",
                    "#![cfg_attr(unix, allow(missing_docs, clippy::restriction))]\nfn f() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "lifts clippy::restriction, which \u{a7}6 never lifts outside the tests",
            }]),
        },
        Breaker {
            name: "a warn inside a function's body",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f() { #[warn(clippy::expect_used)] let x = 1; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "lifts clippy::expect_used, which \u{a7}6 never lifts outside the tests",
            }]),
        },
        Breaker {
            name: "a lift by the former name clippy::option_expect_used",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[expect(renamed_and_removed_lints, clippy::option_expect_used, reason = \"old\")]\n\
                 fn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "lifts clippy::option_expect_used, which \u{a7}6 never lifts outside the \
                       tests",
            }]),
        },
        Breaker {
            name: "a lift by the former name clippy::option_unwrap_used",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[expect(renamed_and_removed_lints, clippy::option_unwrap_used, reason = \"old\")]\n\
                 fn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "lifts clippy::option_unwrap_used, which \u{a7}6 never lifts outside the \
                       tests",
            }]),
        },
        Breaker {
            name: "a lift by the former name clippy::result_expect_used",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[expect(renamed_and_removed_lints, clippy::result_expect_used, reason = \"old\")]\n\
                 fn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "lifts clippy::result_expect_used, which \u{a7}6 never lifts outside the \
                       tests",
            }]),
        },
        Breaker {
            name: "a lift by the former name clippy::result_unwrap_used",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[expect(renamed_and_removed_lints, clippy::result_unwrap_used, reason = \"old\")]\n\
                 fn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "lifts clippy::result_unwrap_used, which \u{a7}6 never lifts outside the \
                       tests",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a product that denies both and lifts nothing",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A crate.\n#![forbid(unsafe_code)]\npub fn f() {}\n",
                ),
                (
                    "crates/atomos-a/src/plan.rs",
                    "#[deny(clippy::unwrap_used, clippy::expect_used, reason = \"\\u{a7}6\")]\n\
                     pub fn f() {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the test kit, a module, the tests, and lifts of other lints",
            files: &[
                ("crates/atomos-testkit/src/lib.rs", "pub fn f() {}\n"),
                (
                    "crates/atomos-a/src/plan.rs",
                    "#[expect(clippy::too_many_lines, reason = \"long\")]\npub fn f() {}\n\
                     #[cfg(test)]\nmod tests {\n    #[expect(clippy::unwrap_used, reason = \"a \
                     test\")]\n    fn g() {}\n}\n",
                ),
                ("crates/atomos-a/src/bin/tool/helper.rs", "pub fn f() {}\n"),
                (
                    "crates/atomos-a/tests/plan.rs",
                    "#![allow(clippy::restriction, reason = \"a test\")]\n#[test]\nfn a_plan_is_read() {}\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// The lint attribute `body` is -- its level and the paths of the lints it
/// names, a `reason = "..."` beside them aside -- where it is one.
fn levels(body: &[TokenTree]) -> Option<(String, Vec<String>)> {
    // A level is a word and its list, `allow(...)`: any other attribute --
    // every line of a documentation comment, `doc = "..."` -- is none, and
    // is not parsed.
    if !matches!(body, [TokenTree::Ident(_), TokenTree::Group(_)]) {
        return None;
    }
    let stream: TokenStream = body.iter().cloned().collect();
    let list = syn::parse2::<syn::MetaList>(stream).ok()?;
    let level = list.path.get_ident()?.to_string();
    let lints = list
        .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .ok()?;
    let lints = lints
        .iter()
        .filter_map(|lint| match lint {
            syn::Meta::Path(path) => Some(
                path.segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
            ),
            syn::Meta::List(_) | syn::Meta::NameValue(_) => None,
        })
        .collect();
    Some((level, lints))
}

/// The lints of `LINTS`, their `FORMER` names and the group an attribute's
/// tokens, `body`, lift
/// -- `allow`, `expect` or `warn` of them -- at any depth of `cfg_attr`s.
fn lifted(body: &[TokenTree]) -> Vec<String> {
    let mut lifted = Vec::new();
    let mut open = vec![body.to_vec()];
    while let Some(body) = open.pop() {
        match body.as_slice() {
            [TokenTree::Ident(word), TokenTree::Group(group)]
                if word == "cfg_attr" && group.delimiter() == Delimiter::Parenthesis =>
            {
                // `cfg_attr(predicate, attribute, ...)`: each attribute
                // after the first comma, its tokens up to the next.
                let tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                for part in tokens
                    .split(
                        |token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ','),
                    )
                    .skip(1)
                {
                    open.push(part.to_vec());
                }
            }
            _ => {
                if let Some((level, lints)) = levels(&body)
                    && ["allow", "expect", "warn"].contains(&level.as_str())
                {
                    lifted.extend(lints.into_iter().filter(|lint| {
                        LINTS.contains(&lint.as_str())
                            || FORMER.contains(&lint.as_str())
                            || lint == GROUP
                    }));
                }
            }
        }
    }
    lifted
}

/// The rule's findings in `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    // A file that is a link is read by nothing: the index holds the link.
    let mut findings = links(tree, &[CRATES], ID);
    for (path, bytes) in tree.under(&[CRATES]) {
        if !code.is_product(path) {
            continue;
        }
        match lexed(path, bytes, ID) {
            Ok((_, tokens)) => findings.extend(lifts(path, tokens)),
            Err(finding) => findings.push(finding),
        }
    }
    findings
}

/// Every attribute of a product's file, at any depth, that lifts one of the
/// lints or their group -- outside the items a test's `cfg` or `#[test]`
/// makes a test's, and the modules a test's inner `cfg` does.
fn lifts(path: &str, tokens: TokenStream) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut open: Vec<(Vec<TokenTree>, bool)> = vec![(tokens.into_iter().collect(), false)];
    while let Some((stream, mut tested)) = open.pop() {
        // Whether the item to come is a test's, by the run of attributes
        // before it.
        let mut testing = false;
        let mut at = 0;
        while at < stream.len() {
            if attribute(&stream, at).is_some() {
                // The whole run of attributes: a test's among them marks
                // every one of them, and the item they stand on.
                let mut run = Vec::new();
                while let Some((inner, body)) = attribute(&stream, at) {
                    run.push((inner, body, stream[at].span().start()));
                    at += if inner { 3 } else { 2 };
                }
                let test = run.iter().any(|(_, body, _)| is_test_attribute(body));
                if run.iter().any(|(inner, _, _)| *inner) {
                    tested |= test;
                } else {
                    testing = test;
                }
                if tested || testing {
                    continue;
                }
                for (_, body, place) in run {
                    findings.extend(lifted(&body).into_iter().map(|lint| Finding {
                        path: path.to_owned(),
                        line: place.line,
                        column: place.column + 1,
                        rule: ID,
                        message: format!(
                            "lifts {lint}, which \u{a7}6 never lifts outside the tests: return \
                             the error with the file, the line and the remedy instead"
                        ),
                    }));
                }
                continue;
            }
            match &stream[at] {
                TokenTree::Group(group) => {
                    open.push((group.stream().into_iter().collect(), tested || testing));
                    if group.delimiter() == Delimiter::Brace {
                        testing = false;
                    }
                }
                TokenTree::Punct(punct) if punct.as_char() == ';' => testing = false,
                TokenTree::Punct(_) | TokenTree::Ident(_) | TokenTree::Literal(_) => {}
            }
            at += 1;
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, check};
    use crate::Tree;

    /// Verifies: REQ-CI-42. Technique: partition (each way a product's code
    /// can lift the lints, a file of the tests as a whole, a link). Oracle:
    /// specification -- §6, one finding per lifting attribute at its place.
    #[test]
    fn each_lift_is_said_once_where_it_is() {
        for breaker in RULE.breakers.all() {
            let found = check(&breaker.tree());
            let last = breaker.files[breaker.files.len() - 1].0;
            assert!(
                !found.is_empty() && found.iter().all(|finding| finding.path == last),
                "{}: {found:?}",
                breaker.name
            );
        }
        // A root that is test code as a whole: what it lifts is the tests'.
        let mut tested = Tree::new();
        tested.insert(
            "crates/atomos-a/src/lib.rs",
            "#![cfg(test)]\n#[allow(clippy::unwrap_used, reason = \"a test\")]\nfn f() {}\n",
        );
        assert_eq!(check(&tested), []);
        let mut linked = Tree::new();
        linked.insert_link("crates/atomos-a/src/lib.rs");
        let found = check(&linked);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.starts_with("is a symbolic link"),
            "{found:?}"
        );
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-a/src/lib.rs",
            "fn f() {}\n  #[cfg_attr(unix, expect(clippy::expect_used, clippy::restriction))]\nfn g() {}\n",
        );
        let said: Vec<(usize, usize, String)> = check(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.message))
            .collect();
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!((said[0].0, said[0].1), (2, 3));
        assert!(
            said[0].2.starts_with("lifts clippy::expect_used, which "),
            "{}",
            said[0].2
        );
        assert!(
            said[1].2.starts_with("lifts clippy::restriction, which "),
            "{}",
            said[1].2
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (a test's item, a test's
    /// module declared apart, an attribute that is no lint's). Oracle:
    /// specification -- the tests may lift what they like.
    #[test]
    fn a_lift_within_the_tests_or_of_no_lint_is_none() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-a/src/lib.rs",
            "#[cfg(test)]\nmod tests;\n\
             #[test]\n#[expect(clippy::unwrap_used, reason = \"a test\")]\nfn t() {}\n\
             #[derive(Debug)]\n#[doc = \"x\"]\n#[allow = 1]\nstruct S;\n",
        );
        tree.insert(
            "crates/atomos-a/src/tests.rs",
            "#![expect(clippy::unwrap_used, reason = \"a test\")]\n",
        );
        assert_eq!(check(&tree), []);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: property (code that holds no
        /// attribute). Oracle: invariant -- only an attribute lifts a lint,
        /// so a product's file without one is found only where it is no
        /// Rust.
        #[test]
        fn code_without_an_attribute_lifts_nothing(body in "[a-z ;{}()]{0,80}") {
            let mut tree = Tree::new();
            tree.insert("crates/atomos-a/src/lib.rs", body);
            let found = check(&tree);
            prop_assert!(
                found.is_empty() || found[0].message.starts_with("is no Rust"),
                "{found:?}"
            );
        }
    }
}
