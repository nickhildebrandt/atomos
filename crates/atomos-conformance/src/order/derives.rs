// SPDX-License-Identifier: Apache-2.0

//! §5d rule 24: a derive lists the traits std can derive in std's
//! documented order -- `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`,
//! `PartialOrd`, `Ord`, `Hash`, `Default` -- then serde's `Serialize`,
//! `Deserialize`; then every other crate's derive (clap's `Parser`, `Args`,
//! `Subcommand`, `ValueEnum`; zeroize's `Zeroize`, `ZeroizeOnDrop`) in the
//! alphabetical order of its name, the path before it not counted; then
//! the error derive, `thiserror::Error` or `Error`, last.
//!
//! A `derive` inside a `cfg_attr` is a list of its own, held to the same
//! order. A list whose names are not all paths -- a macro's `$trait` -- is
//! passed over: what it derives is known only where the macro is called.
//! Mended, each list is written again in place, every name moved into the
//! slot its order gives it, so that the separators and the lines rustfmt
//! wrote stay as they were.

use std::ops::Range;

use super::{PLACES, Source, every_file};
use crate::flat::{Delimiter, Spacing, Stream, Token};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
pub(super) const ID: &str = "C-FORM-3";

/// The traits std derives, in the order std documents them.
const STD: [&str; 9] = [
    "Debug",
    "Clone",
    "Copy",
    "PartialEq",
    "Eq",
    "PartialOrd",
    "Ord",
    "Hash",
    "Default",
];

/// serde's derives, in their order.
const SERDE: [&str; 2] = ["Serialize", "Deserialize"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a derive lists std's traits in std's order, then serde's, then any other crate's by \
            name, then the error derive",
    verifies: &[],
    // Positive (decision 0279): the order is stated, and every list is
    // held to it.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "std's traits out of std's order",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[derive(Clone, Debug)]\nstruct A;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 1,
                says: "derives Clone, Debug; the order is Debug, Clone",
            }]),
        },
        Breaker {
            name: "serde's derive before std's",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[derive(Serialize, Debug)]\nstruct A;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 1,
                says: "derives Serialize, Debug; the order is Debug, Serialize",
            }]),
        },
        Breaker {
            name: "serde's two in the other order, by their paths",
            files: &[(
                "fuzz/targets/plan.rs",
                "#[derive(serde::Deserialize, serde::Serialize)]\nstruct A;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/plan.rs",
                line: 1,
                says: "the order is serde::Serialize, serde::Deserialize",
            }]),
        },
        Breaker {
            name: "another crate's derive before serde's",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[derive(Debug, Parser, Serialize)]\nstruct A;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 1,
                says: "the order is Debug, Serialize, Parser",
            }]),
        },
        Breaker {
            name: "other crates' derives out of the order of their names",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[derive(Debug, zeroize::ZeroizeOnDrop, clap::Args)]\nstruct A;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 1,
                says: "the order is Debug, clap::Args, zeroize::ZeroizeOnDrop",
            }]),
        },
        Breaker {
            name: "the error derive before another",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[derive(thiserror::Error, Debug)]\nenum E {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 1,
                says: "the order is Debug, thiserror::Error",
            }]),
        },
        Breaker {
            name: "a derive in a cfg_attr out of order",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[cfg_attr(test, inline, derive(Clone, Debug))]\nstruct A;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 1,
                says: "derives Clone, Debug; the order is Debug, Clone",
            }]),
        },
        Breaker {
            name: "a derive a macro writes, out of order",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m {\n    () => {\n        #[derive(Hash, Eq)]\n        struct A;\n    \
                 };\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 3,
                says: "derives Hash, Eq; the order is Eq, Hash",
            }]),
        },
        Breaker {
            name: "a file that is no Rust",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[derive(Debug)\nstruct A;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a tree with no Rust file",
            files: &[("README.md", "#[derive(Clone, Debug)]\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "",
                line: 0,
                says: "the tree holds no Rust file: the rule reads every *.rs file of the index, and has none to read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every tier in its order",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[derive(\n    Debug,\n    Clone,\n    Copy,\n    PartialEq,\n    Eq,\n    PartialOrd,\n    \
                 Ord,\n    Hash,\n    Default,\n    Serialize,\n    serde::Deserialize,\n    \
                 clap::Args,\n    Parser,\n    ValueEnum,\n    Zeroize,\n    ZeroizeOnDrop,\n    \
                 thiserror::Error,\n)]\nstruct A;\n",
            )],
            links: &[],
        },
        Case {
            name: "a macro's trait passed over, and two derives of one name as written",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m {\n    ($t:ident) => {\n        #[derive(Clone, $t, Debug)]\n        \
                 struct A;\n    };\n}\n#[derive(b::Same, a::Same, ::c::Same)]\nstruct B;\n",
            )],
            links: &[],
        },
        Case {
            name: "derives in a string, a comment and a file that is no Rust",
            files: &[
                (
                    "crates/atomos-ci/src/plan.rs",
                    "// #[derive(Clone, Debug)]\nconst A: &str = \"#[derive(Clone, Debug)]\";\n\
                     #[cfg_attr(feature = \"serde\", derive(Serialize, Deserialize), \
                     serde(rename_all = \"kebab-case\"))]\nstruct B;\n",
                ),
                ("docs/plan.md", "#[derive(Clone, Debug)]\n"),
            ],
            links: &[],
        },
    ]),
};

/// Where a derive stands in a list: its tier, then its place in the tier,
/// then, among the other crates', its name -- the last segment of its
/// path.
fn rank(name: &str) -> (u8, usize, &str) {
    let last = name.rsplit("::").next().unwrap_or(name);
    if let Some(at) = STD.iter().position(|each| *each == last) {
        return (0, at, "");
    }
    if let Some(at) = SERDE.iter().position(|each| *each == last) {
        return (1, at, "");
    }
    if last == "Error" {
        return (3, 0, "");
    }
    (2, 0, last)
}

/// One name of a derive list: where it is written, and the path it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Name {
    /// Its bytes in the file.
    bytes: Range<usize>,
    /// The path, its segments joined by `::`.
    path: String,
}

/// Each derive list of `tokens`, a file's read flat, in the order
/// written, outside and inside a macro's body alike.
fn lists(tokens: Stream<'_>, found: &mut Vec<Vec<Name>>) {
    let tokens: Vec<Token<'_>> = tokens.into_iter().collect();
    for (at, token) in tokens.iter().enumerate() {
        let Token::Group(group) = token else {
            continue;
        };
        if group.delimiter() == Delimiter::Bracket && is_attribute(&tokens[..at]) {
            attribute(group.stream(), found);
        }
        lists(group.stream(), found);
    }
}

/// Whether a bracket after `before` is an attribute's: after `#`, or `#!`.
fn is_attribute(before: &[Token<'_>]) -> bool {
    matches!(before, [.., Token::Punct(hash)] if hash.as_char() == '#')
        || matches!(
            before,
            [.., Token::Punct(hash), Token::Punct(bang)]
                if hash.as_char() == '#' && bang.as_char() == '!'
        )
}

/// The derive lists of an attribute's `tokens`: a `derive`'s, or each
/// `derive` a `cfg_attr` sets.
fn attribute(tokens: Stream<'_>, found: &mut Vec<Vec<Name>>) {
    let tokens: Vec<Token<'_>> = tokens.into_iter().collect();
    let Some(inner) = called(&tokens, "derive")
        .map(|list| vec![list])
        .or_else(|| {
            let arguments: Vec<Token<'_>> = called(&tokens, "cfg_attr")?.into_iter().collect();
            Some(
                arguments
                    .split(is_comma)
                    .skip(1)
                    .filter_map(|set| called(set, "derive"))
                    .collect(),
            )
        })
    else {
        return;
    };
    found.extend(inner.into_iter().filter_map(names));
}

/// What `tokens` pass to `name` where they start with its call: `name(...)`.
fn called<'a>(tokens: &[Token<'a>], name: &str) -> Option<Stream<'a>> {
    match tokens {
        [Token::Ident(ident), Token::Group(group), ..]
            if ident == name && group.delimiter() == Delimiter::Parenthesis =>
        {
            Some(group.stream())
        }
        _ => None,
    }
}

/// Whether `token` is a `,`.
fn is_comma(token: &Token<'_>) -> bool {
    matches!(token, Token::Punct(punct) if punct.as_char() == ',')
}

/// The names of a derive's `list`, each a path; `None` where one is not,
/// or where there is none.
fn names(list: Stream<'_>) -> Option<Vec<Name>> {
    let tokens: Vec<Token<'_>> = list.into_iter().collect();
    let names: Vec<Name> = tokens
        .split(is_comma)
        .filter(|name| !name.is_empty())
        .map(path)
        .collect::<Option<_>>()?;
    (!names.is_empty()).then_some(names)
}

/// The path `tokens` spell -- `a::b`, `::a::b` -- where they spell one.
fn path(tokens: &[Token<'_>]) -> Option<Name> {
    let mut path = String::new();
    let mut rest = tokens;
    if let Some(more) = colons(rest) {
        path.push_str("::");
        rest = more;
    }
    loop {
        let [Token::Ident(ident), more @ ..] = rest else {
            return None;
        };
        let word = ident.as_str();
        if !is_word(word) {
            return None;
        }
        path.push_str(word);
        if more.is_empty() {
            break;
        }
        rest = colons(more)?;
        path.push_str("::");
    }
    let first = tokens.first()?.span().byte_range();
    let last = tokens.last()?.span().byte_range();
    Some(Name {
        bytes: first.start..last.end,
        path,
    })
}

/// What follows the `::` that `tokens` start with, where they do.
fn colons<'t, 'a>(tokens: &'t [Token<'a>]) -> Option<&'t [Token<'a>]> {
    match tokens {
        [Token::Punct(first), Token::Punct(second), more @ ..]
            if first.as_char() == ':'
                && first.spacing() == Spacing::Joint
                && second.as_char() == ':' =>
        {
            Some(more)
        }
        _ => None,
    }
}

/// Whether `word` is a plain identifier: a letter or `_`, then letters,
/// digits and `_` -- no raw identifier.
fn is_word(word: &str) -> bool {
    word.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
        && word
            .chars()
            .all(|each| each.is_ascii_alphanumeric() || each == '_')
}

/// Each list of `source` out of order: its names as written, and in their
/// order.
fn disordered(source: &Source<'_>) -> Vec<(Vec<Name>, Vec<String>)> {
    let mut found = Vec::new();
    lists(source.tokens.stream(), &mut found);
    found
        .into_iter()
        .filter_map(|names| {
            let mut ordered: Vec<String> = names.iter().map(|name| name.path.clone()).collect();
            ordered.sort_by(|left, right| rank(left).cmp(&rank(right)));
            let written = names.iter().map(|name| &name.path);
            (!written.eq(ordered.iter())).then_some((names, ordered))
        })
        .collect()
}

/// Every derive list out of order in every Rust file of `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    every_file(tree, ID, |path, source| {
        disordered(source)
            .into_iter()
            .map(|(names, ordered)| {
                let (line, column) = source.place(names[0].bytes.start);
                let written: Vec<&str> = names.iter().map(|name| name.path.as_str()).collect();
                Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: format!(
                        "derives {}; the order is {}",
                        written.join(", "),
                        ordered.join(", ")
                    ),
                }
            })
            .collect()
    })
}

/// `source`'s text with every derive list in its order, each name written
/// in the slot its order gives it; `None` where every list is in order.
pub(super) fn fixed(source: &Source<'_>) -> Option<String> {
    let mut edits: Vec<(Range<usize>, String)> = disordered(source)
        .into_iter()
        .flat_map(|(names, ordered)| names.into_iter().map(|name| name.bytes).zip(ordered))
        .collect();
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|(bytes, _)| std::cmp::Reverse(bytes.start));
    let mut text = source.text.to_owned();
    for (bytes, path) in edits {
        text.replace_range(bytes, &path);
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, SERDE, STD, Source, fixed, rank};
    use crate::Tree;

    /// The findings of the rule over one file, as (line, column, message).
    fn found(text: &str) -> Vec<(usize, usize, String)> {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-ci/src/a.rs", text);
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.message))
            .collect()
    }

    /// The file `text` mended, or `None` where nothing moved.
    fn mend(text: &str) -> Option<String> {
        let source = Source::read("a.rs", text.as_bytes(), "\u{a7}0").ok()?;
        fixed(&source)
    }

    #[test]
    fn a_derive_ranks_by_its_tier_then_its_place_or_its_name() {
        // Partition of the four tiers, oracle: the order rule 24 states.
        assert_eq!(rank("Debug"), (0, 0, ""));
        assert_eq!(rank("core::hash::Hash"), (0, 7, ""));
        assert_eq!(rank("serde::Deserialize"), (1, 1, ""));
        assert_eq!(rank("clap::ValueEnum"), (2, 0, "ValueEnum"));
        assert_eq!(rank("thiserror::Error"), (3, 0, ""));
        assert_eq!(rank("Error"), (3, 0, ""));
        let mut tiers: Vec<&str> = STD.iter().chain(&SERDE).copied().collect();
        tiers.extend(["Args", "Parser", "Error"]);
        assert!(tiers.windows(2).all(|pair| rank(pair[0]) < rank(pair[1])));
    }

    #[test]
    fn a_finding_names_the_list_as_written_and_in_its_order_where_its_first_name_is() {
        assert_eq!(
            found("struct A;\n#[derive(\n    Clone,\n    Debug,\n)]\nstruct B;\n"),
            [(
                3,
                5,
                "derives Clone, Debug; the order is Debug, Clone".to_owned()
            )]
        );
        assert_eq!(
            found("#[cfg_attr(test, derive(Clone, Debug), derive(Ord, Eq))] struct A;"),
            [
                (
                    1,
                    25,
                    "derives Clone, Debug; the order is Debug, Clone".to_owned()
                ),
                (1, 47, "derives Ord, Eq; the order is Eq, Ord".to_owned()),
            ],
            "each derive of a cfg_attr a list of its own"
        );
    }

    #[test]
    fn an_inner_attribute_and_a_list_with_a_trailing_comma_are_read() {
        assert_eq!(found("#![derive(Clone, Debug,)]\n").len(), 1);
        assert_eq!(found("#![cfg_attr(test, derive(Clone, Debug))]\n").len(), 1);
    }

    #[test]
    fn a_list_that_is_not_all_paths_is_passed_over() {
        // Partition of what is no path: a macro's variable, a type with
        // generics, a literal, a raw identifier, two names with no comma,
        // a path that ends in `::`, colons apart, and nothing at all.
        for list in [
            "Clone, $t, Debug",
            "Clone, Debug<T>",
            "Clone, \"Debug\"",
            "Clone, r#Debug",
            "Clone Debug",
            "Clone, a::",
            "Clone, a: :Debug",
            "",
            ",",
        ] {
            let text =
                format!("macro_rules! m {{ ($t:ident) => {{ #[derive({list})] struct A; }} }}");
            assert_eq!(found(&text), [], "{list}");
        }
        // What is no derive: another attribute, an attribute of another
        // name that starts with it, a bracket that is no attribute, and a
        // cfg_attr with no list.
        for text in [
            "#[derive_more(Clone, Debug)] struct A;",
            "#[serde(Clone, Debug)] struct A;",
            "const A: [u8; 0] = [derive(Clone, Debug)];",
            "macro_rules! m { () => { ! [derive(Clone, Debug)] }; }",
            "#[cfg_attr] struct A;",
            "#[cfg_attr(test, derive)] struct A;",
        ] {
            assert_eq!(found(text), [], "{text}");
        }
    }

    #[test]
    fn a_rooted_path_is_read_with_its_colons() {
        assert_eq!(
            found("#[derive(::clap::Parser, ::clap::Args)] struct A;"),
            [(
                1,
                10,
                "derives ::clap::Parser, ::clap::Args; the order is ::clap::Args, ::clap::Parser"
                    .to_owned()
            )]
        );
    }

    #[test]
    fn mending_moves_each_name_into_its_slot_and_keeps_the_separators() {
        // Oracle: the legacy's fix (`derives --fix`) of the second list.
        // The first, with a comment among its names, the legacy passed
        // over, its text no path; the compiler reads no comment, nor does
        // the rule now -- a deliberate difference.
        assert_eq!(
            mend("#[derive(\n    Clone,\n    Debug, // why\n)]\nstruct A;\n#[derive(Eq, PartialEq)]\nstruct B;\n")
                .as_deref(),
            Some("#[derive(\n    Debug,\n    Clone, // why\n)]\nstruct A;\n#[derive(PartialEq, Eq)]\nstruct B;\n")
        );
        assert_eq!(mend("#[derive(Debug, Clone)]\nstruct A;\n"), None);
    }

    /// Every derive the rule ranks, each tier's members.
    const DERIVES: &[&str] = &[
        "Debug",
        "Clone",
        "Copy",
        "PartialEq",
        "Eq",
        "PartialOrd",
        "Ord",
        "Hash",
        "Default",
        "Serialize",
        "serde::Deserialize",
        "clap::Args",
        "Parser",
        "ValueEnum",
        "zeroize::Zeroize",
        "ZeroizeOnDrop",
        "thiserror::Error",
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property, oracle the rule itself: any list of distinct derives,
        /// mended, is one the rule passes, in the one order the rule
        /// states, and mending it again moves nothing.
        #[test]
        fn a_mended_list_is_in_the_order_and_mended_again_unchanged(
            chosen in proptest::sample::subsequence(DERIVES, 1..DERIVES.len()).prop_shuffle(),
            wrapped in any::<bool>(),
        ) {
            let separator = if wrapped { ",\n    " } else { ", " };
            let text = format!("#[derive({})]\nstruct A;\n", chosen.join(separator));
            let mut tree = Tree::new();
            let fixed = mend(&text).unwrap_or_else(|| text.clone());
            tree.insert("crates/atomos-ci/src/a.rs", fixed.as_str());
            prop_assert_eq!((RULE.check)(&tree), []);
            prop_assert_eq!(mend(&fixed), None);
            let mut sorted = chosen.clone();
            sorted.sort_by_key(|name| DERIVES.iter().position(|each| each == name));
            prop_assert_eq!(fixed, format!("#[derive({})]\nstruct A;\n", sorted.join(separator)));
        }
    }
}
