// SPDX-License-Identifier: Apache-2.0

//! §8: a dead link breaks the build in the code's own documentation too --
//! the links of every documentation comment, `//!` and `///`, and every
//! `#[doc = "..."]` of every Rust file of the crates and the fuzz targets.
//! A `#[doc = include_str!(...)]` brings a page of the repository, whose
//! links the pages' check holds where the page lies; a `doc` under
//! `cfg_attr` is not read (the tree writes none).
//!
//! A comment's links are read as rustdoc reads them: the documentation an
//! item or a module carries is its comments' lines joined, read as
//! `CommonMark`, so that a link written over two lines, and a reference
//! defined below the text that uses it, are read whole. Each link is one of
//! three kinds, told apart by where it goes:
//!
//! - **rustdoc's own**: a Rust path (`crate::a::B`, `Self::f`, `fn@run`,
//!   `vec!`, `B`, `Vec<T>`, `B#section`), an anchor of the page rustdoc
//!   writes (`#x`), a shortcut
//!   `[B]` and a reference no definition answers -- an intra-doc link,
//!   which the docbuild stage resolves with rustdoc's warnings denied, and
//!   so holds already;
//! - **external**: a URL with a scheme -- not fetched, as §8's links of the
//!   pages are not;
//! - **a path in the repository**, resolved from the directory of the file
//!   that holds the comment, as a reader of the source follows it and as
//!   the repository's move rewrites it (roadmap M3.81, M3.82): it names a
//!   file or a directory of the tree, and its anchor a heading of the page
//!   it names, as a page's link must ([`super::links`]).
//!
//! A path to a page rustdoc writes -- `../atomos_keyring/index.html`,
//! `trait.Facility.html#method.run` -- is told from a path of the
//! repository by its `.html` and is not read against the tree: it names a
//! page of rustdoc's own layout, made of the crates' and modules' names,
//! which no folder of the repository changes, and the move leaves it as it
//! is. Rustdoc does not follow such a path; an intra-doc link, where one
//! can name the item, is the form it holds (a method of `impl dyn Trait`
//! has none, which is why these exist).
//!
//! Only a file that can hold a link is lexed: one whose text holds an
//! inline link's `](`, a reference definition's `]:` or the word `doc`
//! (`may_hold_a_link`), and of its documentations only one that holds
//! either is read as a page: under a quarter of the workspace's Rust files
//! hold any, and lexing every file and reading every documentation was
//! most of what the rule cost (roadmap M0.532). Such a file that does not
//! lex is a finding, and the files after it are read all the same; a tree
//! with no Rust file holds no comment the rule could read, which is no
//! pass.
//!
//! The rule is the lint stage's: it reads the tokens of the workspace's
//! Rust, which that stage's rules lex once for all of them
//! ([`crate::syntax`]), where the docs stage lexed them a second time for
//! this rule alone.

use std::collections::{BTreeMap, HashSet};

use pulldown_cmark::LinkType;

use super::links::{dead, existing};
use super::{none_to_read, read};
use crate::flat::{Delimiter, Stream, Token};
use crate::syntax::{self, is_punct, is_rust, lexed, place};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The paragraph.
/// The rule's id (decision 0279).
const ID: &str = "C-DOCS-8";

/// The places whose Rust the rule reads; every file of the tree is a
/// place a link may name.
const SOURCES: &[&str] = &["crates/", "fuzz/"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every link of every documentation comment to a path of the repository resolves from its file",
    verifies: &[],
    // The links matched to the tree they name.
    class: Class::Positive,
    set: Set::Lint,
    // A link holds by the file it names, anywhere in the tree.
    reach: Reach::Tree,
    places: &[""],
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a tree without Rust, whose comments none could read",
            files: &[("crates/atomos-a/README.md", "# A\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "",
                line: 0,
                says: "the tree holds no Rust file beneath crates/, which the comments' links check reads: a check with nothing to read holds nothing",
            }]),
        },
        Breaker {
            name: "a module's link to no file, from its file's directory",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A crate ([the record](../docs/x.md)).\n",
                ),
                ("docs/x.md", "# X\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "links to \"../docs/x.md\"",
            }]),
        },
        Breaker {
            name: "an item's reference defined to no file, below the line that uses it",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "/// Runs, as [the page] says.\n///\n/// [the page]: ../../../docs/gone.md\npub fn run() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "links to \"../../../docs/gone.md\"",
            }]),
        },
        Breaker {
            name: "a link to a heading its page does not give",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! See [x](../../../docs/x.md#gone).\n",
                ),
                ("docs/x.md", "# X\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "links to \"../../../docs/x.md#gone\"",
            }]),
        },
        Breaker {
            name: "a link written over two lines, dead at its destination's line",
            files: &[(
                "fuzz/targets/read_a.rs",
                "//! The reader ([decision\n//! 0001](../../docs/gone.md)).\nfn main() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_a.rs",
                line: 2,
                says: "links to \"../../docs/gone.md\"",
            }]),
        },
        Breaker {
            name: "an item's dead link after its module's documentation ends in an open code block",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "//! A crate:\n//!\n//! ```text\n//! open\n#![forbid(unsafe_code)]\n\n\
                 /// Runs, as [the page](../../../docs/gone.md) says.\npub fn run() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 7,
                says: "links to \"../../../docs/gone.md\"",
            }]),
        },
        Breaker {
            name: "a file that holds a link and does not lex, before one that holds a dead link",
            files: &[
                (
                    "crates/atomos-a/src/a.rs",
                    "/// See [x](x.md).\nfn f() { \"open }\n",
                ),
                (
                    "crates/atomos-a/src/b.rs",
                    "#[doc = \"[gone](gone.md)\"]\npub fn b() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/a.rs",
                    line: 0,
                    says: "is no Rust the rule can read (line 2, column 10",
                },
                Expected {
                    path: "crates/atomos-a/src/b.rs",
                    line: 1,
                    says: "links to \"gone.md\"",
                },
            ]),
        },
        Breaker {
            name: "dead links an attribute's escape and its line's continuation write, which the \
                   file's text does not show",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#[doc = \"[gone]\\x28gone.md)\"]\npub fn f() {}\n\
                 #[doc = \"[also]\\\n    :also.md\"]\npub fn g() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 1,
                    says: "links to \"gone.md\"",
                },
                Expected {
                    path: "crates/atomos-a/src/lib.rs",
                    line: 3,
                    says: "links to \"also.md\"",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a file that holds no link and does not lex, which the compiler refuses",
            files: &[
                (
                    "crates/atomos-a/src/a.rs",
                    "/// A function.\nfn f() { \"open }\n",
                ),
                (
                    "crates/atomos-a/src/b.rs",
                    "/// [B](crate::B).\npub fn b() {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "links to a file, a directory and a heading, from the file's directory",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A crate ([decision 0001](../../../docs/x.md),\n//! [the docs](../../../docs/), \
                     [its heading](../../../docs/x.md#the-heading)).\n\n\
                     /// Read [as the record says].\n///\n/// [as the record says]: ../../../docs/x.md\n\
                     #[must_use]\n/// And [its data](../data/table).\npub fn run() {}\n",
                ),
                ("crates/atomos-a/data/table", ""),
                ("docs/x.md", "# X\n\n## The heading\n"),
            ],
            links: &[],
        },
        Case {
            name: "rustdoc's own links, links to its pages and external ones",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "//! [`B`], [`run`](crate::run), [f](Self::f), [m](macro@m), [v](vec!), \
                 [x](#x), [y][undefined], <https://example.org> and [w](https://example.org/a.html);\n\
                 //! and rustdoc's pages, [`b`](../atomos_b/index.html) and [r](trait.R.html#method.r).\n\
                 pub fn run() {}\n",
            )],
            links: &[],
        },
        Case {
            name: "a dead link in code, in a plain comment and in a string",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "//! `[x](gone.md)`, and:\n//!\n//! ```text\n//! [y](gone.md)\n//! ```\n\
                 // [z](gone.md)\nconst S: &str = \"/// [w](gone.md)\";\n",
            )],
            links: &[],
        },
    ]),
};

/// Whether `destination` is a link rustdoc resolves itself: a path of
/// Rust's, with a disambiguator before it (`fn@`), its generics (`Vec<T>`),
/// a call's or a macro's mark after it (`()`, `!`, `!()`, `![]`, `!{}`) and
/// an anchor (`Foo#section`); or an anchor of its own page.
fn is_rustdoc_s(destination: &str) -> bool {
    if destination.starts_with('#') {
        return true;
    }
    let destination = destination
        .split_once('#')
        .map_or(destination, |(path, _)| path);
    let path = destination
        .split_once('@')
        .map_or(destination, |(kind, path)| {
            if kind.chars().all(|character| character.is_ascii_lowercase()) {
                path
            } else {
                destination
            }
        });
    let path = ["!()", "![]", "!{}", "()", "!"]
        .iter()
        .find_map(|mark| path.strip_suffix(mark))
        .unwrap_or(path);
    let Some(path) = without_generics(path) else {
        return false;
    };
    !path.is_empty()
        && path.split("::").enumerate().all(|(at, segment)| {
            (at == 0 && segment.is_empty())
                || segment
                    .chars()
                    .next()
                    .is_some_and(|first| first.is_alphabetic() || first == '_')
                    && segment
                        .chars()
                        .all(|character| character.is_alphanumeric() || character == '_')
        })
}

/// `path` with every `<...>` taken out, as rustdoc reads a path's
/// generics; none where they are not balanced.
fn without_generics(path: &str) -> Option<String> {
    let mut depth = 0_usize;
    let mut kept = String::with_capacity(path.len());
    for character in path.chars() {
        match character {
            '<' => depth += 1,
            '>' => depth = depth.checked_sub(1)?,
            _ if depth == 0 => kept.push(character),
            _ => {}
        }
    }
    (depth == 0).then_some(kept)
}

/// Whether `destination` has a scheme: `https:`, `mailto:`.
fn is_external(destination: &str) -> bool {
    destination.split_once(':').is_some_and(|(scheme, _)| {
        scheme
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
            && scheme.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
            })
    })
}

/// Whether `destination` is a path to a page rustdoc writes.
fn is_rustdoc_page(destination: &str) -> bool {
    let path = destination.split(['#', '?']).next().unwrap_or(destination);
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "html")
}

/// One documentation of an item or a module: its comments' text, joined
/// a line each, and where each comment's text begins in it with the line
/// of the file it begins on.
#[derive(Debug, Default)]
struct Documentation {
    text: String,
    lines: Vec<(usize, usize)>,
    /// Whether it documents its module from within (`//!`), and not the
    /// item that follows (`///`).
    inner: bool,
}

impl Documentation {
    /// The line of the file the byte `offset` of the text is on.
    fn line(&self, offset: usize) -> usize {
        let at = self
            .lines
            .partition_point(|(start, _)| *start <= offset)
            .saturating_sub(1);
        self.lines.get(at).map_or(0, |(start, line)| {
            line + self.text[*start..offset.min(self.text.len())]
                .matches('\n')
                .count()
        })
    }
}

/// The documentations `tokens`, a file's read flat, hold, each the doc
/// attributes of one item or one module -- `//!` and `///` lexed as
/// `#![doc = ..]` and `#[doc = ..]` -- with the other attributes of the
/// same kind between them passed over, and those of the groups within.
/// Where the kind changes, from a module's own attributes to an item's, a
/// documentation ends, as rustdoc ends it: a code block the module's leaves
/// open hides none of the item's links.
fn documentations(tokens: Stream<'_>, into: &mut Vec<Documentation>) {
    let trees: Vec<Token<'_>> = tokens.into_iter().collect();
    let mut current = Documentation::default();
    let mut at = 0;
    while at < trees.len() {
        let inner = is_punct(trees.get(at + 1), '!');
        if is_punct(trees.get(at), '#')
            && let Some(Token::Group(group)) = trees.get(at + 1 + usize::from(inner))
            && group.delimiter() == Delimiter::Bracket
        {
            if !current.lines.is_empty() && current.inner != inner {
                into.push(std::mem::take(&mut current));
            }
            let body: Vec<Token<'_>> = group.stream().into_iter().collect();
            if let [Token::Ident(word), equals, value] = body.as_slice()
                && word == "doc"
                && is_punct(Some(equals), '=')
                && let Some(text) = syntax::string_value(value)
            {
                current.inner = inner;
                current
                    .lines
                    .push((current.text.len(), place(value.span()).0));
                current.text.push_str(&text);
                current.text.push('\n');
            }
            at += 2 + usize::from(inner);
            continue;
        }
        if !current.lines.is_empty() {
            into.push(std::mem::take(&mut current));
        }
        if let Token::Group(group) = &trees[at] {
            documentations(group.stream(), into);
        }
        at += 1;
    }
    if !current.lines.is_empty() {
        into.push(current);
    }
}

/// Whether `text` can hold a link the rule reads: an inline link's `](`
/// or a reference definition's `]:`, which `CommonMark` writes with
/// nothing between the bracket and what follows it (its specification,
/// 6.3 and 4.7) -- so that a documentation without either is not read as
/// a page, which changes nothing the rule finds.
fn may_link(text: &str) -> bool {
    text.contains("](") || text.contains("]:")
}

/// Whether the Rust file of `text` can hold a link the rule reads, before
/// it is lexed: a comment's documentation is its text as written, so a
/// link in it is in the file's text too ([`may_link`]); an attribute's,
/// `#[doc = "..."]`, is a string's value, which an escape (`\x28`) or a
/// line's continuation can make a link of that the text does not show,
/// so a file whose text holds the word `doc` is lexed whatever it says.
/// A file that holds neither is not lexed: nothing in it is a link the
/// rule reads, and whether it lexes is the compiler's to say and the
/// rules' that read it whole (the lint stage's).
fn may_hold_a_link(text: &str) -> bool {
    may_link(text)
        || text.match_indices("doc").any(|(at, _)| {
            let word = |byte: Option<&u8>| {
                byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            };
            let bytes = text.as_bytes();
            !word(at.checked_sub(1).and_then(|before| bytes.get(before)))
                && !word(bytes.get(at + 3))
        })
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let existing: HashSet<&str> = existing(tree);
    let mut anchors = BTreeMap::new();
    let mut findings = Vec::new();
    let mut files = 0;
    for (path, bytes) in tree.under(SOURCES) {
        if !is_rust(path) {
            continue;
        }
        files += 1;
        // A file that is no UTF-8 is lexed, and said.
        if std::str::from_utf8(bytes).is_ok_and(|text| !may_hold_a_link(text)) {
            continue;
        }
        let tokens = match lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(finding) => {
                findings.push(finding);
                continue;
            }
        };
        let mut documented = Vec::new();
        documentations(tokens.stream(), &mut documented);
        for documentation in documented.iter().filter(|each| may_link(&each.text)) {
            let page = read(&documentation.text);
            let targets = page
                .links
                .iter()
                .filter(|link| link.kind == LinkType::Inline)
                .map(|link| (link.destination.as_str(), link.span.end - 1))
                .chain(
                    page.definitions
                        .iter()
                        .map(|(destination, at)| (destination.as_str(), *at)),
                );
            for (target, at) in targets {
                if is_rustdoc_s(target) || is_external(target) || is_rustdoc_page(target) {
                    continue;
                }
                if let Some(why) = dead(tree, &existing, &mut anchors, path, target) {
                    findings.push(Finding {
                        path: path.to_owned(),
                        line: documentation.line(at),
                        column: 0,
                        rule: ID,
                        message: format!("links to \"{target}\": {why}, from {path}'s directory"),
                    });
                }
            }
        }
    }
    // A tree without Rust holds no comment the rule could read (D8).
    if files == 0 {
        findings.push(none_to_read(
            "Rust file beneath crates/",
            "the comments' links check",
            ID,
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, is_external, is_rustdoc_page, is_rustdoc_s};
    use crate::Tree;

    /// What the rule says of `tree`.
    fn said(tree: &Tree) -> Vec<String> {
        (RULE.check)(tree)
            .iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// Requirement: every link of a documentation comment to a path of the
    /// repository resolves from its file's directory (CONTRIBUTING §8;
    /// roadmap M3.81). Technique: one
    /// breaker per way to break it. Oracle: §8's text, and the line each
    /// link's destination is on.
    #[test]
    fn every_breaker_is_found_at_its_destination_s_line() {
        let found: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| said(&case.tree()))
            .collect();
        assert_eq!(
            found,
            [
                vec![
                    ":0 the tree holds no Rust file beneath crates/, which the comments' links \
                     check reads: a check with nothing to read holds nothing"
                ],
                vec![
                    "crates/atomos-a/src/lib.rs:1 links to \"../docs/x.md\": no such file, from \
                     crates/atomos-a/src/lib.rs's directory"
                ],
                vec![
                    "crates/atomos-a/src/lib.rs:3 links to \"../../../docs/gone.md\": no such \
                     file, from crates/atomos-a/src/lib.rs's directory"
                ],
                vec![
                    "crates/atomos-a/src/lib.rs:1 links to \"../../../docs/x.md#gone\": no such \
                     heading, from crates/atomos-a/src/lib.rs's directory"
                ],
                vec![
                    "fuzz/targets/read_a.rs:2 links to \"../../docs/gone.md\": no such file, \
                     from fuzz/targets/read_a.rs's directory"
                ],
                vec![
                    "crates/atomos-a/src/lib.rs:7 links to \"../../../docs/gone.md\": no such \
                     file, from crates/atomos-a/src/lib.rs's directory"
                ],
                vec![
                    "crates/atomos-a/src/a.rs:0 is no Rust the rule can read (line 2, column 10: \
                     cannot parse string into token stream; the compiler refuses it too)",
                    "crates/atomos-a/src/b.rs:1 links to \"gone.md\": no such file, from \
                     crates/atomos-a/src/b.rs's directory"
                ],
                vec![
                    "crates/atomos-a/src/lib.rs:1 links to \"gone.md\": no such file, from \
                     crates/atomos-a/src/lib.rs's directory",
                    "crates/atomos-a/src/lib.rs:3 links to \"also.md\": no such file, from \
                     crates/atomos-a/src/lib.rs's directory"
                ],
            ]
        );
    }

    /// Fragments of Rust that write, or seem to write, a documentation and
    /// a link: comments of each kind, attributes with escapes and a line's
    /// continuation, strings, and the brackets and words a link is made of.
    const FRAGMENTS: &[&str] = &[
        "///",
        "//!",
        "//",
        "/**",
        "/*!",
        "*/",
        "#[doc = \"",
        "#![doc = \"",
        "\"]",
        "\"",
        "\\x28",
        "\\x3a",
        "\\u{28}",
        "\\\n",
        "\\\\",
        "r#\"",
        "\"#",
        "[",
        "]",
        "(",
        ")",
        ":",
        "](",
        "]:",
        "doc",
        "docs",
        "a_doc",
        "x.md",
        "fn f() {}",
        "'",
        " ",
        "\n",
        "a",
    ];

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-24. Technique: property. Oracle: invariant.
        /// A file the rule does not lex, as its text can hold no link
        /// (`may_hold_a_link`), is one whose every documentation, lexed as
        /// the compiler lexes it, holds none (`may_link`): passing it over
        /// changes nothing the rule finds. The fragments that write an
        /// attribute hold the word `doc`, so that such a file is lexed;
        /// what an attribute's escapes write is the breakers'.
        #[test]
        fn a_file_passed_over_holds_no_documentation_with_a_link(
            parts in proptest::collection::vec(proptest::sample::select(FRAGMENTS), 0..40),
        ) {
            let text = parts.concat();
            if let (false, Ok((_, tokens))) = (
                super::may_hold_a_link(&text),
                super::lexed("a.rs", text.as_bytes(), super::ID),
            ) {
                let mut documented = Vec::new();
                super::documentations(tokens.stream(), &mut documented);
                for documentation in documented {
                    proptest::prop_assert!(
                        !super::may_link(&documentation.text),
                        "{text:?} documents {:?}",
                        documentation.text
                    );
                }
            }
        }
    }

    /// Fragments of Markdown that write, or seem to write, a link or a
    /// reference definition.
    const MARKDOWN: &[&str] = &[
        "[", "]", "(", ")", ":", "<", ">", "!", "\\", "`", "x.md", "a", " ", "\n", "\n\n", "  ",
        "# ", "> ", "- ", "|", "&#93;", "&#40;", "[^1]",
    ];

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-24. Technique: property. Oracle: invariant.
        /// A documentation without `](` and `]:` holds no inline link, no
        /// image and no reference definition as CommonMark reads it, so
        /// that not reading it as a page (`may_link`) changes nothing the
        /// rule finds.
        #[test]
        fn a_text_without_the_marks_of_a_link_holds_none(
            parts in proptest::collection::vec(proptest::sample::select(MARKDOWN), 0..40),
        ) {
            let text = parts.concat();
            if !super::may_link(&text) {
                let page = crate::markdown::read(&text);
                proptest::prop_assert!(
                    page.links
                        .iter()
                        .all(|link| link.kind != pulldown_cmark::LinkType::Inline),
                    "{text:?}: {:?}",
                    page.links
                );
                proptest::prop_assert!(page.definitions.is_empty(), "{text:?}");
            }
        }
    }

    /// Verifies: REQ-CI-24. Technique: boundary. Oracle: specification.
    /// A file is passed over unlexed only where its text can hold no link:
    /// the word `doc` alone, bounded as Rust's identifiers are -- no letter,
    /// digit or `_` beside it -- makes it read.
    #[test]
    fn a_file_is_read_where_its_text_could_hold_a_link() {
        for read in [
            "[a](b)",
            "[a]: b",
            "doc",
            "#[doc = \"\"]",
            "x(doc)",
            "\u{e9} doc",
        ] {
            assert!(super::may_hold_a_link(read), "{read}");
        }
        for passed in [
            "",
            "docs",
            "a_doc",
            "doc2",
            "[a] (b)",
            "[a] : b",
            "fn f() {}",
        ] {
            assert!(!super::may_hold_a_link(passed), "{passed}");
        }
    }

    /// Requirement: a link is told by where it goes -- rustdoc's, external,
    /// a page rustdoc writes, or a path of the repository. Technique:
    /// equivalence classes, each with its boundaries. Oracle: rustdoc's
    /// book on intra-doc links, and RFC 3986's scheme.
    #[test]
    fn a_link_is_told_by_where_it_goes() {
        for rustdoc_s in [
            "B",
            "crate::a::B",
            "::std::vec::Vec",
            "Self::f",
            "fn@run",
            "macro@m",
            "vec!",
            "f()",
            "#x",
            "a_b::C2",
            "Foo#section",
            "crate::a::B#method.run",
            "Vec<T>",
            "crate::a::B<u8, Vec<u8>>::new()",
            "m!()",
            "m![]",
            "m!{}",
        ] {
            assert!(is_rustdoc_s(rustdoc_s), "{rustdoc_s}");
        }
        for path in [
            "x.md",
            "../docs/x.md",
            "a-b",
            "docs/",
            "..",
            "a@b.md",
            "Mail@b.md",
            "Self::f.md",
            "",
            "x.md#a",
            "Vec<T",
            "Vec>T<",
            "<T>",
        ] {
            assert!(!is_rustdoc_s(path), "{path}");
        }
        for external in ["https://example.org", "mailto:a@example.org", "git+ssh:x"] {
            assert!(is_external(external), "{external}");
        }
        for local in ["x.md", "../a:b.md", "1x:y", ":x"] {
            assert!(!is_external(local), "{local}");
        }
        assert!(is_rustdoc_page("trait.X.html#method.run"));
        assert!(is_rustdoc_page("../atomos_b/index.html"));
        assert!(!is_rustdoc_page("../../docs/x.md#a.html"));
        assert!(!is_rustdoc_page("x.htm"));
    }
}
