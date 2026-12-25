// SPDX-License-Identifier: Apache-2.0

//! §5d rule 16: a value is bound as the word for what it is -- an error as
//! `error`, a `String` reason passed on as a message as `why` -- and
//! nothing, an error or anything else, as `e` or `err`.
//!
//! The rule reads every Rust file of the workspace's crates and of the
//! fuzz project's targets, tests included, as the compiler lexes it: a
//! name is an identifier token, never a word in a comment or the inside of
//! a literal, but an inline argument of a format string -- `"{e}"`,
//! `"{err:?}"` -- is the binding it prints, and is read in every string
//! literal but a documentation's. Another item's field or method (`.err()`,
//! `key.e()`), a path into an item (`Result::err`) and a lifetime (`'e`)
//! are no bindings.
//!
//! Clippy's `disallowed-names` would hold the product's bindings at compile
//! time (measurement 0182 §5), but it passes over every `#[test]` function
//! and `#[cfg(test)]` module by its own design, which no setting changes
//! (measured on clippy 0.1.100, 2026-12-23): the rule would hold less than
//! it does. So it stays a rule of the tree, which reads the tests too.

use std::collections::BTreeSet;

use proc_macro2::{Spacing, TokenTree};

use crate::syntax::{is_rust, lexed};
use crate::unsafety::{attribute, links};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ERROR-2";

/// Where the repository's Rust is.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// The names no value is bound as.
const NAMES: [&str; 2] = ["e", "err"];

/// The rule.
pub(crate) const BINDINGS: Rule = Rule {
    id: ID,
    statement: "a value is bound as the word for what it is: an error as error, a reason as why, \
                nothing as e or err",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): every binding of the repository's Rust is
    // named by a word, the form §5d rule 16 writes.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an error bound as e in a match, and printed inline",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f() {\n    match g() {\n        Err(e) => println\u{21}(\"\u{7b}e}\"),\n        Ok(_) => {}\n    }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "binds a value as e:",
            }]),
        },
        Breaker {
            name: "a closure's argument bound as err in a test",
            files: &[(
                "crates/atomos-a/tests/plan.rs",
                "#[test]\nfn a_plan_is_read() {\n    let _ = g().map_err(|err| err);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/plan.rs",
                line: 3,
                says: "binds a value as err:",
            }]),
        },
        Breaker {
            name: "a format string's inline argument alone",
            files: &[(
                "fuzz/targets/read_plan.rs",
                "fn f(error: u8) { let _ = format!(\"\u{7b}err:?} and \u{7b}e}\", err = error, e = error); }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "fuzz/targets/read_plan.rs",
                    line: 1,
                    says: "binds a value as err:",
                },
                Expected {
                    path: "fuzz/targets/read_plan.rs",
                    line: 1,
                    says: "binds a value as e:",
                },
            ]),
        },
        Breaker {
            name: "a file that does not lex",
            files: &[("crates/atomos-a/src/lib.rs", "fn f() { \"open }\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "fields, methods, paths, lifetimes, words in comments and literals",
        files: &[(
            "crates/atomos-a/src/lib.rs",
            "/// The \u{7b}e} of a key, its exponent: `e`.\nstruct K<'e> { exponent: &'e u8 }\n\
             fn f(key: &K<'_>, result: Result<u8, u8>) -> u8 {\n    \
             // e and err, said in a comment.\n    let _ = result.err();\n    \
             let _ = Result::<u8, u8>::err;\n    let _ = 'e';\n    \
             let _ = \"e, err, {{e}} and {error}\";\n    let _ = 1e5;\n    *key.e\n}\n",
        )],
        links: &[],
    }]),
};

/// The rule's findings in `tree`: each binding once per line.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = links(tree, PLACES, ID);
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) {
            continue;
        }
        match lexed(path, bytes, ID) {
            Err(finding) => findings.push(finding),
            Ok((_, tokens)) => {
                let mut bound: BTreeSet<(usize, &'static str, usize)> = BTreeSet::new();
                let mut open: Vec<(Vec<TokenTree>, bool)> =
                    vec![(tokens.into_iter().collect(), false)];
                while let Some((stream, documentation)) = open.pop() {
                    read(&stream, documentation, &mut open, &mut bound);
                }
                // One finding per line and name, at its first column.
                let mut said: BTreeSet<(usize, &str)> = BTreeSet::new();
                for (line, name, column) in bound {
                    if said.insert((line, name)) {
                        findings.push(Finding {
                            path: path.to_owned(),
                            line,
                            column,
                            rule: ID,
                            message: format!(
                                "binds a value as {name}: bind an error as error, a reason \
                                 passed on as text as why, and anything else as the word for \
                                 what it is"
                            ),
                        });
                    }
                }
            }
        }
    }
    findings
}

/// The bindings of one stream of tokens, `documentation` where it is a
/// documentation's attribute, whose literals are prose; each group within
/// it put on `open` to be read in turn, without recursing.
fn read(
    stream: &[TokenTree],
    documentation: bool,
    open: &mut Vec<(Vec<TokenTree>, bool)>,
    bound: &mut BTreeSet<(usize, &'static str, usize)>,
) {
    let mut at = 0;
    while at < stream.len() {
        // An attribute: its tokens read as a documentation's where it is
        // one, `doc = "..."`, which a `///` comment is.
        if let Some((inner, body)) = attribute(stream, at) {
            let prose = matches!(body.first(), Some(TokenTree::Ident(word)) if word == "doc");
            open.push((body, prose));
            at += if inner { 3 } else { 2 };
            continue;
        }
        match &stream[at] {
            TokenTree::Group(group) => {
                open.push((group.stream().into_iter().collect(), documentation));
            }
            TokenTree::Ident(word) => {
                let text = word.to_string();
                let name = text.strip_prefix("r#").unwrap_or(&text);
                if let Some(name) = NAMES.iter().find(|bound| **bound == name)
                    && !follows_a_dot_a_path_or_a_quote(stream, at)
                {
                    let start = word.span().start();
                    bound.insert((start.line, name, start.column + 1));
                }
            }
            TokenTree::Literal(literal) if !documentation => {
                arguments(literal, bound);
            }
            TokenTree::Literal(_) | TokenTree::Punct(_) => {}
        }
        at += 1;
    }
}

/// Whether the identifier at `at` of `stream` follows a `.` -- a field, a
/// method or a range's end --, a path's `::`, or the quote of a lifetime.
fn follows_a_dot_a_path_or_a_quote(stream: &[TokenTree], at: usize) -> bool {
    let before = |back: usize| at.checked_sub(back).and_then(|index| stream.get(index));
    match before(1) {
        Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), '.' | '\'') => true,
        Some(TokenTree::Punct(punct)) if punct.as_char() == ':' => matches!(
            before(2),
            Some(TokenTree::Punct(first)) if first.as_char() == ':' && first.spacing() == Spacing::Joint
        ),
        _ => false,
    }
}

/// The inline arguments `{e` and `{err` of a string literal -- followed by
/// `}` or a format's `:`, and not by an escaped brace before them -- each
/// at its line.
fn arguments(literal: &proc_macro2::Literal, bound: &mut BTreeSet<(usize, &'static str, usize)>) {
    let text = literal.to_string();
    // A string's literal: one that ends in a quote, its prefix and its
    // hashes aside; a character's or a number's holds no argument.
    let is_string = text.trim_end_matches('#').ends_with('"');
    if !is_string {
        return;
    }
    let start = literal.span().start();
    let bytes = text.as_bytes();
    for (index, _) in text.match_indices('{') {
        if index > 0 && bytes[index - 1] == b'{' {
            continue;
        }
        let rest = &text[index + 1..];
        for name in NAMES {
            if rest
                .strip_prefix(name)
                .is_some_and(|after| after.starts_with([':', '}']))
            {
                // The name's place: after the brace, on the literal's own
                // line or on one of its own.
                let before = &text[..index];
                let place = match before.rfind('\n') {
                    None => (start.line, start.column + index + 2),
                    Some(newline) => (
                        start.line + before.matches('\n').count(),
                        index - newline + 1,
                    ),
                };
                bound.insert((place.0, name, place.1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BINDINGS, check};
    use crate::Tree;

    /// The places a tree of one file `text` at `path` is found at.
    fn found(path: &str, text: &str) -> Vec<(usize, usize, String)> {
        let mut tree = Tree::new();
        tree.insert(path, text);
        check(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.message))
            .collect()
    }

    /// Verifies: REQ-CI-42. Technique: partition (a pattern's binding, a
    /// closure's, a `let`'s, a raw identifier, a format argument in a
    /// normal, a raw and a byte string, one over lines). Oracle:
    /// specification -- §5d rule 16; the legacy check's findings.
    #[test]
    fn each_binding_and_inline_argument_is_said_at_its_line_and_column() {
        let text = "fn f() {\n    let e = 1;\n    let r#err = 2;\n    g(|err| err);\n    \
                    let _ = r#\"\u{7b}e}\"#;\n    let _ = b\"\u{7b}err}\";\n    let _ = \"a\n\u{7b}e:?} b\";\n}\n";
        let places: Vec<(usize, usize)> = found("crates/atomos-a/src/lib.rs", text)
            .into_iter()
            .map(|(line, column, _)| (line, column))
            .collect();
        assert_eq!(places, [(2, 9), (3, 9), (4, 8), (5, 17), (6, 16), (8, 2)]);
    }

    /// Verifies: REQ-CI-42. Technique: fault-injection. Oracle:
    /// specification -- a Rust file that is a link is read by nothing, and
    /// is a finding.
    #[test]
    fn a_rust_file_that_is_a_link_is_a_finding() {
        let mut tree = Tree::new();
        tree.insert_link("crates/atomos-a/src/lib.rs");
        let found = check(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.starts_with("is a symbolic link"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (what is no binding).
    /// Oracle: specification -- a field, a method, a path, a lifetime, a
    /// word in a comment, a documentation or a literal binds nothing.
    #[test]
    fn fields_methods_paths_lifetimes_and_prose_bind_nothing() {
        for passer in BINDINGS.passers.all() {
            assert_eq!(check(&passer.tree()), [], "{}", passer.name);
        }
        assert_eq!(
            found(
                "crates/atomos-a/src/lib.rs",
                "#[doc = \"\u{7b}e}\"]\n#[error(\"\u{7b}err}\")]\nstruct S;\nfn f() { 0..e; x . e; }\n"
            )
            .into_iter()
            .map(|(line, _, _)| line)
            .collect::<Vec<_>>(),
            [2]
        );
    }

    /// Verifies: REQ-CI-42. Technique: boundary (two of one name on one
    /// line; a file that is no Rust of the places). Oracle: specification
    /// -- one finding per line and name.
    #[test]
    fn a_line_is_said_once_for_each_name_it_binds() {
        let said = found(
            "crates/atomos-a/src/lib.rs",
            "fn f() { let (e, err) = (g(|e| e), 1); }\n",
        );
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[0].2.starts_with("binds a value as e: "),
            "{}",
            said[0].2
        );
        assert_eq!(found("crates/atomos-a/README.md", "let e = 1;"), []);
        let unread = found("crates/atomos-a/src/lib.rs", "fn f() { ) }");
        assert!(
            unread[0].2.starts_with("is no Rust the rule can read"),
            "{unread:?}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic (a word written in a
        /// comment or a character literal around the code). Oracle:
        /// invariant -- prose and literals never move the findings.
        #[test]
        fn words_in_comments_never_move_the_findings(words in "[a-z ]{0,40}") {
            let code = "fn binds_a_short_name() { let e = 1; }\n";
            let plain = found("crates/atomos-a/src/lib.rs", code);
            let commented = found(
                "crates/atomos-a/src/lib.rs",
                &format!("// {words} e err\n/* {words} */\n{code}"),
            );
            prop_assert_eq!(plain.len(), commented.len());
            prop_assert_eq!(plain[0].0 + 2, commented[0].0);
        }
    }
}
