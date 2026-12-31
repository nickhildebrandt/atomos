// SPDX-License-Identifier: Apache-2.0

//! The rules of the documents (§8, §6a, §12e, §12g, Q-355): what the brain's
//! pages, the warnings' catalogue and the standards' tables hold, each read
//! as what it is -- a page as `CommonMark` reads it, by `pulldown-cmark`, with
//! the extensions GitHub renders; a Rust file as the compiler reads it, by
//! `syn` -- in place of the expressions over lines the shell's and Python's
//! checks wrote.
//!
//! What every rule of them shares is here, or in
//! the crate's Markdown reader, `markdown`: a page read once into its headings,
//! links, references no line defines and reference definitions, each with
//! its line; GitHub's anchor of a heading; a module's source read for its
//! identifier and its hardening; and the civil day the age of a page is
//! counted in, which a rule never reads from the clock: each page's day is
//! given by [`checked`], and each look of the register of technology
//! choices by [`looks`](crate::technology_register::looks), to the CI's
//! upstream watch, which dates their items.

mod catalogue;
mod comments;
mod cut;
mod links;
mod paths;
mod runtime;
mod sections;
pub(crate) mod standards;
mod technology;

use unicode_normalization::UnicodeNormalization;

use crate::flat::{Delimiter, Stream, Token};
use crate::markdown::read;
use crate::syntax;
use crate::{Finding, Rule};

pub use cut::{Checked, PLACES as CUT_PLACES, RECHECK_DAYS, checked};

/// §8: every internal link, anchor, reference and reference definition of
/// every page resolves.
pub(crate) const LINKS: Rule = links::RULE;

/// §8: every path of the repository a hand-written page names in its code
/// is one the tree holds.
pub(crate) const PATHS: Rule = paths::RULE;

/// §8: every link of every documentation comment to a path of the
/// repository resolves from its file.
pub(crate) const COMMENT_LINKS: Rule = comments::RULE;

/// §6a: every entry of the warnings' catalogue has its page, listed, and is
/// raised; every page is an entry's.
pub(crate) const CATALOGUE: Rule = catalogue::RULE;

/// After Kea's check of its messages: every runtime entry is raised at
/// exactly one place, and every message of the journal, read from each
/// program's file of its messages, at one place at the least.
pub(crate) const RAISED_ONCE: Rule = runtime::RAISED;

/// Decision 0302: every runtime entry has its check whole.
pub(crate) const RUNTIME_CHECKS: Rule = runtime::CHECKS;

/// Q-355: the API Standard's table of rules has its form.
pub(crate) const API_STANDARD: Rule = standards::API;

/// §12g: the database standards' tables of rules have their form.
pub(crate) const DATABASE_STANDARDS: Rule = standards::DATABASE;

/// §8: every module has its page, with the nine sections, linked from the
/// index; and every runbook of the maintainers' part has the eleven
/// sections, those alone, in order (decision 0412).
pub(crate) const PAGE_SECTIONS: Rule = sections::RULE;

/// §12e: every module page in scope says how it is cut to atomos.
pub(crate) const CUT_TO_ATOMOS: Rule = cut::RULE;

/// C-TECHNOLOGY-1: the register of technology choices names every layer,
/// the records that chose each choice, the rows that carry its gaps and the
/// day it was looked at.
pub(crate) const TECHNOLOGY: Rule = technology::RULE;

/// C-TECHNOLOGY-2: a row of the register a change writes was looked at
/// within 60 days of the run.
pub(crate) const TECHNOLOGY_LOOKED: crate::ChangeRule = technology::LOOKED;

/// GitHub's anchor of a heading that says `text`, as the shell's checker
/// made it: its compatibility decomposition lowercased, every character but
/// a word's, white space and hyphens dropped, the ends trimmed, and each
/// white space -- not each run of it -- a hyphen, so that a heading with an
/// em dash between two spaces is anchored with two hyphens, as GitHub does.
pub(crate) fn anchor(text: &str) -> String {
    let kept: String = text
        .nfkd()
        .collect::<String>()
        .to_lowercase()
        .chars()
        .filter(|character| {
            character.is_alphanumeric()
                || *character == '_'
                || *character == '-'
                || character.is_whitespace()
        })
        .collect();
    kept.trim()
        .chars()
        .map(|character| {
            if character.is_whitespace() {
                '-'
            } else {
                character
            }
        })
        .collect()
}

/// What a module's source says to the rules of its page: its identifier,
/// with its line, and whether it confines a daemon it enables -- a call of
/// `systemd::harden`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Module {
    /// Its `pub const ID: ModuleId = ModuleId::new("...")`, and the line it
    /// is declared on -- or `ModuleId::builder("...")`, a builder's.
    pub(crate) id: Option<(String, usize)>,
    /// Whether its `ID` is a builder's the build facility alone runs,
    /// `ModuleId::builder`, which no image composes.
    pub(crate) builder: bool,
    /// Whether it calls `systemd::harden`, anywhere -- inside a macro's
    /// tokens too.
    pub(crate) hardens: bool,
}

/// The module source at `path`, read for `rule`: what it says to the rules
/// of its page, or the finding that it is no Rust the rule can read.
pub(crate) fn module(path: &str, bytes: &[u8], rule: &'static str) -> Result<Module, Finding> {
    let file = syntax::read(path, bytes, rule)?;
    let id = file.items.iter().find_map(|item| match item {
        syn::Item::Const(constant)
            if constant.ident == "ID" && matches!(constant.vis, syn::Visibility::Public(_)) =>
        {
            // `ModuleId::new("ssh")`: the one way a module's identity is
            // written (atomos-modulekit's `ModuleId`), and
            // `ModuleId::builder("ovmf")` a builder's.
            let syn::Expr::Call(call) = constant.expr.as_ref() else {
                return None;
            };
            let syn::Expr::Path(called) = call.func.as_ref() else {
                return None;
            };
            let named: Vec<String> = called
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            let builder = named.ends_with(&["ModuleId".to_owned(), "builder".to_owned()]);
            if !builder && !named.ends_with(&["ModuleId".to_owned(), "new".to_owned()]) {
                return None;
            }
            match call.args.first() {
                Some(syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(text),
                    ..
                })) => Some((
                    (text.value(), syntax::place(constant.ident.span()).0),
                    builder,
                )),
                _ => None,
            }
        }
        _ => None,
    });
    // The tokens again, which the syntax tree keeps no copy of: a call
    // inside a macro's is a call all the same, and a comment none.
    let (_, tokens) = syntax::lexed(path, bytes, rule)?;
    Ok(Module {
        builder: id.as_ref().is_some_and(|(_, builder)| *builder),
        id: id.map(|(id, _)| id),
        hardens: calls_harden(tokens.stream()),
    })
}

/// Whether `tokens`, a file's read flat, hold `systemd::harden(`, at any
/// depth.
fn calls_harden(tokens: Stream<'_>) -> bool {
    let tokens: Vec<Token<'_>> = tokens.into_iter().collect();
    tokens.iter().enumerate().any(|(at, token)| match token {
        Token::Group(group) => calls_harden(group.stream()),
        Token::Ident(ident) if ident == "systemd" => {
            let said: Vec<String> = tokens
                .iter()
                .skip(at + 1)
                .take(4)
                .map(ToString::to_string)
                .collect();
            said.len() == 4
                && said[..3] == [":", ":", "harden"]
                && matches!(&tokens[at + 4], Token::Group(group)
                    if group.delimiter() == Delimiter::Parenthesis)
        }
        _ => false,
    })
}

/// The finding that the tree holds no `what` -- files of a kind, read
/// wherever they are --, which `reader` reads: said at the rule's place,
/// the tree's root, as a pattern names no path a person could open; a
/// check with nothing to read holds nothing (D8).
pub(crate) fn none_to_read(what: &str, reader: &str, rule: &'static str) -> Finding {
    Finding {
        path: String::new(),
        line: 0,
        column: 0,
        rule,
        message: format!(
            "the tree holds no {what}, which {reader} reads: a check with nothing to read holds \
             nothing"
        ),
    }
}

/// The finding that `place`, which `reader` reads, is not in the tree: a
/// check with nothing to read holds nothing (D8).
pub(crate) fn missing(place: &str, reader: &str, rule: &'static str) -> Finding {
    Finding {
        path: place.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!(
            "is not there, and {reader} reads it: a check with nothing to read holds nothing"
        ),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use pulldown_cmark::{HeadingLevel, LinkType};

    use super::{anchor, module, read};
    use crate::{Set, Tree, check, of, places};

    #[test]
    fn a_heading_is_anchored_as_github_anchors_it() {
        // Partition by what the anchor drops and keeps; the oracle is the
        // shell's checker's slug.
        assert_eq!(anchor("The atomos API Standard"), "the-atomos-api-standard");
        assert_eq!(anchor("\u{a7}8 Documentation"), "8-documentation");
        assert_eq!(
            anchor("W11 \u{2014} the command line"),
            "w11--the-command-line"
        );
        assert_eq!(anchor("  Spaced  out  "), "spaced--out");
        assert_eq!(anchor("a_b-c (d)"), "a_b-c-d");
        assert_eq!(
            anchor("Caf\u{e9}"),
            "cafe",
            "decomposed, the accent dropped"
        );
        assert_eq!(anchor("\u{fb01}ne"), "fine", "a ligature decomposed");
    }

    #[test]
    fn a_page_is_read_into_its_headings_links_and_references() {
        let page = read(
            "# Title `code` *em*\n\nSee [a][page], [b][nowhere], [c][] and [d].\n\n\
             [page]: target.md\n[page]: second.md\n\n## Section\n\n[e\nf](g.md \"t\") \
             ![i](j.png) <https://example.org>\n\n```\n# not a heading [x][y]\n```\n\n\
             Setext\n------\n",
        );
        let headings: Vec<(HeadingLevel, &str)> = page
            .headings
            .iter()
            .map(|heading| (heading.level, heading.text.as_str()))
            .collect();
        assert_eq!(
            headings,
            [
                (HeadingLevel::H1, "Title code em"),
                (HeadingLevel::H2, "Section"),
                (HeadingLevel::H2, "Setext"),
            ]
        );
        let links: Vec<(&str, LinkType, usize)> = page
            .links
            .iter()
            .map(|link| {
                (
                    link.destination.as_str(),
                    link.kind,
                    page.line(link.span.end - 1),
                )
            })
            .collect();
        assert_eq!(
            links,
            [
                ("target.md", LinkType::Reference, 3),
                ("g.md", LinkType::Inline, 11),
                ("j.png", LinkType::Inline, 11),
                ("https://example.org", LinkType::Autolink, 11),
            ]
        );
        let undefined: Vec<(&str, usize)> = page
            .undefined
            .iter()
            .map(|(label, at)| (label.as_str(), page.line(*at)))
            .collect();
        assert_eq!(
            undefined,
            [("nowhere", 3), ("c", 3)],
            "never the shortcut [d]"
        );
        let definitions: Vec<(&str, usize)> = page
            .definitions
            .iter()
            .map(|(destination, at)| (destination.as_str(), page.line(*at)))
            .collect();
        assert_eq!(definitions, [("target.md", 5)], "the first of a label's");
        assert!(page.has_section("Section") && !page.has_section("Title code em"));
        assert!(page.links_to("g.md") && !page.links_to("target"));
        assert_eq!((page.line(0), page.line(1)), (1, 1));
    }

    #[test]
    fn a_link_with_an_anchor_links_to_its_file() {
        assert!(read("[a](b.md#c)\n").links_to("b.md"));
        assert!(!read("[a](b.mdx)\n").links_to("b.md"));
    }

    #[test]
    fn a_module_s_identifier_and_hardening_are_read_from_its_tokens() {
        let read =
            |text: &str| module("crates/atomos-modules/src/a.rs", text.as_bytes(), "\u{a7}0");
        let hardened = read(
            "\u{feff}//! systemd::harden(x)\npub const ID: ModuleId = ModuleId::new(\"ssh\");\n\
             fn f() { m!(crate::systemd::harden(image, &X)); }\n",
        )
        .expect("Rust");
        assert_eq!(hardened.id, Some(("ssh".to_owned(), 2)));
        assert!(hardened.hardens && !hardened.builder);
        let builder =
            read("pub const ID: ModuleId = ModuleId::builder(\"ovmf\");\n").expect("Rust");
        assert_eq!(builder.id, Some(("ovmf".to_owned(), 1)));
        assert!(builder.builder, "a builder the build facility alone runs");
        let plain = read(
            "const ID: &str = \"no\";\npub const ID: u8 = 1;\npub const ID: ModuleId = ModuleId::new(NAME);\n\
             pub const ID: ModuleId = other(\"no\"); pub const ID: ModuleId = (make)(\"no\");\n\
             pub const ID: ModuleId = ModuleId::new(\"time\");\n\
             fn f() { systemd::harden; systemd::harden[0]; systemd::hardened(x); systemd::h; }\n\
             fn g() { systemd }\n",
        )
        .expect("Rust");
        assert_eq!(
            plain.id,
            Some(("time".to_owned(), 5)),
            "the first public one written as a module's identity is"
        );
        assert!(!plain.hardens);
        assert_eq!(read("fn f() {}").expect("Rust").id, None);
        let refused = read("fn (").expect_err("no Rust");
        assert!(refused.message.starts_with("is no Rust the rule can read"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_page_or_source_is_read_without_a_panic(
            text in ".{0,400}",
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            // The invariant: every rule of the documents finds or passes,
            // and names a file of the tree or a place it reads.
            let mut tree = Tree::new();
            let paths = [
                "a.md",
                "docs/modules/ssh.md",
                "docs/modules/README.md",
                "docs/upkeep/README.md",
                "docs/upkeep/sources.md",
                "docs/api/standard.md",
                "docs/database/design.md",
                "docs/database/access.md",
                "docs/warnings/README.md",
                "crates/atomos-modules/src/ssh.rs",
                "crates/atomos-config/src/warnings/security.rs",
            ];
            for path in paths {
                tree.insert(path, text.as_bytes());
            }
            tree.insert("docs/database/review.md", bytes);
            // The entries every page is reached from (C-DOCS-1), so that a
            // finding of the reach is of a page of the tree.
            tree.insert("docs/README.md", "# atomos\n");
            tree.insert("manual/src/SUMMARY.md", "# Summary\n");
            let docs = of(Set::Docs);
            for finding in check(&docs, &tree, crate::Scope::Whole) {
                prop_assert!(
                    tree.file(&finding.path).is_some() || places(&docs).contains(&finding.path.as_str()),
                    "{finding}"
                );
            }
        }
    }
}
