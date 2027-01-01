// SPDX-License-Identifier: Apache-2.0

//! atomos-manual-build's one reading of a style sheet: every rule of a
//! sheet, its comments left out, with its selector, its declarations by
//! their properties' names, and the blocks it lies within; and every
//! `url()` and `@import` a sheet loads. The manual's theme
//! (`manual::theme`) and the site's sheet (`site::stylesheet`) are held to
//! their rules through it, and the manual's links (`manual::links`) follow
//! what a sheet loads by it; no other reader of a style sheet is written in
//! this crate. Beyond it, the desktop test kit cuts libadwaita's sheets
//! into their rules for the look's record (`atomos-desktop-testkit`'s
//! `reference`, which leaves with GTK), and a conformance rule reads the
//! crates' sheets for their transitions (`atomos-conformance`'s `motion`).
//! The look of atomos's own programs is `atomos-style`'s typed values, read
//! from no sheet at all.

use std::collections::BTreeMap;

/// A rule of a style sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    /// The preludes of the blocks it lies within, the outermost first: an
    /// at-rule's (`@media (prefers-reduced-motion: no-preference)`), or a
    /// rule's it is nested in.
    pub(crate) within: Vec<String>,
    /// Its selector, or the at-rule it is (`@view-transition`), as
    /// written.
    pub(crate) selector: String,
    /// Its declarations, each by its property's name, as written.
    pub(crate) declarations: BTreeMap<String, String>,
}

/// Every rule of a style sheet, its comments left out, in the sheet's
/// order. A rule within a rule -- a media query's -- is read as its own,
/// the outer one's prelude in its [`Rule::within`]. A block left open is
/// closed by the sheet's end, as CSS's error recovery closes it (CSS Syntax
/// Module Level 3, section 5), so a browser applies it and so is it read.
pub(crate) fn rules(stylesheet: &str) -> Vec<Rule> {
    let sheet = uncommented(stylesheet);
    let mut found = Vec::new();
    let mut within: Vec<String> = Vec::new();
    let mut rest = sheet.as_str();
    while let Some(open) = rest.find('{') {
        let before = &rest[..open];
        // Each brace closed before this rule's prelude closes a block it
        // was within.
        within.truncate(within.len().saturating_sub(before.matches('}').count()));
        let selector = before
            .rsplit(['{', '}', ';'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        let after = &rest[open + 1..];
        let inner = after.find('{');
        let (block, next) = match after.find('}') {
            Some(close) if inner.is_none_or(|inner| close < inner) => {
                (&after[..close], &after[close + 1..])
            }
            // A block that opens another before it closes, or that is never
            // closed: the outer one holds rules, and each is read in turn
            // within it.
            _ if inner.is_some() => {
                within.push(selector);
                rest = after;
                continue;
            }
            // The last block, left open: the sheet's end closes it.
            _ => (after, ""),
        };
        rest = next;
        let declarations = block
            .split(';')
            .filter_map(|declaration| {
                let (name, value) = declaration.split_once(':')?;
                Some((name.trim().to_owned(), value.trim().to_owned()))
            })
            .collect();
        found.push(Rule {
            within: within.clone(),
            selector,
            declarations,
        });
    }
    found
}

/// The style sheet without its comments: a comment ends at the first
/// `*/` after its opening `/*`, so `/*/` opens one and closes none, and a
/// comment left open ends the sheet.
pub(crate) fn uncommented(stylesheet: &str) -> String {
    let mut kept = String::with_capacity(stylesheet.len());
    let mut rest = stylesheet;
    while let Some(start) = rest.find("/*") {
        kept.push_str(&rest[..start]);
        rest = rest[start + 2..]
            .find("*/")
            .map_or("", |end| &rest[start + 2 + end + 2..]);
    }
    kept.push_str(rest);
    kept
}

/// Every `url()` and `@import` of a style sheet, its comments left out:
/// the `url()`s in their order, in any case and with or without quotes,
/// then each `@import` that names its sheet in quotes.
pub(crate) fn urls(stylesheet: &str) -> Vec<String> {
    let text = uncommented(stylesheet);
    let unquoted = |link: &str| {
        link.trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .trim()
            .to_owned()
    };
    let lower = text.to_ascii_lowercase();
    let mut found = Vec::new();
    for (at, _) in lower.match_indices("url(") {
        let inner = &text[at + "url(".len()..];
        let link = inner.find(')').map_or(inner, |end| &inner[..end]);
        found.push(unquoted(link));
    }
    for (at, _) in lower.match_indices("@import") {
        let after = text[at + "@import".len()..].trim_start();
        if let Some(quote) = after.chars().next().filter(|c| *c == '"' || *c == '\'') {
            let inner = &after[1..];
            let link = inner.find(quote).map_or(inner, |end| &inner[..end]);
            found.push(link.to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{Rule, rules, uncommented, urls};

    /// Verifies: M22.505. Technique: partition. Oracle: specification (a comment
    /// closed, one left open, none).
    #[test]
    fn comments_are_read_as_nothing_and_an_unclosed_one_ends_the_sheet() {
        assert_eq!(uncommented("a /* b { } */ c"), "a  c");
        // `/*/` opens a comment and does not close it.
        assert_eq!(uncommented("a /*/ .x { --y: z } */ c"), "a  c");
        assert_eq!(uncommented("a /**/ b"), "a  b");
        assert_eq!(uncommented("a /* b"), "a ");
        assert_eq!(uncommented("a"), "a");
    }

    /// The selector and the count of declarations of each rule `sheet` has.
    fn read(sheet: &str) -> Vec<(String, usize)> {
        rules(sheet)
            .into_iter()
            .map(|rule| (rule.selector, rule.declarations.len()))
            .collect()
    }

    /// Verifies: M22.505. Technique: partition. Oracle: specification (a rule in a
    /// media query, one beside it, one left open, which the sheet's end
    /// closes as CSS Syntax section 5 does).
    #[test]
    fn a_rule_in_a_media_query_is_read_as_its_own_and_an_unclosed_one_as_closed() {
        let sheet = "@media (max-width: 10px) { .a { --x: #fff; } }\n.b { --y: #000; color: red }";
        let owned = |pairs: &[(&str, usize)]| -> Vec<(String, usize)> {
            pairs
                .iter()
                .map(|(selector, count)| ((*selector).to_owned(), *count))
                .collect()
        };
        assert_eq!(read(sheet), owned(&[(".a", 1), (".b", 2)]));
        assert_eq!(
            read(&format!("{sheet}\n.c {{ --z")),
            owned(&[(".a", 1), (".b", 2), (".c", 0)])
        );
        assert_eq!(
            read(&format!("{sheet}\n.c {{ --z: 1")),
            owned(&[(".a", 1), (".b", 2), (".c", 1)])
        );
        // An outer block left open around a rule: the rule lies within it.
        assert_eq!(
            rules("@media print { .d { color: red;"),
            [Rule {
                within: vec!["@media print".to_owned()],
                selector: ".d".to_owned(),
                declarations: [("color".to_owned(), "red".to_owned())].into(),
            }]
        );
    }

    /// Verifies: M22.505. Technique: partition. Oracle: specification (two blocks
    /// nested, one closed, a rule after both; a statement before them).
    #[test]
    fn a_rule_knows_the_at_rules_it_lies_within_and_leaves_them_as_they_close() {
        let read = rules(
            "@import url(x.css); @media screen { @supports (color: red) { .a { color: red; } } \
             .b { color: blue; } }\n.c { color: green; }",
        );
        let within: Vec<(&str, Vec<&str>)> = read
            .iter()
            .map(
                |Rule {
                     within, selector, ..
                 }| {
                    (
                        selector.as_str(),
                        within.iter().map(String::as_str).collect(),
                    )
                },
            )
            .collect();
        assert_eq!(
            within,
            [
                (".a", vec!["@media screen", "@supports (color: red)"]),
                (".b", vec!["@media screen"]),
                (".c", vec![]),
            ]
        );
    }

    /// Verifies: M22.505. Technique: partition. Oracle: specification
    /// (urls in any case and quotes, imports quoted or not, a commented
    /// one, a comment left open, a url left open).
    #[test]
    fn a_style_sheet_s_urls_and_imports_are_read_and_its_comments_are_not() {
        assert_eq!(
            urls(
                "@import \"base.css\";\n@IMPORT url('print.css') print;\n/* url(gone.woff) */\n\
                 @font-face { src: URL( \"fonts/a.woff2\" ) format(\"woff2\"), url(b.woff); }\n\
                 a { background: url(data:image/png;base64,AAAA) } @import 'last.css'"
            ),
            [
                "print.css",
                "fonts/a.woff2",
                "b.woff",
                "data:image/png;base64,AAAA",
                "base.css",
                "last.css"
            ]
        );
        assert_eq!(urls("/* never closed url(x.css)"), Vec::<String>::new());
        assert_eq!(urls("@import nothing quoted;"), Vec::<String>::new());
        assert_eq!(urls("a { background: url(open"), ["open"]);
        assert_eq!(
            urls("/*/ url(hidden.css) */ a { mask: url(m.svg) }"),
            ["m.svg"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.505. Technique: property. Oracle: invariant (any
        /// text at all is read to its end).
        #[test]
        fn any_style_sheet_whatever_it_holds_is_read_without_a_panic(css in any::<String>()) {
            let _ = urls(&css);
        }

        /// Verifies: M22.505. Technique: property. Oracle: specification
        /// (a url read whatever its keyword's case and its quotes).
        #[test]
        fn a_style_sheet_s_urls_are_read_whatever_their_case_and_quotes(
            link in "[a-z0-9/._-]{1,24}", quote in "[\"']?", keyword in "(url|URL|Url)"
        ) {
            let sheet = format!("a {{ background: {keyword}({quote}{link}{quote}) }}");
            prop_assert_eq!(urls(&sheet), [link]);
        }

        /// Verifies: M22.505. Technique: property. Oracle: invariant (any
        /// text is read to its end, and no rule lies within more blocks
        /// than the text opens).
        #[test]
        fn any_text_is_read_and_a_rule_lies_within_no_more_blocks_than_open(sheet in ".{0,200}") {
            let opened = sheet.matches('{').count();
            for rule in rules(&sheet) {
                prop_assert!(rule.within.len() <= opened);
            }
        }
    }
}
