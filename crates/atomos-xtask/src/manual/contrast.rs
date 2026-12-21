// SPDX-License-Identifier: Apache-2.0

//! The theme's colours held to WCAG 2.2 AA: each colour text is read in
//! against the colour it is read on, a contrast ratio of 4.5 or more
//! (success criterion 1.4.3), and an icon, a control a reader has to see,
//! 3 or more (1.4.11).
//!
//! The palettes are read from `theme/atomos.css` as written: each rule whose
//! block sets `--bg` is one palette, its colours the custom properties it
//! sets as `#rrggbb`. The ratio is WCAG's: the relative luminance of each
//! colour from its sRGB components, `(L1 + 0.05) / (L2 + 0.05)`.

use std::collections::BTreeMap;

/// The theme's stylesheet, from the manual's directory.
pub(super) const STYLESHEET: &str = "theme/atomos.css";

/// Text read on a background: the ratio 1.4.3 asks of normal text.
const TEXT: f64 = 4.5;

/// An icon or a control's border: the ratio 1.4.11 asks.
const NOT_TEXT: f64 = 3.0;

/// Each colour that is read, the colour it is read on, and the ratio it
/// needs: the text on every background it is set on -- a page, a quote, a
/// table's rows, a block of code -- and every token of code on code.
const PAIRS: [(&str, &str, f64); 39] = [
    ("--fg", "--bg", TEXT),
    ("--links", "--bg", TEXT),
    ("--inline-code-color", "--bg", TEXT),
    ("--fg", "--quote-bg", TEXT),
    ("--links", "--quote-bg", TEXT),
    ("--inline-code-color", "--quote-bg", TEXT),
    ("--fg", "--table-header-bg", TEXT),
    ("--links", "--table-header-bg", TEXT),
    ("--inline-code-color", "--table-header-bg", TEXT),
    ("--fg", "--table-alternate-bg", TEXT),
    ("--links", "--table-alternate-bg", TEXT),
    ("--inline-code-color", "--table-alternate-bg", TEXT),
    ("--fg", "--search-mark-bg", TEXT),
    ("--sidebar-fg", "--sidebar-bg", TEXT),
    ("--sidebar-active", "--sidebar-bg", TEXT),
    ("--sidebar-non-existant", "--sidebar-bg", TEXT),
    ("--searchbar-fg", "--searchbar-bg", TEXT),
    ("--searchresults-header-fg", "--bg", TEXT),
    ("--fg", "--searchresults-li-bg", TEXT),
    ("--links", "--searchresults-li-bg", TEXT),
    ("--fg", "--theme-popup-bg", TEXT),
    ("--fg", "--theme-hover", TEXT),
    ("--blockquote-note-color", "--bg", TEXT),
    ("--blockquote-tip-color", "--bg", TEXT),
    ("--blockquote-important-color", "--bg", TEXT),
    ("--blockquote-warning-color", "--bg", TEXT),
    ("--blockquote-caution-color", "--bg", TEXT),
    ("--code-fg", "--code-bg", TEXT),
    ("--code-comment", "--code-bg", TEXT),
    ("--code-variable", "--code-bg", TEXT),
    ("--code-number", "--code-bg", TEXT),
    ("--code-string", "--code-bg", TEXT),
    ("--code-title", "--code-bg", TEXT),
    ("--code-keyword", "--code-bg", TEXT),
    ("--code-addition", "--code-bg", TEXT),
    ("--code-deletion", "--code-bg", TEXT),
    ("--icons", "--bg", NOT_TEXT),
    ("--icons-hover", "--bg", NOT_TEXT),
    ("--searchbar-border-color", "--searchbar-bg", NOT_TEXT),
];

/// mdBook's highlighting sheets, which it switches between by the theme
/// the reader picks: each replaced by one of the manual's own that colours
/// nothing, so that the code's colours are the palette's.
pub(super) const HIGHLIGHTING: [&str; 3] = [
    "theme/highlight.css",
    "theme/tomorrow-night.css",
    "theme/ayu-highlight.css",
];

/// What is wrong with the highlighting sheets, `sheets` each by its path
/// with its text where it is there: one missing, which would leave mdBook's
/// colours in, or one that sets a colour of its own.
pub(super) fn highlighting(sheets: &[(&str, Option<String>)]) -> Vec<String> {
    sheets
        .iter()
        .filter_map(|(path, text)| match text {
            None => Some(format!(
                "{path} is not there, and mdBook colours the code with its own in its place: \
                 an empty one keeps the palette's"
            )),
            Some(text) => uncommented(text)
                .contains(':')
                .then(|| format!("{path} sets something; the code's colours are {STYLESHEET}'s")),
        })
        .collect()
}

/// Every pair of a palette below the ratio it needs, and every colour a
/// pair needs that a palette does not set, a line each.
pub(super) fn faults(stylesheet: &str) -> Vec<String> {
    let palettes = palettes(stylesheet);
    if palettes.is_empty() {
        return vec![format!("{STYLESHEET} sets no palette: no rule sets --bg")];
    }
    let mut found = Vec::new();
    for (selector, colours) in &palettes {
        for (text, background, needed) in PAIRS {
            let (Some(&one), Some(&two)) = (colours.get(text), colours.get(background)) else {
                found.push(format!(
                    "{STYLESHEET}: `{selector}` sets no {text} or {background} as #rrggbb"
                ));
                continue;
            };
            let ratio = ratio(one, two);
            if ratio < needed {
                found.push(format!(
                    "{STYLESHEET}: `{selector}` has {text} on {background} at {ratio:.2}:1, \
                     and WCAG 2.2 AA asks {needed}:1"
                ));
            }
        }
    }
    found
}

/// Every rule that sets `--bg`, by its selector, with the colours it sets.
fn palettes(stylesheet: &str) -> Vec<(String, BTreeMap<String, [u8; 3]>)> {
    let sheet = uncommented(stylesheet);
    let mut found = Vec::new();
    let mut rest = sheet.as_str();
    while let Some(open) = rest.find('{') {
        let selector = rest[..open].trim().to_owned();
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        let block = &rest[open + 1..open + close];
        rest = &rest[open + close + 1..];
        let colours: BTreeMap<String, [u8; 3]> = block
            .split(';')
            .filter_map(|declaration| {
                let (name, value) = declaration.split_once(':')?;
                let name = name.trim();
                name.starts_with("--")
                    .then(|| Some((name.to_owned(), colour(value.trim())?)))
                    .flatten()
            })
            .collect();
        if colours.contains_key("--bg") {
            found.push((selector, colours));
        }
    }
    found
}

/// The stylesheet without its comments.
pub(crate) fn uncommented(stylesheet: &str) -> String {
    let mut kept = String::new();
    let mut rest = stylesheet;
    while let Some(start) = rest.find("/*") {
        kept.push_str(&rest[..start]);
        rest = rest[start..]
            .find("*/")
            .map_or("", |end| &rest[start + end + 2..]);
    }
    kept.push_str(rest);
    kept
}

/// A colour written `#rrggbb`.
pub(crate) fn colour(value: &str) -> Option<[u8; 3]> {
    let hex = value.strip_prefix('#')?;
    if hex.len() != 6 || !hex.is_ascii() {
        return None;
    }
    let component = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).ok();
    Some([component(0)?, component(2)?, component(4)?])
}

/// WCAG's relative luminance of an sRGB colour.
fn luminance(colour: [u8; 3]) -> f64 {
    let [red, green, blue] = colour.map(|component| {
        let channel = f64::from(component) / 255.0;
        if channel <= 0.040_45 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

/// WCAG's contrast ratio of two colours, the lighter's over the darker's.
pub(crate) fn ratio(one: [u8; 3], two: [u8; 3]) -> f64 {
    let (one, two) = (luminance(one), luminance(two));
    (one.max(two) + 0.05) / (one.min(two) + 0.05)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::{any, prop_assert, proptest};

    use super::{
        HIGHLIGHTING, PAIRS, TEXT, colour, faults, highlighting, palettes, ratio, uncommented,
    };

    /// A palette setting every colour of the pairs: black on white, which
    /// every pair passes.
    fn palette(selector: &str, changed: &[(&str, &str)]) -> String {
        let mut names: Vec<&str> = PAIRS
            .iter()
            .flat_map(|(one, two, _)| [*one, *two])
            .collect();
        names.sort_unstable();
        names.dedup();
        let mut block = format!("{selector} {{\n");
        for name in names {
            let value = changed
                .iter()
                .find(|(changed, _)| *changed == name)
                .map_or_else(
                    || {
                        if PAIRS.iter().any(|(_, background, _)| *background == name) {
                            "#ffffff"
                        } else {
                            "#000000"
                        }
                    },
                    |(_, value)| value,
                );
            writeln!(block, "    {name}: {value};").expect("a string takes it");
        }
        block.push_str("}\n");
        block
    }

    #[test]
    fn the_ratio_is_wcags_twenty_one_for_black_on_white_and_one_for_a_colour_on_itself() {
        assert!((ratio([0, 0, 0], [255, 255, 255]) - 21.0).abs() < 1e-9);
        assert!((ratio([255, 255, 255], [0, 0, 0]) - 21.0).abs() < 1e-9);
        assert!((ratio([118, 118, 118], [118, 118, 118]) - 1.0).abs() < 1e-9);
        // #767676 on white: 4.54:1, the grey commonly cited as the lightest
        // that passes, and #777777 the first that does not.
        assert!(ratio([0x76, 0x76, 0x76], [255, 255, 255]) >= TEXT);
        assert!(ratio([0x77, 0x77, 0x77], [255, 255, 255]) < TEXT);
    }

    #[test]
    fn a_colour_is_read_only_as_six_hexadecimal_digits() {
        assert_eq!(colour("#0b5394"), Some([0x0b, 0x53, 0x94]));
        assert_eq!(colour("#fff"), None);
        assert_eq!(colour("0b5394"), None);
        assert_eq!(colour("#0b539g"), None);
        assert_eq!(colour("#0b53\u{e9}"), None);
        assert_eq!(colour("rgba(0, 0, 0, 0.4)"), None);
    }

    #[test]
    fn comments_are_read_as_nothing_and_an_unclosed_one_ends_the_sheet() {
        assert_eq!(uncommented("a /* b { } */ c"), "a  c");
        assert_eq!(uncommented("a /* b"), "a ");
        assert_eq!(uncommented("a"), "a");
    }

    #[test]
    fn the_themes_own_palettes_pass_every_pair() {
        let stylesheet = include_str!("../../../../manual/theme/atomos.css");
        assert_eq!(palettes(stylesheet).len(), 2);
        assert_eq!(faults(stylesheet), Vec::<String>::new());
    }

    #[test]
    fn the_manual_s_highlighting_sheets_colour_nothing_and_a_missing_or_colouring_one_is_named() {
        let root = std::path::Path::new(crate::manual::SOURCE);
        let own: Vec<(&str, Option<String>)> = HIGHLIGHTING
            .iter()
            .map(|path| (*path, std::fs::read_to_string(root.join(path)).ok()))
            .collect();
        assert_eq!(highlighting(&own), Vec::<String>::new());
        assert_eq!(
            highlighting(&[
                ("theme/highlight.css", None),
                (
                    "theme/ayu-highlight.css",
                    Some("/* a: b */ .hljs-comment { color: #5c6773 }".into())
                ),
            ]),
            [
                "theme/highlight.css is not there, and mdBook colours the code with its own in \
                 its place: an empty one keeps the palette's",
                "theme/ayu-highlight.css sets something; the code's colours are \
                 theme/atomos.css's",
            ]
        );
    }

    #[test]
    fn ayu_s_own_comment_colour_is_below_what_the_manual_asks() {
        // What the review found, and why mdBook's sheets are replaced:
        // ayu-highlight.css's comments, #5c6773 on #191f26.
        assert!(ratio([0x5c, 0x67, 0x73], [0x19, 0x1f, 0x26]) < TEXT);
    }

    #[test]
    fn a_pair_below_its_ratio_and_a_colour_not_set_are_each_named() {
        let sheet = palette(".light", &[("--links", "#8cc4ff")])
            + &palette(".dark", &[("--icons", "#eeeeee")])
            + ".plain { color: red; }\n";
        assert_eq!(
            faults(&sheet),
            [
                "theme/atomos.css: `.light` has --links on --bg at 1.83:1, and WCAG 2.2 AA asks 4.5:1",
                "theme/atomos.css: `.light` has --links on --quote-bg at 1.83:1, and WCAG 2.2 AA \
                 asks 4.5:1",
                "theme/atomos.css: `.light` has --links on --table-header-bg at 1.83:1, and WCAG \
                 2.2 AA asks 4.5:1",
                "theme/atomos.css: `.light` has --links on --table-alternate-bg at 1.83:1, and \
                 WCAG 2.2 AA asks 4.5:1",
                "theme/atomos.css: `.light` has --links on --searchresults-li-bg at 1.83:1, and \
                 WCAG 2.2 AA asks 4.5:1",
                "theme/atomos.css: `.dark` has --icons on --bg at 1.16:1, and WCAG 2.2 AA asks 3:1",
            ]
        );
        let unset = faults(&palette(".light", &[("--fg", "inherit")]));
        assert_eq!(unset.len(), 8, "{unset:#?}");
        assert_eq!(
            unset[0],
            "theme/atomos.css: `.light` sets no --fg or --bg as #rrggbb"
        );
        assert_eq!(
            faults(".a { color: red; }"),
            ["theme/atomos.css sets no palette: no rule sets --bg"]
        );
        assert_eq!(
            faults(".a { --bg: #ffffff;"),
            ["theme/atomos.css sets no palette: no rule sets --bg"]
        );
    }

    proptest! {
        #[test]
        fn the_ratio_is_symmetric_and_between_one_and_twenty_one(
            one in any::<[u8; 3]>(),
            two in any::<[u8; 3]>(),
        ) {
            let forward = ratio(one, two);
            prop_assert!((forward - ratio(two, one)).abs() < 1e-12);
            prop_assert!((1.0..=21.000_000_1).contains(&forward));
        }

        #[test]
        fn any_stylesheet_is_read_without_a_panic(sheet in ".{0,200}") {
            let _ = faults(&sheet);
        }
    }
}
