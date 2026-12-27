// SPDX-License-Identifier: Apache-2.0

//! What atomos adds to mdBook's theme (Q-503), held to what it is: the
//! colours of mdBook's themes the manual corrects, the width and the
//! monospace face, two rules of mdBook's overridden, and the diagrams'
//! sheet within the diagrams.
//!
//! The manual takes mdBook's themes as they are, its highlighting with
//! them, and corrects a colour of a theme only through mdBook's own
//! variable, in the theme mdBook sets it in, in `theme/atomos.css`: the
//! values Q-503 and roadmap M14.37 record, which stay the manual's look.
//! Each correction is held to apply -- the theme is one of mdBook's, and
//! mdBook sets the variable in it under a selector no more specific than
//! the correction's own -- so that a variable mdBook renames, or a theme it
//! drops, fails loudly here instead of leaving a colour uncorrected.
//! Whether a colour is read against its ground at a ratio is not measured:
//! nothing for blind, deaf or otherwise disabled people is tested (the
//! owner, 2026-12-26, D-20261226-1638).
//!
//! Beyond its corrections the sheet sets two variables of mdBook's
//! elsewhere ([`VARIABLES`]), the width and the monospace face, and
//! overrides two rules of mdBook's ([`OVERRIDES`]): the font, as no font
//! is loaded, and the underline of a link in the text. Anything else it
//! sets fails the check, as does one named here that the sheet no longer
//! sets. The diagrams' sheet styles the diagrams alone, and the pictures'
//! sheet the pictures alone ([`FIGURES`]): every rule of each is within
//! its kind of figure.
//!
//! mdBook's themes are read from the built manual's style sheet, the one a
//! reader's browser loads: `css/variables-<hash>.css`.

use std::collections::{BTreeMap, BTreeSet};

/// atomos's corrections, from the manual's directory.
pub(super) const STYLESHEET: &str = "theme/atomos.css";

/// The style sheets of the figures the build draws into the pages, each
/// from the manual's directory, and what each of its rules is within: a
/// diagram's figure, and a picture's.
pub(super) const FIGURES: [(&str, &str); 2] = [
    ("theme/diagrams.css", ".content figure.diagram"),
    ("theme/pictures.css", ".content figure.picture"),
];

/// mdBook's sets of colours, each by the selector mdBook sets it under, as
/// `book.js` names them: its five themes, and the colours of a reader who
/// prefers dark and runs no scripts.
const THEMES: [&str; 6] = [".light", ".rust", ".coal", ".navy", ".ayu", NO_SCRIPT];

/// The selector of the colours mdBook gives a reader who prefers dark and
/// runs no scripts, within `@media (prefers-color-scheme: dark)`; a
/// correction of them is made within the same query.
const NO_SCRIPT: &str = "html:not(.js)";

/// The variables of mdBook's the sheet sets beyond its corrections, each by
/// its selector: the width (Q-503), with the sidebar open where mdBook
/// moves the page-turn arrows below the text, and the monospace face.
const VARIABLES: [(&str, &str); 3] = [
    (":root", "--content-max-width"),
    (
        "#mdbook-sidebar-toggle-anchor:checked ~ .page-wrapper",
        "--content-max-width",
    ),
    (":root", "--mono-font"),
];

/// The rules of mdBook's the sheet overrides, each property by its
/// selector, and nothing else of mdBook's but its variables (CONTRIBUTING
/// §8a): the system's own face, as no font is loaded (M14.10); and the
/// underline of a link in the text, which sets a link apart from the text
/// around it where in four of mdBook's themes, with the corrections in,
/// its colour alone sets it little apart (M14.37).
const OVERRIDES: [(&str, &str); 3] = [
    ("html", "font-family"),
    (
        ".content main a:link, .content main a:visited",
        "text-decoration",
    ),
    (
        ".content main a:link, .content main a:visited",
        "text-underline-offset",
    ),
];

/// mdBook's themes, as the built manual's style sheet sets them.
#[derive(Debug, PartialEq, Default)]
pub(super) struct Stock {
    /// Each set of colours mdBook sets under a class alone, or under
    /// [`NO_SCRIPT`] alone -- a selector no heavier than a correction's --
    /// by that selector, with the selector of the rule and the variables it
    /// sets, each as written.
    pub(super) themes: BTreeMap<String, (String, BTreeMap<String, String>)>,
}

/// mdBook's themes from the files of a built manual, `files` by their
/// paths there: `css/variables-<hash>.css`.
pub(super) fn stock(files: &BTreeMap<String, Vec<u8>>) -> Stock {
    let sheet = files
        .iter()
        .find(|(path, _)| {
            path.strip_prefix("css/variables-")
                .and_then(|rest| rest.strip_suffix(".css"))
                .is_some_and(|hash| hash.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned());
    let mut found = Stock::default();
    for (selector, declarations) in rules(&sheet.unwrap_or_default()) {
        for one in corrected_by(&selector) {
            found
                .themes
                .insert(one.to_owned(), (selector.clone(), declarations.clone()));
        }
    }
    found
}

/// The parts of a rule's `selector` that set a theme's colours as a
/// correction does: a class alone, or [`NO_SCRIPT`] as the whole selector.
fn corrected_by(selector: &str) -> Vec<&str> {
    if selector.trim() == NO_SCRIPT {
        return vec![NO_SCRIPT];
    }
    selector
        .split(',')
        .map(str::trim)
        .filter(|one| one.strip_prefix('.').is_some_and(is_name))
        .collect()
}

/// Whether `class` is a class name alone: no further selector after it.
fn is_name(class: &str) -> bool {
    !class.is_empty()
        && class
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Every correction of `stylesheet` that does not apply -- of a theme that
/// is not mdBook's, of a theme mdBook no longer sets under that selector
/// alone, of a variable mdBook no longer sets in it -- a line each.
pub(super) fn faults(stock: &Stock, stylesheet: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut corrected: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (selector, declarations) in rules(stylesheet) {
        // A correction is a rule of a theme's class alone, or of the
        // colours without scripts, that sets a variable; the width's rules,
        // of the root and of the page, are not.
        let colours: Vec<&String> = declarations
            .keys()
            .filter(|name| name.starts_with("--"))
            .collect();
        let classes = corrected_by(&selector);
        if colours.is_empty() || classes.is_empty() {
            continue;
        }
        for one in classes {
            let Some(theme) = THEMES.iter().find(|theme| one == **theme) else {
                found.push(format!(
                    "{STYLESHEET}: `{one}` is no theme of mdBook's; a correction sets a variable \
                     of one of {}",
                    THEMES.join(", ")
                ));
                continue;
            };
            corrected
                .entry(theme)
                .or_default()
                .extend(colours.iter().map(|name| (*name).clone()));
        }
    }
    for (theme, names) in corrected {
        let Some((_, own)) = stock.themes.get(theme) else {
            found.push(format!(
                "mdBook sets no theme `{theme}` under that selector alone any more: a correction \
                 of it, which weighs as that selector, applies to nothing"
            ));
            continue;
        };
        for name in names.iter().filter(|name| !own.contains_key(*name)) {
            found.push(format!(
                "{STYLESHEET}: `{theme}` corrects {name}, which mdBook no longer sets in it: the \
                 correction applies to nothing"
            ));
        }
    }
    found
}

/// Everything `stylesheet` sets that is neither a correction nor named --
/// a variable set beyond a theme's own selector that [`VARIABLES`] does
/// not name, a rule of mdBook's overridden that [`OVERRIDES`] does not --
/// and every one they name that the sheet no longer sets, a line each.
pub(super) fn overrides(stylesheet: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = Vec::new();
    for (selector, declarations) in rules(stylesheet) {
        let theme = corrected_by(&selector).len() == selector.split(',').count();
        for property in declarations.keys() {
            let named = (selector.as_str(), property.as_str());
            if (property.starts_with("--") && (theme || VARIABLES.contains(&named)))
                || OVERRIDES.contains(&named)
            {
                seen.push((selector.clone(), property.clone()));
            } else if property.starts_with("--") {
                found.push(format!(
                    "{STYLESHEET}: `{selector}` sets {property}, a variable of mdBook's beyond a \
                     theme's own selector; a correction is made in the theme mdBook sets it in"
                ));
            } else {
                found.push(format!(
                    "{STYLESHEET}: `{selector}` sets {property}, overriding a rule of mdBook's; the \
                     sheet sets mdBook's variables, and overrides only the rules CONTRIBUTING \
                     §8a names"
                ));
            }
        }
    }
    for (selector, property) in VARIABLES.into_iter().chain(OVERRIDES) {
        if !seen.contains(&(selector.to_owned(), property.to_owned())) {
            found.push(format!(
                "{STYLESHEET} no longer sets {property} in `{selector}`, which this check names: \
                 take it off the list, and off CONTRIBUTING §8a"
            ));
        }
    }
    found
}

/// Every rule of the `stylesheet` of a kind of figure, `sheet`, that is not
/// within that kind's figure, `within` (one of [`FIGURES`]), a line each:
/// what styles the diagrams, or the pictures, styles nothing else of the
/// page.
pub(super) fn confined((sheet, within): (&str, &str), stylesheet: &str) -> Vec<String> {
    rules(stylesheet)
        .into_iter()
        .flat_map(|(selector, _)| {
            selector
                .split(',')
                .map(str::trim)
                .filter(|one| {
                    one.strip_prefix(within)
                        .is_none_or(|rest| rest.starts_with(|c: char| c.is_alphanumeric()))
                })
                .map(|one| {
                    format!(
                        "{sheet}: `{one}` is not within `{within}`; a figure's sheet styles its \
                         figures alone"
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Every rule of a style sheet, its comments left out: its selector and
/// its declarations, each by its property's name. A rule within a rule --
/// a media query's -- is read as its own.
fn rules(stylesheet: &str) -> Vec<(String, BTreeMap<String, String>)> {
    let sheet = uncommented(stylesheet);
    let mut found = Vec::new();
    let mut rest = sheet.as_str();
    while let Some(open) = rest.find('{') {
        let selector = rest[..open]
            .rsplit(['{', '}'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        let after = &rest[open + 1..];
        let (block, next) = match (after.find('{'), after.find('}')) {
            // A block that opens another before it closes: the outer one
            // holds rules, and each is read in turn.
            (Some(inner), Some(close)) if inner < close => {
                rest = after;
                continue;
            }
            (_, Some(close)) => (&after[..close], &after[close + 1..]),
            (_, None) => break,
        };
        rest = next;
        let declarations = block
            .split(';')
            .filter_map(|declaration| {
                let (name, value) = declaration.split_once(':')?;
                Some((name.trim().to_owned(), value.trim().to_owned()))
            })
            .collect();
        found.push((selector, declarations));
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use proptest::prelude::proptest;

    use super::{
        FIGURES, STYLESHEET, Stock, confined, faults, overrides, rules, stock, uncommented,
    };

    /// A stock sheet of mdBook's themes, each setting the same few
    /// variables, the light one joined to the colours without scripts as
    /// mdBook joins them, and those again within the dark media query.
    fn variables() -> String {
        let mut sheet = String::from(":root {\n    --content-max-width: 750px;\n}\n");
        for theme in [
            ".light, html:not(.js)",
            ".rust",
            ".coal",
            ".navy",
            ".ayu",
            "@media (prefers-color-scheme: dark) { html:not(.js)",
        ] {
            let _ = writeln!(sheet, "{theme} {{");
            for name in ["--bg", "--fg", "--links", "--search-mark-bg"] {
                let _ = writeln!(sheet, "    {name}: #fff;");
            }
            sheet.push_str("}\n");
        }
        sheet.push_str("}\n");
        sheet
    }

    /// The files of a built manual: the variables `sheet`, and a file that
    /// is no sheet of mdBook's variables.
    fn built(sheet: &str) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            (
                "css/variables-8adf115d.css".to_owned(),
                sheet.as_bytes().to_vec(),
            ),
            ("css/variables.txt".to_owned(), b"not a sheet".to_vec()),
        ])
    }

    #[test]
    fn comments_are_read_as_nothing_and_an_unclosed_one_ends_the_sheet() {
        assert_eq!(uncommented("a /* b { } */ c"), "a  c");
        assert_eq!(uncommented("a /* b"), "a ");
        assert_eq!(uncommented("a"), "a");
    }

    #[test]
    fn a_rule_in_a_media_query_is_read_as_its_own_and_an_unclosed_one_is_not() {
        let read = rules(
            "@media (max-width: 10px) { .a { --x: #fff; } }\n.b { --y: #000; color: red }\n.c { --z",
        );
        assert_eq!(
            read.iter()
                .map(|(selector, declarations)| (selector.as_str(), declarations.len()))
                .collect::<Vec<_>>(),
            [(".a", 1), (".b", 2)]
        );
    }

    #[test]
    fn mdbooks_themes_are_read_from_the_built_sheet_by_their_names() {
        let read = stock(&built(&variables()));
        assert_eq!(
            read.themes.keys().collect::<Vec<_>>(),
            [".ayu", ".coal", ".light", ".navy", ".rust", "html:not(.js)"]
        );
        assert_eq!(read.themes[".light"].0, ".light, html:not(.js)");
        assert_eq!(read.themes["html:not(.js)"].0, "html:not(.js)");
        assert_eq!(read.themes[".coal"].1.len(), 4);
        // A sheet whose name has no hash gives nothing, as does no sheet.
        let mut files = BTreeMap::from([(
            "css/variables-x.css".to_owned(),
            b".light { --bg: #fff }".to_vec(),
        )]);
        assert_eq!(stock(&files), Stock::default());
        files.clear();
        assert_eq!(stock(&files), Stock::default());
    }

    #[test]
    fn a_correction_that_applies_is_no_fault_and_one_that_does_not_is_named() {
        let read = stock(&built(&variables()));
        assert_eq!(faults(&read, ""), Vec::<String>::new());
        // Corrected through mdBook's variable, in the theme mdBook sets it
        // in, within the dark media query too; the width's rules are no
        // correction.
        assert_eq!(
            faults(
                &read,
                ":root { --content-max-width: 100%; }\n.coal, .navy { --links: #5ba4d4; }\n\
                 @media (prefers-color-scheme: dark) { html:not(.js) { --links: #5ba4d4; } }\n"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            faults(
                &read,
                ".navy { --gone: #000; }\n.dark { --fg: #000; }\n.navy { --gone: #111; }\n"
            ),
            [
                format!(
                    "{STYLESHEET}: `.dark` is no theme of mdBook's; a correction sets a variable \
                     of one of .light, .rust, .coal, .navy, .ayu, html:not(.js)"
                ),
                format!(
                    "{STYLESHEET}: `.navy` corrects --gone, which mdBook no longer sets in it: \
                     the correction applies to nothing"
                ),
            ]
        );
    }

    #[test]
    fn a_theme_mdbook_sets_under_a_heavier_selector_or_not_at_all_is_named() {
        let sheet = variables()
            .replace(".coal {", "html.coal {")
            .replace(".navy {", ".navy-old {");
        let read = stock(&built(&sheet));
        // A theme corrected by nothing is no fault.
        assert_eq!(
            faults(&read, ".rust { --links: #000; }"),
            Vec::<String>::new()
        );
        assert_eq!(
            faults(&read, ".coal, .navy { --links: #0b5394; }"),
            ["coal", "navy"].map(|theme| format!(
                "mdBook sets no theme `.{theme}` under that selector alone any more: a \
                 correction of it, which weighs as that selector, applies to nothing"
            ))
        );
        // In a list mdBook joins it to, a theme's own class still weighs as one.
        let sheet = variables().replace(".coal {", ".coal, .js .coal {");
        assert_eq!(
            faults(&stock(&built(&sheet)), ".coal { --links: #0b5394; }"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_manuals_corrections_and_overrides_apply_against_mdbooks_own_sheets() {
        // mdBook's sheets as they are built into a book, and the manual's
        // corrections as they are written.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("src")).expect("made");
        std::fs::write(root.join("book.toml"), "[book]\ntitle = \"A test\"\n").expect("written");
        std::fs::write(
            root.join("src/SUMMARY.md"),
            "# Summary\n\n[Home](index.md)\n",
        )
        .expect("written");
        std::fs::write(root.join("src/index.md"), "# Home\n").expect("written");
        let book = mdbook_driver::MDBook::load(root).expect("loaded");
        book.build().expect("built");
        let mut files = BTreeMap::new();
        let mut waiting = vec![root.join("book")];
        while let Some(directory) = waiting.pop() {
            for entry in std::fs::read_dir(&directory).expect("listed") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    waiting.push(path);
                } else {
                    let relative = path
                        .strip_prefix(root.join("book"))
                        .expect("within")
                        .to_string_lossy()
                        .into_owned();
                    files.insert(relative, std::fs::read(&path).expect("read"));
                }
            }
        }
        let read = stock(&files);
        assert_eq!(read.themes.len(), 6, "{read:?}");
        let corrections = include_str!("../../../../manual/theme/atomos.css");
        assert_eq!(faults(&read, corrections), Vec::<String>::new());
        assert_eq!(overrides(corrections), Vec::<String>::new());
        for (figures, sheet) in FIGURES.into_iter().zip([
            include_str!("../../../../manual/theme/diagrams.css"),
            include_str!("../../../../manual/theme/pictures.css"),
        ]) {
            assert_eq!(
                confined(figures, sheet),
                Vec::<String>::new(),
                "{}",
                figures.0
            );
        }
        // Without scripts, mdBook copies coal's colours, and the sheet
        // corrects them as coal.
        assert_eq!(read.themes["html:not(.js)"].1, read.themes[".coal"].1);
    }

    #[test]
    fn a_rule_of_mdbooks_overridden_unnamed_and_an_override_named_and_gone_are_named() {
        let sheet = ":root { --content-max-width: 100%; --mono-font: monospace; }\n\
                     #mdbook-sidebar-toggle-anchor:checked ~ .page-wrapper { \
                     --content-max-width: 100%; }\n\
                     html { font-family: sans-serif; }\n\
                     .content main a:link, .content main a:visited { text-decoration: underline; }\n\
                     .coal, .navy { --links: #000; }\n\
                     @media (prefers-color-scheme: dark) { html:not(.js) { --links: #000; } }\n\
                     .coal .sidebar { --sidebar-active: #444; }\n\
                     .sidebar { color: red; }\n";
        assert_eq!(
            overrides(sheet),
            [
                format!(
                    "{STYLESHEET}: `.coal .sidebar` sets --sidebar-active, a variable of mdBook's \
                     beyond a theme's own selector; a correction is made in the theme mdBook sets \
                     it in"
                ),
                format!(
                    "{STYLESHEET}: `.sidebar` sets color, overriding a rule of mdBook's; the sheet \
                     sets mdBook's variables, and overrides only the rules CONTRIBUTING §8a names"
                ),
                format!(
                    "{STYLESHEET} no longer sets text-underline-offset in `.content main a:link, \
                     .content main a:visited`, which this check names: take it off the list, and \
                     off CONTRIBUTING §8a"
                ),
            ]
        );
    }

    #[test]
    fn a_rule_of_a_figures_sheet_outside_its_figures_is_named() {
        let sheet = ".content figure.diagram, .content figure.diagram svg { margin: 0; }\n\
                     .content figure.diagramx text { fill: red; }\n\
                     .content figure.picture img { width: 1px; }\n\
                     .content p { color: red; }\n";
        assert_eq!(
            confined(FIGURES[0], sheet),
            [
                ".content figure.diagramx text",
                ".content figure.picture img",
                ".content p"
            ]
            .map(|one| format!(
                "theme/diagrams.css: `{one}` is not within `.content figure.diagram`; a \
                 figure's sheet styles its figures alone"
            ))
        );
        assert_eq!(
            confined(FIGURES[1], ".content figure.picture img { width: 1px; }\n"),
            Vec::<String>::new(),
            "the pictures' sheet within a picture"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_stylesheet_is_read_without_a_panic(sheet in ".{0,200}", corrections in ".{0,200}") {
            let _ = faults(&stock(&built(&sheet)), &corrections);
            let _ = overrides(&corrections);
            for figures in FIGURES {
                let _ = confined(figures, &corrections);
            }
        }
    }
}
