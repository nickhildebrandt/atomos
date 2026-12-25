// SPDX-License-Identifier: Apache-2.0

//! The colours of mdBook's five themes held to WCAG 2.2 AA, with atomos's
//! corrections (Q-503): each colour text is read in against the colour it
//! is read on, a contrast ratio of 4.5 or more (success criterion 1.4.3).
//! mdBook has a sixth set of colours, a copy of coal's for a reader who
//! prefers dark and runs no scripts -- `html:not(.js)` in its dark media
//! query -- and it is held as a theme is, its code unhighlighted, as no
//! script highlights it.
//!
//! The manual takes mdBook's themes as they are, its highlighting with
//! them, and corrects a colour only where it measures below what WCAG asks
//! -- through mdBook's own variable, in the theme mdBook sets it in, in
//! `theme/atomos.css`. Every correction is held to what it is for:
//!
//! - **it applies**: the theme is one of mdBook's, mdBook sets the
//!   variable in it, under a selector no more specific than the
//!   correction's own -- so that a variable mdBook renames, or a theme it
//!   drops, fails loudly here instead of leaving a colour uncorrected;
//! - **it is needed**: mdBook's own value is below the ratio of a pair the
//!   variable is in -- a correction mdBook no longer needs goes;
//! - **it holds**: with every correction in, each pair of each theme is at
//!   its ratio or above.
//!
//! Beyond its corrections the sheet sets two variables of mdBook's
//! elsewhere ([`VARIABLES`]), the width and the monospace face, and
//! overrides two rules of mdBook's ([`OVERRIDES`]): the font, as no font
//! is loaded, and the underline of a link in the text, which WCAG asks
//! where colour alone does not set a link apart. Anything else it sets
//! fails the check, as does one named here that the sheet no longer sets.
//! The diagrams' sheet styles the diagrams alone, and the pictures' sheet
//! the pictures alone ([`FIGURES`]): every rule of each is within its kind
//! of figure.
//!
//! mdBook's own colours are read from the built manual's style sheets, the
//! ones a reader's browser loads: `css/variables-<hash>.css` for the
//! themes' variables, and each theme's highlighting sheet for the colour
//! code is set on. The ratio is WCAG's: the relative luminance of each
//! colour from its sRGB components, `(L1 + 0.05) / (L2 + 0.05)`.

use std::collections::BTreeMap;

/// atomos's corrections, from the manual's directory.
pub(super) const STYLESHEET: &str = "theme/atomos.css";

/// The style sheets of the figures the build draws into the pages, each
/// from the manual's directory, and what each of its rules is within: a
/// diagram's figure, and a picture's.
pub(super) const FIGURES: [(&str, &str); 2] = [
    ("theme/diagrams.css", ".content figure.diagram"),
    ("theme/pictures.css", ".content figure.picture"),
];

/// Text read on a background: the ratio 1.4.3 asks of normal text.
const TEXT: f64 = 4.5;

/// mdBook's sets of colours, each by the selector mdBook sets it under,
/// with the highlighting sheet it sets code in, as `book.js` pairs them:
/// its five themes, and the colours of a reader who prefers dark and runs
/// no scripts, whose code no script highlights.
const THEMES: [(&str, Option<&str>); 6] = [
    (".light", Some("highlight")),
    (".rust", Some("highlight")),
    (".coal", Some("tomorrow-night")),
    (".navy", Some("tomorrow-night")),
    (".ayu", Some("ayu-highlight")),
    (NO_SCRIPT, None),
];

/// The selector of the colours mdBook gives a reader who prefers dark and
/// runs no scripts, within `@media (prefers-color-scheme: dark)`; a
/// correction of them is made within the same query.
const NO_SCRIPT: &str = "html:not(.js)";

/// The background code is set on: the `.hljs` rule's of a theme's
/// highlighting sheet, which a pair names by this.
const CODE: &str = "code";

/// The colour a browser sets a search hit's text in: mdBook colours only
/// the mark's background.
const BLACK: &str = "black";

/// Each colour that is read and the colour it is read on, as the manual's
/// pages put them: the text on a page, on a table's header and its rows, on
/// the theme picker and a search result; the title of the note a planned
/// page has, an admonition on the page's own background; a link on a page,
/// a table's row, a search result and code; inline code on code; the
/// sidebar's entries; the menu bar's title, set in the icons' colour; the
/// search bar, the results' count and a hit. A plain quotation, on
/// `--quote-bg`, is in no page: `ci/manual-layout.py` measures the links of
/// any page that has one.
const PAIRS: [(&str, &str); 16] = [
    ("--fg", "--bg"),
    ("--fg", "--table-header-bg"),
    ("--fg", "--table-alternate-bg"),
    ("--fg", "--theme-popup-bg"),
    ("--fg", "--searchresults-li-bg"),
    ("--blockquote-note-color", "--bg"),
    ("--links", "--bg"),
    ("--links", "--table-alternate-bg"),
    ("--links", "--searchresults-li-bg"),
    ("--links", CODE),
    ("--inline-code-color", CODE),
    ("--sidebar-fg", "--sidebar-bg"),
    ("--sidebar-active", "--sidebar-bg"),
    ("--icons", "--bg"),
    ("--searchbar-fg", "--searchbar-bg"),
    ("--searchresults-header-fg", "--bg"),
];

/// The hit of a search, a pair of its own: its text is the browser's.
const MARK: (&str, &str) = (BLACK, "--search-mark-bg");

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
/// underline of a link in the text, as in four of mdBook's themes, with the
/// corrections in, its colour alone does not set it 3:1 apart from the text
/// (WCAG 2.2, 1.4.1).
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

/// mdBook's own colours, as the built manual's style sheets set them.
#[derive(Debug, PartialEq, Default)]
pub(super) struct Stock {
    /// Each set of colours mdBook sets under a class alone, or under
    /// [`NO_SCRIPT`] alone -- a selector no heavier than a correction's --
    /// by that selector, with the selector of the rule and the variables it
    /// sets, each as written.
    pub(super) themes: BTreeMap<String, (String, BTreeMap<String, String>)>,
    /// The background of code in each highlighting sheet, by the sheet's
    /// name.
    pub(super) code: BTreeMap<String, String>,
}

/// mdBook's colours from the files of a built manual, `files` by their
/// paths there: `css/variables-<hash>.css`, and each highlighting sheet,
/// `<name>-<hash>.css` at the root.
pub(super) fn stock(files: &BTreeMap<String, Vec<u8>>) -> Stock {
    let sheet = |prefix: &str| {
        files
            .iter()
            .find(|(path, _)| {
                path.strip_prefix(prefix)
                    .and_then(|rest| rest.strip_suffix(".css"))
                    .is_some_and(|hash| hash.bytes().all(|b| b.is_ascii_hexdigit()))
            })
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    };
    let mut found = Stock::default();
    for (selector, declarations) in rules(&sheet("css/variables-").unwrap_or_default()) {
        for one in corrected_by(&selector) {
            found
                .themes
                .insert(one.to_owned(), (selector.clone(), declarations.clone()));
        }
    }
    for highlighting in THEMES.iter().filter_map(|(_, highlighting)| *highlighting) {
        let background = sheet(&format!("{highlighting}-")).and_then(|text| {
            rules(&text)
                .into_iter()
                .find(|(selector, _)| selector == ".hljs")
                .and_then(|(_, declarations)| declarations.get("background").cloned())
        });
        if let Some(background) = background {
            found.code.insert(highlighting.to_owned(), background);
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

/// Every correction of `stylesheet` that does not apply or is not needed,
/// and every pair of a theme below the ratio it needs with the corrections
/// in, a line each.
pub(super) fn faults(stock: &Stock, stylesheet: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut corrected: BTreeMap<&str, BTreeMap<String, String>> = BTreeMap::new();
    for (selector, declarations) in rules(stylesheet) {
        // A correction is a rule of a theme's class alone, or of the
        // colours without scripts, that sets a variable; the width's rules,
        // of the root and of the page, are not.
        let colours: Vec<(&String, &String)> = declarations
            .iter()
            .filter(|(name, _)| name.starts_with("--"))
            .collect();
        let classes = corrected_by(&selector);
        if colours.is_empty() || classes.is_empty() {
            continue;
        }
        for one in classes {
            let Some((theme, _)) = THEMES.iter().find(|(theme, _)| one == *theme) else {
                found.push(format!(
                    "{STYLESHEET}: `{one}` is no theme of mdBook's; a correction sets a variable \
                     of one of {}",
                    THEMES.map(|(theme, _)| theme).join(", ")
                ));
                continue;
            };
            for (name, value) in &colours {
                corrected
                    .entry(theme)
                    .or_default()
                    .insert((*name).clone(), (*value).clone());
            }
        }
    }
    for (theme, highlighting) in THEMES {
        let Some((_, own)) = stock.themes.get(theme) else {
            found.push(format!(
                "mdBook sets no theme `{theme}` under that selector alone any more: its colours \
                 are not checked, and a correction of it, which weighs as that selector, applies \
                 to nothing"
            ));
            continue;
        };
        let code = highlighting.and_then(|highlighting| stock.code.get(highlighting));
        let corrections = corrected.get(theme).cloned().unwrap_or_default();
        for (name, value) in &corrections {
            if !own.contains_key(name) {
                found.push(format!(
                    "{STYLESHEET}: `{theme}` corrects {name}, which mdBook no longer sets in \
                     it: the correction applies to nothing"
                ));
            } else if resolve(own, code, name).is_none()
                || resolve(&corrections, code, name).is_none()
            {
                found.push(format!(
                    "{STYLESHEET}: `{theme}` sets {name} to `{value}`, or mdBook does, in a way \
                     this check does not read as a colour"
                ));
            } else if every_pair_of(name)
                .all(|(text, background)| passes(own, code, text, background).unwrap_or(true))
            {
                found.push(format!(
                    "{STYLESHEET}: `{theme}` corrects {name}, and mdBook's own value is at the \
                     ratio of every pair it is in: a correction is made only where one is \
                     measured below it (Q-503)"
                ));
            }
        }
        let mut merged = own.clone();
        merged.extend(corrections);
        // Without highlighting, code is set as the text around it is, in no
        // colour of its own: its pairs are the text's.
        let pairs = PAIRS
            .iter()
            .copied()
            .chain([MARK])
            .filter(|pair| highlighting.is_some() || (pair.0 != CODE && pair.1 != CODE));
        for (text, background) in pairs {
            match (
                resolve(&merged, code, text),
                resolve(&merged, code, background),
            ) {
                (Some(one), Some(two)) => {
                    let ratio = ratio(one, two);
                    if ratio < TEXT {
                        found.push(format!(
                            "`{theme}` has {text} on {background} at {ratio:.2}:1, and WCAG 2.2 \
                             AA asks {TEXT}:1: correct it in {STYLESHEET} through mdBook's \
                             variable"
                        ));
                    }
                }
                _ => found.push(format!(
                    "`{theme}`: {text} or {background} is no colour this check reads"
                )),
            }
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

/// Every pair `name` is in, as the text or as what it is read on.
fn every_pair_of(name: &str) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
    PAIRS
        .iter()
        .copied()
        .chain([MARK])
        .filter(move |(text, background)| *text == name || *background == name)
}

/// Whether the pair is at its ratio in the theme `variables`, where both of
/// its colours read.
fn passes(
    variables: &BTreeMap<String, String>,
    code: Option<&String>,
    text: &str,
    background: &str,
) -> Option<bool> {
    let one = resolve(variables, code, text)?;
    let two = resolve(variables, code, background)?;
    Some(ratio(one, two) >= TEXT)
}

/// The colour `name` stands for in a theme: a variable of its, followed
/// through `var()`; code's background; or the browser's black.
fn resolve(
    variables: &BTreeMap<String, String>,
    code: Option<&String>,
    name: &str,
) -> Option<[u8; 3]> {
    let mut value = match name {
        BLACK => return Some([0, 0, 0]),
        CODE => code?.clone(),
        _ => variables.get(name)?.clone(),
    };
    // A variable named by another, as far as the theme's variables go.
    for _ in 0..variables.len() {
        let Some(inner) = value
            .trim()
            .strip_prefix("var(")
            .and_then(|rest| rest.strip_suffix(')'))
        else {
            return colour(&value);
        };
        value = variables.get(inner.trim())?.clone();
    }
    None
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

/// A colour as CSS writes it in mdBook's sheets and atomos's: `#rgb`,
/// `#rrggbb`, `rgb(r, g, b)` or `hsl(h, s%, l%)`.
pub(crate) fn colour(value: &str) -> Option<[u8; 3]> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix('#') {
        if !hex.is_ascii() {
            return None;
        }
        let digit = |at: usize, width: usize| {
            u8::from_str_radix(&hex[at..at + width], 16)
                .ok()
                .map(|read| if width == 1 { read * 17 } else { read })
        };
        return match hex.len() {
            3 => Some([digit(0, 1)?, digit(1, 1)?, digit(2, 1)?]),
            6 => Some([digit(0, 2)?, digit(2, 2)?, digit(4, 2)?]),
            _ => None,
        };
    }
    let (function, arguments) = value.strip_suffix(')')?.split_once('(')?;
    let numbers: Vec<f64> = arguments
        .split(',')
        .map(|number| number.trim().trim_end_matches('%').parse().ok())
        .collect::<Option<_>>()?;
    let &[one, two, three] = numbers.as_slice() else {
        return None;
    };
    match function.trim() {
        "rgb" => Some([byte(one / 255.0)?, byte(two / 255.0)?, byte(three / 255.0)?]),
        "hsl" => hsl(one, two / 100.0, three / 100.0),
        _ => None,
    }
}

/// A component between 0 and 1 as a byte, rounded; none outside.
fn byte(component: f64) -> Option<u8> {
    (0.0..=1.0).contains(&component).then(|| {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "the component is between 0 and 1, so the scaled one between 0 and 255"
        )]
        let scaled = (component * 255.0).round() as u8;
        scaled
    })
}

/// A colour given by hue in degrees, saturation and lightness between 0
/// and 1, as CSS Color 4 converts it to sRGB.
fn hsl(hue: f64, saturation: f64, lightness: f64) -> Option<[u8; 3]> {
    let hue = hue.rem_euclid(360.0);
    let amount = saturation * lightness.min(1.0 - lightness);
    let channel = |n: f64| {
        let k = (n + hue / 30.0) % 12.0;
        lightness - amount * (k - 3.0).min(9.0 - k).clamp(-1.0, 1.0)
    };
    Some([
        byte(channel(0.0))?,
        byte(channel(8.0))?,
        byte(channel(4.0))?,
    ])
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
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use atomos_testkit::floats;
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{
        FIGURES, PAIRS, STYLESHEET, Stock, TEXT, THEMES, colour, confined, corrected_by, faults,
        hsl, overrides, ratio, resolve, rules, stock, uncommented,
    };

    /// A stock sheet of the five themes: black on white everywhere, which
    /// every pair passes, with `changed` set in `.coal`.
    fn variables(changed: &[(&str, &str)]) -> String {
        let mut names: Vec<&str> = PAIRS
            .iter()
            .flat_map(|(one, two)| [*one, *two])
            .filter(|name| name.starts_with("--"))
            .chain(["--search-mark-bg"])
            .collect();
        names.sort_unstable();
        names.dedup();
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
            for name in &names {
                let value = changed
                    .iter()
                    .find(|(changed, _)| theme == ".coal" && changed == name)
                    .map_or_else(
                        || {
                            if PAIRS.iter().any(|(_, background)| background == name)
                                || *name == "--search-mark-bg"
                            {
                                "#fff"
                            } else {
                                "var(--black)"
                            }
                        },
                        |(_, value)| *value,
                    );
                let _ = writeln!(sheet, "    {name}: {value};");
            }
            sheet.push_str("    --black: hsl(0, 0%, 0%);\n}\n");
        }
        sheet.push_str("}\n");
        sheet
    }

    /// The files of a built manual: the variables `sheet` and each
    /// highlighting sheet with code on white.
    fn built(sheet: &str) -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::from([(
            "css/variables-8adf115d.css".to_owned(),
            sheet.as_bytes().to_vec(),
        )]);
        for name in ["highlight", "tomorrow-night", "ayu-highlight"] {
            files.insert(
                format!("{name}-0a1b2c3d.css"),
                b".hljs-comment { color: #888; }\n.hljs {\n  background: #ffffff;\n}\n".to_vec(),
            );
        }
        files.insert("css/variables.txt".to_owned(), b"not a sheet".to_vec());
        files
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
    fn a_colour_is_read_as_mdbook_and_atomos_write_one() {
        assert_eq!(colour("#0b5394"), Some([0x0b, 0x53, 0x94]));
        assert_eq!(colour("#fff"), Some([255, 255, 255]));
        assert_eq!(colour(" #a0b "), Some([0xaa, 0x00, 0xbb]));
        assert_eq!(colour("rgb(1, 2, 255)"), Some([1, 2, 255]));
        // mdBook's navy background, hsl(226, 23%, 11%), as a browser computes it.
        assert_eq!(colour("hsl(226, 23%, 11%)"), Some([22, 25, 35]));
        assert_eq!(colour("hsl(0, 0%, 100%)"), Some([255, 255, 255]));
        assert_eq!(colour("hsl(-120, 100%, 50%)"), hsl(240.0, 1.0, 0.5));
        for wrong in [
            "#ffff",
            "0b5394",
            "#0b539g",
            "#0b53\u{e9}",
            "rgba(0, 0, 0, 0.4)",
            "rgb(0, 0, 256)",
            "rgb(0, 0)",
            "rgb(a, 0, 0)",
            "hsl(0, 0%, 101%)",
            "lab(50% 0 0)",
            "hwb(0, 0%, 0%)",
            "red",
            "var(--fg)",
        ] {
            assert_eq!(colour(wrong), None, "{wrong}");
        }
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
    fn mdbooks_colours_are_read_from_the_built_sheets_by_their_names() {
        let read = stock(&built(&variables(&[])));
        assert_eq!(
            read.themes.keys().collect::<Vec<_>>(),
            [".ayu", ".coal", ".light", ".navy", ".rust", "html:not(.js)"]
        );
        assert_eq!(read.themes[".light"].0, ".light, html:not(.js)");
        assert_eq!(read.themes["html:not(.js)"].0, "html:not(.js)");
        assert_eq!(read.code.len(), 3);
        assert_eq!(read.code["tomorrow-night"], "#ffffff");
        // A sheet whose name has no hash, or a highlighting sheet with no
        // rule for code, gives nothing.
        let mut files = BTreeMap::from([
            (
                "css/variables-x.css".to_owned(),
                b".light { --bg: #fff }".to_vec(),
            ),
            (
                "highlight-00.css".to_owned(),
                b".hljs { color: #000 }".to_vec(),
            ),
        ]);
        assert_eq!(stock(&files), Stock::default());
        files.clear();
        assert_eq!(stock(&files), Stock::default());
    }

    #[test]
    fn a_variable_is_followed_through_var_and_a_loop_reads_as_no_colour() {
        let variables = BTreeMap::from([
            ("--a".to_owned(), "var(--b)".to_owned()),
            ("--b".to_owned(), "#000".to_owned()),
            ("--c".to_owned(), "var(--d)".to_owned()),
            ("--d".to_owned(), "var(--c)".to_owned()),
        ]);
        assert_eq!(resolve(&variables, None, "--a"), Some([0, 0, 0]));
        assert_eq!(resolve(&variables, None, "--c"), None);
        assert_eq!(resolve(&variables, None, "--gone"), None);
        assert_eq!(resolve(&variables, None, "code"), None);
        assert_eq!(resolve(&variables, None, "black"), Some([0, 0, 0]));
    }

    #[test]
    fn a_theme_whose_pairs_pass_needs_nothing_and_one_below_is_named() {
        let read = stock(&built(&variables(&[])));
        assert_eq!(faults(&read, ""), Vec::<String>::new());
        let read = stock(&built(&variables(&[("--links", "#8cc4ff")])));
        let found = faults(&read, "");
        assert_eq!(
            found,
            [
                "`.coal` has --links on --bg at 1.83:1, and WCAG 2.2 AA asks 4.5:1: correct it in \
                 theme/atomos.css through mdBook's variable",
                "`.coal` has --links on --table-alternate-bg at 1.83:1, and WCAG 2.2 AA asks \
                 4.5:1: correct it in theme/atomos.css through mdBook's variable",
                "`.coal` has --links on --searchresults-li-bg at 1.83:1, and WCAG 2.2 AA asks \
                 4.5:1: correct it in theme/atomos.css through mdBook's variable",
                "`.coal` has --links on code at 1.83:1, and WCAG 2.2 AA asks 4.5:1: correct it \
                 in theme/atomos.css through mdBook's variable",
            ]
        );
        // Corrected through the variable, in the theme: nothing is left.
        assert_eq!(
            faults(&read, "/* the fix */\n.coal {\n    --links: #0b5394;\n}\n"),
            Vec::<String>::new()
        );
        // A background corrected is held to every text read on it: the
        // search hit's black among them.
        let read = stock(&built(&variables(&[("--search-mark-bg", "#355c7d")])));
        assert_eq!(faults(&read, "").len(), 1);
        assert_eq!(
            faults(&read, ".coal { --search-mark-bg: #477ca8; }"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_correction_that_is_not_needed_or_does_not_apply_is_named() {
        let read = stock(&built(&variables(&[])));
        let needless = |theme: &str| {
            format!(
                "theme/atomos.css: `.{theme}` corrects --links, and mdBook's own value is at the \
                 ratio of every pair it is in: a correction is made only where one is measured \
                 below it (Q-503)"
            )
        };
        let mut wanted = vec![
            "theme/atomos.css: `.dark` is no theme of mdBook's; a correction sets a variable of \
             one of .light, .rust, .coal, .navy, .ayu, html:not(.js)"
                .to_owned(),
            needless("light"),
            needless("coal"),
            "theme/atomos.css: `.navy` corrects --gone, which mdBook no longer sets in it: the \
             correction applies to nothing"
                .to_owned(),
            "theme/atomos.css: `.ayu` sets --fg to `inherit`, or mdBook does, in a way this \
             check does not read as a colour"
                .to_owned(),
        ];
        for background in [
            "--bg",
            "--table-header-bg",
            "--table-alternate-bg",
            "--theme-popup-bg",
            "--searchresults-li-bg",
        ] {
            wanted.push(format!(
                "`.ayu`: --fg or {background} is no colour this check reads"
            ));
        }
        assert_eq!(
            faults(
                &read,
                ":root { --content-max-width: 100%; --mono-font: monospace; }\n\
                 .coal, .light { --links: #0b5394; }\n.navy { --gone: #000; }\n\
                 .dark { --fg: #000; }\n.ayu { --fg: inherit; }\n"
            ),
            wanted
        );
    }

    #[test]
    fn a_theme_mdbook_sets_under_a_heavier_selector_or_not_at_all_is_named() {
        let sheet = variables(&[("--links", "#8cc4ff")])
            .replace(".coal {", "html.coal {")
            .replace(".navy {", ".navy-old {");
        let found = faults(&stock(&built(&sheet)), ".coal { --links: #0b5394; }");
        assert_eq!(
            found,
            ["coal", "navy"].map(|theme| format!(
                "mdBook sets no theme `.{theme}` under that selector alone any more: its colours \
                 are not checked, and a correction of it, which weighs as that selector, applies \
                 to nothing"
            ))
        );
        // In a list mdBook joins it to, a theme's own class still weighs as one.
        let sheet = variables(&[("--links", "#8cc4ff")]).replace(".coal {", ".coal, .js .coal {");
        assert_eq!(
            faults(&stock(&built(&sheet)), ".coal { --links: #0b5394; }"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_manuals_corrections_each_apply_are_needed_and_hold_against_mdbooks_own_sheets() {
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
        assert_eq!(read.code.len(), 3, "{read:?}");
        let corrections = include_str!("../../../../manual/theme/atomos.css");
        assert_eq!(faults(&read, corrections), Vec::<String>::new());
        // Without them, mdBook's own colours are below the ratio: what the
        // corrections are for.
        assert_ne!(faults(&read, ""), Vec::<String>::new());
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
        // Without scripts, the corrections are what mdBook's dark colours
        // need: coal's, as mdBook copies coal's colours there.
        assert_eq!(read.themes["html:not(.js)"].1, read.themes[".coal"].1);
        assert!(
            faults(&read, &corrections.replace("html:not(.js)", "html.none"))
                .iter()
                .any(|fault| fault.starts_with("`html:not(.js)` has --links on --bg at 3.80:1"))
        );
        // Why a link is underlined (WCAG 2.2, 1.4.1): with the corrections
        // in, its colour alone is below 3:1 from the text in every theme but
        // light, and without scripts.
        let below: Vec<&str> = THEMES
            .iter()
            .map(|(theme, _)| *theme)
            .filter(|theme| {
                let mut merged = read.themes[*theme].1.clone();
                for (selector, declarations) in rules(corrections) {
                    if corrected_by(&selector).contains(theme) {
                        merged.extend(declarations);
                    }
                }
                let link = resolve(&merged, None, "--links").expect("a colour");
                ratio(link, resolve(&merged, None, "--fg").expect("a colour")) < 3.0
            })
            .collect();
        assert_eq!(below, [".rust", ".coal", ".navy", ".ayu", "html:not(.js)"]);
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
        fn the_ratio_is_symmetric_and_between_one_and_twenty_one(
            one in any::<[u8; 3]>(),
            two in any::<[u8; 3]>(),
        ) {
            let forward = ratio(one, two);
            prop_assert!((forward - ratio(two, one)).abs() < 1e-12);
            prop_assert!((1.0..=21.000_000_1).contains(&forward));
        }

        #[test]
        fn any_hsl_colour_in_range_is_a_colour(
            hue in floats::within(-720.0..720.0_f64),
            saturation in floats::within(0.0..=1.0_f64),
            lightness in floats::within(0.0..=1.0_f64),
        ) {
            prop_assert!(hsl(hue, saturation, lightness).is_some());
        }

        #[test]
        fn any_stylesheet_is_read_without_a_panic(sheet in ".{0,200}", corrections in ".{0,200}") {
            let _ = faults(&stock(&built(&sheet)), &corrections);
            let _ = colour(&sheet);
        }
    }
}
