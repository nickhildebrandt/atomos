// SPDX-License-Identifier: Apache-2.0

//! The site's style sheet, `assets/site.css`, held to what it promises
//! (CONTRIBUTING §8b): every text colour reads against each ground it is
//! set on at WCAG 2.2 AA's 4.5:1 (success criterion 1.4.3), on the screen's
//! one deep ground and on paper; text is set only in those colours; and a
//! page's change crossfades only where the reader has not asked for less
//! motion (2.3.3).
//!
//! The palettes are read as written: the custom properties of the first
//! `:root` rule, the screen's, and of the `:root` within `@media print`
//! over it, where the sheet sets one, every colour `#rrggbb`. The ratio is
//! WCAG's, by the one function of it, `atomos_contrast` (§5d rule 28).

use std::collections::BTreeMap;

use crate::manual::contrast::{colour, uncommented};

/// The style sheet, beneath the site's assets.
pub(super) const FILE: &str = "site.css";

/// The ratio text needs against its ground (1.4.3).
const TEXT: f64 = 4.5;

/// Each colour text is set in, and every ground it is set on.
const PAIRS: [(&str, &[&str]); 9] = [
    ("--ink", &["--ground", "--raised", "--terminal"]),
    ("--muted", &["--ground", "--raised"]),
    ("--link", &["--ground", "--raised", "--terminal"]),
    ("--proven", &["--ground", "--raised", "--terminal"]),
    ("--flare", &["--ground", "--raised", "--terminal"]),
    ("--terminal-ink", &["--terminal"]),
    ("--terminal-muted", &["--terminal"]),
    ("--on-accent", &["--accent"]),
    // The link that skips to the content, the page's colours reversed.
    ("--ground", &["--ink"]),
];

/// What opens the printed page's palette.
const PRINT: (&str, &str) = ("@media print", ":root {");

/// The query a view transition is to be within.
const MOTION: &str = "prefers-reduced-motion: no-preference";

/// The colours the block that `opening` opens, after `from` in `sheet`,
/// sets: each custom property of it that is `#rrggbb`. Empty where no
/// such block is.
fn declared(sheet: &str, from: usize, opening: &str) -> BTreeMap<String, [u8; 3]> {
    let Some(start) = sheet[from..]
        .find(opening)
        .map(|at| from + at + opening.len())
    else {
        return BTreeMap::new();
    };
    let end = sheet[start..]
        .find('}')
        .map_or(sheet.len(), |at| start + at);
    sheet[start..end]
        .split(';')
        .filter_map(|declaration| {
            let (name, value) = declaration.split_once(':')?;
            let name = name.trim();
            name.starts_with("--")
                .then(|| Some((name.to_owned(), colour(value.trim())?)))
                .flatten()
        })
        .collect()
}

/// Every pair of the palette `named`, its colours `colours`, below the
/// ratio text needs, or not set.
fn held(
    named: &str,
    colours: &BTreeMap<String, [u8; 3]>,
    pairs: &[(&str, &[&str])],
) -> Vec<String> {
    let mut found = Vec::new();
    for (text, grounds) in pairs {
        for ground in *grounds {
            let (Some(&one), Some(&two)) = (colours.get(*text), colours.get(*ground)) else {
                found.push(format!(
                    "{FILE}: the {named} palette sets no {text} or {ground} as #rrggbb"
                ));
                continue;
            };
            let ratio = atomos_contrast::of_bytes(one, two);
            if ratio < TEXT {
                found.push(format!(
                    "{FILE}: the {named} palette has {text} on {ground} at {ratio:.2}:1, and \
                     WCAG 2.2 AA asks {TEXT}:1"
                ));
            }
        }
    }
    found
}

/// The value of every `color` declaration of `sheet`, as written.
fn text_colours(sheet: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = sheet;
    while let Some(at) = rest.find("color:") {
        let before = rest[..at].chars().next_back();
        let value = &rest[at + "color:".len()..];
        let end = value.find([';', '}']).unwrap_or(value.len());
        if !before.is_some_and(|character| character == '-' || character.is_ascii_alphanumeric()) {
            found.push(value[..end].trim());
        }
        rest = &value[end..];
    }
    found
}

/// Every `@view-transition` rule of `sheet` that is not within a block
/// whose query asks for [`MOTION`].
fn unbounded_transitions(sheet: &str) -> usize {
    let mut open: Vec<&str> = Vec::new();
    let (mut found, mut start) = (0, 0);
    for (at, character) in sheet.char_indices() {
        match character {
            '{' => {
                let prelude = sheet[start..at].trim();
                if prelude.starts_with("@view-transition")
                    && !open.iter().any(|query| query.contains(MOTION))
                {
                    found += 1;
                }
                open.push(prelude);
                start = at + 1;
            }
            '}' | ';' => {
                if character == '}' {
                    open.pop();
                }
                start = at + 1;
            }
            _ => {}
        }
    }
    found
}

/// What `sheet`, the site's style sheet, breaks of its rules, a line each.
pub(super) fn faults(sheet: &str) -> Vec<String> {
    let sheet = uncommented(sheet);
    let screen = declared(&sheet, 0, ":root {");
    if screen.is_empty() {
        return vec![format!(
            "{FILE} sets no palette: no `:root` rule sets a colour"
        )];
    }
    let mut found = held("screen's", &screen, &PAIRS);
    if let Some(media) = sheet.find(PRINT.0) {
        let mut printed = screen.clone();
        printed.extend(declared(&sheet, media, PRINT.1));
        found.extend(held("printed page's", &printed, &PAIRS));
    }
    for value in text_colours(&sheet) {
        let token = value
            .strip_prefix("var(")
            .and_then(|value| value.strip_suffix(')'));
        if !token.is_some_and(|token| PAIRS.iter().any(|(text, _)| *text == token)) {
            found.push(format!(
                "{FILE} sets text in {value}, which is none of the text colours held to \
                 WCAG 2.2 AA: {}",
                PAIRS.map(|(text, _)| text).join(", ")
            ));
        }
    }
    let transitions = unbounded_transitions(&sheet);
    if transitions > 0 {
        found.push(format!(
            "{FILE} has {transitions} `@view-transition` rule(s) outside \
             `@media ({MOTION})`: a page's change would move for a reader who asked for less \
             motion"
        ));
    }
    found
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{FILE, faults, text_colours, unbounded_transitions};

    /// The repository's own style sheet.
    const SITE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../site/assets/site.css");

    /// A sheet whose palettes hold every pair, with `added` after them.
    pub(crate) fn sheet(added: &str) -> String {
        format!(
            ":root {{ --ground: #000000; --raised: #000000; --terminal: #000000; \
             --ink: #ffffff; --muted: #cccccc; --link: #8cbcf5; --proven: #57e389; \
             --flare: #ff8a8e; --terminal-ink: #ffffff; --terminal-muted: #cccccc; \
             --accent: #8cbcf5; --on-accent: #000000; }}\n\
             @media print {{ :root {{ --ground: #ffffff; --raised: #ffffff; \
             --terminal: #ffffff; --ink: #000000; --muted: #333333; --link: #1a62c0; \
             --proven: #1b7a4e; --flare: #b3141c; --terminal-ink: #000000; \
             --terminal-muted: #333333; --accent: #1a62c0; --on-accent: #ffffff; }} }}\n\
             {added}"
        )
    }

    #[test]
    fn the_sites_own_style_sheet_holds_every_rule() {
        let site = std::fs::read_to_string(SITE).expect("the repository's");
        assert_eq!(faults(&site), Vec::<String>::new());
    }

    #[test]
    fn a_sound_sheet_has_no_fault_and_a_colour_too_faint_is_named() {
        assert_eq!(
            faults(&sheet("p { color: var(--muted); border-color: #123456; }")),
            Vec::<String>::new()
        );
        let faint = sheet("").replace("--muted: #333333;", "--muted: #aaaaaa;");
        assert_eq!(
            faults(&faint),
            [
                format!(
                    "{FILE}: the printed page's palette has --muted on --ground at 2.32:1, and \
                     WCAG 2.2 AA asks 4.5:1"
                ),
                format!(
                    "{FILE}: the printed page's palette has --muted on --raised at 2.32:1, and \
                     WCAG 2.2 AA asks 4.5:1"
                ),
            ]
        );
        let screen = sheet("").replace("--link: #8cbcf5;", "--link: #1a62c0;");
        assert_eq!(faults(&screen).len(), 3, "{:?}", faults(&screen));
        assert!(faults(&screen)[0].starts_with(&format!(
            "{FILE}: the screen's palette has --link on --ground at"
        )));
        // A sheet that sets no palette for paper is held on the screen alone.
        let unprinted = sheet("");
        let unprinted = &unprinted[..unprinted.find("@media print").expect("there")];
        assert_eq!(faults(unprinted), Vec::<String>::new());
    }

    #[test]
    fn text_in_a_colour_not_held_or_a_palette_not_set_is_named() {
        let found = faults(&sheet(
            ".a { color: var(--line-strong); }\n.b { color: #ffffff; }\n.c { background-color: red; }",
        ));
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with(&format!(
            "{FILE} sets text in var(--line-strong), which is none of the text colours"
        )));
        assert!(found[1].starts_with(&format!("{FILE} sets text in #ffffff")));
        assert_eq!(
            faults("p { color: var(--ink); }"),
            [format!(
                "{FILE} sets no palette: no `:root` rule sets a colour"
            )]
        );
        let unset = sheet("").replace(" --on-accent: #000000;", "");
        assert_eq!(
            faults(&unset),
            [format!(
                "{FILE}: the screen's palette sets no --on-accent or --accent as #rrggbb"
            )]
        );
        assert_eq!(
            text_colours("a{color:red}b{border-color: x; color: var(--ink)"),
            ["red", "var(--ink)"]
        );
    }

    #[test]
    fn a_view_transition_moves_only_where_less_motion_is_not_asked() {
        assert_eq!(
            unbounded_transitions("@view-transition { navigation: auto; }"),
            1
        );
        assert_eq!(
            unbounded_transitions(
                "@media (prefers-reduced-motion: no-preference) { @view-transition { \
                 navigation: auto; } }\n@media print { @view-transition { navigation: none; } }"
            ),
            1
        );
        let found = faults(&sheet("@view-transition { navigation: auto; }"));
        assert_eq!(
            found,
            [format!(
                "{FILE} has 1 `@view-transition` rule(s) outside `@media (prefers-reduced-motion: \
                 no-preference)`: a page's change would move for a reader who asked for less \
                 motion"
            )]
        );
    }
}
