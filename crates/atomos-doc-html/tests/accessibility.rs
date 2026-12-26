// SPDX-License-Identifier: Apache-2.0

//! WCAG 2.2 AA's machine-checkable criteria on the page (decision 0314
//! §5): 1.1.1 a name for every drawing that means something, the others
//! hidden from a screen reader; 1.3.1 one first-level heading, headings
//! that go down a level at a time, tables with header cells; 1.4.3 text at
//! 4.5:1 and 1.4.11 shapes at 3:1, read from the style sheet in light and
//! dark as the manual's check reads mdBook's themes; 2.4.1 a link that
//! skips to the document; 2.4.2 a title; 2.4.6 every part named by its
//! heading; 3.1.1 and 3.1.2 the languages of the page and of its first
//! page; 4.1.2 a name and a role for every control. The criteria no
//! machine can judge (meaningful sequence, a link's purpose in its
//! context) are judged by eye on the golden pages.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use atomos_contrast::ratio;
use proptest::prelude::*;

use common::dom::{Node, parse};
use common::{any_document, office};

/// The style sheet, as the page holds it after its faces.
const SHEET: &str = include_str!("../data/page.css");

/// The parsed page of `document`.
fn parsed(document: &atomos_doc_model::Document) -> Rc<Node> {
    parse(&atomos_doc_html::render(document).expect("the page")).0
}

/// Every element with an id, by its id.
fn by_id(root: &Rc<Node>) -> BTreeMap<String, Rc<Node>> {
    root.all()
        .into_iter()
        .filter_map(|node| node.attribute("id").map(|id| (id, node)))
        .collect()
}

/// The criteria every page meets, whatever its model.
fn meets_the_criteria(root: &Rc<Node>) {
    let ids = by_id(root);
    // 1.1.1: every drawing is a verdict's shape beside its word, hidden.
    for drawing in root.elements("svg") {
        assert_eq!(drawing.attribute("aria-hidden").as_deref(), Some("true"));
    }
    // 1.3.1 and 2.4.6: one first-level heading; a heading goes down one
    // level at a time; every section named by a heading that says
    // something.
    let levels: Vec<u32> = root
        .all()
        .iter()
        .filter_map(|node| match node.tag().as_str() {
            "h1" => Some(1),
            "h2" => Some(2),
            "h3" => Some(3),
            _ => None,
        })
        .collect();
    assert_eq!(levels.iter().filter(|level| **level == 1).count(), 1_usize);
    assert_eq!(levels.first(), Some(&1));
    for pair in levels.windows(2) {
        assert!(
            pair[1] <= pair[0] + 1,
            "a heading skips a level: {levels:?}"
        );
    }
    for section in root.elements("section") {
        let label = section
            .attribute("aria-labelledby")
            .expect("a section's name");
        let heading = ids.get(&label).expect("the section's heading");
        assert!(matches!(heading.tag().as_str(), "h1" | "h2"));
        assert_ne!(heading.content().trim(), "");
    }
    // 2.4.6: a numbered heading's text, as a screen reader and a search
    // read it, is its number, a space, then its title.
    for heading in root.elements("h2") {
        let numbers: Vec<Rc<Node>> = heading
            .elements("span")
            .into_iter()
            .filter(|span| span.attribute("class").as_deref() == Some("number"))
            .collect();
        if let [number] = numbers.as_slice() {
            let text = heading.content();
            let title = text.strip_prefix(&format!("{} ", number.content()));
            assert!(
                title.is_some_and(|title| !title.trim().is_empty() && title == title.trim()),
                "a numbered heading reads {text:?}"
            );
        }
    }
    // 2.4.1: the first link skips to the document.
    let skip = root.elements("a").into_iter().next().expect("a link");
    assert_eq!(skip.attribute("href").as_deref(), Some("#document"));
    assert_eq!(
        ids.get("document").map(|node| node.tag()),
        Some("main".to_owned())
    );
    // 2.4.2: the page has a title that names the document.
    let title = root.elements("title").into_iter().next().expect("a title");
    assert!(title.content().contains("release document"));
    // 3.1.1 and 3.1.2: the page is English; the first page says its own
    // language.
    let html = root.elements("html").into_iter().next().expect("html");
    assert_eq!(html.attribute("lang").as_deref(), Some("en"));
    let start = ids.get("start").expect("the first page");
    assert!(matches!(
        start.attribute("lang").as_deref(),
        Some("en" | "de")
    ));
    // 4.1.2: every control has a name and its role.
    for button in root.elements("button") {
        assert_eq!(button.attribute("type").as_deref(), Some("button"));
        assert_ne!(button.content().trim(), "");
        assert!(button.attribute("aria-pressed").is_some());
    }
    for input in root.elements("input") {
        assert!(
            input
                .attribute("aria-label")
                .is_some_and(|label| !label.is_empty())
        );
    }
    for label in root.elements("label") {
        assert_eq!(label.elements("select").len(), 1);
        assert_ne!(label.content().trim(), "");
    }
    for link in root.elements("a") {
        assert!(!link.content().trim().is_empty(), "a link with no words");
    }
    for details in root.elements("details") {
        assert_eq!(details.children.borrow()[0].tag(), "summary");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DOCUMENT-20. Technique: property. Oracle: specification.
    /// Property (oracle: WCAG 2.2's success criteria named above): every
    /// page meets them, whatever its model.
    #[test]
    fn every_page_meets_the_machine_checkable_criteria(document in any_document()) {
        meets_the_criteria(&parsed(&document));
    }
}

/// Verifies: REQ-DOCUMENT-20. Technique: partition. Oracle: specification.
/// Example (oracle: the same criteria): the office's page, English and
/// German.
#[test]
fn the_office_s_pages_meet_the_machine_checkable_criteria() {
    meets_the_criteria(&parsed(&office("en")));
    meets_the_criteria(&parsed(&office("de")));
}

/// The variables a block of the sheet sets, by name.
fn variables(block: &str) -> BTreeMap<String, String> {
    block
        .split(';')
        .filter_map(|declaration| declaration.trim().split_once(':'))
        .filter(|(name, _)| name.trim().starts_with("--"))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect()
}

/// The body of the first block of the sheet whose selector line is
/// `selector`, from `start` on.
fn block<'a>(sheet: &'a str, selector: &str) -> &'a str {
    let start = sheet
        .find(&format!("{selector} {{"))
        .unwrap_or_else(|| panic!("no block {selector}"))
        + selector.len()
        + 2;
    let end = sheet[start..].find('}').expect("the block's end") + start;
    &sheet[start..end]
}

/// A colour the sheet writes -- `#rgb`, `#rrggbb` or `hsl(h, s%, l%)` --
/// in sRGB's components from 0 to 1.
fn colour(value: &str) -> [f64; 3] {
    if let Some(hex) = value.strip_prefix('#') {
        let long: String = if hex.len() == 3 {
            hex.chars().flat_map(|digit| [digit, digit]).collect()
        } else {
            hex.to_owned()
        };
        let component = |at: usize| {
            f64::from(u8::from_str_radix(&long[at..at + 2], 16).expect("a hex digit")) / 255.0
        };
        return [component(0), component(2), component(4)];
    }
    let inner = value
        .strip_prefix("hsl(")
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or_else(|| panic!("no colour: {value}"));
    let parts: Vec<f64> = inner
        .split(',')
        .map(|part| part.trim().trim_end_matches('%').parse().expect("a number"))
        .collect();
    let (hue, saturation, lightness) = (parts[0] / 360.0, parts[1] / 100.0, parts[2] / 100.0);
    // CSS Color 4, "Converting HSL colors to sRGB colors".
    let channel = |offset: f64| {
        let k = (offset + hue * 12.0) % 12.0;
        let a = saturation * lightness.min(1.0 - lightness);
        lightness - a * (k - 3.0).min(9.0 - k).clamp(-1.0, 1.0)
    };
    [channel(0.0), channel(8.0), channel(4.0)]
}

/// Verifies: REQ-DOCUMENT-20. Technique: boundary. Oracle: specification.
/// Boundary (oracle: CSS Color 4's forms and WCAG 2.2's definition of the
/// contrast ratio): the sheet's colours read in each form it writes them
/// -- `#rgb`, `#rrggbb`, `hsl()` -- give black on white 21:1, a colour on
/// itself 1:1, and mdBook's light link on white the ratio its colour gives.
#[test]
fn the_sheet_s_colours_are_read_as_css_writes_them() {
    assert!((ratio(colour("#000"), colour("hsl(0, 0%, 100%)")) - 21.0).abs() < 1e-9);
    assert!((ratio(colour("#20609f"), colour("#20609f")) - 1.0).abs() < 1e-9);
    assert!((ratio(colour("#20609f"), colour("#ffffff")) - 6.49).abs() < 0.01);
    assert!((colour("hsl(120, 100%, 25%)")[1] - 0.5).abs() < 1e-9);
}

/// The sheet's rules, its comments taken out: each innermost block's
/// selector and its declarations, by property.
fn rules(sheet: &str) -> Vec<(String, BTreeMap<String, String>)> {
    let mut uncommented = String::new();
    let mut rest = sheet;
    while let Some(start) = rest.find("/*") {
        uncommented.push_str(&rest[..start]);
        let end = rest[start..].find("*/").expect("a comment's end") + start + 2;
        rest = &rest[end..];
    }
    uncommented.push_str(rest);
    uncommented
        .split('}')
        .filter_map(|piece| piece.rsplit_once('{'))
        .map(|(head, body)| {
            let selector = head.rsplit('{').next().unwrap_or(head).trim().to_owned();
            let declarations = body
                .split(';')
                .filter_map(|declaration| declaration.split_once(':'))
                .map(|(property, value)| (property.trim().to_owned(), value.trim().to_owned()))
                .collect();
            (selector, declarations)
        })
        .collect()
}

/// The variables `value` names by `var(--...)`.
fn named(value: &str) -> Vec<String> {
    value
        .split("var(")
        .skip(1)
        .filter_map(|after| after.split_once(')'))
        .map(|(name, _)| name.trim().to_owned())
        .collect()
}

/// The lines that set nothing apart a reader must see -- a table's rules,
/// a quotation's edge -- which 1.4.11 asks no contrast of.
const DECORATION: [&str; 2] = ["--table-border-color", "--quote-border"];

/// Verifies: REQ-DOCUMENT-20. Technique: exhaustive. Oracle: specification.
/// Exhaustive over the sheet's rules (oracle: WCAG 2.2, 1.4.3 and 1.4.11,
/// the pairs read from the sheet's own declarations as the browser reads
/// them): in light and in dark, every rule that sets a text's colour and
/// the background it stands on sets them at 4.5:1 or more; every colour a
/// shape is drawn in -- a verdict's hue, an outline, a control's edge, a
/// drawing's fill or stroke -- is at 3:1 or more on the page, the page's
/// own colour drawn on a shape standing for the same pair; and the dark
/// colours the system's preference chooses are the switch's. The texts
/// that take their colour or their background from around them are
/// measured where Chromium draws them (`tests/browser.rs`).
#[test]
fn every_colour_holds_its_contrast_in_light_and_in_dark() {
    let light = variables(block(SHEET, ":root"));
    let dark = variables(block(SHEET, ":root[data-theme=\"dark\"]"));
    assert_eq!(
        dark,
        variables(block(SHEET, "    :root:not([data-theme=\"light\"])"))
    );
    let mut texts = BTreeSet::new();
    let mut shapes = BTreeSet::new();
    // A variable a rule sets to another, as each verdict sets `--hue`, is
    // judged by the colours it is set to, which are read where it is set.
    let aliases: BTreeSet<String> = rules(SHEET)
        .into_iter()
        .flat_map(|(_, declarations)| declarations.into_iter())
        .filter(|(property, value)| property.starts_with("--") && value.starts_with("var("))
        .map(|(property, _)| property)
        .collect();
    for (_, declarations) in rules(SHEET) {
        let background = declarations
            .iter()
            .filter(|(property, _)| property.starts_with("background"))
            .flat_map(|(_, value)| named(value))
            .next();
        if let (Some(text), Some(background)) = (
            declarations
                .get("color")
                .and_then(|value| named(value).into_iter().next()),
            background,
        ) {
            texts.insert((text, background));
        }
        for (property, value) in &declarations {
            if ["--hue", "fill", "stroke"].contains(&property.as_str())
                || property.starts_with("outline")
                || property.starts_with("border")
            {
                shapes.extend(named(value).into_iter().filter(|name| {
                    name != "--bg"
                        && !DECORATION.contains(&name.as_str())
                        && !aliases.contains(name)
                }));
            }
        }
    }
    assert!(texts.len() >= 3, "the pairs read: {texts:?}");
    assert!(
        texts.contains(&("--fg".to_owned(), "--bg".to_owned())),
        "{texts:?}"
    );
    assert!(
        shapes.len() >= 7 && shapes.contains("--blockquote-caution-color"),
        "the shapes read: {shapes:?}"
    );
    for (theme, colours) in [("light", &light), ("dark", &dark)] {
        let of = |name: &str| {
            colour(
                colours
                    .get(name)
                    .unwrap_or_else(|| panic!("{theme} sets no {name}")),
            )
        };
        for (text, background) in &texts {
            let measured = ratio(of(text), of(background));
            assert!(
                measured >= 4.5,
                "{theme}: {text} on {background} is {measured:.2}:1"
            );
        }
        for shape in &shapes {
            let measured = ratio(of(shape), of("--bg"));
            assert!(
                measured >= 3.0,
                "{theme}: {shape} on --bg is {measured:.2}:1"
            );
        }
    }
}
