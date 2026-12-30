// SPDX-License-Identifier: Apache-2.0

//! The site's pages and what is made with them: each page rendered from its
//! template by atomos's own Jinja engine (decision 0030) and set into the
//! layout; the hash tree the start page draws; the machine's file it
//! shows; and what tells a browser and a search engine about the pages --
//! the Content Security Policy, the sitemap, `robots.txt`, the web app
//! manifest and `security.txt`.

use std::cell::RefCell;
use std::collections::BTreeMap;

use atomos_jinja::{Environment, Value};
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use jiff::Span;
use jiff::civil::Date;

use super::Error;

/// A template's value of `pairs`.
pub(super) fn object<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    pairs.into_iter().collect()
}

/// `template`, named `name`, rendered with `context`: as HTML, every
/// value it prints escaped wherever it is, by the environment and never by
/// a block the template opens (decision 0030, amended 2026-12-21).
pub(super) fn rendered(name: &str, template: &str, context: Value) -> Result<String, Error> {
    let mut environment = Environment::new();
    environment.set_html_escaped();
    let compiled = environment
        .template_from_named_str(name, template)
        .map_err(|source| Error::Template {
            template: name.to_owned(),
            source,
        })?;
    let mut html = Vec::new();
    compiled
        .render_to_write(context, &mut html)
        .map_err(|source| Error::Template {
            template: name.to_owned(),
            source,
        })?;
    Ok(String::from_utf8_lossy(&html).into_owned())
}

/// How many blocks the start page's hash tree has: a power of two, so that
/// every level above them pairs up whole, 8, 4, 2 and 1.
const BLOCKS: usize = 8;

/// The hash tree's drawing: the width of a block's column and the height
/// of a row, in the units of the edges' `viewBox`, and the share of a row a
/// node's height takes. The page lays the nodes out in a grid of a column
/// for each block and a row for each level, beneath one for the signature,
/// every row equally high and each node `NODE` of its row (`.verity__tree`
/// in `site.css`); the edges are drawn over the same grid, stretched to it,
/// so that each ends where its nodes are at any width.
const COLUMN: f64 = 80.0;
/// The height of a row of the drawing, in the edges' units.
const ROW: f64 = 100.0;
/// The share of its row a node is high.
const NODE: f64 = 0.4;

/// The SHA-256 of each block's text, `atomos block <n>`, and above each
/// pair of digests the SHA-256 of the two, level by level up to the one
/// root: the levels, from the blocks up.
fn levels() -> Vec<Vec<[u8; 32]>> {
    let mut levels: Vec<Vec<[u8; 32]>> = vec![
        (0..BLOCKS)
            .map(|block| {
                atomos_cryptography::digest::content(format!("atomos block {block}").as_bytes())
            })
            .collect(),
    ];
    while let Some(level) = levels.last().filter(|level| level.len() > 1) {
        let above = level
            .chunks(2)
            .map(|pair| atomos_cryptography::digest::content(&pair.concat()))
            .collect();
        levels.push(above);
    }
    levels
}

/// Where the node `position` of the level `level` of a tree of `height`
/// levels is drawn: the middle of the columns of the blocks beneath it,
/// across, and the middle of its row, down -- the root's row beneath the
/// signature's, the blocks' last.
fn centre(level: usize, position: usize, height: usize) -> (f64, f64) {
    let spanned = f64::from(1_u32 << level);
    let across = (f64::from(u32::try_from(position).unwrap_or(0)) + 0.5) * spanned * COLUMN;
    let row = height - level;
    let down = (f64::from(u32::try_from(row).unwrap_or(0)) + 0.5) * ROW;
    (across, down)
}

/// The hash tree the start page draws: eight blocks, and above each pair
/// the hash of their two digests, up to one root -- as `site.js` computes
/// it again when a reader changes a block. Its nodes, the root first and
/// the blocks last, each level from the left -- the order the page's grid
/// places them in, a row each -- and the edge from each node to its parent,
/// a curve from the top of the one to the bottom of the other; the
/// signature's line above the root; and the drawing's size.
pub(super) fn verity() -> Value {
    let levels = levels();
    let height = levels.len();
    let half = ROW * NODE / 2.0;
    let (mut nodes, mut edges) = (Vec::new(), Vec::new());
    for (level, hashes) in levels.iter().enumerate().rev() {
        let kind = match level {
            0 => "block",
            _ if level + 1 == height => "root",
            _ => "hash",
        };
        for (position, digest) in hashes.iter().enumerate() {
            nodes.push(object([
                ("level", Value::from(level)),
                ("position", Value::from(position)),
                ("number", Value::from(position + 1)),
                ("kind", Value::from(kind)),
                ("hash", Value::from(atomos_hexadecimal::encode(digest))),
            ]));
            if level + 1 < height {
                let (x1, y1) = centre(level, position, height);
                let (x2, y2) = centre(level + 1, position / 2, height);
                let (top, bottom) = (y1 - half, y2 + half);
                let middle = f64::midpoint(top, bottom);
                edges.push(object([
                    ("child", Value::from(format!("{level}-{position}"))),
                    (
                        "path",
                        Value::from(format!(
                            "M{x1} {top} C{x1} {middle} {x2} {middle} {x2} {bottom}"
                        )),
                    ),
                ]));
            }
        }
    }
    let (across, down) = centre(height - 1, 0, height);
    let root = levels
        .last()
        .and_then(|level| level.first())
        .map_or_else(String::new, atomos_hexadecimal::encode);
    object([
        ("nodes", Value::from(nodes)),
        ("edges", Value::from(edges)),
        (
            "signed",
            Value::from(format!("M{across} {} V{}", ROW * 0.75, down - half)),
        ),
        (
            "view",
            Value::from(format!(
                "0 0 {} {}",
                COLUMN * f64::from(u32::try_from(BLOCKS).unwrap_or(0)),
                ROW * f64::from(u32::try_from(height + 1).unwrap_or(0))
            )),
        ),
        ("root", Value::from(root)),
    ])
}

/// What a page runs and styles of its own, inline: what a Content Security
/// Policy refuses unless it allows it by its hash, or not at all.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Inline {
    /// Each `<script>` without a `src` that a browser runs, its text whole;
    /// a block of data, such as JSON-LD, is not run, and not one.
    pub(super) scripts: Vec<String>,
    /// Each `style` attribute's value.
    pub(super) styles: Vec<String>,
    /// Each `<style>` element's text.
    pub(super) sheets: Vec<String>,
    /// Each event handler's attribute value, `onclick` and its kind, and
    /// each address that is a `javascript:` one.
    pub(super) handlers: Vec<String>,
}

/// The types a `<script>` is run as, HTML's JavaScript MIME types and
/// `module`: a script of any other type is a block of data.
const RUN: [&str; 17] = [
    "",
    "module",
    "application/ecmascript",
    "application/javascript",
    "application/x-ecmascript",
    "application/x-javascript",
    "text/ecmascript",
    "text/javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/x-javascript",
];

/// HTML's void elements, which have no end tag and hold nothing.
const VOID: [&str; 13] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr",
];

/// What the tokenizer hands over, collected.
#[derive(Default)]
struct Collector {
    /// What was found inline.
    found: RefCell<Inline>,
    /// The text of the script or style element being read, and which of
    /// the two it is, where one is.
    raw: RefCell<Option<(Raw, String)>>,
    /// The elements open where the tokenizer is, outermost first.
    open: RefCell<Vec<String>>,
    /// Each element set where HTML's content model does not allow it.
    misplaced: RefCell<Vec<String>>,
}

/// An element whose text is read whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Raw {
    /// A script a browser runs.
    Script,
    /// A block of data, which nothing runs.
    Data,
    /// A style sheet.
    Sheet,
}

impl Collector {
    /// An element named `name` opened inside the ones open: named where
    /// HTML does not allow it there, a `<dl>` holding only groups of terms
    /// and their descriptions.
    fn opened(&self, name: &str, holds: bool) {
        let mut open = self.open.borrow_mut();
        let parent = open.last().map(String::as_str);
        let grandparent = open
            .len()
            .checked_sub(2)
            .and_then(|at| open.get(at))
            .map(String::as_str);
        let allowed = |names: &[&str]| names.contains(&name);
        let wrong = match (grandparent, parent) {
            (_, Some("dl")) => !allowed(&["dt", "dd", "div", "script", "template"]),
            (Some("dl"), Some("div")) => !allowed(&["dt", "dd", "script", "template"]),
            _ => false,
        };
        if wrong {
            self.misplaced.borrow_mut().push(format!(
                "<{name}> in <{}>, which holds only the terms and descriptions of a <dl> \
                 (HTML's content model)",
                open.iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join("> <")
            ));
        }
        if holds {
            open.push(name.to_owned());
        }
    }

    /// An element named `name` closed: it and every one opened inside it
    /// and left open.
    fn closed(&self, name: &str) {
        let mut open = self.open.borrow_mut();
        if let Some(at) = open.iter().rposition(|opened| opened == name) {
            open.truncate(at);
        }
    }
}

impl TokenSink for Collector {
    type Handle = ();

    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        match token {
            Token::CharacterTokens(text) => {
                if let Some((_, raw)) = self.raw.borrow_mut().as_mut() {
                    raw.push_str(&text);
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(Tag {
                kind: TagKind::EndTag,
                name,
                ..
            }) => {
                if matches!(&*name, "script" | "style")
                    && let Some((raw, text)) = self.raw.borrow_mut().take()
                {
                    let mut found = self.found.borrow_mut();
                    match raw {
                        Raw::Script => found.scripts.push(text),
                        Raw::Sheet => found.sheets.push(text),
                        Raw::Data => {}
                    }
                }
                self.closed(&name);
                TokenSinkResult::Continue
            }
            Token::TagToken(Tag {
                kind: TagKind::StartTag,
                name,
                attrs,
                self_closing,
                ..
            }) => {
                self.opened(&name, !self_closing && !VOID.contains(&&*name));
                let mut found = self.found.borrow_mut();
                for attribute in &attrs {
                    let (attribute, value) = (&*attribute.name.local, &*attribute.value);
                    if attribute == "style" {
                        found.styles.push(value.to_owned());
                    } else if attribute.starts_with("on")
                        || value
                            .trim_start()
                            .get(..11)
                            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("javascript:"))
                    {
                        found.handlers.push(value.to_owned());
                    }
                }
                let attribute = |wanted: &str| {
                    attrs
                        .iter()
                        .find(|attribute| &*attribute.name.local == wanted)
                        .map(|attribute| attribute.value.trim().to_ascii_lowercase())
                };
                let raw = match &*name {
                    "style" => Raw::Sheet,
                    "script"
                        if attribute("type").is_some_and(|kind| !RUN.contains(&kind.as_str())) =>
                    {
                        Raw::Data
                    }
                    "script" => Raw::Script,
                    _ => return TokenSinkResult::Continue,
                };
                if raw == Raw::Sheet || attribute("src").is_none() {
                    *self.raw.borrow_mut() = Some((raw, String::new()));
                }
                TokenSinkResult::RawData(if raw == Raw::Sheet {
                    RawKind::Rawtext
                } else {
                    RawKind::ScriptData
                })
            }
            _ => TokenSinkResult::Continue,
        }
    }
}

/// `html` read by HTML's tokenizer into what `Collector` collects.
fn collected(html: &str) -> Collector {
    let tokenizer = Tokenizer::new(Collector::default(), TokenizerOpts::default());
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(html));
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    tokenizer.sink
}

/// What `html` runs and styles inline.
pub(super) fn inline(html: &str) -> Inline {
    collected(html).found.take()
}

/// Every element of `html` set where HTML's content model does not allow
/// it, which an accessibility checker reads as a broken structure.
pub(super) fn misplaced(html: &str) -> Vec<String> {
    collected(html).misplaced.take()
}

/// The site's own pages' policy: nothing but the site's own files, no
/// inline script or style, no form, no base, no plugin. As a `<meta>`
/// tag it says no `frame-ancestors`, which only a header can.
pub(super) const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; \
    upgrade-insecure-requests";

/// The policy of the manual's pages: mdBook's inline scripts, style
/// sheets, `style` attributes and event handlers allowed by their SHA-256
/// alone, its own files, its fonts and its table of contents in a frame of
/// its own.
pub(super) fn manual_policy(inline: &Inline) -> String {
    let hashed = |texts: &[&String]| {
        let mut hashes: Vec<String> = texts
            .iter()
            .map(|text| {
                format!(
                    " 'sha256-{}'",
                    atomos_cryptography::base64::encode(&atomos_cryptography::digest::standard(
                        atomos_cryptography::digest::Standard::CspHashSource,
                        text.as_bytes(),
                    ))
                )
            })
            .collect();
        hashes.sort();
        hashes.dedup();
        hashes.concat()
    };
    // An attribute's text is allowed by its hash only where the policy says
    // `'unsafe-hashes'` (CSP Level 3, 6.7.3).
    let allowed = |elements: &[String], attributes: &[String]| {
        let unsafe_hashes = if attributes.is_empty() {
            ""
        } else {
            " 'unsafe-hashes'"
        };
        let texts: Vec<&String> = elements.iter().chain(attributes).collect();
        format!("{unsafe_hashes}{}", hashed(&texts))
    };
    format!(
        "default-src 'none'; script-src 'self'{}; style-src 'self'{}; \
         img-src 'self' data:; font-src 'self'; frame-src 'self'; connect-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'self'; upgrade-insecure-requests",
        allowed(&inline.scripts, &inline.handlers),
        allowed(&inline.sheets, &inline.styles),
    )
}

/// `text` safe within XML's text and attributes.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The sitemap (sitemaps.org's protocol 0.9): every address of `addresses`,
/// each beneath `url`.
pub(super) fn sitemap(url: &str, addresses: &[String]) -> String {
    let mut text = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    text.extend(addresses.iter().map(|address| {
        format!(
            "  <url><loc>{}</loc></url>\n",
            escaped(&format!("{url}{address}"))
        )
    }));
    text.push_str("</urlset>\n");
    text
}

/// `robots.txt`, for the site at `url` served at `served` on its host:
/// everything may be read but the manual's page of every page at once and
/// its table of contents, which are the other pages again; and where the
/// sitemap is. A crawler reads it only at the host's root: beneath a
/// directory of a host, the host's own is the one read.
pub(super) fn robots(url: &str, served: &str) -> String {
    format!(
        "User-agent: *\nAllow: {served}\nDisallow: {served}manual/print.html\n\
         Disallow: {served}manual/toc.html\n\nSitemap: {url}sitemap.xml\n"
    )
}

/// `date`, a day written `YYYY-MM-DD`, read as a day of the proleptic
/// Gregorian calendar, as jiff counts it (decision 0107); nothing where it
/// is no such day.
pub(super) fn day(date: &str) -> Option<Date> {
    let bytes = date.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range.clone())
            .filter(|part| part.iter().all(u8::is_ascii_digit))
            .and_then(|_| date.get(range))
            .and_then(|part| part.parse::<i16>().ok())
    };
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    // Two digits are a month and a day of an `i8` each; the calendar
    // refuses a day that is not one -- the 31st of April.
    Date::new(year, i8::try_from(month).ok()?, i8::try_from(day).ok()?).ok()
}

/// How long a `security.txt` holds after the day the site is dated by, in
/// days: less than a year, as RFC 9116 (2.5.5) recommends, so that a copy
/// left unpublished goes stale rather than vouching for a contact no longer
/// read.
const HELD: i64 = 364;

/// `.well-known/security.txt` (RFC 9116) of the site at `url`, dated by the
/// day `dated`: where a weakness of atomos is reported -- the project's one
/// contact address (Q-420), as a `mailto:` URI -- the security policy that
/// says how, at `policy`, in which language, where the file itself is, and
/// when it expires: [`HELD`] days later, held at 9999-12-31, the last day
/// the calendar has and RFC 3339's four digits of a year write.
pub(super) fn security(url: &str, policy: &str, dated: Date) -> String {
    let expires = dated.saturating_add(Span::new().days(HELD));
    let address = atomos_namespace::ADDRESS;
    format!(
        "# Where to report a weakness of atomos: privately, by email, as the security\n\
         # policy says. Written by `cargo xtask build site` (CONTRIBUTING §8b).\n\
         Contact: mailto:{address}\n\
         Expires: {expires}T00:00:00Z\n\
         Policy: {policy}\n\
         Preferred-Languages: en\n\
         Canonical: {url}.well-known/security.txt\n"
    )
}

/// The web app manifest (W3C Web Application Manifest): the site's name and
/// description, its colours, and its icons -- each `(path, sizes, type)`
/// from the site's root, where the manifest is -- with the start page as
/// where it opens.
pub(super) fn manifest(
    description: &str,
    (background, theme): (&str, &str),
    icons: &[(&str, &str, &str)],
) -> Result<String, Error> {
    let icons: Vec<Value> = icons
        .iter()
        .map(|(src, sizes, kind)| {
            object([
                ("src", Value::from(*src)),
                ("sizes", Value::from(*sizes)),
                ("type", Value::from(*kind)),
            ])
        })
        .collect();
    let manifest = object([
        ("name", Value::from("atomos")),
        ("short_name", Value::from("atomos")),
        ("description", Value::from(description)),
        ("lang", Value::from("en-GB")),
        ("start_url", Value::from("./")),
        ("scope", Value::from("./")),
        ("display", Value::from("browser")),
        ("background_color", Value::from(background)),
        ("theme_color", Value::from(theme)),
        ("icons", Value::from(icons)),
    ]);
    let mut text = rendered(
        "manifest.webmanifest",
        "{{ manifest|tojson }}",
        object([("manifest", manifest)]),
    )?;
    text.push('\n');
    Ok(text)
}

/// Every key of `map`, as a list a template can loop over.
pub(super) fn listed<T>(map: &BTreeMap<String, T>, value: impl Fn(&T) -> Value) -> Value {
    map.iter()
        .map(|(key, item)| (key.as_str(), value(item)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_jinja::Value;
    use jiff::civil::date;

    use super::{
        Inline, day, inline, listed, manifest, manual_policy, misplaced, object, rendered, robots,
        security, sitemap, verity,
    };
    use crate::site::Error;

    #[test]
    fn a_template_is_rendered_as_html_and_a_fault_in_it_named_with_the_template() {
        // Escaped with no `autoescape` block: every template is HTML.
        let html = rendered(
            "page.html",
            "{{ a }} {{ b|safe }} {{ a|tojson }}",
            object([("a", Value::from("<x>")), ("b", Value::from("<y>"))]),
        )
        .expect("rendered");
        assert_eq!(html, "&lt;x&gt; <y> \"\\u003cx\\u003e\"");
        for template in ["{% if %}", "{{ unset }}"] {
            let Err(Error::Template { template: name, .. }) =
                rendered("broken.html", template, object([]))
            else {
                panic!("{template}: refused");
            };
            assert_eq!(name, "broken.html");
        }
    }

    /// `template` rendered with `value` as `v`.
    fn filled(template: &str, value: Value) -> String {
        rendered("test.html", template, object([("v", value)])).expect("rendered")
    }

    #[test]
    fn the_hash_tree_is_eight_blocks_hashed_in_pairs_to_one_root() {
        let tree = verity();
        // The root first, then each level from the left, the blocks last:
        // the order the page's grid places them in, a level a row.
        assert_eq!(
            filled(
                "{% for n in v.nodes %}{{ n.level }}{{ n.kind[0] }}{{ n.position }} {% endfor %}",
                tree.clone()
            ),
            "3r0 2h0 2h1 1h0 1h1 1h2 1h3 0b0 0b1 0b2 0b3 0b4 0b5 0b6 0b7 "
        );
        assert_eq!(filled("{{ v.edges|length }}", tree.clone()), "14");
        // The root is the SHA-256 of its two children's digests, as site.js
        // computes it, and each block the SHA-256 of its text.
        let digest = |index: usize| {
            atomos_hexadecimal::decode::<Vec<u8>>(filled(
                &format!("{{{{ v.nodes[{index}].hash }}}}"),
                tree.clone(),
            ))
            .expect("hex")
        };
        assert_eq!(
            filled("{{ v.root }} {{ v.nodes[0].hash }}", tree.clone()),
            format!(
                "{0} {0}",
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                    &[digest(1), digest(2)].concat()
                ))
            )
        );
        assert_eq!(
            digest(7),
            atomos_cryptography::digest::content(b"atomos block 0")
        );
        assert_eq!(
            filled("{{ v.view }} | {{ v.signed }}", tree.clone()),
            "0 0 640 500 | M320 75 V130"
        );
        // An edge runs from the top of its node to the bottom of its parent,
        // in the middle of the two nodes beneath that: the edges in the
        // nodes' order, the root's children's first.
        assert_eq!(
            filled(
                "{% for e in v.edges %}{% if e.child == '0-1' or e.child == '2-1' %}\
                 {{ e.path }} | {% endif %}{% endfor %}",
                tree
            ),
            "M480 230 C480 200 320 200 320 170 | M120 430 C120 400 80 400 80 370 | "
        );
    }

    #[test]
    fn each_node_of_the_hash_tree_stands_between_its_children_a_row_above() {
        let height = super::levels().len();
        assert_eq!(
            super::levels().iter().map(Vec::len).collect::<Vec<_>>(),
            [8, 4, 2, 1]
        );
        for level in 1..height {
            for position in 0..(super::BLOCKS >> level) {
                let (across, down) = super::centre(level, position, height);
                let (left, below) = super::centre(level - 1, 2 * position, height);
                let (right, _) = super::centre(level - 1, 2 * position + 1, height);
                assert!(
                    (across - f64::midpoint(left, right)).abs() < f64::EPSILON,
                    "{level}-{position}"
                );
                assert!(
                    (below - down - super::ROW).abs() < f64::EPSILON,
                    "{level}-{position}"
                );
            }
        }
        // The blocks fill the drawing's width, a column each, and the root
        // stands in its middle, in the row beneath the signature's.
        assert_eq!(super::centre(0, 7, height), (600.0, 450.0));
        assert_eq!(super::centre(3, 0, height), (320.0, 150.0));
    }

    #[test]
    fn the_style_sheet_lays_the_hash_tree_out_as_its_edges_are_drawn() {
        // The rule of `selector` in the site's style sheet, from its brace
        // to its end.
        let sheet = include_str!("../../../../site/assets/site.css");
        let rule = |selector: &str| {
            let start = sheet
                .find(&format!("\n{selector} {{\n"))
                .unwrap_or_else(|| panic!("{selector} has a rule"));
            let rule = &sheet[start..];
            rule[..rule.find("\n}").expect("the rule ends")].to_owned()
        };
        let height = super::levels().len();
        // A column for each block, and a row for each level beneath the
        // signature's, as the drawing's units count them.
        let tree = rule(".verity__tree");
        assert!(
            tree.contains(&format!(
                "grid-template-columns: repeat({}, minmax(0, 1fr));",
                super::BLOCKS
            )),
            "{tree}"
        );
        assert!(
            tree.contains(&format!(
                "grid-template-rows: repeat({}, var(--verity-row));",
                height + 1
            )),
            "{tree}"
        );
        // Each node as high a share of its row as the edges end at.
        assert!(
            rule(".verity__node").contains(&format!("height: {}%;", super::NODE * 100.0)),
            "the node's height"
        );
        // Each level above the blocks spans the columns of the blocks
        // beneath it.
        for level in 1..height - 1 {
            assert!(
                rule(&format!(".verity__node[data-level=\"{level}\"]"))
                    .contains(&format!("grid-column-end: span {};", 1 << level)),
                "{level}"
            );
        }
        assert!(
            rule(".verity__node--root")
                .contains(&format!("grid-column-end: span {};", super::BLOCKS))
        );
    }

    #[test]
    fn a_pages_inline_scripts_and_styles_are_found_and_allowed_by_their_hashes() {
        let found = inline(
            "<html><script src=\"a.js\"></script><script>let a = 1 < 2;</script>\
             <script type=\"application/ld+json\">{\"a\": \"</p>\"}</script>\
             <script type=\"Module\">m()</script><style>p { a: b }</style>\
             <div style=\"clear: both\" onload=\"l()\"><script>b()</script><p style=\"x\">\
             <a href=\"javascript:j()\" title=\"javascript\">",
        );
        assert_eq!(
            found,
            Inline {
                scripts: vec![
                    "let a = 1 < 2;".to_owned(),
                    "m()".to_owned(),
                    "b()".to_owned()
                ],
                styles: vec!["clear: both".to_owned(), "x".to_owned()],
                sheets: vec!["p { a: b }".to_owned()],
                handlers: vec!["l()".to_owned(), "javascript:j()".to_owned()],
            }
        );
        assert_eq!(inline("<p>nothing inline</p>"), Inline::default());
        let policy = manual_policy(&found);
        assert!(
            policy.starts_with("default-src 'none'; script-src 'self' 'unsafe-hashes' 'sha256-"),
            "{policy}"
        );
        assert!(
            policy.contains("style-src 'self' 'unsafe-hashes' 'sha256-"),
            "{policy}"
        );
        // Elements alone are allowed by their hashes, with no attribute's.
        let elements = manual_policy(&Inline {
            scripts: vec!["a()".to_owned()],
            sheets: vec!["p {}".to_owned()],
            ..Inline::default()
        });
        assert!(
            elements.starts_with("default-src 'none'; script-src 'self' 'sha256-"),
            "{elements}"
        );
        assert!(!elements.contains("unsafe-hashes"), "{elements}");
        assert_eq!(
            manual_policy(&Inline::default()),
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
             font-src 'self'; frame-src 'self'; connect-src 'self'; base-uri 'none'; \
             form-action 'none'; frame-ancestors 'self'; upgrade-insecure-requests"
        );
    }

    #[test]
    fn an_element_a_description_list_cannot_hold_is_named_with_where_it_is() {
        assert_eq!(
            misplaced(
                "<dl><div><dt>a</dt><dd>b<svg><rect/></svg></dd></div><dt>c<br></dt><dd>d</dd>\
                 <script></script></dl><div><svg></svg></div>"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            misplaced("<dl><span>a</span><div><dt>b</dt><svg></svg></div></dl>"),
            [
                "<span> in <dl>, which holds only the terms and descriptions of a <dl> \
                 (HTML's content model)",
                "<svg> in <dl> <div>, which holds only the terms and descriptions of a <dl> \
                 (HTML's content model)",
            ]
        );
        // An end tag of nothing open is no element closed.
        assert_eq!(misplaced("</p><dl></dd><i></i></dl>").len(), 1);
    }

    #[test]
    fn the_server_and_the_search_engines_are_told_what_the_site_is() {
        let map = sitemap(
            "https://example.org/",
            &[String::new(), "a&b.html".to_owned()],
        );
        assert!(map.contains("<url><loc>https://example.org/</loc></url>"));
        assert!(map.contains("<loc>https://example.org/a&amp;b.html</loc>"));
        assert_eq!(
            robots("https://example.org/atomos/", "/atomos/"),
            "User-agent: *\nAllow: /atomos/\nDisallow: /atomos/manual/print.html\n\
             Disallow: /atomos/manual/toc.html\n\nSitemap: https://example.org/atomos/sitemap.xml\n"
        );
        let told = security(
            "https://example.org/",
            "https://example.org/r/blob/main/SECURITY.md",
            day("2026-12-21").expect("a day"),
        );
        assert_eq!(
            told.lines().skip(2).collect::<Vec<_>>(),
            [
                "Contact: mailto:info@ts13.de",
                "Expires: 2027-12-20T00:00:00Z",
                "Policy: https://example.org/r/blob/main/SECURITY.md",
                "Preferred-Languages: en",
                "Canonical: https://example.org/.well-known/security.txt",
            ]
        );
        let manifest = manifest(
            "a <d>",
            ("#ffffff", "#000000"),
            &[("assets/i.png", "192x192", "image/png")],
        )
        .expect("rendered");
        assert!(
            manifest.starts_with("{\"background_color\": \"#ffffff\", "),
            "{manifest}"
        );
        assert!(
            manifest.contains(
                "\"icons\": [{\"sizes\": \"192x192\", \"src\": \"assets/i.png\", \"type\": \
                 \"image/png\"}]"
            ),
            "{manifest}"
        );
        assert!(
            manifest.contains("\"description\": \"a \\u003cd\\u003e\""),
            "{manifest}"
        );
    }

    /// Partition and boundary: the epoch and the day before it, the leap
    /// days the Gregorian rule keeps (2000, 2024) and drops (1900, 2100),
    /// the first and last days four digits write, and each way the text is
    /// no day; the oracle is the Gregorian calendar.
    #[test]
    fn a_day_is_read_only_where_the_calendar_has_it() {
        for (written, (year, month, of_month)) in [
            ("1970-01-01", (1970, 1, 1)),
            ("1969-12-31", (1969, 12, 31)),
            ("2000-02-29", (2000, 2, 29)),
            ("2024-02-29", (2024, 2, 29)),
            ("0000-01-01", (0, 1, 1)),
            ("9999-12-31", (9999, 12, 31)),
        ] {
            assert_eq!(day(written), Some(date(year, month, of_month)), "{written}");
        }
        for wrong in [
            "1900-02-29",
            "2100-02-29",
            "2023-02-29",
            "2026-04-31",
            "2026-13-01",
            "2026-00-10",
            "2026-1-01",
            "2026/01/01",
            "20x6-01-01",
            "2026-01-0x",
            "2026-01-01T",
        ] {
            assert_eq!(day(wrong), None, "{wrong}");
        }
    }

    /// Partition and boundary: a security.txt expires 364 days after its
    /// day -- across the epoch, a leap day, a month's and a year's end --
    /// and at the calendar's last day where that is later; the oracle is
    /// Python's `datetime.date` plus `timedelta(364)`.
    #[test]
    fn a_security_txt_expires_364_days_after_its_day() {
        for (dated, expires) in [
            ((1969, 12, 31), "1970-12-30"),
            ((1999, 3, 2), "2000-02-29"),
            ((2024, 2, 29), "2025-02-27"),
            ((2026, 12, 21), "2027-12-20"),
            ((9999, 1, 1), "9999-12-31"),
            ((9999, 1, 2), "9999-12-31"),
            ((9999, 12, 31), "9999-12-31"),
        ] {
            let told = security(
                "https://example.org/",
                "https://example.org/r",
                date(dated.0, dated.1, dated.2),
            );
            assert!(
                told.contains(&format!("\nExpires: {expires}T00:00:00Z\n")),
                "{dated:?}: {told}"
            );
        }
    }

    #[test]
    fn a_map_is_listed_for_a_template_by_its_keys() {
        let map: BTreeMap<String, u32> = [("a".to_owned(), 1), ("b".to_owned(), 2)]
            .into_iter()
            .collect();
        let value = listed(&map, |number| Value::from(*number));
        assert_eq!(filled("{{ v.a }} {{ v.b }}", value), "1 2");
    }
}
