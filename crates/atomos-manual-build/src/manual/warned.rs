// SPDX-License-Identifier: Apache-2.0

//! What mdBook only warns of, held as a fault of the manual's. mdBook 0.5
//! says its warnings through `tracing` alone, which no program of atomos
//! listens to (decision 0023): a warning it gives would reach nobody. So
//! each one it can give of the manual is a rule the build holds itself,
//! read as mdBook reads what it warns of, and the build fails on it.
//!
//! - an `[output.html]` table it cannot read, where it would build with
//!   its defaults, and a file of the theme it cannot read, where it would
//!   take its own ([`configured`]);
//! - a `README.md` beside an `index.md`, both the directory's index to it
//!   ([`readme`]);
//! - a file a page includes that includes another -- stricter than mdBook,
//!   which warns only where it stops ten files deep and leaves the rest
//!   out, so that no include comes near that depth -- and the
//!   `{{#playpen}}` it reads under its new name ([`includes`]);
//! - a page's HTML that does not balance -- a tag not closed, an end tag
//!   that closes nothing open, HTML its tokenizer cannot read -- and a
//!   footnote defined twice or never referenced ([`rendered`]);
//! - an icon of Font Awesome's mdBook has none of, and a search index past
//!   the size it warns of ([`built`]).
//!
//! The rest it says of a preprocessor or a renderer that is a program,
//! which `book.toml` names none of (`book::runs_nothing`), or as an error
//! that fails the build anyway.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, Tag as HtmlTag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer,
    TokenizerOpts,
};
use mdbook_driver::book::{Book, BookItem};
use mdbook_driver::config::{Config, HtmlConfig};
use mdbook_markdown::pulldown_cmark::{Event, Tag};
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};

/// The files of a theme mdBook 0.5 reads in place of its own, each by its
/// path in the theme's directory (`mdbook-html`'s `Theme::new`).
const THEME: [&str; 19] = [
    "index.hbs",
    "head.hbs",
    "redirect.hbs",
    "header.hbs",
    "toc.js.hbs",
    "toc.html.hbs",
    "book.js",
    "css/chrome.css",
    "css/general.css",
    "css/print.css",
    "css/variables.css",
    "highlight.js",
    "clipboard.min.js",
    "highlight.css",
    "tomorrow-night.css",
    "ayu-highlight.css",
    "fonts/fonts.css",
    "favicon.png",
    "favicon.svg",
];

/// The size of a search index mdBook warns of, in bytes: past it, every
/// reader's browser loads that much before the search answers.
const SEARCH_INDEX: usize = 10_000_000;

/// The `[output.html]` table of `config`, as mdBook's renderer reads it, or
/// why it cannot be read: mdBook would build with its defaults then -- no
/// theme of the manual's, no numbers, no folded sidebar -- and say so only
/// in a log line.
pub(super) fn html(config: &Config) -> Result<HtmlConfig, String> {
    config
        .get::<HtmlConfig>("output.html")
        .map(Option::unwrap_or_default)
        .map_err(|error| {
            format!(
                "book.toml: mdBook cannot read `[output.html]`: {}; it would build the manual \
                 with its defaults",
                atomos_error::said(error.as_ref())
            )
        })
}

/// Every file of the theme of the book in `root`, as `html` names its
/// directory, that is there and that mdBook cannot read: it would take its
/// own in its place, and say so only in a log line.
pub(super) fn configured(html: &HtmlConfig, root: &Path) -> Vec<String> {
    let directory = html.theme_dir(root);
    THEME
        .iter()
        .map(|name| directory.join(name))
        .filter(|path| path.exists())
        .filter_map(|path| {
            std::fs::read(&path).err().map(|error| {
                format!(
                    "{}: mdBook cannot read it: {}; it would put its own in its place",
                    path.strip_prefix(root).unwrap_or(&path).display(),
                    atomos_error::said(&error)
                )
            })
        })
        .collect()
}

/// The page at `source`, in the book's `sources`, where it is a
/// `README.md` with an `index.md` beside it: mdBook makes it the
/// directory's `index.html`, as it would the `index.md`.
pub(super) fn readme(sources: &Path, source: &Path) -> Option<String> {
    let readme = source
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|stem| stem.eq_ignore_ascii_case("readme"));
    let index = source.with_file_name("index.md");
    (readme && sources.join(&index).exists()).then(|| {
        format!(
            "{}: mdBook makes it the index of its directory, as it would {} beside it; a \
             directory has one index",
            source.display(),
            index.display()
        )
    })
}

/// A directive of mdBook's in `text` -- `{{#include path}}` -- that is
/// not escaped: its kind, and what follows the kind.
fn directives(text: &str) -> Vec<(&str, &str)> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("{{") {
        let escaped = rest[..at].ends_with('\\');
        let after = &rest[at + 2..];
        rest = after;
        let Some(directive) = after.trim_start().strip_prefix('#') else {
            continue;
        };
        let Some(end) = directive.find("}}") else {
            break;
        };
        let inside = &directive[..end];
        let kind_ends = inside
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(inside.len());
        let (kind, arguments) = inside.split_at(kind_ends);
        if !escaped && !kind.is_empty() && arguments.starts_with(char::is_whitespace) {
            found.push((kind, arguments.trim()));
        }
    }
    found
}

/// Every directive of the page `text`, at `at` in `directory`, that mdBook
/// would only warn of: `{{#playpen}}`, the old name of `{{#playground}}`,
/// and a file included that itself includes another -- mdBook follows
/// those ten files deep and leaves the rest out. A file that is not there
/// is left in the page as its directive, which `pages::unresolved` names.
pub(super) fn includes(at: &str, text: &str, directory: &Path) -> Vec<String> {
    let mut faults = Vec::new();
    for (kind, arguments) in directives(text) {
        if !matches!(
            kind,
            "include" | "rustdoc_include" | "playground" | "playpen"
        ) {
            continue;
        }
        if kind == "playpen" {
            faults.push(format!(
                "{at}: `{{{{#playpen {arguments}}}}}` is `{{{{#playground}}}}` by its old name"
            ));
        }
        let Some(file) = arguments.split_whitespace().next() else {
            continue;
        };
        let file = match kind {
            "include" | "rustdoc_include" => file.split(':').next().unwrap_or(file),
            _ => file,
        };
        let Ok(included) = std::fs::read_to_string(directory.join(file)) else {
            continue;
        };
        if directives(&included).iter().any(|(kind, _)| {
            matches!(
                *kind,
                "include" | "rustdoc_include" | "playground" | "playpen"
            )
        }) {
            faults.push(format!(
                "{at}: it includes {file}, which includes a file itself; mdBook follows includes \
                 ten files deep and leaves out the rest, so a page includes files that include \
                 nothing"
            ));
        }
    }
    faults
}

/// What mdBook's tokenizer hands over, as it reads a page's HTML: the text
/// of a script or a style is text, not tags.
#[derive(Default)]
struct Tokens {
    /// Every token, in order.
    tokens: RefCell<Vec<Token>>,
}

impl TokenSink for Tokens {
    type Handle = ();

    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        let raw = match &token {
            Token::TagToken(HtmlTag {
                kind: TagKind::StartTag,
                name,
                ..
            }) => match &**name {
                "script" => Some(RawKind::ScriptData),
                "style" => Some(RawKind::Rawtext),
                _ => None,
            },
            _ => None,
        };
        self.tokens.borrow_mut().push(token);
        raw.map_or(TokenSinkResult::Continue, TokenSinkResult::RawData)
    }
}

/// `html`'s tokens, as mdBook reads them.
fn tokens(html: &str) -> Vec<Token> {
    let tokenizer = Tokenizer::new(Tokens::default(), TokenizerOpts::default());
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(html));
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    tokenizer.sink.tokens.take()
}

/// Whether an element of this name has no end tag.
fn is_void(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

/// What is open where mdBook renders a page: an element of the Markdown's,
/// or one of its HTML's, by name.
enum Open {
    /// A paragraph, a list, an emphasis: closed by the Markdown.
    Markdown,
    /// An element its HTML opened: closed by its end tag.
    Html(String),
}

/// A page as mdBook renders it, read for what it would only warn of.
struct Rendering<'a> {
    /// The page, as a fault names it.
    at: &'a str,
    /// What is open, the innermost last.
    open: Vec<Open>,
    /// Every footnote defined, in order.
    defined: Vec<String>,
    /// Every footnote referenced.
    referenced: BTreeSet<String>,
    /// What it found.
    faults: Vec<String>,
}

impl Rendering<'_> {
    /// `html`, one HTML block or one inline tag, read as mdBook reads it.
    fn html(&mut self, html: &str) {
        for token in tokens(html) {
            match token {
                Token::TagToken(tag) if tag.kind == TagKind::StartTag => {
                    if !(is_void(&tag.name) || tag.self_closing) {
                        self.open.push(Open::Html(tag.name.to_string()));
                    }
                }
                Token::TagToken(tag) => match self.open.last() {
                    Some(Open::Html(name)) if *name == *tag.name => {
                        self.open.pop();
                    }
                    _ => self.faults.push(format!(
                        "{}: its end tag `</{}>` closes nothing open; HTML in a page balances",
                        self.at, tag.name
                    )),
                },
                Token::ParseError(why) => self.faults.push(format!(
                    "{}: mdBook cannot read its HTML `{}`: {why}",
                    self.at,
                    html.trim()
                )),
                _ => {}
            }
        }
    }

    /// The Markdown's element ended: every element of HTML opened within
    /// it and left open named, and it closed.
    fn ended(&mut self) {
        while let Some(Open::Html(name)) = self.open.last() {
            self.faults.push(format!(
                "{}: `<{name}>` is not closed before the Markdown around it ends; HTML in a page \
                 balances",
                self.at
            ));
            self.open.pop();
        }
        self.open.pop();
    }
}

/// The events of `events` up to the end of the element just begun, passed
/// over: an image's alt text, mdBook reads as text alone.
fn passed<'a>(events: &mut impl Iterator<Item = Event<'a>>) {
    let mut depth = 0_usize;
    for event in events {
        match event {
            Event::Start(_) => depth += 1,
            Event::End(_) if depth == 0 => return,
            Event::End(_) => depth -= 1,
            _ => {}
        }
    }
}

/// Everything in the page `content`, at `at`, that mdBook would only warn
/// of as it renders it with `options`: an element of its HTML not closed,
/// or closed by an end tag of another, or left open at its end; HTML its
/// tokenizer cannot read; a footnote defined twice, or never referenced.
/// An end tag closes an element its own HTML opened -- mdBook would let
/// one close the Markdown's paragraph, and warn of the end tag after it.
pub(super) fn rendered(at: &str, content: &str, options: &MarkdownOptions) -> Vec<String> {
    let mut rendering = Rendering {
        at,
        open: Vec::new(),
        defined: Vec::new(),
        referenced: BTreeSet::new(),
        faults: Vec::new(),
    };
    let mut events = new_cmark_parser(content, options);
    while let Some(event) = events.next() {
        match event {
            Event::Start(Tag::HtmlBlock) => {
                let mut html = String::new();
                for event in events.by_ref() {
                    match event {
                        Event::Html(text) | Event::Text(text) => html.push_str(&text),
                        _ => break,
                    }
                }
                rendering.html(&html);
            }
            Event::Start(Tag::Image { .. } | Tag::MetadataBlock(_)) => passed(&mut events),
            Event::Start(Tag::FootnoteDefinition(name)) => {
                if rendering.defined.iter().any(|defined| **defined == *name) {
                    rendering.faults.push(format!(
                        "{at}: its footnote `{name}` is defined twice; mdBook shows the first"
                    ));
                    passed(&mut events);
                } else {
                    rendering.defined.push(name.to_string());
                    rendering.open.push(Open::Markdown);
                }
            }
            Event::Start(_) => rendering.open.push(Open::Markdown),
            Event::End(_) => rendering.ended(),
            Event::InlineHtml(html) => rendering.html(&html),
            Event::FootnoteReference(name) => {
                rendering.referenced.insert(name.to_string());
            }
            _ => {}
        }
    }
    for open in std::mem::take(&mut rendering.open) {
        if let Open::Html(name) = open {
            rendering.faults.push(format!(
                "{at}: `<{name}>` is not closed by the page's end; HTML in a page balances"
            ));
        }
    }
    for name in &rendering.defined {
        if !rendering.referenced.contains(name) {
            rendering.faults.push(format!(
                "{at}: its footnote `{name}` is referenced nowhere; mdBook leaves it out"
            ));
        }
    }
    rendering.faults
}

/// Every page of `book` as mdBook renders it with the options of `html`,
/// the generated ones among them, read by [`rendered`]; each named by the
/// file it is written in, or its path in the book.
pub(super) fn pages(book: &Book, html: &HtmlConfig) -> Vec<String> {
    let mut options = MarkdownOptions::default();
    options.smart_punctuation = html.smart_punctuation;
    options.definition_lists = html.definition_lists;
    options.admonitions = html.admonitions;
    let mut faults = Vec::new();
    for item in book.iter() {
        if let BookItem::Chapter(chapter) = item {
            let at = chapter
                .source_path
                .as_ref()
                .or(chapter.path.as_ref())
                .map_or_else(|| chapter.name.clone(), |path| path.display().to_string());
            faults.extend(rendered(&at, &chapter.content, &options));
        }
    }
    faults
}

/// The icon an `<i>` of these classes asks Font Awesome for, as mdBook
/// reads them: its last `fa-` class that names no style.
fn icon(classes: &str) -> Option<&str> {
    classes
        .split(' ')
        .filter(|class| !matches!(*class, "fa-regular" | "fa-solid" | "fa-brands"))
        .filter_map(|class| class.strip_prefix("fa-"))
        .next_back()
}

/// Every `<i>` of a built page with nothing in it that asks for an icon
/// of Font Awesome's: one mdBook did not find, as it draws each it finds
/// in its place.
fn undrawn(html: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut asked: Option<String> = None;
    for token in tokens(html) {
        asked = match token {
            Token::TagToken(tag) if &*tag.name == "i" && tag.kind == TagKind::StartTag => {
                let classes = tag
                    .attrs
                    .iter()
                    .find(|attribute| &*attribute.name.local == "class")
                    .map_or_default(|attribute| attribute.value.to_string());
                let icon = icon(&classes).map(str::to_owned);
                if tag.self_closing {
                    found.extend(icon);
                    None
                } else {
                    icon
                }
            }
            Token::TagToken(tag) if &*tag.name == "i" && tag.kind == TagKind::EndTag => {
                found.extend(asked);
                None
            }
            _ => None,
        };
    }
    found
}

/// Everything of a built manual, its files by their paths, that mdBook
/// would only have warned of: an icon of Font Awesome's it has none of, and
/// a search index past the size it warns of.
pub(super) fn built(files: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let mut faults = Vec::new();
    for (path, bytes) in files {
        let file = Path::new(path);
        let name = file
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_default();
        if name.starts_with("searchindex") {
            let index = json_length(bytes);
            if index > SEARCH_INDEX {
                faults.push(format!(
                    "{path}: the search index is {index} bytes, past the {SEARCH_INDEX} mdBook \
                     warns of; a reader's browser loads it whole"
                ));
            }
        }
        if file
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("html"))
        {
            faults.extend(undrawn(&String::from_utf8_lossy(bytes)).into_iter().map(|icon| {
                format!("{path}: mdBook has no icon `fa-{icon}` of Font Awesome's, and shows none")
            }));
        }
    }
    faults
}

/// How mdBook 0.5.4 writes its search index into `searchindex.js`: the
/// JSON, each backslash and `'` in it escaped, between these two.
const SEARCH_SCRIPT: (&[u8], &[u8]) = (
    b"window.search = Object.assign(window.search, JSON.parse('",
    b"'));",
);

/// The length of the JSON a search index's script holds, as mdBook
/// measures it before it writes the script: the script's own where it is
/// not in mdBook's form.
fn json_length(script: &[u8]) -> usize {
    let (before, after) = SEARCH_SCRIPT;
    let Some(json) = script
        .strip_prefix(before)
        .and_then(|rest| rest.strip_suffix(after))
    else {
        return script.len();
    };
    // Each escape is a backslash before the byte it escapes.
    let mut escapes = 0;
    let mut bytes = json.iter();
    while let Some(byte) = bytes.next() {
        if *byte == b'\\' {
            escapes += 1;
            bytes.next();
        }
    }
    json.len().saturating_sub(escapes)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use mdbook_driver::config::Config;
    use mdbook_markdown::MarkdownOptions;

    use super::{built, configured, html, includes, readme, rendered};

    /// What the page `content` is found to break.
    fn read(content: &str) -> Vec<String> {
        rendered("p.md", content, &MarkdownOptions::default())
    }

    /// Verifies: REQ-DOCS-273. Technique: decision-table (HTML around Markdown,
    /// a script, a figure, an image's alt, a footnote used). Oracle:
    /// specification -- no fault.
    #[test]
    fn html_that_balances_with_markdown_within_and_a_scripts_text_is_no_fault() {
        for page in [
            "# A page\n\nSome <span class=\"a\">*marked*</span> text.<br>\n",
            "<details>\n<summary>More</summary>\n\nA paragraph.\n\n</details>\n",
            "<script>if (a < b) { c = '</div>'; }</script>\n",
            "<figure>\n<img src=\"a.png\" alt=\"\">\n<figcaption>A</figcaption>\n</figure>\n",
            "![an <b>alt</b>](a.png)\n",
            "A note[^one].\n\n[^one]: Said here.\n",
        ] {
            assert_eq!(read(page), Vec::<String>::new(), "{page}");
        }
    }

    /// Verifies: REQ-DOCS-273. Technique: decision-table (a tag left open at a
    /// Markdown end, at the page's end, an end tag closing nothing, HTML the
    /// tokenizer cannot read). Oracle: specification -- each fault named.
    #[test]
    fn html_left_open_or_closed_out_of_turn_or_unreadable_is_named() {
        assert_eq!(
            read("Some <span>text\n\nand more</span>.\n"),
            [
                "p.md: `<span>` is not closed before the Markdown around it ends; HTML in a page \
                 balances",
                "p.md: its end tag `</span>` closes nothing open; HTML in a page balances",
            ]
        );
        assert_eq!(
            read("<div>\n\nA paragraph.\n"),
            ["p.md: `<div>` is not closed by the page's end; HTML in a page balances"]
        );
        let unreadable = read("<div a=\"1\"b=\"2\">\n</div>\n");
        assert_eq!(unreadable.len(), 1, "{unreadable:?}");
        assert!(
            unreadable[0].starts_with("p.md: mdBook cannot read its HTML `<div a=\"1\"b=\"2\">"),
            "{unreadable:?}"
        );
    }

    /// Verifies: REQ-DOCS-273. Technique: decision-table. Oracle: specification
    /// -- mdBook 0.5.4's two footnote warnings, each named.
    #[test]
    fn a_footnote_defined_twice_or_referenced_nowhere_is_named() {
        assert_eq!(
            read("A note[^one].\n\n[^one]: First.\n\n[^one]: Again.\n\n[^two]: Alone.\n"),
            [
                "p.md: its footnote `one` is defined twice; mdBook shows the first",
                "p.md: its footnote `two` is referenced nowhere; mdBook leaves it out",
            ]
        );
    }

    /// Verifies: REQ-DOCS-273. Technique: decision-table (an include of a plain
    /// file, an escaped one, one of a file not there, one of a file that
    /// includes, `{{#playpen}}`). Oracle: specification.
    #[test]
    fn a_playpen_and_an_included_file_that_includes_are_named_and_an_escaped_one_is_not() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::write(root.join("plain.toml"), "a = 1\n").expect("written");
        std::fs::write(root.join("nested.md"), "{{ #include plain.toml }}\n").expect("written");
        assert_eq!(
            includes(
                "p.md",
                "{{#include plain.toml:2}}\n\\{{#include nested.md}}\n{{#include gone.md}}\n",
                root
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            includes(
                "p.md",
                "{{#include nested.md:1:2}}\n{{#playpen plain.toml}}\n",
                root
            ),
            [
                "p.md: it includes nested.md, which includes a file itself; mdBook follows \
                 includes ten files deep and leaves out the rest, so a page includes files that \
                 include nothing",
                "p.md: `{{#playpen plain.toml}}` is `{{#playground}}` by its old name",
            ]
        );
    }

    /// Verifies: REQ-DOCS-273. Technique: decision-table. Oracle: specification
    /// -- mdBook's index preprocessor's warning, named.
    #[test]
    fn a_readme_beside_an_index_is_named_and_one_alone_is_not() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let sources = directory.path();
        std::fs::create_dir_all(sources.join("part")).expect("made");
        std::fs::write(sources.join("part/ReadMe.md"), "# Part\n").expect("written");
        assert_eq!(readme(sources, "part/ReadMe.md".as_ref()), None);
        std::fs::write(sources.join("part/index.md"), "# Part\n").expect("written");
        assert_eq!(
            readme(sources, "part/ReadMe.md".as_ref()).as_deref(),
            Some(
                "part/ReadMe.md: mdBook makes it the index of its directory, as it would \
                 part/index.md beside it; a directory has one index"
            )
        );
        assert_eq!(readme(sources, "part/index.md".as_ref()), None);
    }

    /// Verifies: REQ-DOCS-273. Technique: decision-table. Oracle: specification
    /// -- mdBook's configuration and theme warnings, named.
    #[test]
    fn an_html_table_or_a_theme_file_mdbook_cannot_read_is_named() {
        let config = |toml: &str| toml.parse::<Config>().expect("a configuration");
        let why = html(&config("[output.html]\nsmart-punctation = true\n")).expect_err("refused");
        assert!(
            why.starts_with("book.toml: mdBook cannot read `[output.html]`: "),
            "{why}"
        );
        let read = html(&config("[output.html]\ntheme = \"look\"\n")).expect("read");

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("look/fonts")).expect("made");
        std::fs::write(root.join("look/fonts/fonts.css"), "").expect("written");
        assert_eq!(configured(&read, root), Vec::<String>::new());
        // A directory where mdBook reads a file of the theme.
        std::fs::create_dir_all(root.join("look/index.hbs")).expect("made");
        let found = configured(&read, root);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("look/index.hbs: mdBook cannot read it: "),
            "{found:?}"
        );
    }

    /// Verifies: REQ-DOCS-273. Technique: boundary (the search index at and
    /// past 10,000,000 bytes), decision-table (icons drawn and not). Oracle:
    /// specification.
    #[test]
    fn an_icon_mdbook_did_not_draw_and_a_search_index_past_its_size_are_named() {
        let files = |list: &[(&str, Vec<u8>)]| {
            list.iter()
                .map(|(path, bytes)| ((*path).to_owned(), bytes.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(
            built(&files(&[
                (
                    "a.html",
                    b"<i class=\"fa\"></i><i class=\"fa fa-x\">text</i><i>plain</i>".to_vec()
                ),
                ("searchindex-0123abcd.js", vec![b' '; 10_000_000]),
            ])),
            Vec::<String>::new()
        );
        // In mdBook's form, the JSON is measured, as mdBook measures it:
        // its escapes and the script around it are not counted.
        let (before, after) = super::SEARCH_SCRIPT;
        let script = |json: &[u8]| [before, json, after].concat();
        let mut escaped = vec![b' '; 9_999_998];
        escaped.extend_from_slice(b"\\\\\\'");
        assert_eq!(super::json_length(&script(&escaped)), 10_000_000);
        assert_eq!(
            built(&files(&[("searchindex-0123abcd.js", script(&escaped))])),
            Vec::<String>::new()
        );
        escaped.push(b' ');
        assert_eq!(
            built(&files(&[("searchindex-0123abcd.js", script(&escaped))])),
            [
                "searchindex-0123abcd.js: the search index is 10000001 bytes, past the 10000000 \
              mdBook warns of; a reader's browser loads it whole"
            ]
        );
        assert_eq!(
            built(&files(&[
                (
                    "a.html",
                    b"<i class=\"fa-solid fa-gone\"></i><i class=\"fas fa-none\"/>".to_vec()
                ),
                ("searchindex-0123abcd.js", vec![b' '; 10_000_001]),
            ])),
            [
                "a.html: mdBook has no icon `fa-gone` of Font Awesome's, and shows none",
                "a.html: mdBook has no icon `fa-none` of Font Awesome's, and shows none",
                "searchindex-0123abcd.js: the search index is 10000001 bytes, past the 10000000 \
                 mdBook warns of; a reader's browser loads it whole",
            ]
        );
    }
}
