// SPDX-License-Identifier: Apache-2.0

//! What a search engine and a reader's assistive technology read of the
//! built site, checked (CONTRIBUTING §8b), so that a regression fails the
//! build: on each of the site's pages one `<h1>` and headings that go down
//! a level at a time, a title, a description, a canonical address where the
//! page is indexed, a text for every image, and links whose words say where
//! they lead; and over the whole output every link followed to a file of
//! it, as the manual's are, and every asset loaded by something.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

/// The words of a link that say nothing of where it leads, in lower case.
const VAGUE: [&str; 9] = [
    "click here",
    "here",
    "link",
    "more",
    "read more",
    "learn more",
    "this",
    "this page",
    "go",
];

/// One link of a page: where it leads, and its words.
#[derive(Debug, Default)]
struct Link {
    /// Its `href`.
    href: String,
    /// Its `aria-label`, which a reader hears instead of its text.
    label: Option<String>,
    /// Its text, and the text of every image in it.
    text: String,
}

/// What a page says of itself, read.
#[derive(Debug, Default)]
struct Outline {
    /// Each heading's level, in order.
    headings: Vec<u32>,
    /// The `<title>`'s text, where there is one.
    title: Option<String>,
    /// The description's text, where there is one.
    description: Option<String>,
    /// The canonical address, where one is named.
    canonical: Option<String>,
    /// Each image without an `alt`, by its `src`.
    unnamed: Vec<String>,
    /// Each link, closed.
    links: Vec<Link>,
}

/// What the tokenizer hands over, collected.
#[derive(Default)]
struct Collector {
    /// The page's outline.
    outline: RefCell<Outline>,
    /// Whether the title's text is being read.
    titled: RefCell<bool>,
    /// The link being read, where one is open.
    link: RefCell<Option<Link>>,
}

impl TokenSink for Collector {
    type Handle = ();

    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        match token {
            Token::CharacterTokens(text) => {
                if *self.titled.borrow() {
                    let mut outline = self.outline.borrow_mut();
                    outline.title.get_or_insert_default().push_str(&text);
                }
                if let Some(link) = self.link.borrow_mut().as_mut() {
                    link.text.push_str(&text);
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(Tag {
                kind: TagKind::EndTag,
                name,
                ..
            }) => {
                match &*name {
                    "title" => *self.titled.borrow_mut() = false,
                    "a" => {
                        if let Some(link) = self.link.borrow_mut().take() {
                            self.outline.borrow_mut().links.push(link);
                        }
                    }
                    _ => {}
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(Tag {
                kind: TagKind::StartTag,
                name,
                attrs,
                ..
            }) => {
                let attribute = |wanted: &str| {
                    attrs
                        .iter()
                        .find(|attribute| &*attribute.name.local == wanted)
                        .map(|attribute| attribute.value.to_string())
                };
                let mut outline = self.outline.borrow_mut();
                match &*name {
                    "title" => *self.titled.borrow_mut() = true,
                    "meta" if attribute("name").as_deref() == Some("description") => {
                        outline.description = attribute("content");
                    }
                    "link" if attribute("rel").as_deref() == Some("canonical") => {
                        outline.canonical = attribute("href");
                    }
                    "img" => match attribute("alt") {
                        Some(alt) => {
                            if let Some(link) = self.link.borrow_mut().as_mut() {
                                link.text.push_str(&alt);
                            }
                        }
                        None => outline.unnamed.push(attribute("src").unwrap_or_default()),
                    },
                    "a" => {
                        if let Some(href) = attribute("href") {
                            *self.link.borrow_mut() = Some(Link {
                                href,
                                label: attribute("aria-label"),
                                text: String::new(),
                            });
                        }
                    }
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        outline.headings.push(u32::from(name.as_bytes()[1] - b'0'));
                    }
                    _ => {}
                }
                match &*name {
                    "script" => TokenSinkResult::RawData(RawKind::ScriptData),
                    "style" => TokenSinkResult::RawData(RawKind::Rawtext),
                    _ => TokenSinkResult::Continue,
                }
            }
            _ => TokenSinkResult::Continue,
        }
    }
}

/// `html` read for its outline.
fn outline(html: &str) -> Outline {
    let tokenizer = Tokenizer::new(Collector::default(), TokenizerOpts::default());
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(html));
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    tokenizer.sink.outline.take()
}

/// What the site's page `file`, its HTML `html`, lacks for a search engine
/// and a reader: `canonical` the address it is to name as its own, where it
/// is indexed.
pub(super) fn page_faults(file: &str, html: &str, canonical: Option<&str>) -> Vec<String> {
    let read = outline(html);
    let mut faults = Vec::new();
    let firsts = read.headings.iter().filter(|level| **level == 1).count();
    if firsts != 1 || read.headings.first() != Some(&1) {
        faults.push(format!(
            "{file} has {firsts} <h1>, and is to open its headings with one, its only one"
        ));
    }
    for pair in read.headings.windows(2) {
        if pair[1] > pair[0] + 1 {
            faults.push(format!(
                "{file} goes from <h{}> to <h{}>, and is to go down one level at a time",
                pair[0], pair[1]
            ));
        }
    }
    for (what, text) in [("<title>", &read.title), ("description", &read.description)] {
        if text.as_deref().is_none_or(|text| text.trim().is_empty()) {
            faults.push(format!("{file} has no {what}, which a search engine shows"));
        }
    }
    if let Some(canonical) = canonical
        && read.canonical.as_deref() != Some(canonical)
    {
        faults.push(format!(
            "{file} is to name {canonical} as its canonical address, and names {}",
            read.canonical.as_deref().unwrap_or("none")
        ));
    }
    for source in &read.unnamed {
        faults.push(format!(
            "{file} shows {source} with no `alt`, which says what it shows or, empty, that it \
             is ornament"
        ));
    }
    for link in &read.links {
        let words = link.label.as_deref().unwrap_or(&link.text);
        let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
        if words.is_empty() || VAGUE.contains(&words.to_lowercase().as_str()) {
            faults.push(format!(
                "{file} links to {} with the words {words:?}, which say nothing of where it leads",
                link.href
            ));
        }
    }
    faults
}

/// What the output `tree` -- every file of `public/`, by its path -- breaks
/// as a whole, served at `served` on its host: a link that leads to no
/// file of it or loads anything from another site, and an asset that
/// nothing loads but `named`, those named only by an address in full -- the
/// preview card, the manifest's icons.
pub(super) fn output_faults(
    tree: &BTreeMap<String, Vec<u8>>,
    served: &str,
    named: &BTreeSet<String>,
) -> Vec<String> {
    let (mut faults, counted) = crate::manual::links::broken(tree, served);
    faults.extend(
        tree.keys()
            .filter(|path| path.starts_with("assets/"))
            .filter(|path| !counted.reached.contains(*path) && !named.contains(*path))
            .map(|path| {
                format!("{path} is loaded by nothing the site holds, and is to be left out")
            }),
    );
    faults
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{output_faults, page_faults};

    #[test]
    fn a_sound_page_has_no_fault() {
        let html = "<title>atomos</title><meta name=\"description\" content=\"d\">\
             <link rel=\"canonical\" href=\"https://example.org/\">\
             <script>if (a < b) { '<h1>' }</script><style>h1 {}</style>\
             <h1>a</h1><h2>b</h2><h3>c</h3><h2>d</h2><h3>e</h3>\
             <a href=\"manual/\">Read the manual</a><a href=\"x\" aria-label=\"The source\">→</a>\
             <a href=\"y\"><img src=\"m.svg\" alt=\"atomos\"></a><img src=\"o.svg\" alt=\"\">\
             <a name=\"old\">here</a>";
        assert_eq!(
            page_faults("index.html", html, Some("https://example.org/")),
            Vec::<String>::new()
        );
        // A page not indexed names no canonical address.
        assert_eq!(
            page_faults(
                "404.html",
                &html.replace("rel=\"canonical\"", "rel=\"x\""),
                None
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn every_lack_of_a_page_is_named() {
        let html = "<title> </title><h2>a</h2><h1>b</h1><h1>c</h1><h3>d</h3>\
             <link rel=\"canonical\" href=\"https://example.org/other/\">\
             <img src=\"a.png\"><a href=\"m/\">Read more</a><a href=\"n/\"> </a>\
             <a href=\"o/\" aria-label=\"here\">The manual</a>";
        assert_eq!(
            page_faults("a.html", html, Some("https://example.org/")),
            [
                "a.html has 2 <h1>, and is to open its headings with one, its only one",
                "a.html goes from <h1> to <h3>, and is to go down one level at a time",
                "a.html has no <title>, which a search engine shows",
                "a.html has no description, which a search engine shows",
                "a.html is to name https://example.org/ as its canonical address, and names \
                 https://example.org/other/",
                "a.html shows a.png with no `alt`, which says what it shows or, empty, that it \
                 is ornament",
                "a.html links to m/ with the words \"Read more\", which say nothing of where it \
                 leads",
                "a.html links to n/ with the words \"\", which say nothing of where it leads",
                "a.html links to o/ with the words \"here\", which say nothing of where it leads",
            ]
        );
        assert_eq!(
            page_faults("b.html", "<p>", Some("https://example.org/"))[0],
            "b.html has 0 <h1>, and is to open its headings with one, its only one"
        );
        assert!(
            page_faults("b.html", "<p>", Some("https://example.org/")).contains(
                &"b.html is to name https://example.org/ as its canonical address, and names none"
                    .to_owned()
            )
        );
    }

    #[test]
    fn an_asset_nothing_loads_and_a_link_to_nothing_are_named() {
        let tree: BTreeMap<String, Vec<u8>> = [
            (
                "index.html",
                "<link rel=\"stylesheet\" href=\"assets/a.css\"><a href=\"gone/\">g</a>",
            ),
            ("assets/a.css", "@font-face { src: url(\"f.woff2\") }"),
            ("assets/f.woff2", ""),
            ("assets/card.png", ""),
            ("assets/left.png", ""),
        ]
        .into_iter()
        .map(|(path, text)| (path.to_owned(), text.as_bytes().to_vec()))
        .collect();
        let named: BTreeSet<String> = ["assets/card.png".to_owned()].into_iter().collect();
        assert_eq!(
            output_faults(&tree, "/", &named),
            [
                "index.html links to gone/: the build made no gone/index.html",
                "assets/left.png is loaded by nothing the site holds, and is to be left out",
            ]
        );
    }
}
