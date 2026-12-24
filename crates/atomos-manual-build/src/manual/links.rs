// SPDX-License-Identifier: Apache-2.0

//! Every link and anchor of the built manual, followed: each `href` and
//! `src` of a page to a file the build made, and each `#fragment` to an
//! `id` on the page it names -- what a reader clicks, after mdBook has
//! turned every `.md` into `.html` and every heading into an anchor. The
//! pages are read by html5ever's tokenizer, the one mdBook writes them
//! with (decision 0070).
//!
//! What a page loads with it -- a script, a style sheet, an image, an
//! object, each `srcset` candidate, and every `url()` and `@import` of its
//! style sheets, `<style>` elements and `style` attributes -- is followed
//! too, and refused where it comes from another site: the manual makes no
//! request to a third party (§8a).
//!
//! A link out of the manual is counted, not followed: the internet is no
//! input of a build. The weekly run that is to follow them is roadmap
//! M14.11, not built.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

/// How many links were followed, and how many lead out of the manual; and
/// every file of the build a link reached.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Counted {
    /// Followed to a file of the build, and its anchor.
    pub(crate) internal: usize,
    /// Leading out: `https:`, `mailto:`.
    pub(crate) external: usize,
    /// The files of the build reached, each as a path from its root.
    pub(crate) reached: BTreeSet<String>,
}

/// One page's anchors and links.
#[derive(Debug, PartialEq, Eq, Default)]
struct Page {
    /// Every `id`, and every `name` of an `a`.
    anchors: BTreeSet<String>,
    /// Every `href` and `src`, in order, and whether it is loaded with the
    /// page -- a script, a style sheet, an image -- rather than followed.
    links: Vec<(String, bool)>,
}

/// What the tokenizer hands over, collected.
#[derive(Default)]
struct Collector {
    page: RefCell<Page>,
    /// Whether the text handed over is a `<style>` element's.
    in_style: RefCell<bool>,
}

impl TokenSink for Collector {
    type Handle = ();

    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        let (name, attrs) = match token {
            Token::CharacterTokens(text) if *self.in_style.borrow() => {
                let mut page = self.page.borrow_mut();
                page.links
                    .extend(css_links(&text).into_iter().map(|link| (link, true)));
                return TokenSinkResult::Continue;
            }
            Token::TagToken(Tag {
                kind: TagKind::EndTag,
                name,
                ..
            }) => {
                if &*name == "style" {
                    *self.in_style.borrow_mut() = false;
                }
                return TokenSinkResult::Continue;
            }
            Token::TagToken(Tag {
                kind: TagKind::StartTag,
                name,
                attrs,
                ..
            }) => (name, attrs),
            _ => return TokenSinkResult::Continue,
        };
        let mut page = self.page.borrow_mut();
        // A link that names the page's canonical or another address of it
        // is said, not fetched -- unless any of its kinds is one a browser
        // fetches, `canonical stylesheet`.
        let named = &*name == "link"
            && attrs.iter().any(|attribute| {
                &*attribute.name.local == "rel"
                    && !attribute.value.trim().is_empty()
                    && attribute.value.split_ascii_whitespace().all(|rel| {
                        rel.eq_ignore_ascii_case("canonical")
                            || rel.eq_ignore_ascii_case("alternate")
                    })
            });
        for attribute in &attrs {
            let value = attribute.value.to_string();
            match &*attribute.name.local {
                "id" => {
                    page.anchors.insert(value);
                }
                "name" if &*name == "a" => {
                    page.anchors.insert(value);
                }
                "href" => {
                    let loaded = matches!(&*name, "link" | "use" | "image") && !named;
                    page.links.push((value, loaded));
                }
                "src" | "poster" => page.links.push((value, true)),
                "data" if &*name == "object" => page.links.push((value, true)),
                "srcset" | "imagesrcset" => page.links.extend(
                    value
                        .split(',')
                        .filter_map(|candidate| candidate.split_whitespace().next())
                        .map(|link| (link.to_owned(), true)),
                ),
                "style" => page
                    .links
                    .extend(css_links(&value).into_iter().map(|link| (link, true))),
                _ => {}
            }
        }
        // What is inside a script or a style is text, not tags: read on
        // as the browser does, or a `<` in a script would be a link.
        match &*name {
            "script" => TokenSinkResult::RawData(RawKind::ScriptData),
            "style" => {
                *self.in_style.borrow_mut() = true;
                TokenSinkResult::RawData(RawKind::Rawtext)
            }
            _ => TokenSinkResult::Continue,
        }
    }
}

/// A built page's anchors and links.
fn page(html: &str) -> Page {
    let tokenizer = Tokenizer::new(Collector::default(), TokenizerOpts::default());
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(html));
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    tokenizer.sink.page.take()
}

/// A file of the build whose links are followed: a page, or a style sheet,
/// whose fragments name nothing on it.
struct Document<'a> {
    /// Its path in the build.
    from: &'a str,
    /// Its links, and whether each is loaded with it.
    links: Vec<(String, bool)>,
    /// Whether a link's fragment names an anchor, as a page's does.
    anchored: bool,
}

/// Every `url()` and `@import` of a style sheet, its comments left out.
fn css_links(css: &str) -> Vec<String> {
    let mut text = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        text.push_str(&rest[..start]);
        rest = rest[start + 2..]
            .find("*/")
            .map_or("", |end| &rest[start + 2 + end + 2..]);
    }
    text.push_str(rest);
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

/// Whether `path` ends with `ending`, in any case.
fn ends_with(path: &str, ending: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|found| found.eq_ignore_ascii_case(ending))
}

/// Every link of the built tree that leads nowhere -- a file the build did
/// not make, an anchor not on the page it names, a path from the server's
/// root outside `served`, the path the tree is served at (`/`, or
/// `/atomos/` for a site in a directory of its server) -- and everything a
/// page or a style sheet loads from another site, a line each; and how many
/// were followed.
pub(crate) fn broken(tree: &BTreeMap<String, Vec<u8>>, served: &str) -> (Vec<String>, Counted) {
    let mut pages: BTreeMap<&str, Page> = tree
        .iter()
        .filter(|(path, _)| ends_with(path, "html"))
        .map(|(path, bytes)| (path.as_str(), page(&String::from_utf8_lossy(bytes))))
        .collect();
    // A style sheet's references load with every page that uses it, and
    // are read from where the sheet is; its anchors are nobody's.
    let sheets: Vec<(&str, Page)> = tree
        .iter()
        .filter(|(path, _)| ends_with(path, "css"))
        .map(|(path, bytes)| {
            let links = css_links(&String::from_utf8_lossy(bytes))
                .into_iter()
                .map(|link| (link, true))
                .collect();
            (
                path.as_str(),
                Page {
                    anchors: BTreeSet::new(),
                    links,
                },
            )
        })
        .collect();
    let mut found = Vec::new();
    let mut counted = Counted::default();
    let documents: Vec<Document> = pages
        .iter_mut()
        .map(|(from, held)| Document {
            from,
            links: std::mem::take(&mut held.links),
            anchored: true,
        })
        .chain(sheets.into_iter().map(|(from, sheet)| Document {
            from,
            links: sheet.links,
            anchored: false,
        }))
        .collect();
    for Document {
        from,
        links,
        anchored,
    } in &documents
    {
        for (link, loaded) in links {
            // What is in the link itself makes no request, whatever it
            // holds: an SVG's namespace is a URL nothing fetches.
            if link.starts_with("data:") || link.starts_with("javascript:") {
                continue;
            }
            if link.contains("://") || link.starts_with("mailto:") || link.starts_with("//") {
                if *loaded {
                    found.push(format!(
                        "{from} loads {link}: no page makes a request to a third party, and the \
                         copy on a disk works without the network (§8a)"
                    ));
                } else {
                    counted.external += 1;
                }
                continue;
            }
            counted.internal += 1;
            let (file, fragment) = link.split_once('#').unwrap_or((link, ""));
            let file = file.split_once('?').map_or(file, |(file, _)| file);
            let Some(target) = target(from, file, served) else {
                found.push(format!(
                    "{from} links to {link}: the build is served at {served}, and the link leads \
                     outside it"
                ));
                continue;
            };
            if !tree.contains_key(&target) {
                found.push(format!(
                    "{from} links to {link}: the build made no {target}"
                ));
                continue;
            }
            counted.reached.insert(target.clone());
            if fragment.is_empty() || !anchored {
                continue;
            }
            let anchored = pages
                .get(target.as_str())
                .is_some_and(|page| page.anchors.contains(fragment));
            if !anchored {
                found.push(format!(
                    "{from} links to {link}: {target} has no anchor {fragment:?}"
                ));
            }
        }
    }
    (found, counted)
}

/// The file of the tree a link's `file` names from the page `from`, a
/// directory's its `index.html`, the tree served at `served` on its host;
/// nothing where a path from the server's root leads outside it.
fn target(from: &str, file: &str, served: &str) -> Option<String> {
    let target = if file.is_empty() {
        from.to_owned()
    } else if file.starts_with('/') {
        let within = file
            .strip_prefix(served)
            .or_else(|| (format!("{file}/") == served).then_some(""))?;
        resolved("", within)
    } else {
        resolved(from, file)
    };
    Some(if target.is_empty() || target.ends_with('/') {
        format!("{target}index.html")
    } else {
        target
    })
}

/// A link's file, from the page it is on, as a path from the build's root;
/// `..` past the root stays, and finds nothing.
fn resolved(from: &str, file: &str) -> String {
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    let trailing = file.ends_with('/');
    for part in file.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let mut joined = parts.join("/");
    // A directory of the root itself is the root, `` -- not `/`.
    if trailing && !joined.is_empty() {
        joined.push('/');
    }
    joined
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::{any, proptest};

    use super::{broken, css_links, page, resolved};

    fn tree(files: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn a_page_gives_its_anchors_and_links_and_nothing_inside_a_script() {
        let read = page(
            "<h2 id=\"steps\">Steps</h2><a name=\"old\"></a><a href=\"b.html#x\">b</a>\
             <img src=\"i.svg\"><script>if (a<b) { x = '<a href=\"no.html\">'; }</script>\
             <style>a<b{}</style><span name=\"not-an-anchor\"></span>",
        );
        assert_eq!(
            read.anchors.into_iter().collect::<Vec<_>>(),
            ["old", "steps"]
        );
        assert_eq!(
            read.links,
            [("b.html#x".to_owned(), false), ("i.svg".to_owned(), true)]
        );
    }

    #[test]
    fn every_link_to_a_built_file_and_anchor_resolves_and_is_counted() {
        let built = tree(&[
            (
                "index.html",
                "<a href=\"guides/a.html#bond\">a</a><a href=\"#top\">t</a><p id=\"top\"></p>",
            ),
            (
                "guides/a.html",
                "<h2 id=\"bond\"></h2><a href=\"../index.html\">i</a><a href=\"./\">d</a>\
                 <a href=\"https://example.com/\">e</a><a href=\"mailto:x@example.com\">m</a>\
                 <link href=\"../css/a.css?v=1\"><a href=\"javascript:void(0)\">j</a>",
            ),
            ("guides/index.html", ""),
            ("css/a.css", "a{}"),
        ]);
        let (found, counted) = broken(&built, "/");
        assert!(found.is_empty(), "{found:?}");
        assert_eq!((counted.internal, counted.external), (5, 2));
        assert_eq!(
            counted.reached.into_iter().collect::<Vec<_>>(),
            [
                "css/a.css",
                "guides/a.html",
                "guides/index.html",
                "index.html"
            ]
        );
    }

    #[test]
    fn a_path_from_the_servers_root_is_read_beneath_the_path_the_build_is_served_at() {
        let built = tree(&[
            (
                "404.html",
                "<a href=\"/atomos/\">s</a><a href=\"/atomos\">t</a>\
                 <img src=\"/atomos/assets/a.svg\"><a href=\"/elsewhere/\">e</a>",
            ),
            ("index.html", ""),
            ("assets/a.svg", ""),
        ]);
        let (found, counted) = broken(&built, "/atomos/");
        assert_eq!(
            found,
            [
                "404.html links to /elsewhere/: the build is served at /atomos/, and the link \
                 leads outside it"
            ]
        );
        assert_eq!(
            counted.reached.into_iter().collect::<Vec<_>>(),
            ["assets/a.svg", "index.html"]
        );
    }

    #[test]
    fn a_link_to_no_file_or_to_no_anchor_is_named() {
        let built = tree(&[
            (
                "index.html",
                "<a href=\"gone.html\">g</a><a href=\"b.html#nowhere\">n</a><a href=\"/b.html#here\">r</a>",
            ),
            ("b.html", "<p id=\"here\"></p>"),
        ]);
        let (found, _) = broken(&built, "/");
        assert_eq!(
            found,
            [
                "index.html links to gone.html: the build made no gone.html",
                "index.html links to b.html#nowhere: b.html has no anchor \"nowhere\""
            ]
        );
    }

    #[test]
    fn a_script_a_style_or_an_image_from_outside_is_refused_and_a_link_out_is_counted() {
        let built = tree(&[(
            "index.html",
            "<script src=\"https://cdn.example.com/x.js\"></script>\
             <link rel=\"stylesheet\" href=\"//fonts.example.com/f.css\">\
             <img src=\"data:image/png;base64,AAAA\"><a href=\"https://example.com/\">e</a>\
             <link rel=\"canonical\" href=\"https://example.com/index.html\">\
             <link rel=\"canonical stylesheet\" href=\"https://example.com/s.css\">\
             <link rel=\" \" href=\"https://example.com/t.css\">",
        )]);
        let (found, counted) = broken(&built, "/");
        assert_eq!(
            found,
            [
                "index.html loads https://cdn.example.com/x.js: no page makes a request to a \
                 third party, and the copy on a disk works without the network (§8a)",
                "index.html loads //fonts.example.com/f.css: no page makes a request to a third \
                 party, and the copy on a disk works without the network (§8a)",
                "index.html loads https://example.com/s.css: no page makes a request to a third \
                 party, and the copy on a disk works without the network (§8a)",
                "index.html loads https://example.com/t.css: no page makes a request to a third \
                 party, and the copy on a disk works without the network (§8a)"
            ]
        );
        // The page's canonical address is said, not fetched: counted.
        assert_eq!(counted.external, 2);
    }

    #[test]
    fn a_style_sheet_s_urls_and_imports_are_read_and_its_comments_are_not() {
        assert_eq!(
            css_links(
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
        assert_eq!(
            css_links("/* never closed url(x.css)"),
            Vec::<String>::new()
        );
        assert_eq!(css_links("@import nothing quoted;"), Vec::<String>::new());
        assert_eq!(css_links("a { background: url(open"), ["open"]);
    }

    #[test]
    fn what_a_page_or_its_style_sheet_loads_from_another_site_is_refused() {
        let built = tree(&[
            (
                "index.html",
                "<link rel=\"stylesheet\" href=\"css/site.css\">\
                 <img srcset=\"a.png 1x, https://img.example.com/b.png 2x\">\
                 <object data=\"//example.com/o.svg\"></object>\
                 <video poster=\"https://example.com/p.png\"></video>\
                 <p style=\"background: url('https://example.com/bg.png')\"></p>\
                 <style>@import url(\"https://fonts.example.com/f.css\"); p { color: red }</style>\
                 <svg><use href=\"https://example.com/i.svg#x\"></use></svg>\
                 <a href=\"https://example.com/\">only counted</a>",
            ),
            ("a.png", ""),
            (
                "css/site.css",
                "@font-face { src: url(\"../fonts/f.woff2?#iefix\") }\n\
                 i { mask: url('data:image/svg+xml,<svg xmlns=\"http://www.w3.org/2000/svg\"/>') }\n\
                 body { background: url(//cdn.example.com/b.png) }\n\
                 h1 { background: url(gone.png) }",
            ),
            ("fonts/f.woff2", ""),
        ]);
        let (found, counted) = broken(&built, "/");
        let third = |from: &str, link: &str| {
            format!(
                "{from} loads {link}: no page makes a request to a third party, and the copy on \
                 a disk works without the network (§8a)"
            )
        };
        assert_eq!(
            found,
            [
                third("index.html", "https://img.example.com/b.png"),
                third("index.html", "//example.com/o.svg"),
                third("index.html", "https://example.com/p.png"),
                third("index.html", "https://example.com/bg.png"),
                third("index.html", "https://fonts.example.com/f.css"),
                third("index.html", "https://example.com/i.svg#x"),
                third("css/site.css", "//cdn.example.com/b.png"),
                "css/site.css links to gone.png: the build made no css/gone.png".to_owned(),
            ]
        );
        assert_eq!(counted.external, 1);
        assert_eq!(
            counted.internal, 4,
            "the sheet, a.png, the font and gone.png"
        );
    }

    #[test]
    fn a_link_resolves_from_its_pages_directory() {
        assert_eq!(resolved("a/b/c.html", "../d.html"), "a/d.html");
        assert_eq!(resolved("a/b/c.html", "./e/"), "a/b/e/");
        assert_eq!(resolved("c.html", "../../x.html"), "../../x.html");
        assert_eq!(resolved("a/c.html", "../"), "");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_html_whatever_it_holds_is_read_without_a_panic(html in any::<String>()) {
            let _ = page(&html);
        }

        #[test]
        fn any_style_sheet_whatever_it_holds_is_read_without_a_panic(css in any::<String>()) {
            let _ = css_links(&css);
        }

        #[test]
        fn a_style_sheet_s_urls_are_read_whatever_their_case_and_quotes(
            link in "[a-z0-9/._-]{1,24}", quote in "[\"']?", keyword in "(url|URL|Url)"
        ) {
            let sheet = format!("a {{ background: {keyword}({quote}{link}{quote}) }}");
            assert_eq!(css_links(&sheet), [link]);
        }
    }
}
