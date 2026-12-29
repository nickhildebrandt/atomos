// SPDX-License-Identifier: Apache-2.0

//! A page of Markdown read as `CommonMark` reads it, by `pulldown-cmark`,
//! with the extensions GitHub renders: its headings, its links, the
//! references no line defines, its reference definitions and the code it
//! shows, each with its line; and a table's row split into its cells. The one reader of pages
//! the rules of the documents and the register of technology choices share
//! (`technology_register`), which reaches no other module of the crate.

use std::collections::BTreeSet;

use pulldown_cmark::{
    BrokenLink, CodeBlockKind, CowStr, Event, HeadingLevel, LinkType, Options, Parser, Tag, TagEnd,
};

/// A heading of a page: its level, its text as a reader sees it, and where
/// it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Heading {
    /// Its level, one to six.
    pub(crate) level: HeadingLevel,
    /// Its text: the words, inline code's included, without the markup.
    pub(crate) text: String,
    /// Its first byte.
    pub(crate) start: usize,
}

/// A link of a page, or an image: where it goes, how it is written, and the
/// bytes it spans.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Link {
    /// Its destination, as `CommonMark` reads it.
    pub(crate) destination: String,
    /// How it is written: inline, by a reference, as an autolink.
    pub(crate) kind: LinkType,
    /// The bytes it spans, from its `[` to its end.
    pub(crate) span: std::ops::Range<usize>,
}

/// Code a page shows: an inline code span, or a fenced block's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Code {
    /// What it holds, as `CommonMark` reads it: a span's text, its
    /// backticks gone; a block's lines.
    pub(crate) text: String,
    /// Its first byte: a span's first backtick, a block's first line.
    pub(crate) start: usize,
    /// For a fenced block, the first word of its info string -- `sh` of
    /// ```` ```sh ````, empty where it names none; for a span, nothing.
    pub(crate) fence: Option<String>,
    /// Whether it stands in a block quote: words quoted as another wrote
    /// them.
    pub(crate) quoted: bool,
}

impl Code {
    /// A block fenced with `info`, opened at `start`, its lines to come.
    fn fenced(info: &str, start: usize, quoted: bool) -> Self {
        Self {
            text: String::new(),
            start,
            fence: Some(
                info.split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
            ),
            quoted,
        }
    }

    /// The block with `words` read at `at` after what it holds: its first
    /// line's start where they are its first.
    fn took(&mut self, words: &str, at: usize) {
        if self.text.is_empty() {
            self.start = at;
        }
        self.text.push_str(words);
    }
}

/// A page read as `CommonMark` reads it: its headings, its links, the
/// references no line defines, its reference definitions and its code,
/// with the starts of its lines to tell each one's line.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Page {
    /// Its headings, in order.
    pub(crate) headings: Vec<Heading>,
    /// Its links and images, in order -- those a reference makes too.
    pub(crate) links: Vec<Link>,
    /// Each full or collapsed reference, `[text][label]` or `[label][]`, no
    /// definition answers: its label as written, and the byte its last
    /// bracket is at.
    pub(crate) undefined: Vec<(String, usize)>,
    /// Each reference definition `CommonMark` takes -- the first of a label's
    /// -- by its destination and its first byte, in the order of the page.
    pub(crate) definitions: Vec<(String, usize)>,
    /// Its inline code and its fenced blocks, in order; an indented block,
    /// which names no language, is none of them.
    pub(crate) code: Vec<Code>,
    /// The first byte of each line.
    starts: Vec<usize>,
}

impl Page {
    /// The line, from one, of the byte at `offset`.
    pub(crate) fn line(&self, offset: usize) -> usize {
        self.starts.partition_point(|start| *start <= offset)
    }

    /// Whether the page has a heading of level two that says `text`.
    pub(crate) fn has_section(&self, text: &str) -> bool {
        self.headings
            .iter()
            .any(|heading| heading.level == HeadingLevel::H2 && heading.text == text)
    }

    /// Whether some link of the page goes to the file `file`, with an anchor
    /// or none.
    pub(crate) fn links_to(&self, file: &str) -> bool {
        self.links.iter().any(|link| {
            link.destination
                .split_once('#')
                .map_or(link.destination.as_str(), |(part, _)| part)
                == file
        })
    }
}

/// The extensions of `CommonMark` GitHub renders a page with, which change
/// what a link, a definition or a heading is: tables split a row at its
/// pipes before its links are read, a footnote's definition is no
/// reference definition.
fn options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
}

/// The page `text`, read.
pub(crate) fn read(text: &str) -> Page {
    let mut undefined = BTreeSet::new();
    let mut note = |broken: BrokenLink<'_>| {
        if matches!(broken.link_type, LinkType::Reference | LinkType::Collapsed) {
            undefined.insert((
                broken.span.end.saturating_sub(1),
                broken.reference.to_string(),
            ));
        }
        None::<(CowStr<'_>, CowStr<'_>)>
    };
    let parser = Parser::new_with_broken_link_callback(text, options(), Some(&mut note));
    let mut definitions: Vec<(String, usize)> = parser
        .reference_definitions()
        .iter()
        .map(|(_, definition)| (definition.dest.to_string(), definition.span.start))
        .collect();
    definitions.sort_by_key(|(_, start)| *start);
    let mut headings = Vec::new();
    let mut links = Vec::new();
    let mut code = Vec::new();
    let mut open: Option<Heading> = None;
    let mut block: Option<Code> = None;
    let mut quotes = 0_usize;
    for (event, span) in parser.into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info))) => {
                block = Some(Code::fenced(&info, span.start, quotes > 0));
            }
            Event::Start(Tag::BlockQuote(_)) => quotes += 1,
            Event::End(TagEnd::BlockQuote(_)) => quotes -= 1,
            Event::End(TagEnd::CodeBlock) => code.extend(block.take()),
            Event::Start(Tag::Heading { level, .. }) => {
                open = Some(Heading {
                    level,
                    text: String::new(),
                    start: span.start,
                });
            }
            Event::End(TagEnd::Heading(_)) => headings.extend(open.take()),
            Event::Code(words) => {
                if let Some(heading) = open.as_mut() {
                    heading.text.push_str(&words);
                }
                code.push(Code {
                    text: words.to_string(),
                    start: span.start,
                    fence: None,
                    quoted: quotes > 0,
                });
            }
            Event::Text(words) => {
                if let Some(open_block) = block.as_mut() {
                    open_block.took(&words, span.start);
                } else if let Some(heading) = open.as_mut() {
                    heading.text.push_str(&words);
                }
            }
            Event::Start(
                Tag::Link {
                    link_type,
                    dest_url,
                    ..
                }
                | Tag::Image {
                    link_type,
                    dest_url,
                    ..
                },
            ) => links.push(Link {
                destination: dest_url.to_string(),
                kind: link_type,
                span,
            }),
            _ => {}
        }
    }
    let starts = std::iter::once(0)
        .chain(
            text.bytes()
                .enumerate()
                .filter(|(_, byte)| *byte == b'\n')
                .map(|(at, _)| at + 1),
        )
        .collect();
    Page {
        headings,
        links,
        undefined: undefined
            .into_iter()
            .map(|(at, label)| (label, at))
            .collect(),
        definitions,
        code,
        starts,
    }
}

/// The cells of a table's row `line`: split at each pipe no backslash
/// escapes, the text before the first and after the last left out, each
/// trimmed.
pub(crate) fn cells(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let bytes = line.as_bytes();
    for (at, byte) in bytes.iter().enumerate() {
        if *byte == b'|' && (at == 0 || bytes[at - 1] != b'\\') {
            parts.push(&line[start..at]);
            start = at + 1;
        }
    }
    parts.push(&line[start..]);
    let inner = parts.len().saturating_sub(2);
    parts
        .into_iter()
        .skip(1)
        .take(inner)
        .map(str::trim)
        .collect()
}
