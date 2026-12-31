// SPDX-License-Identifier: GPL-2.0-only

//! The atomos Shell's help, from its pages: every page of a directory --
//! the Shell's `doc_src/cmds`, reStructuredText as fish's documentation
//! writes it -- converted to the plain text a terminal of eighty columns
//! shows, and written into the one generated file the Shell compiles in
//! (`crates/atomos-aosh/src/builtins/shared/pages.rs`), which `--help`,
//! `help` and `__fish_print_help` print (D-20261223-0311 and
//! D-20261227-2253-5: every command documents itself completely by
//! `--help`, the only help in the terminal, D-20261227-1912-7). The
//! program writes it, run as
//!
//! ```text
//! cargo run --locked --quiet -p atomos-aosh-help -- <pages directory> <output file>
//! ```
//!
//! and this crate's test holds the file the Shell compiles in to the
//! pages it has.
//!
//! The crate is GPL-2.0-only, a part of the Shell, as the pages it reads
//! are; it links of atomos's crates only the shared part that wraps a
//! paragraph, offered under MIT beside Apache-2.0 (D-20261223-0532 as
//! D-20261230-0011-4 amends it), and nothing of atomos links it.
//!
//! The reader ([`read`]) takes the part of reStructuredText the pages are
//! written in, as its specification (docutils' "reStructuredText Markup
//! Specification") and Sphinx's directives define it, and refuses the rest
//! by name, so that a page written in a construct it does not know fails
//! the program rather than reaching a person as markup:
//!
//! - section titles, underlined or over- and underlined, their levels in
//!   the order their adornments first appear;
//! - paragraphs; a paragraph ending in `::` and the literal block after it;
//!   bullet and enumerated lists; definition lists (an option and what it
//!   does); line blocks; block quotes; comments and targets, which say
//!   nothing;
//! - Sphinx's directives `synopsis` and `code-block` (literal),
//!   `highlight` (nothing), `note`, `warning`, `versionadded`,
//!   `versionchanged` and `deprecated` (a labelled block), `only` (shown
//!   for the manual page's builder, whose place the terminal's help takes;
//!   left out for any other) and `include`, a part of another page: from a
//!   line of it and before another (`start-line`, `end-line`), and between
//!   the lines that hold two markers (`start-after`, `end-before`);
//! - inline: literals, strong and emphasised text, roles (`:doc:`,
//!   `:ref:` and the rest: their text, or their target where they have
//!   none), references (their text; a web address after it in brackets),
//!   and backslash escapes.
//!
//! The text is plain -- nothing a terminal interprets -- and each paragraph
//! is broken at [`WIDTH`] columns by the one word wrap
//! ([`atomos_terminal_text::wrap`]); literal blocks stand as written.
//!
//! Verifies: REQ-SHELL-507.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::Path;

use atomos_terminal_text::{Margins, wrap};

/// How the program is run.
pub const USAGE: &str = "usage: atomos-aosh-help <pages directory> <output file>";

/// The ending of a page's file.
const ENDING: &str = ".rst";

/// The ending of a part of a page that only other pages include, which is
/// no page of its own.
const PART: &str = ".inc.rst";

/// The columns a line of the help takes at most: a terminal of eighty
/// columns with its last left free, as coreutils' help keeps it and
/// `atomos-arguments` writes its own.
pub const WIDTH: usize = 79;

/// How far a block of the body stands in from its section's title.
const BODY: usize = 4;

/// How far a literal block stands in from the text around it.
const LITERAL: usize = 4;

/// How deep blocks may stand in one another -- a list in a definition in a
/// note --: far more than any page needs, few enough that no input
/// exhausts a stack.
const DEPTH: usize = 16;

/// How deep includes may stand in one another: a page includes parts of
/// others, which include none.
const INCLUDES: usize = 4;

/// How many lines a page may have with its includes taken in: far more
/// than any page has, few enough that no page including itself many times
/// over exhausts the memory.
const LINES: usize = 100_000;

/// The characters a section title may be adorned with
/// (reStructuredText's "Sections").
const ADORNMENTS: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// What may follow the end of inline markup (reStructuredText's "Inline
/// markup recognition rules", rule 7, in ASCII).
const AFTER_END: &str = "-.,:;!?\\/'\")]}>";

/// What may stand before the start of inline markup (rule 6, in ASCII).
const BEFORE_START: &str = "-:/'\"<([{";

/// Why a page could not be converted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A page has no title as its first block.
    #[error("the page has no title before its first block")]
    Untitled,
    /// A directive the reader does not know.
    #[error("line {line}: the directive `{name}` is none the Shell's pages are written in")]
    Directive {
        /// The page's line, from 1.
        line: usize,
        /// The directive's name.
        name: String,
    },
    /// An `include` of a page that is none, or of a part its markers do
    /// not bound.
    #[error(
        "line {line}: `{page}` is no page to include, or holds no part between the lines named"
    )]
    Include {
        /// The page's line, from 1.
        line: usize,
        /// What it names.
        page: String,
    },
    /// Blocks stand deeper in one another than [`DEPTH`], or includes than
    /// [`INCLUDES`].
    #[error("line {line}: blocks or includes stand deeper in one another than the bound")]
    Deep {
        /// The page's line, from 1.
        line: usize,
    },
    /// The page with its includes taken in has more lines than [`LINES`].
    #[error("line {line}: the page with its includes has more than {LINES} lines")]
    Long {
        /// The page's line, from 1, of the include that went past.
        line: usize,
    },
    /// Strong or emphasised text nested deeper in itself than [`DEPTH`].
    #[error("inline markup stands deeper in itself than the bound in `{near}`")]
    Nested {
        /// The text it stands in, its first forty characters.
        near: String,
    },
    /// Inline markup that is not closed.
    #[error("`{start}` is not closed in `{near}`")]
    Unclosed {
        /// The markup's start.
        start: &'static str,
        /// The text it stands in, its first forty characters.
        near: String,
    },
}

/// Why the file of the pages could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory of the pages, or a page, not read.
    #[error("{path} could not be read")]
    Unread {
        /// What could not be read.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A page not converted.
    #[error("{page} could not be converted")]
    Page {
        /// The page's file, in the directory as it was named.
        page: String,
        /// Why.
        #[source]
        source: Malformed,
    },
    /// A page whose title names another command than its file.
    #[error("{page}'s title `{title}` does not begin with its name and ` - `")]
    Misnamed {
        /// The page's file, in the directory as it was named.
        page: String,
        /// Its title.
        title: String,
    },
    /// The generated file not written.
    #[error("{path} could not be written")]
    Unwritten {
        /// The file.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The program not given a directory and a file, alone.
    #[error("{USAGE}")]
    Usage,
}

/// A line of a page: how far it stands in, its text after that, and where
/// it is in its page.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    /// The columns before its first character, tabs expanded.
    indent: usize,
    /// Its text after them, without the spaces it ends in.
    text: String,
    /// Its line in its page, from 1.
    number: usize,
}

impl Line {
    /// Whether it holds nothing but spaces.
    fn is_blank(&self) -> bool {
        self.text.is_empty()
    }
}

/// A block of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Block {
    /// A section's title, and the adornment that gives its level.
    Title {
        /// Its text.
        text: String,
        /// Its adornment's character, and whether it is overlined too.
        adornment: (char, bool),
    },
    /// A paragraph, its lines joined, its inline markup still in it.
    Paragraph(String),
    /// Lines shown as written, standing in by [`LITERAL`] where `apart`.
    Literal {
        /// The lines, each with the spaces it begins with past the block's
        /// own.
        lines: Vec<String>,
        /// Whether it stands in from the text around it (an example), or
        /// at its place (a synopsis).
        apart: bool,
    },
    /// A list: each item's marker and blocks.
    List(Vec<(String, Vec<Block>)>),
    /// A term (an option) and what it is.
    Definition {
        /// The term, its inline markup still in it.
        term: String,
        /// What it is.
        body: Vec<Block>,
    },
    /// Blocks standing in from the text around them.
    Quote(Vec<Block>),
    /// A labelled block: a note, a warning, a version's change.
    Labelled {
        /// Its label.
        label: String,
        /// What it says.
        body: Vec<Block>,
    },
    /// Lines kept as they are broken, their inline markup still in them.
    Kept(Vec<String>),
}

/// A page read: its title and its blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Its title, its inline markup resolved: `abbr - manage fish
    /// abbreviations`.
    title: String,
    /// Its blocks, the title first.
    blocks: Vec<Block>,
}

impl Page {
    /// Its title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The page as a terminal shows it: its title, each section's title
    /// and its blocks below it, standing in by [`BODY`], broken at
    /// [`WIDTH`] columns.
    ///
    /// # Errors
    ///
    /// Inline markup that is not closed.
    pub fn rendered(&self) -> Result<String, Malformed> {
        let mut levels: Vec<(char, bool)> = Vec::new();
        let mut lines = Vec::new();
        for block in &self.blocks {
            if let Block::Title { text, adornment } = block {
                if !levels.contains(adornment) {
                    levels.push(*adornment);
                }
                let level = levels.iter().position(|seen| seen == adornment);
                separate(&mut lines);
                // The page's own title and its sections' at the margin,
                // what stands below a section's at half the body's.
                let at = if level.is_some_and(|level| level >= 2) {
                    BODY / 2
                } else {
                    0
                };
                lines.push(format!("{}{}", " ".repeat(at), inline(text)?));
            } else {
                rendered(block, BODY, &mut lines)?;
            }
        }
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        let mut text = lines.join("\n");
        text.push('\n');
        Ok(text)
    }
}

/// A blank line before what comes next, where something stands before it
/// and it is no blank line already.
fn separate(lines: &mut Vec<String>) {
    if lines.last().is_some_and(|last| !last.is_empty()) {
        lines.push(String::new());
    }
}

/// `block` written to `lines`, standing in by `indent`, after a blank line.
fn rendered(block: &Block, indent: usize, lines: &mut Vec<String>) -> Result<(), Malformed> {
    separate(lines);
    let spaces = " ".repeat(indent);
    match block {
        Block::Title { text, .. } => lines.push(format!("{spaces}{}", inline(text)?)),
        Block::Paragraph(text) => lines.extend(wrapped(&inline(text)?, indent, 0)),
        Block::Literal {
            lines: literal,
            apart,
        } => {
            let inside = " ".repeat(indent + if *apart { LITERAL } else { 0 });
            lines.extend(literal.iter().map(|line| {
                if line.is_empty() {
                    String::new()
                } else {
                    format!("{inside}{line}")
                }
            }));
        }
        Block::List(items) => {
            for (marker, body) in items {
                let mut item = Vec::new();
                let step = marker.len() + 1;
                for (number, block) in body.iter().enumerate() {
                    if number > 0 {
                        rendered(block, indent + step, &mut item)?;
                    } else {
                        first_rendered(block, indent + step, &mut item)?;
                    }
                }
                // The marker in the spaces the item's first line begins with.
                if let Some(first) = item.first_mut() {
                    let text = first.get(indent + step..).unwrap_or_default().to_owned();
                    *first = format!("{spaces}{marker} {text}");
                }
                lines.extend(item);
            }
        }
        Block::Definition { term, body } => {
            lines.extend(wrapped(&inline(term)?, indent, 0));
            for (number, block) in body.iter().enumerate() {
                if number > 0 {
                    rendered(block, indent + BODY, lines)?;
                } else {
                    first_rendered(block, indent + BODY, lines)?;
                }
            }
        }
        Block::Quote(body) => {
            for block in body {
                rendered(block, indent + BODY, lines)?;
            }
        }
        Block::Labelled { label, body } => {
            lines.push(format!("{spaces}{label}:"));
            for (number, block) in body.iter().enumerate() {
                if number > 0 {
                    rendered(block, indent + BODY, lines)?;
                } else {
                    first_rendered(block, indent + BODY, lines)?;
                }
            }
        }
        Block::Kept(kept) => {
            for line in kept {
                lines.extend(wrapped(&inline(line)?, indent, BODY));
            }
        }
    }
    Ok(())
}

/// `block` written to `lines` with no blank line before it: the first of a
/// list's item, a definition's or a labelled block's.
fn first_rendered(block: &Block, indent: usize, lines: &mut Vec<String>) -> Result<(), Malformed> {
    let before = lines.len();
    rendered(block, indent, lines)?;
    // The blank line `rendered` put first, where it put one.
    if lines.len() > before && lines.get(before).is_some_and(String::is_empty) {
        lines.remove(before);
    }
    Ok(())
}

/// `text` broken at [`WIDTH`] columns, every line standing in by `indent`,
/// its continuation lines `hang` further.
fn wrapped(text: &str, indent: usize, hang: usize) -> Vec<String> {
    let margins = Margins {
        first: indent,
        indent,
        hang,
    };
    let mut lines = wrap(text, WIDTH, margins);
    // The columns before the first line are the caller's to write; an empty
    // line, a line block's, stays empty.
    if let Some(first) = lines.first_mut().filter(|first| !first.is_empty()) {
        first.insert_str(0, &" ".repeat(indent));
    }
    lines
}

/// `page`'s lines, tabs expanded to every eighth column (reStructuredText's
/// "Whitespace"), each with its number.
fn lines_of(page: &str) -> Vec<Line> {
    page.lines()
        .enumerate()
        .map(|(index, raw)| {
            let mut expanded = String::new();
            for character in raw.chars() {
                if character == '\t' {
                    let at = expanded.chars().count();
                    expanded.push_str(&" ".repeat(8 - at % 8));
                } else {
                    expanded.push(character);
                }
            }
            let text = expanded.trim_end();
            let body = text.trim_start_matches(' ');
            Line {
                indent: text.len() - body.len(),
                text: body.to_owned(),
                number: index + 1,
            }
        })
        .collect()
}

/// The pages a page may include, by their file's name.
pub type Includable = BTreeMap<String, String>;

/// The page `text`, read: its includes taken from `pages`, each a page's
/// file name and its text.
///
/// # Errors
///
/// What the reader does not know, an include of no page, blocks deeper
/// than [`DEPTH`], or no title first.
pub fn read(text: &str, pages: &Includable) -> Result<Page, Malformed> {
    let mut left = LINES;
    let lines = included(&lines_of(text), pages, 0, &mut left)?;
    let blocks = blocks(&lines, 0, 0)?;
    let Some(Block::Title { text: title, .. }) = blocks.first() else {
        return Err(Malformed::Untitled);
    };
    let title = inline(title)?;
    Ok(Page { title, blocks })
}

/// `lines` with each `include` directive replaced by the part of the page
/// it names, standing in as the directive does; `left` the lines the page
/// may still have and read, each include costing the lines of the page it
/// reads.
fn included(
    lines: &[Line],
    pages: &Includable,
    depth: usize,
    left: &mut usize,
) -> Result<Vec<Line>, Malformed> {
    let mut whole = Vec::with_capacity(lines.len());
    let mut at = 0;
    while at < lines.len() {
        let line = &lines[at];
        let Some(named) = line.text.strip_prefix(".. include::") else {
            *left = left
                .checked_sub(1)
                .ok_or(Malformed::Long { line: line.number })?;
            whole.push(line.clone());
            at += 1;
            continue;
        };
        if depth >= INCLUDES {
            return Err(Malformed::Deep { line: line.number });
        }
        let named = named.trim();
        let refused = || Malformed::Include {
            line: line.number,
            page: named.to_owned(),
        };
        let file = named.strip_prefix("./").unwrap_or(named);
        let page = pages.get(file).ok_or_else(refused)?;
        // An include costs the lines of the page it reads, whatever part
        // it takes, so that includes of empty parts cannot read without
        // end.
        *left = left
            .checked_sub(page.lines().count().max(1))
            .ok_or(Malformed::Long { line: line.number })?;
        // Its options, each a field on a line of its own below it.
        let mut bounds = Bounds::default();
        at += 1;
        while let Some(option) = lines.get(at).filter(|option| option.indent > line.indent) {
            let number = |value: &str| value.trim().parse::<usize>().map_err(|_| refused());
            if let Some(marker) = option.text.strip_prefix(":start-after:") {
                bounds.after = Some(marker.trim().to_owned());
            } else if let Some(marker) = option.text.strip_prefix(":end-before:") {
                bounds.before = Some(marker.trim().to_owned());
            } else if let Some(value) = option.text.strip_prefix(":start-line:") {
                bounds.first = number(value)?;
            } else if let Some(value) = option.text.strip_prefix(":end-line:") {
                bounds.end = Some(number(value)?);
            } else {
                return Err(refused());
            }
            at += 1;
        }
        let part = page_part(page, &bounds).ok_or_else(refused)?;
        let part: Vec<Line> = part
            .into_iter()
            .map(|mut inner| {
                if !inner.is_blank() {
                    inner.indent += line.indent;
                }
                // Said at the include, where a reader of this page looks.
                inner.number = line.number;
                inner
            })
            .collect();
        whole.extend(included(&part, pages, depth + 1, left)?);
    }
    Ok(whole)
}

/// The part of a page an `include` takes, as its options bound it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Bounds {
    /// The first line taken, counted from 0 (`start-line`).
    first: usize,
    /// The line before which the part ends, counted from 0 (`end-line`).
    end: Option<usize>,
    /// What the line just before the part holds (`start-after`).
    after: Option<String>,
    /// What the line just after the part holds (`end-before`).
    before: Option<String>,
}

/// The lines of `page` its `bounds` take: from its line `first` to its
/// line `end`, and of those, after the first that holds `after` and before
/// the first after that which holds `before`, each where given.
fn page_part(page: &str, bounds: &Bounds) -> Option<Vec<Line>> {
    let lines = lines_of(page);
    let end = bounds.end.unwrap_or(lines.len()).min(lines.len());
    let lines = lines.get(bounds.first..end)?;
    let start = match &bounds.after {
        Some(marker) => {
            lines
                .iter()
                .position(|line| line.text.contains(marker.as_str()))?
                + 1
        }
        None => 0,
    };
    let end = match &bounds.before {
        Some(marker) => {
            start
                + lines[start..]
                    .iter()
                    .position(|line| line.text.contains(marker.as_str()))?
        }
        None => lines.len(),
    };
    Some(lines[start..end].to_vec())
}

/// Whether `text` is a section title's adornment: a line of one adornment
/// character, of any length (the reStructuredText specification asks it be
/// as long as the title at least, which every page of the Shell's holds;
/// a shorter one is taken too, as Sphinx warns and takes it).
fn adornment(text: &str) -> Option<char> {
    let first = text.chars().next()?;
    (ADORNMENTS.contains(first) && text.chars().all(|character| character == first))
        .then_some(first)
}

/// A list item's marker at the start of `text`, and the text after it:
/// `-`, `*` or `+` (a bullet), or a number or `#` and a full stop.
fn list_marker(text: &str) -> Option<(String, &str)> {
    for bullet in ["- ", "* ", "+ "] {
        if let Some(rest) = text.strip_prefix(bullet) {
            return Some((bullet.trim_end().to_owned(), rest));
        }
    }
    if matches!(text, "-" | "*" | "+") {
        return Some((text.to_owned(), ""));
    }
    let (number, rest) = text.split_once(". ")?;
    (number == "#" || (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())))
        .then(|| (format!("{number}."), rest))
}

/// The lines from `at` that stand further in than `indent`, blank lines
/// among them: the block below a line. Where it ends, past its blank lines
/// at its end.
fn indented_end(lines: &[Line], at: usize, indent: usize) -> usize {
    let mut end = at;
    let mut kept = at;
    while let Some(line) = lines.get(end) {
        if line.is_blank() {
            end += 1;
        } else if line.indent > indent {
            end += 1;
            kept = end;
        } else {
            break;
        }
    }
    kept
}

/// The least indentation of the lines that are not blank.
fn least_indent(lines: &[Line]) -> usize {
    lines
        .iter()
        .filter(|line| !line.is_blank())
        .map(|line| line.indent)
        .min()
        .unwrap_or(0)
}

/// The lines of a literal block, each with the spaces it stands in by past
/// the block's own, the blank lines before it left out (those after it
/// [`indented_end`] leaves out).
fn literal(lines: &[Line]) -> Vec<String> {
    let least = least_indent(lines);
    let mut kept: Vec<String> = lines
        .iter()
        .map(|line| {
            if line.is_blank() {
                String::new()
            } else {
                format!("{}{}", " ".repeat(line.indent - least), line.text)
            }
        })
        .collect();
    while kept.first().is_some_and(String::is_empty) {
        kept.remove(0);
    }
    kept
}

/// The blocks of `lines`, every line not blank standing at `indent` or
/// further in.
fn blocks(lines: &[Line], indent: usize, depth: usize) -> Result<Vec<Block>, Malformed> {
    if depth > DEPTH {
        let line = lines.first().map_or(0, |line| line.number);
        return Err(Malformed::Deep { line });
    }
    let mut blocks = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let line = &lines[at];
        if line.is_blank() {
            at += 1;
            continue;
        }
        if line.indent > indent {
            let end = indented_end(lines, at, indent);
            let inner = &lines[at..end];
            blocks.push(Block::Quote(self::blocks(
                inner,
                least_indent(inner),
                depth + 1,
            )?));
            at = end;
            continue;
        }
        at = block(lines, at, indent, depth, &mut blocks)?;
    }
    Ok(blocks)
}

/// The block that begins at `lines[at]`, standing at `indent`, pushed to
/// `blocks`: where the next begins.
fn block(
    lines: &[Line],
    at: usize,
    indent: usize,
    depth: usize,
    blocks: &mut Vec<Block>,
) -> Result<usize, Malformed> {
    let line = &lines[at];
    let text = line.text.as_str();
    let next = lines.get(at + 1);
    // A title over its underline.
    if let Some(under) = next
        .filter(|next| next.indent == indent)
        .and_then(|next| adornment(&next.text))
        && adornment(text).is_none()
    {
        blocks.push(Block::Title {
            text: text.to_owned(),
            adornment: (under, false),
        });
        return Ok(at + 2);
    }
    // A title between its overline and its underline.
    if let Some(over) = adornment(text)
        && let (Some(title), Some(under)) = (next, lines.get(at + 2))
        && adornment(&under.text) == Some(over)
    {
        blocks.push(Block::Title {
            text: title.text.clone(),
            adornment: (over, true),
        });
        return Ok(at + 3);
    }
    if text == ".." || text.starts_with(".. ") {
        return explicit(lines, at, indent, depth, blocks);
    }
    if text == "|" || text.starts_with("| ") {
        let mut end = at;
        let mut kept = Vec::new();
        while let Some(held) = lines.get(end).filter(|held| {
            held.indent == indent && (held.text == "|" || held.text.starts_with("| "))
        }) {
            kept.push(held.text.get(2..).unwrap_or_default().to_owned());
            end += 1;
        }
        blocks.push(Block::Kept(kept));
        return Ok(end);
    }
    if let Some((marker, _)) = list_marker(text) {
        return list(lines, at, indent, depth, &marker, blocks);
    }
    // A paragraph: its lines to the next blank or indented one.
    let mut end = at;
    while lines
        .get(end)
        .is_some_and(|held| !held.is_blank() && held.indent == indent)
    {
        end += 1;
    }
    let joined = lines[at..end]
        .iter()
        .map(|held| held.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let below = indented_end(lines, end, indent);
    let directly_below = lines.get(end).is_some_and(|held| !held.is_blank());
    if let Some(before) = joined.strip_suffix("::") {
        // A literal block follows: `::` alone says nothing, ` ::` is left
        // out, and `text::` is `text:`.
        let said = if before.is_empty() {
            None
        } else if let Some(text) = before.strip_suffix(' ') {
            Some(text.trim_end().to_owned())
        } else {
            Some(format!("{before}:"))
        };
        if let Some(said) = said {
            blocks.push(Block::Paragraph(said));
        }
        blocks.push(Block::Literal {
            lines: literal(&lines[end..below]),
            apart: true,
        });
        return Ok(below);
    }
    if end == at + 1 && directly_below {
        let inner = &lines[end..below];
        blocks.push(Block::Definition {
            term: joined,
            body: self::blocks(inner, least_indent(inner), depth + 1)?,
        });
        return Ok(below);
    }
    blocks.push(Block::Paragraph(joined));
    Ok(end)
}

/// The list whose first item begins at `lines[at]` with `marker`: its
/// items to the first line at `indent` that begins none of its kind.
fn list(
    lines: &[Line],
    mut at: usize,
    indent: usize,
    depth: usize,
    marker: &str,
    blocks: &mut Vec<Block>,
) -> Result<usize, Malformed> {
    let bullet = !marker.ends_with('.');
    let mut items = Vec::new();
    while let Some(line) = lines.get(at).filter(|line| line.indent == indent) {
        let Some((this, rest)) = list_marker(&line.text) else {
            break;
        };
        if this.ends_with('.') == bullet || (bullet && this != marker) {
            break;
        }
        let step = this.len() + 1;
        let end = indented_end(lines, at + 1, indent + step - 1);
        let mut item = vec![Line {
            indent: indent + step,
            text: rest.to_owned(),
            number: line.number,
        }];
        item.extend_from_slice(&lines[at + 1..end]);
        items.push((this, self::blocks(&item, indent + step, depth + 1)?));
        at = end;
        // Blank lines between items.
        while lines.get(at).is_some_and(Line::is_blank) {
            at += 1;
        }
    }
    blocks.push(Block::List(items));
    Ok(at)
}

/// The explicit markup that begins at `lines[at]` -- a directive, a
/// comment or a target -- pushed to `blocks` where it says something:
/// where the next block begins.
fn explicit(
    lines: &[Line],
    at: usize,
    indent: usize,
    depth: usize,
    blocks: &mut Vec<Block>,
) -> Result<usize, Malformed> {
    let line = &lines[at];
    let end = indented_end(lines, at + 1, indent);
    let directive = line
        .text
        .strip_prefix(".. ")
        .and_then(|rest| rest.split_once("::"))
        .filter(|(name, _)| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
        });
    // A comment or a target says nothing.
    let Some((name, argument)) = directive else {
        return Ok(end);
    };
    let argument = argument.trim();
    // Its options, fields right below it, then its content.
    let mut content = at + 1;
    while lines.get(content).is_some_and(|option| {
        !option.is_blank() && option.indent > indent && option.text.starts_with(':')
    }) {
        content += 1;
    }
    let inner = &lines[content..end];
    let inside = |depth| self::blocks(inner, least_indent(inner), depth);
    let labelled = |label: String, blocks: &mut Vec<Block>| -> Result<(), Malformed> {
        let mut body = Vec::new();
        if !argument.is_empty() && matches!(name, "note" | "warning") {
            body.push(Block::Paragraph(argument.to_owned()));
        }
        body.extend(inside(depth + 1)?);
        blocks.push(Block::Labelled { label, body });
        Ok(())
    };
    match name {
        "synopsis" | "code-block" => blocks.push(Block::Literal {
            lines: literal(inner),
            apart: name == "code-block",
        }),
        "note" => labelled("Note".to_owned(), blocks)?,
        "warning" => labelled("Warning".to_owned(), blocks)?,
        "versionadded" => labelled(format!("New in version {argument}"), blocks)?,
        "versionchanged" => labelled(format!("Changed in version {argument}"), blocks)?,
        "deprecated" => labelled(format!("Deprecated since version {argument}"), blocks)?,
        // The manual page's builder is the terminal's: its part shown,
        // any other builder's left out.
        "only" if argument == "builder_man" => blocks.extend(inside(depth + 1)?),
        // A highlighting language, and a part for another builder than
        // the manual page's: nothing a terminal shows.
        "highlight" | "only" => {}
        _ => {
            return Err(Malformed::Directive {
                line: line.number,
                name: name.to_owned(),
            });
        }
    }
    Ok(end)
}

/// Whether the inline markup `start` may begin at `at` of `characters`:
/// after the text's start, a space or what rule 6 allows, and before a
/// character that is no space.
fn starts_at(characters: &[char], at: usize, start: &str) -> bool {
    let length = start.chars().count();
    let before = at.checked_sub(1).map(|before| characters[before]);
    let after = characters.get(at + length);
    characters[at..].starts_with(&start.chars().collect::<Vec<_>>())
        && before.is_none_or(|before| before.is_whitespace() || BEFORE_START.contains(before))
        && after.is_some_and(|after| !after.is_whitespace())
}

/// Where the inline markup `end` closes past `from` in `characters`: after
/// a character that is no space and is not escaped, and before the text's
/// end, a space or what rule 7 allows.
fn end_at(characters: &[char], from: usize, end: &str) -> Option<usize> {
    let pattern: Vec<char> = end.chars().collect();
    (from..characters.len()).find(|&at| {
        characters[at..].starts_with(&pattern)
            && at > from
            && !characters[at - 1].is_whitespace()
            && !(at >= 2 && characters[at - 1] == '\\' && characters[at - 2] != '\\')
            && characters
                .get(at + pattern.len())
                .is_none_or(|after| after.is_whitespace() || AFTER_END.contains(*after))
    })
}

/// The text a role or a reference says: `text <target>` says its text, and
/// a web address after it in brackets; a target alone says itself.
fn referred(content: &str) -> String {
    match content
        .strip_suffix('>')
        .and_then(|open| open.rsplit_once('<'))
    {
        Some((text, target)) => {
            let text = text.trim_end();
            if text.is_empty() {
                target.to_owned()
            } else if target.contains("://") {
                format!("{text} ({target})")
            } else {
                text.to_owned()
            }
        }
        None => content.to_owned(),
    }
}

/// `text` with its inline markup resolved to plain text: literals as they
/// are, strong and emphasised text and roles and references by what they
/// say, backslash escapes by the character escaped (a space escaped, by
/// nothing).
fn inline(text: &str) -> Result<String, Malformed> {
    inline_within(text, DEPTH)
}

/// [`inline`], strong and emphasised text taken `left` deeper in one
/// another at most, so that a hostile page cannot run the reader's stack
/// out.
fn inline_within(text: &str, left: usize) -> Result<String, Malformed> {
    let Some(left) = left.checked_sub(1) else {
        return Err(Malformed::Nested {
            near: text.chars().take(40).collect(),
        });
    };
    let characters: Vec<char> = text.chars().collect();
    let mut said = String::with_capacity(text.len());
    let mut at = 0;
    while at < characters.len() {
        let character = characters[at];
        if character == '\\' {
            if let Some(&escaped) = characters.get(at + 1)
                && !escaped.is_whitespace()
            {
                said.push(escaped);
            }
            at += 2;
            continue;
        }
        let unclosed = |start| Malformed::Unclosed {
            start,
            near: text.chars().take(40).collect(),
        };
        if starts_at(&characters, at, "``") {
            // A literal: escapes and markup in it are text.
            let from = at + 2;
            let close = (from..characters.len())
                .find(|&close| {
                    characters[close..].starts_with(&['`', '`'])
                        && !characters[close - 1].is_whitespace()
                        && characters
                            .get(close + 2)
                            .is_none_or(|after| after.is_whitespace() || AFTER_END.contains(*after))
                })
                .ok_or_else(|| unclosed("``"))?;
            said.extend(&characters[from..close]);
            at = close + 2;
            continue;
        }
        if character == ':'
            && let Some(name) = characters[at + 1..]
                .iter()
                .position(|&inside| inside == ':')
                .map(|length| at + 1 + length)
            && name > at + 1
            && characters[at + 1..name]
                .iter()
                .all(|&inside| inside.is_ascii_alphanumeric() || inside == '-')
            && characters.get(name + 1) == Some(&'`')
            && starts_at(&characters, at, ":")
        {
            // A role: what its content says.
            let from = name + 2;
            let close = end_at(&characters, from, "`").ok_or_else(|| unclosed("`"))?;
            let content: String = characters[from..close].iter().collect();
            said.push_str(&referred(&content));
            at = close + 1;
            continue;
        }
        if starts_at(&characters, at, "`") {
            // Interpreted text or a reference: `_` or `__` after it.
            let from = at + 1;
            let close = (from..characters.len())
                .find(|&close| characters[close] == '`' && !characters[close - 1].is_whitespace())
                .ok_or_else(|| unclosed("`"))?;
            let content: String = characters[from..close].iter().collect();
            said.push_str(&referred(&content));
            at = close + 1;
            while characters.get(at) == Some(&'_') {
                at += 1;
            }
            continue;
        }
        for start in ["**", "*"] {
            if starts_at(&characters, at, start) {
                let from = at + start.len();
                let close = end_at(&characters, from, start).ok_or_else(|| unclosed(start))?;
                let content: String = characters[from..close].iter().collect();
                said.push_str(&inline_within(&content, left)?);
                at = close + start.len();
                break;
            }
        }
        if at < characters.len() && characters[at] == character && !starts_at(&characters, at, "*")
        {
            said.push(character);
            at += 1;
        }
    }
    Ok(said)
}

/// Every page of the directory `pages` (each `.rst` file but the parts
/// only others include), by its name, rendered: sorted by name.
///
/// # Errors
///
/// The directory or a page not read, a page not converted, or one whose
/// title names another command.
pub fn rendered_pages(pages: &Path) -> Result<Vec<(String, String)>, Error> {
    let unread = |path: &Path| {
        let path = path.display().to_string();
        move |source| Error::Unread { path, source }
    };
    let mut texts = Includable::new();
    for entry in std::fs::read_dir(pages).map_err(unread(pages))? {
        let path = entry.map_err(unread(pages))?.path();
        let Some(file) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if file.ends_with(ENDING) {
            let text = std::fs::read_to_string(&path).map_err(unread(&path))?;
            texts.insert(file.to_owned(), text);
        }
    }
    let mut rendered = Vec::new();
    for (file, text) in &texts {
        if file.ends_with(PART) {
            continue;
        }
        let name = file.strip_suffix(ENDING).unwrap_or(file);
        let path = pages.join(file).display().to_string();
        let converted = |source| Error::Page {
            page: path.clone(),
            source,
        };
        let page = read(text, &texts).map_err(converted)?;
        if !page.title().starts_with(&format!("{name} - ")) {
            return Err(Error::Misnamed {
                page: path,
                title: page.title().to_owned(),
            });
        }
        rendered.push((name.to_owned(), page.rendered().map_err(converted)?));
    }
    // By name, not by file: `string` before `string-collect`.
    rendered.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(rendered)
}

/// The mark the generated file opens with, in its first five lines.
const HEAD: &str = "// SPDX-License-Identifier: GPL-2.0-only
//
// @generated by `cargo xtask generate shell-help` from the pages of
// crates/atomos-aosh/doc_src/cmds, fish's documentation as the atomos Shell
// keeps it. Never edited by hand: ci/generated.tsv names the command.

//! atomos's own.
//!
//! The text each page of `doc_src/cmds` is shown in on a terminal: what a
//! builtin's `--help` and `__fish_print_help` print, compiled in
//! (D-20261223-0311, D-20261227-2253-5). Sorted by the page's name.

use super::help::Page;

/// Every page, sorted by its name.
pub(crate) const PAGES: &[Page] = &[
";

/// `text` as the body of a Rust string literal: ASCII alone, every other
/// character, a quote, a backslash and a control by its escape.
fn escaped(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            ' '..='~' => written.push(character),
            other => {
                let _infallible = write!(written, "\\u{{{:x}}}", u32::from(other));
            }
        }
    }
    written
}

/// The sections of a page's `text`, in order: each begins with a line at
/// the margin -- the title, or a section's heading -- and holds the lines
/// indented below it, so that the generated file holds a section a line
/// and stays within the 3,000 lines of a Rust file (CONTRIBUTING §5d rule
/// 10).
fn sections(text: &str) -> Vec<&str> {
    let mut sections = Vec::new();
    let mut start = 0;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if at > start && !line.starts_with([' ', '\n']) {
            sections.push(&text[start..at]);
            start = at;
        }
        at += line.len();
    }
    if at > start {
        sections.push(&text[start..at]);
    }
    sections
}

/// The generated file of `pages`, each a page's name and its text: the
/// table the Shell compiles in, one section of the text a literal.
#[must_use]
pub fn file(pages: &[(String, String)]) -> String {
    let mut text = HEAD.to_owned();
    for (name, page) in pages {
        let _infallible = writeln!(
            text,
            "    Page {{\n        name: \"{}\",\n        text: concat!(",
            escaped(name)
        );
        for section in sections(page) {
            let _infallible = writeln!(text, "            \"{}\",", escaped(section));
        }
        text.push_str("        ),\n    },\n");
    }
    text.push_str("];\n");
    text
}

/// The generated file the pages of the directory `pages` write.
///
/// # Errors
///
/// The directory or a page not read, a page not converted, or one whose
/// title names another command.
pub fn generated(pages: &Path) -> Result<String, Error> {
    Ok(file(&rendered_pages(pages)?))
}

/// Writes the generated file of the pages of the directory `pages` to
/// `output`, whole or not at all: no file is written where a page is not
/// converted.
///
/// # Errors
///
/// What [`generated`] refuses, or the file not written.
pub fn write(pages: &Path, output: &Path) -> Result<(), Error> {
    let text = generated(pages)?;
    std::fs::write(output, text).map_err(|source| Error::Unwritten {
        path: output.display().to_string(),
        source,
    })
}

/// The program, given its `arguments` after its name: a directory of pages
/// and the file to write, alone.
///
/// # Errors
///
/// [`Error::Usage`] for other arguments, or what [`write()`] refuses.
pub fn convert(arguments: impl IntoIterator<Item = OsString>) -> Result<(), Error> {
    let mut arguments = arguments.into_iter();
    match (arguments.next(), arguments.next(), arguments.next()) {
        (Some(pages), Some(output), None) => write(Path::new(&pages), Path::new(&output)),
        _ => Err(Error::Usage),
    }
}

/// The program's whole run: [`convert`] of its `arguments`, and where it
/// fails, why, said whole after the program's name, a line handed to
/// `say` -- standard error's, where the program runs; its exit status, 0
/// where the file is written and 1 where it is not.
pub fn run(arguments: impl IntoIterator<Item = OsString>, say: &mut dyn FnMut(&str)) -> u8 {
    match convert(arguments) {
        Ok(()) => 0,
        Err(error) => {
            say(&format!("atomos-aosh-help: {}", said(&error)));
            1
        }
    }
}

/// An error made text whole: its message, then each cause under it, each
/// after a colon -- the form atomos's `said` gives an error (§5d rule 39),
/// written here since the Shell's crates link no crate of atomos's but its
/// shared parts (D-20261223-0532).
#[must_use]
pub fn said(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(under) = cause {
        text.push_str(": ");
        text.push_str(&under.to_string());
        cause = under.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use super::{
        Error, Includable, Malformed, USAGE, convert, file, generated, inline, read, run, said,
    };

    /// The page `text` rendered, with no page to include.
    fn page_text(text: &str) -> String {
        read(text, &Includable::new())
            .and_then(|page| page.rendered())
            .expect("the page is read and rendered")
    }

    /// The Shell's crate, beside this one.
    fn shell() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-aosh")
    }

    /// The program's arguments, each a text.
    fn arguments(texts: &[&str]) -> Vec<OsString> {
        texts.iter().map(OsString::from).collect()
    }

    /// Verifies: REQ-SHELL-507. Technique: scenario, over the repository.
    /// Oracle: the Shell's pages -- the file it compiles in is what they
    /// write now, as this program writes it.
    #[test]
    fn the_shell_s_file_of_pages_is_what_its_pages_write() {
        let written = generated(&shell().join("doc_src/cmds")).expect("the Shell's pages convert");
        let compiled = shell().join("src/builtins/shared/pages.rs");
        let held = std::fs::read_to_string(&compiled).expect("the file is there");
        assert!(
            held == written,
            "{} is not what its pages write: run `cargo run --locked --quiet -p atomos-aosh-help -- crates/atomos-aosh/doc_src/cmds crates/atomos-aosh/src/builtins/shared/pages.rs`",
            compiled.display()
        );
        assert!(
            held.lines().count() <= 3000,
            "the Shell's pages.rs is past the 3,000 lines of CONTRIBUTING 5d rule 10"
        );
    }

    /// Verifies: REQ-SHELL-507. Technique: scenario, with breakers. Oracle:
    /// the program's contract -- a directory of pages and a file alone, the
    /// file written as [`generated`] writes it and status 0; other
    /// arguments, a directory that is none, a page it cannot convert and a
    /// page whose title names another command refused, each with status 1,
    /// its reason said on standard error and no file written; a page that
    /// only others include, a file of another ending and one whose name is
    /// no UTF-8 left out.
    #[test]
    fn the_program_writes_the_file_or_says_why_not() {
        let directory = atomos_aosh_tempfile::new_dir().expect("a test's directory is made");
        let pages = directory.path().join("cmds");
        std::fs::create_dir(&pages).expect("the pages' directory is made");
        std::fs::write(pages.join("a.rst"), "a - b\n=====\n\nText.\n").expect("a page");
        std::fs::write(pages.join("part.inc.rst"), "Not a page.\n").expect("a part");
        std::fs::write(pages.join("notes.txt"), "Not a page.\n").expect("a note");
        let unnamed = std::ffi::OsStr::from_bytes(b"\xff.rst");
        std::fs::write(pages.join(unnamed), "Not read.\n").expect("a file no UTF-8 names");
        let output = directory.path().join("pages.rs");
        let to = |pages: &Path| {
            let mut errors = String::new();
            let paths = [pages.as_os_str().to_owned(), output.as_os_str().to_owned()];
            let status = run(paths, &mut |line| {
                errors.push_str(line);
                errors.push('\n');
            });
            (status, errors)
        };
        assert_eq!(to(&pages), (0, String::new()));
        let written = std::fs::read_to_string(&output).expect("the file is written");
        assert_eq!(
            written,
            file(&[("a".to_owned(), "a - b\n\n    Text.\n".to_owned())])
        );
        std::fs::remove_file(&output).expect("the file is removed");

        for wrong in [&[][..], &["one"][..], &["one", "two", "three"][..]] {
            let mut errors = Vec::new();
            assert_eq!(
                run(arguments(wrong), &mut |line| errors.push(line.to_owned())),
                1
            );
            assert_eq!(errors, [format!("atomos-aosh-help: {USAGE}")]);
        }
        let (status, said_why) = to(&directory.path().join("none"));
        assert_eq!(status, 1);
        assert!(said_why.contains("none could not be read: "), "{said_why}");
        std::fs::write(pages.join("c.rst"), "c - d\n=====\n\n.. table:: t\n").expect("a page");
        let (status, said_why) = to(&pages);
        assert_eq!(status, 1);
        assert!(
            said_why.ends_with("c.rst could not be converted: line 4: the directive `table` is none the Shell's pages are written in\n"),
            "{said_why}"
        );
        std::fs::write(pages.join("c.rst"), "d - e\n=====\n").expect("a page");
        let (status, said_why) = to(&pages);
        assert_eq!(status, 1);
        assert!(
            said_why.ends_with("c.rst's title `d - e` does not begin with its name and ` - `\n"),
            "{said_why}"
        );
        assert!(!output.exists(), "a file written though a page failed");

        std::fs::remove_file(pages.join("c.rst")).expect("the page is removed");
        let into = pages.join("a.rst").join("pages.rs");
        let failed = convert([pages.into_os_string(), into.into_os_string()]);
        assert!(matches!(failed, Err(Error::Unwritten { .. })), "{failed:?}");
    }

    /// Verifies: REQ-SHELL-507. Technique: decision table. Oracle: the
    /// reStructuredText specification's "Sections": title and adornment,
    /// levels by the order adornments appear, an overlined `=` a style
    /// apart from an underlined one (the fourth level here); the body below
    /// at four columns, a title past the second level at two.
    #[test]
    fn titles_stand_at_their_level_and_the_body_below_them() {
        let page = "abbr - manage\n=============\n\nSynopsis\n--------\n\nText.\n\nMore\n^^^^\n\n===\nTop\n===\n";
        assert_eq!(
            page_text(page),
            "abbr - manage\n\nSynopsis\n\n    Text.\n\n  More\n\n  Top\n"
        );
    }

    /// Verifies: REQ-SHELL-507. Technique: partition. Oracle: the
    /// specification's "Literal Blocks" and Sphinx's `synopsis`: `::` alone,
    /// ` ::` and `text::`; a synopsis at the body, an example in by four.
    #[test]
    fn literal_blocks_stand_as_written() {
        let page = "x - y\n=====\n\n.. synopsis::\n\n    x [A]\n      [B]\n\nSee::\n\n    > x\n\nThen ::\n\n  > y\n\n::\n\n  > z\n";
        assert_eq!(
            page_text(page),
            "x - y\n\n    x [A]\n      [B]\n\n    See:\n\n        > x\n\n    Then\n\n        > y\n\n        > z\n"
        );
    }

    /// Verifies: REQ-SHELL-507. Technique: partition. Oracle: the
    /// specification's "Inline markup": literals keep their markup,
    /// strong and emphasised text, roles with and without a target, a
    /// reference to a web address, escapes, and a `*` that starts nothing.
    #[test]
    fn inline_markup_says_its_text() {
        let said = |text| inline(text).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(said("``a *b*`` **-a** or *x*"), "a *b* -a or x");
        assert_eq!(
            said(":doc:`funcsave <funcsave>` and :ref:`event`"),
            "funcsave and event"
        );
        assert_eq!(
            said(":kbd:`ctrl-space` see `Examples`_"),
            "ctrl-space see Examples"
        );
        assert_eq!(
            said("`POSIX <https://example.org/a>`__."),
            "POSIX (https://example.org/a)."
        );
        assert_eq!(
            said(r"**\*** or **.*** and 2 * 3 a\ b"),
            "* or .* and 2 * 3 ab"
        );
        assert_eq!(
            inline("``open"),
            Err(Malformed::Unclosed {
                start: "``",
                near: "``open".to_owned()
            })
        );
    }

    /// Verifies: REQ-SHELL-507. Technique: partition. Oracle: the
    /// specification's "Bullet Lists", "Enumerated Lists", "Definition
    /// Lists", "Line Blocks" and "Block Quotes".
    #[test]
    fn lists_definitions_and_quotes_stand_in_by_their_kind() {
        let page = "x - y\n=====\n\n- one\n  two\n- three\n\n1. first\n2. second\n\n**-a** or **--all**\n    Prints all.\n\n    And more.\n\n| kept\n| lines\n\nText.\n\n    Quoted.\n";
        assert_eq!(
            page_text(page),
            "x - y\n\n    - one two\n    - three\n\n    1. first\n    2. second\n\n    -a or --all\n        Prints all.\n\n        And more.\n\n    kept\n    lines\n\n    Text.\n\n        Quoted.\n"
        );
    }

    /// Verifies: REQ-SHELL-507. Technique: partition. Oracle: Sphinx's
    /// directives: notes and version changes labelled, the manual page
    /// builder's part shown and another's left out, comments and targets
    /// saying nothing.
    #[test]
    fn directives_label_show_or_leave_out() {
        let page = ".. a comment\n   on two lines\n\nx - y\n=====\n\n.. _target:\n\n.. note::\n    Only typed.\n\n.. versionchanged:: 3.6.0\n   Before.\n\n.. only:: builder_man\n\n   NOTE: here.\n\n.. only:: html\n\n   Not here.\n\n.. highlight:: none\n";
        assert_eq!(
            page_text(page),
            "x - y\n\n    Note:\n        Only typed.\n\n    Changed in version 3.6.0:\n        Before.\n\n    NOTE: here.\n"
        );
    }

    /// Verifies: REQ-SHELL-507. Technique: scenario. Oracle: Sphinx's
    /// `include` with `start-after` and `end-before`, and docutils' with
    /// `start-line` and `end-line`: the part between the two lines,
    /// standing in as the directive does; a line past the page's end, or
    /// one that is no number, refused.
    #[test]
    fn an_include_takes_the_part_between_its_markers() {
        let mut pages = Includable::new();
        pages.insert(
            "part.rst".to_owned(),
            "p - q\n=====\n\n.. BEGIN\n\nIncluded text.\n\n.. END\n".to_owned(),
        );
        let page =
            "x - y\n=====\n\n.. include:: part.rst\n   :start-after: BEGIN\n   :end-before: END\n";
        let rendered = read(page, &pages).and_then(|page| page.rendered());
        assert_eq!(rendered.as_deref(), Ok("x - y\n\n    Included text.\n"));
        let lines = "x - y\n=====\n\n.. include:: part.rst\n   :start-line: 5\n   :end-line: 6\n";
        let rendered = read(lines, &pages).and_then(|page| page.rendered());
        assert_eq!(rendered.as_deref(), Ok("x - y\n\n    Included text.\n"));
        let past = "x - y\n=====\n\n.. include:: part.rst\n   :start-line: 99\n";
        assert!(matches!(read(past, &pages), Err(Malformed::Include { .. })));
        let wrong = "x - y\n=====\n\n.. include:: part.rst\n   :start-line: two\n";
        assert!(matches!(
            read(wrong, &pages),
            Err(Malformed::Include { .. })
        ));
    }

    /// Verifies: REQ-SHELL-507. Technique: breakers. Oracle: the reader's
    /// contract -- a directive it does not know, an include of no page or
    /// of a part its markers do not bound, includes deeper or longer than
    /// the bounds (an include of an empty part costing the page it reads),
    /// inline markup nested past the bound, and a page with no title are
    /// refused by name.
    #[test]
    fn what_the_reader_does_not_know_is_refused() {
        let empty = Includable::new();
        assert_eq!(
            read("x - y\n=====\n\n.. table:: t\n", &empty),
            Err(Malformed::Directive {
                line: 4,
                name: "table".to_owned()
            })
        );
        assert_eq!(
            read("x - y\n=====\n\n.. include:: gone.rst\n", &empty),
            Err(Malformed::Include {
                line: 4,
                page: "gone.rst".to_owned()
            })
        );
        let mut looping = Includable::new();
        looping.insert("self.rst".to_owned(), ".. include:: self.rst\n".to_owned());
        assert!(matches!(
            read(".. include:: self.rst\n", &looping),
            Err(Malformed::Deep { .. })
        ));
        let doubling = ".. include:: twice.rst\n".repeat(400);
        looping.insert("twice.rst".to_owned(), doubling.clone());
        // Each include of itself goes a level deeper: the bound of depth
        // stops it before its lines could double past the bound of length.
        assert!(matches!(
            read(&doubling, &looping),
            Err(Malformed::Deep { line: 1 } | Malformed::Long { line: 1 })
        ));
        looping.insert("cut.rst".to_owned(), "a\n".to_owned());
        assert!(matches!(
            read(".. include:: cut.rst\n   :start-after: NONE\n", &looping),
            Err(Malformed::Include { .. })
        ));
        assert_eq!(read("Just text.\n", &empty), Err(Malformed::Untitled));
        // An include of one line costs the whole page it reads: sixty of
        // a page of 2,000 lines are past the bound, sixty lines though they
        // take.
        let mut big = Includable::new();
        big.insert("big.rst".to_owned(), "a\n".repeat(2000));
        let one_line = ".. include:: big.rst\n   :end-line: 1\n\n";
        assert!(read(&format!("x - y\n=====\n\n{one_line}"), &big).is_ok());
        assert!(matches!(
            read(&format!("x - y\n=====\n\n{}", one_line.repeat(60)), &big),
            Err(Malformed::Long { .. })
        ));
        // Strong text nested past the bound is refused, not followed.
        assert_eq!(inline("****x****"), Ok("x".to_owned()));
        let nested = format!("{}x{}", "**".repeat(40), "**".repeat(40));
        assert!(matches!(inline(&nested), Err(Malformed::Nested { .. })));
        let page = format!("x - y\n=====\n\n{nested}\n");
        assert!(matches!(
            read(&page, &empty).and_then(|page| page.rendered()),
            Err(Malformed::Nested { .. })
        ));
    }

    /// Verifies: REQ-SHELL-507. Technique: partition. Oracle: the
    /// specification's "Literal Blocks", "Bullet Lists", "Line Blocks",
    /// "Block Quotes" and "Hyperlink References", and Sphinx's directives:
    /// the rarer forms the pages may take -- a `::` with nothing below it,
    /// a title standing in a block quote, a bullet with no text, an empty
    /// line of a line block, a directive's options, a note's argument, the
    /// versions a page was added and deprecated in, a reference that is its
    /// target alone -- each said as its construct says it; and the
    /// breakers, an include's option the reader does not know, interpreted
    /// text not closed and blocks quoted past the bound of depth, refused.
    #[test]
    fn the_rarer_forms_say_what_their_construct_says() {
        assert_eq!(page_text("x - y\n=====\n\nSee::\n"), "x - y\n\n    See:\n");
        assert_eq!(
            page_text("x - y\n=====\n\n    Inner\n    -----\n"),
            "x - y\n\n        Inner\n"
        );
        assert_eq!(
            page_text("x - y\n=====\n\n-\n\nText.\n"),
            "x - y\n\n    Text.\n"
        );
        assert_eq!(
            page_text("x - y\n=====\n\n| a\n| b\n|\n| c\n"),
            "x - y\n\n    a\n    b\n\n    c\n"
        );
        assert_eq!(
            page_text(
                "x - y\n=====\n\n.. code-block:: fish\n   :linenos:\n\n   echo\n\n.. note:: Typed.\n\n.. versionadded:: 3.0\n   New.\n\n.. deprecated:: 3.1\n   Old.\n"
            ),
            "x - y\n\n        echo\n\n    Note:\n        Typed.\n\n    New in version 3.0:\n        New.\n\n    Deprecated since version 3.1:\n        Old.\n"
        );
        assert_eq!(inline(":doc:`<funcsave>`"), Ok("funcsave".to_owned()));
        let mut pages = Includable::new();
        pages.insert("part.rst".to_owned(), "a\n".to_owned());
        assert_eq!(
            read(
                "x - y\n=====\n\n.. include:: part.rst\n   :literal:\n",
                &pages
            ),
            Err(Malformed::Include {
                line: 4,
                page: "part.rst".to_owned()
            })
        );
        assert_eq!(
            inline("`open"),
            Err(Malformed::Unclosed {
                start: "`",
                near: "`open".to_owned()
            })
        );
        let mut deep = "x - y\n=====\n\n".to_owned();
        for level in 0..20 {
            deep.push_str(&" ".repeat(level + 1));
            deep.push_str("q\n\n");
        }
        assert!(
            matches!(read(&deep, &pages), Err(Malformed::Deep { .. })),
            "blocks quoted twenty deep"
        );
        assert_eq!(super::sections(""), Vec::<&str>::new());
    }

    /// Verifies: REQ-SHELL-507. Technique: scenario. Oracle: Rust's string
    /// literal grammar: the file is ASCII, every other character, quote and
    /// backslash escaped, one literal per section of a page (from a line at
    /// the margin to the next), the mark in its first five lines.
    #[test]
    fn the_file_holds_each_page_as_ascii_literals() {
        let written = file(&[(
            "b".to_owned(),
            "b - c\n\nBody\n    one\n\n    two\n".to_owned(),
        )]);
        assert!(written.contains(
            "        text: concat!(\n            \"b - c\\n\\n\",\n            \"Body\\n    one\\n\\n    two\\n\",\n        ),\n"
        ));
        let written = file(&[("a".to_owned(), "x \"\\\u{2192}\n\nz\n".to_owned())]);
        assert!(written.is_ascii());
        assert!(
            written
                .lines()
                .take(5)
                .any(|line| line.contains("@generated"))
        );
        assert!(written.contains(
            "        name: \"a\",\n        text: concat!(\n            \"x \\\"\\\\\\u{2192}\\n\\n\",\n            \"z\\n\",\n        ),\n"
        ));
    }

    /// Verifies: REQ-SHELL-507. Technique: boundary. Oracle: the one word
    /// wrap's contract: no line of a paragraph past the width, its words
    /// kept, continuation lines at its indentation.
    #[test]
    fn paragraphs_break_at_the_width() {
        let words = "word ".repeat(40);
        let page = format!("x - y\n=====\n\n{words}\n");
        let rendered = page_text(&page);
        let body: Vec<&str> = rendered.lines().skip(2).collect();
        assert!(body.len() > 1, "{rendered}");
        assert!(
            body.iter()
                .all(|line| line.len() <= super::WIDTH && line.starts_with("    word"))
        );
        assert_eq!(body.join(" ").split_whitespace().count(), 40);
    }
}
