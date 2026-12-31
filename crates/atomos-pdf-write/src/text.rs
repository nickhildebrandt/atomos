// SPDX-License-Identifier: Apache-2.0

//! New documents of text, for paper: headings, paragraphs and items set in
//! the standard Courier faces (ISO 32000-2 section 9.6.2.2) on pages of the
//! area A4 and Letter share ([`PAGE`]), so that either paper prints the
//! same lines on the same pages, at their size. The emergency sheet and the
//! cold-start card are written so (roadmap M18.28).
//!
//! Courier is a face of fixed pitch, every glyph 600 thousandths of an em
//! wide (its Adobe font metrics, `WX 600` throughout), so a line's width
//! is the count of its characters: [`COLUMNS`] of them at 10 points fit the
//! page's width within its margins, and [`ROWS`] lines its height. A
//! paragraph is broken between its words, a word longer than a line within
//! itself; an item's lines after its first stand under its text, beside its
//! label. A heading is never the last line of a page.
//! Each page's last line says its number and the pages' count.
//!
//! The faces are not embedded: every reader of PDF has the standard 14, and
//! no font program enters the file. Their encoding is `WinAnsiEncoding`
//! (Annex D), which holds printable ASCII and U+00A0 to U+00FF at their
//! own codes; a text of any other character is refused, never cut. So the
//! file is no PDF/A, and claims none.
//!
//! The file is proven by a fresh read that holds each object as it was
//! written ([`Reopen`]), and whose pages read back as the lines laid out
//! ([`lines`]).

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::content::{Operations, Operator};
use atomos_pdf_syntax::document::Document;

use crate::clean::{Whole, prove_new};
use crate::image::{Information, PRODUCER, Unwritten, dates, text};
use crate::object::{self, Dictionary, Indirect, Object, Real, Reference, Stream, write_object};
use crate::reopen::Reopen;
use crate::whole::whole;

/// A page's width and height in points, 72 an inch: the area A4 (210 by 297
/// millimetres, 595.28 points wide) and Letter (8.5 by 11 inches, 792
/// points high) share, which either prints whole at its size.
pub const PAGE: (f64, f64) = (595.28, 792.0);

/// The characters of a line: as many as fit the page's width within its
/// margins at 10 points.
pub const COLUMNS: usize = 80;

/// The lines of a page: as many as fit the page's height within its
/// margins at 12 points apart, its number's line among them.
pub const ROWS: usize = 56;

/// The size of the type, in points.
const SIZE: i32 = 10;

/// The distance of one line's baseline from the next's, in points.
const LEADING: i32 = 12;

/// The margin at the page's left and top, in points: three quarters of an
/// inch.
const MARGIN: f64 = 54.0;

/// The objects before the first page's: the catalogue, the page tree, the
/// two faces and the document information.
const FIRST_PAGE: u32 = 6;

/// The object of the regular face.
const REGULAR: u32 = 3;

/// The object of the bold face.
const BOLD: u32 = 4;

/// A part of a document of text, set in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A line in the bold face, never a page's last.
    Heading(String),
    /// Text broken into lines between its words.
    Paragraph(String),
    /// Text beside its label -- as "1." or "-" -- each of its lines after
    /// the first under its first's text.
    Item {
        /// What stands before its text.
        label: String,
        /// Its text.
        text: String,
    },
    /// A line as it is, its spaces kept: a row of a table.
    Line(String),
    /// An empty line, where it does not begin a page.
    Gap,
    /// The end of a page: what follows begins the next.
    Break,
}

/// A new document of text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextDocument {
    /// Its blocks, in their order.
    pub blocks: Vec<Block>,
    /// What it says of itself.
    pub information: Information,
}

/// A line as it is set: in the bold face or not, and its characters.
type Set = (bool, String);

/// `document` written, proven by `reopen`.
///
/// # Errors
///
/// [`Unwritten`] as named: no block, a character no face's encoding holds
/// ([`Unwritten::Character`]), the document information's text or date, or
/// a file that does not read back as written.
pub fn write(document: &TextDocument, reopen: &dyn Reopen) -> Result<Whole, Unwritten> {
    if document.blocks.is_empty() {
        return Err(Unwritten::Empty);
    }
    let pages = paged(&document.blocks)?;
    let information = &document.information;
    let title = information
        .title
        .as_deref()
        .map(|title| text(title, "Title"))
        .transpose()?;
    let creator = text(&information.creator, "Creator")?;
    let (date, _) = dates(information.created)?;
    let face = |name: &str| {
        Dictionary::new()
            .with("Type", "Font")
            .with("Subtype", "Type1")
            .with("BaseFont", name)
            .with("Encoding", "WinAnsiEncoding")
    };
    let mut objects = vec![
        Indirect::from(
            Dictionary::new()
                .with("Type", "Catalog")
                .with("Pages", Reference::new(2)),
        ),
        Indirect::from(
            Dictionary::new()
                .with("Type", "Pages")
                .with("Count", i64::try_from(pages.len()).unwrap_or(i64::MAX))
                .with(
                    "Kids",
                    (0..pages.len())
                        .map(|index| Object::Reference(Reference::new(page_number(index))))
                        .collect::<Vec<_>>(),
                ),
        ),
        Indirect::from(face("Courier")),
        Indirect::from(face("Courier-Bold")),
        Indirect::from(
            Dictionary::new()
                .with("Title", title.map_or(Object::Null, Object::String))
                .with("Creator", creator)
                .with("Producer", object::String::text(PRODUCER))
                .with("CreationDate", date.clone())
                .with("ModDate", date),
        ),
    ];
    for (index, lines) in pages.iter().enumerate() {
        objects.extend(page_objects(lines, index)?);
    }
    let trailer = Dictionary::new()
        .with("Root", Reference::new(1))
        .with("Info", Reference::new(5));
    let bytes = whole("1.7", &objects, trailer).map_err(Unwritten::Compressed)?;
    let written =
        prove_new(Bytes::from(bytes), &objects, reopen, None).map_err(Unwritten::Unproven)?;
    read_as_set(written, pages)
}

/// `written`, where its pages read back ([`lines`]) as the lines of
/// `pages` were set.
///
/// # Errors
///
/// [`Unwritten::Unread`] where they do not.
fn read_as_set(written: Whole, pages: Vec<Vec<Set>>) -> Result<Whole, Unwritten> {
    let set: Vec<Vec<String>> = pages
        .into_iter()
        .map(|page| page.into_iter().map(|(_, line)| line).collect())
        .collect();
    if lines(&written.document) == Some(set) {
        Ok(written)
    } else {
        Err(Unwritten::Unread)
    }
}

/// The text of each page of `document`, as this module sets it: a line for
/// each `'` of its content streams, each code of its string the character
/// U+0000 to U+00FF of that number -- which is `WinAnsiEncoding`'s for every
/// code this module writes; none where a stream does not decode or read to
/// its end, or shows a string otherwise.
#[must_use]
pub fn lines(document: &Document) -> Option<Vec<Vec<String>>> {
    let context = document.context();
    (0..document.page_count())
        .map(|number| {
            let mut lines = Vec::new();
            for stream in document.page(number)?.contents() {
                let decoded = stream.decode(context, None);
                if !decoded.is_complete() {
                    return None;
                }
                let mut operations = Operations::new(decoded.bytes(), context);
                while let Some(operation) = operations.next() {
                    match (operation.operator(), operation.operands()) {
                        (
                            Operator::NextLineShowText,
                            [atomos_pdf_syntax::object::Object::String(shown)],
                        ) => lines.push(
                            shown
                                .as_bytes()
                                .iter()
                                .map(|&code| char::from(code))
                                .collect(),
                        ),
                        (
                            Operator::ShowText
                            | Operator::ShowTextAdjusted
                            | Operator::NextLineShowText
                            | Operator::NextLineShowTextSpacing,
                            _,
                        ) => return None,
                        _ => {}
                    }
                }
                if operations.stop().is_some() {
                    return None;
                }
            }
            Some(lines)
        })
        .collect()
}

/// The page object of page `index`, from 0.
fn page_number(index: usize) -> u32 {
    let index = u32::try_from(index).unwrap_or(u32::MAX / 2);
    FIRST_PAGE.saturating_add(index.saturating_mul(2))
}

/// `blocks` set in lines and pages, each page's number its last line.
///
/// # Errors
///
/// [`Unwritten::Character`] at the first character no face's encoding
/// holds.
fn paged(blocks: &[Block]) -> Result<Vec<Vec<Set>>, Unwritten> {
    let body = ROWS - 2;
    let mut pages: Vec<Vec<Set>> = vec![Vec::new()];
    for block in blocks {
        let set: Vec<Set> = match block {
            Block::Heading(heading) => broken(heading, "")
                .into_iter()
                .map(|line| (true, line))
                .collect(),
            Block::Paragraph(text) => broken(text, "")
                .into_iter()
                .map(|line| (false, line))
                .collect(),
            Block::Item { label, text } => broken(text, &format!("{label} "))
                .into_iter()
                .map(|line| (false, line))
                .collect(),
            Block::Line(line) => line
                .chars()
                .collect::<Vec<_>>()
                .chunks(COLUMNS)
                .map(|chunk| (false, chunk.iter().collect()))
                .collect(),
            Block::Gap => vec![(false, String::new())],
            Block::Break => {
                if pages.last().is_some_and(|page| !page.is_empty()) {
                    pages.push(Vec::new());
                }
                continue;
            }
        };
        for (_, line) in &set {
            if let Some(character) = line.chars().find(|&character| !encoded(character)) {
                return Err(Unwritten::Character { character });
            }
        }
        let room = body - pages.last().map_or(0, Vec::len);
        // A heading takes its next line with it; a gap at a page's top is
        // no gap.
        let needs = if matches!(block, Block::Heading(_)) {
            set.len() + 1
        } else {
            1
        };
        if needs > room && pages.last().is_some_and(|page| !page.is_empty()) {
            pages.push(Vec::new());
        }
        for line in set {
            if pages.last().is_some_and(|page| page.len() == body) {
                pages.push(Vec::new());
            }
            if let Some(page) = pages.last_mut()
                && !(matches!(block, Block::Gap) && page.is_empty())
            {
                page.push(line);
            }
        }
    }
    let count = pages.len();
    for (index, page) in pages.iter_mut().enumerate() {
        page.resize(body + 1, (false, String::new()));
        page.push((false, format!("Page {} of {count}", index + 1)));
    }
    Ok(pages)
}

/// Whether the standard faces' `WinAnsiEncoding` holds `character` at its
/// own code: printable ASCII, and U+00A0 to U+00FF.
fn encoded(character: char) -> bool {
    matches!(character, ' '..='~' | '\u{a0}'..='\u{ff}')
}

/// `text` broken into lines of [`COLUMNS`] characters at most between its
/// words -- a word longer than a line within itself -- the first after
/// `label`, the others under its text.
fn broken(text: &str, label: &str) -> Vec<String> {
    let indent = label.chars().count();
    let width = COLUMNS.saturating_sub(indent).max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let mut word: Vec<char> = word.chars().collect();
        while !word.is_empty() {
            let used = line.chars().count();
            let gap = usize::from(used > 0);
            if used + gap + word.len() <= width {
                if gap == 1 {
                    line.push(' ');
                }
                line.extend(word.drain(..));
            } else if used > 0 {
                lines.push(std::mem::take(&mut line));
            } else {
                line.extend(word.drain(..width));
                lines.push(std::mem::take(&mut line));
            }
        }
    }
    // The last line: a word is never left half placed, so it is empty only
    // where the text is, which is then one empty line.
    lines.push(line);
    lines
        .into_iter()
        .enumerate()
        .map(|(index, line)| {
            let before = if index == 0 {
                label.to_owned()
            } else {
                " ".repeat(indent)
            };
            format!("{before}{line}")
        })
        .collect()
}

/// The objects of page `index`, from 0, of `lines`: the page and its
/// content stream, which sets each line by `'` below the last, in its face.
fn page_objects(lines: &[Set], index: usize) -> Result<Vec<Indirect>, Unwritten> {
    let (width, height) = PAGE;
    let real = |value: f64| {
        Real::new(value)
            .map(Object::Real)
            .ok_or(Unwritten::Size { page: index + 1 })
    };
    let mut content = b"BT\n".to_vec();
    write_object(&Object::Integer(i64::from(LEADING)), &mut content);
    content.extend_from_slice(b" TL\n");
    write_object(&real(MARGIN)?, &mut content);
    content.push(b' ');
    // The first line's `'` moves down a leading, to the first baseline: a
    // size below the margin.
    write_object(
        &real(height - MARGIN - f64::from(SIZE) + f64::from(LEADING))?,
        &mut content,
    );
    content.extend_from_slice(b" Td\n");
    let mut bold = None;
    for (heavy, line) in lines {
        if bold != Some(*heavy) {
            content.extend_from_slice(if *heavy { b"/F2 " } else { b"/F1 " });
            write_object(&Object::Integer(i64::from(SIZE)), &mut content);
            content.extend_from_slice(b" Tf\n");
            bold = Some(*heavy);
        }
        let codes: Vec<u8> = line
            .chars()
            .map(|character| u8::try_from(u32::from(character)).unwrap_or(b'?'))
            .collect();
        write_object(&Object::String(object::String::new(&codes)), &mut content);
        content.extend_from_slice(b" '\n");
    }
    content.extend_from_slice(b"ET\n");
    let number = page_number(index);
    let dictionary = Dictionary::new()
        .with("Type", "Page")
        .with("Parent", Reference::new(2))
        .with(
            "MediaBox",
            vec![
                Object::Integer(0),
                Object::Integer(0),
                real(width)?,
                real(height)?,
            ],
        )
        .with(
            "Resources",
            Dictionary::new().with(
                "Font",
                Dictionary::new()
                    .with("F1", Reference::new(REGULAR))
                    .with("F2", Reference::new(BOLD)),
            ),
        )
        .with("Contents", Reference::new(number + 1));
    Ok(vec![
        Indirect::from(dictionary),
        Indirect::from(Stream::new(Dictionary::new(), content)),
    ])
}

#[cfg(test)]
mod tests {
    use atomos_pdf_syntax::Bytes;
    use atomos_pdf_syntax::document::Document;
    use atomos_pdf_syntax::object::DateTime;

    use super::{Block, TextDocument, lines, paged, read_as_set, write};
    use crate::image::{Information, Unwritten};
    use crate::object::{Dictionary, Indirect, Object, Reference, Stream};
    use crate::reopen::{OWN, Reopen as _};
    use crate::whole::whole;

    /// A document of one page whose content stream is `content`, its
    /// dictionary `stream`.
    fn one_page(stream: Dictionary, content: &[u8]) -> Document {
        let objects = [
            Indirect::from(
                Dictionary::new()
                    .with("Type", "Catalog")
                    .with("Pages", Reference::new(2)),
            ),
            Indirect::from(
                Dictionary::new()
                    .with("Type", "Pages")
                    .with("Count", Object::Integer(1))
                    .with("Kids", vec![Object::Reference(Reference::new(3))]),
            ),
            Indirect::from(
                Dictionary::new()
                    .with("Type", "Page")
                    .with("Parent", Reference::new(2))
                    .with("MediaBox", [0, 0, 612, 792].map(Object::Integer).to_vec())
                    .with("Contents", Reference::new(4)),
            ),
            Indirect::from(Stream::new(stream, content.to_vec())),
        ];
        let bytes = whole(
            "1.7",
            &objects,
            Dictionary::new().with("Root", Reference::new(1)),
        )
        .expect("written");
        OWN.open(Bytes::from(bytes)).expect("it opens")
    }

    /// Verifies: REQ-PDF-251. Technique: partition. Oracle: specification.
    #[test]
    fn a_page_is_read_as_lines_only_where_each_is_shown_as_this_module_sets_it() {
        // Oracle: `lines`' own contract -- each `'` of a string a line, and
        // none where a stream does not decode to its end, does not read to
        // its end, or shows a string another way (ISO 32000-2 section 9.4.3,
        // the text-showing operators).
        let set = one_page(Dictionary::new(), b"BT /F1 10 Tf 12 TL (one) ' (two) ' ET");
        assert_eq!(
            lines(&set),
            Some(vec![vec!["one".to_owned(), "two".to_owned()]])
        );
        let undecoded = one_page(
            Dictionary::new().with("Filter", "FlateDecode"),
            b"no deflated data",
        );
        assert_eq!(lines(&undecoded), None);
        for content in [
            &b"BT /F1 10 Tf (shown) Tj ET"[..],
            b"BT /F1 10 Tf [(shown)] TJ ET",
            b"BT /F1 10 Tf [(shown)] ' ET",
            b"BT /F1 10 Tf (unended ' ET",
        ] {
            assert_eq!(
                lines(&one_page(Dictionary::new(), content)),
                None,
                "{}",
                String::from_utf8_lossy(content)
            );
        }
    }

    /// Verifies: REQ-PDF-251. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_whose_pages_read_otherwise_than_set_is_refused() {
        // Oracle: the module's proof of a file it wrote: its pages read
        // back as the lines set, or it is not written.
        let document = TextDocument {
            blocks: vec![Block::Paragraph("set".to_owned())],
            information: Information {
                title: None,
                creator: "atomos".to_owned(),
                created: DateTime {
                    year: 2026,
                    month: 12,
                    day: 31,
                    hour: 12,
                    minute: 0,
                    second: 0,
                    utc_offset_hour: 0,
                    utc_offset_minute: 0,
                },
            },
        };
        let pages = paged(&document.blocks).expect("set");
        let written = write(&document, &OWN).expect("written");
        let written = read_as_set(written, pages.clone()).expect("read as set");
        let mut other = pages;
        other[0][0].1 = "another".to_owned();
        assert!(matches!(
            read_as_set(written, other),
            Err(Unwritten::Unread)
        ));
    }
}
