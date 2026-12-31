// SPDX-License-Identifier: Apache-2.0

//! New documents of text for paper: each read back by the one reader of
//! PDF -- its lines as they were set, its pages of the area A4 and Letter
//! share, its faces the standard Courier ones -- and each refusal of a text
//! the faces cannot set.

mod common;

use atomos_pdf_syntax::object::{DateTime, Name, Object};
use atomos_pdf_write::image::{Information, Unwritten};
use atomos_pdf_write::text::{Block, COLUMNS, PAGE, ROWS, TextDocument, lines, write};

use common::files::REOPEN;

/// The last day of 2026, at noon in UTC.
const NOON: DateTime = DateTime {
    year: 2026,
    month: 12,
    day: 31,
    hour: 12,
    minute: 0,
    second: 0,
    utc_offset_hour: 0,
    utc_offset_minute: 0,
};

/// A document of `blocks`, titled "A sheet".
fn document(blocks: Vec<Block>) -> TextDocument {
    TextDocument {
        blocks,
        information: Information {
            title: Some("A sheet".to_owned()),
            creator: "atomos".to_owned(),
            created: NOON,
        },
    }
}

/// The pages of `blocks`, written and read back.
fn pages(blocks: Vec<Block>) -> Vec<Vec<String>> {
    let written = write(&document(blocks), &REOPEN).expect("written");
    lines(&written.document).expect("it reads as text")
}

/// `page`'s lines up to its last that is not empty, its number's left out.
fn body(page: &[String]) -> Vec<&str> {
    let mut lines: Vec<&str> = page[..page.len() - 1].iter().map(String::as_str).collect();
    while lines.last() == Some(&"") {
        lines.pop();
    }
    lines
}

/// Verifies: REQ-PDF-251. Technique: scenario. Oracle: specification.
#[test]
fn a_document_of_text_reads_back_as_its_lines_were_set() {
    // Oracle: the blocks' rules -- a heading a line, a paragraph broken
    // between its words, an item's lines after its first under its text, a
    // line as it is, a gap an empty line -- and the page's number its last
    // line, the lines the page holds before it padded empty.
    let pages = pages(vec![
        Block::Heading("A heading".to_owned()),
        Block::Paragraph(format!("{} end", "word ".repeat(20))),
        Block::Gap,
        Block::Item {
            label: "1.".to_owned(),
            text: format!("{} last", "item ".repeat(16)),
        },
        Block::Line(" 1 _________  2 _________".to_owned()),
    ]);
    assert_eq!(pages.len(), 1);
    let page = &pages[0];
    assert_eq!(page.len(), ROWS);
    assert_eq!(page[ROWS - 1], "Page 1 of 1");
    assert_eq!(page[ROWS - 2], "");
    // 20 words of four letters and their spaces: 16 fit 80 columns.
    assert_eq!(
        body(page),
        [
            "A heading",
            "word ".repeat(16).trim_end(),
            "word word word word end",
            "",
            format!("1. {}", "item ".repeat(15).trim_end()).as_str(),
            "   item last",
            " 1 _________  2 _________",
        ]
    );
}

/// Verifies: REQ-PDF-251. Technique: boundary. Oracle: specification.
#[test]
fn a_line_is_never_wider_than_the_page_holds_and_a_word_longer_is_broken() {
    // Oracle: Courier's every glyph is 600 thousandths of an em (its font
    // metrics): 80 characters at 10 points are 480 points, within the
    // page's width less two margins of 54 points; 56 lines 12 points apart
    // are 672 points, within its height less two margins.
    assert!(f64::from(u32::try_from(COLUMNS).expect("small")) * 6.0 <= PAGE.0 - 2.0 * 54.0);
    assert!(f64::from(u32::try_from(ROWS).expect("small")) * 12.0 <= PAGE.1 - 2.0 * 54.0);
    let long = "x".repeat(COLUMNS + 5);
    let pages = pages(vec![
        Block::Paragraph(format!("{} {long}", "y".repeat(COLUMNS))),
        Block::Line("z".repeat(COLUMNS + 1)),
    ]);
    assert_eq!(
        body(&pages[0]),
        [
            "y".repeat(COLUMNS),
            "x".repeat(COLUMNS),
            "x".repeat(5),
            "z".repeat(COLUMNS),
            "z".to_owned(),
        ]
    );
}

/// Verifies: REQ-PDF-251. Technique: scenario. Oracle: specification.
#[test]
fn pages_follow_where_one_is_full_or_broken_and_a_heading_keeps_its_next_line() {
    // Oracle: a page holds ROWS - 2 lines before its blank line and its
    // number; a break begins the next page, a gap at a page's top is
    // dropped, and a heading on a page's last line moves to the next page
    // with the line after it.
    let mut blocks: Vec<Block> = (1..ROWS - 2)
        .map(|line| Block::Paragraph(format!("line {line}")))
        .collect();
    blocks.push(Block::Heading("Kept with its text".to_owned()));
    blocks.push(Block::Paragraph("its text".to_owned()));
    blocks.push(Block::Break);
    blocks.push(Block::Gap);
    blocks.push(Block::Paragraph("after the break".to_owned()));
    let pages = pages(blocks);
    assert_eq!(pages.len(), 3);
    assert_eq!(body(&pages[0]).len(), ROWS - 3);
    assert_eq!(body(&pages[0])[ROWS - 4], format!("line {}", ROWS - 3));
    assert_eq!(body(&pages[1]), ["Kept with its text", "its text"]);
    assert_eq!(body(&pages[2]), ["after the break"]);
    for (index, page) in pages.iter().enumerate() {
        assert_eq!(page[ROWS - 1], format!("Page {} of 3", index + 1));
    }
}

/// Verifies: REQ-PDF-251. Technique: scenario. Oracle: specification.
#[test]
fn every_page_is_of_the_area_both_papers_share_set_in_the_standard_courier_faces() {
    // Oracle: ISO 216's A4 (210 by 297 mm, 595.28 by 841.89 points) and
    // ANSI's Letter (612 by 792 points) share 595.28 by 792 points; the
    // standard faces are named by their PostScript names, unembedded,
    // `WinAnsiEncoding` (ISO 32000-2 section 9.6.2.2, Annex D).
    let written = write(
        &document(vec![
            Block::Heading("Bold".to_owned()),
            Block::Paragraph("Regular, and Latin-1's \u{e9}".to_owned()),
        ]),
        &REOPEN,
    )
    .expect("written");
    let page = written.document.page(0).expect("a page");
    let media = page.media_box().expect("a media box");
    assert_eq!(
        (media.x0, media.y0, media.x1, media.y1),
        (0.0, 0.0, PAGE.0, PAGE.1)
    );
    assert_eq!(PAGE, (595.28, 792.0));
    let fonts = page
        .resources()
        .get::<atomos_pdf_syntax::object::Dictionary<'_>>(b"Font")
        .expect("its fonts");
    for (key, face) in [(&b"F1"[..], &b"Courier"[..]), (b"F2", b"Courier-Bold")] {
        let font = fonts
            .get::<atomos_pdf_syntax::object::Dictionary<'_>>(key)
            .expect("a face");
        assert_eq!(
            font.get::<Name<'_>>(b"BaseFont").as_deref(),
            Some(face),
            "{key:?}"
        );
        assert_eq!(
            font.get::<Name<'_>>(b"Encoding").as_deref(),
            Some(&b"WinAnsiEncoding"[..])
        );
        assert!(font.get::<Object<'_>>(b"FontFile").is_none());
    }
    assert_eq!(
        body(&lines(&written.document).expect("text")[0]),
        ["Bold", "Regular, and Latin-1's \u{e9}"]
    );
}

/// Verifies: REQ-PDF-251. Technique: partition. Oracle: specification.
#[test]
fn a_text_the_faces_cannot_set_and_a_document_of_nothing_are_refused() {
    for (refused, character) in [
        ("an arrow \u{2192}", '\u{2192}'),
        ("a euro \u{20ac}", '\u{20ac}'),
        ("a tab\there", '\t'),
    ] {
        let written = write(&document(vec![Block::Line(refused.to_owned())]), &REOPEN);
        assert!(
            matches!(
                &written,
                Err(Unwritten::Character { character: said }) if *said == character
            ),
            "{refused:?}"
        );
    }
    assert!(matches!(
        write(&document(Vec::new()), &REOPEN),
        Err(Unwritten::Empty)
    ));
    // A title the document information cannot hold: a control character
    // no XML text holds, as its metadata would say it.
    let mut untitled = document(vec![Block::Line("text".to_owned())]);
    untitled.information.title = Some("a\u{1}title".to_owned());
    assert!(matches!(
        write(&untitled, &REOPEN),
        Err(Unwritten::Text { key: "Title" })
    ));
}

/// Verifies: REQ-PDF-251. Technique: boundary. Oracle: specification.
#[test]
fn a_paragraph_longer_than_a_page_runs_on_and_a_break_on_an_empty_page_is_none() {
    // Oracle: a page holds ROWS - 2 lines before its blank line and its
    // number, a paragraph's lines past them begin the next page, and a
    // break where a page has nothing yet begins no other.
    let long = vec!["x".repeat(COLUMNS); ROWS].join(" ");
    let pages = pages(vec![
        Block::Break,
        Block::Paragraph(long),
        Block::Break,
        Block::Break,
        Block::Paragraph("after".to_owned()),
    ]);
    assert_eq!(pages.len(), 3);
    assert_eq!(body(&pages[0]).len(), ROWS - 2);
    assert_eq!(body(&pages[1]), ["x".repeat(COLUMNS), "x".repeat(COLUMNS)]);
    assert_eq!(body(&pages[2]), ["after"]);
}
