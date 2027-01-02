// SPDX-License-Identifier: Apache-2.0

//! Small PDF files written byte by byte, so that a test states the file it
//! edits -- its objects and its kind of cross-reference section -- with no
//! writer of this crate's in between.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::fmt::Write as _;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_write::draft::{Draft, Edit};
use atomos_pdf_write::object::{Dictionary, Object, Reference};
use atomos_pdf_write::permissions::Kind;
use atomos_pdf_write::reopen::InProcess;

/// The fresh read every test proves its saves with.
pub(crate) const REOPEN: InProcess = InProcess {
    budget: BudgetLimits::UNLIMITED,
};

/// `data` opened with a fresh context.
pub(crate) fn open(data: &[u8]) -> Document {
    Document::read(
        data.to_vec(),
        Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT),
    )
    .expect("a document")
}

/// A change to `draft`, a document no signature restricts, which
/// permits a change of every kind: the tests that make one name an
/// annotation.
pub(crate) fn edited(draft: &mut Draft) -> Edit<'_> {
    draft
        .edit(Kind::Annotation)
        .expect("a document without a signature permits every change")
}

/// The kinds of cross-reference section a file is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    /// A table and a trailer.
    Table,
    /// A cross-reference stream, its data not compressed.
    Stream,
}

/// The `/ID` every file written here holds in its trailer.
const IDENTIFIED: &str =
    "/ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>]";

/// A file of `objects` -- each its number and its body, numbered from 1
/// without a gap -- whose trailer names object 1 as its catalogue.
pub(crate) fn file(objects: &[&str], section: Section) -> Vec<u8> {
    match section {
        Section::Table => file_trailed(objects, IDENTIFIED),
        Section::Stream => {
            let (mut out, offsets) = bodies(objects);
            let start = out.len();
            let own = objects.len() + 1;
            let mut data = vec![0_u8, 0, 0, 0, 0, 0xff, 0xff];
            for offset in offsets.iter().chain([&start]) {
                data.push(1);
                data.extend_from_slice(&u32::try_from(*offset).expect("small").to_be_bytes());
                data.extend_from_slice(&[0, 0]);
            }
            out.extend_from_slice(
                format!(
                    "{own} 0 obj\n<< /Type /XRef /Size {} /W [1 4 2] /Root 1 0 R /Length {} >>\nstream\n",
                    own + 1,
                    data.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(&data);
            out.extend_from_slice(
                format!("\nendstream\nendobj\nstartxref\n{start}\n%%EOF\n").as_bytes(),
            );
            out
        }
    }
}

/// A file of `objects`, as [`file`] writes it with a table, whose trailer
/// holds `entries` besides its own.
pub(crate) fn file_trailed(objects: &[&str], entries: &str) -> Vec<u8> {
    let (mut out, offsets) = bodies(objects);
    let start = out.len();
    let size = objects.len() + 1;
    let mut table = format!("xref\n0 {size}\n0000000000 65535 f\r\n");
    for offset in &offsets {
        let _ = write!(table, "{offset:010} 00000 n\r\n");
    }
    let _ = write!(
        table,
        "trailer\n<< /Size {size} /Root 1 0 R {entries} >>\nstartxref\n{start}\n%%EOF\n"
    );
    out.extend_from_slice(table.as_bytes());
    out
}

/// A file's header and `objects`, numbered from 1, with the offset of
/// each.
fn bodies(objects: &[&str]) -> (Vec<u8>, Vec<usize>) {
    let mut out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", index + 1).as_bytes());
    }
    (out, offsets)
}

/// The offset of the cross-reference section the last `startxref` of
/// `bytes` names.
pub(crate) fn last_section(bytes: &[u8]) -> usize {
    String::from_utf8_lossy(bytes)
        .rsplit("startxref")
        .next()
        .and_then(|tail| tail.split_whitespace().next()?.parse::<usize>().ok())
        .expect("a startxref")
}

/// `bytes` with its last `startxref` naming offset 9, where no section
/// is: a file the reader opens only by its repair.
pub(crate) fn misplaced(bytes: &[u8]) -> Vec<u8> {
    let at = bytes
        .windows(9)
        .rposition(|window| window == b"startxref")
        .expect("a startxref");
    let mut bytes = bytes[..at].to_vec();
    bytes.extend_from_slice(b"startxref\n9\n%%EOF\n");
    bytes
}

/// A linearised document of one empty page (ISO 32000-2 Annex F): the
/// linearization dictionary (4) first, then the first-page section, which
/// names the page (3) and object 4 and whose `/Prev` names the main
/// section at the file's end, which names the catalogue (1) and the page
/// tree (2); the last `startxref` names the first-page section. Returns
/// the file and the first-page section's offset.
pub(crate) fn linearised() -> (Vec<u8>, usize) {
    let mut out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let fourth = out.len();
    out.extend_from_slice(b"4 0 obj\n<< /Linearized 1 >>\nendobj\n");
    let first = out.len();
    let section = |page: usize, main: usize| {
        format!(
            "xref\n3 2\n{page:010} 00000 n\r\n{fourth:010} 00000 n\r\ntrailer\n<< /Size 5 /Root 1 0 R /Prev {main:010} {IDENTIFIED} >>\nstartxref\n0\n%%EOF\n"
        )
    };
    let page = first + section(0, 0).len();
    let mut rest = Vec::new();
    rest.extend_from_slice(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    );
    let catalogue = page + rest.len();
    rest.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let tree = page + rest.len();
    rest.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    let main = page + rest.len();
    rest.extend_from_slice(
        format!(
            "xref\n0 3\n0000000000 65535 f\r\n{catalogue:010} 00000 n\r\n{tree:010} 00000 n\r\ntrailer\n<< /Size 5 >>\nstartxref\n{first}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(section(page, main).as_bytes());
    out.extend_from_slice(&rest);
    (out, first)
}

/// A document of one empty page: the catalogue (1), the page tree (2),
/// the page (3).
pub(crate) fn one_page(section: Section) -> Vec<u8> {
    file(
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ],
        section,
    )
}

/// The page of [`one_page`] with `/Rotate 90`, as the tests write it.
pub(crate) fn turned() -> Dictionary {
    Dictionary::new()
        .with("Type", "Page")
        .with("Parent", Reference::new(2))
        .with(
            "MediaBox",
            vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(612),
                Object::Integer(792),
            ],
        )
        .with("Rotate", 90_i64)
}
