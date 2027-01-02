// SPDX-License-Identifier: Apache-2.0

//! The proof of a save by a fresh read, held against a fresh read that
//! lies: every way the file read back may differ from what was written
//! refuses the save.

mod common;

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_write::draft::{Disproof, Draft, Refused};
use atomos_pdf_write::object::Reference;
use atomos_pdf_write::reopen::{Reopen, Unopened};

use common::files::{REOPEN, Section, edited, last_section, misplaced, one_page, open, turned};

/// A fresh read that reads other bytes than the save made: the save's,
/// changed by `tamper`.
struct Tampered(fn(&[u8], &[u8]) -> Vec<u8>);

impl Reopen for Tampered {
    fn open(&self, bytes: Bytes) -> Result<Document, Unopened> {
        let original = one_page(Section::Table);
        REOPEN.open(Bytes::from((self.0)(&original, bytes.as_ref())))
    }
}

/// The save of the page turned, read back as `reopen` reads it.
fn saved_through(reopen: &dyn Reopen) -> Result<(), Refused> {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    edited(&mut draft).write(Reference::new(3), turned());
    draft.prepare(reopen).map(|_| ())
}

/// `bytes` with the first `from` after `at` replaced by `to`, of the same
/// length.
fn replaced(bytes: &[u8], at: usize, from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let found = at
        + bytes[at..]
            .windows(from.len())
            .position(|window| window == from)
            .expect("the text to replace");
    bytes[found..found + to.len()].copy_from_slice(to);
    bytes
}

/// The text between `start` and `end` in the update after `at`.
fn between<'a>(bytes: &'a [u8], at: usize, start: &[u8], end: &[u8]) -> &'a [u8] {
    let tail = &bytes[at..];
    let from = tail
        .windows(start.len())
        .position(|window| window == start)
        .expect("start");
    let length = tail[from..]
        .windows(end.len())
        .position(|window| window == end)
        .expect("end");
    &tail[from..from + length + end.len()]
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: the fresh
/// read that reads the original alone has one revision fewer than the
/// save made.
#[test]
fn a_read_of_the_original_alone_disproves_the_save() {
    assert!(matches!(
        saved_through(&Tampered(|original, _| original.to_vec())),
        Err(Refused::Disproved(Disproof::Revisions))
    ));
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: the page
/// read back turned otherwise than it was written.
#[test]
fn an_object_read_back_otherwise_disproves_the_save() {
    assert!(matches!(
        saved_through(&Tampered(|original, bytes| replaced(
            bytes,
            original.len(),
            b"/Rotate 90",
            b"/Rotate 80"
        ))),
        Err(Refused::Disproved(Disproof::Otherwise(3)))
    ));
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: the
/// trailer's `/ID` read back with a digit changed.
#[test]
fn an_identifier_read_back_otherwise_disproves_the_save() {
    assert!(matches!(
        saved_through(&Tampered(|original, bytes| {
            let identifier = between(bytes, original.len(), b"/ID [", b"]");
            let mut changed = identifier.to_vec();
            let last = changed.len() - 3;
            changed[last] = if changed[last] == b'0' { b'1' } else { b'0' };
            replaced(bytes, original.len(), identifier, &changed)
        })),
        Err(Refused::Disproved(Disproof::Trailer))
    ));
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: an update
/// that writes the page as the save did and the page tree too, which the
/// save did not write.
#[test]
fn an_object_the_save_did_not_write_disproves_it() {
    assert!(matches!(
        saved_through(&Tampered(|original, bytes| {
            let page = between(bytes, original.len(), b"3 0 obj", b"endobj\n");
            let identifier = between(bytes, original.len(), b"/ID [", b"]");
            let previous = last_section(original);
            let mut update = original.to_vec();
            let pages = update.len();
            update.extend_from_slice(
                b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 /Rotate 0 >>\nendobj\n",
            );
            let at = update.len();
            update.extend_from_slice(page);
            let section = update.len();
            update.extend_from_slice(
                format!(
                    "xref\n2 2\n{pages:010} 00000 n\r\n{at:010} 00000 n\r\ntrailer\n<< /Size 4 /Root 1 0 R /Prev {previous} {} >>\nstartxref\n{section}\n%%EOF\n",
                    String::from_utf8_lossy(identifier)
                )
                .as_bytes(),
            );
            update
        })),
        Err(Refused::Disproved(Disproof::Unwritten(2)))
    ));
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: a fresh
/// read that cannot open the file refuses the save.
#[test]
fn a_file_the_fresh_read_cannot_open_refuses_the_save() {
    assert!(matches!(
        saved_through(&Tampered(|_, _| b"not a PDF".to_vec())),
        Err(Refused::Unopened(_))
    ));
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: an update
/// whose trailer gives an `/Info` the save did not give.
#[test]
fn a_trailer_key_the_save_did_not_change_disproves_it() {
    assert!(matches!(
        saved_through(&Tampered(|original, bytes| replaced(
            bytes,
            original.len(),
            b"/Size 4",
            b"/Info 3"
        ))),
        Err(Refused::Disproved(Disproof::Trailer))
    ));
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: an update
/// whose `startxref` names no section, which the reader opens only by
/// rebuilding the cross references.
#[test]
fn a_file_the_fresh_read_had_to_repair_disproves_the_save() {
    assert!(matches!(
        saved_through(&Tampered(|_, bytes| misplaced(bytes))),
        Err(Refused::Disproved(Disproof::Repaired))
    ));
}
