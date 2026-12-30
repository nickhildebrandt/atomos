// SPDX-License-Identifier: Apache-2.0

//! The syntax held to qpdf's reading of the same files (decision 0254):
//! qpdf 12.2.0's outputs, made once outside the tests and kept in
//! `tests/fixtures/qpdf/` with their hashes (its README says how), are the
//! reference for the cross-reference data -- tables, streams, object
//! streams, an update that frees and reuses numbers -- the page count, the
//! security handler and which damaged files are rebuilt or given up.
//! Upstream hayro-syntax as an oracle of every corpus file's object graph
//! is the corpus lab's, M22.193.

mod common;

use std::collections::BTreeMap;

use atomos_cryptography::pdf::Revision;
use atomos_pdf_syntax::Error;
use atomos_pdf_syntax::cross_reference::Entry;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::encryption::Handler;
use atomos_pdf_syntax::object::ObjectIdentifier;

use common::{codes, open};

/// The bytes of `path` under `tests/fixtures/`.
fn fixture_file(path: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a fixture")
}

/// qpdf's output kept as `tests/fixtures/qpdf/<name>`.
fn qpdf_said(name: &str) -> String {
    String::from_utf8(fixture_file(&format!("qpdf/{name}"))).expect("qpdf writes text")
}

/// The entries of `qpdf --show-xref`: `n/g: uncompressed; offset = o`
/// and `n/g: compressed; stream = s, index = i`; a free number is not
/// listed.
fn qpdf_entries(text: &str) -> BTreeMap<ObjectIdentifier, Entry> {
    text.lines()
        .map(|line| {
            let (identifier, place) = line.split_once(": ").expect("an entry");
            let (number, generation) = identifier.split_once('/').expect("n/g");
            let entry = if let Some(offset) = place.strip_prefix("uncompressed; offset = ") {
                Entry::Uncompressed(offset.parse().expect("an offset"))
            } else {
                let (stream, member) = place
                    .strip_prefix("compressed; stream = ")
                    .and_then(|rest| rest.split_once(", index = "))
                    .expect("a member's place");
                Entry::Compressed {
                    stream: stream.parse().expect("a stream"),
                    member: member.parse().expect("an index"),
                }
            };
            (
                ObjectIdentifier::new(
                    number.parse().expect("a number"),
                    generation.parse().expect("a generation"),
                ),
                entry,
            )
        })
        .collect()
}

/// Every entry of the table in force of `document`.
fn atomos_entries(document: &Document) -> BTreeMap<ObjectIdentifier, Entry> {
    document
        .cross_reference()
        .identifiers()
        .into_iter()
        .map(|identifier| {
            (
                identifier,
                document
                    .cross_reference()
                    .entry(identifier)
                    .expect("an entry"),
            )
        })
        .collect()
}

/// Verifies: REQ-PDF-1. Technique: differential testing (qpdf 12.2.0).
/// Oracle: reference implementation (qpdf's `--show-xref` and
/// `--show-npages` of the same file).
#[test]
fn the_cross_reference_qpdf_reads_is_the_one_atomos_reads() {
    let document = open(&fixture_file("filters/issue22486.pdf")).expect("the file opens");
    let expected = qpdf_entries(&qpdf_said("issue22486.pdf.xref.txt"));
    assert_eq!(expected.len(), 8);
    assert_eq!(atomos_entries(&document), expected);
    assert_eq!(
        document.page_count().to_string(),
        qpdf_said("issue22486.pdf.npages.txt").trim()
    );
    assert_eq!(codes(&document), []);
}

/// Verifies: REQ-PDF-1. Technique: differential testing (qpdf
/// 12.2.0; an object stream named by a cross-reference stream, and an
/// incremental update that rewrites an object, frees one and reuses a
/// number at its next generation). Oracle: reference implementation
/// (qpdf's `--show-xref` and `--show-npages` of the same files: the same
/// entries in force, members at the same indices, a freed number absent).
#[test]
fn object_streams_and_updates_read_as_qpdf_reads_them() {
    for file in ["object-stream.pdf", "incremental-update.pdf"] {
        let document = open(&fixture_file(&format!("written/{file}"))).expect("the file opens");
        let expected = qpdf_entries(&qpdf_said(&format!("{file}.xref.txt")));
        assert_eq!(atomos_entries(&document), expected, "{file}");
        assert_eq!(
            document.page_count().to_string(),
            qpdf_said(&format!("{file}.npages.txt")).trim(),
            "{file}"
        );
        assert!(!document.cross_reference().is_repaired(), "{file}");
    }
}

/// Verifies: REQ-PDF-224. Technique: differential testing. Oracle:
/// reference implementation (qpdf names the standard security handler's
/// revision 6, refuses the empty password and still reads the document,
/// whose strings and streams no method encrypts; the syntax opens it by
/// the same handler without a key).
#[test]
fn the_handler_qpdf_names_is_the_one_atomos_opens_by() {
    let said = qpdf_said("encrypted-attachment.pdf.encryption.txt");
    assert!(said.lines().any(|line| line == "R = 6"));
    assert!(
        said.lines()
            .any(|line| line == "stream encryption method: none")
    );
    assert!(
        said.lines()
            .any(|line| line == "string encryption method: none")
    );
    let document = open(&fixture_file("repair/encrypted-attachment.pdf")).expect("opened");
    assert_eq!(
        document.encryption().map(|(handler, _)| handler),
        Some(Handler::Standard(Revision::R6))
    );
}

/// Verifies: REQ-PDF-2. Technique: differential testing (three damaged
/// files of the pdf.js test suite). Oracle: reference implementation (where qpdf
/// rebuilds the table and finds no page tree, the syntax rebuilds it and
/// finds no page; where qpdf finds no trailer, the syntax finds no
/// catalogue).
#[test]
fn the_damaged_files_qpdf_rebuilds_or_gives_up_atomos_does_alike() {
    for name in ["issue15590", "poppler-937-0-fuzzed"] {
        let said = qpdf_said(&format!("{name}.pdf.xref.stderr.txt"));
        assert!(
            said.contains("Attempting to reconstruct cross-reference table"),
            "{name}"
        );
        assert!(said.contains("root of pages tree has no /Kids"), "{name}");
        let document = open(&fixture_file(&format!("repair/{name}.pdf"))).expect(name);
        assert_eq!(document.page_count(), 0, "{name}");
        assert!(
            codes(&document).contains(&Code::CrossReferenceRebuilt),
            "{name}"
        );
    }
    let said = qpdf_said("poppler-742-0-fuzzed.pdf.xref.stderr.txt");
    assert!(said.contains("unable to find trailer dictionary while recovering damaged file"));
    assert_eq!(
        open(&fixture_file("repair/poppler-742-0-fuzzed.pdf")).err(),
        Some(Error::NoCatalogue)
    );
}
