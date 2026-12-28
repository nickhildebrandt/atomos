// SPDX-License-Identifier: Apache-2.0

//! The unencrypted wrapper document of ISO 32000-2 section 7.6.7 as the
//! syntax reports it: the portable collection, the encrypted payload's
//! file specification, its filter and version, and its embedded file.

mod common;

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::wrapper::{MOST_FILTER_BYTES, MOST_NAME_BYTES, MOST_VERSION_BYTES};

use common::{Writer, identifier, indexed, open, said};

/// The embedded file stream every wrapper here carries as object 5.
const PAYLOAD: u32 = 5;

/// A wrapper of one page whose catalogue holds `catalogue`'s entries
/// beside `/Pages`, its payload the embedded file stream 5, and `objects`
/// besides.
fn wrapper_file(catalogue: &str, objects: &[(u32, &str)]) -> Vec<u8> {
    let mut writer = Writer::new("2.0");
    writer.object(1, &format!("<< /Type /Catalog /Pages 2 0 R {catalogue} >>"));
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>");
    writer.stream(
        PAYLOAD,
        "/Type /EmbeddedFile /Subtype /application#2Fpdf",
        b"%PDF-2.0 sealed by a filter of its own",
    );
    let mut numbers = vec![1, 2, 3, PAYLOAD];
    for (number, body) in objects {
        writer.object(*number, body);
        numbers.push(*number);
    }
    numbers.sort_unstable();
    let size = numbers.iter().max().copied().unwrap_or(0) + 1;
    indexed(&mut writer, &numbers, &format!("/Size {size} /Root 1 0 R"));
    writer.finish()
}

/// A file specification of the payload with `entries`, its `/EF` naming
/// object 5.
fn specification(entries: &str) -> String {
    format!("<< /Type /Filespec /AFRelationship /EncryptedPayload /EF << /F 5 0 R >> {entries} >>")
}

/// A literal string of `length` bytes `a`.
fn long(length: usize) -> String {
    format!("({})", "a".repeat(length))
}

/// Verifies: REQ-PDF-238. Technique: scenario (the wrapper section 7.6.7
/// describes, its file specification an object of its own). Oracle: ISO
/// 32000-2 section 7.6.7 and its encrypted payload dictionary: the
/// catalogue's `/Collection`, the associated file of relationship
/// `/EncryptedPayload`, `/EP`'s `/Subtype` and `/Version`, the `/EF`
/// stream.
#[test]
fn a_wrapper_reports_its_collection_and_its_payload() {
    let spec = specification(
        "/UF (sealed.pdf) /F (fallback.pdf) \
         /EP << /Type /EncryptedPayload /Subtype /MicrosoftIRMServices /Version (2) >>",
    );
    let data = wrapper_file(
        "/Collection << /D (sealed.pdf) /View /H >> /AF [4 0 R]",
        &[(4, &spec)],
    );
    let document = open(&data).expect("opens");
    let wrapper = document.wrapper().expect("a wrapper");
    assert!(wrapper.is_collection());
    let payload = wrapper.payload();
    assert_eq!(payload.specification(), Some(identifier(4)));
    assert_eq!(payload.name(), Some("sealed.pdf"));
    assert_eq!(payload.filter(), "MicrosoftIRMServices");
    assert_eq!(payload.version(), Some("2"));
    assert_eq!(payload.file(), identifier(PAYLOAD));
    assert_eq!(said(&document, Code::WrapperPayloadMalformed), Vec::new());
    let shown = format!("{wrapper:?}");
    assert!(shown.contains("MicrosoftIRMServices"), "{shown}");
}

/// Verifies: REQ-PDF-238. Technique: partition (the optional parts left
/// out: no `/Collection`, no `/UF`, no `/Version`, no `/Type` in `/EP`; a
/// file specification written in `/AF`; no file name at all). Oracle: ISO
/// 32000-2 section 7.6.7 (`/Type` and `/Version` optional) and 7.11.3
/// (`/UF` preferred, `/F` otherwise): the payload is reported as it is,
/// the collection's absence said by the report alone.
#[test]
fn the_optional_parts_left_out_are_reported_absent() {
    let named = wrapper_file(
        &format!(
            "/AF [{}]",
            specification("/F (old.pdf) /EP << /Subtype /AcmeSeal >>")
        ),
        &[],
    );
    let document = open(&named).expect("opens");
    let wrapper = document.wrapper().expect("a wrapper");
    assert!(!wrapper.is_collection());
    let payload = wrapper.payload();
    assert_eq!(payload.specification(), None);
    assert_eq!(payload.name(), Some("old.pdf"));
    assert_eq!(payload.filter(), "AcmeSeal");
    assert_eq!(payload.version(), None);
    let nameless = wrapper_file(
        &format!("/AF [{}]", specification("/EP << /Subtype /AcmeSeal >>")),
        &[],
    );
    let document = open(&nameless).expect("opens");
    assert_eq!(
        document.wrapper().expect("a wrapper").payload().name(),
        None
    );
}

/// Verifies: REQ-PDF-238. Technique: partition (documents that are no
/// wrapper: no `/AF`; an `/AF` of other relationships, of an entry that
/// is no dictionary and of a reference to no object). Oracle: ISO 32000-2
/// section 7.6.7: only an associated file of relationship
/// `/EncryptedPayload` makes a wrapper; nothing else is said.
#[test]
fn a_document_without_an_encrypted_payload_is_no_wrapper() {
    let plain = wrapper_file("", &[]);
    assert!(open(&plain).expect("opens").wrapper().is_none());
    let others = wrapper_file(
        "/AF [<< /AFRelationship /Source /EF << /F 5 0 R >> >> 7 9 0 R 4 0 R]",
        &[(4, "<< /Type /Filespec /EF << /F 5 0 R >> >>")],
    );
    let document = open(&others).expect("opens");
    assert!(document.wrapper().is_none());
    assert_eq!(said(&document, Code::WrapperPayloadMalformed), Vec::new());
}

/// Verifies: REQ-PDF-238. Technique: fault-injection (each part of a
/// payload's file specification broken in turn, each followed by a payload
/// that reads). Oracle: ISO 32000-2 section 7.6.7 and 7.11.4: a payload
/// needs its encrypted payload dictionary, of `/Type /EncryptedPayload`
/// where typed, a filter's name, text strings where text is asked, and an
/// embedded file stream of its own; a broken one is skipped and said of
/// its object, and the next one reported.
#[test]
fn a_broken_payload_is_said_and_the_next_reported() {
    let broken = [
        "/UF (a.pdf)",
        "/EP << /Type /Encrypt /Subtype /AcmeSeal >>",
        "/EP << /Version (1) >>",
        "/EP << /Subtype /Acme#FFSeal >>",
        "/EP << /Subtype /AcmeSeal /Version 2 >>",
        "/EP << /Subtype /AcmeSeal >> /UF 7",
        "/EP << /Subtype /AcmeSeal >> /F 7",
    ];
    for entries in broken {
        let data = wrapper_file(
            "/AF [4 0 R 6 0 R]",
            &[
                (4, &specification(entries)),
                (6, &specification("/EP << /Subtype /Next >>")),
            ],
        );
        let document = open(&data).expect("opens");
        let wrapper = document.wrapper().expect("the next payload");
        assert_eq!(wrapper.payload().filter(), "Next", "{entries}");
        assert_eq!(
            said(&document, Code::WrapperPayloadMalformed),
            vec![(Some(identifier(4)), None)],
            "{entries}"
        );
    }
    for files in ["", "/EF << /F << /Length 0 >> >>", "/EF << /F 2 0 R >>"] {
        let spec =
            format!("<< /AFRelationship /EncryptedPayload {files} /EP << /Subtype /AcmeSeal >> >>");
        let data = wrapper_file(&format!("/AF [{spec}]"), &[]);
        let document = open(&data).expect("opens");
        assert!(document.wrapper().is_none(), "{files}");
        assert_eq!(
            said(&document, Code::WrapperPayloadMalformed),
            vec![(Some(identifier(1)), None)],
            "{files}"
        );
    }
}

/// Verifies: REQ-PDF-238. Technique: boundary (the filter's name and
/// version at their bound of 127 bytes and one past, the file name at its
/// bound of 1024 bytes and one past). Oracle: ISO 32000-2 Annex C (a name
/// of at most 127 bytes) and the bounds REQ-PDF-238 sets: at a bound the
/// payload is reported whole, past it skipped and said.
#[test]
fn each_text_is_read_to_its_bound_and_refused_past_it() {
    let cases = [
        (
            format!("/EP << /Subtype /{} >>", "f".repeat(MOST_FILTER_BYTES)),
            format!("/EP << /Subtype /{} >>", "f".repeat(MOST_FILTER_BYTES + 1)),
        ),
        (
            format!(
                "/EP << /Subtype /S /Version {} >>",
                long(MOST_VERSION_BYTES)
            ),
            format!(
                "/EP << /Subtype /S /Version {} >>",
                long(MOST_VERSION_BYTES + 1)
            ),
        ),
        (
            format!("/EP << /Subtype /S >> /UF {}", long(MOST_NAME_BYTES)),
            format!("/EP << /Subtype /S >> /UF {}", long(MOST_NAME_BYTES + 1)),
        ),
    ];
    for (within, past) in cases {
        let at = wrapper_file("/AF [4 0 R]", &[(4, &specification(&within))]);
        let document = open(&at).expect("opens");
        assert!(document.wrapper().is_some(), "{within}");
        let beyond = wrapper_file("/AF [4 0 R]", &[(4, &specification(&past))]);
        let document = open(&beyond).expect("opens");
        assert!(document.wrapper().is_none(), "{past}");
        assert_eq!(
            said(&document, Code::WrapperPayloadMalformed).len(),
            1,
            "{past}"
        );
    }
}

/// Verifies: REQ-PDF-238, REQ-PDF-5. Technique: boundary (every work
/// budget from what opening spent up to what the report needs). Oracle:
/// REQ-PDF-5: each entry of `/AF` spends a work unit; a budget short of
/// the report stops it, said, and reports nothing; one that suffices
/// reports the payload.
#[test]
fn the_search_spends_the_budget_and_stops_where_it_ends() {
    let data = wrapper_file(
        "/AF [<< /AFRelationship /Data >> << /AFRelationship /Source >> 4 0 R]",
        &[(4, &specification("/EP << /Subtype /AcmeSeal >>"))],
    );
    let read = |work: u64| {
        let budget = Budget::new(BudgetLimits {
            bytes: BudgetLimits::UNLIMITED.bytes,
            work,
        });
        let document = Document::read(data.clone(), Context::new(budget.clone(), Limits::DEFAULT))
            .expect("opens");
        (budget, document)
    };
    let (budget, _) = read(BudgetLimits::UNLIMITED.work);
    let opened = budget.drawn(Resource::Work);
    let mut work = opened;
    loop {
        let (_, document) = read(work);
        if document.wrapper().is_some() {
            break;
        }
        assert!(
            !said(&document, Code::BudgetExhausted).is_empty(),
            "a budget of {work} units"
        );
        work += 1;
    }
    assert!(work >= opened + 3, "a unit for each entry of /AF");
}
