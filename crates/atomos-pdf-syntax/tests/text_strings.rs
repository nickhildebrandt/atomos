// SPDX-License-Identifier: Apache-2.0

//! Text strings (ISO 32000-2 section 7.9.2.2) read through the public API:
//! a document's strings read as text, each departure said with the object
//! the string is in; any text written in either Unicode encoding after its
//! mark, with or without a language escape, read back as itself; and any
//! bytes read as a text without a panic, in at most three bytes of text a
//! byte. The writer half does not exist yet, so the tests write the
//! encodings themselves, by the standard library's `encode_utf16` and
//! `as_bytes`.

mod common;

use atomos_pdf_syntax::diagnostic::{Code, Diagnostic};
use atomos_pdf_syntax::object::{self, Dictionary};
use proptest::prelude::{Strategy, any, prop, proptest};

use common::{Place, Writer, identifier, one_page, open};

/// The text of the hexadecimal string of `bytes`, read on its own, and
/// whether its decode repaired it.
fn text_of(bytes: &[u8]) -> (String, bool) {
    let written = format!("<{}>", atomos_hexadecimal::encode_upper(bytes));
    let string = object::read(written.as_bytes())
        .expect("an object")
        .cast::<object::String>()
        .expect("a string");
    let text = string
        .text()
        .expect("bytes on their own are held of no budget");
    (text.as_str().to_owned(), text.is_repaired())
}

/// Any text without U+001B, which would open a language escape.
fn text() -> impl Strategy<Value = String> {
    any::<String>().prop_map(|text| text.replace('\u{1B}', ""))
}

/// `text` as UTF-16BE, the high-order byte of each code unit first.
fn utf_16be(text: &str) -> impl Iterator<Item = u8> + '_ {
    text.encode_utf16().flat_map(u16::to_be_bytes)
}

/// Verifies: REQ-PDF-208. Technique: decision table (a clean text string,
/// one with an unpaired surrogate, one opening with `FF FE`, in one
/// object of a document). Oracle: specification (CONTRIBUTING section 6a:
/// each departure said once, of the object the string is in, at no
/// offset; the clean one says nothing).
#[test]
fn a_document_says_each_departure_of_a_text_string_of_the_object_it_is_in() {
    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    writer.object(
        4,
        "<< /Title (Annual report) /Author <FEFFD800> /Subject <FFFE41004200> >>",
    );
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    let document = open(&writer.finish()).expect("a file");
    let information = document
        .cross_reference()
        .get::<Dictionary<'_>>(identifier(4))
        .expect("object 4");
    let text = |key: &str| {
        let text = information
            .get::<object::String<'_>>(key)
            .expect("a string")
            .text()
            .expect("room for the text");
        (text.as_str().to_owned(), text.is_repaired())
    };
    assert_eq!(text("Title"), ("Annual report".to_owned(), false));
    assert_eq!(text("Author"), ("\u{FFFD}".to_owned(), true));
    assert_eq!(text("Subject"), ("AB".to_owned(), true));
    let said: Vec<Diagnostic> = document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| {
            matches!(
                diagnostic.code,
                Code::TextStringUndecodable | Code::TextStringLittleEndian
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            Diagnostic::new(Code::TextStringUndecodable).of(identifier(4)),
            Diagnostic::new(Code::TextStringLittleEndian).of(identifier(4)),
        ]
    );
}

/// Verifies: REQ-PDF-208. Technique: equivalence partitioning (a literal
/// string, whose escapes write the bytes, in each encoding). Oracle:
/// specification (section 7.9.2.2: the encoding is the decoded bytes',
/// whichever form of string writes them).
#[test]
fn a_literal_string_reads_as_text_by_its_decoded_bytes() {
    let text = |written: &[u8]| {
        object::read(written)
            .expect("an object")
            .cast::<object::String>()
            .expect("a string")
            .text()
            .expect("held of no budget")
            .as_str()
            .to_owned()
    };
    assert_eq!(text(b"(Caf\\351 \\223)"), "Caf\u{E9} \u{FB01}");
    assert_eq!(text(b"(\\376\\377\\000A\\000\\351)"), "A\u{E9}");
    assert_eq!(text(b"(\\357\\273\\277A\\303\\251)"), "A\u{E9}");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-208. Technique: property-based (round trip).
    /// Oracle: invariant (any text with no U+001B, written as UTF-16BE
    /// after `FE FF`, reads back as itself, nothing repaired).
    #[test]
    fn any_text_written_as_utf_16be_after_its_mark_reads_back_as_itself(text in text()) {
        let mut bytes = vec![0xFE, 0xFF];
        bytes.extend(utf_16be(&text));
        assert_eq!(text_of(&bytes), (text, false));
    }

    /// Verifies: REQ-PDF-208. Technique: property-based (round trip).
    /// Oracle: invariant (any text with no U+001B, written as UTF-8 after
    /// `EF BB BF`, reads back as itself, nothing repaired).
    #[test]
    fn any_text_written_as_utf_8_after_its_mark_reads_back_as_itself(text in text()) {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(text.as_bytes());
        assert_eq!(text_of(&bytes), (text, false));
    }

    /// Verifies: REQ-PDF-208. Technique: property-based (round trip).
    /// Oracle: specification (section 7.9.2.2.1: a language escape -- a
    /// language code of two bytes, a country code of two more or none,
    /// between two U+001B -- is no part of the text, in either Unicode
    /// encoding).
    #[test]
    fn a_language_escape_between_any_two_texts_is_left_out_of_either_unicode_encoding(
        before in text(),
        after in text(),
        language in prop::collection::vec(b'a'..=b'z', 2),
        country in prop::option::of(prop::collection::vec(b'A'..=b'Z', 2)),
    ) {
        let mut codes = language;
        codes.extend(country.unwrap_or_default());
        let mut utf_16 = vec![0xFE, 0xFF];
        utf_16.extend(utf_16be(&before));
        utf_16.extend([0x00, 0x1B]);
        utf_16.extend(&codes);
        utf_16.extend([0x00, 0x1B]);
        utf_16.extend(utf_16be(&after));
        let mut utf_8 = vec![0xEF, 0xBB, 0xBF];
        utf_8.extend_from_slice(before.as_bytes());
        utf_8.push(0x1B);
        utf_8.extend(&codes);
        utf_8.push(0x1B);
        utf_8.extend_from_slice(after.as_bytes());
        let joined = format!("{before}{after}");
        assert_eq!(text_of(&utf_16), (joined.clone(), false));
        assert_eq!(text_of(&utf_8), (joined, false));
    }

    /// Verifies: REQ-PDF-9, REQ-PDF-208. Technique: property-based
    /// (invariant), the bytes after each mark and after none. Oracle:
    /// invariant (any bytes read as a text without a panic, in at most
    /// three bytes of text a byte; without a mark and without a repair,
    /// one character a byte).
    #[test]
    fn any_bytes_read_as_a_text_in_at_most_three_bytes_a_byte(
        mark in prop::sample::select(vec![
            Vec::new(),
            vec![0xFE, 0xFF],
            vec![0xFF, 0xFE],
            vec![0xEF, 0xBB, 0xBF],
        ]),
        rest in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut bytes = mark.clone();
        bytes.extend(rest);
        let (text, repaired) = text_of(&bytes);
        assert!(text.len() <= 3 * bytes.len(), "{bytes:02X?}");
        let marked = [&[0xFE, 0xFF][..], &[0xFF, 0xFE], &[0xEF, 0xBB, 0xBF]]
            .iter()
            .any(|mark| bytes.starts_with(mark));
        if !marked && !repaired {
            assert_eq!(text.chars().count(), bytes.len(), "{bytes:02X?}");
        }
    }
}
