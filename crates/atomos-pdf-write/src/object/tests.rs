// SPDX-License-Identifier: Apache-2.0

//! The objects written and read back by the one reader of PDF, at their
//! edges and as a property over any value: a module of its own beside the
//! object model it tests from inside the crate.

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use proptest::prelude::{Just, Strategy, any, prop, prop_assert_eq, prop_oneof, proptest};

use super::read::read_object;
use super::{
    Dictionary, Indirect, Name, Object, Real, Reference, Stream, String, Unread, read_indirect,
    write_indirect, write_object,
};

/// `object` written as the `/Value` of a file's catalogue, then read back
/// by the one reader of PDF: a reference is read as one only inside a
/// file, which has cross-reference data.
fn read_back(object: &Object) -> Object {
    let mut value = Vec::new();
    write_object(object, &mut value);
    read_value(&value).expect("taken whole")
}

/// The catalogue's `/Value` of a file where it is written as `value`,
/// taken whole by the writer.
fn read_value(value: &[u8]) -> Result<Object, Unread> {
    let mut file = b"%PDF-1.7\n".to_vec();
    let catalogue = file.len();
    file.extend_from_slice(b"1 0 obj\n<</Type /Catalog /Pages 2 0 R /Value ");
    file.extend_from_slice(value);
    file.extend_from_slice(b">>\nendobj\n");
    let pages = file.len();
    file.extend_from_slice(b"2 0 obj\n<</Type /Pages /Kids [] /Count 0>>\nendobj\n");
    let start = file.len();
    file.extend_from_slice(
        format!(
            "xref\n0 3\n0000000000 65535 f\r\n{catalogue:010} 00000 n\r\n{pages:010} 00000 n\r\ntrailer\n<</Size 3/Root 1 0 R>>\nstartxref\n{start}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let document = Document::read(
        file,
        Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT),
    )
    .expect("a document");
    match read_indirect(document.cross_reference(), Reference::new(1))? {
        Indirect::Object(Object::Dictionary(catalogue)) => {
            Ok(catalogue.get(b"Value").cloned().unwrap_or(Object::Null))
        }
        other => panic!("a catalogue, not {other:?}"),
    }
}

/// Any direct object, nested a few levels.
fn objects() -> impl Strategy<Value = Object> {
    let leaf = prop_oneof![
        Just(Object::Boolean(true)),
        Just(Object::Boolean(false)),
        any::<i64>().prop_map(Object::Integer),
        any::<f64>()
            .prop_filter_map("finite", Real::new)
            .prop_map(Object::Real),
        prop::collection::vec(any::<u8>(), 0..24)
            .prop_map(|bytes| Object::String(String::new(&bytes))),
        prop::collection::vec(1_u8.., 0..12).prop_map(|bytes| Object::Name(Name::new(&bytes))),
        (1_u32..1000, any::<u16>()).prop_map(|(number, generation)| {
            Object::Reference(Reference { number, generation })
        }),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Object::Array),
            prop::collection::vec((prop::collection::vec(1_u8.., 0..8), inner), 0..6).prop_map(
                |entries| {
                    let mut dictionary = Dictionary::new();
                    for (key, value) in entries {
                        dictionary.set(Name::new(&key), value);
                    }
                    Object::Dictionary(dictionary)
                }
            ),
        ]
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-229. Technique: property, round trip.
    /// Oracle: the one reader of PDF reads the written bytes back as the
    /// object written.
    #[test]
    fn every_object_reads_back_as_written(object in objects()) {
        prop_assert_eq!(read_back(&object), object);
    }
}

/// Verifies: REQ-PDF-229. Technique: boundary. Oracle: ISO 32000-2 §7.3.3,
/// a real written with a period.
#[test]
fn a_real_without_a_fraction_is_written_with_a_period_and_read_as_a_real() {
    let two = Object::Real(Real::new(2.0).expect("finite"));
    let mut bytes = Vec::new();
    write_object(&two, &mut bytes);
    assert_eq!((bytes.as_slice(), read_back(&two)), (&b"2.0"[..], two));
}

/// Verifies: REQ-PDF-229. Technique: boundary. Oracle: ISO 32000-2 §7.3.3,
/// which has no infinity and no NaN.
#[test]
fn no_real_is_infinite_or_not_a_number_and_minus_zero_is_zero() {
    assert_eq!(
        (
            Real::new(f64::INFINITY),
            Real::new(f64::NAN),
            Real::new(-0.0).map(Real::get)
        ),
        (None, None, Some(0.0))
    );
}

/// Verifies: REQ-PDF-229. Technique: partition. Oracle: ISO 32000-2 §7.3.5's
/// `#` escapes of the delimiters and of `#`.
#[test]
fn a_name_s_delimiters_and_its_number_sign_are_escaped() {
    let mut bytes = Vec::new();
    write_object(&Object::Name(Name::new(b"A B#(/)")), &mut bytes);
    assert_eq!(bytes, b"/A#20B#23#28#2F#29");
}

/// Verifies: REQ-PDF-229. Technique: partition. Oracle: ISO 32000-2
/// §7.3.4.2 and §7.3.4.3, the escapes of a literal string.
#[test]
fn a_string_of_printable_bytes_is_literal_and_any_other_hexadecimal() {
    let written = |bytes: &[u8]| {
        let mut out = Vec::new();
        write_object(&Object::String(String::new(bytes)), &mut out);
        out
    };
    assert_eq!(
        (written(b"a(b)\\"), written(&[0, 0xff])),
        (b"(a\\(b\\)\\\\)".to_vec(), b"<00FF>".to_vec())
    );
}

/// Verifies: REQ-PDF-229. Technique: partition. Oracle: ISO 32000-2
/// §7.9.2.2, UTF-16BE after its byte order mark.
#[test]
fn a_text_string_beyond_ascii_is_utf_16_with_its_mark() {
    assert_eq!(
        (
            String::text("Page").as_bytes(),
            String::text("\u{e9}").as_bytes()
        ),
        (&b"Page"[..], &[0xfe, 0xff, 0x00, 0xe9][..])
    );
}

/// Verifies: REQ-PDF-229. Technique: example. Oracle: ISO 32000-2 §7.3.7
/// (a null value is no entry) and §7.3.8 (`/Length` the data's).
#[test]
fn a_null_value_is_no_entry_and_a_stream_holds_no_length() {
    let dictionary = Dictionary::new()
        .with("Type", "Page")
        .with("Gone", Object::Null)
        .with("Length", 99_i64);
    let stream = Stream::new(dictionary.clone(), b"abc".to_vec());
    assert_eq!(
        (
            dictionary.len(),
            stream.dictionary().get(b"Length"),
            stream.data()
        ),
        (2, None, &b"abc"[..])
    );
    let mut out = Vec::new();
    write_indirect(Reference::new(4), &Indirect::Stream(stream), &mut out);
    assert_eq!(
        out,
        b"4 0 obj\n<</Length 3/Type /Page>>\nstream\nabc\nendstream\nendobj\n"
    );
}

/// Verifies: REQ-PDF-229. Technique: example. Oracle: the references the
/// test wrote, in their order.
#[test]
fn references_are_listed_and_renumbered_at_any_depth() {
    let mut object = Object::Array(vec![
        Object::Reference(Reference::new(3)),
        Object::Dictionary(Dictionary::new().with("Kid", Reference::new(5))),
    ]);
    let mut listed = Vec::new();
    object.references(&mut listed);
    object.map_references(&mut |reference| {
        if reference.number == 3 {
            Object::Reference(Reference::new(30))
        } else {
            Object::Null
        }
    });
    assert_eq!(
        (listed, object),
        (
            vec![Reference::new(3), Reference::new(5)],
            Object::Array(vec![
                Object::Reference(Reference::new(30)),
                Object::Dictionary(Dictionary::new()),
            ])
        )
    );
}

/// Verifies: REQ-PDF-229. Technique: boundary. Oracle: IEEE 754's largest
/// double, below 1e309.
#[test]
fn a_real_past_the_largest_double_is_taken_as_no_value() {
    let digits = format!("1{}.0", "0".repeat(400));
    assert_eq!(read_value(digits.as_bytes()), Ok(Object::Null));
}

/// Verifies: REQ-PDF-229. Technique: boundary. Oracle: ISO 32000-2
/// §7.5.4, generations of five digits up to 65535.
#[test]
fn a_reference_of_a_generation_past_65535_is_not_taken() {
    assert_eq!(
        read_value(b"[2 65536 R]"),
        Err(Unread::Generation(Reference::new(1)))
    );
}

/// Verifies: REQ-PDF-229. Technique: partition. Oracle: ISO 32000-2 §7.3.8,
/// a stream only as an indirect object: the one reader reads a dictionary
/// followed by `stream` inside an object as the dictionary alone, and a
/// stream handed where a direct object stands is refused.
#[test]
fn a_stream_inside_an_object_is_not_taken() {
    assert_eq!(
        read_value(b"<</Length 1>>stream\nx\nendstream"),
        Ok(Object::Dictionary(
            Dictionary::new().with("Length", Object::Integer(1))
        ))
    );
    let stream = atomos_pdf_syntax::object::read(b"<</Length 1>>stream\nx\nendstream")
        .expect("a stream on its own");
    assert_eq!(
        read_object(stream, Reference::new(1)),
        Err(Unread::NestedStream(Reference::new(1)))
    );
}

/// Verifies: REQ-PDF-229. Technique: example. Oracle: ISO 32000-2 §7.3.7,
/// a dictionary entry whose value is null is no entry; §7.3.10, a
/// reference written as its number, generation and `R`.
#[test]
fn references_renumbered_in_a_stream_drop_an_entry_that_became_null() {
    let mut stream = Indirect::Stream(Stream::new(
        Dictionary::new()
            .with("Kept", Reference::new(2))
            .with("Gone", Reference::new(3))
            .with("Count", 0_i64),
        b"".to_vec(),
    ));
    stream.map_references(&mut |reference| {
        if reference.number == 2 {
            Object::Reference(Reference::new(7))
        } else {
            Object::Null
        }
    });
    let Indirect::Stream(stream) = stream else {
        panic!("a stream");
    };
    let dictionary = stream.dictionary();
    assert_eq!(
        (
            dictionary.reference(b"Kept"),
            dictionary.get(b"Gone"),
            dictionary.len(),
            dictionary.is_empty(),
            Dictionary::new().is_empty(),
            dictionary.reference(b"Count"),
            dictionary.name(b"Kept"),
            Object::Null.as_integer(),
            Unread::Missing(Reference::new(7)).to_string(),
        ),
        (
            Some(Reference::new(7)),
            None,
            2,
            false,
            true,
            None,
            None,
            None,
            "object 7 0 R could not be read".to_owned(),
        )
    );
}
