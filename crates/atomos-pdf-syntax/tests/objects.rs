// SPDX-License-Identifier: Apache-2.0

//! The lexer and the objects of ISO 32000-2 sections 7.2 and 7.3, read
//! through the public API: every object form at its boundaries, the white
//! space and comments between tokens, the leniencies the reading names,
//! the nesting bound with its diagnostic, the dates of section 7.9.4; any
//! bytes read without a panic, and any object written as PDF text read
//! back as itself.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_lookup::Members;
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::{Code, Diagnostic};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::filter::Filter;
use atomos_pdf_syntax::object::keys::{FILTER, LENGTH, TYPE};
use atomos_pdf_syntax::object::{
    self, Array, DateTime, Dictionary, FromObject, MaybeReference, Name, Null, Number, Object,
    ObjectIdentifier, Rectangle, Stream, dictionary_or_stream,
};
use proptest::prelude::{Just, Strategy, any, prop, prop_oneof, proptest};

use common::{Place, Writer, codes, identifier};

/// The object `bytes` hold; the test fails where they hold none.
fn read(bytes: &[u8]) -> Object<'_> {
    object::read(bytes).expect("an object")
}

/// The object `bytes` hold as a `T`, read as bytes on their own are, by
/// [`object::read`], and converted by [`Object::cast`]; none where they
/// hold no object or one of another kind.
fn detached<'a, T: FromObject<'a>>(bytes: &'a [u8]) -> Option<T> {
    object::read(bytes).ok()?.cast()
}

/// The items of the array `bytes` hold, references unresolved.
fn items(bytes: &[u8]) -> Vec<MaybeReference<'_>> {
    detached::<Array>(bytes)
        .expect("an array")
        .items()
        .collect()
}

/// The number `bytes` hold.
fn number(bytes: &[u8]) -> Number {
    detached::<Number>(bytes).expect("a number")
}

/// The bytes of the string `bytes` hold.
fn string_value(bytes: &[u8]) -> Vec<u8> {
    detached::<object::String>(bytes)
        .expect("a string")
        .as_bytes()
        .to_vec()
}

/// The value of the name `bytes` hold.
fn name(bytes: &[u8]) -> Vec<u8> {
    detached::<Name>(bytes).expect("a name").to_vec()
}

/// A context with no budget of its own and `limits`.
fn context(limits: Limits) -> Context {
    Context::new(Budget::new(BudgetLimits::UNLIMITED), limits)
}

/// A one-page document with `objects` beside its own, each numbered and
/// written as given, read with `limits`.
fn document(objects: &[(u32, &[u8])], limits: Limits) -> Document {
    let mut writer = Writer::new("1.7");
    common::one_page(&mut writer);
    let mut entries = vec![
        (0, Place::Free),
        (1, Place::Written),
        (2, Place::Written),
        (3, Place::Written),
    ];
    for (number, body) in objects {
        writer.offsets.insert(*number, writer.bytes.len());
        writer.raw(format!("{number} 0 obj\n").as_bytes());
        writer.raw(body);
        writer.raw(b"\nendobj\n");
        entries.push((*number, Place::Written));
    }
    let size = entries
        .iter()
        .map(|(number, _)| number + 1)
        .max()
        .unwrap_or(1);
    writer.table(&entries, &format!("/Size {size} /Root 1 0 R"), 20);
    Document::read(writer.finish(), context(limits)).expect("a document")
}

/// The offset of `needle`'s `occurrence`th occurrence (from 0) in
/// `document`'s bytes.
fn offset_in(document: &Document, needle: &[u8], occurrence: usize) -> u64 {
    let data = document.cross_reference().data();
    let found = (0..data.len())
        .filter(|at| data[*at..].starts_with(needle))
        .nth(occurrence)
        .expect("the needle");
    u64::try_from(found).expect("an offset")
}

/// `count` arrays nested in each other around `0`.
fn nested_arrays(count: usize) -> Vec<u8> {
    format!("{}0{}", "[".repeat(count), "]".repeat(count)).into_bytes()
}

/// `count` dictionaries nested in each other, each the value of `/K`.
fn nested_dicts(count: usize) -> Vec<u8> {
    format!("{}0{}", "<</K ".repeat(count), ">>".repeat(count)).into_bytes()
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.2.3, Table 1).
#[test]
fn the_six_white_space_characters_separate_tokens() {
    for white_space in [0x00_u8, 0x09, 0x0a, 0x0c, 0x0d, 0x20] {
        let bytes = [b'[', b'1', white_space, b'2', b']'];
        let array = detached::<Array>(&bytes).expect("an array");
        assert_eq!(
            array.iter::<i32>().collect::<Vec<_>>(),
            [1, 2],
            "{white_space:#04x}"
        );
    }
    // A vertical tab is no white space: `1<VT>2` is one regular token,
    // which is no object and reads as null.
    assert_eq!(
        items(b"[1\x0b2]"),
        [MaybeReference::Direct(Object::Null(Null))]
    );
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 sections 7.2.3 and 7.2.4).
#[test]
fn every_end_of_line_form_ends_a_comment() {
    for comment in [&b"[1 %c\r2]"[..], b"[1 %c\n2]", b"[1 %c\r\n2]", b"[1%c\n2]"] {
        let array = detached::<Array>(comment).expect("an array");
        assert_eq!(array.iter::<i32>().collect::<Vec<_>>(), [1, 2]);
    }
    // A comment that runs to the end of the data hides the bracket.
    assert_eq!(detached::<Array>(b"[1 %c]"), None);
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.2.4: a comment is white space, except inside a
/// string).
#[test]
fn a_comment_counts_as_white_space_between_tokens() {
    let array = detached::<Array>(b"[/A%comment\n/B (a%b)]").expect("an array");
    let read: Vec<Object<'_>> = array.iter().collect();
    assert_eq!(read.len(), 3);
    assert_eq!(
        read[0].clone().cast::<Name<'_>>().as_deref(),
        Some(&b"A"[..])
    );
    assert_eq!(
        read[1].clone().cast::<Name<'_>>().as_deref(),
        Some(&b"B"[..])
    );
    assert_eq!(string_value(b"(a%b)"), b"a%b");
    assert_eq!(
        detached::<i32>(b" \t%leading comment\r\n 17"),
        Some(17),
        "the reading skips white space and comments before the object"
    );
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.2.3, Table 2: a delimiter ends a regular token).
#[test]
fn delimiters_end_a_regular_token_without_white_space() {
    let read = items(b"[/A/B(c)<64>[1]<</K 1>>12/C]");
    let kinds: Vec<&str> = read
        .iter()
        .map(|item| match item {
            MaybeReference::Direct(Object::Name(_)) => "name",
            MaybeReference::Direct(Object::String(_)) => "string",
            MaybeReference::Direct(Object::Array(_)) => "array",
            MaybeReference::Direct(Object::Dictionary(_)) => "dict",
            MaybeReference::Direct(Object::Number(_)) => "number",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "name", "name", "string", "string", "array", "dict", "number", "name"
        ]
    );
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 sections 7.3.2 and 7.3.9).
#[test]
fn the_keywords_null_true_and_false_read_as_their_objects() {
    assert_eq!(read(b"null"), Object::Null(Null));
    assert_eq!(read(b"true"), Object::Boolean(true));
    assert_eq!(read(b"false"), Object::Boolean(false));
    assert_eq!(detached::<bool>(b"true]"), Some(true));
    assert_eq!(detached::<Null>(b"null/"), Some(Null));
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.2.3: a keyword is a whole token).
#[test]
fn a_keyword_followed_by_a_regular_character_is_no_keyword() {
    assert_eq!(detached::<bool>(b"trueabc"), None);
    assert_eq!(detached::<bool>(b"falsetto"), None);
    assert_eq!(read(b"trueabc"), Object::Null(Null), "a stray token");
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: equivalence partitioning.
/// Oracle: specification (the stray-token leniency of `object`'s
/// documentation; ISO 32000-2 section 7.3.1 names no other object).
#[test]
fn a_token_that_is_no_object_reads_as_null() {
    for stray in [
        &b"foo"[..],
        b")",
        b"]",
        b"}",
        b"{",
        b">",
        b"1.2.3",
        b"12abc",
        b"--5",
        b"+abc",
    ] {
        assert_eq!(object::read(stray), Ok(Object::Null(Null)), "{stray:?}");
    }
    assert_eq!(
        object::read(b">>"),
        Err(object::Error::NoObject { offset: 0 }),
        "`>>` closes a dictionary"
    );
    assert_eq!(
        object::read(b""),
        Err(object::Error::NoObject { offset: 0 })
    );
    assert_eq!(
        object::read(b" % only a comment"),
        Err(object::Error::NoObject { offset: 17 })
    );
    let read: Vec<i32> = detached::<Array>(b"[1 ) 2 } { > 3 foo 4]")
        .expect("an array")
        .filter_iter()
        .collect();
    assert_eq!(read, [1, 2, 3, 4]);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.3, its examples of integers).
#[test]
fn the_integers_of_the_clause_read_as_integers() {
    for (text, value) in [
        (&b"123"[..], 123),
        (b"43445", 43445),
        (b"+17", 17),
        (b"-98", -98),
        (b"0", 0),
        (b"003245", 3245),
    ] {
        let read = number(text);
        assert!(read.is_integer(), "{text:?}");
        assert_eq!(read.as_i64(), value);
        assert_eq!(read.to_string(), value.to_string());
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.3, its examples of reals).
#[test]
fn the_reals_of_the_clause_read_as_reals() {
    for (text, value) in [
        (&b"34.5"[..], 34.5),
        (b"-3.62", -3.62),
        (b"+123.6", 123.6),
        (b"4.", 4.0),
        (b"-.002", -0.002),
        (b"0.0", 0.0),
        (b".5", 0.5),
    ] {
        let read = number(text);
        assert!(!read.is_integer(), "{text:?}");
        assert_eq!(read.as_f64(), value);
    }
    assert_eq!(number(b"34.5").to_string(), "34.5");
    assert_eq!(number(b"4.").to_string(), "4.0");
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.3 and Annex C: an integer past
/// a reader's range is read as the nearest real).
#[test]
fn integers_beyond_i64_read_as_the_nearest_real() {
    let most = number(b"9223372036854775807");
    assert!(most.is_integer());
    assert_eq!(most.as_i64(), i64::MAX);
    let least = number(b"-9223372036854775808");
    assert!(least.is_integer());
    assert_eq!(least.as_i64(), i64::MIN);
    let past = number(b"9223372036854775808");
    assert!(!past.is_integer());
    assert_eq!(past.as_f64(), 9_223_372_036_854_775_808.0);
    assert_eq!(past.as_i64(), i64::MAX, "saturated");
    let below = number(b"-9223372036854775809");
    assert!(!below.is_integer());
    assert_eq!(below.as_i64(), i64::MIN);
    let huge = number(format!("1{}", "0".repeat(400)).as_bytes());
    assert!(huge.as_f64().is_infinite());
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// reference implementation (the standard library's correctly rounded
/// `str::parse::<f64>` of the same text).
#[test]
fn a_long_real_is_rounded_correctly() {
    let tiny = format!("0.{}1", "0".repeat(309));
    for text in [
        "0.1000000000000000055511151231257827",
        "190.50000762939453225",
        "519188.22107137204",
        "12345678901234567890123.456",
        tiny.as_str(),
    ] {
        assert_eq!(
            number(text.as_bytes()).as_f64(),
            text.parse::<f64>().expect("a real"),
            "{text}"
        );
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (the number leniencies of `Number`'s documentation,
/// after pdf.js issue 9252
/// (<https://github.com/mozilla/pdf.js/issues/9252>), Mozilla bug 1753983
/// (<https://bugzilla.mozilla.org/show_bug.cgi?id=1753983>) and
/// Mozilla bug 1953099
/// (<https://bugzilla.mozilla.org/show_bug.cgi?id=1953099>)).
#[test]
fn a_lone_sign_or_period_reads_as_zero() {
    for text in [
        &b"+"[..],
        b"-",
        b".",
        b"-.",
        b"+.",
        b"- ",
        b"+(",
        b"-/",
        b".]",
    ] {
        let read = number(text);
        assert_eq!(read, Number::ZERO, "{text:?}");
        assert!(read.is_integer());
    }
    assert_eq!(detached::<Number>(b"+abc"), None);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (the trailing-minus leniency of `Number`'s
/// documentation).
#[test]
fn a_minus_after_the_digits_ends_the_number() {
    let zero = number(b"0.00-50");
    assert_eq!(zero.as_f64(), 0.0);
    assert!(!zero.is_integer());
    assert_eq!(number(b"12-34").as_i64(), 12);
    assert_eq!(number(b"5-").as_i64(), 5);
    assert_eq!(
        number(b"1234567890123456789012345-1-2").as_f64(),
        1.234_567_890_123_456_8e24
    );
    let array = detached::<Array>(b"[1-2 3]").expect("an array");
    assert_eq!(array.iter::<i32>().collect::<Vec<_>>(), [1, 3]);
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (Rust's integer ranges; a real converts by truncation).
#[test]
fn numbers_convert_to_each_type_within_its_range() {
    assert_eq!(detached::<u8>(b"255"), Some(255));
    assert_eq!(detached::<u8>(b"256"), None);
    assert_eq!(detached::<u16>(b"65535"), Some(65535));
    assert_eq!(detached::<u16>(b"65536"), None);
    assert_eq!(detached::<u32>(b"4294967295"), Some(u32::MAX));
    assert_eq!(detached::<u32>(b"-1"), None);
    assert_eq!(detached::<usize>(b"7"), Some(7));
    assert_eq!(detached::<usize>(b"-7"), None);
    assert_eq!(detached::<i32>(b"-2147483648"), Some(i32::MIN));
    assert_eq!(detached::<i32>(b"2147483648"), None);
    assert_eq!(detached::<i32>(b"3.7"), Some(3));
    assert_eq!(detached::<i64>(b"-3.7"), Some(-3));
    assert_eq!(detached::<f32>(b"0.5"), Some(0.5));
    assert_eq!(detached::<f32>(b"3"), Some(3.0));
    assert_eq!(detached::<f64>(b"3"), Some(3.0));
    assert_eq!(number(b"-4").as_i64(), -4);
    assert_eq!(number(b"0.25").as_f64(), 0.25);
    assert_eq!(number(b"1").as_f32(), 1.0);
    assert_eq!(Number::ZERO.to_string(), "0");
    assert_eq!(number(b"10.0").to_string(), "10.0");
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.4.2, its examples).
#[test]
fn a_literal_string_without_escapes_reads_as_its_bytes() {
    assert_eq!(string_value(b"(This is a string)"), b"This is a string");
    assert_eq!(string_value(b"()"), b"");
    assert_eq!(
        string_value(b"(Strings may contain balanced parentheses ( ) and special characters (*!&}^% and so on).)"),
        b"Strings may contain balanced parentheses ( ) and special characters (*!&}^% and so on)."
    );
    assert_eq!(string_value(b"(Hi) there."), b"Hi");
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.3.4.2, Table 3).
#[test]
fn every_escape_of_table_3_reads_as_its_byte() {
    assert_eq!(string_value(br"(\n\r\t\b\f\(\)\\)"), b"\n\r\t\x08\x0c()\\");
    assert_eq!(
        string_value(br"(\q\ \!)"),
        b"q !",
        "the reverse solidus is ignored"
    );
    assert_eq!(string_value(br"(a \) b)"), b"a ) b");
    assert_eq!(string_value(br"(a \( b)"), b"a ( b");
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.4.2: one to three octal digits,
/// high-order overflow ignored).
#[test]
fn octal_escapes_read_one_to_three_digits() {
    assert_eq!(string_value(br"(\0)"), b"\x00");
    assert_eq!(string_value(br"(\53)"), b"+");
    assert_eq!(string_value(br"(\053)"), b"+");
    assert_eq!(
        string_value(br"(\0533)"),
        b"+3",
        "a fourth digit is a byte of its own"
    );
    assert_eq!(string_value(br"(\3ab)"), b"\x03ab");
    assert_eq!(string_value(br"(\777)"), b"\xff", "overflow ignored");
    assert_eq!(string_value(br"(\400)"), b"\x00");
    assert_eq!(string_value(br"(\8)"), b"8", "eight is no octal digit");
    assert_eq!(string_value(br"(\778)"), b"\x3f8");
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.4.2: line continuation and the
/// end-of-line marker read as LF).
#[test]
fn end_of_line_markers_in_a_literal_string() {
    assert_eq!(
        string_value(b"(These \\\ntwo strings \\\r\nare the same\\\r.)"),
        b"These two strings are the same."
    );
    assert_eq!(string_value(b"(a\r\nb\rc\nd)"), b"a\nb\nc\nd");
    assert_eq!(string_value(b"(a\r\r\nb)"), b"a\n\nb");
    assert_eq!(string_value(b"(a\\\n\nb)"), b"a\nb");
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.4.2: parentheses balance or are
/// escaped).
#[test]
fn a_literal_string_without_its_closing_parenthesis_is_no_string() {
    assert_eq!(detached::<object::String>(b"(abc"), None);
    assert_eq!(detached::<object::String>(b"(a (b)"), None);
    assert_eq!(detached::<object::String>(br"(abc\)"), None);
    assert_eq!(string_value(b"(a (b) c)"), b"a (b) c");
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.4.3, its example).
#[test]
fn a_hexadecimal_string_ignores_white_space_and_case() {
    assert_eq!(
        string_value(b"<4E6F762073686D6F7A206B6120706F702E>"),
        b"Nov shmoz ka pop."
    );
    assert_eq!(string_value(b"<4e 6F\n\t7 0>"), b"Nop");
    assert_eq!(string_value(b"<>"), b"");
    assert_eq!(string_value(b"< >"), b"");
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.4.3: an odd final digit is
/// followed by 0).
#[test]
fn an_odd_final_hex_digit_reads_as_followed_by_zero() {
    assert_eq!(string_value(b"<901FA3>"), [0x90, 0x1f, 0xa3]);
    assert_eq!(string_value(b"<901FA>"), [0x90, 0x1f, 0xa0]);
    assert_eq!(string_value(b"<1>"), [0x10]);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.4.3: only digits and white
/// space).
#[test]
fn a_hex_string_with_another_byte_is_no_string() {
    assert_eq!(detached::<object::String>(b"<12x4>"), None);
    assert_eq!(detached::<object::String>(b"<12"), None);
    assert_eq!(detached::<object::String>(b"<"), None);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// invariant (strings compare, hash and show by their decoded bytes,
/// whatever their form).
#[test]
fn strings_compare_and_show_by_their_bytes() {
    let literal = detached::<object::String>(b"(AB)").expect("a string");
    let hex = detached::<object::String>(b"<4142>").expect("a string");
    assert_eq!(literal, hex);
    let set: Members<object::String<'_>> = [literal.clone(), hex].into_iter().collect();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&b"AB"[..]));
    assert_eq!(literal.to_string(), "\"AB\"");
    assert_eq!(format!("{literal:?}"), "[65, 66]");
    let binary = detached::<object::String>(b"<00FF>").expect("a string");
    assert_eq!(binary.to_string(), "[0, 255]");
    assert_eq!(&*binary, &[0x00, 0xff]);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.5, Table 4).
#[test]
fn the_names_of_table_4_read_as_their_values() {
    for (text, value) in [
        (&b"/Name1"[..], &b"Name1"[..]),
        (b"/ASomewhatLongerName", b"ASomewhatLongerName"),
        (
            b"/A;Name_With-Various***Characters?",
            b"A;Name_With-Various***Characters?",
        ),
        (b"/1.2", b"1.2"),
        (b"/$$", b"$$"),
        (b"/@pattern", b"@pattern"),
        (b"/.notdef", b".notdef"),
        (b"/Lime#20Green", b"Lime Green"),
        (b"/paired#28#29parentheses", b"paired()parentheses"),
        (b"/The_Key_of_F#23_Minor", b"The_Key_of_F#_Minor"),
        (b"/A#42", b"AB"),
    ] {
        assert_eq!(name(text), value, "{text:?}");
    }
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (the `#` leniency of `Name`'s documentation: before PDF
/// 1.2 a `#` was a regular character).
#[test]
fn a_hash_without_two_hex_digits_stays_itself() {
    assert_eq!(name(b"/A#4"), b"A#4");
    assert_eq!(name(b"/#"), b"#");
    assert_eq!(name(b"/#2#23"), b"#2#");
    assert_eq!(name(b"/A#4g"), b"A#4g");
    assert_eq!(name(b"/A#3b"), b"A;");
    assert_eq!(name(b"/#00"), b"\x00");
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.5: the solidus is no part of
/// the value; a name ends at a byte that is not regular).
#[test]
fn a_name_ends_at_the_first_byte_that_is_not_regular() {
    assert_eq!(name(b"/"), b"");
    assert_eq!(name(b"/k1  "), b"k1");
    assert_eq!(name(b"/A(b)"), b"A");
    assert_eq!(name(b"/A/B"), b"A");
    assert_eq!(detached::<Name>(b"Name"), None, "no solidus, no name");
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.5: names compare by their
/// values, escapes decoded).
#[test]
fn names_compare_by_value_whatever_their_escapes() {
    let escaped = detached::<Name>(b"/A#42").expect("a name");
    let plain = detached::<Name>(b"/AB").expect("a name");
    assert_eq!(escaped, plain);
    assert_eq!(escaped, Name::new(b"AB"));
    assert!(Name::new(b"A") < plain);
    assert_eq!(
        plain.partial_cmp(&escaped),
        Some(core::cmp::Ordering::Equal)
    );
    let set: Members<Name<'_>> = [escaped.clone(), plain].into_iter().collect();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&b"AB"[..]));
    assert_eq!(escaped.to_string(), "/AB");
    assert_eq!(format!("{escaped:?}"), "\"AB\"");
    let binary = detached::<Name>(b"/#FF").expect("a name");
    assert_eq!(binary.as_str(), "{non-utf-8 name}");
    assert_eq!(format!("{binary:?}"), "[255]");
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.3.6, its example).
#[test]
fn an_array_holds_objects_of_every_kind() {
    let array = detached::<Array>(b"[549 3.25 false (Ralph) /SomeName [1] <</K 2>> null <41>]")
        .expect("an array");
    let read: Vec<Object<'_>> = array.iter().collect();
    assert_eq!(read.len(), 9);
    assert_eq!(read[0].clone().cast::<i32>(), Some(549));
    assert_eq!(read[1].clone().cast::<f64>(), Some(3.25));
    assert_eq!(read[2], Object::Boolean(false));
    assert_eq!(
        read[3].clone().cast::<object::String<'_>>().as_deref(),
        Some(&b"Ralph"[..])
    );
    assert_eq!(
        read[4].clone().cast::<Name<'_>>().as_deref(),
        Some(&b"SomeName"[..])
    );
    assert_eq!(read[5].clone().cast::<Vec<i32>>(), Some(vec![1]));
    assert_eq!(
        read[6]
            .clone()
            .cast::<Dictionary<'_>>()
            .and_then(|dictionary| dictionary.get::<i32>("K")),
        Some(2)
    );
    assert_eq!(read[7], Object::Null(Null));
    assert_eq!(
        read[8].clone().cast::<object::String<'_>>().as_deref(),
        Some(&b"A"[..])
    );
    assert_eq!(
        array.data(),
        &b"549 3.25 false (Ralph) /SomeName [1] <</K 2>> null <41>"[..]
    );
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.6: an array of no items, and
/// one whose `]` is missing).
#[test]
fn an_array_is_closed_by_its_bracket_alone() {
    assert_eq!(items(b"[]"), []);
    assert_eq!(items(b"[ \n %c\n ]"), []);
    assert_eq!(detached::<Array>(b"[1 2"), None);
    assert_eq!(
        detached::<Array>(b"[1 2 >> 3]"),
        None,
        "`>>` closes no array"
    );
    assert_eq!(detached::<Array>(b"[(open]"), None);
    assert_eq!(Array::default().items().count(), 0);
}

/// Verifies: REQ-PDF-1. Technique: decision table. Oracle: specification
/// (the iterators' documentation: `iter` and `pairs` end at the first
/// mismatch, `filter_iter` leaves mismatches out).
#[test]
fn the_iterators_end_or_skip_at_another_kind() {
    let array = detached::<Array>(b"[1 2 /x 3 4]").expect("an array");
    assert_eq!(array.iter::<i32>().collect::<Vec<_>>(), [1, 2]);
    assert_eq!(array.pairs::<i32>().collect::<Vec<_>>(), [(1, 2)]);
    assert_eq!(array.filter_iter::<i32>().collect::<Vec<_>>(), [1, 2, 3, 4]);
    let mut raw = array.items();
    assert_eq!(raw.next_as::<i32>(), Some(1));
    assert_eq!(raw.next_as::<Name<'_>>(), None, "2 is no name");
    assert_eq!(raw.next_as::<Name<'_>>().as_deref(), Some(&b"x"[..]));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (`Array`'s `Display`: its items in PDF syntax, single
/// spaces; its equality: by its bytes).
#[test]
fn an_array_shows_its_items_in_pdf_syntax() {
    let array = detached::<Array>(b"[  34 % comment\n /Test  [1   2] 5 0 R]").expect("an array");
    assert_eq!(array.to_string(), "[34 /Test [1 2] 5 0 R]");
    assert_eq!(
        format!("{array:?}"),
        "[Number(Number(Integer(34))), Name(\"Test\"), Array([Number(Number(Integer(1))), Number(Number(Integer(2)))]), ObjectIdentifier { number: 5, generation: 0 }]"
    );
    let same = detached::<Array>(b"[  34 % comment\n /Test  [1   2] 5 0 R]").expect("an array");
    assert_eq!(array, same);
    assert_ne!(
        array,
        detached::<Array>(b"[34 /Test [1 2] 5 0 R]").expect("an array")
    );
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.3.7, its example).
#[test]
fn a_dictionary_maps_names_to_objects() {
    let dictionary = detached::<Dictionary>(
        b"<< /Type /Example\n/Subtype /DictionaryExample\n/Version 0.01\n/IntegerItem 12\n\
          /StringItem (a string)\n/Subdictionary << /Item1 0.4\n/Item2 true\n/LastItem (not !)\n\
          /VeryLastItem (OK)\n>>\n>>",
    )
    .expect("a dictionary");
    assert_eq!(dictionary.len(), 6);
    assert!(!dictionary.is_empty());
    assert_eq!(
        dictionary.get::<Name<'_>>(TYPE).as_deref(),
        Some(&b"Example"[..])
    );
    assert_eq!(dictionary.get::<f64>("Version"), Some(0.01));
    assert_eq!(dictionary.get::<i32>("IntegerItem"), Some(12));
    assert_eq!(
        dictionary
            .get::<object::String<'_>>("StringItem")
            .as_deref(),
        Some(&b"a string"[..])
    );
    let inner = dictionary
        .get::<Dictionary<'_>>("Subdictionary")
        .expect("a dictionary");
    assert_eq!(inner.get::<bool>("Item2"), Some(true));
    assert_eq!(inner.get::<i32>("Item2"), None);
    assert!(dictionary.contains_key("Subtype"));
    assert!(!dictionary.contains_key("Missing"));
    assert_eq!(dictionary.get::<Object<'_>>("Missing"), None);
    assert_eq!(dictionary.object_identifier(), None);
    assert!(dictionary.data().starts_with(b"<< /Type") && dictionary.data().ends_with(b">>"));
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.7: a duplicate key's value is
/// undefined; this reading takes the first, the same on both sides of the
/// 16 keys at which the search turns to sorted keys).
#[test]
fn the_first_of_duplicate_keys_is_read_at_any_size() {
    let small = detached::<Dictionary>(b"<< /A 1 /B 2 /A 3 >>").expect("a dictionary");
    assert_eq!(small.get::<i32>("A"), Some(1));
    assert_eq!(small.len(), 2);
    for keys in [15_usize, 16, 17, 40] {
        let mut text = String::from("<< /A 1 ");
        for key in 0..keys {
            write!(text, "/K{key} {key} ").expect("a string takes text");
        }
        text.push_str("/A 2 /K0 99 >>");
        let dictionary = detached::<Dictionary>(text.as_bytes()).expect("a dictionary");
        assert_eq!(dictionary.get::<i32>("A"), Some(1), "{keys} keys");
        assert_eq!(dictionary.get::<i32>("K0"), Some(0), "{keys} keys");
        assert_eq!(
            dictionary.get::<i32>(format!("K{}", keys - 1)),
            Some(i32::try_from(keys - 1).expect("small"))
        );
        assert_eq!(dictionary.len(), keys + 1);
        assert_eq!(dictionary.keys().count(), keys + 1);
        assert_eq!(dictionary.entries().count(), keys + 1);
        assert!(!dictionary.contains_key("K99"));
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.7: a key without a value is no
/// entry; an entry whose value is null is as no entry to a caller).
#[test]
fn a_key_without_a_value_is_left_out() {
    let dictionary = detached::<Dictionary>(b"<< /A 1 /B >>").expect("a dictionary");
    assert_eq!(dictionary.len(), 1);
    assert!(!dictionary.contains_key("B"));
    let null = detached::<Dictionary>(b"<< /A null >>").expect("a dictionary");
    assert_eq!(null.get::<i32>("A"), None);
    assert_eq!(null.get::<Null>("A"), Some(Null));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (the garbage leniency of `Dictionary`'s documentation).
#[test]
fn an_object_where_a_key_belongs_is_skipped() {
    let dictionary = detached::<Dictionary>(
        b"<< /ProcSet [/PDF /Text] /ExtGState << /GS2 14 0 R\n2000\n /GS3 15 0 R >> (x) /Last 1 ) ] >>",
    )
    .expect("a dictionary");
    let states = dictionary
        .get::<Dictionary<'_>>("ExtGState")
        .expect("a dictionary");
    assert_eq!(states.reference("GS2"), Some(ObjectIdentifier::new(14, 0)));
    assert_eq!(states.reference("GS3"), Some(ObjectIdentifier::new(15, 0)));
    assert_eq!(states.reference("GS4"), None);
    assert_eq!(dictionary.get::<i32>("Last"), Some(1));
    assert_eq!(dictionary.len(), 3);
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.7: a dictionary ends at `>>`).
#[test]
fn a_dictionary_without_its_end_is_no_dictionary() {
    assert_eq!(detached::<Dictionary>(b"<< /A 1"), None);
    assert_eq!(detached::<Dictionary>(b"<< /A (x >>"), None);
    assert_eq!(detached::<Dictionary>(b"<< /A [1 >>"), None);
    assert!(
        detached::<Dictionary>(b"<<>>")
            .expect("a dictionary")
            .is_empty()
    );
    assert!(
        detached::<Dictionary>(b"<< %c\n >>")
            .expect("a dictionary")
            .is_empty()
    );
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (`Dictionary`'s `Display` and `entries`: sorted by key, single
/// spaces; its equality: by its bytes).
#[test]
fn a_dictionary_shows_its_entries_sorted_by_key() {
    let dictionary =
        detached::<Dictionary>(b"<< /B [1   2] % comment\n /A << /X   true >> /C 4 0 R >>")
            .expect("a dictionary");
    assert_eq!(
        dictionary.to_string(),
        "<< /A << /X true >> /B [1 2] /C 4 0 R >>"
    );
    assert_eq!(
        format!("{dictionary:?}"),
        "{\"A\": Dictionary({\"X\": Boolean(true)}), \"B\": Array([Number(Number(Integer(1))), Number(Number(Integer(2)))]), \"C\": ObjectIdentifier { number: 4, generation: 0 }}"
    );
    let keys: Vec<Vec<u8>> = dictionary.entries().map(|(key, _)| key.to_vec()).collect();
    assert_eq!(keys, [b"A".to_vec(), b"B".to_vec(), b"C".to_vec()]);
    assert_eq!(Dictionary::empty().to_string(), "<<>>");
    assert_eq!(Dictionary::empty().data(), b"");
    assert_eq!(Dictionary::empty(), Dictionary::default());
    assert_ne!(dictionary, Dictionary::empty());
    assert_eq!(
        dictionary
            .value("C")
            .as_ref()
            .and_then(MaybeReference::reference),
        Some(ObjectIdentifier::new(4, 0))
    );
    assert_eq!(
        dictionary
            .value("B")
            .as_ref()
            .and_then(MaybeReference::reference),
        None
    );
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 8.9.7: an inline image's dictionary
/// ends at `ID`, its abbreviated keys read as the full ones, Table 91;
/// section 7.8.2: a content stream holds no references).
#[test]
fn an_inline_image_dictionary_ends_at_its_id_operator() {
    let bytes = b"/W 17 /H 17 /CS /RGB /BPC 8 /F [/A85 /LZW] /D [1 0 R] ID \x00\x01";
    let context = context(Limits::DEFAULT);
    let (dictionary, read) = Dictionary::read_inline(bytes, &context).expect("a dictionary");
    assert_eq!(dictionary.len(), 6);
    assert_eq!(read, bytes.len() - 3, "up to and including `ID`");
    assert_eq!(dictionary.get::<i32>("Width"), Some(17));
    assert_eq!(dictionary.get::<i32>("W"), None, "read as `/Width`");
    let decode = dictionary.get::<Array<'_>>("Decode").expect("an array");
    assert_eq!(
        decode.items().collect::<Vec<_>>(),
        [
            MaybeReference::Direct(Object::Number(number(b"1"))),
            MaybeReference::Direct(Object::Number(Number::ZERO)),
            MaybeReference::Direct(Object::Null(Null)),
        ],
        "two operands and the operator `R`"
    );
    assert_eq!(dictionary.reference("Decode"), None);
    assert_eq!(
        Dictionary::read_inline(b"/W 17 1 /H 2 ID ", &context)
            .map(|(dictionary, _)| dictionary.len()),
        None,
        "only keys"
    );
    assert_eq!(
        Dictionary::read_inline(b"/W 17 /H 2", &context),
        None,
        "no `ID`"
    );
    assert_eq!(
        Dictionary::read_inline(b"/W IDx ID ", &context).map(|(dictionary, _)| dictionary.len()),
        Some(1),
        "`IDx` is a value"
    );
    assert_eq!(
        Dictionary::read_inline(b"/W ID ", &context).map(|(dictionary, _)| dictionary.len()),
        Some(0)
    );
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.8.1: `/Length` counts the data,
/// the end-of-line marker before `endstream` not included).
#[test]
fn a_stream_with_an_exact_length_reads_that_many_bytes() {
    for bytes in [
        &b"<< /Length 10 >> stream\nabcdefghij\nendstream"[..],
        b"<< /Length 10 >>\nstream\r\nabcdefghij\r\nendstream",
        b"<< /Length 10 >> stream \t\nabcdefghij endstream",
        b"<< /Length 10 >> stream\rabcdefghijendstream",
    ] {
        let stream = detached::<Stream>(bytes).expect("a stream");
        assert_eq!(stream.raw_data(), b"abcdefghij", "{bytes:?}");
    }
    let empty = detached::<Stream>(b"<</Length 0>>stream\n\nendstream").expect("a stream");
    assert_eq!(empty.raw_data(), b"");
}

/// Verifies: REQ-PDF-1, REQ-PDF-2. Technique: boundary value analysis.
/// Oracle: specification (the `/Length` repair of `Stream`'s
/// documentation: one short is searched, one long believed where
/// `endstream` follows).
#[test]
fn a_stream_length_one_off_is_searched_or_believed() {
    let short =
        detached::<Stream>(b"<< /Length 9 >> stream\nabcdefghij\nendstream").expect("a stream");
    assert_eq!(short.raw_data(), b"abcdefghij");
    let long =
        detached::<Stream>(b"<< /Length 11 >> stream\nabcdefghij\nendstream").expect("a stream");
    assert_eq!(
        long.raw_data(),
        b"abcdefghij\n",
        "the marker is counted, as the length says"
    );
    let far =
        detached::<Stream>(b"<< /Length 999 >> stream\nabcdefghij\r\nendstream").expect("a stream");
    assert_eq!(far.raw_data(), b"abcdefghij");
    let missing = detached::<Stream>(b"<< >> stream\nabc\rendstream").expect("a stream");
    assert_eq!(missing.raw_data(), b"abc");
    let negative =
        detached::<Stream>(b"<< /Length -3 >> stream\nabc\nendstream").expect("a stream");
    assert_eq!(negative.raw_data(), b"abc");
}

/// Verifies: REQ-PDF-1, REQ-PDF-2. Technique: decision table. Oracle:
/// specification (the `/Length` repair of `Stream`'s documentation:
/// recorded with the data's offset and the object).
#[test]
fn a_wrong_stream_length_in_a_document_is_said_with_its_offset() {
    let document = document(
        &[
            (4, b"<< /Length 9 >>\nstream\nabcdefghij\nendstream"),
            (5, b"<< /Length 6 0 R >>\nstream\nabc\nendstream"),
            (6, b"3"),
            (7, b"<< /Length 99 0 R >>\nstream\nxyz\nendstream"),
        ],
        Limits::DEFAULT,
    );
    let short = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(4))
        .expect("a stream");
    assert_eq!(short.raw_data(), b"abcdefghij");
    assert_eq!(short.object_identifier(), Some(identifier(4)));
    let at = offset_in(&document, b"stream\nabcdefghij", 0) + 7;
    let kept = document.context().diagnostics().kept();
    assert!(
        kept.contains(
            &Diagnostic::new(Code::StreamLengthWrong)
                .at(at)
                .of(identifier(4))
        ),
        "{kept:?}"
    );
    let indirect = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(5))
        .expect("a stream");
    assert_eq!(indirect.raw_data(), b"abc");
    assert!(
        !kept
            .iter()
            .any(|diagnostic| diagnostic.object == Some(identifier(5)))
    );
    let unresolved = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(7))
        .expect("a stream");
    assert_eq!(unresolved.raw_data(), b"xyz");
    assert!(codes(&document).contains(&Code::StreamLengthWrong));
    let detached =
        detached::<Stream>(b"<< /Length 6 0 R >> stream\nabc\nendstream").expect("a stream");
    assert_eq!(detached.raw_data(), b"abc", "bytes alone resolve no length");
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: decision table. Oracle:
/// specification (the search's stops of `Stream`'s documentation:
/// `endstream`, `endobj`, or the next object's header).
#[test]
fn the_search_for_a_stream_end_stops_before_the_next_object() {
    let to_endobj = detached::<Stream>(b"<< >> stream\nabc\r\nendobj 2 0 obj").expect("a stream");
    assert_eq!(to_endobj.raw_data(), b"abc");
    let past_names =
        detached::<Stream>(b"<< >> stream\n/Xobj(obj)\x01 endstream").expect("a stream");
    assert_eq!(past_names.raw_data(), b"/Xobj(obj)\x01 ");
    let before_endobj =
        detached::<Stream>(b"<< >> stream\nab\nendstream\nendobj").expect("a stream");
    assert_eq!(before_endobj.raw_data(), b"ab");
    assert_eq!(
        detached::<Stream>(b"<< >> stream\nabc\n2 0 obj << >> endobj"),
        None,
        "no end before the next object"
    );
    assert_eq!(
        detached::<Stream>(b"<< >> stream\nabc"),
        None,
        "no end at all"
    );
    assert_eq!(detached::<Stream>(b"<< >> stream\nobjabc"), None);
    assert_eq!(detached::<Stream>(b"<< >> stream\n"), None);
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.8.1: `stream` is followed by an
/// end-of-line marker; the leniencies of spaces before it and a lone CR).
#[test]
fn a_dictionary_is_a_stream_only_with_its_keyword_and_marker() {
    assert!(matches!(
        read(b"<< /Length 1 >> stream x endstream"),
        Object::Dictionary(_)
    ));
    assert!(matches!(
        read(b"<< /Length 1 >> streamx\nx endstream"),
        Object::Dictionary(_)
    ));
    assert!(matches!(
        read(b"<< /Length 1 >> %c\nstream\nx endstream"),
        Object::Stream(_)
    ));
    let outer = detached::<Dictionary>(b"<< /A << /Length 3 >> stream\nabc\nendstream /B 1 >>")
        .expect("a dictionary");
    assert_eq!(
        outer.get::<Stream<'_>>("A"),
        None,
        "a direct dictionary is never a stream"
    );
    assert!(outer.get::<Dictionary<'_>>("A").is_some());
    assert_eq!(
        outer.get::<i32>("B"),
        Some(1),
        "the stray keywords and data are skipped"
    );
}

/// Verifies: REQ-PDF-1, REQ-PDF-7. Technique: decision table. Oracle:
/// specification (ISO 32000-2 sections 7.3.8.2 and 8.9.7: `/Filter`,
/// `/DecodeParms`, their inline abbreviations `/F` and `/DP`, and `/F` as
/// an external file).
#[test]
fn a_stream_names_its_filters_and_their_parameters() {
    let context = common::context();
    let (abbreviated, _) =
        Dictionary::read_inline(b"/F /AHx /DP << >> ID ", &context).expect("a dictionary");
    let inline = Stream::new(b"41>", abbreviated);
    assert_eq!(inline.filters().collect::<Vec<_>>(), [Filter::AsciiHex]);
    assert_eq!(inline.decode(&context, None).bytes(), b"A");
    assert_eq!(inline.object_identifier(), None);
    let chain = detached::<Stream>(
        b"<< /Filter [/ASCIIHexDecode /AHx] /DecodeParms [null << >>] /Length 6 >> stream\n34313E\nendstream",
    )
    .expect("a stream");
    assert_eq!(
        chain.filters().collect::<Vec<_>>(),
        [Filter::AsciiHex, Filter::AsciiHex]
    );
    assert_eq!(chain.decode(&context, None).bytes(), b"A");
    let unknown = Stream::new(
        b"x",
        detached::<Dictionary>(b"<< /Filter [/NoSuchDecode] >>").expect("a dictionary"),
    );
    assert_eq!(unknown.filters().collect::<Vec<_>>(), []);
    assert!(
        !context.diagnostics().contains(Code::FilterUnknown),
        "said only when decoded"
    );
    assert_eq!(unknown.decode(&context, None).bytes(), b"x");
    assert!(context.diagnostics().contains(Code::FilterUnknown));
    let single_unknown = Stream::new(
        b"y",
        detached::<Dictionary>(b"<< /Filter /NoSuchDecode >>").expect("a dictionary"),
    );
    assert_eq!(single_unknown.filters().collect::<Vec<_>>(), []);
    let external = Stream::new(
        b"z",
        detached::<Dictionary>(b"<< /F (data.bin) /Filter /AHx >>").expect("a dictionary"),
    );
    assert_eq!(external.decode(&context, None).bytes(), b"z");
    assert!(context.diagnostics().contains(Code::ExternalStream));
    let plain = Stream::new(b"raw", Dictionary::empty());
    assert_eq!(plain.filters().collect::<Vec<_>>(), []);
    assert_eq!(plain.decode(&context, None).bytes(), b"raw");
    assert_eq!(plain.dictionary().get::<Object<'_>>(FILTER), None);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (`Stream`'s `Display`: the data's length; its equality:
/// by dictionary and data, as `dictionary_or_stream` gives them).
#[test]
fn a_stream_shows_and_compares_by_dictionary_and_data() {
    let stream = detached::<Stream>(b"<< /Length 3 >> stream\nabc\nendstream").expect("a stream");
    assert_eq!(stream.to_string(), "Stream (len: 3)");
    assert_eq!(format!("{stream:?}"), "Stream (len: 3)");
    assert_eq!(stream.dictionary().get::<i32>(LENGTH), Some(3));
    let same = detached::<Stream>(b"<< /Length 3 >> stream\r\nabc endstream").expect("a stream");
    assert_eq!(stream, same);
    let other = detached::<Stream>(b"<< /Length 3 >> stream\nabd\nendstream").expect("a stream");
    assert_ne!(stream, other);
    let object = Object::Stream(stream.clone());
    let (dictionary, found) = dictionary_or_stream(&object).expect("a stream");
    assert_eq!(dictionary.get::<i32>(LENGTH), Some(3));
    assert_eq!(found, Some(&stream));
    let plain = Object::Dictionary(Dictionary::empty());
    assert!(matches!(dictionary_or_stream(&plain), Some((_, None))));
    assert!(dictionary_or_stream(&Object::Null(Null)).is_none());
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.10: `N G R`, object numbers 0,
/// 1 and the largest read, and one past it).
#[test]
fn a_reference_reads_as_its_two_numbers() {
    let read = items(
        b"[1 0 R 0 0 R 4294967295 65535 R 2147483648 2147483647\n%c\nR 4294967296 0 R 1 0 Rx]",
    );
    assert_eq!(
        read[0],
        MaybeReference::Indirect(ObjectIdentifier::new(1, 0))
    );
    assert_eq!(
        read[1],
        MaybeReference::Indirect(ObjectIdentifier::new(0, 0))
    );
    assert_eq!(
        read[2],
        MaybeReference::Indirect(ObjectIdentifier::new(u32::MAX, 65535))
    );
    assert_eq!(
        read[3],
        MaybeReference::Indirect(ObjectIdentifier::new(2_147_483_648, i32::MAX))
    );
    assert_eq!(
        read[4],
        MaybeReference::Direct(Object::Number(number(b"4294967296"))),
        "past u32"
    );
    assert_eq!(
        read[5],
        MaybeReference::Direct(Object::Number(Number::ZERO))
    );
    assert_eq!(read[6], MaybeReference::Direct(Object::Null(Null)));
    assert_eq!(
        read[7],
        MaybeReference::Direct(Object::Number(number(b"1"))),
        "`Rx` is no `R`"
    );
    assert_eq!(read.len(), 10);
    assert_eq!(ObjectIdentifier::new(34, 1).to_string(), "34 1 R");
    assert_eq!(read[0].to_string(), "1 0 R");
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.10: a reference to an object
/// that is not defined is a reference to the null object -- none to a
/// caller asking for a value; bytes alone resolve nothing).
#[test]
fn a_reference_without_its_object_resolves_to_nothing() {
    let array = detached::<Array>(b"[1 0 R 2]").expect("an array");
    assert_eq!(array.iter::<Object<'_>>().count(), 0);
    assert_eq!(array.filter_iter::<i32>().collect::<Vec<_>>(), [2]);
    let document = document(
        &[
            (4, b"<< /A 99 0 R /B 5 0 R /C [5 0 R 99 0 R] >>"),
            (5, b"42"),
        ],
        Limits::DEFAULT,
    );
    let dictionary = document
        .cross_reference()
        .get::<Dictionary<'_>>(identifier(4))
        .expect("a dictionary");
    assert_eq!(dictionary.object_identifier(), Some(identifier(4)));
    assert_eq!(dictionary.get::<Object<'_>>("A"), None);
    assert_eq!(
        dictionary.reference("A"),
        Some(ObjectIdentifier::new(99, 0))
    );
    assert_eq!(dictionary.get::<i32>("B"), Some(42));
    let resolved = dictionary.get::<Array<'_>>("C").expect("an array");
    assert_eq!(resolved.iter::<i32>().collect::<Vec<_>>(), [42]);
    assert_eq!(resolved.filter_iter::<i32>().collect::<Vec<_>>(), [42]);
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: boundary value analysis.
/// Oracle: specification (`Limits::nesting`, 64: `PDFium`'s
/// `kParserMaxRecursionDepth`).
#[test]
fn arrays_and_dictionaries_nest_up_to_sixty_four_levels() {
    for (levels, read) in [(63, true), (64, true), (65, false)] {
        assert_eq!(
            object::read(&nested_arrays(levels)).is_ok(),
            read,
            "{levels} arrays"
        );
        assert_eq!(
            object::read(&nested_dicts(levels)).is_ok(),
            read,
            "{levels} dictionaries"
        );
        let mixed = format!(
            "<</K {}0{}>>",
            "[".repeat(levels - 1),
            "]".repeat(levels - 1)
        );
        assert_eq!(
            object::read(mixed.as_bytes()).is_ok(),
            read,
            "{levels} mixed"
        );
    }
    let bytes = nested_arrays(64);
    let deepest = detached::<Array>(&bytes).expect("an array");
    let mut level = 1;
    let mut inner = deepest;
    while let Some(next) = inner.iter::<Array<'_>>().next() {
        inner = next;
        level += 1;
    }
    assert_eq!(level, 64);
}

/// Verifies: REQ-PDF-9. Technique: boundary value analysis. Oracle:
/// invariant (a nesting far past the bound returns, the walk bounded).
#[test]
fn nesting_far_past_the_bound_reads_as_no_object() {
    let none = Err(object::Error::NoObject { offset: 0 });
    assert_eq!(object::read(&nested_arrays(100_000)), none);
    assert_eq!(object::read(&nested_dicts(100_000)), none);
    assert_eq!(
        object::read(format!("[{}", "<<".repeat(100_000)).as_bytes()),
        none
    );
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: boundary value analysis.
/// Oracle: specification (`Limits::nesting` of the document's context,
/// and `Code::NestingTooDeep` with the innermost container's offset).
#[test]
fn nesting_past_the_documents_limit_is_said_with_its_offset() {
    let three = Limits::DEFAULT.with_nesting(3);
    let document = document(
        &[
            (4, b"[[[1]]]"),
            (5, b"[[[[1]]]]"),
            (6, b"<< /A [[0]] >>"),
            (7, b"<< /A [[[0]]] >>"),
        ],
        three,
    );
    assert!(
        document
            .cross_reference()
            .get::<Array<'_>>(identifier(4))
            .is_some()
    );
    assert!(
        document
            .cross_reference()
            .get::<Dictionary<'_>>(identifier(6))
            .is_some()
    );
    assert!(
        !document
            .context()
            .diagnostics()
            .contains(Code::NestingTooDeep)
    );
    assert!(
        document
            .cross_reference()
            .get::<Array<'_>>(identifier(5))
            .is_none()
    );
    assert!(
        document
            .cross_reference()
            .get::<Dictionary<'_>>(identifier(7))
            .is_none()
    );
    let kept = document.context().diagnostics().kept();
    let fourth = offset_in(&document, b"[[[[1]]]]", 0) + 3;
    assert!(
        kept.contains(
            &Diagnostic::new(Code::NestingTooDeep)
                .at(fourth)
                .of(identifier(5))
        ),
        "{kept:?}"
    );
    let in_dict = offset_in(&document, b"[[[0]]]", 0) + 2;
    assert!(
        kept.contains(
            &Diagnostic::new(Code::NestingTooDeep)
                .at(in_dict)
                .of(identifier(7))
        ),
        "{kept:?}"
    );
    let default = document_with_default_nesting();
    assert!(
        default
            .cross_reference()
            .get::<Array<'_>>(identifier(4))
            .is_some()
    );
    assert!(
        default
            .cross_reference()
            .get::<Array<'_>>(identifier(5))
            .is_none()
    );
    assert!(
        default
            .context()
            .diagnostics()
            .contains(Code::NestingTooDeep)
    );
}

/// A document whose object 4 nests 64 arrays and object 5 65.
fn document_with_default_nesting() -> Document {
    document(
        &[(4, &nested_arrays(64)), (5, &nested_arrays(65))],
        Limits::DEFAULT,
    )
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: equivalence partitioning.
/// Oracle: specification (`Code::NestingTooDeep` with the object and no
/// offset where the object lies in a decoded object stream).
#[test]
fn nesting_past_the_limit_in_an_object_stream_is_said_without_offset() {
    let mut writer = Writer::new("1.7");
    common::one_page(&mut writer);
    writer.object_stream(10, &[(4, "[[[[1]]]]"), (5, "[[1]]")]);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (
                4,
                Place::Member {
                    stream: 10,
                    member: 0,
                },
            ),
            (
                5,
                Place::Member {
                    stream: 10,
                    member: 1,
                },
            ),
            (10, Place::Written),
        ],
        "/Size 11 /Root 1 0 R",
        20,
    );
    let limits = Limits::DEFAULT.with_nesting(3);
    let document = Document::read(writer.finish(), context(limits)).expect("a document");
    assert_eq!(
        document
            .cross_reference()
            .get::<Array<'_>>(identifier(5))
            .map(|array| array.to_string()),
        Some("[[1]]".to_owned())
    );
    assert!(
        document
            .cross_reference()
            .get::<Array<'_>>(identifier(4))
            .is_none()
    );
    let kept = document.context().diagnostics().kept();
    assert!(
        kept.contains(&Diagnostic::new(Code::NestingTooDeep).of(identifier(4))),
        "{kept:?}"
    );
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.9.4, its example and each field
/// left out with those after it).
#[test]
fn a_date_reads_each_field_of_section_7_9_4() {
    let date =
        |year, month, day, hour, minute, second, utc_offset_hour, utc_offset_minute| DateTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            utc_offset_hour,
            utc_offset_minute,
        };
    for (text, expected) in [
        (
            &b"D:199812231952-08'00"[..],
            date(1998, 12, 23, 19, 52, 0, -8, 0),
        ),
        (b"D:2023", date(2023, 1, 1, 0, 0, 0, 0, 0)),
        (b"D:202312", date(2023, 12, 1, 0, 0, 0, 0, 0)),
        (b"D:20231225", date(2023, 12, 25, 0, 0, 0, 0, 0)),
        (b"D:2023122514", date(2023, 12, 25, 14, 0, 0, 0, 0)),
        (b"D:202312251430", date(2023, 12, 25, 14, 30, 0, 0, 0)),
        (b"D:20231225143015", date(2023, 12, 25, 14, 30, 15, 0, 0)),
        (b"D:20230701120000+05'30", date(2023, 7, 1, 12, 0, 0, 5, 30)),
        (
            b"D:20230701120000-03'15",
            date(2023, 7, 1, 12, 0, 0, -3, -15),
        ),
        (b"D:20230701120000Z", date(2023, 7, 1, 12, 0, 0, 0, 0)),
        (b"D:20230701120000Z00'00", date(2023, 7, 1, 12, 0, 0, 0, 0)),
        (b"D:202307011200+02", date(2023, 7, 1, 12, 0, 0, 2, 0)),
        (b"D:202307011200-00'45", date(2023, 7, 1, 12, 0, 0, 0, -45)),
        (
            b"D:20230701120000+05'30'",
            date(2023, 7, 1, 12, 0, 0, 5, 30),
        ),
        (b"D:20230701120000+05'", date(2023, 7, 1, 12, 0, 0, 5, 0)),
        (b"D:2023070112 trailing", date(2023, 7, 1, 12, 0, 0, 0, 0)),
        (
            b"D:99991231235959+23'59",
            date(9999, 12, 31, 23, 59, 59, 23, 59),
        ),
        (b"D:00000101000000+00'00", date(0, 1, 1, 0, 0, 0, 0, 0)),
    ] {
        assert_eq!(DateTime::read(text), Ok(expected), "{text:?}");
    }
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.9.4: each field's range; the
/// prefix and the year required; the refusal names the byte and what
/// should stand there).
#[test]
fn a_date_field_out_of_its_range_is_refused_where_it_stands() {
    const MONTH: &str = "a month from 01 to 12";
    const DAY: &str = "a day from 01 to 31";
    const HOURS: &str = "the offset's hours from 00 to 23";
    const YEAR: &str = "the year's four digits";
    const PREFIX: &str = "the prefix D:";
    for (text, offset, expected) in [
        (&b"D:20231301"[..], 6, MONTH),
        (b"D:20230001", 6, MONTH),
        (b"D:20231232", 8, DAY),
        (b"D:20231200", 8, DAY),
        (b"D:2023122524", 10, "an hour from 00 to 23"),
        (b"D:202312252360", 12, "a minute from 00 to 59"),
        (b"D:20231225235960", 14, "a second from 00 to 59"),
        (b"D:20231225235959+24'00", 17, HOURS),
        (
            b"D:20231225235959+23'60",
            20,
            "the offset's minutes from 00 to 59",
        ),
        (b"D:20231225235959+2", 17, HOURS),
        (b"D:202", 4, YEAR),
        (b"D:abcd", 2, YEAR),
        (b"2023", 0, PREFIX),
        (b"", 0, PREFIX),
    ] {
        assert_eq!(
            DateTime::read(text),
            Err(object::Error::Date { offset, expected }),
            "{text:?}"
        );
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.9.5: a rectangle from any two
/// diagonally opposite corners).
#[test]
fn a_rectangle_is_normalised_from_any_two_corners() {
    let rectangle = detached::<Rectangle>(b"[612 792 0 0]").expect("a rectangle");
    assert_eq!(rectangle, Rectangle::new(0.0, 0.0, 612.0, 792.0));
    assert_eq!(rectangle.width(), 612.0);
    assert_eq!(rectangle.height(), 792.0);
    assert_eq!(
        detached::<Rectangle>(b"[0 0 1 1 5]"),
        Some(Rectangle::new(0.0, 0.0, 1.0, 1.0))
    );
    assert_eq!(detached::<Rectangle>(b"[0 0 1]"), None);
    assert_eq!(detached::<Rectangle>(b"(0 0 1 1)"), None);
    let overlap =
        Rectangle::new(0.0, 0.0, 10.0, 10.0).intersect(Rectangle::new(5.0, 5.0, 20.0, 20.0));
    assert_eq!(overlap, Rectangle::new(5.0, 5.0, 10.0, 10.0));
    let apart = Rectangle::new(0.0, 0.0, 1.0, 1.0).intersect(Rectangle::new(5.0, 5.0, 6.0, 6.0));
    assert_eq!(apart, Rectangle::new(5.0, 5.0, 5.0, 5.0));
    assert_eq!(Rectangle::ZERO.width(), 0.0);
}

/// Verifies: REQ-PDF-1. Technique: decision table. Oracle: specification
/// (`FromObject`: an object converts only into the type of its kind).
#[test]
fn each_kind_converts_only_into_its_own_type() {
    let all = [
        read(b"null"),
        read(b"true"),
        read(b"1"),
        read(b"(s)"),
        read(b"/n"),
        read(b"<<>>"),
        read(b"[]"),
        read(b"<</Length 0>>stream\n\nendstream"),
    ];
    let converts = |object: &Object<'_>| {
        [
            object.clone().cast::<Null>().is_some(),
            object.clone().cast::<bool>().is_some(),
            object.clone().cast::<Number>().is_some(),
            object.clone().cast::<object::String<'_>>().is_some(),
            object.clone().cast::<Name<'_>>().is_some(),
            object.clone().cast::<Dictionary<'_>>().is_some(),
            object.clone().cast::<Array<'_>>().is_some(),
            object.clone().cast::<Stream<'_>>().is_some(),
        ]
    };
    for (kind, object) in all.iter().enumerate() {
        let expected: Vec<bool> = (0..8).map(|other| other == kind).collect();
        assert_eq!(converts(object).to_vec(), expected, "{object}");
        assert!(object.clone().cast::<Object<'_>>().is_some());
        let numeric = kind == 2;
        assert_eq!(object.clone().cast::<u8>().is_some(), numeric);
        assert_eq!(object.clone().cast::<u16>().is_some(), numeric);
        assert_eq!(object.clone().cast::<u32>().is_some(), numeric);
        assert_eq!(object.clone().cast::<usize>().is_some(), numeric);
        assert_eq!(object.clone().cast::<i32>().is_some(), numeric);
        assert_eq!(object.clone().cast::<i64>().is_some(), numeric);
        assert_eq!(object.clone().cast::<f32>().is_some(), numeric);
        assert_eq!(object.clone().cast::<f64>().is_some(), numeric);
        assert_eq!(object.clone().cast::<Vec<i32>>().is_some(), kind == 6);
    }
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (`FromObject` for `[T; N]`: exactly N items of T).
#[test]
fn fixed_arrays_and_vectors_convert_from_arrays() {
    assert_eq!(
        detached::<[f32; 4]>(b"[1 2 3 4]"),
        Some([1.0, 2.0, 3.0, 4.0])
    );
    assert_eq!(detached::<[f32; 4]>(b"[1 2 3]"), None);
    assert_eq!(detached::<[f32; 4]>(b"[1 2 3 4 5]"), None);
    assert_eq!(detached::<[f32; 4]>(b"1"), None);
    assert_eq!(detached::<Vec<i32>>(b"[1 2 /x 3]"), Some(vec![1, 2]));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (`Object`'s `Display`: each kind in its syntax of ISO
/// 32000-2 section 7.3).
#[test]
fn every_kind_of_object_shows_in_its_syntax() {
    for (bytes, shown) in [
        (&b"null"[..], "null"),
        (b"true", "true"),
        (b"34.5", "34.5"),
        (b"-7", "-7"),
        (b"(Hi)", "\"Hi\""),
        (b"/Name", "/Name"),
        (b"[45 (a)]", "[45 \"a\"]"),
        (b"<</Entry 45>>", "<< /Entry 45 >>"),
        (b"<< /Length 3 >> stream\nabc\nendstream", "Stream (len: 3)"),
    ] {
        assert_eq!(read(bytes).to_string(), shown);
    }
    assert_eq!(
        MaybeReference::Direct(Object::Null(Null)).to_string(),
        "null"
    );
    assert_eq!(
        format!("{:?}", MaybeReference::Direct(Object::Null(Null))),
        "Null(Null)"
    );
    assert_eq!(MaybeReference::Direct(Object::Null(Null)).reference(), None);
}

/// A recursive tree of the objects a writer below writes as PDF text.
#[derive(Debug, Clone, PartialEq)]
enum Tree {
    Null,
    Boolean(bool),
    Integer(i64),
    Real(f64),
    Name(Vec<u8>),
    String(Vec<u8>),
    Array(Vec<Tree>),
    Dictionary(BTreeMap<Vec<u8>, Tree>),
}

/// Trees nested at most five deep.
fn trees() -> impl Strategy<Value = Tree> {
    let leaf = prop_oneof![
        Just(Tree::Null),
        any::<bool>().prop_map(Tree::Boolean),
        any::<i64>().prop_map(Tree::Integer),
        any::<f64>()
            .prop_filter("a finite real", |value| value.is_finite())
            .prop_map(Tree::Real),
        prop::collection::vec(any::<u8>(), 0..12).prop_map(Tree::Name),
        prop::collection::vec(any::<u8>(), 0..24).prop_map(Tree::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Tree::Array),
            prop::collection::btree_map(prop::collection::vec(any::<u8>(), 0..6), inner, 0..6)
                .prop_map(Tree::Dictionary),
        ]
    })
}

/// The separators between tokens: each white-space character, and
/// comments ended by each end-of-line marker (sections 7.2.3 and 7.2.4).
static SEPARATORS: [&[u8]; 9] = [
    b" ", b"\t", b"\n", b"\r\n", b"\x0c", b"\x00", b"\r", b"%c\n", b" % c\r",
];

/// `bytes` as a name's text, every byte that is not a regular character
/// other than `#` escaped (section 7.3.5).
fn write_name(bytes: &[u8], out: &mut Vec<u8>) {
    out.push(b'/');
    for byte in bytes {
        let regular = byte.is_ascii_graphic() && !b"()<>[]{}/%#".contains(byte);
        if regular {
            out.push(*byte);
        } else {
            out.extend_from_slice(format!("#{byte:02X}").as_bytes());
        }
    }
}

/// `tree` as PDF text, `separator` between its tokens.
fn write(tree: &Tree, separator: &[u8], out: &mut Vec<u8>) {
    match tree {
        Tree::Null => out.extend_from_slice(b"null"),
        Tree::Boolean(value) => out.extend_from_slice(value.to_string().as_bytes()),
        Tree::Integer(value) => out.extend_from_slice(value.to_string().as_bytes()),
        Tree::Real(value) => {
            let mut text = value.to_string();
            if !text.contains('.') {
                text.push_str(".0");
            }
            out.extend_from_slice(text.as_bytes());
        }
        Tree::Name(bytes) => write_name(bytes, out),
        Tree::String(bytes) if bytes.first().is_some_and(|first| first % 2 == 0) => {
            out.push(b'<');
            for byte in bytes {
                out.extend_from_slice(format!("{byte:02x} ").as_bytes());
            }
            out.push(b'>');
        }
        Tree::String(bytes) => {
            out.push(b'(');
            for byte in bytes {
                match byte {
                    b'(' | b')' | b'\\' => out.extend_from_slice(&[b'\\', *byte]),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    _ => out.push(*byte),
                }
            }
            out.push(b')');
        }
        Tree::Array(items) => {
            out.push(b'[');
            for item in items {
                out.extend_from_slice(separator);
                write(item, separator, out);
            }
            out.extend_from_slice(separator);
            out.push(b']');
        }
        Tree::Dictionary(entries) => {
            out.extend_from_slice(b"<<");
            for (key, value) in entries {
                out.extend_from_slice(separator);
                write_name(key, out);
                out.extend_from_slice(separator);
                write(value, separator, out);
            }
            out.extend_from_slice(separator);
            out.extend_from_slice(b">>");
        }
    }
}

/// `object` as a tree; a reference or a stream, which the writer never
/// writes, as a string saying so, so that the comparison fails.
fn tree(object: Object<'_>) -> Tree {
    let direct = |item: MaybeReference<'_>| match item {
        MaybeReference::Direct(object) => tree(object),
        MaybeReference::Indirect(reference) => Tree::String(reference.to_string().into_bytes()),
    };
    match object {
        Object::Null(_) => Tree::Null,
        Object::Boolean(value) => Tree::Boolean(value),
        Object::Number(value) if value.is_integer() => Tree::Integer(value.as_i64()),
        Object::Number(value) => Tree::Real(value.as_f64()),
        Object::String(value) => Tree::String(value.as_bytes().to_vec()),
        Object::Name(value) => Tree::Name(value.to_vec()),
        Object::Array(array) => Tree::Array(array.items().map(direct).collect()),
        Object::Dictionary(dictionary) => Tree::Dictionary(
            dictionary
                .entries()
                .map(|(key, value)| (key.to_vec(), direct(value)))
                .collect(),
        ),
        Object::Stream(stream) => Tree::String(stream.to_string().into_bytes()),
    }
}

/// Walks `object` whole -- every item, every entry, every stream's
/// dictionary, each shown -- and gives the deepest nesting met.
fn walk(object: &Object<'_>) -> usize {
    let _ = format!("{object} {object:?}");
    let direct = |item: MaybeReference<'_>| match item {
        MaybeReference::Direct(object) => walk(&object),
        MaybeReference::Indirect(_) => 0,
    };
    match object {
        Object::Array(array) => 1 + array.items().map(direct).max().unwrap_or(0),
        Object::Dictionary(dictionary) => {
            1 + dictionary
                .entries()
                .map(|(_, value)| direct(value))
                .max()
                .unwrap_or(0)
        }
        Object::Stream(stream) => walk(&Object::Dictionary(stream.dictionary().clone())),
        _ => 0,
    }
}

/// The bytes PDF's syntax is made of, so that random inputs reach deep
/// structure.
const ALPHABET: &[u8] = b"[]<>()/{}%\\ \n\r\t0123456789.+-#RnulltrefasobjendstreamID";

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-9. Technique: property-based (invariant).
    /// Oracle: invariant (any bytes read without a panic, and whatever
    /// reads nests no deeper than the default bound).
    #[test]
    fn any_bytes_are_read_without_a_panic(
        random in prop::collection::vec(any::<u8>(), 0..256),
        syntax in prop::collection::vec(prop::sample::select(ALPHABET), 0..256),
    ) {
        for bytes in [&random, &syntax] {
            if let Ok(object) = object::read(bytes) {
                assert!(walk(&object) <= Limits::DEFAULT.nesting());
            }
            let context = context(Limits::DEFAULT);
            if let Some((dictionary, read)) = Dictionary::read_inline(bytes, &context) {
                assert!(read <= bytes.len());
                assert!(walk(&Object::Dictionary(dictionary)) <= Limits::DEFAULT.nesting());
            }
            let _ = DateTime::read(bytes);
        }
    }

    /// Verifies: REQ-PDF-1. Technique: property-based (metamorphic).
    /// Oracle: metamorphic relation (an object written as PDF text, with
    /// any white space or comment between its tokens, reads back as
    /// itself).
    #[test]
    fn a_written_object_reads_back_as_itself(
        written in trees(),
        separator in prop::sample::select(&SEPARATORS[..]),
    ) {
        let mut bytes = Vec::new();
        write(&written, separator, &mut bytes);
        let read = object::read(&bytes).map(tree);
        assert_eq!(read, Ok(written), "{}", String::from_utf8_lossy(&bytes));
    }
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: partition (an array whose
/// one item refers to the array itself, written as an object and as an
/// object stream's member). Oracle: specification (ISO 32000-2 section
/// 7.3.10: a reference resolves to the object it names when it is
/// resolved, and no sooner): the item resolved is the array again, whose
/// item is the same reference, and nothing reads on by itself.
#[test]
fn an_array_that_refers_to_itself_resolves_one_level_at_a_time() {
    let mut writer = Writer::new("1.5");
    common::one_page(&mut writer);
    writer.object(4, "[4 0 R]");
    writer.object_stream(6, &[(5, "[5 0 R]")]);
    let at = writer.cross_reference_stream(
        7,
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
            (
                5,
                Place::Member {
                    stream: 6,
                    member: 0,
                },
            ),
            (6, Place::Written),
        ],
        "/Size 8 /Root 1 0 R",
    );
    writer.end(at);
    let document = Document::read(writer.finish(), context(Limits::DEFAULT)).expect("a document");
    for number in [4, 5] {
        let array = document
            .cross_reference()
            .get::<Array<'_>>(identifier(number))
            .expect("the array");
        assert_eq!(
            array.items().collect::<Vec<_>>(),
            [MaybeReference::Indirect(identifier(number))],
            "object {number}"
        );
        let resolved: Vec<Array<'_>> = array.iter::<Array<'_>>().collect();
        assert_eq!(resolved, std::slice::from_ref(&array), "object {number}");
    }
    assert!(!document.cross_reference().is_repaired());
}

/// Where `body` starts in `document`'s file, the first time.
fn body_offset(document: &Document, body: &[u8]) -> usize {
    let data = document.cross_reference().data();
    data.windows(body.len())
        .position(|window| window == body)
        .expect("the body is in the file")
}

/// Where and of which object `document` said `code`.
fn said_at(document: &Document, code: Code) -> Vec<Option<u64>> {
    document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| diagnostic.code == code)
        .map(|diagnostic| diagnostic.offset)
        .collect()
}

/// Verifies: REQ-PDF-2. Technique: partition (a value where a key should
/// stand, a key with no value, a value a dictionary skips because no
/// object starts there, an array item no object starts at; each in a
/// container nested in another, read again from it). Oracle:
/// specification (CONTRIBUTING section 6a: every leniency said where it
/// was taken; the entry skipped or read as null, at its own offset in the
/// file, once).
#[test]
fn an_entry_skipped_or_read_as_null_is_said_at_its_offset() {
    const NOT_A_KEY: &[u8] = b"<< 5 /A 1 >>";
    const NO_VALUE: &[u8] = b"<< /B 2 /A >>";
    const STRAY: &[u8] = b"<< /A 1 ) /B 2 >>";
    const ARRAY: &[u8] = b"[1 } 2]";
    const NESTED: &[u8] = b"<< /A << /B >> /C [3 ) 4] >>";
    const STRAY_VALUE: &[u8] = b"<< /A ) /B 2 >>";
    let document = document(
        &[
            (4, NOT_A_KEY),
            (5, NO_VALUE),
            (6, STRAY),
            (7, ARRAY),
            (8, NESTED),
            (9, STRAY_VALUE),
        ],
        Limits::DEFAULT,
    );
    let read = |number| {
        document
            .cross_reference()
            .get::<Dictionary<'_>>(identifier(number))
            .expect("a dictionary")
    };
    assert_eq!(read(4).get::<i32>(b"A"), Some(1));
    assert_eq!(read(5).get::<i32>(b"B"), Some(2));
    assert_eq!(read(5).get::<Object<'_>>(b"A"), None);
    assert_eq!(read(6).get::<i32>(b"B"), Some(2));
    let array = document
        .cross_reference()
        .get::<Array<'_>>(identifier(7))
        .expect("an array");
    assert_eq!(array.filter_iter::<i32>().collect::<Vec<_>>(), [1, 2]);
    let nested = read(8);
    let inner = nested.get::<Dictionary<'_>>(b"A").expect("a dictionary");
    assert_eq!(inner.get::<Object<'_>>(b"B"), None);
    let items = nested.get::<Array<'_>>(b"C").expect("an array");
    assert_eq!(items.filter_iter::<i32>().collect::<Vec<_>>(), [3, 4]);
    assert_eq!(read(9).get::<i32>(b"B"), Some(2));
    let at = |body: &[u8], within: usize| u64::try_from(body_offset(&document, body) + within).ok();
    let mut expected = vec![
        at(NOT_A_KEY, 3),
        at(NO_VALUE, 8),
        at(STRAY, 8),
        at(ARRAY, 3),
        at(NESTED, 9),
        at(NESTED, 21),
        at(STRAY_VALUE, 6),
    ];
    expected.sort_unstable();
    assert_eq!(said_at(&document, Code::ValueUnreadable), expected);
}

/// Verifies: REQ-PDF-2. Technique: partition (an integer written as an
/// integer, as a real with no fraction, as a real with one). Oracle:
/// specification (ISO 32000-2 section 7.3.3: an integer is written
/// without a point; a reader that takes a real for it says so, of the
/// object that held it).
#[test]
fn a_real_read_where_an_integer_is_required_is_said() {
    let document = document(
        &[
            (4, b"<< /N 2 >>"),
            (5, b"<< /N 2.0 >>"),
            (6, b"<< /N 2.5 /M 3 >>"),
        ],
        Limits::DEFAULT,
    );
    let number = |object| {
        document
            .cross_reference()
            .get::<Dictionary<'_>>(identifier(object))
            .and_then(|dictionary| dictionary.get::<i64>(b"N"))
    };
    assert_eq!(number(4), Some(2));
    assert_eq!(number(5), Some(2));
    assert_eq!(number(6), Some(2));
    let real: Vec<_> = document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::IntegerFromReal)
        .map(|diagnostic| (diagnostic.object, diagnostic.offset))
        .collect();
    assert_eq!(
        real,
        [(Some(identifier(5)), None), (Some(identifier(6)), None)]
    );
    let as_real = document
        .cross_reference()
        .get::<Dictionary<'_>>(identifier(6))
        .and_then(|dictionary| dictionary.get::<f64>(b"N"));
    assert_eq!(as_real, Some(2.5));
}

/// Verifies: REQ-PDF-1. Technique: decision table (`/F` and `/Filter` in
/// a stream's dictionary and in an inline image's, each alone and both).
/// Oracle: specification (ISO 32000-2 section 7.3.8.2: a stream's `/F`
/// names an external file; section 8.9.7, Table 91: the abbreviations
/// stand for the full names in an inline image's dictionary alone, and
/// where both stand there, the abbreviation is read, as
/// hayro-syntax pull request 2180 reads it).
#[test]
fn f_is_a_filter_in_an_inline_image_alone() {
    let document = document(
        &[
            (4, b"<< /F /AHx /Length 3 >>\nstream\n0A>\nendstream"),
            (
                5,
                b"<< /F (data.bin) /Filter /AHx /Length 3 >>\nstream\n0A>\nendstream",
            ),
        ],
        Limits::DEFAULT,
    );
    let filters = |number| {
        document
            .cross_reference()
            .get::<Stream<'_>>(identifier(number))
            .expect("a stream")
            .filters()
            .collect::<Vec<_>>()
    };
    assert_eq!(filters(4), []);
    assert_eq!(filters(5), [Filter::AsciiHex]);
    let stream = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(4))
        .expect("a stream");
    assert_eq!(stream.decode(document.context(), None).bytes(), b"0A>");
    assert!(codes(&document).contains(&Code::StreamFileIgnored));
    let context = context(Limits::DEFAULT);
    let inline = |bytes: &[u8]| {
        let (dictionary, _) = Dictionary::read_inline(bytes, &context).expect("a dictionary");
        dictionary
            .get::<Name<'_>>(FILTER)
            .map(|name| name.as_ref().to_vec())
    };
    assert_eq!(inline(b"/F /AHx ID"), Some(b"AHx".to_vec()));
    assert_eq!(inline(b"/Filter /A85 ID"), Some(b"A85".to_vec()));
    assert_eq!(inline(b"/Filter /A85 /F /AHx ID"), Some(b"AHx".to_vec()));
    assert_eq!(inline(b"/F /AHx /Filter /A85 ID"), Some(b"AHx".to_vec()));
}
