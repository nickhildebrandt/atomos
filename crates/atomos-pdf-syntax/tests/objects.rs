// SPDX-License-Identifier: Apache-2.0

//! The lexer and the objects of ISO 32000-2 sections 7.2 and 7.3, read
//! through the public API: every object form at its boundaries, the white
//! space and comments between tokens, the leniencies the reading names,
//! the nesting bound with its diagnostic, the dates of section 7.9.4; any
//! bytes read without a panic, and any object written as PDF text read
//! back as itself.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::{Code, Diagnostic};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::filter::Filter;
use atomos_pdf_syntax::object::keys::{FILTER, LENGTH, TYPE};
use atomos_pdf_syntax::object::{
    self, Array, DateTime, Dict, FromBytes, MaybeRef, Name, Null, Number, ObjRef, Object,
    ObjectIdentifier, Rect, Stream, dict_or_stream,
};
use proptest::prelude::{Just, Strategy, any, prop, prop_oneof, proptest};

use common::{Place, Writer, codes, id};

/// The object `bytes` hold; the test fails where they hold none.
fn read(bytes: &[u8]) -> Object<'_> {
    object::read(bytes).expect("an object")
}

/// The items of the array `bytes` hold, references unresolved.
fn items(bytes: &[u8]) -> Vec<MaybeRef<'_>> {
    Array::from_bytes(bytes)
        .expect("an array")
        .raw_iter()
        .collect()
}

/// The number `bytes` hold.
fn number(bytes: &[u8]) -> Number {
    Number::from_bytes(bytes).expect("a number")
}

/// The bytes of the string `bytes` hold.
fn string_value(bytes: &[u8]) -> Vec<u8> {
    object::String::from_bytes(bytes)
        .expect("a string")
        .as_bytes()
        .to_vec()
}

/// The value of the name `bytes` hold.
fn name(bytes: &[u8]) -> Vec<u8> {
    Name::from_bytes(bytes).expect("a name").to_vec()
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
    let data = document.xref().data();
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
        let array = Array::from_bytes(&bytes).expect("an array");
        assert_eq!(
            array.iter::<i32>().collect::<Vec<_>>(),
            [1, 2],
            "{white_space:#04x}"
        );
    }
    // A vertical tab is no white space: `1<VT>2` is one regular token,
    // which is no object and reads as null.
    assert_eq!(items(b"[1\x0b2]"), [MaybeRef::NotRef(Object::Null(Null))]);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 sections 7.2.3 and 7.2.4).
#[test]
fn every_end_of_line_form_ends_a_comment() {
    for comment in [&b"[1 %c\r2]"[..], b"[1 %c\n2]", b"[1 %c\r\n2]", b"[1%c\n2]"] {
        let array = Array::from_bytes(comment).expect("an array");
        assert_eq!(array.iter::<i32>().collect::<Vec<_>>(), [1, 2]);
    }
    // A comment that runs to the end of the data hides the bracket.
    assert_eq!(Array::from_bytes(b"[1 %c]"), None);
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.2.4: a comment is white space, except inside a
/// string).
#[test]
fn a_comment_counts_as_white_space_between_tokens() {
    let array = Array::from_bytes(b"[/A%comment\n/B (a%b)]").expect("an array");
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
        i32::from_bytes(b" \t%leading comment\r\n 17"),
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
            MaybeRef::NotRef(Object::Name(_)) => "name",
            MaybeRef::NotRef(Object::String(_)) => "string",
            MaybeRef::NotRef(Object::Array(_)) => "array",
            MaybeRef::NotRef(Object::Dict(_)) => "dict",
            MaybeRef::NotRef(Object::Number(_)) => "number",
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
    assert_eq!(bool::from_bytes(b"true]"), Some(true));
    assert_eq!(Null::from_bytes(b"null/"), Some(Null));
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.2.3: a keyword is a whole token).
#[test]
fn a_keyword_followed_by_a_regular_character_is_no_keyword() {
    assert_eq!(bool::from_bytes(b"trueabc"), None);
    assert_eq!(bool::from_bytes(b"falsetto"), None);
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
        assert_eq!(object::read(stray), Some(Object::Null(Null)), "{stray:?}");
    }
    assert_eq!(object::read(b">>"), None, "`>>` closes a dictionary");
    assert_eq!(object::read(b""), None);
    assert_eq!(object::read(b" % only a comment"), None);
    let read: Vec<i32> = Array::from_bytes(b"[1 ) 2 } { > 3 foo 4]")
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
/// after pdf.js issues 9252, 1753983 and 1953099).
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
    assert_eq!(Number::from_bytes(b"+abc"), None);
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
    let array = Array::from_bytes(b"[1-2 3]").expect("an array");
    assert_eq!(array.iter::<i32>().collect::<Vec<_>>(), [1, 3]);
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (Rust's integer ranges; a real converts by truncation).
#[test]
fn numbers_convert_to_each_type_within_its_range() {
    assert_eq!(u8::from_bytes(b"255"), Some(255));
    assert_eq!(u8::from_bytes(b"256"), None);
    assert_eq!(u16::from_bytes(b"65535"), Some(65535));
    assert_eq!(u16::from_bytes(b"65536"), None);
    assert_eq!(u32::from_bytes(b"4294967295"), Some(u32::MAX));
    assert_eq!(u32::from_bytes(b"-1"), None);
    assert_eq!(usize::from_bytes(b"7"), Some(7));
    assert_eq!(usize::from_bytes(b"-7"), None);
    assert_eq!(i32::from_bytes(b"-2147483648"), Some(i32::MIN));
    assert_eq!(i32::from_bytes(b"2147483648"), None);
    assert_eq!(i32::from_bytes(b"3.7"), Some(3));
    assert_eq!(i64::from_bytes(b"-3.7"), Some(-3));
    assert_eq!(f32::from_bytes(b"0.5"), Some(0.5));
    assert_eq!(f32::from_bytes(b"3"), Some(3.0));
    assert_eq!(f64::from_bytes(b"3"), Some(3.0));
    assert_eq!(Number::from_i32(-4).as_i64(), -4);
    assert_eq!(Number::from_f32(0.25).as_f64(), 0.25);
    assert_eq!(Number::ONE.as_f32(), 1.0);
    assert_eq!(Number::ZERO.to_string(), "0");
    assert_eq!(Number::from_f32(10.0).to_string(), "10.0");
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
    assert_eq!(object::String::from_bytes(b"(abc"), None);
    assert_eq!(object::String::from_bytes(b"(a (b)"), None);
    assert_eq!(object::String::from_bytes(br"(abc\)"), None);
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
    assert_eq!(object::String::from_bytes(b"<12x4>"), None);
    assert_eq!(object::String::from_bytes(b"<12"), None);
    assert_eq!(object::String::from_bytes(b"<"), None);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// invariant (strings compare, hash and show by their decoded bytes,
/// whatever their form).
#[test]
fn strings_compare_and_show_by_their_bytes() {
    let literal = object::String::from_bytes(b"(AB)").expect("a string");
    let hex = object::String::from_bytes(b"<4142>").expect("a string");
    assert_eq!(literal, hex);
    let set: HashSet<object::String<'_>> = [literal.clone(), hex].into_iter().collect();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&b"AB"[..]));
    assert_eq!(literal.to_string(), "\"AB\"");
    assert_eq!(format!("{literal:?}"), "[65, 66]");
    let binary = object::String::from_bytes(b"<00FF>").expect("a string");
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
    assert_eq!(Name::from_bytes(b"Name"), None, "no solidus, no name");
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.5: names compare by their
/// values, escapes decoded).
#[test]
fn names_compare_by_value_whatever_their_escapes() {
    let escaped = Name::from_bytes(b"/A#42").expect("a name");
    let plain = Name::from_bytes(b"/AB").expect("a name");
    assert_eq!(escaped, plain);
    assert_eq!(escaped, Name::new(b"AB"));
    assert!(Name::new(b"A") < plain);
    assert_eq!(
        plain.partial_cmp(&escaped),
        Some(core::cmp::Ordering::Equal)
    );
    let set: HashSet<Name<'_>> = [escaped.clone(), plain].into_iter().collect();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&b"AB"[..]));
    assert_eq!(escaped.to_string(), "/AB");
    assert_eq!(format!("{escaped:?}"), "\"AB\"");
    let binary = Name::from_bytes(b"/#FF").expect("a name");
    assert_eq!(binary.as_str(), "{non-utf-8 name}");
    assert_eq!(format!("{binary:?}"), "[255]");
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.3.6, its example).
#[test]
fn an_array_holds_objects_of_every_kind() {
    let array = Array::from_bytes(b"[549 3.25 false (Ralph) /SomeName [1] <</K 2>> null <41>]")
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
            .cast::<Dict<'_>>()
            .and_then(|dict| dict.get::<i32>("K")),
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
    assert_eq!(Array::from_bytes(b"[1 2"), None);
    assert_eq!(
        Array::from_bytes(b"[1 2 >> 3]"),
        None,
        "`>>` closes no array"
    );
    assert_eq!(Array::from_bytes(b"[(open]"), None);
    assert_eq!(Array::default().raw_iter().count(), 0);
}

/// Verifies: REQ-PDF-1. Technique: decision table. Oracle: specification
/// (the iterators' documentation: `iter` and `pairs` end at the first
/// mismatch, `filter_iter` leaves mismatches out).
#[test]
fn the_iterators_end_or_skip_at_another_kind() {
    let array = Array::from_bytes(b"[1 2 /x 3 4]").expect("an array");
    assert_eq!(array.iter::<i32>().collect::<Vec<_>>(), [1, 2]);
    assert_eq!(array.pairs::<i32>().collect::<Vec<_>>(), [(1, 2)]);
    assert_eq!(array.filter_iter::<i32>().collect::<Vec<_>>(), [1, 2, 3, 4]);
    let mut raw = array.raw_iter();
    assert_eq!(raw.next_as::<i32>(), Some(1));
    assert_eq!(raw.next_as::<Name<'_>>(), None, "2 is no name");
    assert_eq!(raw.next_as::<Name<'_>>().as_deref(), Some(&b"x"[..]));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (`Array`'s `Display`: its items in PDF syntax, single
/// spaces; its equality: by its bytes).
#[test]
fn an_array_shows_its_items_in_pdf_syntax() {
    let array = Array::from_bytes(b"[  34 % comment\n /Test  [1   2] 5 0 R]").expect("an array");
    assert_eq!(array.to_string(), "[34 /Test [1 2] 5 0 R]");
    assert_eq!(
        format!("{array:?}"),
        "[Number(Number(Integer(34))), Name(\"Test\"), Array([Number(Number(Integer(1))), Number(Number(Integer(2)))]), ObjRef { number: 5, generation: 0 }]"
    );
    let same = Array::from_bytes(b"[  34 % comment\n /Test  [1   2] 5 0 R]").expect("an array");
    assert_eq!(array, same);
    assert_ne!(
        array,
        Array::from_bytes(b"[34 /Test [1 2] 5 0 R]").expect("an array")
    );
}

/// Verifies: REQ-PDF-1. Technique: syntax testing. Oracle: specification
/// (ISO 32000-2 section 7.3.7, its example).
#[test]
fn a_dictionary_maps_names_to_objects() {
    let dict = Dict::from_bytes(
        b"<< /Type /Example\n/Subtype /DictionaryExample\n/Version 0.01\n/IntegerItem 12\n\
          /StringItem (a string)\n/Subdictionary << /Item1 0.4\n/Item2 true\n/LastItem (not !)\n\
          /VeryLastItem (OK)\n>>\n>>",
    )
    .expect("a dictionary");
    assert_eq!(dict.len(), 6);
    assert!(!dict.is_empty());
    assert_eq!(dict.get::<Name<'_>>(TYPE).as_deref(), Some(&b"Example"[..]));
    assert_eq!(dict.get::<f64>("Version"), Some(0.01));
    assert_eq!(dict.get::<i32>("IntegerItem"), Some(12));
    assert_eq!(
        dict.get::<object::String<'_>>("StringItem").as_deref(),
        Some(&b"a string"[..])
    );
    let inner = dict.get::<Dict<'_>>("Subdictionary").expect("a dictionary");
    assert_eq!(inner.get::<bool>("Item2"), Some(true));
    assert_eq!(inner.get::<i32>("Item2"), None);
    assert!(dict.contains_key("Subtype"));
    assert!(!dict.contains_key("Missing"));
    assert_eq!(dict.get::<Object<'_>>("Missing"), None);
    assert_eq!(dict.obj_id(), None);
    assert!(dict.data().starts_with(b"<< /Type") && dict.data().ends_with(b">>"));
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.7: a duplicate key's value is
/// undefined; this reading takes the first, the same on both sides of the
/// 16 keys at which the search turns to sorted keys).
#[test]
fn the_first_of_duplicate_keys_is_read_at_any_size() {
    let small = Dict::from_bytes(b"<< /A 1 /B 2 /A 3 >>").expect("a dictionary");
    assert_eq!(small.get::<i32>("A"), Some(1));
    assert_eq!(small.len(), 2);
    for keys in [15_usize, 16, 17, 40] {
        let mut text = String::from("<< /A 1 ");
        for key in 0..keys {
            write!(text, "/K{key} {key} ").expect("a string takes text");
        }
        text.push_str("/A 2 /K0 99 >>");
        let dict = Dict::from_bytes(text.as_bytes()).expect("a dictionary");
        assert_eq!(dict.get::<i32>("A"), Some(1), "{keys} keys");
        assert_eq!(dict.get::<i32>("K0"), Some(0), "{keys} keys");
        assert_eq!(
            dict.get::<i32>(format!("K{}", keys - 1)),
            Some(i32::try_from(keys - 1).expect("small"))
        );
        assert_eq!(dict.len(), keys + 1);
        assert_eq!(dict.keys().count(), keys + 1);
        assert_eq!(dict.entries().count(), keys + 1);
        assert!(!dict.contains_key("K99"));
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.7: a key without a value is no
/// entry; an entry whose value is null is as no entry to a caller).
#[test]
fn a_key_without_a_value_is_left_out() {
    let dict = Dict::from_bytes(b"<< /A 1 /B >>").expect("a dictionary");
    assert_eq!(dict.len(), 1);
    assert!(!dict.contains_key("B"));
    let null = Dict::from_bytes(b"<< /A null >>").expect("a dictionary");
    assert_eq!(null.get::<i32>("A"), None);
    assert_eq!(null.get::<Null>("A"), Some(Null));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (the garbage leniency of `Dict`'s documentation).
#[test]
fn an_object_where_a_key_belongs_is_skipped() {
    let dict = Dict::from_bytes(
        b"<< /ProcSet [/PDF /Text] /ExtGState << /GS2 14 0 R\n2000\n /GS3 15 0 R >> (x) /Last 1 ) ] >>",
    )
    .expect("a dictionary");
    let states = dict.get::<Dict<'_>>("ExtGState").expect("a dictionary");
    assert_eq!(states.get_ref("GS2"), Some(ObjRef::new(14, 0)));
    assert_eq!(states.get_ref("GS3"), Some(ObjRef::new(15, 0)));
    assert_eq!(states.get_ref("GS4"), None);
    assert_eq!(dict.get::<i32>("Last"), Some(1));
    assert_eq!(dict.len(), 3);
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.7: a dictionary ends at `>>`).
#[test]
fn a_dictionary_without_its_end_is_no_dictionary() {
    assert_eq!(Dict::from_bytes(b"<< /A 1"), None);
    assert_eq!(Dict::from_bytes(b"<< /A (x >>"), None);
    assert_eq!(Dict::from_bytes(b"<< /A [1 >>"), None);
    assert!(Dict::from_bytes(b"<<>>").expect("a dictionary").is_empty());
    assert!(
        Dict::from_bytes(b"<< %c\n >>")
            .expect("a dictionary")
            .is_empty()
    );
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (`Dict`'s `Display` and `entries`: sorted by key, single
/// spaces; its equality: by its bytes).
#[test]
fn a_dictionary_shows_its_entries_sorted_by_key() {
    let dict = Dict::from_bytes(b"<< /B [1   2] % comment\n /A << /X   true >> /C 4 0 R >>")
        .expect("a dictionary");
    assert_eq!(dict.to_string(), "<< /A << /X true >> /B [1 2] /C 4 0 R >>");
    assert_eq!(
        format!("{dict:?}"),
        "{\"A\": Dict({\"X\": Boolean(true)}), \"B\": Array([Number(Number(Integer(1))), Number(Number(Integer(2)))]), \"C\": ObjRef { number: 4, generation: 0 }}"
    );
    let keys: Vec<Vec<u8>> = dict.entries().map(|(key, _)| key.to_vec()).collect();
    assert_eq!(keys, [b"A".to_vec(), b"B".to_vec(), b"C".to_vec()]);
    assert_eq!(Dict::empty().to_string(), "<<>>");
    assert_eq!(Dict::empty().data(), b"");
    assert_eq!(Dict::empty(), Dict::default());
    assert_ne!(dict, Dict::empty());
    assert_eq!(
        dict.get_raw("C").as_ref().and_then(MaybeRef::as_obj_ref),
        Some(ObjRef::new(4, 0))
    );
    assert_eq!(
        dict.get_raw("B").as_ref().and_then(MaybeRef::as_obj_ref),
        None
    );
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 8.9.7: an inline image's dictionary
/// ends at `ID`; section 7.8.2: a content stream holds no references).
#[test]
fn an_inline_image_dictionary_ends_at_its_id_operator() {
    let bytes = b"/W 17 /H 17 /CS /RGB /BPC 8 /F [/A85 /LZW] /D [1 0 R] ID \x00\x01";
    let context = context(Limits::DEFAULT);
    let (dict, read) = Dict::read_inline(bytes, &context).expect("a dictionary");
    assert_eq!(dict.len(), 6);
    assert_eq!(read, bytes.len() - 3, "up to and including `ID`");
    assert_eq!(dict.get::<i32>("W"), Some(17));
    let decode = dict.get::<Array<'_>>("D").expect("an array");
    assert_eq!(
        decode.raw_iter().collect::<Vec<_>>(),
        [
            MaybeRef::NotRef(Object::Number(Number::from_i32(1))),
            MaybeRef::NotRef(Object::Number(Number::ZERO)),
            MaybeRef::NotRef(Object::Null(Null)),
        ],
        "two operands and the operator `R`"
    );
    assert_eq!(dict.get_ref("D"), None);
    assert_eq!(
        Dict::read_inline(b"/W 17 1 /H 2 ID ", &context).map(|(dict, _)| dict.len()),
        None,
        "only keys"
    );
    assert_eq!(Dict::read_inline(b"/W 17 /H 2", &context), None, "no `ID`");
    assert_eq!(
        Dict::read_inline(b"/W IDx ID ", &context).map(|(dict, _)| dict.len()),
        Some(1),
        "`IDx` is a value"
    );
    assert_eq!(
        Dict::read_inline(b"/W ID ", &context).map(|(dict, _)| dict.len()),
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
        let stream = Stream::from_bytes(bytes).expect("a stream");
        assert_eq!(stream.raw_data(), b"abcdefghij", "{bytes:?}");
    }
    let empty = Stream::from_bytes(b"<</Length 0>>stream\n\nendstream").expect("a stream");
    assert_eq!(empty.raw_data(), b"");
}

/// Verifies: REQ-PDF-1, REQ-PDF-2. Technique: boundary value analysis.
/// Oracle: specification (the `/Length` repair of `Stream`'s
/// documentation: one short is searched, one long believed where
/// `endstream` follows).
#[test]
fn a_stream_length_one_off_is_searched_or_believed() {
    let short =
        Stream::from_bytes(b"<< /Length 9 >> stream\nabcdefghij\nendstream").expect("a stream");
    assert_eq!(short.raw_data(), b"abcdefghij");
    let long =
        Stream::from_bytes(b"<< /Length 11 >> stream\nabcdefghij\nendstream").expect("a stream");
    assert_eq!(
        long.raw_data(),
        b"abcdefghij\n",
        "the marker is counted, as the length says"
    );
    let far =
        Stream::from_bytes(b"<< /Length 999 >> stream\nabcdefghij\r\nendstream").expect("a stream");
    assert_eq!(far.raw_data(), b"abcdefghij");
    let missing = Stream::from_bytes(b"<< >> stream\nabc\rendstream").expect("a stream");
    assert_eq!(missing.raw_data(), b"abc");
    let negative =
        Stream::from_bytes(b"<< /Length -3 >> stream\nabc\nendstream").expect("a stream");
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
    let short = document.xref().get::<Stream<'_>>(id(4)).expect("a stream");
    assert_eq!(short.raw_data(), b"abcdefghij");
    assert_eq!(short.obj_id(), Some(id(4)));
    let at = offset_in(&document, b"stream\nabcdefghij", 0) + 7;
    let kept = document.context().diagnostics().kept();
    assert!(
        kept.contains(&Diagnostic::new(Code::StreamLengthWrong).at(at).of(id(4))),
        "{kept:?}"
    );
    let indirect = document.xref().get::<Stream<'_>>(id(5)).expect("a stream");
    assert_eq!(indirect.raw_data(), b"abc");
    assert!(
        !kept
            .iter()
            .any(|diagnostic| diagnostic.object == Some(id(5)))
    );
    let unresolved = document.xref().get::<Stream<'_>>(id(7)).expect("a stream");
    assert_eq!(unresolved.raw_data(), b"xyz");
    assert!(codes(&document).contains(&Code::StreamLengthWrong));
    let detached =
        Stream::from_bytes(b"<< /Length 6 0 R >> stream\nabc\nendstream").expect("a stream");
    assert_eq!(detached.raw_data(), b"abc", "bytes alone resolve no length");
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: decision table. Oracle:
/// specification (the search's stops of `Stream`'s documentation:
/// `endstream`, `endobj`, or the next object's header).
#[test]
fn the_search_for_a_stream_end_stops_before_the_next_object() {
    let to_endobj = Stream::from_bytes(b"<< >> stream\nabc\r\nendobj 2 0 obj").expect("a stream");
    assert_eq!(to_endobj.raw_data(), b"abc");
    let past_names =
        Stream::from_bytes(b"<< >> stream\n/Xobj(obj)\x01 endstream").expect("a stream");
    assert_eq!(past_names.raw_data(), b"/Xobj(obj)\x01 ");
    let before_endobj =
        Stream::from_bytes(b"<< >> stream\nab\nendstream\nendobj").expect("a stream");
    assert_eq!(before_endobj.raw_data(), b"ab");
    assert_eq!(
        Stream::from_bytes(b"<< >> stream\nabc\n2 0 obj << >> endobj"),
        None,
        "no end before the next object"
    );
    assert_eq!(
        Stream::from_bytes(b"<< >> stream\nabc"),
        None,
        "no end at all"
    );
    assert_eq!(Stream::from_bytes(b"<< >> stream\nobjabc"), None);
    assert_eq!(Stream::from_bytes(b"<< >> stream\n"), None);
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.8.1: `stream` is followed by an
/// end-of-line marker; the leniencies of spaces before it and a lone CR).
#[test]
fn a_dictionary_is_a_stream_only_with_its_keyword_and_marker() {
    assert!(matches!(
        read(b"<< /Length 1 >> stream x endstream"),
        Object::Dict(_)
    ));
    assert!(matches!(
        read(b"<< /Length 1 >> streamx\nx endstream"),
        Object::Dict(_)
    ));
    assert!(matches!(
        read(b"<< /Length 1 >> %c\nstream\nx endstream"),
        Object::Stream(_)
    ));
    let outer = Dict::from_bytes(b"<< /A << /Length 3 >> stream\nabc\nendstream /B 1 >>")
        .expect("a dictionary");
    assert_eq!(
        outer.get::<Stream<'_>>("A"),
        None,
        "a direct dictionary is never a stream"
    );
    assert!(outer.get::<Dict<'_>>("A").is_some());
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
    let inline = Stream::new(
        b"41>",
        Dict::from_bytes(b"<< /F /AHx /DP << >> >>").expect("a dictionary"),
    );
    assert_eq!(inline.filters().collect::<Vec<_>>(), [Filter::AsciiHex]);
    assert_eq!(inline.decode(&context, None).bytes(), b"A");
    assert_eq!(inline.obj_id(), None);
    let chain = Stream::from_bytes(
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
        Dict::from_bytes(b"<< /Filter [/NoSuchDecode] >>").expect("a dictionary"),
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
        Dict::from_bytes(b"<< /Filter /NoSuchDecode >>").expect("a dictionary"),
    );
    assert_eq!(single_unknown.filters().collect::<Vec<_>>(), []);
    let external = Stream::new(
        b"z",
        Dict::from_bytes(b"<< /F (data.bin) /Filter /AHx >>").expect("a dictionary"),
    );
    assert_eq!(external.decode(&context, None).bytes(), b"z");
    assert!(context.diagnostics().contains(Code::ExternalStream));
    let plain = Stream::new(b"raw", Dict::empty());
    assert_eq!(plain.filters().collect::<Vec<_>>(), []);
    assert_eq!(plain.decode(&context, None).bytes(), b"raw");
    assert_eq!(plain.dict().get::<Object<'_>>(FILTER), None);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (`Stream`'s `Display`: the data's length; its equality:
/// by dictionary and data, as `dict_or_stream` gives them).
#[test]
fn a_stream_shows_and_compares_by_dictionary_and_data() {
    let stream = Stream::from_bytes(b"<< /Length 3 >> stream\nabc\nendstream").expect("a stream");
    assert_eq!(stream.to_string(), "Stream (len: 3)");
    assert_eq!(format!("{stream:?}"), "Stream (len: 3)");
    assert_eq!(stream.dict().get::<i32>(LENGTH), Some(3));
    let same = Stream::from_bytes(b"<< /Length 3 >> stream\r\nabc endstream").expect("a stream");
    assert_eq!(stream, same);
    let other = Stream::from_bytes(b"<< /Length 3 >> stream\nabd\nendstream").expect("a stream");
    assert_ne!(stream, other);
    let object = Object::Stream(stream.clone());
    let (dict, found) = dict_or_stream(&object).expect("a stream");
    assert_eq!(dict.get::<i32>(LENGTH), Some(3));
    assert_eq!(found, Some(&stream));
    let plain = Object::Dict(Dict::empty());
    assert!(matches!(dict_or_stream(&plain), Some((_, None))));
    assert!(dict_or_stream(&Object::Null(Null)).is_none());
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.3.10: `N G R`, object numbers 0,
/// 1 and the largest read, and one past it).
#[test]
fn a_reference_reads_as_its_two_numbers() {
    let read = items(
        b"[1 0 R 0 0 R 4294967295 65535 R 2147483648 2147483647\n%c\nR 4294967296 0 R 1 0 Rx]",
    );
    assert_eq!(read[0], MaybeRef::Ref(ObjRef::new(1, 0)));
    assert_eq!(read[1], MaybeRef::Ref(ObjRef::new(0, 0)));
    assert_eq!(read[2], MaybeRef::Ref(ObjRef::new(u32::MAX, 65535)));
    assert_eq!(read[3], MaybeRef::Ref(ObjRef::new(2_147_483_648, i32::MAX)));
    assert_eq!(
        read[4],
        MaybeRef::NotRef(Object::Number(number(b"4294967296"))),
        "past u32"
    );
    assert_eq!(read[5], MaybeRef::NotRef(Object::Number(Number::ZERO)));
    assert_eq!(read[6], MaybeRef::NotRef(Object::Null(Null)));
    assert_eq!(
        read[7],
        MaybeRef::NotRef(Object::Number(Number::ONE)),
        "`Rx` is no `R`"
    );
    assert_eq!(read.len(), 10);
    assert_eq!(ObjRef::new(34, 1).to_string(), "34 1 R");
    assert_eq!(read[0].to_string(), "1 0 R");
    assert_eq!(
        ObjectIdentifier::from(ObjRef::new(7, 2)),
        ObjectIdentifier::new(7, 2)
    );
    assert_eq!(ObjRef::from(ObjectIdentifier::new(7, 2)), ObjRef::new(7, 2));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.10: a reference to an object
/// that is not defined is a reference to the null object -- none to a
/// caller asking for a value; bytes alone resolve nothing).
#[test]
fn a_reference_without_its_object_resolves_to_nothing() {
    let array = Array::from_bytes(b"[1 0 R 2]").expect("an array");
    assert_eq!(array.iter::<Object<'_>>().count(), 0);
    assert_eq!(array.filter_iter::<i32>().collect::<Vec<_>>(), [2]);
    let document = document(
        &[
            (4, b"<< /A 99 0 R /B 5 0 R /C [5 0 R 99 0 R] >>"),
            (5, b"42"),
        ],
        Limits::DEFAULT,
    );
    let dict = document
        .xref()
        .get::<Dict<'_>>(id(4))
        .expect("a dictionary");
    assert_eq!(dict.obj_id(), Some(id(4)));
    assert_eq!(dict.get::<Object<'_>>("A"), None);
    assert_eq!(dict.get_ref("A"), Some(ObjRef::new(99, 0)));
    assert_eq!(dict.get::<i32>("B"), Some(42));
    let resolved = dict.get::<Array<'_>>("C").expect("an array");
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
            object::read(&nested_arrays(levels)).is_some(),
            read,
            "{levels} arrays"
        );
        assert_eq!(
            object::read(&nested_dicts(levels)).is_some(),
            read,
            "{levels} dictionaries"
        );
        let mixed = format!(
            "<</K {}0{}>>",
            "[".repeat(levels - 1),
            "]".repeat(levels - 1)
        );
        assert_eq!(
            object::read(mixed.as_bytes()).is_some(),
            read,
            "{levels} mixed"
        );
    }
    let bytes = nested_arrays(64);
    let deepest = Array::from_bytes(&bytes).expect("an array");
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
    assert_eq!(object::read(&nested_arrays(100_000)), None);
    assert_eq!(object::read(&nested_dicts(100_000)), None);
    assert_eq!(
        object::read(format!("[{}", "<<".repeat(100_000)).as_bytes()),
        None
    );
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: boundary value analysis.
/// Oracle: specification (`Limits::nesting` of the document's context,
/// and `Code::NestingTooDeep` with the innermost container's offset).
#[test]
fn nesting_past_the_documents_limit_is_said_with_its_offset() {
    let three = Limits {
        nesting: 3,
        ..Limits::DEFAULT
    };
    let document = document(
        &[
            (4, b"[[[1]]]"),
            (5, b"[[[[1]]]]"),
            (6, b"<< /A [[0]] >>"),
            (7, b"<< /A [[[0]]] >>"),
        ],
        three,
    );
    assert!(document.xref().get::<Array<'_>>(id(4)).is_some());
    assert!(document.xref().get::<Dict<'_>>(id(6)).is_some());
    assert!(
        !document
            .context()
            .diagnostics()
            .contains(Code::NestingTooDeep)
    );
    assert!(document.xref().get::<Array<'_>>(id(5)).is_none());
    assert!(document.xref().get::<Dict<'_>>(id(7)).is_none());
    let kept = document.context().diagnostics().kept();
    let fourth = offset_in(&document, b"[[[[1]]]]", 0) + 3;
    assert!(
        kept.contains(&Diagnostic::new(Code::NestingTooDeep).at(fourth).of(id(5))),
        "{kept:?}"
    );
    let in_dict = offset_in(&document, b"[[[0]]]", 0) + 2;
    assert!(
        kept.contains(&Diagnostic::new(Code::NestingTooDeep).at(in_dict).of(id(7))),
        "{kept:?}"
    );
    let default = document_with_default_nesting();
    assert!(default.xref().get::<Array<'_>>(id(4)).is_some());
    assert!(default.xref().get::<Array<'_>>(id(5)).is_none());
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
    let limits = Limits {
        nesting: 3,
        ..Limits::DEFAULT
    };
    let document = Document::read(writer.finish(), context(limits)).expect("a document");
    assert_eq!(
        document
            .xref()
            .get::<Array<'_>>(id(5))
            .map(|array| array.to_string()),
        Some("[[1]]".to_owned())
    );
    assert!(document.xref().get::<Array<'_>>(id(4)).is_none());
    let kept = document.context().diagnostics().kept();
    assert!(
        kept.contains(&Diagnostic::new(Code::NestingTooDeep).of(id(4))),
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
        assert_eq!(DateTime::read(text), Some(expected), "{text:?}");
    }
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.9.4: each field's range; the
/// prefix and the year required).
#[test]
fn a_date_field_out_of_its_range_is_no_date() {
    for text in [
        &b"D:20231301"[..],
        b"D:20230001",
        b"D:20231232",
        b"D:20231200",
        b"D:2023122524",
        b"D:202312252360",
        b"D:20231225235960",
        b"D:20231225235959+24'00",
        b"D:20231225235959+23'60",
        b"D:20231225235959+2",
        b"D:202",
        b"D:abcd",
        b"2023",
        b"",
    ] {
        assert_eq!(DateTime::read(text), None, "{text:?}");
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.9.5: a rectangle from any two
/// diagonally opposite corners).
#[test]
fn a_rectangle_is_normalised_from_any_two_corners() {
    let rect = Rect::from_bytes(b"[612 792 0 0]").expect("a rectangle");
    assert_eq!(rect, Rect::new(0.0, 0.0, 612.0, 792.0));
    assert_eq!(rect.width(), 612.0);
    assert_eq!(rect.height(), 792.0);
    assert_eq!(
        Rect::from_bytes(b"[0 0 1 1 5]"),
        Some(Rect::new(0.0, 0.0, 1.0, 1.0))
    );
    assert_eq!(Rect::from_bytes(b"[0 0 1]"), None);
    assert_eq!(Rect::from_bytes(b"(0 0 1 1)"), None);
    let overlap = Rect::new(0.0, 0.0, 10.0, 10.0).intersect(Rect::new(5.0, 5.0, 20.0, 20.0));
    assert_eq!(overlap, Rect::new(5.0, 5.0, 10.0, 10.0));
    let apart = Rect::new(0.0, 0.0, 1.0, 1.0).intersect(Rect::new(5.0, 5.0, 6.0, 6.0));
    assert_eq!(apart, Rect::new(5.0, 5.0, 5.0, 5.0));
    assert_eq!(Rect::ZERO.width(), 0.0);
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
            object.clone().cast::<Dict<'_>>().is_some(),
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
        <[f32; 4]>::from_bytes(b"[1 2 3 4]"),
        Some([1.0, 2.0, 3.0, 4.0])
    );
    assert_eq!(<[f32; 4]>::from_bytes(b"[1 2 3]"), None);
    assert_eq!(<[f32; 4]>::from_bytes(b"[1 2 3 4 5]"), None);
    assert_eq!(<[f32; 4]>::from_bytes(b"1"), None);
    assert_eq!(Vec::<i32>::from_bytes(b"[1 2 /x 3]"), Some(vec![1, 2]));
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
    assert_eq!(MaybeRef::NotRef(Object::Null(Null)).to_string(), "null");
    assert_eq!(
        format!("{:?}", MaybeRef::NotRef(Object::Null(Null))),
        "Null(Null)"
    );
    assert_eq!(MaybeRef::NotRef(Object::Null(Null)).as_obj_ref(), None);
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
    Dict(BTreeMap<Vec<u8>, Tree>),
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
                .prop_map(Tree::Dict),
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
        Tree::Dict(entries) => {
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
    let direct = |item: MaybeRef<'_>| match item {
        MaybeRef::NotRef(object) => tree(object),
        MaybeRef::Ref(reference) => Tree::String(reference.to_string().into_bytes()),
    };
    match object {
        Object::Null(_) => Tree::Null,
        Object::Boolean(value) => Tree::Boolean(value),
        Object::Number(value) if value.is_integer() => Tree::Integer(value.as_i64()),
        Object::Number(value) => Tree::Real(value.as_f64()),
        Object::String(value) => Tree::String(value.as_bytes().to_vec()),
        Object::Name(value) => Tree::Name(value.to_vec()),
        Object::Array(array) => Tree::Array(array.raw_iter().map(direct).collect()),
        Object::Dict(dict) => Tree::Dict(
            dict.entries()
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
    let direct = |item: MaybeRef<'_>| match item {
        MaybeRef::NotRef(object) => walk(&object),
        MaybeRef::Ref(_) => 0,
    };
    match object {
        Object::Array(array) => 1 + array.raw_iter().map(direct).max().unwrap_or(0),
        Object::Dict(dict) => {
            1 + dict
                .entries()
                .map(|(_, value)| direct(value))
                .max()
                .unwrap_or(0)
        }
        Object::Stream(stream) => walk(&Object::Dict(stream.dict().clone())),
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
            if let Some(object) = object::read(bytes) {
                assert!(walk(&object) <= Limits::DEFAULT.nesting);
            }
            let context = context(Limits::DEFAULT);
            if let Some((dict, read)) = Dict::read_inline(bytes, &context) {
                assert!(read <= bytes.len());
                assert!(walk(&Object::Dict(dict)) <= Limits::DEFAULT.nesting);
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
        assert_eq!(read, Some(written), "{}", String::from_utf8_lossy(&bytes));
    }
}
