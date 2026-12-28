// SPDX-License-Identifier: MIT OR Apache-2.0

//! The canonical form held to RFC 8785's rules, to the properties the
//! scheme promises -- one text for one value, and only that text read back
//! -- and to each refusal of the reader, by its cause and the byte it names.
//!
//! The oracle is the specification: two examples of the subset's own, each
//! an input spaced and unsorted and the canonical text RFC 8785's rules
//! give it -- one of member order by UTF-16 code units (section 3.2.3),
//! across a surrogate pair, a C1 control and a letter above the surrogates,
//! and one of every escape a string is written with, and the literals
//! (section 3.2.2). The inputs are read by the unchanged `serde_json`, so
//! that the oracle needs nothing of this crate's reader.
//!
//! Firefox's canonical form, `canonical::to_ascii_string`, the text
//! Mozilla's content signatures are taken over, is held to the cases of the
//! serializer Mozilla's server signs the same text by (canonicaljson-rs,
//! with its full example in `tests/fixtures/canonicaljson-rs/`), and to
//! RFC 8785's form for every text that is printable ASCII; the cases of
//! Firefox's own test are held where the signatures are checked,
//! `atomos-feeds`' `tests/remote_settings.rs`.
//!
//! The repository's text is held to ASCII letters (CONTRIBUTING §1), so
//! what is not ASCII is escaped where it is kept: in the inputs by JSON's
//! own `\u` escapes, and in the outputs by Rust's `\u{..}`.

mod common;

use std::collections::BTreeMap;

use atomos_json::Category;
use atomos_json::canonical::{self, DEPTH, EXACT, Error, Inexact, Integer};
use atomos_json::{Map, Number, Value};
use atomos_testkit::timeout::Timeout;
use atomos_text_location::Location;
use proptest::prelude::{Just, Strategy, any, prop, prop_oneof, proptest};

/// The subset's own examples of RFC 8785's rules: each one's name, its
/// input, spaced and unsorted, and the canonical text the RFC's rules give
/// it.
const CASES: [(&str, &str, &str); 2] = [
    (
        "names sorted by their UTF-16 code units (section 3.2.3)",
        concat!(
            "{\n",
            "  \"\\ufb01\": \"Ligature fi\",\n",
            "  \"a\": \"Small A\",\n",
            "  \"\\u2603\": \"Snowman\",\n",
            "  \"\\t\": \"Tab\",\n",
            "  \"\\ud83c\\udf33\": \"Tree\",\n",
            "  \"Z\": \"Capital Z\",\n",
            "  \"\\u00e9t\\u00e9\": \"Summer\",\n",
            "  \"2\": \"Two\",\n",
            "  \"\\u0085\": \"Next Line\"\n",
            "}\n",
        ),
        concat!(
            "{\"\\t\":\"Tab\",\"2\":\"Two\",\"Z\":\"Capital Z\",\"a\":\"Small A\",",
            "\"\u{85}\":\"Next Line\",\"\u{e9}t\u{e9}\":\"Summer\",\"\u{2603}\":\"Snowman\",",
            "\"\u{1f333}\":\"Tree\",\"\u{fb01}\":\"Ligature fi\"}",
        ),
    ),
    (
        "every escape of a string, and the literals (section 3.2.2)",
        concat!(
            "{\n",
            "  \"text\": \"\\u00a3\\u0007\\u001F\\u0008\\u000C\\u000a\\u000D\\u0009",
            "x\\u0079\\u0022\\u005c\\\\\\\"\\/z\",\n",
            "  \"flags\": [true, null, false]\n",
            "}\n",
        ),
        concat!(
            "{\"flags\":[true,null,false],",
            "\"text\":\"\u{a3}\\u0007\\u001f\\b\\f\\n\\r\\txy\\\"\\\\\\\\\\\"/z\"}",
        ),
    ),
];

/// The value the unchanged `serde_json` reads `input` as, as this crate's
/// value.
fn read_by_another(input: &[u8]) -> Value {
    let read: serde_json::Value =
        serde_json::from_slice(input).expect("the oracle's input is JSON");
    converted(&read)
}

/// `value` as this crate's value.
fn converted(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(truth) => Value::Bool(*truth),
        serde_json::Value::Number(number) => Value::from(
            number
                .as_i64()
                .and_then(|integer| Integer::new(integer).ok())
                .expect("the subset's numbers are exact integers"),
        ),
        serde_json::Value::String(text) => Value::String(text.clone()),
        serde_json::Value::Array(items) => Value::Array(items.iter().map(converted).collect()),
        serde_json::Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|(name, member)| (name.clone(), converted(member)))
                .collect(),
        ),
    }
}

/// The SHA-256 of `bytes`, in hexadecimal.
fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// The canonical text of `value`, which has one.
fn written<T: serde::Serialize>(value: &T) -> String {
    canonical::to_string(value).expect("canonical")
}

/// `input` read as canonical JSON of any value.
fn read(input: &[u8]) -> Result<Value, Error> {
    canonical::from_slice(input)
}

/// Verifies: REQ-DOCUMENT-1. Technique: differential. Oracle: specification.
#[test]
fn every_example_is_written_as_its_canonical_text() {
    for (name, input, canonical_text) in CASES {
        let value = read_by_another(input.as_bytes());
        assert_eq!(written(&value), canonical_text, "{name}");
        assert_eq!(
            canonical::to_vec(&value).ok().as_deref(),
            Some(canonical_text.as_bytes()),
            "{name}"
        );
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: differential. Oracle: specification.
#[test]
fn every_canonical_text_is_read_back_and_every_input_refused_for_its_white_space() {
    for (name, input, canonical_text) in CASES {
        let read = read(canonical_text.as_bytes()).expect("the canonical text is canonical");
        assert_eq!(read, read_by_another(input.as_bytes()), "{name}");
        // Each input begins with its brace and a line end.
        assert!(
            matches!(self::read(input.as_bytes()), Err(Error::Space { at }) if at.offset() == 1),
            "{name}: the input, spaced and unsorted, is JSON but not canonical"
        );
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
#[test]
fn the_first_example_s_names_are_sorted_by_their_utf16_code_units() {
    // RFC 8785 3.2.3: the members sorted by their names' UTF-16 code
    // units, the first example's nine names in the order its input has.
    let names = [
        "\u{fb01}",
        "a",
        "\u{2603}",
        "\t",
        "\u{1f333}",
        "Z",
        "\u{e9}t\u{e9}",
        "2",
        "\u{85}",
    ];
    let value = Value::Object(
        names
            .iter()
            .map(|name| ((*name).to_owned(), Value::Null))
            .collect(),
    );
    assert_eq!(
        written(&value),
        "{\"\\t\":null,\"2\":null,\"Z\":null,\"a\":null,\"\u{85}\":null,\
         \"\u{e9}t\u{e9}\":null,\"\u{2603}\":null,\"\u{1f333}\":null,\"\u{fb01}\":null}"
    );
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
#[test]
fn members_are_sorted_by_their_utf16_code_units_not_their_bytes() {
    // U+FB33 is above U+1F600 in UTF-8 and below it in UTF-16, whose
    // surrogates start at 0xD800 (RFC 8785 3.2.3).
    let value = atomos_json::json!({"\u{fb33}": 1, "\u{1f600}": 2});
    assert_eq!(written(&value), "{\"\u{1f600}\":2,\"\u{fb33}\":1}");
    assert!(matches!(
        read("{\"\u{fb33}\":1,\"\u{1f600}\":2}".as_bytes()),
        Err(Error::NotCanonical { at }) if at.offset() == 2
    ));
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition, boundary. Oracle: specification.
#[test]
fn control_characters_are_escaped_as_json_stringify_escapes_them() {
    let value = Value::from("\u{8}\t\n\u{c}\r\u{1}\u{1f}\"\\/\u{7f}\u{2028}");
    let text = "\"\\b\\t\\n\\f\\r\\u0001\\u001f\\\"\\\\/\u{7f}\u{2028}\"";
    assert_eq!(written(&value), text);
    assert_eq!(read(text.as_bytes()).ok(), Some(value));
    // Each short escape is read as the character it is written for.
    let short = b"\"\\\"\\\\\\b\\f\\n\\r\\t\"";
    assert_eq!(read(short).ok(), Some(Value::from("\"\\\u{8}\u{c}\n\r\t")));
}

/// Verifies: REQ-DOCUMENT-1. Technique: boundary. Oracle: specification.
#[test]
fn an_integer_at_the_exact_bound_is_kept_and_one_beyond_refused() {
    assert_eq!(Integer::new(EXACT).map(Integer::value), Ok(EXACT));
    assert_eq!(Integer::new(-EXACT).map(Integer::value), Ok(-EXACT));
    assert_eq!(Integer::new(EXACT + 1), Err(Inexact { value: EXACT + 1 }));
    assert!(Integer::new(-EXACT - 1).is_err());
    assert_eq!(
        (Integer::MIN.value(), Integer::MAX.value()),
        (-EXACT, EXACT)
    );
    assert_eq!(Integer::from(7_u32).value(), 7);
    assert_eq!(Integer::from(7_u8).value(), 7);
    assert_eq!(Value::from(Integer::MAX), Value::from(EXACT));
    assert_eq!(read(b"9007199254740991").ok(), Some(Value::from(EXACT)));
    assert_eq!(read(b"-9007199254740991").ok(), Some(Value::from(-EXACT)));
    for (input, offset) in [
        (&b"9007199254740992"[..], 0),
        (b"-9007199254740992", 0),
        (b"[1,99999999999999999999]", 3),
        (b"18446744073709551615", 0),
    ] {
        assert!(
            matches!(read(input), Err(Error::Inexact { at }) if at.offset() == offset),
            "{}",
            String::from_utf8_lossy(input)
        );
    }
    assert_eq!(
        canonical::from_slice::<Integer>(b"-12")
            .map(Integer::value)
            .ok(),
        Some(-12)
    );
    assert_eq!(written(&Integer::MIN), "-9007199254740991");
    // Read by the crate's own reader, which holds no bound, the integer
    // holds its own, and says the integer read by its kind alone.
    let beyond = atomos_json::from_str::<Integer>("9007199254740992").expect_err("beyond");
    assert_eq!(
        atomos_error::said(&beyond),
        "invalid value: an integer, expected an integer JSON carries exactly, +/-(2^53 - 1) \
         (RFC 7493 2.2)"
    );
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
#[test]
fn a_number_with_a_fraction_or_an_exponent_is_refused_where_it_begins() {
    for (input, offset) in [
        (&b"1.0"[..], 0),
        (b"1e3", 0),
        (b"1E3", 0),
        (b"-0.5", 0),
        (b"[1,2.5]", 3),
        (b"{\"a\":-1e-7}", 5),
        // On the third line: the reader's line and column, as a byte.
        (b"[\n\n1.5]", 3),
        // A line's end after the number: the reader stands at the number.
        (b"[1.5\n]", 1),
        // Refused before the byte beyond UTF-8 after it is read: placed in
        // the text up to that byte.
        (b"[1.5,\"\xff\"]", 1),
    ] {
        assert!(
            matches!(read(input), Err(Error::Fraction { at }) if at.offset() == offset),
            "{}: {:?}",
            String::from_utf8_lossy(input),
            read(input)
        );
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
#[test]
fn json_that_is_not_canonical_is_refused_at_its_first_difference() {
    for (input, offset) in [
        (&b"{\"b\":1,\"a\":2}"[..], 2),
        (b"\"\\u0041\"", 1),
        (b"\"a\\/b\"", 2),
        (b"-0", 0),
        (b"[0,-0]", 3),
    ] {
        assert!(
            matches!(read(input), Err(Error::NotCanonical { at }) if at.offset() == offset),
            "{}: {:?}",
            String::from_utf8_lossy(input),
            read(input)
        );
    }
    for (input, offset) in [(&b"[1, 2]"[..], 3), (b" 1", 0), (b"1\n", 1), (b"{ }", 1)] {
        assert!(
            matches!(read(input), Err(Error::Space { at }) if at.offset() == offset),
            "{}: {:?}",
            String::from_utf8_lossy(input),
            read(input)
        );
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
/// A member named twice is refused where the second name begins, its
/// quotation mark: after a reverse solidus escaped or a quotation mark
/// escaped in it, after white space before its colon, deep in the text --
/// by its place alone, never by the name read (C-SECRET-1).
#[test]
fn a_member_named_twice_is_refused_where_its_second_name_begins() {
    for (input, offset) in [
        (&b"{\"a\":1,\"a\":1}"[..], 7),
        (b"{\"a\":1,\"a\" :2}", 7),
        (b"{\"a\\\"\":1,\"a\\\"\":2}", 9),
        (b"{\"\\\\\":1,\"\\\\\":2}", 8),
        (b"[{\"x\":{\"b\":1,\"b\":2}}]", 13),
        (b"{\"a\":1,\n\"a\":2}", 8),
    ] {
        let refused = read(input);
        assert!(
            matches!(&refused, Err(Error::Twice { at }) if at.offset() == offset),
            "{}: {refused:?}",
            String::from_utf8_lossy(input)
        );
    }
    let refused = read(b"{\"hunter2secret\":1,\"hunter2secret\":2}")
        .map(drop)
        .expect_err("a member named twice");
    assert_eq!(
        refused.to_string(),
        "at line 1, column 20: a member's name is written twice in its object"
    );
    assert!(!format!("{refused:?}").contains("hunter2"), "{refused:?}");
}

/// Verifies: REQ-DOCUMENT-1. Technique: boundary. Oracle: specification.
/// A name of a long run of reverse solidi named twice is refused within the
/// bound of an answer: the second name's place is found in one pass back,
/// a run of solidi counted before a quotation mark alone, never once per
/// byte (two million bytes of name cost 10^12 steps counted per byte, the
/// review's finding 1).
#[test]
fn a_long_name_named_twice_is_refused_in_one_pass() {
    const SOLIDI: usize = 1_000_000;
    let name = "\\\\".repeat(SOLIDI);
    let input = format!("{{\"{name}\":1,\"{name}\":2}}");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(read(input.as_bytes()));
    });
    let refused = receiver
        .recv_timeout(Timeout::Answer.duration())
        .expect("refused within the bound of an answer");
    let Err(Error::Twice { at }) = refused else {
        panic!("not refused as a member named twice");
    };
    // `{`, the first name's quotation marks, its escaped solidi, `:1,`.
    assert_eq!(at.offset(), 2 * SOLIDI + 6);
    let column = u64::try_from(2 * SOLIDI + 7).expect("a column");
    assert_eq!((at.line(), at.column()), (1, column));
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
/// A `Serialize` that writes a member twice -- by hand, or a field beside a
/// flattened map that names it too -- is refused when written, as the
/// reader refuses the text (RFC 8785 §3.1), never kept with its last value:
/// the text signed is the value given. A value of it keeps the last, as
/// `serde_json` makes one.
#[test]
fn a_member_written_twice_is_refused_when_written() {
    /// A map whose member `a` is written twice.
    struct Twice;

    impl serde::Serialize for Twice {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeMap as _;
            let mut map = serializer.serialize_map(Some(2))?;
            map.serialize_entry("a", &1)?;
            map.serialize_entry("a", &2)?;
            map.end()
        }
    }

    /// A field beside a flattened map.
    #[derive(serde::Serialize)]
    struct Flat {
        /// Named by the map too.
        a: u8,
        /// The rest.
        #[serde(flatten)]
        rest: BTreeMap<String, u8>,
    }

    let refused = canonical::to_string(&Twice).expect_err("written twice");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("the member \"a\" is written twice in its object"),
        "{said}"
    );
    let flat = Flat {
        a: 1,
        rest: BTreeMap::from([("a".to_owned(), 2)]),
    };
    assert!(canonical::to_string(&flat).is_err());
    assert_eq!(
        canonical::to_string(&Flat {
            a: 1,
            rest: BTreeMap::from([("b".to_owned(), 2)]),
        })
        .expect("written once each"),
        "{\"a\":1,\"b\":2}"
    );
    assert_eq!(
        atomos_json::to_value(&Twice).expect("a value"),
        atomos_json::json!({"a": 2})
    );
}

/// Verifies: REQ-DOCUMENT-1. Technique: boundary. Oracle: specification.
/// Arrays and objects nest to the bound and no deeper, an empty one too,
/// and the refusal names the bracket that is one too deep, past any
/// bracket a string holds.
#[test]
fn nesting_deeper_than_the_bound_is_refused_at_the_bracket_too_deep() {
    let arrays = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(read(arrays(DEPTH).as_bytes()).is_ok());
    assert!(matches!(
        read(arrays(DEPTH + 1).as_bytes()),
        Err(Error::Deep { at: Some(at) }) if at.offset() == DEPTH
    ));
    let objects = |depth: usize, inner: &str| {
        format!("{}{inner}{}", "{\"a\":".repeat(depth), "}".repeat(depth))
    };
    assert!(read(objects(DEPTH, "1").as_bytes()).is_ok());
    for inner in ["1", "{}"] {
        let deep = if inner == "1" {
            objects(DEPTH + 1, inner)
        } else {
            objects(DEPTH, inner)
        };
        assert!(
            matches!(read(deep.as_bytes()), Err(Error::Deep { at: Some(at) }) if at.offset() == 5 * DEPTH),
            "{inner}: {:?}",
            read(deep.as_bytes())
        );
    }
    // An array closed before does not count.
    let after = format!("[[],{}]", arrays(DEPTH));
    assert!(matches!(
        read(after.as_bytes()),
        Err(Error::Deep { at: Some(at) }) if at.offset() == DEPTH + 3
    ));
    let strung = format!("[\"\\\"[{{\",{}]", arrays(DEPTH));
    assert!(matches!(
        read(strung.as_bytes()),
        Err(Error::Deep { at: Some(at) }) if at.offset() == DEPTH + 7
    ));
}

/// Requirement: archreview-r150 R150-9 (b), R96-9 and M3.104 -- the
/// canonical writer writes what the canonical reader reads and refuses
/// what it refuses: arrays and objects nested to [`DEPTH`] are written and
/// read back; one level more is refused with the reader's own refusal,
/// [`Error::Deep`], which has no place in a value, however deep the value
/// nests -- past the plain bound of 128 levels too, and at 100,000, which
/// no stack would write by recursion. Technique: boundary values, 64, 65,
/// 127, 128 and 100,000 levels, of arrays and of objects, by both
/// canonical writers. Oracle: the canonical reader's refusals of the same
/// nesting as text.
#[test]
fn the_canonical_writer_refuses_the_nesting_its_reader_refuses() {
    /// A canonical writer of a value.
    type Writer = fn(&Value) -> Result<String, Error>;
    let arrays: fn(usize) -> Value =
        |depth| (0..depth).fold(Value::from(1), |inner, _| Value::Array(vec![inner]));
    let objects: fn(usize) -> Value = |depth| {
        (0..depth).fold(Value::from(1), |inner, _| {
            Value::Object(std::iter::once(("a".to_owned(), inner)).collect())
        })
    };
    let writers: [Writer; 2] = [canonical::to_string, canonical::to_ascii_string];
    for nested in [arrays, objects] {
        for write in writers {
            let text = write(&nested(DEPTH)).unwrap();
            assert_eq!(read(text.as_bytes()).unwrap(), nested(DEPTH));
            for depth in [DEPTH + 1, 127, 128, 100_000] {
                let deep = nested(depth);
                let refused = write(&deep).unwrap_err();
                atomos_json::wiped(deep);
                assert!(
                    matches!(refused, Error::Deep { at: None }),
                    "{depth}: {refused:?}"
                );
                assert_eq!(
                    refused.to_string(),
                    "arrays and objects nested deeper than 64"
                );
            }
        }
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: syntax. Oracle: specification.
/// Bytes that are no JSON are refused as the crate's reader refuses them,
/// with its line and column.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn malformed_json_is_refused_as_the_reader_refuses_it() {
    for input in [
        &b""[..],
        b"[1,]",
        b"{\"a\" 1}",
        b"01",
        b"-",
        b"\"\x01\"",
        b"\"\\x\"",
        b"\"\\ud800\"",
        b"\"\\udc00\"",
        b"\"\\u12\"",
        b"\"open",
        b"\"\xff\"",
        b"nul",
        b"1 2",
        b"{1:2}",
        b"[1 2]",
        b"{\"a\":1]",
        b"\"\\",
        b"\"\\u00g1\"",
    ] {
        match read(input) {
            Err(Error::Json(refused)) => assert!(
                matches!(refused.classify(), Category::Syntax | Category::Eof),
                "{}: {refused}",
                String::from_utf8_lossy(input)
            ),
            other => panic!("{}: {other:?}", String::from_utf8_lossy(input)),
        }
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: relation.
#[test]
fn every_kind_of_value_is_read_back_from_its_canonical_text() {
    let value = atomos_json::json!({
        "array": [null, true, false],
        "empty": {},
        "integer": -12,
        "none": [],
        "text": "\u{1f600} \u{e9}\n",
    });
    let text = written(&value);
    assert_eq!(read(text.as_bytes()).ok(), Some(value));
}

/// A record its derived reader also takes as an array of its members.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Point {
    /// Its one member.
    x: i64,
}

/// A record of a fraction.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Ratio {
    /// The fraction, read from an integer.
    part: f64,
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
/// Canonical JSON of no value of the type, or of one in a form its writer
/// never writes, or of one its writer refuses, is refused for that.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn canonical_json_is_read_as_the_type_asked_for_and_as_its_text_alone() {
    assert_eq!(
        canonical::from_slice::<Point>(b"{\"x\":1}").ok(),
        Some(Point { x: 1 })
    );
    match canonical::from_slice::<String>(b"1") {
        Err(Error::Data(refused)) => {
            assert_eq!(refused.classify(), Category::Data, "{refused}");
            assert_eq!(refused.column(), 1, "{refused}");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        canonical::from_slice::<Point>(b"[1]"),
        Err(Error::OtherForm { at }) if at.offset() == 0
    ));
    // A type that reads an integer as a float has no canonical text of
    // it, said without the number read (C-SECRET-1).
    let unwritable = canonical::from_slice::<Ratio>(b"{\"part\":12345678}").expect_err("a float");
    assert!(matches!(unwritable, Error::Unwritable), "{unwritable:?}");
    assert!(!unwritable.to_string().contains("12345678"));
    assert!(!format!("{unwritable:?}").contains("12345678"));
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
/// A value with a number the form holds no text of, or a map whose keys
/// are no strings, has no canonical text.
#[test]
fn a_value_with_no_canonical_text_is_refused_when_written() {
    for number in [
        Number::from_f64(1.5).expect("finite"),
        Number::from(u64::MAX),
        Number::from(EXACT + 1),
    ] {
        let refused = canonical::to_string(&Value::Number(number.clone()));
        assert!(
            matches!(&refused, Err(Error::Number { number: said }) if *said == number),
            "{number}: {refused:?}"
        );
    }
    let keyed: BTreeMap<Vec<u8>, u8> = BTreeMap::from([(vec![1], 1)]);
    assert!(matches!(
        canonical::to_vec(&keyed),
        Err(Error::Json(refused)) if refused.to_string().contains("key must be a string")
    ));
    let nested = atomos_json::json!({"a": [1, {"b": 0.5}]});
    assert!(matches!(
        canonical::to_string(&nested),
        Err(Error::Number { .. })
    ));
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification
/// (RFC 8785 §3.2.2.3: NaN and the infinities have no text, and writing one
/// is an error). A float JSON has no number for is refused wherever it
/// stands -- alone, in an array, a tuple, a map, an option and each kind of
/// variant -- where `atomos_json::to_value` writes it as `null`.
#[test]
fn a_nan_or_an_infinity_is_refused_when_written() {
    #[derive(serde::Serialize)]
    enum Shape {
        Newtype(f64),
        Tuple(u8, f64),
        Record { size: f32 },
    }
    fn refused<T: serde::Serialize>(value: &T) -> bool {
        matches!(
            canonical::to_string(value),
            Err(Error::Json(refused)) if refused.to_string().contains("RFC 8785 3.2.2.3")
        )
    }
    for float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(refused(&float), "{float}");
        assert!(refused(&vec![float]), "{float}");
        assert!(refused(&(1, Some(float))), "{float}");
        assert!(refused(&BTreeMap::from([("a", float)])), "{float}");
        assert!(refused(&Shape::Newtype(float)), "{float}");
        assert!(refused(&Shape::Tuple(1, float)), "{float}");
        assert_eq!(atomos_json::to_value(float).ok(), Some(Value::Null));
    }
    for float in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        assert!(refused(&Shape::Record { size: float }), "{float}");
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
/// Each refusal says its cause and its place, the line and the column
/// (CONTRIBUTING §6, "A refusal names its place").
#[test]
fn each_refusal_says_its_cause_and_its_place() {
    let at = |column| Location::new(2, column, 10);
    for (refused, said) in [
        (
            Error::Fraction { at: at(3) },
            "at line 2, column 3: a number with a fraction or an exponent",
        ),
        (
            Error::Inexact { at: at(4) },
            "at line 2, column 4: an integer beyond those JSON carries exactly",
        ),
        (
            Error::Twice { at: at(5) },
            "at line 2, column 5: a member's name is written twice",
        ),
        (
            Error::Deep { at: Some(at(6)) },
            "at line 2, column 6: arrays and objects nested deeper than 64",
        ),
        (
            Error::Space { at: at(7) },
            "at line 2, column 7: white space, which canonical JSON has none of",
        ),
        (
            Error::NotCanonical { at: at(8) },
            "it differs from it at line 2, column 8",
        ),
        (
            Error::OtherForm { at: at(9) },
            "not the text the value read is written as: it differs from it at line 2, column 9",
        ),
        (
            Error::Unwritable,
            "the value read has no canonical text: the type asked for holds a number as one with \
             a fraction",
        ),
        (
            Error::Number {
                number: Number::from(u64::MAX),
            },
            "18446744073709551615 is no integer JSON carries exactly",
        ),
    ] {
        assert!(refused.to_string().contains(said), "{refused}");
    }
    let data = canonical::from_slice::<String>(b"1").expect_err("no string");
    assert_eq!(
        data.to_string(),
        "the canonical JSON is no value of the type asked for"
    );
    assert!(std::error::Error::source(&data).is_some());
}

/// The canonical text of `value` as Firefox writes it, which has one.
fn written_ascii<T: serde::Serialize>(value: &T) -> String {
    canonical::to_ascii_string(value).expect("canonical")
}

/// Verifies: REQ-SIGN-223. Technique: differential. Oracle: reference.
/// The text Mozilla's server signs is the text written here. The
/// remote-settings server's signer writes it by canonicaljson-rs
/// (`kinto_remote_settings/signer/serializer.py`, mozilla/remote-settings
/// 1ff84eedceaa of 2026-12-23, Apache-2.0); each case of that serializer's
/// own test (`src/ser.rs`'s `test_to_string`, mozilla-services/
/// canonicaljson-rs 8b4a6559dc1b of 2026-10-08, MIT) whose values are the
/// form's is written as it asserts -- its values and strings here, its
/// objects and lists below -- and, below too, its full example,
/// `testsuite/search-config-v2.json`, as its
/// `search-config-v2.canonical.json` (both in
/// `tests/fixtures/canonicaljson-rs/` with the project's licence; the
/// input written again with its letters beyond ASCII as JSON's escapes,
/// the same JSON value, its published file's SHA-256
/// `2a4313efd0582f1e9e487e32f970ecb49297a72a587d804e54ec5736865b9f29`).
/// A fraction the server writes as `2.31E1` where Firefox writes `23.1`:
/// no text of one verifies by the other, and the form refuses every one.
#[test]
fn the_remote_settings_server_s_values_and_strings_are_written_as_its_serializer_writes_them() {
    let cases = [
        (atomos_json::json!(null), "null"),
        (atomos_json::json!(true), "true"),
        (atomos_json::json!(false), "false"),
        (atomos_json::json!(0), "0"),
        (atomos_json::json!(123), "123"),
        (atomos_json::json!(-123), "-123"),
        (atomos_json::json!(23), "23"),
        (atomos_json::json!(2300), "2300"),
        (atomos_json::json!(""), r#""""#),
        (
            atomos_json::json!(" Preserve single quotes'in string"),
            r#"" Preserve single quotes'in string""#,
        ),
        (
            atomos_json::json!(" Escapes quotes \" "),
            r#"" Escapes quotes \" ""#,
        ),
        (atomos_json::json!("test"), r#""test""#),
        (atomos_json::json!("This\\and this"), r#""This\\and this""#),
        (
            atomos_json::json!("I \u{2764} testing"),
            r#""I \u2764 testing""#,
        ),
        (
            atomos_json::json!("This is a sentence.\n"),
            r#""This is a sentence.\n""#,
        ),
        (
            atomos_json::json!("This is a \t tab."),
            r#""This is a \t tab.""#,
        ),
        (
            atomos_json::json!("This is a \r carriage return char."),
            r#""This is a \r carriage return char.""#,
        ),
        (atomos_json::json!("image/jpeg"), r#""image/jpeg""#),
        (atomos_json::json!("image//jpeg"), r#""image//jpeg""#),
        (
            atomos_json::json!("frequency at 10.0e+04"),
            r#""frequency at 10.0e+04""#,
        ),
        (
            atomos_json::json!("I \\u{} testing"),
            r#""I \\u{} testing""#,
        ),
        (
            atomos_json::json!("I \\u{1234 testing"),
            r#""I \\u{1234 testing""#,
        ),
        (
            atomos_json::json!("I \\u{{12345}} testing"),
            r#""I \\u{{12345}} testing""#,
        ),
        (atomos_json::json!("\u{1d11e}"), r#""\ud834\udd1e""#),
        (
            atomos_json::json!("\u{1d5e0}\u{1d5fc}\u{1d607}"),
            r#""\ud835\udde0\ud835\uddfc\ud835\ude07""#,
        ),
        (
            atomos_json::json!("\u{10000} \u{10ffff}"),
            r#""\ud800\udc00 \udbff\udfff""#,
        ),
    ];
    for (value, text) in cases {
        assert_eq!(written_ascii(&value), text, "{value}");
    }
}

/// Verifies: REQ-SIGN-223. Technique: differential. Oracle: reference.
/// Each case of canonicaljson-rs's own test of objects and lists -- the
/// serializer Mozilla's server signs by, as above -- is written as it
/// asserts: members sorted at every depth, lists in their order.
#[test]
fn the_remote_settings_server_s_objects_and_lists_are_written_as_its_serializer_writes_them() {
    let cases = [
        (
            atomos_json::json!({"a": {}, "b": "b"}),
            r#"{"a":{},"b":"b"}"#,
        ),
        (
            atomos_json::json!({"a": "a", "id": "1", "b": "b"}),
            r#"{"a":"a","b":"b","id":"1"}"#,
        ),
        (
            atomos_json::json!({
                "a": {
                    "b": "b",
                    "a": "a",
                    "c": {
                        "b": "b",
                        "a": "a",
                        "c": ["b", "a", "c"],
                        "d": {"b": "b", "a": "a"},
                        "id": "1",
                        "e": 1,
                        "f": [2, 3, 1],
                        "g": {"2": 2, "3": 3, "1": {"b": "b", "a": "a", "c": "c"}}
                    }
                },
                "id": "1"
            }),
            concat!(
                r#"{"a":{"a":"a","b":"b","c":{"a":"a","b":"b","c":["b","a","c"],"#,
                r#""d":{"a":"a","b":"b"},"e":1,"f":[2,3,1],"#,
                r#""g":{"1":{"a":"a","b":"b","c":"c"},"2":2,"3":3},"id":"1"}},"id":"1"}"#
            ),
        ),
        (
            atomos_json::json!({"b": ["two", "three"], "a": ["zero", "one"]}),
            r#"{"a":["zero","one"],"b":["two","three"]}"#,
        ),
        (
            atomos_json::json!({"b": {"d": "d", "c": "c"}, "a": {"b": "b", "a": "a"}}),
            r#"{"a":{"a":"a","b":"b"},"b":{"c":"c","d":"d"}}"#,
        ),
        (
            atomos_json::json!({"\u{e9}": "check"}),
            r#"{"\u00e9":"check"}"#,
        ),
        (atomos_json::json!([]), "[]"),
        (
            atomos_json::json!(["one", "two", "three"]),
            r#"["one","two","three"]"#,
        ),
        (
            atomos_json::json!([{"key": "\u{2713}"}]),
            r#"[{"key":"\u2713"}]"#,
        ),
        (
            atomos_json::json!([{"key": "\u{119}"}]),
            r#"[{"key":"\u0119"}]"#,
        ),
        (
            atomos_json::json!([{"key": "\u{e9}"}]),
            r#"[{"key":"\u00e9"}]"#,
        ),
        (
            atomos_json::json!([
                {"foo": "bar", "last_modified": "12345", "id": "1"},
                {"bar": "baz", "last_modified": "45678", "id": "2"}
            ]),
            r#"[{"foo":"bar","id":"1","last_modified":"12345"},{"bar":"baz","id":"2","last_modified":"45678"}]"#,
        ),
        (
            atomos_json::json!(["z-one", "two", "three"]),
            r#"["z-one","two","three"]"#,
        ),
        (
            atomos_json::json!({"z": 1, "a": 2, "m": 3}),
            r#"{"a":2,"m":3,"z":1}"#,
        ),
    ];
    for (value, text) in cases {
        assert_eq!(written_ascii(&value), text, "{value}");
    }
}

/// Verifies: REQ-SIGN-223. Technique: differential. Oracle: reference.
/// canonicaljson-rs's full example is written as its canonical text, byte
/// for byte; and a fraction, which the server writes apart from Firefox,
/// has no text in the form.
#[test]
fn the_remote_settings_server_s_full_example_is_written_as_its_serializer_writes_it() {
    for fraction in [23.1, 5.6, 0.000_99, 0.000_000_930_258_908] {
        assert!(
            canonical::to_ascii_string(&atomos_json::json!(fraction)).is_err(),
            "{fraction}"
        );
    }
    let fixture = |name: &str, pin: &str| {
        let path = format!(
            "{}/tests/fixtures/canonicaljson-rs/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(&path).expect("the fixture is there");
        assert_eq!(sha256(&bytes), pin, "{path} is not the file pinned");
        bytes
    };
    let input = fixture(
        "search-config-v2.input.json",
        "76e70e5e20750feb0eaaad25b51defff80e22934ea3a6853aa6cc44db60a3a30",
    );
    let expected = fixture(
        "search-config-v2.canonical.json",
        "c5c170f14cd98b0e3af40c82d3a2f3e34ebec800d873b573722819dbaaf86151",
    );
    let value = canonical::value_of(&input).expect("the server's example reads");
    assert_eq!(written_ascii(&value).as_bytes(), expected.as_slice());
}

/// Verifies: REQ-SIGN-223. Technique: partition, boundary. Oracle: specification.
/// Every code unit outside printable ASCII is escaped in lowercase, the
/// letters' escapes kept, a character beyond the Basic Multilingual Plane
/// as its two surrogates, and the printable characters' edges as
/// themselves.
#[test]
fn what_is_no_printable_ascii_is_escaped_by_its_utf16_code_units() {
    let value = Value::from(
        "\u{8}\t\n\u{c}\r\u{0}\u{1f} ~\u{7f}\u{80}\"\\/\u{2028}\u{ffff}\u{1f600}\u{10ffff}",
    );
    assert_eq!(
        written_ascii(&value),
        concat!(
            r#""\b\t\n\f\r\u0000\u001f ~\u007f\u0080\"\\/"#,
            r#"\u2028\uffff\ud83d\ude00\udbff\udfff""#
        )
    );
    // Names are escaped as values are, and sorted by their code units
    // before: U+1F600's surrogates lie below U+FB33.
    let members = atomos_json::json!({"\u{fb33}": 1, "\u{1f600}": 2});
    assert_eq!(written_ascii(&members), r#"{"\ud83d\ude00":2,"\ufb33":1}"#);
}

/// Verifies: REQ-SIGN-223. Technique: partition. Oracle: specification.
/// A value with no canonical text has none in Firefox's form either.
#[test]
fn a_value_with_no_canonical_text_has_no_ascii_text_either() {
    assert!(matches!(
        canonical::to_ascii_string(&atomos_json::json!([1.5])),
        Err(Error::Number { .. })
    ));
    assert!(matches!(
        canonical::to_ascii_string(&atomos_json::json!({"a": EXACT + 1})),
        Err(Error::Number { .. })
    ));
}

/// Verifies: REQ-SIGN-223. Technique: partition. Oracle: specification.
/// A text of any form is read as its value, its spaces and its order and
/// its escapes as they come, and held to the form's values each by its
/// cause and its place.
#[test]
fn a_text_of_any_form_is_read_as_its_value_held_to_the_form_s_values() {
    let text = b" { \"b\" : [ 2 , \"\\u00e9\" ] ,\n \"a\" : null } ";
    assert_eq!(
        canonical::value_of(text).ok(),
        Some(atomos_json::json!({"a": null, "b": [2, "\u{e9}"]}))
    );
    assert!(matches!(
        canonical::value_of(b"{\"a\": 1,\n \"a\": 2}"),
        Err(Error::Twice { at }) if (at.line(), at.column()) == (2, 2)
    ));
    assert!(matches!(
        canonical::value_of(b"[1, 2.5]"),
        Err(Error::Fraction { at }) if at.offset() == 4
    ));
    assert!(matches!(
        canonical::value_of(b"[9007199254740992]"),
        Err(Error::Inexact { at }) if at.offset() == 1
    ));
    assert!(matches!(
        canonical::value_of(b"[-0]"),
        Err(Error::NotCanonical { at }) if at.offset() == 1
    ));
    let deep = format!("{}{}", "[".repeat(DEPTH + 1), "]".repeat(DEPTH + 1));
    assert!(matches!(
        canonical::value_of(deep.as_bytes()),
        Err(Error::Deep { at: Some(at) }) if at.offset() == DEPTH
    ));
    assert!(matches!(canonical::value_of(b"[1,]"), Err(Error::Json(_))));
}

/// Verifies: REQ-DOCUMENT-12. Technique: partition. Oracle: specification.
/// Partition (oracle: RFC 8259 section 7) over where a picked character
/// stands -- in a string, in a member's name, in a number or a literal
/// outside every string -- over a picked character the form escapes
/// itself (a quotation mark, a reverse solidus, a control character), and
/// over its plane: only a character of a string or a name is escaped, the
/// form's own escapes stand, and one beyond the basic plane is written as
/// its surrogate pair.
#[test]
fn only_a_picked_character_of_a_string_is_escaped() {
    let picked = |character: char| {
        matches!(
            character,
            '<' | '0' | '1' | '"' | '\\' | '\u{7}' | 't' | 'u' | '\u{1f600}'
        )
    };
    let value = atomos_json::json!({
        "q\"<": ["0<", 10, "\\", "\u{7}"],
        "<": true,
        "x": "\u{1f600}",
    });
    assert_eq!(
        canonical::to_string_escaping(&value, picked).expect("canonical"),
        r#"{"\u003c":true,"q\"\u003c":["\u0030\u003c",10,"\\","\u0007"],"x":"\ud83d\ude00"}"#
    );
    assert_eq!(
        canonical::to_string_escaping("", picked).expect("canonical"),
        r#""""#
    );
}

/// Verifies: REQ-DOCUMENT-12. Technique: partition. Oracle: specification.
/// A value the form refuses is refused as [`canonical::to_string`]
/// refuses it, escaping or not.
#[test]
fn a_value_the_form_refuses_is_refused_escaping_too() {
    let refused = canonical::to_string_escaping(&0.5_f64, |_| true);
    assert!(matches!(refused, Err(Error::Number { .. })), "{refused:?}");
}

/// Any value of the form, a few levels deep.
fn values() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-EXACT..=EXACT).prop_map(Value::from),
        any::<String>().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(any::<String>(), inner, 0..6)
                .prop_map(|members| Value::Object(members.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

/// Any value of the form put in up to [`DEPTH`] levels of arrays and
/// objects, each an array or an object as generated, the reader's bound
/// reached where the value leaves room for them.
fn nested_values() -> impl Strategy<Value = Value> {
    (values(), prop::collection::vec(any::<bool>(), 0..=DEPTH))
        .prop_map(|(value, wrapping)| common::wrapped(value, wrapping, DEPTH))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: archreview-r150 R150-9 (b), R96-9 and M3.104 -- every
    /// value the canonical writers write, nested up to the [`DEPTH`] levels
    /// the canonical reader takes, reads back equal. Technique: property,
    /// over generated values of the form put in up to 64 generated levels
    /// of arrays and objects, by both canonical writers. Oracle: the
    /// canonical reader, and the identity of a value written and read.
    #[test]
    fn any_value_nested_to_the_canonical_bound_is_written_and_reads_back_equal(value in nested_values()) {
        proptest::prop_assert!(common::levels(&value) <= DEPTH);
        let text = written(&value);
        proptest::prop_assert_eq!(canonical::to_vec(&value).expect("canonical"), text.as_bytes());
        proptest::prop_assert_eq!(read(text.as_bytes()).expect("a canonical text is read"), value.clone());
        let ascii = written_ascii(&value);
        proptest::prop_assert_eq!(canonical::value_of(ascii.as_bytes()).ok(), Some(value));
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property. Oracle: relation.
    #[test]
    fn a_canonical_text_is_read_back_as_its_value_and_is_a_fixed_point(value in values()) {
        let text = written(&value);
        let read = read(text.as_bytes()).expect("a canonical text is read");
        proptest::prop_assert_eq!(&read, &value);
        proptest::prop_assert_eq!(written(&read), text);
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property, differential. Oracle: reference.
    /// The members of an object are written in their names' UTF-16 order,
    /// each name quoted as the unchanged `serde_json` quotes it.
    #[test]
    fn members_are_written_in_their_names_utf16_order(names in prop::collection::btree_set(any::<String>(), 0..8)) {
        let value = Value::Object(names.iter().map(|name| (name.clone(), Value::Null)).collect());
        let mut sorted: Vec<&String> = names.iter().collect();
        sorted.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
        let members: Vec<String> = sorted
            .iter()
            .map(|name| format!("{}:null", serde_json::to_string(name).expect("a string")))
            .collect();
        proptest::prop_assert_eq!(written(&value), format!("{{{}}}", members.join(",")));
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property, differential. Oracle: reference.
    #[test]
    fn the_canonical_text_is_what_another_json_reader_reads_as_the_same_value(value in values()) {
        let text = written(&value);
        proptest::prop_assert_eq!(read_by_another(text.as_bytes()), value);
    }

    /// Verifies: REQ-SIGN-223. Technique: property, differential. Oracle: reference.
    /// Firefox's text of a value is ASCII, read back by another reader as
    /// the value, and RFC 8785's text where every string is printable ASCII.
    #[test]
    fn firefox_s_text_is_ascii_and_another_reader_reads_it_as_the_value(value in values()) {
        let ascii = written_ascii(&value);
        proptest::prop_assert!(ascii.bytes().all(|byte| (0x20..0x7f).contains(&byte)), "{:?}", ascii);
        proptest::prop_assert_eq!(read_by_another(ascii.as_bytes()), value.clone());
        proptest::prop_assert_eq!(canonical::value_of(ascii.as_bytes()).ok(), Some(value.clone()));
        let unicode = written(&value);
        if unicode.bytes().all(|byte| (0x20..0x7f).contains(&byte)) {
            proptest::prop_assert_eq!(ascii, unicode);
        }
    }

    /// Verifies: REQ-SIGN-223. Technique: property. Oracle: relation.
    /// A value read from any text of it, spaced as a person writes it, is
    /// the value written.
    #[test]
    fn a_value_is_read_from_its_pretty_text(value in values()) {
        let pretty = atomos_json::to_string_pretty(&value).expect("written");
        proptest::prop_assert_eq!(canonical::value_of(pretty.as_bytes()).ok(), Some(value));
    }

    /// Verifies: REQ-DOCUMENT-12. Technique: property, differential. Oracle: reference.
    /// Whatever characters are picked -- every one, every second, third,
    /// fourth or fifth code point -- the escaped text is the same value as
    /// the unchanged `serde_json` reads it, and holds no picked character
    /// beyond ASCII, which a canonical text holds only inside its strings;
    /// with none picked it is the canonical text.
    #[test]
    fn an_escaped_text_is_the_same_value_with_no_picked_character_in_a_string(
        value in values(),
        modulus in 1_u32..6,
        residue in 0_u32..6,
    ) {
        let picked = |character: char| u32::from(character) % modulus == residue % modulus;
        let text = canonical::to_string_escaping(&value, picked).expect("canonical");
        proptest::prop_assert_eq!(read_by_another(text.as_bytes()), value.clone());
        proptest::prop_assert!(
            !text.chars().any(|character| !character.is_ascii() && picked(character)),
            "{:?}", text
        );
        proptest::prop_assert_eq!(
            canonical::to_string_escaping(&value, |_| false).expect("canonical"),
            written(&value)
        );
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property. Oracle: specification.
    #[test]
    fn white_space_around_a_value_or_between_its_tokens_is_refused_as_white_space(value in values()) {
        let text = written(&value);
        for (spaced, offset) in [(format!(" {text}"), 0), (format!("{text}\n"), text.len())] {
            let refused = read(spaced.as_bytes());
            proptest::prop_assert!(
                matches!(refused, Err(Error::Space { at }) if at.offset() == offset),
                "{:?}: {:?}", spaced, refused
            );
        }
        let pretty = atomos_json::to_string_pretty(&value).expect("written");
        if pretty != text {
            let refused = read(pretty.as_bytes());
            proptest::prop_assert!(matches!(refused, Err(Error::Space { .. })), "{:?}: {:?}", pretty, refused);
        }
    }
}
