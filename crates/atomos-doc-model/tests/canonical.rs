// SPDX-License-Identifier: Apache-2.0

//! The canonical form held to RFC 8785's own reference data and to the
//! properties the scheme promises: one text for one value, whatever order
//! its members came in, and only that text read back.
//!
//! The oracle is the test data of the scheme's reference implementations
//! (<https://github.com/cyberphone/json-canonicalization>, `testdata/` at
//! commit 32a48195b9b2): each input, in `tests/fixtures/rfc8785/`, and the
//! output the RFC's authors published for it, written below as a Rust
//! literal whose bytes are held to the published file's SHA-256. Of its six
//! cases, `structures` and `values` hold numbers with a fraction or an
//! exponent, which the model never holds and the reader refuses; the other
//! four are taken whole.
//!
//! The repository's text is held to ASCII letters (CONTRIBUTING §1), so
//! what is not ASCII is escaped where it is kept: in the outputs by Rust's
//! `\u{..}`, whose bytes are the published file's, as its hash shows; in
//! `french.input.json`, the one input that held letters beyond ASCII, by
//! JSON's own `\u00e9` and `\u00ea`, the same JSON text -- its published
//! file's SHA-256 is
//! `03676a951cd8753ac62589f72eb2105cc782c33425418cfe1d517c111f6e5d5a`, the
//! escaped file's the pin below.

use atomos_doc_model::json::{self, EXACT, Integer, Value};
use proptest::prelude::{Just, Strategy, any, prop, prop_oneof, proptest};

/// Each case of the reference data in the subset: its name, the SHA-256
/// of its input as kept, the published output and that output's SHA-256.
const CASES: [(&str, &str, &str, &str); 4] = [
    (
        "arrays",
        "e503b6d71d1afa595b1c74b1016445c944cd89f90418066b23de1aeda7d17563",
        "[56,{\"1\":[],\"10\":null,\"d\":true}]",
        "099601b171cafed97c333f8878d68e7f8c8f795412adb34b2fdcf0e7c7beac42",
    ),
    (
        "french",
        "8538ae787be48d0bfed6722741dcf7c832a97ceaa3535cc7b58a9c5803e971e2",
        "{\"peach\":\"This sorting order\",\"p\u{e9}ch\u{e9}\":\"is wrong according to \
         French\",\"p\u{ea}che\":\"but canonicalization MUST\",\"sin\":\"ignore locale\"}",
        "d99d0ebdcb0033cb858cfa830ae46bc0fb3309413b271f1da828c89901a27ed5",
    ),
    (
        "unicode",
        "4621864e014d4a805a563f55b9ea20aba4a2d2dc09c7394f625496998c00702c",
        "{\"Unnormalized Unicode\":\"A\u{30a}\"}",
        "0d99aad92a125196ff887876643fd3206786a84ddce2cee52ba4ad256d2381d3",
    ),
    (
        "weird",
        "a3a905266bd4a49a969274ea69baa14ee0c4af0ead926d6fa2b7612b4af75387",
        "{\"\\n\":\"Newline\",\"\\r\":\"Carriage Return\",\"1\":\"One\",\"</script>\":\"Browser \
         Challenge\",\"\u{80}\":\"Control\u{7f}\",\"\u{f6}\":\"Latin Small Letter O With \
         Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f602}\":\"Smiley\",\"\u{fb33}\":\"Hebrew \
         Letter Dalet With Dagesh\"}",
        "6af595a9aa80110b964b4de3f82a05fa6ae7423005019bacfa2620dddc4e94d1",
    ),
];

/// The value `serde_json` reads `input` as -- any JSON reader's reading, so
/// that the oracle's inputs need nothing of this crate's reader.
fn read_by_another(input: &[u8]) -> Value {
    let read: serde_json::Value =
        serde_json::from_slice(input).expect("the oracle's input is JSON");
    converted(&read)
}

/// `value` as this crate's value.
fn converted(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(truth) => Value::Boolean(*truth),
        serde_json::Value::Number(number) => Value::Integer(
            number
                .as_i64()
                .and_then(|integer| Integer::new(integer).ok())
                .expect("the subset's numbers are exact integers"),
        ),
        serde_json::Value::String(text) => Value::Text(text.clone()),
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
    atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(bytes))
}

/// The input of the case `name`, held to its pin.
fn input(name: &str, pin: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/rfc8785/{name}.input.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).expect("the fixture is there");
    assert_eq!(sha256(&bytes), pin, "{path} is not the file pinned");
    bytes
}

/// The published output `output`, held to its pin.
fn output<'a>(name: &str, output: &'a str, pin: &str) -> &'a [u8] {
    assert_eq!(
        sha256(output.as_bytes()),
        pin,
        "{name}: the output written here is not the one published"
    );
    output.as_bytes()
}

/// Verifies: REQ-DOCUMENT-1. Technique: differential. Oracle: reference.
#[test]
fn every_case_of_the_reference_data_is_written_as_its_published_output() {
    for (name, input_pin, published, output_pin) in CASES {
        let input = input(name, input_pin);
        let output = output(name, published, output_pin);
        let written = json::write(&read_by_another(&input));
        assert_eq!(written.as_bytes(), output, "{name}");
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: differential. Oracle: reference.
#[test]
fn every_published_output_is_read_back_and_every_input_refused_as_not_canonical() {
    for (name, input_pin, published, output_pin) in CASES {
        let input = input(name, input_pin);
        let output = output(name, published, output_pin);
        let read = json::read(output).expect("the published output is canonical");
        assert_eq!(
            json::write(&read),
            json::write(&read_by_another(&input)),
            "{name}"
        );
        assert!(
            matches!(json::read(&input), Err(json::Error::NotCanonical { .. })),
            "{name}: the input, spaced and unsorted, is JSON but not canonical"
        );
    }
}

/// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
#[test]
fn the_rfc_s_own_example_of_member_order_is_kept() {
    // RFC 8785 3.2.3: the members sorted by their names' UTF-16 code
    // units, the example's seven names in the order the RFC prints.
    let names = [
        "\u{20ac}",
        "\r",
        "\u{fb33}",
        "1",
        "\u{1f600}",
        "\u{80}",
        "\u{f6}",
    ];
    let value = Value::Object(
        names
            .iter()
            .map(|name| ((*name).to_owned(), Value::Null))
            .collect(),
    );
    let written = json::write(&value);
    let order: Vec<usize> = [
        "\\r",
        "\"1\"",
        "\u{80}",
        "\u{f6}",
        "\u{20ac}",
        "\u{1f600}",
        "\u{fb33}",
    ]
    .iter()
    .map(|name| written.find(name).expect("each name is written"))
    .collect();
    let mut sorted = order.clone();
    sorted.sort_unstable();
    assert_eq!(order, sorted, "{written}");
}

/// Any value of the subset, a few levels deep.
fn values() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Boolean),
        (-EXACT..=EXACT)
            .prop_map(|integer| Value::Integer(Integer::new(integer).expect("in range"))),
        any::<String>().prop_map(Value::Text),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(any::<String>(), inner, 0..6)
                .prop_map(|members| Value::Object(members.into_iter().collect())),
        ]
    })
}

/// `value` with every object's members in reverse order.
fn reversed(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(reversed).collect()),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .rev()
                .map(|(name, member)| (name.clone(), reversed(member)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// `value`, every object's members in the order of their names' bytes, as
/// a reader that sorted them by UTF-8 would hand them over.
fn sorted_by_bytes(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(sorted_by_bytes).collect()),
        Value::Object(members) => {
            let mut members: Vec<(String, Value)> = members
                .iter()
                .map(|(name, member)| (name.clone(), sorted_by_bytes(member)))
                .collect();
            members.sort_by(|left, right| left.0.cmp(&right.0));
            Value::Object(members)
        }
        other => other.clone(),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DOCUMENT-1. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_value_is_written_the_same_whatever_order_its_members_came_in(value in values()) {
        let written = json::write(&value);
        proptest::prop_assert_eq!(&json::write(&reversed(&value)), &written);
        proptest::prop_assert_eq!(&json::write(&sorted_by_bytes(&value)), &written);
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property. Oracle: relation.
    #[test]
    fn a_canonical_text_is_read_back_as_its_value_and_written_again_alike(value in values()) {
        let written = json::write(&value);
        let read = json::read(written.as_bytes()).expect("a canonical text is read");
        proptest::prop_assert_eq!(&json::write(&read), &written);
        proptest::prop_assert_eq!(json::write(&sorted_by_bytes(&read)), json::write(&sorted_by_bytes(&value)));
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property, differential. Oracle: reference.
    #[test]
    fn the_canonical_text_is_what_another_json_reader_reads_as_the_same_value(value in values()) {
        let written = json::write(&value);
        let read = read_by_another(written.as_bytes());
        proptest::prop_assert_eq!(json::write(&read), written);
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: property. Oracle: specification.
    #[test]
    fn white_space_around_a_value_or_between_its_tokens_is_refused_as_not_canonical(value in values()) {
        let written = json::write(&value);
        for spaced in [format!(" {written}"), format!("{written}\n")] {
            let refused = matches!(json::read(spaced.as_bytes()), Err(json::Error::NotCanonical { .. }));
            proptest::prop_assert!(refused, "{:?}", spaced);
        }
        let pretty = serde_json::to_string_pretty(&serde_json::from_str::<serde_json::Value>(&written).expect("JSON"))
            .expect("written");
        if pretty != written {
            let refused = matches!(json::read(pretty.as_bytes()), Err(json::Error::NotCanonical { .. }));
            proptest::prop_assert!(refused, "{:?}", pretty);
        }
    }
}
