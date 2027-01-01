// SPDX-License-Identifier: Apache-2.0

//! Properties of selection and equality over generated documents, each
//! held to an invariant RFC 9535 states: a query written from a document's
//! own names and indexes selects exactly the node it was written to reach;
//! every Normalized Path a select gives, read back as a query, selects that
//! node alone (section 2.7); and equality is an equivalence relation that
//! holds numbers to their mathematical value (section 2.3.5.2.2), which a
//! filter's `==` agrees with.

mod common;

use std::fmt::Write as _;

use atomos_json::{Value, json};
use atomos_jsonpath::{Query, equal};
use atomos_testkit::floats;
use proptest::prelude::*;

use common::query;

/// The characters a member's name is made of: letters, digits, the
/// quotes, the backslash, control characters, the characters of the
/// syntax, and characters beyond ASCII and beyond the BMP.
const NAME_CHARACTERS: [char; 19] = [
    'a',
    'b',
    '_',
    '0',
    '\'',
    '"',
    '\\',
    '\n',
    '\0',
    '\u{1F}',
    '\u{7F}',
    ' ',
    '.',
    '$',
    '[',
    ']',
    '\u{E9}',
    '\u{2028}',
    '\u{1F600}',
];

/// A member's name.
fn name() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(NAME_CHARACTERS.to_vec()), 0..4)
        .prop_map(|characters| characters.into_iter().collect())
}

/// A JSON document, nested a few levels.
fn document() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        floats::within(-1.0e6..1.0e6_f64).prop_map(Value::from),
        name().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(name(), inner, 0..4)
                .prop_map(|members| Value::Object(members.into_iter().collect())),
        ]
    })
}

/// `name` written as a string literal in `quote`s, each character as
/// itself or, where `escapes` says so, as a `\u` escape -- a pair of them
/// beyond the BMP -- in upper or lower case (RFC 9535, section 2.3.1.1).
fn literal(name: &str, quote: char, escapes: &mut impl Iterator<Item = u8>) -> String {
    let mut written = String::new();
    written.push(quote);
    for character in name.chars() {
        let choice = escapes.next().unwrap_or(0);
        if character == quote || character == '\\' {
            written.push('\\');
            written.push(character);
        } else if u32::from(character) < 0x20 || choice.is_multiple_of(3) {
            let mut units = [0_u16; 2];
            for unit in character.encode_utf16(&mut units) {
                if choice.is_multiple_of(2) {
                    let _ = write!(written, "\\u{unit:04X}");
                } else {
                    let _ = write!(written, "\\u{unit:04x}");
                }
            }
        } else {
            written.push(character);
        }
    }
    written.push(quote);
    written
}

/// Whether `name` may be written as a member name shorthand.
fn shorthand(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_' || !first.is_ascii())
        && characters.all(|next| next.is_ascii_alphanumeric() || next == '_' || !next.is_ascii())
}

/// A Normalized Path's step for the member `name`, written by RFC 9535's
/// grammar `normal-single-quoted` (section 2.7) -- the tests' own writer.
fn normal_name(name: &str) -> String {
    let mut written = String::from("['");
    for character in name.chars() {
        match character {
            '\u{8}' => written.push_str("\\b"),
            '\u{C}' => written.push_str("\\f"),
            '\n' => written.push_str("\\n"),
            '\r' => written.push_str("\\r"),
            '\t' => written.push_str("\\t"),
            '\'' => written.push_str("\\'"),
            '\\' => written.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(written, "\\u{:04x}", u32::from(control));
            }
            other => written.push(other),
        }
    }
    written.push_str("']");
    written
}

/// A query written from `document`'s own structure by `choices`, the
/// node it reaches, and that node's Normalized Path.
fn walk<'a>(document: &'a Value, choices: &[(u16, u8)]) -> (String, &'a Value, String) {
    let mut text = String::from("$");
    let mut path = String::from("$");
    let mut node = document;
    let mut escapes = choices.iter().map(|(_, form)| *form).cycle();
    for (choice, form) in choices {
        match node {
            Value::Array(items) if !items.is_empty() => {
                let index = usize::from(*choice) % items.len();
                match form % 3 {
                    0 => {
                        let _ = write!(text, "[{index}]");
                    }
                    1 => {
                        let _ = write!(text, "[-{}]", items.len() - index);
                    }
                    _ => {
                        let _ = write!(text, " [ {index} ]");
                    }
                }
                let _ = write!(path, "[{index}]");
                node = &items[index];
            }
            Value::Object(members) if !members.is_empty() => {
                let (name, value) = members
                    .iter()
                    .nth(usize::from(*choice) % members.len())
                    .unwrap_or_else(|| panic!("a member out of {}", members.len()));
                match form % 3 {
                    0 if shorthand(name) => {
                        let _ = write!(text, ".{name}");
                    }
                    1 => {
                        let _ = write!(text, "[{}]", literal(name, '"', &mut escapes));
                    }
                    _ => {
                        let _ = write!(text, "[{}]", literal(name, '\'', &mut escapes));
                    }
                }
                path.push_str(&normal_name(name));
                node = value;
            }
            _ => break,
        }
    }
    (text, node, path)
}

/// Whether `text` is a Normalized Path by RFC 9535's grammar (section 2.7,
/// Figure 3) -- the tests' own recogniser.
fn normalized(text: &str) -> bool {
    let Some(mut rest) = text.strip_prefix('$') else {
        return false;
    };
    while !rest.is_empty() {
        let Some(inside) = rest.strip_prefix('[') else {
            return false;
        };
        if let Some(quoted) = inside.strip_prefix('\'') {
            let mut characters = quoted.char_indices();
            let end = loop {
                match characters.next() {
                    Some((at, '\'')) => break at,
                    Some((_, '\\')) => match characters.next() {
                        Some((_, 'b' | 'f' | 'n' | 'r' | 't' | '\'' | '\\')) => {}
                        Some((at, 'u')) => {
                            let hex = quoted.get(at + 1..at + 5).unwrap_or_default();
                            let allowed = hex.len() == 4
                                && hex.starts_with("00")
                                && matches!(
                                    &hex[2..],
                                    "00" | "01"
                                        | "02"
                                        | "03"
                                        | "04"
                                        | "05"
                                        | "06"
                                        | "07"
                                        | "0b"
                                        | "0e"
                                        | "0f"
                                )
                                || (hex.starts_with("001")
                                    && hex[3..]
                                        .chars()
                                        .all(|digit| matches!(digit, '0'..='9' | 'a'..='f')));
                            if !allowed {
                                return false;
                            }
                            for _ in 0..4 {
                                characters.next();
                            }
                        }
                        _ => return false,
                    },
                    Some((_, control)) if u32::from(control) < 0x20 => return false,
                    Some(_) => {}
                    None => return false,
                }
            };
            let Some(after) = quoted[end + 1..].strip_prefix(']') else {
                return false;
            };
            rest = after;
        } else {
            let digits: String = inside.chars().take_while(char::is_ascii_digit).collect();
            if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
                return false;
            }
            let Some(after) = inside[digits.len()..].strip_prefix(']') else {
                return false;
            };
            rest = after;
        }
    }
    true
}

/// A number of the few that compare equal across kinds, so that generated
/// values meet often.
fn small_value() -> impl Strategy<Value = Value> {
    let leaf = prop::sample::select(vec![
        json!(0),
        json!(0.0),
        json!(-0.0),
        json!(1),
        json!(1.0),
        json!(2),
        json!("a"),
        json!(true),
        json!(null),
    ]);
    leaf.prop_recursive(2, 8, 2, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
            prop::collection::btree_map(
                prop::sample::select(vec!["a".to_owned(), "b".to_owned()]),
                inner,
                0..3
            )
            .prop_map(|members| Value::Object(members.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property, oracle the document itself: a query written from its own
    /// names and indexes -- as shorthands, in either quote with escapes,
    /// as indexes from either end, with blanks -- selects exactly the node
    /// the walk reached, with the Normalized Path the walk wrote by the
    /// RFC's grammar.
    #[test]
    fn a_query_written_from_a_document_s_structure_selects_the_node_it_reaches(
        document in document(),
        choices in prop::collection::vec((any::<u16>(), any::<u8>()), 0..6),
    ) {
        let (text, target, path) = walk(&document, &choices);
        let nodes = query(&text).select(&document).map_err(|error| atomos_error::said(&error));
        prop_assert!(nodes.is_ok(), "{}: {:?}", text, nodes.as_ref().err());
        let nodes = nodes.unwrap_or_default();
        prop_assert_eq!(nodes.len(), 1, "{}", text);
        prop_assert!(std::ptr::eq(nodes[0].value, target), "{}", text);
        prop_assert_eq!(nodes[0].path.to_string(), path, "{}", text);
    }

    /// Property, oracle RFC 9535 section 2.7: every node a query selects
    /// has a Normalized Path in the grammar of Figure 3 which, read as a
    /// query, is singular and selects exactly that node.
    #[test]
    fn every_normalized_path_read_back_selects_its_node_alone(
        document in document(),
        which in 0..5_usize,
    ) {
        let text = ["$..*", "$..[?@ != null]", "$..[0, -1]", "$.*", "$..['a', '']"][which];
        let nodes = query(text).select(&document).map_err(|error| atomos_error::said(&error));
        prop_assert!(nodes.is_ok(), "{:?}", nodes.as_ref().err());
        for node in nodes.unwrap_or_default() {
            let path = node.path.to_string();
            prop_assert!(normalized(&path), "{} is no Normalized Path", path);
            let again = Query::read(&path).map_err(|error| atomos_error::said(&error));
            prop_assert!(again.is_ok(), "{}: {:?}", path, again.as_ref().err());
            let again = again.unwrap_or_else(|_| query("$"));
            // Singular: a comparison, which takes a singular query alone,
            // takes it.
            prop_assert!(Query::read(&format!("$[?{path} == 0]")).is_ok(), "{}", path);
            let found = again.select(&document).unwrap_or_default();
            prop_assert_eq!(found.len(), 1, "{}", path);
            prop_assert!(std::ptr::eq(found[0].value, node.value), "{}", path);
            prop_assert_eq!(&found[0].path, &node.path);
        }
    }

    /// Property, oracle the definition of an equivalence relation: `equal`
    /// is reflexive, symmetric and transitive, over values made of the few
    /// numbers that meet across kinds; and a filter's `==` agrees with it
    /// (RFC 9535, section 2.3.5.2.2).
    #[test]
    fn equality_is_an_equivalence_relation_and_a_filter_s_equality(
        a in small_value(),
        b in small_value(),
        c in small_value(),
    ) {
        prop_assert!(equal(&a, &a));
        prop_assert_eq!(equal(&a, &b), equal(&b, &a));
        if equal(&a, &b) && equal(&b, &c) {
            prop_assert!(equal(&a, &c));
        }
        let pair = json!([[a.clone(), b.clone()]]);
        let filtered = query("$[?@[0] == @[1]]").select(&pair).unwrap_or_default();
        prop_assert_eq!(!filtered.is_empty(), equal(&a, &b));
    }

    /// Property, oracle arithmetic: an integer and a double are equal
    /// exactly where the double is that integer -- a whole number within
    /// the range of `i64` that converts to it --, beyond the 53 bits a
    /// double holds exactly as well as within them.
    #[test]
    fn equality_holds_numbers_to_their_mathematical_value(
        integer in any::<i64>(),
        shift in -1_i64..=1,
        fraction in prop::sample::select(vec![0.0, 0.5, 0.25]),
    ) {
        #[expect(
            clippy::cast_precision_loss,
            reason = "the double nearest an integer is the double compared with it"
        )]
        let near = integer.saturating_add(shift) as f64 + fraction;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::float_cmp,
            reason = "a whole double within the range of i64 converts exactly, and is its own \
                      integer part exactly"
        )]
        let same = near.trunc() == near
            && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&near)
            && near as i64 == integer;
        prop_assert_eq!(equal(&json!(integer), &json!(near)), same, "{} and {}", integer, near);
        prop_assert!(equal(&json!(integer), &json!(integer)));
        if let Ok(unsigned) = u64::try_from(integer) {
            prop_assert!(equal(&json!(unsigned), &json!(integer)));
        }
    }
}
