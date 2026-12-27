// SPDX-License-Identifier: Apache-2.0

//! How many entries a JSON document holds, counted over its bytes before
//! any of it is built (decision 0281, R2; roadmap M4.105): what bounds the
//! memory a reader's form costs by more than the document's size.
//!
//! An entry is an element of an array, of any array the document holds,
//! whether its reader reads that member or passes it over. A form built
//! from a document holds at most one value of its own for each entry and
//! each member of an object its types name, so that a document within a
//! count of entries is built within that count -- where a list of tiny
//! elements, bounded by its bytes alone, could cost the form several
//! gibibytes.
//!
//! The count is one pass over the bytes, string by string: a bracket, a
//! brace or a comma within a string, an escaped quotation mark among
//! them, is no part of the structure. It allocates nothing, and stops one
//! past the most it is asked to allow. A text that is no JSON is counted
//! as far as its brackets and commas say, and refused by the reader that
//! reads it next.

/// How deep the count tells an array from an object: `atomos-json`'s own
/// limit of nesting, past which it reads no document, so that whatever
/// lies deeper is refused by the reader whatever it counts.
const DEPTH: usize = 128;

/// A document that holds more entries than allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Exceeded;

/// How many entries the JSON text `input` holds: every element of every
/// array; refused once it holds more than `limit`.
///
/// # Errors
///
/// [`Exceeded`], for a text of more than `limit` entries.
pub(crate) fn entries(input: &[u8], limit: usize) -> Result<usize, Exceeded> {
    // Bit `d` of `arrays` says whether the container opened at depth `d`
    // is an array, for the first [`DEPTH`] depths.
    let mut arrays: u128 = 0;
    let mut depth = 0usize;
    // Just after a `[`, before its first element or its `]`.
    let mut opened = false;
    let mut string = false;
    let mut escaped = false;
    let mut count = 0usize;
    let counted = |count: &mut usize| -> Result<(), Exceeded> {
        *count += 1;
        if *count > limit {
            return Err(Exceeded);
        }
        Ok(())
    };
    for &byte in input {
        if string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                string = false;
            }
            continue;
        }
        if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
            continue;
        }
        if opened {
            opened = false;
            if byte != b']' {
                counted(&mut count)?;
            }
        }
        match byte {
            b'"' => string = true,
            b'[' | b'{' => {
                if depth < DEPTH {
                    let bit = 1u128 << depth;
                    if byte == b'[' {
                        arrays |= bit;
                    } else {
                        arrays &= !bit;
                    }
                }
                depth += 1;
                opened = byte == b'[';
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            b',' => {
                let within = depth.wrapping_sub(1);
                if depth > 0 && within < DEPTH && arrays & (1u128 << within) != 0 {
                    counted(&mut count)?;
                }
            }
            _ => {}
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use atomos_json::Value;
    use proptest::prelude::{Just, Strategy, any, prop_oneof, proptest};

    use super::{DEPTH, Exceeded, entries};

    /// The entries `value` holds, as `atomos-json`'s own tree says: every
    /// element of every array within it.
    fn held(value: &Value) -> usize {
        match value {
            Value::Array(elements) => elements.len() + elements.iter().map(held).sum::<usize>(),
            Value::Object(members) => members.values().map(held).sum(),
            _ => 0,
        }
    }

    #[test]
    fn every_element_of_every_array_is_counted_and_nothing_else() {
        // Requirement: a document's entries are every element of every
        // array it holds, read or not (decision 0281, R2; M4.105).
        // Technique: partitions -- no array, an empty one, one of one and of
        // several elements, nested arrays, arrays within objects. Oracle:
        // the elements, counted by hand.
        for (text, count) in [
            ("{}", 0),
            ("[]", 0),
            ("[ ]", 0),
            ("[1]", 1),
            ("[1, 2, 3]", 3),
            ("[[]]", 1),
            ("[[], [1, 2], {}]", 5),
            (
                r#"{"a": [1, {"b": [true, null]}], "c": {"d": 2, "e": 3}}"#,
                4,
            ),
            ("\n[\t1 ,\r\n 2 ]\n", 2),
            ("17", 0),
        ] {
            assert_eq!(entries(text.as_bytes(), usize::MAX), Ok(count), "{text}");
        }
    }

    #[test]
    fn what_a_string_holds_is_no_structure() {
        // Requirement: brackets, braces, commas and escaped quotation marks
        // within a string count for nothing (decision 0281, R2). Technique:
        // a hostile partition of strings. Oracle: the elements, counted by
        // hand.
        for (text, count) in [
            (r#"["[,,,]"]"#, 1),
            (r#"["a,b", "{c,d}"]"#, 2),
            (r#"["\"[1,2]\"", 3]"#, 2),
            (r#"["\\", "]", ","]"#, 3),
            (r#"{"[": ",", "x": ["\\\"", 1]}"#, 2),
        ] {
            assert_eq!(entries(text.as_bytes(), usize::MAX), Ok(count), "{text}");
        }
    }

    #[test]
    fn the_count_holds_at_its_limit_and_refuses_one_past_it() {
        // Requirement: a document of more entries than allowed is refused
        // before anything of it is built (decision 0281, R2). Technique:
        // boundary values, at the limit and one past. Oracle: the limit.
        let text = b"[1, 2, [3]]";
        assert_eq!(entries(text, 4), Ok(4));
        assert_eq!(entries(text, 3), Err(Exceeded));
        assert_eq!(entries(b"[]", 0), Ok(0));
        assert_eq!(entries(b"[0]", 0), Err(Exceeded));
    }

    #[test]
    fn a_text_that_is_no_json_is_counted_as_far_as_it_goes() {
        // Requirement: the count never fails on what is no JSON; the reader
        // after it refuses that (decision 0281, R2). Technique: malformed
        // partitions -- unclosed, closed too often, a string never ended, a
        // trailing comma. Oracle: the brackets and commas as written.
        for (text, count) in [
            ("[1, 2", 2),
            ("]]]", 0),
            ("[1]]][2]", 2),
            (r#"["open, [1, 2]"#, 1),
            ("[1,]", 2),
            ("", 0),
        ] {
            assert_eq!(entries(text.as_bytes(), usize::MAX), Ok(count), "{text}");
        }
    }

    #[test]
    fn arrays_deeper_than_json_is_read_are_counted_by_their_first_elements() {
        // Requirement: the count is bounded in its own memory, whatever the
        // nesting (decision 0281, R2). Technique: boundary values of depth,
        // at atomos-json's limit and past it. Oracle: within the limit each
        // array's elements; past it, each array's first, which atomos-json
        // refuses to read whatever is counted.
        let nested = |depth: usize| format!("{}1{}", "[1,".repeat(depth), "]".repeat(depth));
        assert_eq!(entries(nested(DEPTH).as_bytes(), usize::MAX), Ok(2 * DEPTH));
        assert_eq!(
            entries(nested(DEPTH + 2).as_bytes(), usize::MAX),
            Ok(2 * DEPTH + 2)
        );
        assert!(atomos_json::from_str::<Value>(&nested(DEPTH + 2)).is_err());
    }

    /// Any JSON value: scalars, strings of the characters that make JSON's
    /// structure, arrays and objects nested within each other.
    fn values() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            "[\\[\\]{},:\"\\\\a ]{0,6}".prop_map(Value::from),
        ];
        leaf.prop_recursive(6, 64, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::btree_map("[\\[\\],\"a]{0,4}", inner, 0..6)
                    .prop_map(|members| Value::Object(members.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_count_is_what_atomos_json_s_tree_holds(value in values()) {
            // Requirement: the count over the bytes is every element of
            // every array the document holds (decision 0281, R2). Technique:
            // property over generated values, written compact and indented.
            // Oracle: atomos-json's own tree of the same value.
            let compact = value.to_string();
            let pretty = atomos_json::to_string_pretty(&value).expect("written");
            proptest::prop_assert_eq!(entries(compact.as_bytes(), usize::MAX), Ok(held(&value)));
            proptest::prop_assert_eq!(entries(pretty.as_bytes(), usize::MAX), Ok(held(&value)));
        }
    }
}
