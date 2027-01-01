// SPDX-License-Identifier: Apache-2.0
//
// From jaq-json 2.0.3's `src/serde.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-json`: `src/serde.rs`; NaN and the infinities written as jq
//! writes them, a number as written by atomos-json's numbers as written.
//!
//! A value read from JSON and written to it through serde, by atomos-json,
//! atomos's one reader and writer of JSON: no reader or writer of jq's own.
//!
//! A value is read as serde hands its parts over, an object's members in
//! the order the text writes them, a name written twice taking the later
//! value in the earlier place, and a number that no integer of 64 bits and
//! no double holds as it was written. It is written as jq writes one: a NaN
//! as `null` and an infinity as the largest double of its sign, so that
//! what jq writes is always JSON; a number as written in jq's form of it;
//! an object's members in their order, or sorted by their names where
//! asked (`--sort-keys`).

use std::fmt;
use std::rc::Rc;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};

use crate::value::{Map, Number, Value};

/// The visitor that makes a value of what serde hands it.
struct Making;

impl<'de> Visitor<'de> for Making {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    // An integer beyond the machine's width is a number as written, its
    // digits as they are.
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(isize::try_from(value).map_or_else(
            |_| Number::written(&value.to_string()),
            Number::Integer,
        )))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(isize::try_from(value).map_or_else(
            |_| Number::written(&value.to_string()),
            Number::Integer,
        )))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Value::Number(Number::Double(value)))
    }

    // A number that no integer of 64 bits and no double holds, which
    // atomos-json hands over as its text where asked
    // (`Deserializer::numbers_as_written`, every reader of jq's asks).
    fn visit_newtype_struct<D: Deserializer<'de>>(self, number: D) -> Result<Value, D::Error> {
        String::deserialize(number).map(|text| Value::Number(Number::written(&text)))
    }

    // An owned string, which atomos-json never hands over, takes serde's
    // default: the text, as `visit_str` makes it.
    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<Value, A::Error> {
        std::iter::from_fn(|| elements.next_element().transpose()).collect()
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        std::iter::from_fn(|| members.next_entry::<String, Value>().transpose())
            .map(|member| member.map(|(name, value)| (Rc::from(name), value)))
            .collect::<Result<Map, _>>()
            .map(Value::object)
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Making)
    }
}

/// A value as jq writes it, an object's members sorted by their names
/// where `sorted` asks.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Written<'a> {
    /// The value.
    pub(crate) value: &'a Value,
    /// Whether every object's members are written sorted by their names.
    pub(crate) sorted: bool,
}

impl Serialize for Written<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let sorted = self.sorted;
        let written = |value| Written { value, sorted };
        match self.value {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(boolean) => serializer.serialize_bool(*boolean),
            // The machine's width is 64 bits (x86-64, decision 0301).
            Value::Number(Number::Integer(integer)) => serializer.serialize_i64(*integer as i64),
            Value::Number(Number::Double(double)) if double.is_nan() => serializer.serialize_unit(),
            Value::Number(Number::Double(double)) if double.is_infinite() => {
                serializer.serialize_f64(f64::MAX.copysign(*double))
            }
            Value::Number(Number::Double(double)) => serializer.serialize_f64(*double),
            Value::Number(Number::Literal(literal)) => {
                serializer.serialize_newtype_struct(atomos_json::NUMBER_AS_WRITTEN, literal.text())
            }
            Value::String(text) => serializer.serialize_str(text),
            Value::Array(array) => {
                let mut sequence = serializer.serialize_seq(Some(array.len()))?;
                for element in array.iter() {
                    sequence.serialize_element(&written(element))?;
                }
                sequence.end()
            }
            Value::Object(object) => {
                let mut members: Vec<_> = object.iter().collect();
                if sorted {
                    members.sort_by_key(|(name, _)| *name);
                }
                let mut map = serializer.serialize_map(Some(members.len()))?;
                for (name, value) in members {
                    map.serialize_entry(&**name, &written(value))?;
                }
                map.end()
            }
        }
    }
}

/// The value as compact JSON, its members in their order.
pub(crate) fn compact(value: &Value) -> String {
    // A value is always JSON -- its keys are strings, a number that is not
    // finite is written as one that is -- and a `String` takes any text, so
    // the writer refuses only a value nested past its depth, 127 levels,
    // which is given as no text.
    atomos_json::to_string(&Written {
        value,
        sorted: false,
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    mod reading {
        use atomos_json::from_str;
        use serde::Deserialize as _;
        use serde::de::Expected;

        use crate::value::Value;
        use crate::value::serde::Making;

        /// Verifies: REQ-JQ-5. Technique: partition, members out of their
        /// names' order, of each kind of value. Oracle: specification,
        /// REQ-JQ-5 (each object's members in the order read) and RFC 8259
        /// for each value's compact form.
        #[test]
        fn an_object_keeps_its_members_in_the_order_the_text_writes_them() {
            let value: Value = from_str(r#"{"b": 1, "a": [true, null, 2.5, "x"]}"#).expect("JSON");
            assert_eq!(value.to_json(), r#"{"b":1,"a":[true,null,2.5,"x"]}"#);
        }

        /// Verifies: REQ-JQ-1, REQ-JQ-5. Technique: partition, a name
        /// written twice with another between. Oracle: jq 1.7.1 as a black
        /// box, which reads the same text as `{"a":3,"b":2}` (measured on a
        /// build VM, 2026-12-29).
        #[test]
        fn a_name_written_twice_takes_the_later_value_in_the_earlier_place() {
            let value: Value = from_str(r#"{"a": 1, "b": 2, "a": 3}"#).expect("JSON");
            assert_eq!(value.to_json(), r#"{"a":3,"b":2}"#);
        }

        /// The value of `text` read as jq reads its input, numbers as
        /// written.
        fn read(text: &str) -> Value {
            let mut deserializer =
                atomos_json::Deserializer::from_slice(text.as_bytes()).numbers_as_written();
            Value::deserialize(&mut deserializer).expect("JSON")
        }

        /// Verifies: REQ-JQ-5. Technique: boundary, the integers about
        /// 64 bits, a number past the largest double, one with more digits
        /// than a double keeps, one past the least. Oracle: jq 1.7.1 as a
        /// black box (each written back as jq writes it, measured on the
        /// workstation, 2026-12-31: `1e400` as `1E+400`, `1.10e400` as
        /// `1.10E+400`, `1e-400` as `1E-400`), and an integer within
        /// `i64` kept exactly (REQ-JQ-5).
        #[test]
        fn a_number_no_integer_or_double_holds_is_written_back_as_jq_writes_it() {
            let cases = [
                ("18446744073709551615", "18446744073709551615"),
                ("18446744073709551616", "18446744073709551616"),
                ("-9223372036854775809", "-9223372036854775809"),
                ("-9223372036854775808", "-9223372036854775808"),
                (
                    "1234567890123456789012345678901234567890",
                    "1234567890123456789012345678901234567890",
                ),
                ("1e400", "1E+400"),
                ("-1E400", "-1E+400"),
                ("1.10e400", "1.10E+400"),
                ("1e-400", "1E-400"),
                ("1.000000000000000000001", "1.000000000000000000001"),
                (
                    "123456789012345678901234567890.5",
                    "123456789012345678901234567890.5",
                ),
                (
                    "0.00000000000000000000000000001234567890123456789",
                    "1.234567890123456789E-29",
                ),
                ("1e999999999", "1E+999999999"),
                ("1e1000000000", "1.7976931348623157e+308"),
                ("-5", "-5"),
                ("0.1", "0.1"),
            ];
            for (text, written) in cases {
                assert_eq!(read(text).to_json(), written, "{text}");
            }
            let read_unasked: Value = from_str("18446744073709551615").expect("JSON");
            assert_eq!(read_unasked.to_json(), "18446744073709551615");
        }

        /// Verifies: REQ-JQ-5, REQ-JQ-6. Technique: boundary, a number
        /// 4,096 bytes long and one a byte longer. Oracle: specification,
        /// atomos-json's bound of a number kept as written (a longer one is
        /// read as the double nearest it, so that what a value keeps of one
        /// number is bounded).
        #[test]
        fn a_number_is_kept_as_written_up_to_4096_bytes() {
            let at_the_bound = format!("0.{}", "3".repeat(4094));
            assert_eq!(read(&at_the_bound).to_json(), at_the_bound);
            let past = format!("0.{}", "3".repeat(4095));
            assert_eq!(read(&past).to_json(), "0.3333333333333333");
        }

        /// Verifies: REQ-JQ-6. Technique: partition, an array not closed
        /// and an object whose name is no string. Oracle: specification,
        /// RFC 8259 sections 4 and 5 (a name is a string; an array ends in
        /// its closing bracket).
        #[test]
        fn a_text_that_is_no_json_is_refused() {
            assert!(from_str::<Value>("[1,").is_err());
            assert!(from_str::<Value>("{1:2}").is_err());
        }

        /// Verifies: REQ-JQ-1. Technique: partition, the visitor's own
        /// words. Oracle: specification, serde's `Expected`, which a
        /// reader's error of the wrong kind says.
        #[test]
        fn the_reader_of_a_value_expects_any_json_value() {
            let expected: &dyn Expected = &Making;
            assert_eq!(expected.to_string(), "any JSON value");
        }
    }

    mod writing {
        use std::rc::Rc;

        use crate::value::serde::{Written, compact};
        use crate::value::{Map, Value};

        /// Verifies: REQ-JQ-5. Technique: partition, each number that is
        /// not finite. Oracle: specification, REQ-JQ-5 (NaN as `null`, an
        /// infinity as the largest finite double of its sign, IEEE 754's
        /// 1.7976931348623157e308).
        #[test]
        fn nan_is_written_as_null_and_an_infinity_as_the_largest_double_of_its_sign() {
            let values: Value = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY]
                .into_iter()
                .map(Value::from)
                .collect();
            assert_eq!(
                compact(&values),
                "[null,1.7976931348623157e+308,-1.7976931348623157e+308]"
            );
        }

        /// Verifies: REQ-JQ-4, REQ-JQ-5. Technique: partition, sorted and
        /// not, an object inside an object. Oracle: specification, jq's
        /// manual on `--sort-keys` (each object's members by their names,
        /// nested ones too) and REQ-JQ-5 (else in the order made).
        #[test]
        fn sorted_writes_every_object_s_members_by_their_names() {
            let inner: Map = [(Rc::from("d"), Value::Null), (Rc::from("c"), Value::Null)]
                .into_iter()
                .collect();
            let outer: Map = [
                (Rc::from("b"), Value::object(inner)),
                (Rc::from("a"), Value::Bool(false)),
            ]
            .into_iter()
            .collect();
            let value = Value::object(outer);
            let sorted = atomos_json::to_string(&Written {
                value: &value,
                sorted: true,
            })
            .expect("written");
            assert_eq!(sorted, r#"{"a":false,"b":{"c":null,"d":null}}"#);
            assert_eq!(compact(&value), r#"{"b":{"d":null,"c":null},"a":false}"#);
        }
    }
}
