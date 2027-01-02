// SPDX-License-Identifier: MIT OR Apache-2.0

//! Numbers as written (`Deserializer::numbers_as_written`, norms-r42-5 and
//! the coordinator's ruling of 2026-12-31 23:2x, for jq's numbers, roadmap
//! M24.46): a reader that asks hands a visitor each number that no `i64`,
//! no `u64` and no `f64` holds as its text, and every other number as the
//! reader that does not ask hands it; a reader that does not ask reads as
//! before.
//!
//! Technique: boundary at the edges of each kind -- `u64::MAX` and one
//! above, `i64::MIN` and one below, the greatest double and beyond, the
//! least and below, the bound of the text's length -- partition of the
//! forms a number is written in, and a property over generated numbers.
//! Oracle: the integer types' range, the double's shortest text
//! (`serde_json` 1.0.157 with `float_roundtrip`, the reader atomos-json
//! was adopted from), and RFC 8259 §6's grammar of a number.

use std::fmt;

use atomos_json::{Deserializer, Value};
use proptest::prelude::*;
use serde::de::{self, Deserialize, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};

/// What a visitor that takes any value was handed.
#[derive(Debug, PartialEq)]
enum Handed {
    Unsigned(u64),
    Signed(i64),
    Double(f64),
    /// A number handed as its text.
    Written(String),
    List(Vec<Handed>),
}

/// The visitor of [`Handed`].
struct Taking;

impl<'de> Visitor<'de> for Taking {
    type Value = Handed;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a number or a list of them")
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Handed, E> {
        Ok(Handed::Unsigned(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Handed, E> {
        Ok(Handed::Signed(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Handed, E> {
        Ok(Handed::Double(value))
    }

    fn visit_newtype_struct<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Handed, D::Error> {
        String::deserialize(deserializer).map(Handed::Written)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Handed, A::Error> {
        let mut list = Vec::new();
        while let Some(handed) = seq.next_element()? {
            list.push(handed);
        }
        Ok(Handed::List(list))
    }
}

impl<'de> Deserialize<'de> for Handed {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Taking)
    }
}

/// `text` read by a reader that asks for numbers as written, from a slice
/// and from a stream, which must agree, as must their refusals' places.
fn asked(text: &str) -> Result<Handed, atomos_json::Error> {
    let sliced = {
        let mut deserializer = Deserializer::from_slice(text.as_bytes()).numbers_as_written();
        Handed::deserialize(&mut deserializer).and_then(|handed| {
            deserializer.end()?;
            Ok(handed)
        })
    };
    let streamed = {
        let mut deserializer = Deserializer::from_reader(text.as_bytes()).numbers_as_written();
        Handed::deserialize(&mut deserializer).and_then(|handed| {
            deserializer.end()?;
            Ok(handed)
        })
    };
    match (&sliced, &streamed) {
        (Ok(left), Ok(right)) => assert_eq!(left, right, "{text}"),
        (Err(left), Err(right)) => {
            assert_eq!(
                (left.line(), left.column(), left.fault()),
                (right.line(), right.column(), right.fault()),
                "{text}"
            );
        }
        _ => panic!("{text}: the slice read {sliced:?}, the stream {streamed:?}"),
    }
    sliced
}

/// `text` read by a reader that does not ask.
fn plain(text: &str) -> Result<Handed, atomos_json::Error> {
    let mut deserializer = Deserializer::from_slice(text.as_bytes());
    Handed::deserialize(&mut deserializer).and_then(|handed| {
        deserializer.end()?;
        Ok(handed)
    })
}

/// A number handed as `text`.
fn handed_as_written(text: &str) -> Handed {
    Handed::Written(text.to_owned())
}

/// The integers beyond 64 bits come as written; `u64::MAX` and `i64::MIN`
/// as the integers they are.
#[test]
fn an_integer_beyond_64_bits_comes_as_written() {
    let cases = [
        ("18446744073709551615", Handed::Unsigned(u64::MAX)),
        (
            "18446744073709551616",
            handed_as_written("18446744073709551616"),
        ),
        ("-9223372036854775808", Handed::Signed(i64::MIN)),
        (
            "-9223372036854775809",
            handed_as_written("-9223372036854775809"),
        ),
        (
            "1234567890123456789012345678901234567890",
            handed_as_written("1234567890123456789012345678901234567890"),
        ),
        (
            "-1234567890123456789012345678901234567890",
            handed_as_written("-1234567890123456789012345678901234567890"),
        ),
    ];
    for (text, handed) in cases {
        assert_eq!(asked(text).unwrap(), handed, "{text}");
    }
}

/// A number the double it reads as holds -- its shortest text the same
/// number -- comes as that double, whatever its zeros and exponent; one
/// the double rounds, or that no double is near, as written.
#[test]
fn a_number_comes_as_a_double_only_where_the_double_holds_it() {
    let doubles = [
        ("0.1", 0.1),
        ("1e2", 100.0),
        ("1.50", 1.5),
        ("-0", -0.0),
        ("-0.0e7", -0.0),
        ("0e-500", 0.0),
        ("1.7976931348623157e308", f64::MAX),
        ("5e-324", 5e-324),
        ("9007199254740992.0", 9_007_199_254_740_992.0),
        ("1.8446744073709552e19", 1.844_674_407_370_955_2e19),
    ];
    for (text, double) in doubles {
        assert_eq!(asked(text).unwrap(), Handed::Double(double), "{text}");
    }
    for text in [
        "1e400",
        "-1e400",
        "1E+400",
        "1.10e400",
        "1e-400",
        "2e-324",
        "1.000000000000000000001",
        "9007199254740993.0",
        "18446744073709551616.0",
        "1.7976931348623159e308",
        "123456789012345678901234567890.5",
        "1e99999999999999999999",
    ] {
        assert_eq!(asked(text).unwrap(), handed_as_written(text), "{text}");
    }
}

/// A reader that does not ask reads every number as before: the double
/// nearest it, or the refusal of one no double is near -- past the
/// greatest, or other than zero and nearer zero than the least, which the
/// reader that asks is handed as written by the same predicate.
#[test]
fn a_reader_that_does_not_ask_reads_as_before() {
    assert_eq!(
        plain("18446744073709551616").unwrap(),
        Handed::Double(18_446_744_073_709_551_616.0)
    );
    assert_eq!(
        plain("1.000000000000000000001").unwrap(),
        Handed::Double(1.0)
    );
    for (text, words) in [
        ("1e400", "number out of range"),
        ("1e-400", "number nearer zero than a float holds"),
        ("-2e-324", "number nearer zero than a float holds"),
    ] {
        let refused = plain(text).unwrap_err();
        assert_eq!(refused.fault(), "it is no JSON", "{text}");
        assert!(
            atomos_error::said(&refused).starts_with(words),
            "{text}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// After a number come as written the input goes on: in a list, and in a
/// stream of texts.
#[test]
fn the_input_goes_on_after_a_number_come_as_written() {
    assert_eq!(
        asked("[1e400, 2, 18446744073709551616,-1E-999]").unwrap(),
        Handed::List(vec![
            handed_as_written("1e400"),
            Handed::Unsigned(2),
            handed_as_written("18446744073709551616"),
            handed_as_written("-1E-999"),
        ])
    );
    let stream: Vec<Handed> = Deserializer::from_reader(&b"1e400 7\n1e99999 [0.5]"[..])
        .numbers_as_written()
        .into_stream()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        stream,
        [
            handed_as_written("1e400"),
            Handed::Unsigned(7),
            handed_as_written("1e99999"),
            Handed::List(vec![Handed::Double(0.5)]),
        ]
    );
}

/// A text that is no number by JSON's grammar is refused by a reader that
/// asks exactly as by one that does not, at the same place.
#[test]
fn a_text_that_is_no_number_is_refused_as_before() {
    for text in [
        "01", "-", "-a", "1.", "1.e5", "1e", "1e+", "1e4.0", "-01e400", ".5", "+1",
    ] {
        let asked = asked(text).unwrap_err();
        let before = plain(text).unwrap_err();
        assert_eq!(
            (asked.line(), asked.column(), asked.fault()),
            (before.line(), before.column(), before.fault()),
            "{text}"
        );
        assert_eq!(
            atomos_error::said(&asked),
            atomos_error::said(&before),
            "{text}"
        );
    }
}

/// A visitor that takes no number as written refuses one in the category
/// of data, never reads it as something else: atomos-json's own value.
#[test]
fn a_visitor_that_takes_no_number_as_written_refuses_one() {
    let mut deserializer = Deserializer::from_slice(b"[1, 1e400]").numbers_as_written();
    let refused = Value::deserialize(&mut deserializer).unwrap_err();
    assert_eq!(
        refused.fault(),
        "a value is not what the document holds there"
    );
    assert_eq!(refused.line(), 1);
    assert!(
        (5..=10).contains(&refused.column()),
        "{}",
        atomos_error::said(&refused)
    );
}

/// A number up to 4,096 bytes comes as written; a longer one as the reader
/// that does not ask reads it.
#[test]
fn a_number_longer_than_the_bound_is_read_as_before() {
    let at_the_bound = format!("0.{}", "3".repeat(4094));
    assert_eq!(at_the_bound.len(), 4096);
    assert_eq!(
        asked(&at_the_bound).unwrap(),
        handed_as_written(&at_the_bound)
    );
    let past = format!("0.{}", "3".repeat(4095));
    assert_eq!(asked(&past).unwrap(), plain(&past).unwrap());
    assert_eq!(asked(&past).unwrap(), Handed::Double(1.0 / 3.0));
    let past_any_double = format!("1{}", "0".repeat(4096));
    assert_eq!(
        atomos_error::said(&asked(&past_any_double).unwrap_err()),
        atomos_error::said(&plain(&past_any_double).unwrap_err())
    );
}

/// A number written as its text, as `NUMBER_AS_WRITTEN` asks.
struct AsWritten<'a>(&'a str);

impl Serialize for AsWritten<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct(atomos_json::NUMBER_AS_WRITTEN, self.0)
    }
}

/// A number as written is written back as its text, compact and
/// indented, beside the rest; one read as written comes back as the text
/// it was read from.
#[test]
fn a_number_as_written_is_written_back_as_its_text() {
    let numbers = [AsWritten("1E+400"), AsWritten("-9223372036854775809")];
    assert_eq!(
        atomos_json::to_string(&numbers).unwrap(),
        "[1E+400,-9223372036854775809]"
    );
    assert_eq!(
        atomos_json::to_string_pretty(&numbers).unwrap(),
        "[\n  1E+400,\n  -9223372036854775809\n]"
    );
    for text in ["18446744073709551616", "1.000000000000000000001", "-1e-400"] {
        let Handed::Written(read) = asked(text).unwrap() else {
            panic!("{text} comes as written");
        };
        assert_eq!(atomos_json::to_string(&AsWritten(&read)).unwrap(), text);
    }
}

/// A text that is no one number by JSON's grammar is never written as a
/// number; a value, and so the canonical form, takes no number as written.
#[test]
fn only_a_number_s_text_is_written_as_a_number_and_a_value_takes_none() {
    for text in [
        "", "1e", "01", "1 ", " 1", "1,2", "\"1\"", "NaN", "+1", "0x10",
    ] {
        assert!(
            atomos_json::to_string(&AsWritten(text)).is_err(),
            "{text:?}"
        );
    }
    assert!(atomos_json::to_value(AsWritten("1")).is_err());
    assert!(atomos_json::canonical::to_string(&AsWritten("1")).is_err());
}

/// A number by JSON's grammar: a sign, an integer, a fraction and an
/// exponent, each drawn long or short.
fn json_number() -> impl Strategy<Value = String> {
    (
        any::<bool>(),
        prop_oneof!["0", "[1-9][0-9]{0,45}"],
        prop::option::of("[0-9]{1,30}"),
        prop::option::of(("[eE]", "[+-]?", "[0-9]{1,4}")),
    )
        .prop_map(|(negative, integer, fraction, exponent)| {
            let mut text = String::new();
            if negative {
                text.push('-');
            }
            text.push_str(&integer);
            if let Some(fraction) = fraction {
                text.push('.');
                text.push_str(&fraction);
            }
            if let Some((mark, sign, digits)) = exponent {
                text.push_str(&mark);
                text.push_str(&sign);
                text.push_str(&digits);
            }
            text
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any number comes as written, exactly its text, or as the reader
    /// that does not ask reads it; as a double only where the double's
    /// shortest text, read back by `serde_json`, and the text are the same
    /// number, its own text never needed.
    #[test]
    fn any_number_comes_as_written_or_as_before(text in json_number()) {
        let handed = asked(&text).unwrap();
        match &handed {
            Handed::Written(kept) => {
                prop_assert_eq!(kept, &text);
                // No integer of 64 bits holds it, and no double does.
                prop_assert!(text.parse::<u64>().is_err() && text.parse::<i64>().is_err());
                if let Ok(double) = serde_json::from_str::<f64>(&text) {
                    prop_assert_ne!(
                        canonical(&serde_json::to_string(&double).unwrap()),
                        canonical(&text)
                    );
                }
            }
            Handed::Double(double) => {
                prop_assert_eq!(&plain(&text).unwrap(), &handed);
                prop_assert_eq!(
                    canonical(&serde_json::to_string(double).unwrap()),
                    canonical(&text)
                );
            }
            other => {
                prop_assert_eq!(&plain(&text).unwrap(), other);
            }
        }
    }
}

/// A number's value as its sign, its digits without the zeros before and
/// after them, and their exponent, zero as `0`: two texts of one number
/// alike; written apart from the crate's own comparison, as an oracle is.
fn canonical(text: &str) -> String {
    let (negative, text) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let (significand, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let exponent: i128 = exponent
        .trim_start_matches('+')
        .parse()
        .unwrap_or(i128::MAX);
    let (integer, fraction) = significand.split_once('.').unwrap_or((significand, ""));
    let digits = format!("{integer}{fraction}");
    let digits = digits.trim_start_matches('0');
    let trailing = digits.len() - digits.trim_end_matches('0').len();
    let digits = digits.trim_end_matches('0');
    if digits.is_empty() {
        return "0".to_owned();
    }
    let exponent =
        exponent - i128::try_from(fraction.len()).unwrap() + i128::try_from(trailing).unwrap();
    format!("{}{digits}e{exponent}", if negative { "-" } else { "" })
}
