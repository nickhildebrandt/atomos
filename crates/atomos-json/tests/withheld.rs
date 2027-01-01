// SPDX-License-Identifier: MIT OR Apache-2.0

//! No refusal says what it read (CONTRIBUTING §6, rule C-SECRET-1;
//! D-20261225-0413-6): a secret or a number seeded where a refusal follows
//! -- a value of the wrong type, one out of range, an unknown variant, an
//! unknown field, a field written twice, a value after the document's end
//! -- is said by its kind and its place, and no part of it is in the
//! refusal's `Display`, its `Debug`, the error said whole with every cause,
//! or the `io::Error` it becomes; by every reader, from text, bytes and a
//! stream, from a `Value`, and from canonical JSON.
//!
//! Technique: property over generated secrets and numbers, each placed in
//! every refused place of a derived type; and a breaker, the unchanged
//! `serde_json` 1.0.158, whose refusals of the same texts say the secret,
//! held to fail the oracle. Oracle: `atomos_testkit::withheld::part_said`.

use std::io;

use atomos_json::Value;
use atomos_testkit::withheld::{part_said, secret, secret_number};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use serde::Deserialize;

/// A record of fields of every kind a refusal can follow on.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "read to be refused, never looked at")]
struct Record {
    name: String,
    port: u8,
    enabled: bool,
    mode: Mode,
}

/// A choice of words.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    Plain,
    Sealed,
}

/// The texts a record is refused for, each with the secret `secret` or
/// the number `number` in its refused place, and whether the unchanged
/// `serde_json` says the seed in its refusal: a value of the wrong type,
/// one out of range, a float where an integer goes, an unknown variant, an
/// unknown field, a field written twice, a value after the end.
fn refused_texts(secret: &str, number: u64) -> Vec<(String, bool)> {
    let record = |name: &str, port: &str, enabled: &str, mode: &str| {
        format!(r#"{{"name":{name},"port":{port},"enabled":{enabled},"mode":{mode}}}"#)
    };
    let quoted = format!("\"{secret}\"");
    let number = number.to_string();
    vec![
        (record("\"a\"", &quoted, "true", "\"plain\""), true),
        (record("\"a\"", &number, "true", "\"plain\""), true),
        (
            record("\"a\"", &format!("{number}.5"), "true", "\"plain\""),
            true,
        ),
        (record(&number, "1", "true", "\"plain\""), true),
        (record("\"a\"", "1", &quoted, "\"plain\""), true),
        (record("\"a\"", "1", "true", &quoted), true),
        (
            format!(r#"{{"name":"a","port":1,"enabled":true,"mode":"plain",{quoted}:1}}"#),
            true,
        ),
        (
            format!(
                r#"{{"name":{quoted},"name":{quoted},"port":1,"enabled":true,"mode":"plain"}}"#
            ),
            false,
        ),
        (
            format!("{} {quoted}", record("\"a\"", "1", "true", "\"plain\"")),
            false,
        ),
    ]
}

/// Everything a refusal is said as: its text, its `Debug`, the error with
/// every cause, and the `io::Error` it becomes.
fn said_every_way(refused: atomos_json::Error) -> Vec<String> {
    vec![
        refused.to_string(),
        format!("{refused:?}"),
        atomos_error::said(&refused),
        io::Error::from(refused).to_string(),
    ]
}

/// The refusals of `text` by every reader: of text, of bytes, of a stream,
/// of the `Value` read from it where it is one, and of its canonical form
/// where it has one.
fn refusals_of(text: &str) -> Vec<String> {
    let mut said = Vec::new();
    for read in [
        atomos_json::from_str::<Record>(text),
        atomos_json::from_slice::<Record>(text.as_bytes()),
        atomos_json::from_reader::<_, Record>(text.as_bytes()),
    ] {
        said.extend(said_every_way(read.expect_err("a refusal")));
    }
    // A tree keeps the last of a name written twice, so the record read
    // from it may be one.
    if let Ok(value) = atomos_json::from_str::<Value>(text) {
        if let Err(refused) = atomos_json::from_value::<Record>(value.clone()) {
            said.extend(said_every_way(refused));
        }
        if let Ok(canonical) = atomos_json::canonical::to_string(&value)
            && let Err(refused) = atomos_json::canonical::from_slice::<Value>(canonical.as_bytes())
                .and_then(|_| {
                    atomos_json::from_str::<Record>(&canonical)
                        .map_err(atomos_json::canonical::Error::Data)
                })
        {
            said.push(refused.to_string());
            said.push(format!("{refused:?}"));
            said.push(atomos_error::said(&refused));
        }
    }
    // Canonical JSON refuses a name written twice itself.
    if let Err(refused) = atomos_json::canonical::from_slice::<Value>(text.as_bytes()) {
        said.push(refused.to_string());
        said.push(format!("{refused:?}"));
        said.push(atomos_error::said(&refused));
    }
    said
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-261. Technique: property. Oracle: specification
    /// (C-SECRET-1).
    #[test]
    fn no_refusal_says_the_secret_or_the_number_it_read(
        secret in secret(),
        number in secret_number(),
    ) {
        for (text, theirs_say_it) in refused_texts(&secret, number) {
            let digits = number.to_string();
            for said in refusals_of(&text) {
                prop_assert_eq!(part_said(&secret, &said), None, "{} said {}", text, said);
                prop_assert_eq!(part_said(&digits, &said), None, "{} said {}", text, said);
            }
            // The breaker: the unchanged original says the seed, and the
            // oracle finds it there.
            let theirs = serde_json::from_str::<Record>(&text).expect_err("refused").to_string();
            prop_assert_eq!(
                part_said(&secret, &theirs).is_some() || part_said(&digits, &theirs).is_some(),
                theirs_say_it,
                "{} said by serde_json as {}",
                text,
                theirs
            );
        }
    }

    /// Verifies: REQ-FORMAT-261. Technique: property. Oracle: specification
    /// (C-SECRET-1). A refusal says the kind of what it read: text as text,
    /// a number as an integer, never the value.
    #[test]
    fn a_refused_value_is_said_by_its_kind(secret in secret(), number in secret_number()) {
        let text = format!(r#"{{"name":"a","port":"{secret}","enabled":true,"mode":"plain"}}"#);
        let refused = atomos_json::from_str::<Record>(&text).expect_err("text is no u8");
        prop_assert!(refused.to_string().starts_with("invalid type: text, expected u8 at line 1"));
        let text = format!(r#"{{"name":"a","port":{number},"enabled":true,"mode":"plain"}}"#);
        let refused = atomos_json::from_str::<Record>(&text).expect_err("past a u8");
        prop_assert!(refused.to_string().starts_with("invalid value: an integer, expected u8 at line 1"));
        let text = format!(r#"{{"name":"a","port":1,"enabled":true,"mode":"{secret}"}}"#);
        let refused = atomos_json::from_str::<Record>(&text).expect_err("no mode");
        prop_assert!(refused
            .to_string()
            .starts_with("unknown variant, expected `plain` or `sealed` at line 1"));
        let text = format!(r#"{{"name":"a","{secret}":1}}"#);
        let refused = atomos_json::from_str::<Record>(&text).expect_err("no field");
        prop_assert!(refused
            .to_string()
            .starts_with("unknown field, expected one of `name`, `port`, `enabled`, `mode` at line 1"));
    }
}

/// Verifies: REQ-FORMAT-261. Technique: partition. Oracle: specification.
/// A type that takes no variant or no field says so, and one of one says
/// that one, never the word read.
#[test]
fn a_type_of_no_word_or_of_one_says_so() {
    /// No variant.
    #[derive(Debug, Deserialize)]
    enum Never {}
    /// One variant.
    #[derive(Debug, Deserialize)]
    enum Only {
        One,
    }
    /// No field.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    /// One field.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read to be refused, never looked at")]
    struct Single {
        one: u8,
    }
    let said = |refused: atomos_json::Error| refused.to_string();
    assert_eq!(
        said(atomos_json::from_str::<Never>("\"Q7secret\"").expect_err("no variant")),
        "unknown variant, there are no variants at line 1 column 10"
    );
    assert_eq!(
        said(atomos_json::from_str::<Only>("\"Q7secret\"").expect_err("not the one")),
        "unknown variant, expected `One` at line 1 column 10"
    );
    assert_eq!(
        said(atomos_json::from_str::<Empty>("{\"Q7secret\":1}").expect_err("no field")),
        "unknown field, there are no fields at line 1 column 11"
    );
    assert_eq!(
        said(atomos_json::from_str::<Single>("{\"Q7secret\":1}").expect_err("not the one")),
        "unknown field, expected `one` at line 1 column 11"
    );
}
