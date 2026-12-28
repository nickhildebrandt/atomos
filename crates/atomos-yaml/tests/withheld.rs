// SPDX-License-Identifier: Apache-2.0

//! No refusal says the value it read (CONTRIBUTING §6, rule C-SECRET-1;
//! D-20261225-0413-6): a secret or a number seeded where a refusal follows
//! -- a value of the wrong type, one out of range, a value where a field
//! takes none, an unknown variant, an unknown key, a field or a key
//! written twice, a value after the document's end -- is said by its kind and its place,
//! and no part of it is in the refusal's `Display`, its `Debug`, or the
//! error said whole.
//!
//! Technique: property over generated secrets and numbers, each placed in
//! every refused place of a derived type; and a breaker, serde's own
//! `Unexpected` and its default `unknown_field`, held to fail the oracle.
//! Oracle: `atomos_testkit::withheld::part_said`.

use atomos_testkit::withheld::{part_said, secret, secret_number};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use serde::Deserialize;
use serde::de::{Error as _, Unexpected};

/// A record of fields of every kind a refusal can follow on.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "read to be refused, never looked at")]
struct Record {
    name: String,
    port: u8,
    enabled: bool,
    mode: Mode,
    #[serde(default)]
    nothing: (),
}

/// A choice of words.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    Plain,
    Sealed,
}

/// The texts a record is refused for, each with the secret `secret` or
/// the number `number` in its refused place.
fn refused_texts(secret: &str, number: u64) -> Vec<String> {
    let record = |name: &str, port: &str, enabled: &str, mode: &str| {
        format!("name: {name}\nport: {port}\nenabled: {enabled}\nmode: {mode}\n")
    };
    let number = number.to_string();
    let valid = record("a", "1", "true", "plain");
    vec![
        record("a", secret, "true", "plain"),
        record("a", &format!("\"{secret}\""), "true", "plain"),
        record("a", &number, "true", "plain"),
        record("a", &format!("{number}.5"), "true", "plain"),
        record("a", "1", secret, "plain"),
        record("a", "1", &number, "plain"),
        record("a", "1", "true", secret),
        format!("{valid}nothing: {secret}\n"),
        format!("{valid}{secret}: 1\n"),
        format!("name: {secret}\n{valid}"),
        format!("{secret}: 1\n{secret}: 2\n{valid}"),
        format!("{valid}{secret}\n"),
    ]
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
        let digits = number.to_string();
        for text in refused_texts(&secret, number) {
            let refused = atomos_yaml::read::<Record>(&text).expect_err("a refusal");
            for said in [refused.to_string(), format!("{refused:?}"), atomos_error::said(&refused)] {
                prop_assert_eq!(part_said(&secret, &said), None, "{:?} said {}", text, said);
                prop_assert_eq!(part_said(&digits, &said), None, "{:?} said {}", text, said);
            }
        }
    }

    /// Verifies: REQ-FORMAT-261. Technique: property. Oracle: specification
    /// (C-SECRET-1). The breaker: serde's own forms say the secret, and
    /// the oracle finds it there.
    #[test]
    fn serde_s_own_forms_say_the_secret_and_are_found(secret in secret(), number in secret_number()) {
        let digits = number.to_string();
        for said in [
            serde::de::value::Error::invalid_type(Unexpected::Str(&secret), &"u8").to_string(),
            serde::de::value::Error::invalid_value(Unexpected::Unsigned(number), &"u8").to_string(),
            serde::de::value::Error::unknown_field(&secret, &["name"]).to_string(),
            serde::de::value::Error::unknown_variant(&secret, &["plain"]).to_string(),
        ] {
            prop_assert!(
                part_said(&secret, &said).is_some() || part_said(&digits, &said).is_some(),
                "{}",
                said
            );
        }
    }
}
