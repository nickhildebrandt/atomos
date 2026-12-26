// SPDX-License-Identifier: Apache-2.0

//! The values of the model narrower than a text or an integer: a count, a
//! level of protection, a language tag and a SHA-512 digest. Each is a
//! type that holds no other value -- the wrong state impossible by
//! construction -- read by the model's reader as strictly, and its schema
//! says the same bound, so that the reader and the schema refuse alike.

use crate::element::{Definitions, Element, Malformed, integer, object, wrong};
use crate::json::{Integer, Value};

/// How many of something: an integer from 0 to 2^53 - 1.
///
/// ```compile_fail
/// // A count is made by its constructor alone, which refuses one below 0.
/// let below = atomos_doc_model::Count(atomos_doc_model::json::Integer::MIN);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Count(Integer);

/// An integer below zero, which no count is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a count below zero")]
pub struct Negative;

impl Count {
    /// `count`, where it is 0 or more.
    ///
    /// # Errors
    ///
    /// [`Negative`] where it is below zero.
    pub fn new(count: Integer) -> Result<Self, Negative> {
        if count.value() < 0 {
            Err(Negative)
        } else {
            Ok(Self(count))
        }
    }

    /// The count.
    #[must_use]
    pub fn value(self) -> i64 {
        self.0.value()
    }
}

impl From<u32> for Count {
    fn from(count: u32) -> Self {
        Self(Integer::from(count))
    }
}

impl Element for Count {
    fn encode(&self) -> Value {
        Value::Integer(self.0)
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let read = integer(value, at)?;
        Self::new(read).map_err(|_| wrong(at, "a count, 0 or more"))
    }

    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::Text("integer".to_owned())),
            ("minimum", Value::Integer(Integer::from(0_u8))),
            ("maximum", Value::Integer(Integer::MAX)),
        ])
    }
}

/// A claim's level, 1 to 4 (decision 0259 §7): how far a test reaches to
/// break it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// 1.
    One,
    /// 2.
    Two,
    /// 3.
    Three,
    /// 4.
    Four,
}

impl Level {
    /// Every level, in order.
    pub const ALL: [Self; 4] = [Self::One, Self::Two, Self::Three, Self::Four];

    /// Its number, 1 to 4.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
        }
    }
}

impl Element for Level {
    fn encode(&self) -> Value {
        Value::Integer(Integer::from(self.number()))
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let read = integer(value, at)?;
        Self::ALL
            .into_iter()
            .find(|level| i64::from(level.number()) == read.value())
            .ok_or_else(|| wrong(at, "a level, 1 to 4"))
    }

    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::Text("integer".to_owned())),
            ("minimum", Value::Integer(Integer::from(1_u8))),
            ("maximum", Value::Integer(Integer::from(4_u8))),
        ])
    }
}

/// The schema's pattern of a [`Language`]: [`is_language_tag`] as
/// ECMA-262 reads a pattern.
pub const LANGUAGE_PATTERN: &str = "^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$";

/// The language a document is written in, a tag of BCP 47 in the forms
/// [`is_language_tag`] takes.
///
/// ```compile_fail
/// // A language is made by its constructor alone, which refuses a locale.
/// let locale = atomos_doc_model::Language("de_DE.UTF-8".to_owned());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Language(String);

/// A text that is no language tag [`is_language_tag`] takes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a language tag of BCP 47 (RFC 5646): language[-Script][-REGION]")]
pub struct NotALanguage;

impl Language {
    /// `tag`, where it is a language tag.
    ///
    /// # Errors
    ///
    /// [`NotALanguage`] where it is none.
    pub fn new(tag: impl Into<String>) -> Result<Self, NotALanguage> {
        let tag = tag.into();
        if is_language_tag(&tag) {
            Ok(Self(tag))
        } else {
            Err(NotALanguage)
        }
    }

    /// The tag.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl Element for Language {
    fn encode(&self) -> Value {
        Value::Text(self.0.clone())
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let Value::Text(tag) = value else {
            return Err(wrong(at, "a language tag"));
        };
        Self::new(tag.clone()).map_err(|_| wrong(at, "a language tag of BCP 47"))
    }

    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::Text("string".to_owned())),
            ("pattern", Value::Text(LANGUAGE_PATTERN.to_owned())),
        ])
    }
}

/// Whether `tag` is a language tag of BCP 47 (RFC 5646, section 2.1) of
/// the forms `language`, `language-Script`, `language-REGION` and
/// `language-Script-REGION`: a language of two or three letters, in small
/// letters; a script of four letters, a capital first (ISO 15924); a region
/// of two capitals (ISO 3166-1) or three digits (UN M.49) -- in the case
/// RFC 5646 recommends each written in. Extended languages, variants,
/// extensions and private use are not taken: no organisation's language
/// needs them, and a tag is compared as it is written. The one predicate
/// of a language: the project's `language` is held to it (Q-504), and the
/// model holds no other.
#[must_use]
pub fn is_language_tag(tag: &str) -> bool {
    let mut subtags = tag.split('-');
    let language = subtags.next().unwrap_or_default();
    if !(2..=3).contains(&language.len()) || !language.bytes().all(|byte| byte.is_ascii_lowercase())
    {
        return false;
    }
    let rest: Vec<&str> = subtags.collect();
    let rest = match rest.as_slice() {
        [script, after @ ..] if is_script(script) => after,
        all => all,
    };
    match rest {
        [] => true,
        [region] => is_region(region),
        _ => false,
    }
}

/// Whether `subtag` is a script subtag as RFC 5646 recommends it written:
/// four letters, a capital and three small ones, `Latn`.
fn is_script(subtag: &str) -> bool {
    let bytes = subtag.as_bytes();
    bytes.len() == 4
        && bytes[0].is_ascii_uppercase()
        && bytes[1..].iter().all(u8::is_ascii_lowercase)
}

/// Whether `subtag` is a region subtag as RFC 5646 recommends it written:
/// two capitals, `DE`, or three digits, `419`.
fn is_region(subtag: &str) -> bool {
    let bytes = subtag.as_bytes();
    (bytes.len() == 2 && bytes.iter().all(u8::is_ascii_uppercase))
        || (bytes.len() == 3 && bytes.iter().all(u8::is_ascii_digit))
}

/// The schema's pattern of a [`Sha512`].
pub const SHA512_PATTERN: &str = "^[0-9a-f]{128}$";

/// A SHA-512 digest, as 128 hexadecimal digits in small letters.
///
/// ```compile_fail
/// // A digest is made by its constructor alone, which refuses another text.
/// let short = atomos_doc_model::Sha512("00".to_owned());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha512(String);

/// A text that is no SHA-512 digest in small hexadecimal letters.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a SHA-512 digest: 128 hexadecimal digits in small letters")]
pub struct NotADigest;

impl Sha512 {
    /// `digest`, where it is 128 hexadecimal digits in small letters.
    ///
    /// # Errors
    ///
    /// [`NotADigest`] where it is not.
    pub fn new(digest: impl Into<String>) -> Result<Self, NotADigest> {
        let digest = digest.into();
        let hexadecimal = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if digest.len() == 128 && digest.bytes().all(hexadecimal) {
            Ok(Self(digest))
        } else {
            Err(NotADigest)
        }
    }

    /// The digits.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl Element for Sha512 {
    fn encode(&self) -> Value {
        Value::Text(self.0.clone())
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let Value::Text(digest) = value else {
            return Err(wrong(at, "a SHA-512 digest"));
        };
        Self::new(digest.clone())
            .map_err(|_| wrong(at, "a SHA-512 digest of 128 small hexadecimal digits"))
    }

    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::Text("string".to_owned())),
            ("pattern", Value::Text(SHA512_PATTERN.to_owned())),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::{Count, Language, Level, Sha512, is_language_tag};
    use crate::element::Element;
    use crate::json::{Integer, Value};

    /// Verifies: REQ-DOCUMENT-22. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_is_zero_or_more_and_a_level_one_to_four() {
        let integer = |value: i64| Value::Integer(Integer::new(value).expect("exact"));
        assert_eq!(Count::decode(&integer(0), "/c").map(Count::value), Ok(0));
        assert_eq!(
            Count::decode(&integer(-1), "/c").map_err(|wrong| wrong.at),
            Err("/c".to_owned())
        );
        assert_eq!(Count::from(7_u32).value(), 7);
        assert_eq!(Level::decode(&integer(4), "/l"), Ok(Level::Four));
        for outside in [0, 5, -7] {
            assert!(Level::decode(&integer(outside), "/l").is_err(), "{outside}");
        }
        assert!(Level::decode(&Value::Text("1".to_owned()), "/l").is_err());
        assert_eq!(Level::ALL.map(Level::number), [1, 2, 3, 4]);
        for level in Level::ALL {
            assert_eq!(Level::decode(&level.encode(), "/l"), Ok(level));
        }
    }

    /// Verifies: REQ-DOCUMENT-22. Technique: partition. Oracle: specification.
    #[test]
    fn a_language_is_a_tag_of_bcp_47_and_a_locale_is_refused() {
        // As RFC 5646, section 2.1, writes them: a language alone of two
        // and of three letters, with a script, a region of letters or of
        // digits, both; and each part one letter short, one over, in the
        // wrong case, out of order, or another form of tag.
        for tag in [
            "en",
            "de",
            "gsw",
            "de-DE",
            "sr-Latn",
            "sr-Latn-RS",
            "es-419",
            "zh-Hant",
            "zh-Hant-TW",
        ] {
            assert!(is_language_tag(tag), "{tag}");
            assert_eq!(
                Language::new(tag).map(|tag| tag.as_text().to_owned()),
                Ok(tag.to_owned())
            );
        }
        for wrong in [
            "",
            "e",
            "engl",
            "EN",
            "en-",
            "-en",
            "en-de",
            "en-D",
            "en-DEU",
            "en-41",
            "en-4190",
            "sr-latn",
            "sr-LATN",
            "sr-Lat",
            "sr-RS-Latn",
            "de-DE-1996",
            "en-GB-oxendict",
            "x-private",
            "de_DE",
            "de_DE.UTF-8",
            "en-Latn-",
            "en-DE-DE",
            "english",
        ] {
            assert!(Language::new(wrong).is_err(), "{wrong}");
        }
        assert!(Language::decode(&Value::Integer(Integer::from(1_u8)), "/g").is_err());
    }

    /// Verifies: REQ-DOCUMENT-22. Technique: boundary. Oracle: specification.
    #[test]
    fn a_digest_is_128_small_hexadecimal_digits() {
        let digest = "9f".repeat(64);
        assert_eq!(
            Sha512::new(digest.as_str()).map(|digest| digest.as_text().len()),
            Ok(128)
        );
        for wrong in [
            "00".to_owned(),
            "0".repeat(127),
            "0".repeat(129),
            "A".repeat(128),
            "g".repeat(128),
        ] {
            assert!(Sha512::new(wrong.as_str()).is_err(), "{wrong}");
        }
        assert!(Sha512::decode(&Value::Integer(Integer::from(1_u8)), "/s").is_err());
        assert_eq!(
            Sha512::decode(&Value::Text("0".repeat(127)), "/s").map_err(|wrong| wrong.problem),
            Err("expected a SHA-512 digest of 128 small hexadecimal digits".to_owned())
        );
        assert_eq!(
            Sha512::decode(&Value::Text(digest.clone()), "/s")
                .map(|read| read.as_text().to_owned()),
            Ok(digest)
        );
    }
}
