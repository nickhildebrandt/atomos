// SPDX-License-Identifier: Apache-2.0

//! The values of the model narrower than a text or an integer: a count, a
//! level of protection, a security level, a language tag and a SHA-512
//! digest. Each is a
//! type that holds no other value -- the wrong state impossible by
//! construction -- read by the model's reader as strictly, and its schema
//! says the same bound, so that the reader and the schema refuse alike.

use atomos_json::Value;
use atomos_json::canonical::Integer;
use serde::de::{self, Unexpected};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::element::{Definitions, Element, object};

/// How many of something: an integer from 0 to 2^53 - 1.
///
/// ```compile_fail
/// // A count is made by its constructor alone, which refuses one below 0.
/// let below = atomos_doc_model::Count(atomos_json::canonical::Integer::MIN);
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

impl Serialize for Count {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Count {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let read = Integer::deserialize(deserializer)?;
        Self::new(read).map_err(|Negative| {
            de::Error::invalid_value(Unexpected::Signed(read.value()), &"a count, 0 or more")
        })
    }
}

impl Element for Count {
    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::from("integer")),
            ("minimum", Value::from(0)),
            ("maximum", Value::from(Integer::MAX)),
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

impl Serialize for Level {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.number())
    }
}

impl<'de> Deserialize<'de> for Level {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let read = i64::deserialize(deserializer)?;
        Self::ALL
            .into_iter()
            .find(|level| i64::from(level.number()) == read)
            .ok_or_else(|| de::Error::invalid_value(Unexpected::Signed(read), &"a level, 1 to 4"))
    }
}

impl Element for Level {
    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::from("integer")),
            ("minimum", Value::from(1)),
            ("maximum", Value::from(4)),
        ])
    }
}

/// A security level of IEC 62443-3-3, 0 to 4: what a zone is capable of
/// (SL-C), 0 where no particular requirement is met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecurityLevel {
    /// SL 0.
    Zero,
    /// SL 1.
    One,
    /// SL 2.
    Two,
    /// SL 3.
    Three,
    /// SL 4.
    Four,
}

impl SecurityLevel {
    /// Every level, in order.
    pub const ALL: [Self; 5] = [Self::Zero, Self::One, Self::Two, Self::Three, Self::Four];

    /// Its number, 0 to 4.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
        }
    }
}

impl Serialize for SecurityLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.number())
    }
}

impl<'de> Deserialize<'de> for SecurityLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let read = i64::deserialize(deserializer)?;
        Self::ALL
            .into_iter()
            .find(|level| i64::from(level.number()) == read)
            .ok_or_else(|| {
                de::Error::invalid_value(Unexpected::Signed(read), &"a security level, 0 to 4")
            })
    }
}

impl Element for SecurityLevel {
    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::from("integer")),
            ("minimum", Value::from(0)),
            ("maximum", Value::from(4)),
        ])
    }
}

/// A security level a zone's asset owner set as its target (IEC
/// 62443-3-2's SL-T), 1 to 4: level 0 asks nothing and is no target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetSecurityLevel {
    /// SL 1.
    One,
    /// SL 2.
    Two,
    /// SL 3.
    Three,
    /// SL 4.
    Four,
}

impl TargetSecurityLevel {
    /// Every target, in order.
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

impl Serialize for TargetSecurityLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.number())
    }
}

impl<'de> Deserialize<'de> for TargetSecurityLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let read = i64::deserialize(deserializer)?;
        Self::ALL
            .into_iter()
            .find(|level| i64::from(level.number()) == read)
            .ok_or_else(|| {
                de::Error::invalid_value(
                    Unexpected::Signed(read),
                    &"a target security level, 1 to 4",
                )
            })
    }
}

impl Element for TargetSecurityLevel {
    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::from("integer")),
            ("minimum", Value::from(1)),
            ("maximum", Value::from(4)),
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

impl Serialize for Language {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl Element for Language {
    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::from("string")),
            ("pattern", Value::from(LANGUAGE_PATTERN)),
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

impl Serialize for Sha512 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Sha512 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl Element for Sha512 {
    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::from("string")),
            ("pattern", Value::from(SHA512_PATTERN)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::canonical::{self, Integer};

    use super::{
        Count, Language, Level, SecurityLevel, Sha512, TargetSecurityLevel, is_language_tag,
    };

    /// `input` read as a `T`, or the refusal said.
    fn read<T: serde::de::DeserializeOwned>(input: &str) -> Result<T, String> {
        atomos_json::from_str(input).map_err(|refused| atomos_error::said(&refused))
    }

    /// Verifies: REQ-COMPLIANCE-22. Technique: boundary (-1, 0, 4, 5).
    /// Oracle: specification -- IEC 62443-3-3's security levels, 0 to 4.
    ///
    /// Class: P.
    #[test]
    fn a_security_level_is_zero_to_four() {
        assert_eq!(read::<SecurityLevel>("0"), Ok(SecurityLevel::Zero));
        assert_eq!(read::<SecurityLevel>("4"), Ok(SecurityLevel::Four));
        for outside in ["5", "-1"] {
            let why = read::<SecurityLevel>(outside).expect_err(outside);
            assert!(
                why.contains("expected a security level, 0 to 4"),
                "{outside}: {why}"
            );
        }
        assert_eq!(
            SecurityLevel::ALL.map(SecurityLevel::number),
            [0, 1, 2, 3, 4]
        );
        for level in SecurityLevel::ALL {
            let written = canonical::to_string(&level).expect("canonical");
            assert_eq!(read::<SecurityLevel>(&written), Ok(level));
        }
    }

    /// Verifies: REQ-COMPLIANCE-22. Technique: boundary (0, 1, 4, 5).
    /// Oracle: specification -- the levels an asset owner sets a zone's
    /// target to, IEC 62443-3-3's 1 to 4; level 0 asks nothing and is no
    /// target.
    ///
    /// Class: P.
    #[test]
    fn a_target_security_level_is_one_to_four() {
        assert_eq!(
            read::<TargetSecurityLevel>("1"),
            Ok(TargetSecurityLevel::One)
        );
        assert_eq!(
            read::<TargetSecurityLevel>("4"),
            Ok(TargetSecurityLevel::Four)
        );
        for outside in ["0", "5"] {
            let why = read::<TargetSecurityLevel>(outside).expect_err(outside);
            assert!(
                why.contains("expected a target security level, 1 to 4"),
                "{outside}: {why}"
            );
        }
        assert_eq!(
            TargetSecurityLevel::ALL.map(TargetSecurityLevel::number),
            [1, 2, 3, 4]
        );
        for level in TargetSecurityLevel::ALL {
            let written = canonical::to_string(&level).expect("canonical");
            assert_eq!(read::<TargetSecurityLevel>(&written), Ok(level));
        }
    }

    /// Verifies: REQ-DOCUMENT-22. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_is_zero_or_more_and_a_level_one_to_four() {
        assert_eq!(read::<Count>("0").map(Count::value), Ok(0));
        assert_eq!(
            read::<Count>("9007199254740991").map(Count::value),
            Ok(9_007_199_254_740_991)
        );
        assert_eq!(
            read::<Count>("-1"),
            Err("invalid value: integer `-1`, expected a count, 0 or more".to_owned())
        );
        assert_eq!(Count::new(Integer::MIN), Err(super::Negative));
        assert_eq!(Count::from(7_u32).value(), 7);
        assert_eq!(read::<Level>("4"), Ok(Level::Four));
        for outside in ["0", "5", "-7"] {
            let why = read::<Level>(outside).expect_err(outside);
            assert!(why.contains("expected a level, 1 to 4"), "{outside}: {why}");
        }
        assert!(read::<Level>("\"1\"").is_err());
        assert_eq!(Level::ALL.map(Level::number), [1, 2, 3, 4]);
        for level in Level::ALL {
            let written = canonical::to_string(&level).expect("written");
            assert_eq!(written, level.number().to_string());
            assert_eq!(read::<Level>(&written), Ok(level));
        }
        let count = canonical::to_string(&Count::from(12_u32)).expect("written");
        assert_eq!(count, "12");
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
            let written = canonical::to_string(&Language::new(tag).expect("a tag")).expect("JSON");
            assert_eq!(written, format!("\"{tag}\""));
            assert_eq!(
                read::<Language>(&written).map(|read| read.0),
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
        assert!(read::<Language>("1").is_err());
        assert_eq!(
            read::<Language>("\"de_DE\"").map(|read| read.0),
            Err("not a language tag of BCP 47 (RFC 5646): language[-Script][-REGION]".to_owned())
        );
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
        assert!(read::<Sha512>("1").is_err());
        let short = read::<Sha512>(&format!("\"{}\"", "0".repeat(127)));
        assert_eq!(
            short.map(|read| read.0),
            Err("not a SHA-512 digest: 128 hexadecimal digits in small letters".to_owned())
        );
        let quoted = format!("\"{digest}\"");
        let written = canonical::to_string(&Sha512::new(digest.as_str()).expect("a digest"));
        assert_eq!(written.ok(), Some(quoted.clone()));
        assert_eq!(read::<Sha512>(&quoted).map(|read| read.0), Ok(digest));
    }
}
