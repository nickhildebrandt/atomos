// SPDX-License-Identifier: Apache-2.0

//! A language tag, as RFC 5646 (BCP 47) writes one, in the forms a
//! language is written for a document -- `language`, `language-Script`,
//! `language-REGION` and `language-Script-REGION` -- and held to the IANA
//! Language Subtag Registry the tree pins ([`crate::subtags`]): the one
//! predicate of a language, which the release document's `lang` and the
//! project's `language` are held to (Q-504, REQ-DOCUMENT-22).
//!
//! A tag is read without regard to case, as RFC 5646 section 2.1.1 says it
//! carries none, and is then taken only in the case that section
//! recommends each subtag written in -- the language in small letters, the
//! script with a capital first, the region in capitals -- so that a tag
//! is written one way everywhere and compared as written; where a tag
//! differs from it only in case, that is what its refusal says, with the
//! tag to write. A tag is valid (section 2.2.9) where each of its subtags
//! is one the registry holds, and taken where none is deprecated there
//! (section 4.5, the canonical form): a deprecated subtag, or a whole tag
//! the registry deprecates, is refused with the value the registry names
//! in its place. Extended languages, variants, extensions and private use
//! are not taken: no organisation's language needs them.

use std::fmt;

use atomos_json::Value;
use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::element::{Definitions, Element, object};
use crate::subtags;

/// The schema's pattern of a [`Language`]: the form [`language_tag`]
/// takes, in the case it takes, as ECMA-262 reads a pattern. The pattern
/// says the form alone; the registry's subtags are held by the type and
/// the model's reader.
pub const LANGUAGE_PATTERN: &str = "^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$";

/// A language tag [`language_tag`] takes.
///
/// ```compile_fail
/// // A tag is made by its constructor alone, which refuses another text.
/// let tag = atomos_doc_model::Language("english".to_owned());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Language(String);

/// Why a text is no language tag [`language_tag`] takes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotALanguage {
    /// It is not of the form `language[-Script][-REGION]`, in any case.
    #[error(
        "not a language tag of RFC 5646's form language[-Script][-REGION]: a language of two or \
         three letters, then where it says more a script of four letters, then a region of two \
         letters or three digits"
    )]
    Form,
    /// A subtag the registry does not hold.
    #[error(
        "`{subtag}` is no {kind} subtag of the IANA Language Subtag Registry (File-Date {date})",
        date = subtags::FILE_DATE
    )]
    Unregistered {
        /// The kind of subtag.
        kind: SubtagKind,
        /// The subtag, in the case the form writes it.
        subtag: String,
    },
    /// A subtag, or the whole tag, the registry deprecates, and the tag
    /// the registry's preferred value makes of it, where it names one.
    #[error(
        "`{deprecated}` is deprecated by the IANA Language Subtag Registry (File-Date {date}){}",
        preferred.as_ref().map_or_else(
            || ", which names nothing in its place".to_owned(),
            |preferred| format!(": write `{preferred}`"),
        ),
        date = subtags::FILE_DATE
    )]
    Deprecated {
        /// The subtag or the tag deprecated.
        deprecated: String,
        /// The tag to write, where the registry names a value in its place.
        preferred: Option<String>,
    },
    /// A tag the registry takes, written in another case than RFC 5646
    /// recommends, and the tag in that case.
    #[error(
        "not in the canonical case, which RFC 5646 section 2.1.1 writes a language tag in, the \
         language in small letters, a script with a capital first, a region in capitals: write `{canonical}`"
    )]
    Case {
        /// The tag in its case.
        canonical: String,
    },
}

/// The kind of a subtag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubtagKind {
    /// The primary language.
    Language,
    /// The script (ISO 15924).
    Script,
    /// The region (ISO 3166-1 or UN M.49).
    Region,
}

impl fmt::Display for SubtagKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Language => "language",
            Self::Script => "script",
            Self::Region => "region",
        })
    }
}

impl Language {
    /// `tag`, where [`language_tag`] takes it.
    ///
    /// # Errors
    ///
    /// [`NotALanguage`], saying why, where it does not.
    pub fn new(tag: impl Into<String>) -> Result<Self, NotALanguage> {
        let tag = tag.into();
        language_tag(&tag)?;
        Ok(Self(tag))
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

impl SubtagKind {
    /// Every subtag of the kind the registry holds, each `width` bytes --
    /// a shorter one padded with spaces -- in the order of their bytes.
    fn registered(self) -> (&'static str, usize) {
        match self {
            Self::Language => (subtags::LANGUAGES, 3),
            Self::Script => (subtags::SCRIPTS, 4),
            Self::Region => (subtags::REGIONS, 3),
        }
    }

    /// The subtags of the kind the registry deprecates, each with the
    /// value it names in its place or nothing, in the order of their bytes.
    fn deprecated(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Language => subtags::DEPRECATED_LANGUAGES,
            Self::Script => subtags::DEPRECATED_SCRIPTS,
            Self::Region => subtags::DEPRECATED_REGIONS,
        }
    }
}

/// Whether the registry holds `subtag`, of `kind`, in its case: a search
/// halving the table's entries, each compared with the subtag padded to
/// their width.
fn is_registered(kind: SubtagKind, subtag: &str) -> bool {
    let (table, width) = kind.registered();
    let key = || subtag.bytes().chain(std::iter::repeat(b' ')).take(width);
    let (mut low, mut high) = (0, table.len() / width);
    while low < high {
        let middle = low + (high - low) / 2;
        let entry = &table.as_bytes()[middle * width..(middle + 1) * width];
        match entry.iter().copied().cmp(key()) {
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle,
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}

/// What a table of the registry's deprecations says of a key.
enum Standing {
    /// The table does not deprecate it.
    Current,
    /// The table deprecates it: the value it names in its place, or none
    /// where it names nothing.
    Deprecated(Option<&'static str>),
}

/// What `table` says of `key`.
fn deprecated_in(table: &'static [(&'static str, &'static str)], key: &str) -> Standing {
    table
        .binary_search_by(|(deprecated, _)| (*deprecated).cmp(key))
        .map_or(Standing::Current, |at| {
            Standing::Deprecated(Some(table[at].1).filter(|preferred| !preferred.is_empty()))
        })
}

/// Whether `tag` is a language tag of RFC 5646 in the forms
/// `language[-Script][-REGION]`, valid by the registry the tree pins, none
/// of its subtags deprecated there, and in the case section 2.1.1
/// recommends: the one predicate of a language (Q-504).
///
/// # Errors
///
/// [`NotALanguage`], saying why, where it is not: the form, the subtag the
/// registry lacks, the deprecated subtag or tag with the tag to write, or
/// the case with the tag to write.
pub fn language_tag(tag: &str) -> Result<(), NotALanguage> {
    let subtags = of_form(tag).ok_or(NotALanguage::Form)?;
    if let Some((kind, subtag)) = subtags
        .iter()
        .find(|(kind, subtag)| !is_registered(*kind, subtag))
    {
        return Err(NotALanguage::Unregistered {
            kind: *kind,
            subtag: subtag.clone(),
        });
    }
    let canonical = joined(subtags.iter().map(|(_, subtag)| subtag.as_str()));
    if let Standing::Deprecated(preferred) = deprecated_in(subtags::DEPRECATED_TAGS, &canonical) {
        return Err(NotALanguage::Deprecated {
            deprecated: canonical,
            preferred: preferred.map(str::to_owned),
        });
    }
    let mut deprecated = None;
    let mut preferred = Some(Vec::new());
    for (kind, subtag) in &subtags {
        let in_its_place = match deprecated_in(kind.deprecated(), subtag) {
            Standing::Current => Some(subtag.as_str()),
            Standing::Deprecated(named) => {
                deprecated.get_or_insert_with(|| subtag.clone());
                named
            }
        };
        preferred = preferred.zip(in_its_place).map(|(mut tag, subtag)| {
            tag.push(subtag);
            tag
        });
    }
    if let Some(deprecated) = deprecated {
        return Err(NotALanguage::Deprecated {
            deprecated,
            preferred: preferred.map(|subtags| joined(subtags.into_iter())),
        });
    }
    if tag == canonical {
        Ok(())
    } else {
        Err(NotALanguage::Case { canonical })
    }
}

/// `subtags` joined by hyphens into a tag.
fn joined<'a>(subtags: impl Iterator<Item = &'a str>) -> String {
    subtags.collect::<Vec<_>>().join("-")
}

/// `tag`'s subtags in their case, each of its kind, where it has the form
/// `language[-Script][-REGION]` in any case: a language of two or three
/// letters, a script of four letters, a region of two letters or three
/// digits.
fn of_form(tag: &str) -> Option<Vec<(SubtagKind, String)>> {
    let letters = |subtag: &str, lengths: std::ops::RangeInclusive<usize>| {
        lengths.contains(&subtag.len()) && subtag.bytes().all(|byte| byte.is_ascii_alphabetic())
    };
    let mut parts = tag.split('-');
    let language = parts.next().filter(|language| letters(language, 2..=3))?;
    let mut subtags = vec![(SubtagKind::Language, language.to_ascii_lowercase())];
    let rest: Vec<&str> = parts.collect();
    let rest = match rest.as_slice() {
        [script, after @ ..] if letters(script, 4..=4) => {
            let mut script = script.to_ascii_lowercase();
            script[..1].make_ascii_uppercase();
            subtags.push((SubtagKind::Script, script));
            after
        }
        all => all,
    };
    match rest {
        [] => {}
        [region]
            if letters(region, 2..=2)
                || (region.len() == 3 && region.bytes().all(|byte| byte.is_ascii_digit())) =>
        {
            subtags.push((SubtagKind::Region, region.to_ascii_uppercase()));
        }
        _ => return None,
    }
    Some(subtags)
}

#[cfg(test)]
mod tests {
    use atomos_json::canonical;

    use super::{Language, NotALanguage, language_tag};

    /// `input` read as a `Language`, or the refusal said.
    fn read(input: &str) -> Result<Language, String> {
        atomos_json::from_str(input).map_err(|refused| atomos_error::said(&refused))
    }

    /// Verifies: REQ-DOCUMENT-22. Technique: partition. Oracle: RFC 5646,
    /// section 2.1, and the registry's records of each subtag.
    #[test]
    fn a_language_is_a_tag_of_rfc_5646_s_form_and_a_locale_is_refused() {
        // As RFC 5646, section 2.1, writes them: a language alone of two
        // and of three letters, with a script, a region of letters or of
        // digits, both; and each part one letter short, one over, out of
        // order, or another form of tag.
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
            assert_eq!(language_tag(tag), Ok(()), "{tag}");
            assert_eq!(
                Language::new(tag).map(|tag| tag.as_text().to_owned()),
                Ok(tag.to_owned())
            );
            let written = canonical::to_string(&Language::new(tag).expect("a tag")).expect("JSON");
            assert_eq!(written, format!("\"{tag}\""));
            assert_eq!(read(&written).map(|read| read.0), Ok(tag.to_owned()));
        }
        for wrong in [
            "",
            "e",
            "engl",
            "en-",
            "-en",
            "en-D",
            "en-DEU",
            "en-41",
            "en-4190",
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
            assert_eq!(Language::new(wrong), Err(NotALanguage::Form), "{wrong}");
        }
        assert!(read("1").is_err());
        assert_eq!(read("\"de_DE\""), Err(NotALanguage::Form.to_string()));
        assert_eq!(
            read("\"EN\""),
            Err(NotALanguage::Case {
                canonical: "en".to_owned()
            }
            .to_string())
        );
    }
}
