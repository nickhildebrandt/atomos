// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed arguments: what a word given to a flag or as an operand is read
//! as, through one trait, [`FromArgument`], and gnulib's `argmatch` for a
//! closed list of words.

use std::ffi::{OsStr, OsString};
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

atomos_error::error! {
    /// Why a word is no value of a type, in a few words the refusal appends
    /// after the word and what it was given to.
    #[error("{reason}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unreadable {
        /// Why, as a phrase: `not a decimal number`.
        pub reason: String,
    }
}

impl Unreadable {
    /// Why, from a phrase.
    #[must_use]
    pub fn because(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// A type an argument is read as.
pub trait FromArgument: Sized {
    /// The value `word` says.
    ///
    /// # Errors
    ///
    /// Why the word says none.
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable>;
}

impl FromArgument for OsString {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        Ok(word.to_os_string())
    }
}

impl FromArgument for PathBuf {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        if word.is_empty() {
            return Err(Unreadable::because("an empty path"));
        }
        Ok(Self::from(word))
    }
}

impl FromArgument for String {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Unreadable::because("not UTF-8"))
    }
}

/// A decimal number of digits alone, as `T` reads it: no sign, no space,
/// no other base.
fn decimal<T: std::str::FromStr>(word: &OsStr) -> Result<T, Unreadable> {
    let bytes = word.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Unreadable::because("not a decimal number"));
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.parse::<T>().ok())
        .ok_or_else(|| Unreadable::because("out of range"))
}

/// The reading of a decimal number for each unsigned type.
macro_rules! decimal_types {
    ($($kind:ty),*) => {$(
        impl FromArgument for $kind {
            fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
                decimal(word)
            }
        }
    )*};
}

decimal_types!(
    u8,
    u16,
    u32,
    u64,
    usize,
    NonZeroU8,
    NonZeroU16,
    NonZeroU32,
    NonZeroU64,
    NonZeroUsize
);

/// Where a word names one of a closed list of values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matched {
    /// The value at this place of the list.
    One(usize),
    /// A prefix of words of more than one value, the empty word among them.
    Ambiguous,
    /// No word of the list.
    Nothing,
}

/// The value of `groups` that `word` names, as gnulib's `argmatch` finds
/// it: a word given whole, else the one value every word it begins belongs
/// to -- synonyms of one value are no ambiguity -- where the empty word
/// begins every word.
#[must_use]
pub fn argmatch(word: &OsStr, groups: &[&[&str]]) -> Matched {
    let bytes = word.as_bytes();
    if let Some(exact) = groups
        .iter()
        .position(|group| group.iter().any(|choice| choice.as_bytes() == bytes))
    {
        return Matched::One(exact);
    }
    let mut found = None;
    for (index, group) in groups.iter().enumerate() {
        if group
            .iter()
            .any(|choice| choice.as_bytes().starts_with(bytes))
        {
            if found.is_some() {
                return Matched::Ambiguous;
            }
            found = Some(index);
        }
    }
    found.map_or(Matched::Nothing, Matched::One)
}

/// A closed list of words read as an enumeration, declared by
/// [`choice!`](crate::choice): its words in the order the help lists them,
/// each value's first word its whole form, and the value of each.
pub trait Choice: Sized + Copy + 'static {
    /// The words of each value.
    const NAMES: &'static [&'static [&'static str]];
    /// The value of each, in the same order.
    const VALUES: &'static [Self];
}

/// Every [`Choice`] reads as the value its whole word names: the reader has
/// made a prefix or a synonym the whole word already.
impl<T: Choice> FromArgument for T {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        Self::NAMES
            .iter()
            .position(|group| {
                group
                    .first()
                    .is_some_and(|name| name.as_bytes() == word.as_bytes())
            })
            .and_then(|index| Self::VALUES.get(index).copied())
            .ok_or_else(|| Unreadable::because("not one of the words"))
    }
}

/// Declares a [`Choice`] for an enumeration declared beside it:
/// `choice!(When { ["always", "yes", "force"] => Always, ["never"] =>
/// Never })`.
#[macro_export]
macro_rules! choice {
    ($kind:ident { $([$($word:literal),+] => $variant:ident),+ $(,)? }) => {
        impl $crate::Choice for $kind {
            const NAMES: &'static [&'static [&'static str]] = &[$(&[$($word),+]),+];
            const VALUES: &'static [Self] = &[$(Self::$variant),+];
        }
    };
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::num::NonZeroU8;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use crate::value::{FromArgument, Matched, Unreadable, argmatch};

    /// GNU `ls`'s `--color` (coreutils 9.7, `ls.c`): three values, each by
    /// three words.
    const COLOUR: &[&[&str]] = &[
        &["always", "yes", "force"],
        &["never", "no", "none"],
        &["auto", "tty", "if-tty"],
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum When {
        Always,
        Never,
    }

    crate::choice!(When { ["always", "yes"] => Always, ["never"] => Never });

    /// Verifies: REQ-ARG-4. Technique: partition, boundary. Oracle:
    /// specification (gnulib `argmatch.c`: exact, a prefix of one value,
    /// synonyms, the empty word, none).
    #[test]
    fn a_word_names_a_value_whole_by_a_synonym_or_by_a_prefix_of_one_value() {
        let cases: &[(&str, Matched)] = &[
            ("always", Matched::One(0)),
            ("yes", Matched::One(0)),
            ("if-tty", Matched::One(2)),
            ("al", Matched::One(0)),
            ("n", Matched::One(1)),
            ("no", Matched::One(1)),
            ("t", Matched::One(2)),
            ("a", Matched::Ambiguous),
            ("", Matched::Ambiguous),
            ("x", Matched::Nothing),
            ("alwaysx", Matched::Nothing),
        ];
        for (word, matched) in cases {
            assert_eq!(argmatch(OsStr::new(word), COLOUR), *matched, "{word:?}");
        }
        assert_eq!(
            argmatch(OsStr::new(""), &[&["only", "alone"]]),
            Matched::One(0),
            "the empty word names the one value of a list of one"
        );
        assert_eq!(
            argmatch(OsStr::from_bytes(b"\xff"), COLOUR),
            Matched::Nothing
        );
    }

    /// Verifies: REQ-ARG-6. Technique: partition, boundary. Oracle:
    /// specification (a decimal number of digits alone, within its type).
    #[test]
    fn every_type_reads_its_words_and_says_why_it_refuses_one() {
        let read = |word: &str| u8::from_argument(OsStr::new(word));
        assert_eq!(read("0"), Ok(0));
        assert_eq!(read("255"), Ok(255));
        assert_eq!(read("256"), Err(Unreadable::because("out of range")));
        for refused in ["", "-1", "+1", " 1", "0x1", "1e3"] {
            assert_eq!(
                read(refused),
                Err(Unreadable::because("not a decimal number")),
                "{refused:?}"
            );
        }
        assert_eq!(
            NonZeroU8::from_argument(OsStr::new("0")),
            Err(Unreadable::because("out of range"))
        );
        assert_eq!(
            u64::from_argument(OsStr::new("18446744073709551615")),
            Ok(u64::MAX)
        );
        assert_eq!(usize::from_argument(OsStr::new("7")), Ok(7));
        assert_eq!(
            PathBuf::from_argument(OsStr::new("")),
            Err(Unreadable::because("an empty path"))
        );
        assert_eq!(
            PathBuf::from_argument(OsStr::new("a/b")),
            Ok(PathBuf::from("a/b"))
        );
        assert_eq!(
            String::from_argument(OsStr::from_bytes(b"\xff")),
            Err(Unreadable::because("not UTF-8"))
        );
        assert_eq!(
            String::from_argument(OsStr::new("\u{e9}")),
            Ok("\u{e9}".to_owned())
        );
        assert_eq!(
            OsString::from_argument(OsStr::from_bytes(b"\xff")),
            Ok(OsString::from(OsStr::from_bytes(b"\xff")))
        );
        assert_eq!(Unreadable::because("why").to_string(), "why");
    }

    /// Verifies: REQ-ARG-4. Technique: partition. Oracle: specification
    /// (a choice reads its whole word, which the reader makes of any
    /// other).
    #[test]
    fn a_choice_reads_the_value_its_whole_word_names() {
        assert_eq!(When::from_argument(OsStr::new("always")), Ok(When::Always));
        assert_eq!(When::from_argument(OsStr::new("never")), Ok(When::Never));
        assert_eq!(
            When::from_argument(OsStr::new("yes")),
            Err(Unreadable::because("not one of the words")),
            "a synonym is made whole by the reader before the type reads it"
        );
    }
}
