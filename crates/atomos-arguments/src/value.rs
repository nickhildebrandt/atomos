// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed arguments: what a word given to a flag or as an operand is read
//! as, through one trait, [`FromArgument`], which says the kind of the
//! type's values too, and gnulib's `argmatch` for a closed list of words.

use std::ffi::{OsStr, OsString};
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use atomos_text_location::duration;

use crate::grammar::Kind;

/// Why a word is no value of a type, in a few words the refusal appends
/// after the word and what it was given to: what to write instead, where
/// the type can say it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct Unreadable {
    /// Why, as a phrase: `write a whole number, at least 1`.
    pub reason: String,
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
    /// The kind of its values, which a flag's value is shown by and the
    /// completion and the surface read (`CLI-<assigned at intake: value
    /// kinds>`).
    const KIND: Kind;

    /// The value `word` says.
    ///
    /// # Errors
    ///
    /// Why the word says none.
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable>;
}

impl FromArgument for OsString {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        Ok(word.to_os_string())
    }
}

impl FromArgument for PathBuf {
    const KIND: Kind = Kind::Path;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        if word.is_empty() {
            return Err(Unreadable::because("an empty path"));
        }
        Ok(Self::from(word))
    }
}

impl FromArgument for String {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Unreadable::because("not UTF-8"))
    }
}

/// A whole number of digits alone, as `T` reads it -- no sign, no space,
/// no point, no other base -- within `T`'s bounds, the least and, where it
/// is one a person meets, the most. Refused, it says what to write, from
/// those same bounds: "write a whole number, at least 1", "write a whole
/// number from 1 to 255"; a number past the most of `T`'s bits, which a
/// person meets only by writing one, by its most as well (`largest`).
fn whole<T: std::str::FromStr>(
    word: &OsStr,
    least: u64,
    most: Option<u64>,
    largest: u64,
) -> Result<T, Unreadable> {
    let digits = std::str::from_utf8(word.as_bytes())
        .ok()
        .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()));
    match digits {
        Some(text) => text.parse::<T>().map_err(|_| {
            let past = text.bytes().any(|byte| byte != b'0');
            Unreadable::because(bounded(
                "a whole number",
                least,
                most.or(past.then_some(largest)),
                u64::to_string,
            ))
        }),
        None => Err(Unreadable::because(bounded(
            "a whole number",
            least,
            most,
            u64::to_string,
        ))),
    }
}

/// What to write for `what` within `least` and `most`, each bound said by
/// `said`: the one writer of every refusal of a bounded value, whole
/// numbers, whole seconds and durations alike -- "write a whole number from
/// 1 to 255", "write whole seconds, at least 1".
fn bounded(what: &str, least: u64, most: Option<u64>, said: fn(&u64) -> String) -> String {
    match (least, most) {
        (_, Some(most)) => format!("write {what} from {} to {}", said(&least), said(&most)),
        (0, None) => format!("write {what}"),
        (least, None) => format!("write {what}, at least {}", said(&least)),
    }
}

/// How a duration's refusal ends: the two forms a person writes it in.
const SUCH_AS: &str = ", such as 61 or 61s";

/// A bound of `u64::MAX`, the type's own, as none a person is told.
fn said_most(most: u64) -> Option<u64> {
    (most != u64::MAX).then_some(most)
}

/// The reading of a whole number for each unsigned type, with its bounds:
/// the most said where it is one a person meets (a byte's, a port's),
/// not that of 32 or 64 bits but to a number past it.
macro_rules! whole_types {
    ($($kind:ty => $least:expr, $most:expr, $largest:expr);* $(;)?) => {$(
        impl FromArgument for $kind {
            const KIND: Kind = Kind::Count;

            fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
                whole(word, $least, $most, $largest)
            }
        }
    )*};
}

whole_types!(
    u8 => 0, Some(u64::from(u8::MAX)), u64::from(u8::MAX);
    u16 => 0, Some(u64::from(u16::MAX)), u64::from(u16::MAX);
    u32 => 0, None, u64::from(u32::MAX);
    u64 => 0, None, u64::MAX;
    usize => 0, None, u64::try_from(usize::MAX).unwrap_or(u64::MAX);
    NonZeroU8 => 1, Some(u64::from(u8::MAX)), u64::from(u8::MAX);
    NonZeroU16 => 1, Some(u64::from(u16::MAX)), u64::from(u16::MAX);
    NonZeroU32 => 1, None, u64::from(u32::MAX);
    NonZeroU64 => 1, None, u64::MAX;
    NonZeroUsize => 1, None, u64::try_from(usize::MAX).unwrap_or(u64::MAX);
);

/// A whole number from `LEAST` to `MOST`, as a program's own bounds hold
/// it -- `--cycles`' from 1 to the harness's `MOST_CYCLES`, named where
/// the bound is declared and never copied -- and refused in the words of
/// every whole number's refusal, from those bounds: a `MOST` of `u64::MAX`
/// is none a person is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounded<const LEAST: u64, const MOST: u64>(pub u64);

impl<const LEAST: u64, const MOST: u64> FromArgument for Bounded<LEAST, MOST> {
    const KIND: Kind = Kind::Count;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        whole::<u64>(word, LEAST, said_most(MOST), u64::MAX)
            .ok()
            .filter(|value| (LEAST..=MOST).contains(value))
            .map(Self)
            .ok_or_else(|| {
                Unreadable::because(bounded(
                    "a whole number",
                    LEAST,
                    said_most(MOST),
                    u64::to_string,
                ))
            })
    }
}

/// How long, as a duration is written on a command line: as the
/// configuration writes one, a whole number from 1 and one unit
/// ([`atomos_text_location::duration`], the one grammar of both), or a
/// bare whole number of seconds, as a caller that counts seconds writes it,
/// `0` among them -- the one duration of none, written bare alone.
impl FromArgument for Duration {
    const KIND: Kind = Kind::Duration;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let refused =
            || Unreadable::because(bounded("a duration", 0, None, u64::to_string) + SUCH_AS);
        let text = word.to_str().ok_or_else(refused)?;
        let milliseconds = if text == "0" {
            Some(0)
        } else if text.bytes().all(|byte| byte.is_ascii_digit()) {
            duration::whole(text).and_then(|seconds| seconds.checked_mul(1000))
        } else {
            duration::milliseconds(text)
        };
        milliseconds.map(Duration::from_millis).ok_or_else(refused)
    }
}

/// Whole seconds from `LEAST` to `MOST`, written as any duration of a
/// command line is (`61`, `61s`, `5min`): a part of a second is refused,
/// never cut off, in the words of every bounded refusal --
/// `Seconds<10, 86_400>` says "write whole seconds from 10 to 86400, such
/// as 61 or 61s"; a `MOST` of `u64::MAX` is none a person is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seconds<const LEAST: u64, const MOST: u64>(pub u64);

impl<const LEAST: u64, const MOST: u64> FromArgument for Seconds<LEAST, MOST> {
    const KIND: Kind = Kind::Duration;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        Duration::from_argument(word)
            .ok()
            .filter(|duration| duration.subsec_nanos() == 0)
            .map(|duration| duration.as_secs())
            .filter(|seconds| (LEAST..=MOST).contains(seconds))
            .map(Self)
            .ok_or_else(|| {
                Unreadable::because(
                    bounded("whole seconds", LEAST, said_most(MOST), u64::to_string) + SUCH_AS,
                )
            })
    }
}

/// A duration from `LEAST` to `MOST` milliseconds, written as any duration
/// of a command line is, a part of a second kept: refused in the words of
/// every bounded refusal, each bound written as a duration is --
/// `Lasting<0, 86_400_000>` says "write a duration from 0 to 1d, such as
/// 61 or 61s"; a `MOST` of `u64::MAX` is none a person is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lasting<const LEAST: u64, const MOST: u64>(pub Duration);

impl<const LEAST: u64, const MOST: u64> FromArgument for Lasting<LEAST, MOST> {
    const KIND: Kind = Kind::Duration;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        Duration::from_argument(word)
            .ok()
            .filter(|lasting| {
                (Duration::from_millis(LEAST)..=Duration::from_millis(MOST)).contains(lasting)
            })
            .map(Self)
            .ok_or_else(|| {
                Unreadable::because(
                    bounded("a duration", LEAST, said_most(MOST), |milliseconds| {
                        NonZeroU64::new(*milliseconds)
                            .map_or_else(|| "0".to_owned(), duration::written)
                    }) + SUCH_AS,
                )
            })
    }
}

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
    const KIND: Kind = Kind::Choice(T::NAMES);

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
    use std::num::{NonZeroU8, NonZeroU32, NonZeroU64};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::time::Duration;

    use crate::grammar::Kind;
    use crate::value::{Bounded, FromArgument, Lasting, Matched, Seconds, Unreadable, argmatch};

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

    /// Verifies: REQ-ARG-6. Technique: partition, boundary (each bound of
    /// a type with a lower bound alone and of one with both, the refused
    /// value on either side; words of no number). Oracle: specification (a
    /// whole number of digits alone, within its type; refused, what to write
    /// from the type's own bounds -- norms-r16's finding 4, clarity round
    /// 83).
    #[test]
    fn every_type_reads_its_words_and_says_what_to_write_instead() {
        let read = |word: &str| u8::from_argument(OsStr::new(word));
        let both = Err(Unreadable::because("write a whole number from 0 to 255"));
        assert_eq!(read("0"), Ok(0));
        assert_eq!(read("255"), Ok(255));
        assert_eq!(read("256"), both, "above the most");
        for refused in ["", "-1", "+1", " 1", "0x1", "1e3", "1.5", "61s"] {
            assert_eq!(read(refused), both, "{refused:?}");
        }
        let lower = |word: &str| NonZeroU64::from_argument(OsStr::new(word));
        let at_least = Err(Unreadable::because("write a whole number, at least 1"));
        assert_eq!(lower("0"), at_least, "below the least");
        assert_eq!(lower("1").map(NonZeroU64::get), Ok(1));
        assert_eq!(lower("abc"), at_least);
        assert_eq!(
            lower("18446744073709551616"),
            Err(Unreadable::because(
                "write a whole number from 1 to 18446744073709551615"
            )),
            "past 64 bits, the most is said"
        );
        assert_eq!(lower("000"), at_least, "zero written long");
        assert_eq!(
            NonZeroU8::from_argument(OsStr::new("0")),
            Err(Unreadable::because("write a whole number from 1 to 255"))
        );
        assert_eq!(
            NonZeroU8::from_argument(OsStr::new("256")),
            Err(Unreadable::because("write a whole number from 1 to 255"))
        );
        assert_eq!(
            u64::from_argument(OsStr::new("18446744073709551615")),
            Ok(u64::MAX)
        );
        assert_eq!(
            u64::from_argument(OsStr::new("x")),
            Err(Unreadable::because("write a whole number"))
        );
        assert_eq!(usize::from_argument(OsStr::new("7")), Ok(7));
        assert_eq!(
            NonZeroU32::from_argument(OsStr::new("0")),
            Err(Unreadable::because("write a whole number, at least 1")),
            "32 bits' most is none a person meets"
        );
        assert_eq!(
            u32::from_argument(OsStr::new("4294967296")),
            Err(Unreadable::because(
                "write a whole number from 0 to 4294967295"
            )),
            "past 32 bits, the most is said"
        );
        assert_eq!(
            u32::from_argument(OsStr::new("-1")),
            Err(Unreadable::because("write a whole number"))
        );
        assert_eq!(
            u16::from_argument(OsStr::from_bytes(b"\xff")),
            Err(Unreadable::because("write a whole number from 0 to 65535"))
        );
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

    /// Verifies: REQ-ARG-6, S-VALUE-1. Technique: partition, boundary (a
    /// bare number, nought bare, each unit, a unit alone, a zero count or a
    /// leading zero with a unit or bare, a number with a point, an unknown
    /// unit, a number past 64 bits of milliseconds, no UTF-8). Oracle:
    /// specification (the configuration's one form of a duration,
    /// docs/schema/rules.md, read by its one grammar, and a bare number of
    /// seconds, clarity round 83; the coordinator's ruling on climovefields'
    /// review, decision 2 (b): nought only bare).
    #[test]
    fn a_duration_is_read_as_the_configuration_writes_it_or_as_seconds() {
        let read = |word: &str| Duration::from_argument(OsStr::new(word));
        let milliseconds = |word: &str| read(word).map(|duration| duration.as_millis());
        assert_eq!(milliseconds("61"), Ok(61_000));
        assert_eq!(milliseconds("0"), Ok(0));
        assert_eq!(milliseconds("61s"), Ok(61_000));
        assert_eq!(milliseconds("250ms"), Ok(250));
        assert_eq!(milliseconds("5min"), Ok(300_000));
        assert_eq!(milliseconds("2h"), Ok(7_200_000));
        assert_eq!(milliseconds("90d"), Ok(7_776_000_000));
        assert_eq!(read("61s"), read("61"), "the bare number counts seconds");
        let refused = Err(Unreadable::because("write a duration, such as 61 or 61s"));
        for word in [
            "",
            "s",
            "0s",
            "00",
            "05",
            "05s",
            "05min",
            "007h",
            "1.5",
            "1m",
            "1 s",
            "-1",
            "1h30min",
            "18446744073709551615s",
            "18446744073709552",
        ] {
            assert_eq!(read(word), refused, "{word:?}");
        }
        assert_eq!(
            Duration::from_argument(OsStr::from_bytes(b"1\xff")),
            refused
        );
    }

    /// Verifies: REQ-ARG-6. Technique: partition, boundary (each bound and
    /// the refused value either side of it, a bound of the type's own that
    /// is not said, a part of a second, words of no number). Oracle:
    /// specification (a program's bounds held by the one reader, its refusal
    /// in the words every bounded refusal is written in -- clarity round 83,
    /// climovefields' review finding 1).
    #[test]
    fn a_bounded_value_is_refused_in_the_words_of_its_own_bounds() {
        let count = |word: &str| Bounded::<1, 1000>::from_argument(OsStr::new(word));
        let both = Err(Unreadable::because("write a whole number from 1 to 1000"));
        assert_eq!(count("1"), Ok(Bounded(1)));
        assert_eq!(count("1000"), Ok(Bounded(1000)));
        for refused in ["0", "1001", "x", "", "18446744073709551616"] {
            assert_eq!(count(refused), both, "{refused:?}");
        }
        assert_eq!(
            Bounded::<2, { u64::MAX }>::from_argument(OsStr::new("1")),
            Err(Unreadable::because("write a whole number, at least 2"))
        );
        let seconds = |word: &str| Seconds::<10, 86_400>::from_argument(OsStr::new(word));
        let within = Err(Unreadable::because(
            "write whole seconds from 10 to 86400, such as 61 or 61s",
        ));
        assert_eq!(seconds("10"), Ok(Seconds(10)));
        assert_eq!(seconds("1d"), Ok(Seconds(86_400)));
        assert_eq!(seconds("2min"), Ok(Seconds(120)));
        for refused in ["9", "86401", "1500ms", "soon", "0"] {
            assert_eq!(seconds(refused), within, "{refused:?}");
        }
        assert_eq!(
            Seconds::<0, { u64::MAX }>::from_argument(OsStr::new("0")),
            Ok(Seconds(0))
        );
        assert_eq!(
            Seconds::<1, { u64::MAX }>::from_argument(OsStr::new("0")),
            Err(Unreadable::because(
                "write whole seconds, at least 1, such as 61 or 61s"
            ))
        );
        assert_eq!(
            Seconds::<0, { u64::MAX }>::from_argument(OsStr::new("1.5")),
            Err(Unreadable::because(
                "write whole seconds, such as 61 or 61s"
            ))
        );
        let day = |word: &str| Lasting::<0, 86_400_000>::from_argument(OsStr::new(word));
        let at_most = Err(Unreadable::because(
            "write a duration from 0 to 1d, such as 61 or 61s",
        ));
        assert_eq!(
            day("250ms").map(|Lasting(lasting)| lasting.as_millis()),
            Ok(250)
        );
        assert_eq!(day("0").map(|Lasting(lasting)| lasting.as_millis()), Ok(0));
        assert_eq!(day("1d"), day("86400"));
        assert!(day("1d").is_ok());
        for refused in ["86401", "2d", "soon"] {
            assert_eq!(day(refused), at_most, "{refused:?}");
        }
        assert_eq!(
            Lasting::<1, { u64::MAX }>::from_argument(OsStr::new("0")),
            Err(Unreadable::because(
                "write a duration, at least 1ms, such as 61 or 61s"
            ))
        );
        assert_eq!(
            Lasting::<10_000, 90_000>::from_argument(OsStr::new("2min")),
            Err(Unreadable::because(
                "write a duration from 10s to 90s, such as 61 or 61s"
            ))
        );
    }

    /// Verifies: REQ-ARG-6. Technique: partition (every type the crate
    /// reads). Oracle: specification (each type declares the kind of its
    /// values, the closed list's).
    #[test]
    fn every_type_declares_its_kind() {
        assert_eq!(
            [
                <OsString as FromArgument>::KIND,
                <String as FromArgument>::KIND,
                <PathBuf as FromArgument>::KIND,
                <u8 as FromArgument>::KIND,
                <NonZeroU64 as FromArgument>::KIND,
                <Duration as FromArgument>::KIND,
                <Bounded<1, 2> as FromArgument>::KIND,
                <Seconds<1, 2> as FromArgument>::KIND,
                <Lasting<1, 2> as FromArgument>::KIND,
                <When as FromArgument>::KIND,
            ],
            [
                Kind::Text,
                Kind::Text,
                Kind::Path,
                Kind::Count,
                Kind::Count,
                Kind::Duration,
                Kind::Count,
                Kind::Duration,
                Kind::Duration,
                Kind::Choice(&[&["always", "yes"], &["never"]]),
            ]
        );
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
