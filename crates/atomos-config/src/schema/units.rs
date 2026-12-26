// SPDX-License-Identifier: Apache-2.0

//! The values every block writes alike: sizes, durations, rates, line
//! speeds and times of day, each a type with one reader ([the
//! rules](../../../../docs/schema/rules.md#values)).
//!
//! A field that holds one of these holds the type, never text it reads
//! itself, so that `8GiB` is a size wherever it is written and one reader
//! says what is wrong with one that is not. What a field allows of it -- a
//! journal of 64 MiB at least, a test's time limit of ten minutes at most --
//! is the field's own check, on the value read.
//!
//! Every value keeps the text it was written as, so that a message quoting it
//! quotes what the person wrote.

use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;
use std::str::FromStr;

use atomos_brake::kept::is_name;
use serde::de::{self, Deserialize, Deserializer, Visitor};

use crate::schema::registry::{Shape, Shaped, Value};

/// Text that is not a value of the kind asked for: what was expected, as the
/// kind's `EXPECTED` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected {expected}")]
pub struct Malformed {
    /// What a value of the kind is.
    pub expected: &'static str,
}

/// The binary units a size is written in, smallest first.
const SIZES: &[(&str, u64)] = &[
    ("B", 1),
    ("KiB", 1 << 10),
    ("MiB", 1 << 20),
    ("GiB", 1 << 30),
    ("TiB", 1 << 40),
];

/// The units a duration is written in, in milliseconds.
const DURATIONS: &[(&str, u64)] = &[
    ("ms", 1),
    ("s", 1_000),
    ("min", 60_000),
    ("h", 3_600_000),
    ("d", DAY),
];

/// A day, in milliseconds.
const DAY: u64 = 86_400_000;

/// The units of time a rate is counted over, in seconds.
const PERIODS: &[(&str, Per)] = &[
    ("s", Per::Second),
    ("min", Per::Minute),
    ("h", Per::Hour),
    ("d", Per::Day),
];

/// The units a distance is written in, in metres.
const DISTANCES: &[(&str, u64)] = &[("m", 1), ("km", 1_000)];

/// The units a line's speed is written in, in bits a second: powers of ten,
/// as lines are sold.
const SPEEDS: &[(&str, u64)] = &[
    ("kbit/s", 1_000),
    ("Mbit/s", 1_000_000),
    ("Gbit/s", 1_000_000_000),
];

/// The digits of a whole number from 1, alone: no sign, no space, no point,
/// no leading zero.
fn whole(digits: &str) -> Option<u64> {
    let valid = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && !digits.starts_with('0');
    valid.then(|| digits.parse().ok()).flatten()
}

/// A number and the unit after it, the longest unit that ends the text.
fn counted<T: Copy>(text: &str, units: &[(&str, T)]) -> Option<(u64, T)> {
    units
        .iter()
        .filter(|(unit, _)| text.ends_with(unit))
        .max_by_key(|(unit, _)| unit.len())
        .and_then(|(unit, factor)| Some((whole(&text[..text.len() - unit.len()])?, *factor)))
}

/// What a field of one of these kinds expects, and the kind its text is
/// read as: a pair rather than named fields, as nothing of it is a field of
/// the configuration.
struct Text<T>(&'static str, PhantomData<fn() -> T>);

impl<T: FromStr> Visitor<'_> for Text<T> {
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }

    fn visit_str<E: de::Error>(self, written: &str) -> Result<T, E> {
        written
            .parse()
            .map_err(|_| E::custom(format!("expected {}, and found {written:?}", self.0)))
    }

    fn visit_u64<E: de::Error>(self, written: u64) -> Result<T, E> {
        Err(E::custom(format!(
            "expected {}, and found {written}, a number without its unit",
            self.0
        )))
    }

    fn visit_i64<E: de::Error>(self, written: i64) -> Result<T, E> {
        Err(E::custom(format!(
            "expected {}, and found {written}, a number without its unit",
            self.0
        )))
    }
}

/// Read a value of one of these kinds from the text a field holds, and say
/// what the field expected where it is not one -- a number written without
/// its unit among them.
pub(super) fn read<'de, D, T>(deserializer: D, expecting: &'static str) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
{
    deserializer.deserialize_any(Text(expecting, PhantomData))
}

/// Read a value of a kind that is never a number from the word a field
/// holds, as that kind: a time of day, `22:00`, which YAML 1.1 reads as a
/// number of base 60, is read as the field says its kind, unquoted, as the
/// rulebook writes it (Q-525; atomos-yaml reads a word another reader takes
/// for a number as text where a field asks for text).
fn read_word<'de, D, T>(deserializer: D, expecting: &'static str) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
{
    deserializer.deserialize_str(Text(expecting, PhantomData))
}

/// How much room something takes: a whole number and a binary unit, `512MiB`.
///
/// `8G` and `8GB` are not sizes: one of them means a power of ten and the
/// other might, and a disk seven per cent smaller than somebody thought fills
/// up early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Size {
    bytes: u64,
    written: String,
}

impl Shaped for Size {
    const SHAPE: Shape = Shape::Value(Value::Size);
}

impl Size {
    /// What a size is, for a message that says what was expected.
    pub const EXPECTED: &'static str =
        "a size: a whole number and a binary unit, B, KiB, MiB, GiB or TiB -- 512MiB, 8GiB";

    /// A size of `bytes`, written as a file writes it: in the largest binary
    /// unit it is a whole number of -- `512MiB`, `1024TiB`. What a message
    /// says a bound is, so that the bound is said from the one constant that
    /// is it, in the spelling the field takes. Not zero, which no file can
    /// write: every size made here reads back as itself.
    #[must_use]
    pub fn of_bytes(bytes: NonZeroU64) -> Self {
        let bytes = bytes.get();
        let (unit, factor) = SIZES
            .iter()
            .rev()
            .copied()
            .find(|&(_, factor)| bytes.is_multiple_of(factor))
            .unwrap_or(("B", 1));
        Self {
            bytes,
            written: format!("{}{unit}", bytes / factor),
        }
    }

    /// How many bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl FromStr for Size {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let error = Malformed {
            expected: Self::EXPECTED,
        };
        let (count, factor) = counted(text, SIZES).ok_or(error)?;
        Ok(Self {
            bytes: count.checked_mul(factor).ok_or(error)?,
            written: text.to_owned(),
        })
    }
}

impl fmt::Display for Size {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written)
    }
}

impl<'de> Deserialize<'de> for Size {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read(deserializer, Self::EXPECTED)
    }
}

/// A share of a whole the field names: a whole number from 1 to 100 and
/// `%`, `50%` -- the file cache's of the memory left once what the machine
/// runs has its share.
///
/// `0.5` and `50` are not shares: one is a fraction a person converts, and
/// the other a number whose unit the reader would have to guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    percent: u8,
}

impl Shaped for Share {
    const SHAPE: Shape = Shape::Value(Value::Share);
}

impl Share {
    /// The whole, `100%`.
    pub const WHOLE: Self = Self { percent: 100 };

    /// What a share is.
    pub const EXPECTED: &'static str = "a share: a whole number from 1 to 100 and % -- 25%, 50%";

    /// The share of `percent` hundredths: none outside 1 to 100.
    #[must_use]
    pub fn of(percent: u8) -> Option<Self> {
        (1..=100).contains(&percent).then_some(Self { percent })
    }

    /// How many hundredths of the whole.
    #[must_use]
    pub fn percent(&self) -> u8 {
        self.percent
    }
}

impl FromStr for Share {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        text.strip_suffix('%')
            .and_then(whole)
            .and_then(|percent| u8::try_from(percent).ok())
            .and_then(Self::of)
            .ok_or(Malformed {
                expected: Self::EXPECTED,
            })
    }
}

impl fmt::Display for Share {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}%", self.percent)
    }
}

impl<'de> Deserialize<'de> for Share {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read(deserializer, Self::EXPECTED)
    }
}

/// How long: a whole number and one unit, `ms`, `s`, `min`, `h` or `d`.
///
/// One unit, so that a duration is read one way: `5m` could be minutes or
/// months, and `1h30min` is `90min`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duration {
    milliseconds: u64,
    written: String,
}

impl Shaped for Duration {
    const SHAPE: Shape = Shape::Value(Value::Duration);
}

impl Duration {
    /// What a duration is.
    pub const EXPECTED: &'static str =
        "a duration: a whole number and one unit, ms, s, min, h or d -- 30s, 5min, 90d";

    /// `days` whole days, written `<days>d`: what a recommendation of days
    /// is, as a file would write it.
    #[must_use]
    pub fn of_days(days: u64) -> Self {
        Self {
            milliseconds: days.saturating_mul(DAY),
            written: format!("{days}d"),
        }
    }

    /// A duration of `milliseconds`, written as a file writes it: in the
    /// largest unit it is a whole number of -- `90min`, `14345s`. What a
    /// derived duration is said as, in the spelling the field takes. Not
    /// zero, which no file can write: every duration made here reads back
    /// as itself.
    #[must_use]
    pub fn of_milliseconds(milliseconds: NonZeroU64) -> Self {
        let milliseconds = milliseconds.get();
        // The largest unit it is a whole number of: the units go from the
        // smallest, a millisecond, which every duration is a whole number of.
        let (unit, factor) = DURATIONS
            .iter()
            .copied()
            .fold(("ms", 1), |chosen, (unit, factor)| {
                if milliseconds.is_multiple_of(factor) {
                    (unit, factor)
                } else {
                    chosen
                }
            });
        Self {
            milliseconds,
            written: format!("{}{unit}", milliseconds / factor),
        }
    }

    /// How many whole days, where it is a whole number of them.
    #[must_use]
    pub fn whole_days(&self) -> Option<u64> {
        self.milliseconds
            .is_multiple_of(DAY)
            .then_some(self.milliseconds / DAY)
    }

    /// How many whole days, a part of one left out.
    #[must_use]
    pub fn days(&self) -> u64 {
        self.milliseconds / DAY
    }

    /// How many milliseconds.
    #[must_use]
    pub fn milliseconds(&self) -> u64 {
        self.milliseconds
    }

    /// How many whole seconds, a part of one counted as one: a limit is never
    /// shortened by being said in seconds.
    #[must_use]
    pub fn seconds(&self) -> u64 {
        self.milliseconds.div_ceil(1_000)
    }
}

impl FromStr for Duration {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let error = Malformed {
            expected: Self::EXPECTED,
        };
        let (count, factor) = counted(text, DURATIONS).ok_or(error)?;
        Ok(Self {
            milliseconds: count.checked_mul(factor).ok_or(error)?,
            written: text.to_owned(),
        })
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written)
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read(deserializer, Self::EXPECTED)
    }
}

/// How far: a whole number and `m` or `km`, `100m`, `2km` -- a site's
/// radius.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distance {
    metres: u64,
    written: String,
}

impl Shaped for Distance {
    const SHAPE: Shape = Shape::Value(Value::Distance);
}

impl Distance {
    /// What a distance is.
    pub const EXPECTED: &'static str = "a distance: a whole number and m or km -- 100m, 2km";

    /// How many metres.
    #[must_use]
    pub fn metres(&self) -> u64 {
        self.metres
    }
}

impl FromStr for Distance {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let error = Malformed {
            expected: Self::EXPECTED,
        };
        let (count, factor) = counted(text, DISTANCES).ok_or(error)?;
        Ok(Self {
            metres: count.checked_mul(factor).ok_or(error)?,
            written: text.to_owned(),
        })
    }
}

impl fmt::Display for Distance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written)
    }
}

impl<'de> Deserialize<'de> for Distance {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read(deserializer, Self::EXPECTED)
    }
}

/// A limit that may be lifted: a duration, or `unlimited`, written where
/// everybody sees it, so that leaving the field out never means waiting for
/// ever (Q-086).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Limit {
    /// No limit at all.
    Unlimited,
    /// At most this long.
    Within(Duration),
}

impl Shaped for Limit {
    const SHAPE: Shape = Shape::Value(Value::Limit);
}

impl Limit {
    /// What a limit is.
    pub const EXPECTED: &'static str =
        "a duration -- 30s, 5min -- or unlimited, for no limit at all";
}

impl FromStr for Limit {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        if text == "unlimited" {
            return Ok(Self::Unlimited);
        }
        text.parse().map(Self::Within).map_err(|_| Malformed {
            expected: Self::EXPECTED,
        })
    }
}

impl fmt::Display for Limit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlimited => formatter.write_str("unlimited"),
            Self::Within(duration) => duration.fmt(formatter),
        }
    }
}

impl<'de> Deserialize<'de> for Limit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read(deserializer, Self::EXPECTED)
    }
}

/// The unit of time a rate is counted over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Per {
    /// A second.
    Second,
    /// A minute.
    Minute,
    /// An hour.
    Hour,
    /// A day.
    Day,
}

impl Per {
    /// The word nftables, and a person reading its ruleset, use for it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Second => "second",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }

    /// How many seconds.
    #[must_use]
    pub fn seconds(self) -> u64 {
        match self {
            Self::Second => 1,
            Self::Minute => 60,
            Self::Hour => 3_600,
            Self::Day => 86_400,
        }
    }
}

/// What a rate counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// Packets, or requests: a count alone.
    Packets(u64),
    /// Bytes: a size.
    Bytes(u64),
}

/// How much may pass in a unit of time: a count, `100/s`, or a size,
/// `10MiB/s`, over `s`, `min`, `h` or `d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rate {
    counted: Counted,
    per: Per,
    written: String,
}

impl Shaped for Rate {
    const SHAPE: Shape = Shape::Value(Value::Rate);
}

impl Rate {
    /// What a rate is.
    pub const EXPECTED: &'static str = "a rate: a count or a size, / and s, min, h or d -- \
                                        100/s, 1000/min, 10MiB/s";

    /// What it counts, and how many of them.
    #[must_use]
    pub fn counted(&self) -> Counted {
        self.counted
    }

    /// Over what time.
    #[must_use]
    pub fn per(&self) -> Per {
        self.per
    }
}

impl FromStr for Rate {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        /// What the text counts and over what, where it is a rate.
        fn parts(text: &str) -> Option<(Counted, Per)> {
            let (amount, period) = text.split_once('/')?;
            let per = PERIODS
                .iter()
                .find_map(|(unit, per)| (*unit == period).then_some(*per))?;
            let counted = match whole(amount) {
                Some(count) => Counted::Packets(count),
                None => Counted::Bytes(amount.parse::<Size>().ok()?.bytes()),
            };
            Some((counted, per))
        }
        let (counted, per) = parts(text).ok_or(Malformed {
            expected: Self::EXPECTED,
        })?;
        Ok(Self {
            counted,
            per,
            written: text.to_owned(),
        })
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written)
    }
}

impl<'de> Deserialize<'de> for Rate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read(deserializer, Self::EXPECTED)
    }
}

/// How fast a line carries: a whole number and `kbit/s`, `Mbit/s` or
/// `Gbit/s`, powers of ten as lines are sold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Speed {
    bits: u64,
    written: String,
}

impl Speed {
    /// What a speed is.
    pub const EXPECTED: &'static str =
        "a speed: a whole number and kbit/s, Mbit/s or Gbit/s -- 100Mbit/s";

    /// How many bits a second.
    #[must_use]
    pub fn bits_per_second(&self) -> u64 {
        self.bits
    }
}

impl FromStr for Speed {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let error = Malformed {
            expected: Self::EXPECTED,
        };
        let (count, factor) = counted(text, SPEEDS).ok_or(error)?;
        Ok(Self {
            bits: count.checked_mul(factor).ok_or(error)?,
            written: text.to_owned(),
        })
    }
}

impl fmt::Display for Speed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written)
    }
}

impl<'de> Deserialize<'de> for Speed {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read(deserializer, Self::EXPECTED)
    }
}

/// A time of day, `HH:MM` on a clock of 24 hours, in the machine's timezone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeOfDay {
    hour: u8,
    minute: u8,
}

impl TimeOfDay {
    /// What a time of day is.
    pub const EXPECTED: &'static str = "a time of day: HH:MM on 24 hours -- 03:30, 22:00";

    /// The hour, 0 to 23.
    #[must_use]
    pub fn hour(self) -> u8 {
        self.hour
    }

    /// The minute, 0 to 59.
    #[must_use]
    pub fn minute(self) -> u8 {
        self.minute
    }
}

impl FromStr for TimeOfDay {
    type Err = Malformed;

    /// Read one from its text.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let two = |digits: &str| {
            (digits.len() == 2 && digits.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| digits.parse::<u8>().ok())
                .flatten()
        };
        text.split_once(':')
            .and_then(|(hour, minute)| Some((two(hour)?, two(minute)?)))
            .filter(|(hour, minute)| *hour < 24 && *minute < 60)
            .map(|(hour, minute)| Self { hour, minute })
            .ok_or(Malformed {
                expected: Self::EXPECTED,
            })
    }
}

impl fmt::Display for TimeOfDay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:02}:{:02}", self.hour, self.minute)
    }
}

impl<'de> Deserialize<'de> for TimeOfDay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read_word(deserializer, Self::EXPECTED)
    }
}

/// A program to run: a list, the program by its absolute path first, then
/// each argument, as it is handed to the program -- no shell reads it, so a
/// space, a quote or a `|` in an argument is that character and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program(Vec<String>);

impl Shaped for Program {
    const SHAPE: Shape = Shape::Value(Value::Program);
}

impl Program {
    /// What a program is.
    pub const EXPECTED: &'static str = "a program to run: a list, the program by its absolute \
                                        path, then each argument -- [/usr/bin/git, rev-parse, \
                                        HEAD]; no shell reads it";

    /// One from its words, where they are one: a program first, by its
    /// absolute path, and no control character in any word.
    #[must_use]
    pub fn from_words(words: Vec<String>) -> Option<Self> {
        let fine = words
            .first()
            .is_some_and(|program| program.starts_with('/'))
            && words.iter().all(|word| !word.chars().any(char::is_control));
        fine.then_some(Self(words))
    }

    /// The program and its arguments.
    #[must_use]
    pub fn words(&self) -> &[String] {
        &self.0
    }
}

impl std::ops::Deref for Program {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Program {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The words, as a list and nothing else.
        struct Words;

        impl<'de> Visitor<'de> for Words {
            type Value = Program;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(Program::EXPECTED)
            }

            fn visit_str<E: de::Error>(self, written: &str) -> Result<Program, E> {
                Err(E::custom(format!(
                    "expected {}, and found the text {written:?}: write each word an item of \
                     the list",
                    Program::EXPECTED
                )))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Program, A::Error> {
                let mut words = Vec::new();
                while let Some(word) = seq.next_element::<String>()? {
                    words.push(word);
                }
                let shown = format!("{words:?}");
                Program::from_words(words).ok_or_else(|| {
                    de::Error::custom(format!("expected {}, and found {shown}", Program::EXPECTED))
                })
            }
        }

        deserializer.deserialize_any(Words)
    }
}

/// The longest name of a network: what an interface name holds.
pub const NETWORK_NAME: usize = 15;

/// What a name is, for a message that says what was expected.
#[must_use]
pub fn name_expected(longest: usize) -> String {
    format!(
        "a name: lowercase letters, digits and hyphens, a letter first and no hyphen last, \
         {longest} characters at most"
    )
}

/// The longest mail address: what a path of SMTP carries, less its angle
/// brackets (RFC 5321 4.5.3.1.3).
pub const MAIL: usize = 254;

/// Whether `text` is a mail address as the configuration writes one: a
/// local part of RFC 5322's atoms joined by single dots, 64 characters at
/// most, `@`, and a domain of two labels or more in lowercase letters,
/// digits and hyphens -- ASCII alone, no display name, no quotes, no
/// comment, [`MAIL`] characters at most.
#[must_use]
pub fn is_mail(text: &str) -> bool {
    let atom = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte))
    };
    let Some((local, domain)) = text.split_once('@') else {
        return false;
    };
    text.len() <= MAIL
        && local.len() <= 64
        && local.split('.').all(atom)
        && super::lower_case_host(domain).is_some_and(|name| name.label_count() >= 2)
}

/// The longest name of an account: what `useradd` takes.
pub const ACCOUNT_NAME: usize = 32;

/// Refuse what is not a name by the one grammar, at its field, saying what
/// the name becomes -- the reason it is held to the grammar there.
///
/// # Errors
///
/// [`crate::error::Error::Invalid`] at the name.
pub fn named(
    path: &str,
    field: &str,
    name: &atomos_yaml::Spanned<String>,
    longest: usize,
    becomes: &str,
) -> Result<(), crate::error::Error> {
    if is_name(&name.value, longest) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: super::at(name),
        field: field.to_owned(),
        problem: "not a name".to_owned(),
        expected: name_expected(longest),
        found: if name.value.is_empty() {
            "an empty string".to_owned()
        } else {
            format!("{:?}", name.value)
        },
        remedy: format!(
            "every name the configuration gives is written alike (docs/schema/rules.md#names); \
             this one {becomes}"
        ),
    }
    .at())
}

/// That `name`, which becomes an interface's, does not begin as a pod's
/// interface's does ([`crate::project::POD_INTERFACE_PREFIX`]): a cluster
/// member's firewall holds every interface so named to its own pods'
/// addresses (decision 0309, amended 2026-12-24), and a network, bond or
/// link so named would be held as a pod -- on whatever machine, as any can
/// join a cluster as it is.
///
/// # Errors
///
/// [`crate::error::Error::Invalid`] where it begins so.
pub fn not_a_pod_s(
    path: &str,
    field: &str,
    name: &atomos_yaml::Spanned<String>,
) -> Result<(), crate::error::Error> {
    let prefix = crate::project::POD_INTERFACE_PREFIX;
    if !name.value.starts_with(prefix) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: super::at(name),
        field: field.to_owned(),
        problem: format!("begins with {prefix}, as a pod's interface's name does"),
        expected: format!("a name that does not begin with {prefix}"),
        found: format!("{:?}", name.value),
        remedy: format!(
            "every interface whose name begins with {prefix} is a pod's on a member of a cluster, \
             and its firewall holds it to the member's own pods (decision 0148); name the \
             interface by what it is"
        ),
    }
    .at())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use atomos_brake::kept::NAME;

    use super::{
        Counted, Distance, Duration, Limit, MAIL, Malformed, NETWORK_NAME, Per, Program, Rate,
        Share, Size, Speed, TimeOfDay, is_mail, is_name,
    };

    #[test]
    fn a_distance_is_whole_metres_or_kilometres() {
        for (text, metres) in [("1m", 1), ("100m", 100), ("2km", 2_000)] {
            let distance: Distance = text.parse().expect(text);
            assert_eq!(distance.metres(), metres);
            assert_eq!(distance.to_string(), text);
        }
        for text in [
            "100",
            "0m",
            "1.5km",
            "2 km",
            "5mi",
            "km",
            "-3m",
            "18446744073709552km",
        ] {
            assert_eq!(
                text.parse::<Distance>(),
                Err(Malformed {
                    expected: Distance::EXPECTED
                }),
                "{text}"
            );
        }
    }

    #[test]
    fn a_share_is_a_whole_number_of_hundredths_from_one_to_all() {
        for (text, percent) in [("1%", 1), ("50%", 50), ("100%", 100)] {
            let share: Share = text.parse().expect(text);
            assert_eq!(share.percent(), percent);
            assert_eq!(share.to_string(), text);
        }
        // A fraction, a number whose unit is guessed, nothing, everything
        // and more, a part of a hundredth, a sign: none is a share.
        for text in [
            "0.5", "50", "0%", "101%", "256%", "%", "12.5%", "+5%", "-5%", " 50%",
        ] {
            assert_eq!(
                text.parse::<Share>(),
                Err(Malformed {
                    expected: Share::EXPECTED
                }),
                "{text}"
            );
        }
        assert_eq!(Share::of(0), None);
        assert_eq!(Share::of(101), None);
        assert_eq!(Share::of(25).map(|share| share.percent()), Some(25));
    }

    #[test]
    fn days_are_written_as_a_file_writes_them() {
        let ninety = Duration::of_days(90);
        assert_eq!(ninety.days(), 90);
        assert_eq!(ninety.whole_days(), Some(90));
        assert_eq!(ninety, "90d".parse::<Duration>().expect("90d"));
        assert_eq!(Duration::of_days(u64::MAX).days(), u64::MAX / super::DAY);
    }

    #[test]
    fn a_mail_address_is_atoms_at_a_domain_in_ascii_and_nothing_around_it() {
        for good in [
            "nick@example.org",
            "first.last+atomos@mail.example.co.uk",
            "o'brien@example.org",
            "x@a-b.example",
        ] {
            assert!(is_mail(good), "{good}");
        }
        let label = "c".repeat(NAME);
        let longest = format!(
            "{}@{label}.{label}.{}",
            "a".repeat(64),
            "c".repeat(MAIL - 64 - 1 - 2 * (NAME + 1))
        );
        assert_eq!(longest.len(), MAIL);
        assert!(is_mail(&longest));
        for bad in [
            "nick",
            "nick@",
            "@example.org",
            "nick@localhost",
            "nick@Example.org",
            "nick@exa_mple.org",
            "nick@-example.org",
            "nick@example-.org",
            "nick@example..org",
            ".nick@example.org",
            "nick.@example.org",
            "ni..ck@example.org",
            "\"nick\"@example.org",
            "Nick <nick@example.org>",
            "nick @example.org",
            "nick@example.org\nright: full",
            "nick@b\u{fc}ro.example",
            "a@b@example.org",
        ] {
            assert!(!is_mail(bad), "{bad:?}");
        }
        assert!(!is_mail(&format!("{}@example.org", "a".repeat(65))));
        assert!(!is_mail(&format!("{longest}x")));
        assert!(!is_mail(&format!("a@{}.example", "b".repeat(NAME + 1))));
    }

    #[test]
    fn text_that_is_no_value_of_its_kind_says_what_the_kind_is() {
        let error = "8G".parse::<Size>().expect_err("no size");
        assert_eq!(error.to_string(), format!("expected {}", Size::EXPECTED));
    }

    /// Verifies: S-VALUE-1. Technique: partition. Oracle: specification.
    ///
    /// A value of a unit's kind written as a bare number, negative or not,
    /// is refused saying what the kind is and that the number has no unit;
    /// a program written as a mapping, neither a list nor text, is refused
    /// saying what a program is.
    #[test]
    fn a_number_without_its_unit_and_a_program_of_another_shape_say_what_is_expected() {
        for written in ["-5", "5"] {
            let error = atomos_yaml::read::<Size>(written).expect_err("no size");
            let said = error.to_string();
            assert!(said.contains(Size::EXPECTED), "{said}");
            assert!(said.contains("a number without its unit"), "{said}");
        }
        let error =
            atomos_yaml::read::<Program>("program: /usr/bin/true\n").expect_err("no program");
        let said = error.to_string();
        assert!(said.contains(Program::EXPECTED), "{said}");
    }

    /// Verifies: S-VALUE-1. Technique: partition. Oracle: specification.
    ///
    /// A duration, a limit, a speed and a time of day written in a file are
    /// read as the values their text names, and a limit and a speed are
    /// written back as the file wrote them.
    #[test]
    fn a_duration_a_limit_a_speed_and_a_time_of_day_are_read_from_a_file() {
        let duration: Duration = atomos_yaml::read("90s").expect("a duration");
        assert_eq!(duration.milliseconds(), 90_000);
        for (written, limit) in [
            ("unlimited", Limit::Unlimited),
            ("5min", Limit::Within("5min".parse().expect("a duration"))),
        ] {
            let read: Limit = atomos_yaml::read(written).expect(written);
            assert_eq!(read, limit);
            assert_eq!(read.to_string(), written);
        }
        let speed: Speed = atomos_yaml::read("100Mbit/s").expect("a speed");
        assert_eq!(speed.bits_per_second(), 100_000_000);
        assert_eq!(speed.to_string(), "100Mbit/s");
        let time: TimeOfDay = atomos_yaml::read("03:30").expect("a time of day");
        assert_eq!((time.hour(), time.minute()), (3, 30));
    }

    #[test]
    fn a_size_is_a_whole_number_and_a_binary_unit_and_nothing_else() {
        for (written, bytes) in [
            ("1B", 1),
            ("512MiB", 512 << 20),
            ("8GiB", 8 << 30),
            ("2TiB", 2 << 40),
            ("64KiB", 64 << 10),
        ] {
            assert_eq!(
                written.parse::<Size>().ok().map(|size| size.bytes()),
                Some(bytes),
                "{written}"
            );
        }
        for refused in [
            "8G",
            "8GB",
            "8 GiB",
            "1.5GiB",
            "0MiB",
            "08MiB",
            "-1MiB",
            "GiB",
            "8gib",
            "8",
            "",
            "99999999999TiB",
        ] {
            assert_eq!(
                refused.parse::<Size>(),
                Err(Malformed {
                    expected: Size::EXPECTED
                }),
                "{refused}"
            );
        }
    }

    /// A bound said in a message is written as the field takes it, in the
    /// largest unit that holds it whole. Boundary values: either side of a
    /// unit, the bounds of a virtual machine's pools, and the largest count.
    #[test]
    fn a_size_of_bytes_is_written_in_the_largest_unit_that_holds_it_whole() {
        for (bytes, written) in [
            (1, "1B"),
            (1023, "1023B"),
            (1 << 10, "1KiB"),
            ((1 << 20) + (1 << 10), "1025KiB"),
            (512 << 20, "512MiB"),
            ((512 << 20) - 1, "536870911B"),
            (1 << 40, "1TiB"),
            (1 << 50, "1024TiB"),
            (u64::MAX, "18446744073709551615B"),
        ] {
            let size = Size::of_bytes(NonZeroU64::new(bytes).expect("a size"));
            assert_eq!(size.bytes(), bytes, "{written}");
            assert_eq!(size.to_string(), written);
        }
    }

    /// Any size, and as often one that is a whole number of a larger unit --
    /// drawn from all of `u64` alone, a whole kibibyte is one draw in 1024
    /// and a whole gibibyte almost never.
    fn sizes() -> impl proptest::strategy::Strategy<Value = NonZeroU64> {
        use proptest::strategy::Strategy as _;
        proptest::prop_oneof![
            proptest::num::u64::ANY,
            (1u64..1 << 24, 0u32..5).prop_map(|(count, unit)| count << (10 * unit)),
        ]
        .prop_filter_map("no size is zero", NonZeroU64::new)
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Round trip, the reader as the oracle: what `of_bytes` writes for
        /// any size a file can write reads back as that size, written the
        /// same -- and in the largest unit, so its count is a whole number
        /// of no larger one.
        #[test]
        fn a_size_of_bytes_reads_back_as_itself(bytes in sizes()) {
            let size = Size::of_bytes(bytes);
            let written = size.to_string();
            proptest::prop_assert_eq!(written.parse::<Size>(), Ok(size.clone()));
            proptest::prop_assert_eq!(size.bytes(), bytes.get());
            let count: u64 = written
                .trim_end_matches(|letter: char| letter.is_ascii_alphabetic())
                .parse()
                .map_err(|_| proptest::test_runner::TestCaseError::fail(written.clone()))?;
            proptest::prop_assert!(written.ends_with("TiB") || !count.is_multiple_of(1024));
        }
    }

    #[test]
    fn a_duration_has_one_unit_and_minutes_are_min() {
        for (written, milliseconds) in [
            ("5ms", 5),
            ("30s", 30_000),
            ("5min", 300_000),
            ("2h", 7_200_000),
            ("90d", 7_776_000_000),
        ] {
            assert_eq!(
                written
                    .parse::<Duration>()
                    .ok()
                    .map(|duration| duration.milliseconds()),
                Some(milliseconds),
                "{written}"
            );
        }
        for refused in [
            "5m", "1h30min", "30", "0s", "1.5h", "30 s", "s", "1w", "30S",
        ] {
            assert_eq!(
                refused.parse::<Duration>(),
                Err(Malformed {
                    expected: Duration::EXPECTED
                }),
                "{refused}"
            );
        }
        assert_eq!(
            "1500ms".parse::<Duration>().ok().map(|d| d.seconds()),
            Some(2)
        );
    }

    #[test]
    fn a_limit_is_a_duration_or_said_to_be_none() {
        assert_eq!("unlimited".parse::<Limit>().ok(), Some(Limit::Unlimited));
        assert!(matches!(
            "60s".parse::<Limit>().ok(),
            Some(Limit::Within(_))
        ));
        for refused in ["0", "none", "-1", "0s", "forever"] {
            assert_eq!(
                refused.parse::<Limit>(),
                Err(Malformed {
                    expected: Limit::EXPECTED
                }),
                "{refused}"
            );
        }
        // Said as it was written, as every value is (the module's rule): a
        // message quoting a limit quotes the person's text.
        assert_eq!(Limit::Unlimited.to_string(), "unlimited");
        assert_eq!(
            "90min".parse::<Limit>().ok().map(|limit| limit.to_string()),
            Some("90min".to_owned())
        );
    }

    /// The YAML a block is written in, each kind read through its one
    /// reader (docs/schema/rules.md, "Values", the oracle): a value written
    /// is that value, said as it was written; a number alone -- a count of
    /// no unit, negative or not -- is refused, naming what was expected.
    #[test]
    fn each_kind_is_read_from_a_file_by_its_one_reader() {
        #[derive(Debug, serde::Deserialize)]
        struct Written {
            speed: Speed,
            at: TimeOfDay,
        }
        let read: Written = atomos_yaml::read("speed: 100Mbit/s\nat: 03:30\n").expect("read");
        assert_eq!(
            (
                read.speed.bits_per_second(),
                read.speed.to_string(),
                read.at.to_string()
            ),
            (100_000_000, "100Mbit/s".to_owned(), "03:30".to_owned())
        );
        for (written, found) in [
            ("-5", "found -5, a number without its unit"),
            ("5", "found 5, a number without its unit"),
        ] {
            let said = atomos_yaml::read::<Written>(&format!("speed: {written}\nat: 03:30\n"))
                .map(|read| read.speed.to_string())
                .map_err(|error| atomos_error::said(&error));
            assert!(
                said.as_ref().is_err_and(|said| said.contains(found)
                    && said.contains(&format!("expected {}", Speed::EXPECTED))),
                "{written}: {said:?}"
            );
        }
        let said = atomos_yaml::read::<Written>("speed: 1Gbit/s\nat: \"3:30\"\n")
            .map(|read| read.at.to_string())
            .map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref()
                .is_err_and(|said| said.contains(TimeOfDay::EXPECTED)),
            "{said:?}"
        );
    }

    #[test]
    fn a_rate_counts_packets_or_bytes_over_a_second_a_minute_or_an_hour() {
        let rate = |written: &str| {
            written
                .parse::<Rate>()
                .ok()
                .map(|rate| (rate.counted(), rate.per()))
        };
        assert_eq!(rate("100/s"), Some((Counted::Packets(100), Per::Second)));
        assert_eq!(
            rate("1000/min"),
            Some((Counted::Packets(1000), Per::Minute))
        );
        assert_eq!(
            rate("10MiB/s"),
            Some((Counted::Bytes(10 << 20), Per::Second))
        );
        assert_eq!(
            rate("512KiB/h"),
            Some((Counted::Bytes(512 << 10), Per::Hour))
        );
        assert_eq!(rate("100/d"), Some((Counted::Packets(100), Per::Day)));
        let every = [Per::Second, Per::Minute, Per::Hour, Per::Day];
        assert_eq!(every.map(Per::word), ["second", "minute", "hour", "day"]);
        assert_eq!(every.map(Per::seconds), [1, 60, 3_600, 86_400]);
        for refused in [
            "100/minute",
            "100/second",
            "10mbyte/second",
            "100",
            "/s",
            "100/",
            "0/s",
            "10MB/s",
            "100 / s",
            "100/day",
        ] {
            assert_eq!(
                refused.parse::<Rate>(),
                Err(Malformed {
                    expected: Rate::EXPECTED
                }),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_speed_is_in_bits_and_powers_of_ten() {
        assert_eq!(
            "100Mbit/s"
                .parse::<Speed>()
                .ok()
                .map(|speed| speed.bits_per_second()),
            Some(100_000_000)
        );
        assert_eq!(
            "1Gbit/s"
                .parse::<Speed>()
                .ok()
                .map(|speed| speed.bits_per_second()),
            Some(1_000_000_000)
        );
        for refused in ["100M", "100mbps", "100Mbit", "100MiB/s", "100mbit/s"] {
            assert_eq!(
                refused.parse::<Speed>(),
                Err(Malformed {
                    expected: Speed::EXPECTED
                }),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_time_of_day_is_two_digits_each_on_a_clock_of_twenty_four_hours() {
        assert_eq!(
            "03:30"
                .parse::<TimeOfDay>()
                .ok()
                .map(|at| (at.hour(), at.minute())),
            Some((3, 30))
        );
        assert_eq!(
            "23:59".parse::<TimeOfDay>().ok().map(|at| at.to_string()),
            Some("23:59".into())
        );
        for refused in ["3:30", "24:00", "12:60", "03:30:00", "3am", "0330"] {
            assert_eq!(
                refused.parse::<TimeOfDay>(),
                Err(Malformed {
                    expected: TimeOfDay::EXPECTED
                }),
                "{refused}"
            );
        }
    }

    /// A time of day is written as the rulebook's table of values writes
    /// it, unquoted -- `at: [03:30]` -- although YAML 1.1 reads `22:00` as
    /// a number of base 60, as the field says its kind (Q-525; the timers'
    /// grammar, decision 0282's layout L3).
    ///
    /// Verifies: S-VALUE-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_time_of_day_is_written_unquoted_in_a_field_that_says_its_kind() {
        let read: Vec<TimeOfDay> =
            atomos_yaml::read("[03:30, 22:00]").expect("a list of times of day");
        assert_eq!(
            read.iter()
                .map(|at| (at.hour(), at.minute()))
                .collect::<Vec<_>>(),
            [(3, 30), (22, 0)]
        );
    }

    #[test]
    fn a_name_is_one_grammar_for_everything_the_operator_names() {
        for name in ["lan", "gw-berlin", "a", "app2", "x-1-y"] {
            assert!(is_name(name, NAME), "{name}");
        }
        for refused in [
            "",
            "Lan",
            "1lan",
            "-lan",
            "lan-",
            "lan_2",
            "l.an",
            "l\u{e4}den",
            "a b",
        ] {
            assert!(!is_name(refused, NAME), "{refused}");
        }
        assert!(is_name(&"a".repeat(NAME), NAME));
        assert!(!is_name(&"a".repeat(NAME + 1), NAME));
        assert!(!is_name("sixteen-letters1", NETWORK_NAME));
    }
}
