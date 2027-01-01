// SPDX-License-Identifier: Apache-2.0

//! The locale's conventions for numbers and weeks, as the C library holds
//! them and GNOME reads them: the radix and the digit group separator
//! (`nl_langinfo (RADIXCHAR)` and `THOUSEP`, GNOME Calculator's
//! `mp-serializer.vala`), the first day of the week
//! (`_NL_TIME_FIRST_WEEKDAY` counted from `_NL_TIME_WEEK_1STDAY`, GTK's
//! `gtkcalendar.c` and gnome-shell's `shell_util_get_week_start`), and the
//! digits a time's `%O` numbers are written in (`_NL_CTYPE_OUTDIGIT0_MB`
//! on, GLib's `g_date_time_format`).
//!
//! The locale is the one the environment names, read as `setlocale(LC_ALL,
//! "")` reads it -- the locale GTK runs the program in -- but into an
//! object of its own, so that nothing here reads or sets the process's
//! locale (decision 0331).

use std::ffi::CStr;

use atomos_quantity_notation::{Measurement, Numbers};
use jiff::civil::Weekday;

use crate::raw;

/// A locale's conventions for numbers and weeks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Conventions {
    /// The locale's numbers: its radix, `.` in English and `,` in German,
    /// and its separator of digit groups, none where the locale groups no
    /// digits, as the C locale does -- the one value a quantity is written
    /// in (CONTRIBUTING §5d rule 55).
    pub numbers: Numbers,
    /// The locale's measurement system, glibc's `LC_MEASUREMENT` (decision
    /// 0206 §6): read from the category's locale name against glibc's
    /// tables, the one table of them (`Measurement::of_locale`).
    pub measurement: Measurement,
    /// The day a week starts on in a calendar.
    pub first_weekday: Weekday,
    /// The locale's digits, nought first: `LC_CTYPE`'s `outdigit`,
    /// ASCII's where the locale names none -- Persian's in `fa_IR`.
    pub digits: [char; 10],
}

impl Conventions {
    /// The C locale's: the conventions a program runs in where the
    /// environment names a locale the C library does not have, as
    /// `setlocale(3)` leaves it then. glibc's built-in C locale: a full
    /// stop, no separator, weeks from Sunday, and ASCII's digits.
    pub const C: Self = Self {
        numbers: Numbers::C,
        measurement: Measurement::Metric,
        first_weekday: Weekday::Sunday,
        digits: ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'],
    };
}

/// Why a locale's conventions could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The C library has no locale by the name the environment gives.
    #[error(
        "the C library has no locale by the name the environment gives (LC_ALL, then each category's variable, then LANG)"
    )]
    Unknown(#[source] std::io::Error),
    /// An item of the locale is no single character of UTF-8.
    #[error("the locale's {item} is {written:?}, where a single character of UTF-8 is read")]
    Character {
        /// The item.
        item: &'static str,
        /// What the locale holds.
        written: Vec<u8>,
    },
    /// The locale's week counts from no date.
    #[error("the locale's week counts from {origin}, which is no date YYYYMMDD")]
    Origin {
        /// What the locale holds.
        origin: u32,
    },
    /// The locale's first weekday is no day of a week.
    #[error("the locale's first weekday is {first}, where it is 1 to 7")]
    FirstWeekday {
        /// What the locale holds.
        first: u8,
    },
}

/// The conventions of the locale the environment names.
///
/// # Errors
///
/// [`Unread::Unknown`] where the C library has no such locale -- the
/// program runs in the C locale then, whose conventions are
/// [`Conventions::C`] -- and the others where the locale holds what no
/// locale of glibc's does.
pub fn conventions() -> Result<Conventions, Unread> {
    conventions_of(c"")
}

/// The conventions of the locale `name` names -- `de_DE.UTF-8`, say; the
/// empty name, the one the environment names -- read with an object of its
/// own, so that threads read the conventions of different locales at once,
/// none of them the process's.
///
/// # Errors
///
/// As [`conventions`]: [`Unread::Unknown`] where the C library has no such
/// locale.
pub fn conventions_of(name: &CStr) -> Result<Conventions, Unread> {
    let measured = if name.is_empty() {
        measurement_name(&|variable| std::env::var(variable).ok())
    } else {
        name.to_string_lossy().into_owned()
    };
    let read =
        raw::langinfo(name).ok_or_else(|| Unread::Unknown(std::io::Error::last_os_error()))?;
    Ok(Conventions {
        numbers: Numbers {
            radix: radix(&read.radix)?,
            group_separator: character("digit group separator", &read.thousands)?,
        },
        measurement: Measurement::of_locale(&measured),
        first_weekday: first_weekday(read.week_origin, read.first_weekday)?,
        digits: digits(&read.digits)?,
    })
}

/// The name of the locale of `LC_MEASUREMENT`, as the C library resolves
/// a category from the environment `variable` reads -- by
/// [`crate::locale_of`], the desktop's one resolver of a category; empty,
/// the C locale's, where none is.
fn measurement_name(variable: &dyn Fn(&str) -> Option<String>) -> String {
    crate::locale_of(crate::Category::Measurement, variable).unwrap_or_default()
}

/// The ten digits `written` holds, nought first: one character each.
fn digits(written: &[Vec<u8>; 10]) -> Result<[char; 10], Unread> {
    let mut digits = Conventions::C.digits;
    for (digit, written) in digits.iter_mut().zip(written) {
        *digit = character("digit", written)?.ok_or(Unread::Character {
            item: "digit",
            written: Vec::new(),
        })?;
    }
    Ok(digits)
}

/// The radix `written` holds: one character, which POSIX requires of
/// `decimal_point`.
fn radix(written: &[u8]) -> Result<char, Unread> {
    character("radix", written)?.ok_or(Unread::Character {
        item: "radix",
        written: Vec::new(),
    })
}

/// The one character of UTF-8 `written` holds; none where it is empty.
fn character(item: &'static str, written: &[u8]) -> Result<Option<char>, Unread> {
    let refused = || Unread::Character {
        item,
        written: written.to_vec(),
    };
    let text = std::str::from_utf8(written).map_err(|_| refused())?;
    let mut characters = text.chars();
    let first = characters.next();
    if characters.next().is_some() {
        return Err(refused());
    }
    Ok(first)
}

/// The first day of a calendar's week: the `first`th day, from 1, of the
/// week that counts from `origin`, a date written `YYYYMMDD` -- glibc's
/// `19971130`, a Sunday, or `19971201`, a Monday.
fn first_weekday(origin: u32, first: u8) -> Result<Weekday, Unread> {
    let date = i16::try_from(origin / 10_000)
        .ok()
        .and_then(|year| {
            let month = i8::try_from(origin / 100 % 100).ok()?;
            let day = i8::try_from(origin % 100).ok()?;
            jiff::civil::Date::new(year, month, day).ok()
        })
        .ok_or(Unread::Origin { origin })?;
    if !(1..=7).contains(&first) {
        return Err(Unread::FirstWeekday { first });
    }
    Ok(date.weekday().wrapping_add(i64::from(first) - 1))
}

#[cfg(test)]
mod tests {
    use atomos_quantity_notation::Measurement;
    use jiff::civil::Weekday;

    use super::{
        Conventions, Unread, character, conventions, conventions_of, digits, first_weekday,
        measurement_name, radix,
    };

    #[test]
    fn the_c_locale_s_conventions_are_glibc_s() {
        assert_eq!(conventions_of(c"C").ok(), Some(Conventions::C));
        assert_eq!(conventions_of(c"C.UTF-8").ok(), Some(Conventions::C));
        assert_eq!(conventions_of(c"POSIX").ok(), Some(Conventions::C));
    }

    #[test]
    fn the_measurement_locale_is_resolved_as_the_c_library_resolves_it() {
        let environment = |set: &'static [(&'static str, &'static str)]| {
            move |variable: &str| {
                set.iter()
                    .find(|(name, _)| *name == variable)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        // An empty variable is passed over, as the C library passes it.
        let measured = environment(&[
            ("LC_ALL", ""),
            ("LC_MEASUREMENT", "en_US.UTF-8"),
            ("LANG", "de_DE.UTF-8"),
        ]);
        assert_eq!(measurement_name(&measured), "en_US.UTF-8");
        let all = environment(&[("LC_ALL", "de_DE"), ("LANG", "en_US.UTF-8")]);
        assert_eq!(measurement_name(&all), "de_DE");
        let language = environment(&[("LANG", "en_US.UTF-8")]);
        assert_eq!(measurement_name(&language), "en_US.UTF-8");
        assert_eq!(measurement_name(&environment(&[])), "");
        // A locale named is measured by its name: the C locale's is metric.
        let c_locale = conventions_of(c"C").map(|read| read.measurement).ok();
        assert_eq!(c_locale, Some(Measurement::Metric));
    }

    #[test]
    fn the_environment_s_locale_is_read_or_said_unknown() {
        // The test's own environment names some locale, or none: either it
        // is read whole, or the C library has no such locale.
        match conventions() {
            Ok(read) => assert!(!read.numbers.radix.is_ascii_digit(), "{read:?}"),
            Err(error) => assert!(
                matches!(error, Unread::Unknown(_)),
                "{}",
                atomos_error::said(&error)
            ),
        }
        let said = conventions_of(c"xx_NOWHERE.UTF-8")
            .map(|_| ())
            .err()
            .map(|error| atomos_error::said(&error));
        assert!(
            said.as_ref().is_some_and(|said| said.starts_with(
                "the C library has no locale by the name the environment gives (LC_ALL, then each category's variable, then LANG): "
            )),
            "{said:?}"
        );
    }

    #[test]
    fn an_item_is_one_character_of_utf_8_or_none() {
        assert_eq!(character("radix", b",").ok(), Some(Some(',')));
        // fa_IR's radix, U+066B ARABIC DECIMAL SEPARATOR; fr_FR's separator,
        // U+202F NARROW NO-BREAK SPACE.
        assert_eq!(
            character("radix", "\u{66b}".as_bytes()).ok(),
            Some(Some('\u{66b}'))
        );
        assert_eq!(
            character("digit group separator", "\u{202f}".as_bytes()).ok(),
            Some(Some('\u{202f}'))
        );
        assert_eq!(character("digit group separator", b"").ok(), Some(None));
        for written in [&b"\xa0"[..], b"ab"] {
            let error = character("digit group separator", written)
                .map(|_| ())
                .err();
            assert!(
                matches!(&error, Some(Unread::Character { item: "digit group separator", written: held }) if held == written),
                "{:?}",
                error.as_ref().map(|error| atomos_error::said(error))
            );
        }
        assert_eq!(radix(b",").ok(), Some(','));
        assert!(
            matches!(radix(b""), Err(Unread::Character { item: "radix", written }) if written.is_empty())
        );
        assert_eq!(
            character("radix", b"ab")
                .map(|_| ())
                .err()
                .map(|error| error.to_string()),
            Some(
                "the locale's radix is [97, 98], where a single character of UTF-8 is read"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_digits_are_ten_characters_of_utf_8_each() {
        // fa_IR's outdigit: U+06F0 to U+06F9; the C locale's, ASCII's.
        let persian: [Vec<u8>; 10] = std::array::from_fn(|digit| {
            char::from_u32(0x6f0 + u32::try_from(digit).unwrap_or_default())
                .unwrap_or_default()
                .to_string()
                .into_bytes()
        });
        assert_eq!(
            digits(&persian).ok().map(String::from_iter).as_deref(),
            Some("\u{6f0}\u{6f1}\u{6f2}\u{6f3}\u{6f4}\u{6f5}\u{6f6}\u{6f7}\u{6f8}\u{6f9}")
        );
        let ascii: [Vec<u8>; 10] = Conventions::C
            .digits
            .map(|digit| vec![u8::try_from(digit).unwrap_or_default()]);
        assert_eq!(digits(&ascii).ok(), Some(Conventions::C.digits));
        for (wrong, written) in [(Vec::new(), Vec::new()), (b"12".to_vec(), b"12".to_vec())] {
            let mut read = ascii.clone();
            read[3] = wrong;
            assert!(
                matches!(digits(&read), Err(Unread::Character { item: "digit", written: held }) if held == written),
                "{written:?}"
            );
        }
    }

    #[test]
    fn the_first_weekday_counts_from_the_week_s_origin() {
        // glibc's two origins (localedata's `week` lines): 1997-11-30, a
        // Sunday, and 1997-12-01, a Monday.
        assert_eq!(first_weekday(19_971_130, 1).ok(), Some(Weekday::Sunday));
        assert_eq!(first_weekday(19_971_130, 2).ok(), Some(Weekday::Monday));
        assert_eq!(first_weekday(19_971_130, 7).ok(), Some(Weekday::Saturday));
        assert_eq!(first_weekday(19_971_201, 1).ok(), Some(Weekday::Monday));
        assert_eq!(first_weekday(19_971_201, 7).ok(), Some(Weekday::Sunday));
        for (origin, first, said) in [
            (
                19_971_131,
                1,
                "the locale's week counts from 19971131, which is no date YYYYMMDD",
            ),
            (
                4_000_000_000,
                1,
                "the locale's week counts from 4000000000, which is no date YYYYMMDD",
            ),
            (
                19_971_130,
                0,
                "the locale's first weekday is 0, where it is 1 to 7",
            ),
            (
                19_971_130,
                8,
                "the locale's first weekday is 8, where it is 1 to 7",
            ),
        ] {
            assert_eq!(
                first_weekday(origin, first)
                    .map(|_| ())
                    .err()
                    .map(|error| error.to_string())
                    .as_deref(),
                Some(said)
            );
        }
    }

    /// The days from 1970-01-01 to the civil date `year`-`month`-`day`,
    /// counted a year and a month at a time by the proleptic Gregorian
    /// calendar's rules as ISO 8601 states them -- thirty days hath
    /// September, April, June and November, February twenty-eight and
    /// twenty-nine in a year divisible by 4 but not by 100 unless by 400:
    /// the oracle the weekday is counted against, apart from jiff's own
    /// arithmetic (decision 0107's counting oracle).
    fn days_since_1970(year: i64, month: i64, day: i64) -> i64 {
        let leap = |year: i64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let length = |year: i64| if leap(year) { 366 } else { 365 };
        let years: i64 = if year < 1970 {
            -(year..1970).map(length).sum::<i64>()
        } else {
            (1970..year).map(length).sum()
        };
        let months: i64 = (1..month)
            .map(|month| match month {
                2 if leap(year) => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            })
            .sum();
        years + months + day - 1
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Every origin a locale may write and every first day: the week
        /// starts on the origin's weekday moved on by the first day less
        /// one, counted apart from jiff -- 1970-01-01 was a Thursday.
        #[test]
        fn the_first_weekday_is_the_origin_s_weekday_moved_on(
            year in 1_i64..=9_999,
            month in 1_i64..=12,
            day in 1_i64..=28,
            first in 1_u8..=7,
        ) {
            let origin = u32::try_from(year * 10_000 + month * 100 + day)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let read = first_weekday(origin, first)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            // Sunday 0: 1970-01-01 is 4.
            let expected = (days_since_1970(year, month, day) + 4 + i64::from(first) - 1).rem_euclid(7);
            proptest::prop_assert_eq!(i64::from(read.to_sunday_zero_offset()), expected);
        }

        /// Every character, written in UTF-8, is read back as itself; two
        /// characters are refused.
        #[test]
        fn every_character_is_read_back_and_two_are_refused(one: char, other: char) {
            let mut buffer = [0_u8; 4];
            let written = one.encode_utf8(&mut buffer).as_bytes().to_vec();
            proptest::prop_assert_eq!(character("radix", &written).ok(), Some(Some(one)));
            let two = format!("{one}{other}");
            proptest::prop_assert!(character("radix", two.as_bytes()).is_err());
        }
    }
}
