// SPDX-License-Identifier: Apache-2.0

//! The one writer of a moment by a pattern: the `strftime` conversions of
//! GLib's `g_date_time_format` that the desktop's catalogues write their
//! formats in, filled from a civil date and time and the locale's
//! [`Words`].
//!
//! | Conversion | Writes |
//! |---|---|
//! | `%a`, `%A` | the weekday's abbreviation, its name |
//! | `%b` (`%h`), `%B` | the month's abbreviation, its name, as they stand with a day |
//! | `%Ob`, `%OB` | the same, as they stand alone |
//! | `%O` before a number's | the number in the locale's digits ([`Words::with_digits`]) |
//! | `%d`, `%e` | the day of the month: two digits, as many as it has |
//! | `%H`, `%k` | the hour of 24: two digits, as many as it has |
//! | `%I`, `%l` | the hour of 12: two digits, as many as it has |
//! | `%m`, `%M`, `%S` | the month, the minute, the second: two digits |
//! | `%p`, `%P` | the period, as the words have it, in lower case |
//! | `%y`, `%Y` | the year: its last two digits, all of them |
//! | `%j`, `%u` | the day of the year (three digits), the weekday (Monday 1) |
//! | `%R`, `%T` | `%H:%M`, `%H:%M:%S` |
//! | `%%`, `%n`, `%t` | a percent sign, a line feed, a tab |
//!
//! A flag after the `%` changes a number's padding as GLib's does: `-`
//! writes it unpadded, `0` with zeros. **A number is never padded with a
//! space** -- GLib's `%e`, `%k`, `%l` and its `_` flag -- but written with
//! as many digits as it has: a date in words and an hour on a 12-hour
//! clock begin at their first digit (the desktop's one rule for a day's
//! and an hour's number, roadmap M22.352). `E` is read past, as GLib reads
//! it; `O` chooses a month's form alone and a number's locale digits, as
//! GLib's `g_date_time_format` writes them (`format_number`'s
//! `alt_digits`): Persian's `%OH:%OM` writes "۱۳:۰۱". A conversion this does not know
//! is written as it stands, so that a catalogue's slip shows rather than
//! losing a part of the moment.

use std::fmt::Write as _;

use jiff::civil::DateTime;

use crate::Words;

/// How a number is padded to its conversion's width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Padding {
    /// The conversion's own: zeros for the two-digit conversions, none
    /// for the others.
    Own,
    /// No padding: `-`, and a space padding, which is never written.
    None,
    /// Zeros: `0`.
    Zeros,
}

/// `at` written by `pattern` in `words`.
#[must_use]
pub fn written(pattern: &str, at: DateTime, words: &Words) -> String {
    written_from(pattern, at, words, Padding::Own)
}

/// `at` written by `pattern` in `words`, each number with as many digits
/// as it has, where no flag asks for zeros: the calendar grid's day,
/// whose catalogues write it `%d` (the coordinator's ruling of 2026-12-27,
/// roadmap M22.352: every day's number unpadded, the grid's too).
#[must_use]
pub fn unpadded(pattern: &str, at: DateTime, words: &Words) -> String {
    written_from(pattern, at, words, Padding::None)
}

/// `at` written by `pattern` in `words`, a conversion's number padded by
/// `own` where no flag chooses its padding.
fn written_from(pattern: &str, at: DateTime, words: &Words, own: Padding) -> String {
    let mut text = String::with_capacity(pattern.len() * 2);
    let mut characters = pattern.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '%' {
            text.push(character);
            continue;
        }
        let mut padding = own;
        let mut alternative = false;
        let mut flags = String::new();
        while let Some(&flag) = characters.peek() {
            match flag {
                '-' | '_' => padding = Padding::None,
                '0' => padding = Padding::Zeros,
                'O' => alternative = true,
                'E' => {}
                _ => break,
            }
            flags.push(flag);
            characters.next();
        }
        let Some(conversion) = characters.next() else {
            text.push('%');
            text.push_str(&flags);
            break;
        };
        let converted = Converted {
            at,
            words,
            padding,
            alternative,
        };
        if !converted.write(conversion, &mut text) {
            text.push('%');
            text.push_str(&flags);
            text.push(conversion);
        }
    }
    text
}

/// One conversion's values.
struct Converted<'a> {
    /// The moment.
    at: DateTime,
    /// The locale's words.
    words: &'a Words,
    /// The flag's padding.
    padding: Padding,
    /// Whether `O` asks for the alternative form: a month alone, a
    /// number in the locale's digits.
    alternative: bool,
}

impl Converted<'_> {
    /// Writes `conversion` onto `text`; false where it is no conversion
    /// this knows.
    fn write(&self, conversion: char, text: &mut String) -> bool {
        let at = self.at;
        let words = self.words;
        let hour_of_twelve = match at.hour() % 12 {
            0 => 12,
            hour => hour,
        };
        match conversion {
            'a' => text.push_str(words.weekday_abbreviation(at.weekday())),
            'A' => text.push_str(words.weekday_name(at.weekday())),
            'b' | 'h' => text.push_str(words.month_abbreviation(at.month(), !self.alternative)),
            'B' => text.push_str(words.month_name(at.month(), !self.alternative)),
            'd' => self.number(text, at.day().into(), 2),
            'e' => self.number(text, at.day().into(), 0),
            'H' => self.number(text, at.hour().into(), 2),
            'k' => self.number(text, at.hour().into(), 0),
            'I' => self.number(text, hour_of_twelve.into(), 2),
            'l' => self.number(text, hour_of_twelve.into(), 0),
            'm' => self.number(text, at.month().into(), 2),
            'M' => self.number(text, at.minute().into(), 2),
            'S' => self.number(text, at.second().into(), 2),
            'j' => self.number(text, at.day_of_year().into(), 3),
            'u' => self.number(text, at.weekday().to_monday_one_offset().into(), 0),
            'y' => self.number(text, i32::from(at.year()).rem_euclid(100), 2),
            'Y' => self.number(text, at.year().into(), 0),
            'p' => text.push_str(words.period(at.hour())),
            'P' => text.push_str(&words.period(at.hour()).to_lowercase()),
            'R' => {
                self.number(text, at.hour().into(), 2);
                text.push(':');
                self.number(text, at.minute().into(), 2);
            }
            'T' => {
                self.number(text, at.hour().into(), 2);
                text.push(':');
                self.number(text, at.minute().into(), 2);
                text.push(':');
                self.number(text, at.second().into(), 2);
            }
            '%' => text.push('%'),
            'n' => text.push('\n'),
            't' => text.push('\t'),
            _ => return false,
        }
        true
    }

    /// `value` onto `text`, padded with zeros to `width` where the padding
    /// asks for it: the conversion's own width, two digits for a
    /// conversion of none where the flag is `0`, never wider; in the
    /// locale's digits, its nought the padding, where `O` asks for them.
    fn number(&self, text: &mut String, value: i32, width: usize) {
        let width = match self.padding {
            Padding::Own => width,
            Padding::None => 0,
            Padding::Zeros => width.max(2),
        };
        if !self.alternative {
            let _ = write!(text, "{value:0width$}");
            return;
        }
        let mut ascii = String::with_capacity(width.max(4));
        let _ = write!(ascii, "{value:0width$}");
        text.extend(ascii.chars().map(|character| {
            character
                .to_digit(10)
                .map_or(character, |digit| self.words.digit(digit))
        }));
    }
}

#[cfg(test)]
mod tests {
    use atomos_gettext::English;
    use jiff::civil::{DateTime, date};
    use proptest::prelude::*;

    use super::written;
    use crate::Words;

    /// `pattern` of `at` in English words.
    fn english(pattern: &str, at: DateTime) -> String {
        written(pattern, at, &Words::of(&English))
    }

    /// Persian's digits, as glibc's `fa_IR` says them: U+06F0 on.
    const PERSIAN: [char; 10] = [
        '\u{6f0}', '\u{6f1}', '\u{6f2}', '\u{6f3}', '\u{6f4}', '\u{6f5}', '\u{6f6}', '\u{6f7}',
        '\u{6f8}', '\u{6f9}',
    ];

    #[test]
    fn o_writes_a_number_in_the_locale_s_digits_and_a_month_alone() {
        // Requirement: `%O` before a number writes it in the locale's
        // digits, as GLib's g_date_time_format does for Persian's and
        // Arabic's clock layouts (fa.po "%OH:%OM"); without it, ASCII's.
        // Technique: one moment with a nought to pad, each number
        // conversion with and without `O`. Oracle: GLib's output for
        // fa_IR, digit for digit.
        let words = Words::of(&English).with_digits(PERSIAN);
        let at = date(2026, 3, 5).at(13, 1, 9, 0);
        let persian = |pattern: &str| written(pattern, at, &words);
        assert_eq!(persian("%OH:%OM"), "\u{6f1}\u{6f3}:\u{6f0}\u{6f1}");
        assert_eq!(
            persian("%OI:%OM:%OS"),
            "\u{6f0}\u{6f1}:\u{6f0}\u{6f1}:\u{6f0}\u{6f9}"
        );
        assert_eq!(
            persian("%Ol %Oe %Od %OY"),
            "\u{6f1} \u{6f5} \u{6f0}\u{6f5} \u{6f2}\u{6f0}\u{6f2}\u{6f6}"
        );
        assert_eq!(persian("%-Od"), "\u{6f5}");
        assert_eq!(
            persian("%O-d"),
            "\u{6f5}",
            "flags in any order, as GLib reads them"
        );
        assert_eq!(persian("%H:%M"), "13:01", "without O, ASCII's digits");
        assert_eq!(persian("%Ob %OB"), "Mar March", "O on a month: alone");
        assert_eq!(
            english("%OH:%OM", at),
            "13:01",
            "the words' own digits: ASCII's"
        );
    }

    #[test]
    fn unpadded_writes_each_number_with_its_own_digits_but_where_zeros_are_asked() {
        // Requirement: the calendar grid's day numbers are unpadded, as
        // every other day number (the coordinator's ruling of 2026-12-27);
        // its catalogues write the day `%d`, `%e`, `%-d` or `%Od`.
        // Technique: a day and a month below ten and two above, each
        // catalogue's form, and the one flag that asks for zeros. Oracle:
        // the number's own digits; `0` still pads.
        let english = Words::of(&English);
        let persian = Words::of(&English).with_digits(PERSIAN);
        let early = date(2026, 3, 5).at(9, 7, 3, 0);
        let late = date(2026, 12, 21).at(21, 17, 13, 0);
        for pattern in ["%d", "%e", "%-d", "%_d"] {
            assert_eq!(super::unpadded(pattern, early, &english), "5", "{pattern}");
            assert_eq!(super::unpadded(pattern, late, &english), "21", "{pattern}");
        }
        assert_eq!(super::unpadded("%Od", early, &persian), "\u{6f5}");
        assert_eq!(
            super::unpadded("%H:%M:%S %m %j", early, &english),
            "9:7:3 3 64"
        );
        assert_eq!(super::unpadded("%0d", early, &english), "05");
        assert_eq!(written("%d", early, &english), "05", "written pads as GLib");
    }

    #[test]
    fn each_conversion_writes_its_part() {
        // Tuesday 5 March 2024, 09:07:03.
        let at = date(2024, 3, 5).at(9, 7, 3, 0);
        let cases = [
            ("%a %A", "Tue Tuesday"),
            ("%b %h %B", "Mar Mar March"),
            ("%Ob %OB", "Mar March"),
            ("%d|%e|%-d|%0e", "05|5|5|05"),
            ("%H|%k|%-H|%0k", "09|9|9|09"),
            ("%I|%l|%-I|%0l", "09|9|9|09"),
            ("%m %M %S", "03 07 03"),
            ("%p %P", "AM am"),
            ("%y %Y", "24 2024"),
            ("%j %u", "065 2"),
            ("%R %T", "09:07 09:07:03"),
            ("%% %n %t", "% \n \t"),
            ("%_e %_H %Ee", "5 9 5"),
        ];
        for (pattern, expected) in cases {
            assert_eq!(english(pattern, at), expected, "{pattern}");
        }
    }

    #[test]
    fn the_hour_of_twelve_counts_midnight_and_noon_as_twelve() {
        let at = |hour| date(2024, 1, 1).at(hour, 0, 0, 0);
        assert_eq!(english("%l %p", at(0)), "12 AM");
        assert_eq!(english("%l %p", at(12)), "12 PM");
        assert_eq!(english("%l %p", at(13)), "1 PM");
        assert_eq!(english("%I %p", at(23)), "11 PM");
    }

    #[test]
    fn a_year_before_the_era_keeps_its_sign_and_its_last_digits() {
        let at = date(-44, 3, 15).at(0, 0, 0, 0);
        assert_eq!(english("%Y %y", at), "-44 56");
    }

    #[test]
    fn what_is_no_conversion_is_written_as_it_stands() {
        let at = date(2024, 3, 5).at(9, 7, 3, 0);
        assert_eq!(english("%Q %-Q %OEx", at), "%Q %-Q %OEx");
        assert_eq!(english("at 5%", at), "at 5%");
        assert_eq!(english("%-", at), "%-");
        assert_eq!(english("", at), "");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A day of the month and an hour of 12 written in words are never
        /// padded with a space, whatever the moment and the flag.
        #[test]
        fn no_number_is_padded_with_a_space(
            day in 1_i8..=28,
            hour in 0_i8..24,
            flag in prop::sample::select(vec!["", "-", "_", "0", "E", "O"]),
        ) {
            let at = date(2024, 2, day).at(hour, 0, 0, 0);
            for conversion in ['d', 'e', 'H', 'k', 'I', 'l', 'm', 'M', 'S'] {
                let text = english(&format!("%{flag}{conversion}"), at);
                prop_assert!(!text.starts_with(' '), "{flag}{conversion}: {text:?}");
                prop_assert!(text.parse::<u32>().is_ok(), "{flag}{conversion}: {text:?}");
            }
        }

        /// Text without a `%` is written as it is.
        #[test]
        fn text_without_a_conversion_is_written_whole(text in "[^%]{0,40}") {
            let at = date(2024, 2, 1).at(0, 0, 0, 0);
            prop_assert_eq!(english(&text, at), text);
        }

        /// Any pattern a catalogue may hold, a slip of its translator's
        /// too, is written, each conversion to a few words at most.
        #[test]
        fn any_pattern_is_written_within_bounds(
            pattern in "(%[-_0EO]{0,2}.?|[^%]){0,32}",
            hour in 0_i8..24,
        ) {
            let at = date(2024, 9, 25).at(hour, 0, 0, 0);
            let text = english(&pattern, at);
            prop_assert!(text.len() <= pattern.len() * 16, "{pattern:?}: {text:?}");
        }
    }
}
