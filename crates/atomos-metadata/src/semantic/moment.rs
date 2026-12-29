// SPDX-License-Identifier: Apache-2.0

//! A moment: a date, its time of day and its offset from UTC as far as they
//! are known, and the three forms the standards write it in -- EXIF's
//! `DateTimeOriginal` with `OffsetTimeOriginal` and `SubSecTimeOriginal`
//! (CIPA DC-008-2023), XMP's Date (ISO 16684-1, 8.2.1.1, a profile of
//! ISO 8601) and IPTC-IIM's date and time datasets 2:55 and 2:60. Each
//! reader refuses what its form's grammar does not allow and never guesses a
//! part; each writer gives the form back so that its reader gives the same
//! moment.

use std::fmt;

/// The most digits of a second's fraction a moment holds: nanoseconds.
const FRACTION_DIGITS: usize = 9;

/// The latest year the forms write, all of them in four digits.
const LAST_YEAR: u16 = 9999;

/// The widest offset from UTC the forms write, in minutes: 23:59.
const WIDEST_OFFSET: i16 = 23 * 60 + 59;

/// The length of EXIF's date and time, `YYYY:MM:DD HH:MM:SS`, without its
/// terminating NUL.
const EXIF_LENGTH: usize = 19;

/// A time of day as written, to the minute at least.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// The second, 0 to 60 (60 for a leap second), where known.
    pub second: Option<u8>,
    /// The digits after the second's decimal point as written, 1 to 9 of
    /// them; only with a second.
    pub fraction: Option<String>,
}

impl Clock {
    /// Whether every part is in its range and the fraction is 1 to 9
    /// digits after a known second.
    fn is_valid(&self) -> bool {
        let fraction = match (&self.fraction, self.second) {
            (None, _) => true,
            (Some(fraction), Some(_)) => {
                (1..=FRACTION_DIGITS).contains(&fraction.len())
                    && fraction.bytes().all(|byte| byte.is_ascii_digit())
            }
            (Some(_), None) => false,
        };
        self.hour <= 23
            && self.minute <= 59
            && self.second.is_none_or(|second| second <= 60)
            && fraction
    }
}

/// A date and time with its offset from UTC, each part where known. Only
/// the combinations the forms write are valid: a day needs a month, a
/// clock needs a day and an offset needs a clock; the year is 0 to 9999
/// (proleptic Gregorian, as ISO 8601), the day exists in its month and
/// year, and the offset is at most 23:59 either way. The readers give only
/// valid moments; the writers refuse an invalid one where they can.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moment {
    /// The year, 0 to 9999.
    pub year: u16,
    /// The month, 1 to 12, where known.
    pub month: Option<u8>,
    /// The day of the month, from 1, where known.
    pub day: Option<u8>,
    /// The time of day, where known.
    pub clock: Option<Clock>,
    /// The offset from UTC in minutes east, -1439 to 1439, where known:
    /// `Some(0)` for UTC itself, `None` for a local time of an unknown zone.
    pub offset: Option<i16>,
}

impl Moment {
    /// The moment of EXIF's `DateTimeOriginal` (`YYYY:MM:DD HH:MM:SS`,
    /// without its NUL), `OffsetTimeOriginal` (`+HH:MM` or `-HH:MM`,
    /// without its NUL) and `SubSecTimeOriginal` (the digits of the
    /// second's fraction). EXIF writes an unknown part as spaces: a blank
    /// field is an unknown part, and a value with no known part at all is
    /// `None`, as is a blank year. A blank offset or fraction (spaces and
    /// colons only, or empty) is none; trailing spaces of the fraction are
    /// padding. `None` too where the known parts are no valid moment, as a
    /// day without its month, an offset without a time or a fraction
    /// without its second.
    #[must_use]
    pub fn from_exif(
        date_time: &str,
        offset: Option<&str>,
        subseconds: Option<&str>,
    ) -> Option<Self> {
        let bytes = date_time.as_bytes();
        if bytes.len() != EXIF_LENGTH || bytes.iter().all(|&byte| byte == b' ' || byte == b':') {
            return None;
        }
        let separators = [(4, b':'), (7, b':'), (10, b' '), (13, b':'), (16, b':')];
        if separators
            .iter()
            .any(|(at, separator)| bytes.get(*at) != Some(separator))
        {
            return None;
        }
        // A field of spaces only is an unknown part (`Some(None)`); a field
        // that is neither spaces nor two digits is refused (`None`).
        let field = |from: usize, to: usize| {
            let part = bytes.get(from..to)?;
            if part.iter().all(|&byte| byte == b' ') {
                Some(None)
            } else {
                two_digits(part).map(Some)
            }
        };
        let year = four_digits(bytes.get(..4)?)?;
        let month = field(5, 7)?;
        let day = field(8, 10)?;
        let clock = match (field(11, 13)?, field(14, 16)?, field(17, 19)?) {
            (None, None, None) => None,
            (Some(hour), Some(minute), second) => Some(Clock {
                hour,
                minute,
                second,
                fraction: None,
            }),
            _ => return None,
        };
        let fraction = subseconds
            .map(|text| text.trim_end_matches(' '))
            .filter(|text| !text.is_empty());
        let clock = match (clock, fraction) {
            (clock, None) => clock,
            (Some(clock), Some(fraction)) => Some(Clock {
                fraction: Some(fraction.to_owned()),
                ..clock
            }),
            (None, Some(_)) => return None,
        };
        let offset = match offset {
            Some(text) if !text.bytes().all(|byte| byte == b' ' || byte == b':') => {
                Some(offset_minutes(text.as_bytes(), true)?)
            }
            _ => None,
        };
        Self {
            year,
            month,
            day,
            clock,
            offset,
        }
        .checked()
    }

    /// The EXIF values of this moment: `DateTimeOriginal`,
    /// `OffsetTimeOriginal` where the offset is known, and
    /// `SubSecTimeOriginal` where the fraction is, each without its NUL.
    /// `None` for an invalid moment and for one without a time to the
    /// second: writing a blank or a zero for an unknown part would be read
    /// back as another moment.
    #[must_use]
    pub fn exif(&self) -> Option<(String, Option<String>, Option<String>)> {
        if !self.is_valid() {
            return None;
        }
        let (Some(month), Some(day), Some(clock)) = (self.month, self.day, &self.clock) else {
            return None;
        };
        let second = clock.second?;
        let date_time = format!(
            "{:04}:{month:02}:{day:02} {:02}:{:02}:{second:02}",
            self.year, clock.hour, clock.minute
        );
        let offset = self.offset.map(|offset| offset_text(offset, ":"));
        Some((date_time, offset, clock.fraction.clone()))
    }

    /// The moment of an XMP Date: `YYYY`, `YYYY-MM`, `YYYY-MM-DD`,
    /// `YYYY-MM-DDThh:mm`, `YYYY-MM-DDThh:mm:ss` or
    /// `YYYY-MM-DDThh:mm:ss.s` with 1 to 9 digits of fraction, a time
    /// followed by its zone designator `Z` or `+hh:mm`/`-hh:mm`, or by none
    /// for a local time of an unknown zone. `None` for any other text and
    /// for a date or time that does not exist.
    #[must_use]
    pub fn from_xmp(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let (date, time) = match bytes.split_at_checked(10) {
            Some((date, [b'T', time @ ..])) => (date, Some(time)),
            _ => (bytes, None),
        };
        if ![4, 7, 10].contains(&date.len())
            || date.get(4).is_some_and(|&byte| byte != b'-')
            || date.get(7).is_some_and(|&byte| byte != b'-')
        {
            return None;
        }
        let year = four_digits(date.get(..4)?)?;
        let month = match date.get(5..7) {
            None => None,
            Some(digits) => Some(two_digits(digits)?),
        };
        let day = match date.get(8..10) {
            None => None,
            Some(digits) => Some(two_digits(digits)?),
        };
        let (clock, offset) = match time {
            None => (None, None),
            Some(time) => {
                let (clock, offset) = xmp_clock(time)?;
                (Some(clock), offset)
            }
        };
        Self {
            year,
            month,
            day,
            clock,
            offset,
        }
        .checked()
    }

    /// The XMP Date of this moment, the shortest of its forms that holds
    /// every known part. The same as the moment's display.
    #[must_use]
    pub fn xmp(&self) -> String {
        self.to_string()
    }

    /// The moment of IPTC-IIM's date 2:55 (`CCYYMMDD`, `00` for an unknown
    /// month or day) and time 2:60 (`HHMMSS+HHMM`, or `HHMMSS` without the
    /// offset IIM asks for, read as a local time of an unknown zone).
    /// `None` for any other text and for a date or time that does not
    /// exist, or a time without its day.
    #[must_use]
    pub fn from_iim(date: &str, time: Option<&str>) -> Option<Self> {
        let date = date.as_bytes();
        if date.len() != 8 {
            return None;
        }
        let year = four_digits(date.get(..4)?)?;
        let month = known(two_digits(date.get(4..6)?)?);
        let day = known(two_digits(date.get(6..8)?)?);
        let (clock, offset) = match time.map(str::as_bytes) {
            None => (None, None),
            Some(time) => {
                let clock = Clock {
                    hour: two_digits(time.get(..2)?)?,
                    minute: two_digits(time.get(2..4)?)?,
                    second: Some(two_digits(time.get(4..6)?)?),
                    fraction: None,
                };
                let offset = match time.get(6..)? {
                    [] => None,
                    zone => Some(offset_minutes(zone, false)?),
                };
                (Some(clock), offset)
            }
        };
        Self {
            year,
            month,
            day,
            clock,
            offset,
        }
        .checked()
    }

    /// The IPTC-IIM date 2:55 of this moment, `00` for an unknown month or
    /// day, and its time 2:60 where IIM holds it: IIM asks for the offset
    /// and the second, so a time without either is left out and only the
    /// date is written. IIM holds no fraction of a second; it is dropped.
    /// `None` for an invalid moment.
    #[must_use]
    pub fn iim(&self) -> Option<(String, Option<String>)> {
        if !self.is_valid() {
            return None;
        }
        let date = format!(
            "{:04}{:02}{:02}",
            self.year,
            self.month.unwrap_or(0),
            self.day.unwrap_or(0)
        );
        let time = match (&self.clock, self.offset) {
            (
                Some(Clock {
                    hour,
                    minute,
                    second: Some(second),
                    ..
                }),
                Some(offset),
            ) => Some(format!(
                "{hour:02}{minute:02}{second:02}{}",
                offset_text(offset, "")
            )),
            _ => None,
        };
        Some((date, time))
    }

    /// Whether the moment holds only a valid combination of parts in their
    /// ranges (see [`Moment`]).
    fn is_valid(&self) -> bool {
        let date = match (self.month, self.day) {
            (None, None) => true,
            (Some(month), day) => is_date(self.year, month, day.unwrap_or(1)),
            (None, Some(_)) => false,
        };
        let clock = match &self.clock {
            None => self.offset.is_none(),
            Some(clock) => {
                self.day.is_some()
                    && clock.is_valid()
                    && self
                        .offset
                        .is_none_or(|offset| (-WIDEST_OFFSET..=WIDEST_OFFSET).contains(&offset))
            }
        };
        self.year <= LAST_YEAR && date && clock
    }

    /// The moment where it is valid.
    fn checked(self) -> Option<Self> {
        self.is_valid().then_some(self)
    }
}

impl fmt::Display for Moment {
    /// The XMP Date, the shortest form that holds every known part.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:04}", self.year)?;
        if let Some(month) = self.month {
            write!(formatter, "-{month:02}")?;
        }
        if let Some(day) = self.day {
            write!(formatter, "-{day:02}")?;
        }
        if let Some(clock) = &self.clock {
            write!(formatter, "T{:02}:{:02}", clock.hour, clock.minute)?;
            if let Some(second) = clock.second {
                write!(formatter, ":{second:02}")?;
                if let Some(fraction) = &clock.fraction {
                    write!(formatter, ".{fraction}")?;
                }
            }
        }
        match self.offset {
            None => Ok(()),
            Some(0) => formatter.write_str("Z"),
            Some(offset) => formatter.write_str(&offset_text(offset, ":")),
        }
    }
}

/// The clock and zone of an XMP Date's time, the text after its `T`.
fn xmp_clock(time: &[u8]) -> Option<(Clock, Option<i16>)> {
    let hour = two_digits(time.get(..2)?)?;
    if time.get(2) != Some(&b':') {
        return None;
    }
    let minute = two_digits(time.get(3..5)?)?;
    let mut rest = time.get(5..)?;
    let mut second = None;
    let mut fraction = None;
    if let [b':', after @ ..] = rest {
        second = Some(two_digits(after.get(..2)?)?);
        rest = after.get(2..)?;
        if let [b'.', after @ ..] = rest {
            let count = after
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            let (digits, after) = after.split_at_checked(count)?;
            fraction = Some(String::from_utf8(digits.to_vec()).ok()?);
            rest = after;
        }
    }
    let offset = match rest {
        [] => None,
        [b'Z'] => Some(0),
        zone => Some(offset_minutes(zone, true)?),
    };
    let clock = Clock {
        hour,
        minute,
        second,
        fraction,
    };
    Some((clock, offset))
}

/// The minutes east of UTC of an offset `+HH:MM` (with `colon`) or `+HHMM`
/// (without), `-` for west, to 23:59.
fn offset_minutes(text: &[u8], colon: bool) -> Option<i16> {
    let (&sign, rest) = text.split_first()?;
    let (hours, minutes) = match (colon, rest) {
        (true, &[first, second, b':', third, fourth])
        | (false, &[first, second, third, fourth]) => ([first, second], [third, fourth]),
        _ => return None,
    };
    let hours = two_digits(&hours)?;
    let minutes = two_digits(&minutes)?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    let magnitude = i16::from(hours) * 60 + i16::from(minutes);
    match sign {
        b'+' => Some(magnitude),
        b'-' => Some(-magnitude),
        _ => None,
    }
}

/// An offset of `minutes` east of UTC as `+HH:MM` (`separator` `:`) or
/// `+HHMM` (`separator` empty), `-` for west.
fn offset_text(minutes: i16, separator: &str) -> String {
    let sign = if minutes < 0 { '-' } else { '+' };
    let magnitude = minutes.unsigned_abs();
    format!(
        "{sign}{:02}{separator}{:02}",
        magnitude / 60,
        magnitude % 60
    )
}

/// A month or day of IIM, where `0` stands for unknown.
fn known(value: u8) -> Option<u8> {
    (value != 0).then_some(value)
}

/// The value of exactly two ASCII digits.
fn two_digits(bytes: &[u8]) -> Option<u8> {
    match *bytes {
        [tens, ones] if tens.is_ascii_digit() && ones.is_ascii_digit() => {
            Some((tens - b'0') * 10 + (ones - b'0'))
        }
        _ => None,
    }
}

/// The value of exactly four ASCII digits.
fn four_digits(bytes: &[u8]) -> Option<u16> {
    let (high, low) = bytes.split_at_checked(2)?;
    Some(u16::from(two_digits(high)?) * 100 + u16::from(two_digits(low)?))
}

/// Whether `day` of `month` in `year` is a day of the proleptic Gregorian
/// calendar, as atomos's one calendar holds it (decision 0107).
fn is_date(year: u16, month: u8, day: u8) -> bool {
    let (Ok(year), Ok(month), Ok(day)) =
        (i16::try_from(year), i8::try_from(month), i8::try_from(day))
    else {
        return false;
    };
    jiff::civil::Date::new(year, month, day).is_ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::strategy::Strategy;

    use super::{Clock, Moment};

    /// The moment of the standards' examples: 2026-12-24 18:30:05.25 at
    /// one hour east of UTC.
    fn christmas_eve() -> Moment {
        Moment {
            year: 2026,
            month: Some(12),
            day: Some(24),
            clock: Some(Clock {
                hour: 18,
                minute: 30,
                second: Some(5),
                fraction: Some("25".to_owned()),
            }),
            offset: Some(60),
        }
    }

    /// A moment of `year`, `month` and `day` with no time.
    fn date(year: u16, month: Option<u8>, day: Option<u8>) -> Moment {
        Moment {
            year,
            month,
            day,
            clock: None,
            offset: None,
        }
    }

    /// The moment 2026-12-24 at `hour`:`minute`, its second and offset.
    fn at(hour: u8, minute: u8, second: Option<u8>, offset: Option<i16>) -> Moment {
        Moment {
            clock: Some(Clock {
                hour,
                minute,
                second,
                fraction: None,
            }),
            offset,
            ..date(2026, Some(12), Some(24))
        }
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn the_three_forms_of_one_example_read_as_one_moment() {
        let exif = Moment::from_exif("2026:12:24 18:30:05", Some("+01:00"), Some("25"));
        assert_eq!(exif, Some(christmas_eve()));
        let xmp = Moment::from_xmp("2026-12-24T18:30:05.25+01:00");
        assert_eq!(xmp, Some(christmas_eve()));
        let without_fraction = Moment {
            clock: Some(Clock {
                fraction: None,
                ..christmas_eve().clock.expect("a clock")
            }),
            ..christmas_eve()
        };
        assert_eq!(
            Moment::from_iim("20261224", Some("183005+0100")),
            Some(without_fraction)
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn the_three_forms_of_one_example_are_written_back() {
        let moment = christmas_eve();
        let exif = (
            "2026:12:24 18:30:05".to_owned(),
            Some("+01:00".to_owned()),
            Some("25".to_owned()),
        );
        assert_eq!(moment.exif(), Some(exif));
        assert_eq!(moment.xmp(), "2026-12-24T18:30:05.25+01:00");
        assert_eq!(moment.to_string(), "2026-12-24T18:30:05.25+01:00");
        let iim = ("20261224".to_owned(), Some("183005+0100".to_owned()));
        assert_eq!(moment.iim(), Some(iim));
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn exif_blank_fields_are_unknown_parts() {
        assert_eq!(Moment::from_exif("    :  :     :  :  ", None, None), None);
        assert_eq!(Moment::from_exif(&" ".repeat(19), None, None), None);
        let date_only = Moment::from_exif("2026:12:24   :  :  ", None, None);
        assert_eq!(date_only, Some(date(2026, Some(12), Some(24))));
        let year_only = Moment::from_exif("2026:  :     :  :  ", None, None);
        assert_eq!(year_only, Some(date(2026, None, None)));
        let to_the_minute = Moment::from_exif("2026:12:24 18:30:  ", None, None);
        assert_eq!(to_the_minute, Some(at(18, 30, None, None)));
        for refused in [
            "    :12:24 18:30:05",
            "2026:  :24   :  :  ",
            "2026:12:24 18:  :05",
            "2026:12:24   :30:  ",
            "2026:12:  18:30:05",
            " 026:12:24 18:30:05",
            "2026:12:24 18:3 :05",
        ] {
            assert_eq!(Moment::from_exif(refused, None, None), None, "{refused}");
        }
    }

    /// Verifies: REQ-METADATA-15. Technique: syntax. Oracle: specification.
    #[test]
    fn exif_text_outside_its_grammar_is_refused() {
        for refused in [
            "",
            "2026:12:24 18:30:0",
            "2026:12:24 18:30:055",
            "2026-12-24 18:30:05",
            "2026:12:24T18:30:05",
            "2026:12:24 18.30:05",
            "2026:12:24 18:30.05",
            "2026/12:24 18:30:05",
            "2026:12/24 18:30:05",
            "2026:13:24 18:30:05",
            "2026:12:32 18:30:05",
            "2026:12:24 24:00:00",
            "2026:12:24 18:60:00",
            "2026:12:24 18:30:61",
            "2026:1a:24 18:30:05",
            "2026:12:24 18:30:05\u{e4}",
        ] {
            assert_eq!(Moment::from_exif(refused, None, None), None, "{refused}");
        }
        let leap_second = Moment::from_exif("2016:12:31 23:59:60", Some("+00:00"), None);
        let expected = Moment {
            clock: Some(Clock {
                hour: 23,
                minute: 59,
                second: Some(60),
                fraction: None,
            }),
            offset: Some(0),
            ..date(2016, Some(12), Some(31))
        };
        assert_eq!(leap_second, Some(expected));
    }

    /// Verifies: REQ-METADATA-15. Technique: boundary. Oracle: specification.
    #[test]
    fn exif_offsets_read_to_their_boundaries_and_blanks_are_none() {
        let read = |offset| Moment::from_exif("2026:12:24 18:30:05", Some(offset), None);
        assert_eq!(read("+14:00"), Some(at(18, 30, Some(5), Some(840))));
        assert_eq!(read("-12:00"), Some(at(18, 30, Some(5), Some(-720))));
        assert_eq!(read("+23:59"), Some(at(18, 30, Some(5), Some(1439))));
        assert_eq!(read("-23:59"), Some(at(18, 30, Some(5), Some(-1439))));
        assert_eq!(read("-00:00"), Some(at(18, 30, Some(5), Some(0))));
        for blank in ["", "      ", "   :  "] {
            assert_eq!(read(blank), Some(at(18, 30, Some(5), None)), "{blank:?}");
        }
        for refused in [
            "+24:00", "+01:60", "+0100", "01:00", "*01:00", "+01:00 ", "+1a:00",
        ] {
            assert_eq!(read(refused), None, "{refused}");
        }
        let without_time = Moment::from_exif("2026:12:24   :  :  ", Some("+01:00"), None);
        assert_eq!(without_time, None);
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn exif_subseconds_are_the_fraction_and_their_padding_is_dropped() {
        let read = |subseconds| Moment::from_exif("2026:12:24 18:30:05", None, Some(subseconds));
        let with = |fraction: &str| Moment {
            clock: Some(Clock {
                hour: 18,
                minute: 30,
                second: Some(5),
                fraction: Some(fraction.to_owned()),
            }),
            ..date(2026, Some(12), Some(24))
        };
        assert_eq!(read("25  "), Some(with("25")));
        assert_eq!(read("123456789"), Some(with("123456789")));
        assert_eq!(read("007"), Some(with("007")));
        assert_eq!(read("   "), Some(at(18, 30, Some(5), None)));
        assert_eq!(read(""), Some(at(18, 30, Some(5), None)));
        for refused in ["1234567890", "2a", " 25", "-1"] {
            assert_eq!(read(refused), None, "{refused}");
        }
        assert_eq!(
            Moment::from_exif("2026:12:24 18:30:  ", None, Some("5")),
            None
        );
        assert_eq!(
            Moment::from_exif("2026:12:24   :  :  ", None, Some("5")),
            None
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn exif_is_written_only_for_a_time_to_the_second() {
        let plain = at(7, 5, Some(9), None);
        let written = ("2026:12:24 07:05:09".to_owned(), None, None);
        assert_eq!(plain.exif(), Some(written));
        let west = at(7, 5, Some(9), Some(-330));
        assert_eq!(
            west.exif().and_then(|(_, offset, _)| offset),
            Some("-05:30".to_owned())
        );
        assert_eq!(at(7, 5, None, None).exif(), None);
        assert_eq!(date(2026, Some(12), Some(24)).exif(), None);
        assert_eq!(date(2026, Some(12), None).exif(), None);
        let invalid = Moment {
            month: Some(13),
            ..at(7, 5, Some(9), None)
        };
        assert_eq!(invalid.exif(), None);
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn every_xmp_date_form_reads_as_its_parts() {
        assert_eq!(Moment::from_xmp("2026"), Some(date(2026, None, None)));
        assert_eq!(
            Moment::from_xmp("2026-12"),
            Some(date(2026, Some(12), None))
        );
        assert_eq!(
            Moment::from_xmp("2026-12-24"),
            Some(date(2026, Some(12), Some(24)))
        );
        assert_eq!(
            Moment::from_xmp("2026-12-24T18:30"),
            Some(at(18, 30, None, None))
        );
        assert_eq!(
            Moment::from_xmp("2026-12-24T18:30Z"),
            Some(at(18, 30, None, Some(0)))
        );
        let seconds = Moment::from_xmp("2026-12-24T18:30:05-05:30");
        assert_eq!(seconds, Some(at(18, 30, Some(5), Some(-330))));
        let nanoseconds = Moment::from_xmp("2026-12-24T18:30:05.123456789Z");
        let expected = Moment {
            clock: Some(Clock {
                hour: 18,
                minute: 30,
                second: Some(5),
                fraction: Some("123456789".to_owned()),
            }),
            offset: Some(0),
            ..date(2026, Some(12), Some(24))
        };
        assert_eq!(nanoseconds, Some(expected));
        assert_eq!(
            Moment::from_xmp("0000-01-01"),
            Some(date(0, Some(1), Some(1)))
        );
        assert_eq!(
            Moment::from_xmp("9999-12-31"),
            Some(date(9999, Some(12), Some(31)))
        );
    }

    /// Verifies: REQ-METADATA-15. Technique: syntax. Oracle: specification.
    #[test]
    fn xmp_text_outside_the_date_grammar_is_refused() {
        for refused in [
            "",
            "26",
            "20261",
            "2026-1",
            "2026-12-2",
            "2026/12",
            "2026-12/24",
            "+2026",
            "2026-12-24T",
            "2026-12-24T18",
            "2026-12-24T18.30",
            "2026-12-24T18:3",
            "2026-12-24 18:30",
            "2026-12-24T18:30:5",
            "2026-12-24T18:30:05.",
            "2026-12-24T18:30:05.1234567890",
            "2026-12-24T18:30.5",
            "2026-12-24T18:30+0100",
            "2026-12-24T18:30:05Zjunk",
            "2026-12-24T18:30:05z",
            "2026-12-24T24:00",
            "2026-12-24T18:60",
            "2026-12-24T18:30:61",
            "2026-12-24T18:30:05+24:00",
            "2026-00",
            "2026-13",
            "2026-12-00",
            "2026-04-31",
            "2026-12-24T18:30:05.25\u{e4}",
        ] {
            assert_eq!(Moment::from_xmp(refused), None, "{refused}");
        }
        assert_eq!(
            Moment::from_xmp("2026-04-30"),
            Some(date(2026, Some(4), Some(30)))
        );
        let leap_second = Moment::from_xmp("2016-12-31T23:59:60Z").and_then(|moment| moment.clock);
        assert_eq!(leap_second.and_then(|clock| clock.second), Some(60));
    }

    /// Verifies: REQ-METADATA-15. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_day_of_every_month_exists_by_the_gregorian_calendar() {
        // The Gregorian rule: a leap year is divisible by 4, except a
        // century not divisible by 400.
        for (year, leap) in [
            (2024, true),
            (2025, false),
            (2000, true),
            (1900, false),
            (0, true),
        ] {
            let lengths = [
                31,
                if leap { 29 } else { 28 },
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ];
            for (month, length) in (1..=12).zip(lengths) {
                for day in 1..=31 {
                    let text = format!("{year:04}-{month:02}-{day:02}");
                    let expected = (day <= length).then(|| date(year, Some(month), Some(day)));
                    assert_eq!(Moment::from_xmp(&text), expected, "{text}");
                }
            }
        }
        assert_eq!(
            Moment::from_xmp("2024-02-29"),
            Some(date(2024, Some(2), Some(29)))
        );
        assert_eq!(Moment::from_xmp("2025-02-29"), None);
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn xmp_is_written_in_the_shortest_form_that_holds_every_part() {
        assert_eq!(date(2026, None, None).xmp(), "2026");
        assert_eq!(date(7, Some(3), None).xmp(), "0007-03");
        assert_eq!(date(2026, Some(12), Some(24)).xmp(), "2026-12-24");
        assert_eq!(at(18, 30, None, None).xmp(), "2026-12-24T18:30");
        assert_eq!(at(18, 30, None, Some(0)).xmp(), "2026-12-24T18:30Z");
        assert_eq!(
            at(18, 30, Some(5), Some(840)).xmp(),
            "2026-12-24T18:30:05+14:00"
        );
        assert_eq!(
            at(18, 30, Some(5), Some(-720)).xmp(),
            "2026-12-24T18:30:05-12:00"
        );
        assert_eq!(
            at(0, 0, Some(0), Some(-1)).to_string(),
            "2026-12-24T00:00:00-00:01"
        );
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn iim_dates_and_times_read_with_zeros_as_unknown() {
        assert_eq!(
            Moment::from_iim("20260000", None),
            Some(date(2026, None, None))
        );
        assert_eq!(
            Moment::from_iim("20261200", None),
            Some(date(2026, Some(12), None))
        );
        assert_eq!(
            Moment::from_iim("20261224", None),
            Some(date(2026, Some(12), Some(24)))
        );
        let local = Moment::from_iim("20261224", Some("183005"));
        assert_eq!(local, Some(at(18, 30, Some(5), None)));
        let west = Moment::from_iim("20261224", Some("183005-0530"));
        assert_eq!(west, Some(at(18, 30, Some(5), Some(-330))));
        let east = Moment::from_iim("20261224", Some("000000+1400"));
        assert_eq!(east, Some(at(0, 0, Some(0), Some(840))));
        for (refused_date, refused_time) in [
            ("20260024", None),
            ("2026122", None),
            ("202612245", None),
            ("2026122a", None),
            ("20261324", None),
            ("20260230", None),
            ("20261200", Some("183005+0100")),
            ("20261224", Some("1830")),
            ("20261224", Some("18300")),
            ("20261224", Some("183005+01:00")),
            ("20261224", Some("183005*0100")),
            ("20261224", Some("183005+010")),
            ("20261224", Some("243005+0100")),
            ("20261224", Some("")),
        ] {
            let read = Moment::from_iim(refused_date, refused_time);
            assert_eq!(read, None, "{refused_date} {refused_time:?}");
        }
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn iim_is_written_with_zeros_for_unknown_parts_and_a_time_only_with_its_offset() {
        let written = |day_text: &str, time_text: Option<&str>| {
            Some((day_text.to_owned(), time_text.map(str::to_owned)))
        };
        assert_eq!(date(2026, None, None).iim(), written("20260000", None));
        assert_eq!(date(2026, Some(12), None).iim(), written("20261200", None));
        assert_eq!(at(18, 30, Some(5), None).iim(), written("20261224", None));
        assert_eq!(at(18, 30, None, Some(60)).iim(), written("20261224", None));
        let west = at(18, 30, Some(5), Some(-330)).iim();
        assert_eq!(west, written("20261224", Some("183005-0530")));
        let invalid = Moment {
            offset: Some(60),
            ..date(2026, Some(12), Some(24))
        };
        assert_eq!(invalid.iim(), None);
    }

    /// Verifies: REQ-METADATA-15. Technique: decision-table. Oracle: specification.
    #[test]
    fn only_the_valid_combinations_of_parts_are_moments() {
        let clock = |second, fraction: Option<&str>| Clock {
            hour: 1,
            minute: 2,
            second,
            fraction: fraction.map(str::to_owned),
        };
        assert!(clock(Some(3), Some("5")).is_valid());
        assert!(clock(None, None).is_valid());
        assert!(!clock(None, Some("5")).is_valid());
        assert!(!clock(Some(3), Some("")).is_valid());
        assert!(!clock(Some(61), None).is_valid());
        assert!(!date(10_000, None, None).is_valid());
        // A year past what the one calendar holds is no day of it, as a
        // month past its type's range is not.
        assert!(!date(u16::MAX, Some(1), Some(1)).is_valid());
        assert!(!date(2026, Some(200), Some(1)).is_valid());
        assert!(!date(2026, None, Some(1)).is_valid());
        let clock_without_day = Moment {
            clock: Some(clock(None, None)),
            ..date(2026, Some(12), None)
        };
        assert!(!clock_without_day.is_valid());
        assert!(!at(1, 2, None, Some(1440)).is_valid());
        assert!(at(1, 2, None, Some(-1439)).is_valid());
    }

    /// The last day of `month` in `year`, by atomos's one calendar.
    fn last_day(year: u16, month: u8) -> u8 {
        let year = i16::try_from(year).expect("a year of four digits");
        let month = i8::try_from(month).expect("a month");
        let days = jiff::civil::Date::new(year, month, 1)
            .expect("a date")
            .days_in_month();
        u8::try_from(days).expect("a day")
    }

    /// Moments valid by every rule, each part known or not.
    fn moments() -> impl Strategy<Value = Moment> {
        let fraction = proptest::collection::vec(0..=9_u8, 1..=9).prop_map(|digits| {
            digits
                .into_iter()
                .map(|digit| char::from(b'0' + digit))
                .collect()
        });
        (
            (0..=9999_u16, 1..=12_u8, 1..=31_u8, 0..=3_u8),
            (0..=23_u8, 0..=59_u8, proptest::option::of(0..=60_u8)),
            proptest::option::of(fraction),
            proptest::option::of(-1439..=1439_i16),
        )
            .prop_map(
                |((year, month, day, known), (hour, minute, second), fraction, offset)| {
                    let clock = Clock {
                        hour,
                        minute,
                        second,
                        fraction: second.and(fraction),
                    };
                    Moment {
                        year,
                        month: (known >= 1).then_some(month),
                        day: (known >= 2).then_some(day.min(last_day(year, month))),
                        clock: (known >= 3).then_some(clock),
                        offset: offset.filter(|_| known >= 3),
                    }
                },
            )
    }

    /// Any text, and text of the characters the forms are made of.
    fn texts() -> impl Strategy<Value = String> {
        let characters = proptest::sample::select("0123456789:+- TZ.".chars().collect::<Vec<_>>());
        prop_oneof![
            any::<String>(),
            proptest::collection::vec(characters, 0..32).prop_map(String::from_iter),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-METADATA-16. Technique: property. Oracle: relation.
        #[test]
        fn every_moment_written_as_xmp_reads_back_as_itself(moment in moments()) {
            prop_assert!(moment.is_valid());
            prop_assert_eq!(Moment::from_xmp(&moment.xmp()), Some(moment));
        }

        /// Verifies: REQ-METADATA-16. Technique: property. Oracle: relation.
        #[test]
        fn every_moment_written_as_exif_reads_back_as_itself(moment in moments()) {
            match moment.exif() {
                Some((date_time, offset, subseconds)) => {
                    let read = Moment::from_exif(&date_time, offset.as_deref(), subseconds.as_deref());
                    prop_assert_eq!(read, Some(moment));
                }
                None => {
                    prop_assert_eq!(moment.clock.and_then(|clock| clock.second), None);
                }
            }
        }

        /// Verifies: REQ-METADATA-16. Technique: property. Oracle: relation.
        #[test]
        fn every_moment_written_as_iim_reads_back_as_what_iim_holds(moment in moments()) {
            let (day_text, time_text) = moment.iim().expect("a valid moment");
            let clock = match (moment.clock.clone(), moment.offset) {
                (Some(clock), Some(_)) if clock.second.is_some() => Some(Clock { fraction: None, ..clock }),
                _ => None,
            };
            let offset = clock.as_ref().and(moment.offset);
            let expected = Moment { clock, offset, ..moment };
            prop_assert_eq!(Moment::from_iim(&day_text, time_text.as_deref()), Some(expected));
        }

        /// Verifies: REQ-METADATA-20. Technique: property. Oracle: invariant.
        #[test]
        fn any_text_reads_to_a_valid_moment_or_a_refusal(
            text in texts(),
            offset in proptest::option::of(texts()),
            subseconds in proptest::option::of(texts()),
        ) {
            let reads = [
                Moment::from_xmp(&text),
                Moment::from_exif(&text, offset.as_deref(), subseconds.as_deref()),
                Moment::from_iim(&text, offset.as_deref()),
            ];
            for moment in reads.into_iter().flatten() {
                prop_assert!(moment.is_valid());
                prop_assert_eq!(Moment::from_xmp(&moment.xmp()), Some(moment));
            }
        }
    }
}
