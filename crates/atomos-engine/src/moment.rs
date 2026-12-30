// SPDX-License-Identifier: Apache-2.0

//! A moment, written down for a person or for a record.
//!
//! In UTC, always: a build machine's time zone is a property of the machine,
//! and a manifest that said "14:00" without saying where would be a record
//! nobody can compare with another one.
//!
//! Every reader holds a text to one rule: each field written in ASCII digits
//! alone, the year 1970 to 9999, the month and the day a date of the
//! proleptic Gregorian calendar, the hour 00 to 23, the minute and the
//! second 00 to 59. A second 60, which RFC 3339 and RFC 5322 allow for a
//! leap second, is refused: every text these readers read is written from
//! POSIX time, whose day has 86,400 seconds and no leap second, so no writer
//! writes one, and a reader that took it would read two texts as one moment.
//! Anything else is no moment, never a panic: the texts are typed by a
//! person (`atomos restore --at`, a version asked of `atomos build`) or
//! fetched.
//!
//! A snapshot's stamp, `YYYYMMDDTHHMMSSZ`, has one reader of its spelling,
//! [`atomos_backup_moment::Moment`], which decides whether a text is one
//! and which second it names; [`of_stamp`] takes that second, and no second
//! reader of the spelling is written.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::civil::DateTime;

use year::Year;

mod year {
    //! The years a moment of this project can fall in, as a type: the one
    //! way to name a year to the calendar.

    /// A year a moment of this project can fall in: from 1970, the first of
    /// POSIX time, which nothing this project records happened before, to
    /// 9999, the last that four digits write. Made by [`Year::of`] alone,
    /// its number private to this module, so that no text is read as a
    /// moment of another year.
    pub(super) struct Year(i16);

    impl Year {
        /// The year `number` names, where it is one of the years a moment
        /// can fall in.
        pub(super) fn of(number: u64) -> Option<Self> {
            i16::try_from(number)
                .ok()
                .filter(|number| (1970..=9999).contains(number))
                .map(Self)
        }

        /// Its number, 1970 to 9999.
        pub(super) fn number(&self) -> i16 {
            self.0
        }
    }
}

/// The last second of the year 9999, `9999-12-31T23:59:59Z`: the last year
/// four digits write, and the last of jiff's civil calendar.
const LAST: u64 = 253_402_300_799;

/// The first moment of POSIX time on the civil calendar, 1970-01-01
/// 00:00:00 in UTC. The calendar's arithmetic is civil, jiff's
/// `civil::DateTime`, never its `Timestamp`, whose range ends a day short
/// of 9999's last second so that every offset's time of it is a date.
const EPOCH: DateTime = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);

/// The seconds of 400 years of the Gregorian calendar, 146,097 days: its
/// period, after which every date falls on the same day of the week and
/// every leap day recurs.
const PERIOD: u64 = 146_097 * 86_400;

/// The number `field` writes in ASCII digits alone, `widths` of them; none
/// for a sign, which `u64`'s own parser takes, or any other character than
/// a digit.
fn digits(field: &str, widths: std::ops::RangeInclusive<usize>) -> Option<u64> {
    (widths.contains(&field.len()) && field.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| field.parse().ok())
        .flatten()
}

/// The moment a date and a time of day in UTC name, by jiff's calendar
/// (decision 0107): none for a month, a day, an hour, a minute or a second
/// the calendar does not have -- the thirtieth of February, the second 60.
fn at(
    year: &Year,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
) -> Option<SystemTime> {
    let field = |number: u64| i8::try_from(number).ok();
    let civil = DateTime::new(
        year.number(),
        field(month)?,
        field(day)?,
        field(hour)?,
        field(minute)?,
        field(second)?,
        0,
    )
    .ok()?;
    // A Year is 1970 or later: never before the epoch.
    Some(UNIX_EPOCH + civil.duration_since(EPOCH).unsigned_abs())
}

/// As a person reads it in a warning: `2024-02-29 12:00 UTC`.
pub(crate) fn readable(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, _) = parts(moment);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// As a record keeps it: RFC 3339, `2024-02-29T12:00:00Z` -- the build's
/// record, and what `atomos scan` says it fetched a feed at.
#[must_use]
pub fn recorded(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = parts(moment);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The month of a moment and the month before it, as a publisher that posts
/// a file each month names it: `2026-12` and `2026-11`, and `2027-01` and
/// `2026-12` across a year.
pub(crate) fn months(moment: SystemTime) -> [String; 2] {
    let (year, month, ..) = parts(moment);
    let (earlier_year, earlier_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    [
        format!("{year:04}-{month:02}"),
        format!("{earlier_year:04}-{earlier_month:02}"),
    ]
}

/// As a DNSSEC signature's validity is written in a zone file (RFC 4034,
/// 3.2): `20240229120000`.
#[must_use]
pub fn compact(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = parts(moment);
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}")
}

/// The months as RFC 5322 names them, January first.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A moment as Debian's release files write one: RFC 5322's date-time (3.3),
/// `Wed, 07 Oct 2026 08:02:33 UTC`, in UTC by `+0000`, the obsolete `GMT`
/// (4.3) or Debian's `UTC`, which RFC 5322 does not name. None for anything
/// else -- another zone, `UT`, `-0000`, a day the month does not have --
/// because a date read wrong is a signature read as current that is not.
#[must_use]
pub fn of_release(text: &str) -> Option<SystemTime> {
    let text = text.trim();
    let text = text.split_once(", ").map_or(text, |(_, date)| date);
    let fields: Vec<&str> = text.split_whitespace().collect();
    let [day, month, year, time, zone] = fields.as_slice() else {
        return None;
    };
    if !matches!(*zone, "UTC" | "GMT" | "+0000") {
        return None;
    }
    let month = MONTHS.iter().position(|name| name == month)? as u64 + 1;
    let year = Year::of(digits(year, 4..=4)?)?;
    let day = digits(day, 1..=2)?;
    let clock: Vec<u64> = time
        .split(':')
        .map(|field| digits(field, 2..=2))
        .collect::<Option<_>>()?;
    let [hour, minute, second] = clock.as_slice() else {
        return None;
    };
    at(&year, month, day, *hour, *minute, *second)
}

/// As a version is written in the name of its UKI (Q-325): the moment to
/// the minute, `20261209t0130z` -- ISO 8601's basic form, its designators in
/// small letters as RFC 3339 (5.6) allows them in its profile of it, which
/// sorts as it is written and is a version `atomos-update` and systemd-boot
/// compare as one. Small letters because systemd-boot 257 matches what it is
/// told to start -- `LoaderEntryOneShot`, `LoaderEntryDefault`,
/// `loader.conf`'s `default` -- folded to small letters against an entry's
/// name in the case of its file where the file counts its tries
/// (`boot_entry_parse_tries`): a version on trial with capitals could never
/// be named to it ([`atomos_init::esp::is_version`], the one reader of the
/// spelling).
#[must_use]
pub fn versioned(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, _) = parts(moment);
    format!("{year:04}{month:02}{day:02}t{hour:02}{minute:02}z")
}

/// A version as [`versioned`] writes one, `20261209t0130z`: the moment it
/// names, to the minute. None for anything else -- another spelling
/// ([`atomos_init::esp::is_version`]), or a minute the hour does not have.
#[must_use]
pub fn of_version(text: &str) -> Option<SystemTime> {
    if !atomos_init::esp::is_version(text) {
        return None;
    }
    of_stamp(&format!("{}T{}00Z", text.get(..8)?, text.get(9..13)?))
}

/// As snapshot.debian.org names an import of an archive, and the backup a
/// snapshot (Q-454): `20261121T093758Z`, the spelling
/// [`atomos_backup_moment::Moment`] reads.
#[must_use]
pub fn stamped(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = parts(moment);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// The moment snapshot.debian.org's name of an import names, as
/// [`stamped`] writes one: what the one reader of the spelling,
/// [`atomos_backup_moment::Moment`], takes -- its shape, a second of the
/// calendar, from 1970 -- at the second of the Unix clock it counts. None
/// for anything else.
#[must_use]
pub fn of_stamp(text: &str) -> Option<SystemTime> {
    let moment = text.parse::<atomos_backup_moment::Moment>().ok()?;
    Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(moment.seconds()).ok()?))
}

/// A moment as [`recorded`] writes one, `2024-02-29T12:00:00Z`: when
/// `atomos scan` says it fetched a feed, read back to tell how old the feed
/// is. None for anything else.
#[must_use]
pub fn of_recorded(text: &str) -> Option<SystemTime> {
    let separated = |at: usize, separator: u8| text.as_bytes().get(at) == Some(&separator);
    if text.len() != 20
        || !text.is_ascii()
        || ![
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ]
        .into_iter()
        .all(|(at, separator)| separated(at, separator))
    {
        return None;
    }
    let digits: String = text
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    if digits.len() != 14 {
        return None;
    }
    of_stamp(&format!("{}T{}Z", &digits[..8], &digits[8..]))
}

/// A day as a manifest writes one, `2026-10-15`: its first moment, in UTC.
/// None for anything else. Asked by the tests of the record alone.
#[cfg(test)]
pub(crate) fn of_day(text: &str) -> Option<SystemTime> {
    let fields: Vec<&str> = text.split('-').collect();
    let [year, month, day] = fields.as_slice() else {
        return None;
    };
    at(
        &Year::of(digits(year, 4..=4)?)?,
        digits(month, 2..=2)?,
        digits(day, 2..=2)?,
        0,
        0,
        0,
    )
}

/// The calendar parts of a moment in UTC, by jiff's calendar (decision
/// 0107). Before 1970 is 1970: nothing this project records happened then.
///
/// Why a year past 9999 is written with five digits: every writer here
/// takes a `SystemTime`, the standard library's, which holds moments far
/// past the last year of jiff's calendar, 9999, and its callers hand in
/// what a clock, a file's time or a sum said. Clamped to 9999's last
/// second, such a moment would be written as another, earlier one -- a
/// signature's end, a version or a snapshot's name read back as a time it
/// is not; refused, every writer would answer an error no caller can do
/// anything with. So a moment past 9999 is read whole [`PERIOD`]s earlier
/// and its year that many periods later -- the calendar repeats itself so
/// -- and written with a fifth digit of its year: the true moment, in a
/// text each reader of this module refuses ([`Year`] has four digits)
/// rather than misreads.
fn parts(moment: SystemTime) -> (u64, u64, u64, u64, u64, u64) {
    let seconds = moment
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let periods = seconds.saturating_sub(LAST).div_ceil(PERIOD);
    // At most LAST, which the civil calendar has: nothing saturates.
    let civil = EPOCH.saturating_add(Duration::from_secs(seconds - periods * PERIOD));
    let field = |number: i8| u64::from(number.unsigned_abs());
    (
        u64::from(civil.year().unsigned_abs()) + periods * 400,
        field(civil.month()),
        field(civil.day()),
        field(civil.hour()),
        field(civil.minute()),
        field(civil.second()),
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        MONTHS, UNIX_EPOCH, compact, months, of_day, of_recorded, of_release, of_stamp, of_version,
        readable, recorded, stamped, versioned,
    };

    #[test]
    fn a_version_is_read_back_as_the_minute_it_names_and_no_other_text_is() {
        let moment = of_version("20261214t0517z").expect("a moment");
        assert_eq!(versioned(moment), "20261214t0517z");
        assert_eq!(recorded(moment), "2026-12-14T05:17:00Z");
        for wrong in [
            "20261214t0517",
            "20261214t051700z",
            "20261214t2417z",
            "20261214t0560z",
            "2026121xt0517z",
            "20261214t0517zZ",
            "",
        ] {
            assert_eq!(of_version(wrong), None, "{wrong}");
        }
    }

    /// Verifies: RFC 4034, 3.2. Technique: known answer. Oracle:
    /// specification (the RFC's own example of a signature's expiration).
    /// A DNSSEC signature's validity is written as its fourteen digits.
    #[test]
    fn a_signature_s_validity_is_written_as_a_zone_file_writes_it() {
        // RFC 4034, 3.3: `20030322173103`.
        let moment = of_stamp("20030322T173103Z").expect("a moment");
        assert_eq!(compact(moment), "20030322173103");
        assert_eq!(compact(UNIX_EPOCH), "19700101000000");
    }

    #[test]
    fn an_import_of_snapshot_debian_org_is_named_by_its_moment_and_read_back() {
        let moment = of_stamp("20261121T093758Z").expect("a moment");
        assert_eq!(recorded(moment), "2026-11-21T09:37:58Z");
        assert_eq!(stamped(moment), "20261121T093758Z");
        for wrong in [
            "20261121T093758",
            "20261121 093758Z",
            "2026112lT093758Z",
            "20261121T243758Z",
            "20261121T096058Z",
            "20261121T093760Z",
            "20261131T093758Z",
            "19691231T235959Z",
            "20261121T093758ZZ",
            "",
        ] {
            assert_eq!(of_stamp(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_recorded_moment_reads_back_as_itself_and_no_other_text_does() {
        let moment = of_recorded("2026-12-13T21:04:05Z").expect("a moment");
        assert_eq!(recorded(moment), "2026-12-13T21:04:05Z");
        for wrong in [
            "2026-12-13 21:04:05Z",
            "2026-12-13T21:04:05",
            "2026-12-13T21:04:05+0",
            "2026-13-13T21:04:05Z",
            "2026-12-13T25:04:05Z",
            "2026-12-1xT21:04:05Z",
            "2026-12-13T21:04:\u{e9}Z",
        ] {
            assert_eq!(of_recorded(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_release_file_date_reads_as_the_moment_it_names() {
        let read = |text: &str| of_release(text).map(recorded);
        assert_eq!(
            read("Wed, 07 Oct 2026 08:02:33 UTC").as_deref(),
            Some("2026-10-07T08:02:33Z")
        );
        assert_eq!(
            read("29 Feb 2024 12:00:00 +0000").as_deref(),
            Some("2024-02-29T12:00:00Z")
        );
        assert_eq!(
            of_release("Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(UNIX_EPOCH)
        );
        for wrong in [
            "Wed, 07 Oct 2026 08:02:33 CEST",
            "Wed, 07 Oct 2026 08:02:33 +0200",
            "Wed, 07 Oct 2026 08:02:33 UT",
            "Wed, 07 Oct 2026 08:02:33 -0000",
            "29 Feb 2025 12:00:00 UTC",
            "31 Apr 2026 12:00:00 UTC",
            "07 Okt 2026 08:02:33 UTC",
            "07 Oct 2026 24:00:00 UTC",
            "07 Oct 2026 08:02 UTC",
            "07 Oct 2026 08:02:33",
            "07 Oct 1969 08:02:33 UTC",
            "",
        ] {
            assert_eq!(of_release(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_manifest_s_day_reads_as_its_first_moment_and_no_other_text_does() {
        assert_eq!(
            of_day("2026-10-15").map(recorded).as_deref(),
            Some("2026-10-15T00:00:00Z")
        );
        for wrong in [
            "2026-13-01",
            "2026-00-10",
            "2026-10-00",
            "2026-10-32",
            "2026-02-30",
            "26-10-15",
            "2026-10",
            "2026-1o-15",
        ] {
            assert_eq!(of_day(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_month_and_the_one_before_are_written_as_a_publisher_names_them() {
        let day = |text: &str| of_day(text).expect("a day");
        assert_eq!(months(day("2026-12-15")), ["2026-12", "2026-11"]);
        assert_eq!(months(day("2027-01-01")), ["2027-01", "2026-12"]);
        assert_eq!(months(day("2026-10-31")), ["2026-10", "2026-09"]);
    }

    /// The last second four digits of a year write, 9999-12-31T23:59:59Z.
    const LAST: u64 = 253_402_300_799;

    /// Verifies: REQ-ENGINE-1, REQ-ENGINE-3. Technique: boundary. Oracle:
    /// specification (the proleptic Gregorian calendar; none below the first year a
    /// moment can fall in, 1970, and above the last four digits write).
    #[test]
    fn the_first_years_of_the_calendar_are_no_moment_and_1970_to_9999_are() {
        for year in ["0000", "0001", "1969"] {
            for (month, name) in [("01", "Jan"), ("02", "Feb"), ("03", "Mar")] {
                let stamp = format!("{year}{month}01T000000Z");
                assert_eq!(of_stamp(&stamp), None, "{stamp}");
                let version = format!("{year}{month}01t0000z");
                assert_eq!(of_version(&version), None, "{version}");
                let record = format!("{year}-{month}-01T00:00:00Z");
                assert_eq!(of_recorded(&record), None, "{record}");
                let release = format!("01 {name} {year} 00:00:00 UTC");
                assert_eq!(of_release(&release), None, "{release}");
                assert_eq!(
                    of_day(&format!("{year}-{month}-01")),
                    None,
                    "{year}-{month}"
                );
            }
        }
        assert_eq!(of_stamp("19691231T235959Z"), None);
        assert_eq!(of_stamp("19700101T000000Z"), Some(UNIX_EPOCH));
        assert_eq!(
            of_release("Thu, 01 Jan 1970 00:00:00 UTC"),
            Some(UNIX_EPOCH)
        );
        let last = UNIX_EPOCH + Duration::from_secs(LAST);
        assert_eq!(of_stamp("99991231T235959Z"), Some(last));
        assert_eq!(of_release("Fri, 31 Dec 9999 23:59:59 UTC"), Some(last));
        assert_eq!(of_recorded("9999-12-31T23:59:59Z"), Some(last));
        // A second later is a year of five digits, written as no stamp is.
        let after = stamped(UNIX_EPOCH + Duration::from_secs(LAST + 1));
        assert_eq!(after, "100000101T000000Z");
        assert_eq!(of_stamp(&after), None);
    }

    /// Verifies: REQ-ENGINE-3. Technique: partition. Oracle: specification
    /// (the module's one rule: ASCII digits alone, a second 00 to 59).
    #[test]
    fn every_reader_holds_a_field_to_digits_and_a_second_to_59() {
        assert_eq!(of_stamp("20161231T235960Z"), None);
        assert_eq!(of_recorded("2016-12-31T23:59:60Z"), None);
        assert_eq!(of_release("31 Dec 2016 23:59:60 UTC"), None);
        assert!(of_release("31 Dec 2016 23:59:59 UTC").is_some());
        for signed in [
            "+7 Oct 2026 08:02:33 UTC",
            "07 Oct +2026 08:02:33 UTC",
            "07 Oct 2026 +8:02:33 UTC",
            "07 Oct 2026 8:02:33 UTC",
            "007 Oct 2026 08:02:33 UTC",
            "07 Oct 02026 08:02:33 UTC",
        ] {
            assert_eq!(of_release(signed), None, "{signed}");
        }
        assert!(of_release("7 Oct 2026 08:02:33 UTC").is_some());
        assert_eq!(of_stamp("+0261121T093758Z"), None);
    }

    /// One field of a moment's text, `width` digits: one of `boundaries`,
    /// the edges of the calendar, three times in four, and any digits
    /// otherwise.
    fn field(width: usize, boundaries: &'static [&'static str]) -> BoxedStrategy<String> {
        let digits = proptest::string::string_regex(&format!("[0-9]{{{width}}}"));
        prop_oneof![
            3 => proptest::sample::select(boundaries).prop_map(str::to_owned),
            1 => digits.expect("a pattern"),
        ]
        .boxed()
    }

    /// The fields of a moment as [`stamped`] writes one, each drawn by
    /// [`field`]: the year, the month, the day, the hour, the minute and the
    /// second.
    fn stamp_fields() -> impl Strategy<Value = [String; 6]> {
        (
            field(4, &["0000", "0001", "1969", "1970", "9999"]),
            field(2, &["00", "01", "02", "12", "13"]),
            field(2, &["00", "01", "29", "31", "32"]),
            field(2, &["00", "23"]),
            field(2, &["00", "59"]),
            field(2, &["00", "59"]),
        )
            .prop_map(|(year, month, day, hour, minute, second)| {
                [year, month, day, hour, minute, second]
            })
    }

    /// Any text of sixteen ASCII characters: a stamp of [`stamp_fields`],
    /// as often as not with some of its characters -- up to every one --
    /// replaced by any ASCII character.
    fn sixteen_ascii_characters() -> impl Strategy<Value = String> {
        let replaced = proptest::collection::vec((0..16_usize, 0..=0x7f_u8), 1..=16);
        (stamp_fields(), prop_oneof![Just(Vec::new()), replaced]).prop_map(
            |([year, month, day, hour, minute, second], replaced)| {
                let mut text = format!("{year}{month}{day}T{hour}{minute}{second}Z").into_bytes();
                for (at, character) in replaced {
                    text[at] = character;
                }
                String::from_utf8(text).expect("ASCII")
            },
        )
    }

    proptest! {
        // A text at the calendar's edges is where six fields meet, about one
        // draw in a hundred: 4,096 draws reach each edge, and the same for
        // the round trip's ends; each property takes milliseconds.
        #![proptest_config(atomos_testkit::properties::with_cases(4096))]

        /// Verifies: REQ-ENGINE-1, REQ-ENGINE-3. Technique: property, boundary. Oracle:
        /// invariant (no panic; a moment read is written back as the very
        /// text).
        #[test]
        fn every_text_of_sixteen_ascii_characters_is_a_moment_or_none(
            text in sixteen_ascii_characters(),
        ) {
            prop_assert_eq!(text.len(), 16);
            if let Some(moment) = of_stamp(&text) {
                prop_assert_eq!(stamped(moment), text);
            }
        }

        /// Verifies: REQ-ENGINE-3. Technique: property, metamorphic. Oracle:
        /// invariant (one rule: the same fields name the same moment, or
        /// none, in every reader's form).
        #[test]
        fn every_reader_reads_the_same_fields_as_the_same_moment_or_none(
            fields in stamp_fields(),
        ) {
            let [year, month, day, hour, minute, second] = &fields;
            let stamp = of_stamp(&format!("{year}{month}{day}T{hour}{minute}{second}Z"));
            let record = of_recorded(&format!("{year}-{month}-{day}T{hour}:{minute}:{second}Z"));
            prop_assert_eq!(stamp, record);
            let name = month
                .parse::<usize>()
                .ok()
                .and_then(|number| MONTHS.get(number.checked_sub(1)?))
                .map_or(month.as_str(), |name| name);
            let release = of_release(&format!("{day} {name} {year} {hour}:{minute}:{second} GMT"));
            prop_assert_eq!(stamp, release);
            if second == "00" {
                prop_assert_eq!(stamp, of_version(&format!("{year}{month}{day}t{hour}{minute}z")));
            }
        }

        /// Verifies: REQ-ENGINE-3. Technique: property. Oracle: specification
        /// (`of_stamp(stamped(t)) == t` over the years 1970 to 9999, and so
        /// for each reader and its writer).
        #[test]
        fn every_moment_from_1970_to_9999_is_read_back_from_what_its_writer_writes(
            seconds in 0..=LAST,
        ) {
            let moment = UNIX_EPOCH + Duration::from_secs(seconds);
            prop_assert_eq!(of_stamp(&stamped(moment)), Some(moment));
            prop_assert_eq!(of_recorded(&recorded(moment)), Some(moment));
            let minute = UNIX_EPOCH + Duration::from_secs(seconds - seconds % 60);
            prop_assert_eq!(of_version(&versioned(moment)), Some(minute));
        }

        /// Verifies: REQ-BOOT-45, REQ-BOOT-207. Technique: property. Oracle:
        /// specification (every moment from 1970 to 9999 is written as a
        /// version the one reader of the spelling takes, read back as its
        /// minute, and two versions sort as their minutes do -- the order
        /// systemd-boot and the update compare them in).
        #[test]
        fn every_version_written_is_one_read_back_as_its_minute_and_sorted_as_it(
            earlier in 0..=LAST,
            later in 0..=LAST,
        ) {
            let (one, other) = (
                versioned(UNIX_EPOCH + Duration::from_secs(earlier)),
                versioned(UNIX_EPOCH + Duration::from_secs(later)),
            );
            prop_assert!(atomos_init::esp::is_version(&one), "{}", one);
            prop_assert_eq!(
                of_version(&one),
                Some(UNIX_EPOCH + Duration::from_secs(earlier - earlier % 60))
            );
            prop_assert_eq!(one.cmp(&other), (earlier / 60).cmp(&(later / 60)));
        }
    }

    /// The seconds since 1970 RFC 3339's text `text` names in UTC, read by
    /// jiff's parser of RFC 3339 (its Temporal grammar, of which RFC 3339
    /// is a part) into its date, its time and its offset; none for a text
    /// it refuses, or one whose offset is not `Z`.
    fn rfc_3339(text: &str) -> Option<u64> {
        let pieces = jiff::fmt::temporal::Pieces::parse(text).ok()?;
        if !matches!(
            pieces.offset(),
            Some(jiff::fmt::temporal::PiecesOffset::Zulu)
        ) {
            return None;
        }
        let civil = pieces.date().to_datetime(pieces.time()?);
        let epoch = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
        u64::try_from(civil.duration_since(epoch).as_secs()).ok()
    }

    /// Verifies: REQ-CI-6090. Technique: boundary. Oracle: specification
    /// (RFC 3339's form, the proleptic Gregorian calendar's leap days, and
    /// POSIX time: the epoch, the last second a signed 32-bit count holds,
    /// the last second four digits of a year write).
    #[test]
    fn the_calendar_s_edges_are_written_and_read_as_rfc_3339_names_them() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_164_800, "2024-02-29T00:00:00Z"),
            (2_147_483_647, "2038-01-19T03:14:07Z"),
            (2_147_483_648, "2038-01-19T03:14:08Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (LAST, "9999-12-31T23:59:59Z"),
        ] {
            let moment = UNIX_EPOCH + Duration::from_secs(seconds);
            assert_eq!(recorded(moment), text, "{seconds}");
            assert_eq!(of_recorded(text), Some(moment), "{text}");
            assert_eq!(rfc_3339(text), Some(seconds), "{text}");
        }
        // The oracle reads UTC alone.
        assert_eq!(rfc_3339("1970-01-01T01:00:00+01:00"), None);
        // 2100 is no leap year (divisible by 100, not by 400); 2000 is one.
        assert_eq!(of_recorded("2100-02-29T00:00:00Z"), None);
        assert_eq!(of_day("2100-02-29"), None);
        assert!(of_day("2000-02-29").is_some());
        // A moment before 1970 is written as 1970's first.
        assert_eq!(
            recorded(UNIX_EPOCH - Duration::from_secs(1)),
            "1970-01-01T00:00:00Z"
        );
        // Past 9999 the calendar's period of 400 years carries on: the
        // last second of the year 10399 is 9999's, 400 years on.
        let period = 146_097 * 86_400;
        assert_eq!(
            stamped(UNIX_EPOCH + Duration::from_secs(LAST + period)),
            "103991231T235959Z"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6090. Technique: property, metamorphic. Oracle:
        /// specification (RFC 3339: the text [`recorded`] writes is read by
        /// jiff's parser of RFC 3339 as the very second, over the whole
        /// range a moment of this project falls in), and invariant (every
        /// writer writes the same fields).
        #[test]
        fn every_moment_from_1970_to_9999_is_written_as_rfc_3339_reads_it(
            seconds in 0..=LAST,
        ) {
            let moment = UNIX_EPOCH + Duration::from_secs(seconds);
            let text = recorded(moment);
            prop_assert_eq!(rfc_3339(&text), Some(seconds));
            let digits: String = text.chars().filter(char::is_ascii_digit).collect();
            prop_assert_eq!(stamped(moment), format!("{}T{}Z", &digits[..8], &digits[8..]));
            prop_assert_eq!(compact(moment), digits.clone());
            prop_assert_eq!(versioned(moment), format!("{}t{}z", &digits[..8], &digits[8..12]));
            prop_assert_eq!(
                readable(moment),
                format!("{} {} UTC", &text[..10], &text[11..16])
            );
            prop_assert_eq!(&months(moment)[0], &text[..7]);
        }
    }
}
