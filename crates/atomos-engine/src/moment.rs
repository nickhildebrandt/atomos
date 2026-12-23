// SPDX-License-Identifier: Apache-2.0

//! A moment, written down for a person or for a record.
//!
//! In UTC, always: a build machine's time zone is a property of the machine,
//! and a manifest that said "14:00" without saying where would be a record
//! nobody can compare with another one.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
pub(crate) fn compact(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = parts(moment);
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}")
}

/// A moment as Debian's release files write one: RFC 2822,
/// `Wed, 07 Oct 2026 08:02:33 UTC`. None for anything else -- another zone, a
/// day the month does not have -- because a date read wrong is a signature
/// read as current that is not.
pub(crate) fn of_release(text: &str) -> Option<SystemTime> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let text = text.trim();
    let text = text.split_once(", ").map_or(text, |(_, date)| date);
    let fields: Vec<&str> = text.split_whitespace().collect();
    let [day, month, year, time, zone] = fields.as_slice() else {
        return None;
    };
    if !matches!(*zone, "UTC" | "GMT" | "+0000") {
        return None;
    }
    let number = |field: &str| field.parse::<u64>().ok();
    let (day, year) = (number(day)?, number(year)?);
    let month = MONTHS.iter().position(|name| name == month)? as u64 + 1;
    let clock: Vec<u64> = time.split(':').map(number).collect::<Option<_>>()?;
    let [hour, minute, second] = clock.as_slice() else {
        return None;
    };
    if *hour > 23 || *minute > 59 || *second > 60 || !(1970..=9999).contains(&year) {
        return None;
    }
    let days = days_since_1970(year, month, day)?;
    Some(UNIX_EPOCH + Duration::from_secs(days * 86_400 + hour * 3600 + minute * 60 + second))
}

/// As a version is written in the names of its slot and its UKI (Q-325):
/// the moment to the minute, `20261209T0130Z` -- ISO 8601's basic form,
/// which sorts as it is written and is a version `atomos-update` and
/// systemd-boot compare as one.
#[must_use]
pub fn versioned(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, _) = parts(moment);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}Z")
}

/// A version as [`versioned`] writes one, `20261209T0130Z`: the moment it
/// names, to the minute. None for anything else -- another length, a minute
/// the hour does not have.
#[must_use]
pub fn of_version(text: &str) -> Option<SystemTime> {
    let minute = text.strip_suffix('Z').filter(|minute| minute.len() == 13)?;
    of_stamp(&format!("{minute}00Z"))
}

/// As snapshot.debian.org names an import of an archive, and the backup a
/// snapshot (Q-454): `20261121T093758Z`, the spelling
/// [`atomos_config::schema::backup::Moment`] reads.
#[must_use]
pub fn stamped(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = parts(moment);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// The moment snapshot.debian.org's name of an import names, as
/// [`stamped`] writes one: what the one reader of the spelling,
/// [`atomos_config::schema::backup::Moment`], takes -- its shape, a second of
/// the calendar, from 1970. None for anything else.
#[must_use]
pub fn of_stamp(text: &str) -> Option<SystemTime> {
    text.parse::<atomos_config::schema::backup::Moment>().ok()?;
    let digits = |range: std::ops::Range<usize>| text.get(range)?.parse::<u64>().ok();
    let (hour, minute, second) = (digits(9..11)?, digits(11..13)?, digits(13..15)?);
    let days = days_since_1970(digits(0..4)?, digits(4..6)?, digits(6..8)?)?;
    Some(UNIX_EPOCH + Duration::from_secs(days * 86_400 + hour * 3600 + minute * 60 + second))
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
    let number = |field: &str, digits: usize| {
        (field.len() == digits && field.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| field.parse::<u64>().ok())
            .flatten()
    };
    let days = days_since_1970(number(year, 4)?, number(month, 2)?, number(day, 2)?)?;
    Some(UNIX_EPOCH + Duration::from_secs(days * 86_400))
}

/// The days from 1970-01-01 to a date, by Howard Hinnant's algorithm -- and
/// none for a date that is not one, which going there and back tells.
fn days_since_1970(year: u64, month: u64, day: u64) -> Option<u64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted / 400;
    let year_of_era = shifted - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    (civil(days) == (year, month, day)).then_some(days)
}

/// The calendar parts of a moment. Before 1970 is 1970: nothing this project
/// records happened then.
fn parts(moment: SystemTime) -> (u64, u64, u64, u64, u64, u64) {
    let seconds = moment
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (year, month, day) = civil(days);
    (year, month, day, rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Days since 1970-01-01 as a calendar date, by Howard Hinnant's algorithm.
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::{
        UNIX_EPOCH, months, of_day, of_recorded, of_release, of_stamp, of_version, recorded,
        stamped, versioned,
    };

    #[test]
    fn a_version_is_read_back_as_the_minute_it_names_and_no_other_text_is() {
        let moment = of_version("20261214T0517Z").expect("a moment");
        assert_eq!(versioned(moment), "20261214T0517Z");
        assert_eq!(recorded(moment), "2026-12-14T05:17:00Z");
        for wrong in [
            "20261214T0517",
            "20261214T051700Z",
            "20261214T2417Z",
            "20261214T0560Z",
            "2026121xT0517Z",
            "20261214T0517ZZ",
            "",
        ] {
            assert_eq!(of_version(wrong), None, "{wrong}");
        }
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
}
