// SPDX-License-Identifier: Apache-2.0

//! The one reader of an outside date-time held to RFC 3339 and RFC 9557:
//! their own examples read as the instants they name (RFC 3339 section
//! 5.8, RFC 9557 sections 3.3, 3.4 and 4.2), the forms their grammars
//! refuse and jiff's parser takes refused at their place, the end of 9999
//! read as written, a fraction past nanoseconds truncated, a leap second
//! taken at its place alone, and a critical suffix acted on.

use std::time::UNIX_EPOCH;

use atomos_timestamp::{DateTime, Part, Refusal, Why, read};
use proptest::prelude::*;

/// `text` read, or the test's failure with its refusal said.
fn taken(text: &str) -> DateTime {
    read(text).unwrap_or_else(|refusal| panic!("{text}: {}", atomos_error::said(&refusal)))
}

/// `text`'s refusal: where and why.
fn refusal(text: &str) -> Refusal {
    match read(text) {
        Ok(read) => panic!("{text} read as {read:?}"),
        Err(refusal) => refusal,
    }
}

/// The RFCs' own examples that are no leap second -- RFC 3339 section 5.8,
/// RFC 9557 sections 3.3, 3.4 and 4.2 -- with the instants they name, in
/// seconds since 1970 and the nanosecond within, as their words give them.
const EXAMPLES: [(&str, i64, u32); 12] = [
    ("1985-04-12T23:20:50.52Z", 482_196_050, 520_000_000),
    ("1996-12-19T16:39:57-08:00", 851_042_397, 0),
    ("1937-01-01T12:00:27.87+00:20", -1_041_337_173, 870_000_000),
    (
        "1996-12-19T16:39:57-08:00[America/Los_Angeles]",
        851_042_397,
        0,
    ),
    (
        "1996-12-19T16:39:57-08:00[America/Los_Angeles][u-ca=hebrew]",
        851_042_397,
        0,
    ),
    ("2022-07-08T00:14:07+01:00[Europe/Paris]", 1_657_235_647, 0),
    ("2022-07-08T00:14:07Z[Europe/Paris]", 1_657_239_247, 0),
    ("2022-07-08T00:14:07+01:00[knort=blargel]", 1_657_235_647, 0),
    ("2022-07-08T00:14:07+00:00[Europe/London]", 1_657_239_247, 0),
    ("2022-07-08T00:14:07Z[!Europe/London]", 1_657_239_247, 0),
    ("2022-07-08T00:14:07Z[Europe/London]", 1_657_239_247, 0),
    (
        "2022-07-08T00:14:07Z[u-ca=chinese][u-ca=japanese]",
        1_657_239_247,
        0,
    ),
];

/// Instants at the edges the reader's own words set: the end of 9999,
/// jiff's last instant, a fraction past the nanosecond, the first year,
/// an offset of nearly a day either way.
const EDGES: [(&str, i64, u32); 6] = [
    ("9999-12-31T23:59:59Z", 253_402_300_799, 0),
    ("9999-12-31T23:59:59-23:59", 253_402_387_139, 0),
    (
        "9999-12-30T22:00:00.999999999Z",
        253_402_207_200,
        999_999_999,
    ),
    (
        "2026-07-01T00:00:00.1234567899Z",
        1_782_864_000,
        123_456_789,
    ),
    ("0000-01-01T00:00:00+23:59", -62_167_305_540, 0),
    ("1969-12-31T23:59:59.5Z", -1, 500_000_000),
];

/// Verifies: REQ-FORMAT-308, REQ-FORMAT-309, REQ-FORMAT-310. Technique:
/// example (every example of RFC 3339 section 5.8 and of RFC 9557 section
/// 4.2 that is no leap second, and the edges). Oracle: the instants the
/// RFCs' own words name; the oracle test holds the same tables to the
/// pinned GNU `date`.
#[test]
fn the_rfcs_own_examples_read_as_the_instants_they_name() {
    for (text, seconds, nanosecond) in EXAMPLES.into_iter().chain(EDGES) {
        let read = taken(text);
        assert_eq!(
            (read.seconds(), read.nanosecond()),
            (seconds, nanosecond),
            "{text}"
        );
        assert_eq!(read.has_suffix(), text.contains('['), "{text}");
    }
}

/// Verifies: REQ-FORMAT-308, REQ-FORMAT-310. Technique: example. Oracle:
/// GNU coreutils' `date`, Debian's, pinned (decision 0077), which counts
/// a date-time in seconds since 1970 (`%s`, the second at or before) and
/// the nanosecond within (`%N`) by its own reader: every example and edge
/// without its suffix, which `date` does not read, counted as the reader
/// counts it.
#[test]
#[ignore = "an oracle: needs the pinned date, and the mechanism stage runs it"]
fn gnu_date_counts_each_example_as_the_reader_does() {
    for (text, seconds, nanosecond) in EXAMPLES.into_iter().chain(EDGES) {
        let text = text.split('[').next().unwrap_or(text);
        let out = atomos_testkit::run::pinned("date")
            .args(["-u", "-d", text, "+%s.%N"])
            .env("LANG", "C")
            .env("TZ", "UTC")
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "date runs; the mechanism stage lays it out: {}",
                    atomos_error::said(&error)
                )
            });
        assert!(
            out.status.success(),
            "{text}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let read = taken(text);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("{}.{:09}", read.seconds(), read.nanosecond()),
            "{text}"
        );
        assert_eq!(
            (read.seconds(), read.nanosecond()),
            (seconds, nanosecond),
            "{text}"
        );
    }
}

/// Verifies: REQ-FORMAT-308. Technique: boundary (each part's first and
/// last value, each part's first value past it). Oracle: RFC 3339
/// section 5.6's grammar and section 5.7's restrictions, each refusal at
/// the character the part begins at.
#[test]
fn each_part_is_held_to_its_grammar_at_its_place() {
    for (text, at, why) in [
        ("26-07-01T00:00:00Z", 1, Why::Expected(Part::Year)),
        ("+02026-07-01T00:00:00Z", 1, Why::Expected(Part::Year)),
        ("2026/07/01T00:00:00Z", 5, Why::Expected(Part::Hyphen)),
        ("2026-00-01T00:00:00Z", 6, Why::Expected(Part::Month)),
        ("2026-13-01T00:00:00Z", 6, Why::Expected(Part::Month)),
        ("2026-07-00T00:00:00Z", 9, Why::Expected(Part::Day)),
        ("2026-07-32T00:00:00Z", 9, Why::Expected(Part::Day)),
        ("2026-02-29T00:00:00Z", 9, Why::NoSuchDay),
        ("2026-04-31T00:00:00Z", 9, Why::NoSuchDay),
        (
            "2026-07-01 00:00:00Z",
            11,
            Why::Expected(Part::TimeSeparator),
        ),
        ("2026-07-01", 11, Why::Expected(Part::TimeSeparator)),
        ("2026-07-01T24:00:00Z", 12, Why::Expected(Part::Hour)),
        ("2026-07-01T00-00:00Z", 14, Why::Expected(Part::Colon)),
        ("2026-07-01T00:60:00Z", 15, Why::Expected(Part::Minute)),
        ("2026-07-01T00:00Z", 17, Why::Expected(Part::Colon)),
        ("2026-07-01T00:00:61Z", 18, Why::Expected(Part::Second)),
        ("2026-07-01T00:00:00.Z", 21, Why::Expected(Part::Fraction)),
        ("2026-07-01T00:00:00,5Z", 20, Why::Expected(Part::Offset)),
        ("2026-07-01T00:00:00", 20, Why::Expected(Part::Offset)),
        (
            "2026-07-01T00:00:00+24:00",
            21,
            Why::Expected(Part::OffsetHour),
        ),
        ("2026-07-01T00:00:00+01", 23, Why::Expected(Part::Colon)),
        ("2026-07-01T00:00:00+0100", 23, Why::Expected(Part::Colon)),
        (
            "2026-07-01T00:00:00+01:60",
            24,
            Why::Expected(Part::OffsetMinute),
        ),
        (
            "2026-07-01T00:00:00+01:00:30",
            26,
            Why::Expected(Part::SuffixOrEnd),
        ),
        (
            "2026-07-01T00:00:00Z ",
            21,
            Why::Expected(Part::SuffixOrEnd),
        ),
        (" 2026-07-01T00:00:00Z", 1, Why::Expected(Part::Year)),
        ("2026-07-01T00:00:00\u{fc}", 20, Why::Expected(Part::Offset)),
        (
            "2026-07-01T00:00:00Z\u{fc}",
            21,
            Why::Expected(Part::SuffixOrEnd),
        ),
    ] {
        let refused = refusal(text);
        assert_eq!((refused.at(), refused.why()), (at, &why), "{text}");
    }
}

/// Verifies: REQ-FORMAT-308. Technique: partition (each form RFC 3339
/// takes that a stricter profile might not). Oracle: RFC 3339 section
/// 5.6's notes and section 4.3 as RFC 9557 section 2 updates it.
#[test]
fn what_rfc_3339_takes_is_read() {
    let utc = taken("2026-07-01T12:00:00Z");
    for text in [
        "2026-07-01t12:00:00z",
        "2026-07-01T12:00:00-00:00",
        "2026-07-01T12:00:00+00:00",
        "2026-07-01T14:00:00+02:00",
        "2026-07-01T00:01:00-11:59",
        "2026-07-02T11:59:00+23:59",
    ] {
        assert_eq!(taken(text), utc, "{text}");
    }
    assert_eq!(taken("0000-01-01T00:00:00Z").seconds(), -62_167_219_200);
    // The standard library's instant, before and after 1970, counted back
    // from it in whole seconds and in milliseconds.
    let before = |text: &str| UNIX_EPOCH.duration_since(taken(text).system_time()).ok();
    let after = |text: &str| taken(text).system_time().duration_since(UNIX_EPOCH).ok();
    assert_eq!(
        before("0000-01-01T00:00:00Z").map(|span| span.as_secs()),
        Some(62_167_219_200)
    );
    assert_eq!(
        before("1969-12-31T23:59:59.5Z").map(|span| span.as_millis()),
        Some(500)
    );
    assert_eq!(
        after("1970-01-01T00:00:01.25Z").map(|span| span.as_millis()),
        Some(1250)
    );
}

/// Verifies: REQ-FORMAT-310. Technique: boundary (jiff's last instant,
/// the end of 9999 at each offset, past jiff's last date in UTC). Oracle:
/// the seconds 9999-12-31T23:59:59Z is, 253,402,300,799, as GNU date and
/// the dates' own count give them; jiff's last instant, 9999-12-30T22:00Z
/// and 999,999,999 nanoseconds, where a jiff instant is asked for.
#[test]
fn the_end_of_9999_is_read_as_written_and_held_where_jiff_must_hold_it() {
    let never = taken("9999-12-31T23:59:59Z");
    assert_eq!(never.seconds(), 253_402_300_799);
    assert_eq!(
        never
            .system_time()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|span| span.as_secs()),
        Some(253_402_300_799)
    );
    assert_eq!(never.timestamp(), jiff::Timestamp::MAX);
    assert_eq!(never.utc_date(), jiff::civil::date(9999, 12, 31));
    let later = taken("9999-12-31T23:59:59-23:59");
    assert_eq!(later.seconds(), 253_402_300_799 + 86_340);
    assert_eq!(later.utc_date(), jiff::civil::Date::MAX);
    let last = taken("9999-12-30T22:00:00.999999999Z");
    assert_eq!(last.timestamp(), jiff::Timestamp::MAX);
    assert_eq!(
        taken("9999-12-30T21:59:59Z").timestamp().as_second(),
        253_402_207_199
    );
    assert_eq!(
        taken("2026-12-31T23:59:59.5Z").utc_date(),
        jiff::civil::date(2026, 12, 31)
    );
    assert_eq!(
        taken("0000-01-01T00:00:00+23:59").utc_date(),
        jiff::civil::date(-1, 12, 31)
    );
}

/// Verifies: REQ-FORMAT-310. Technique: boundary (9, 10 and 40 digits).
/// Oracle: RFC 3339 section 5.6, which bounds no fraction, and the
/// nanosecond at or before the one written.
#[test]
fn a_fraction_past_the_nanosecond_is_truncated() {
    for (text, nanosecond) in [
        ("2026-07-01T00:00:00.1Z", 100_000_000),
        ("2026-07-01T00:00:00.123456789Z", 123_456_789),
        ("2026-07-01T00:00:00.1234567899Z", 123_456_789),
        (
            "2026-07-01T00:00:00.9999999999999999999999999999999999999999Z",
            999_999_999,
        ),
    ] {
        let read = taken(text);
        assert_eq!(
            (read.seconds(), read.nanosecond()),
            (1_782_864_000, nanosecond),
            "{text}"
        );
    }
}

/// Verifies: REQ-FORMAT-308. Technique: boundary (the last minute of a
/// month's last day in UTC, at Z and at an offset, and the minutes and
/// days beside it). Oracle: RFC 3339 sections 5.7 and 5.8 and its
/// Appendix D, which place a leap second there.
#[test]
fn a_leap_second_is_taken_at_the_end_of_a_month_in_utc_alone() {
    for (text, seconds) in [
        ("1990-12-31T23:59:60Z", 662_687_999),
        ("1990-12-31T15:59:60-08:00", 662_687_999),
        ("2016-12-31T23:59:60.5Z", 1_483_228_799),
        ("2015-06-30T23:59:60Z", 1_435_708_799),
        ("0750-12-31T15:59:60-08:00", -38_467_958_401),
    ] {
        let read = taken(text);
        assert_eq!(
            (read.seconds(), read.nanosecond()),
            (seconds, 999_999_999),
            "{text}"
        );
    }
    assert!(taken("1990-12-31T23:59:60Z") > taken("1990-12-31T23:59:59.9Z"));
    assert!(taken("1990-12-31T23:59:60Z") < taken("1991-01-01T00:00:00Z"));
    for text in [
        "1990-12-31T23:58:60Z",
        "1990-12-30T23:59:60Z",
        "1990-12-31T23:59:60+01:00",
        "2026-07-01T12:00:60Z",
    ] {
        let refused = refusal(text);
        assert_eq!(
            (refused.at(), refused.why()),
            (18, &Why::LeapSecond),
            "{text}"
        );
    }
}

/// A critical zone whose offset at the instant has seconds -- a local mean
/// time, Paris's +00:09:21 until 1911, New York's -04:56:02 until 1883 --
/// agrees with the offset written to its nearest minute, which is all RFC
/// 3339 can write, and disagrees with any other. Verifies: REQ-FORMAT-309.
/// Technique: boundary (the nearest minute and the one past it, either
/// sign). Oracle: the zones' offsets of the system's tz database, RFC 3339
/// section 5.6's `time-numoffset` in minutes, Temporal's minute matching.
#[test]
fn a_zone_s_offset_with_seconds_is_matched_to_the_nearest_minute() {
    for text in [
        "1900-06-01T00:00:00+00:09[!Europe/Paris]",
        "1880-06-01T00:00:00-04:56[!America/New_York]",
    ] {
        assert!(taken(text).has_suffix(), "{text}");
    }
    for (text, zone, written) in [
        (
            "1900-06-01T00:00:00+00:10[!Europe/Paris]",
            "+00:09",
            "+00:10",
        ),
        (
            "1880-06-01T00:00:00-04:57[!America/New_York]",
            "-04:56",
            "-04:57",
        ),
    ] {
        let refused = refusal(text);
        assert_eq!(
            (refused.at(), refused.why()),
            (
                28,
                &Why::CriticalInconsistentZone {
                    zone: zone.to_owned(),
                    written: written.to_owned(),
                }
            ),
            "{text}"
        );
    }
}

/// Verifies: REQ-FORMAT-309. Technique: partition (a zone's name and
/// offset, elective and critical, consistent and not, known and not; a tag
/// of a known key and of another, elective and critical; an experimental
/// key; a key written twice). Oracle: RFC 9557 sections 3.2 to 3.4 and
/// their own examples, the zones' offsets of the system's tz database.
#[test]
fn a_critical_suffix_is_acted_on_and_an_elective_one_passed_over() {
    for text in [
        "2026-07-01T00:00:00+02:00[!Europe/Berlin]",
        "2026-01-01T00:00:00+01:00[!Europe/Berlin]",
        "2026-07-01T00:00:00Z[!Europe/Berlin]",
        "2026-07-01T00:00:00-00:00[!Europe/Berlin]",
        "2026-07-01T00:00:00+01:00[Europe/Berlin]",
        "2026-07-01T00:00:00Z[Nowhere/Atlantis]",
        "2026-07-01T00:00:00+02:00[!+02:00]",
        "2026-07-01T00:00:00Z[!-05:00]",
        "2026-07-01T00:00:00+02:00[+05:00]",
        "2026-07-01T00:00:00Z[!u-ca=gregory]",
        "2026-07-01T00:00:00Z[!u-ca=iso8601][u-ca=iso8601]",
        "2026-07-01T00:00:00Z[u-ca=hebrew]",
        "2026-07-01T00:00:00Z[knort=blargel][x-y=1-b-c]",
        "2026-07-01T00:00:00Z[Etc/GMT+1][a=b]",
        "2026-07-01T00:00:00Z[._a+/b-1]",
    ] {
        assert!(taken(text).has_suffix(), "{text}");
    }
    for (text, at, why) in [
        (
            "2022-07-08T00:14:07+01:00[!Europe/Paris]",
            28,
            Why::CriticalInconsistentZone {
                zone: "+02:00".to_owned(),
                written: "+01:00".to_owned(),
            },
        ),
        (
            "2022-07-08T00:14:07+00:00[!Europe/London]",
            28,
            Why::CriticalInconsistentZone {
                zone: "+01:00".to_owned(),
                written: "+00:00".to_owned(),
            },
        ),
        (
            "2026-07-01T00:00:00+02:00[!+01:00]",
            28,
            Why::CriticalInconsistentZone {
                zone: "+01:00".to_owned(),
                written: "+02:00".to_owned(),
            },
        ),
        (
            "2026-07-01T00:00:00Z[!Nowhere/Atlantis]",
            23,
            Why::CriticalUnknownZone,
        ),
        (
            "2022-07-08T00:14:07Z[!u-ca=chinese][u-ca=japanese]",
            21,
            Why::CriticalCalendar,
        ),
        (
            "2022-07-08T00:14:07Z[u-ca=chinese][!u-ca=japanese]",
            35,
            Why::CriticalRepeated,
        ),
        ("2022-07-08T00:14:07Z[!knort=blargel]", 21, Why::CriticalKey),
        (
            "2026-07-01T00:00:00Z[u-ca=hebrew][!u-ca=hebrew]",
            34,
            Why::CriticalCalendar,
        ),
        (
            "1996-12-19T16:39:57-08:00[_foo=bar][_baz=bat]",
            26,
            Why::Experimental,
        ),
        ("2026-07-01T00:00:00Z[!_x=1]", 21, Why::Experimental),
    ] {
        let refused = refusal(text);
        assert_eq!((refused.at(), refused.why()), (at, &why), "{text}");
    }
}

/// Verifies: REQ-FORMAT-309. Technique: partition (a tag after a time
/// zone, a bracket left open, a zone's name that is none, an offset in
/// brackets short or long, a key's case, an empty or doubly hyphened
/// value, text after the suffix). Oracle: RFC 9557 section 4.1's grammar.
#[test]
fn a_suffix_not_of_rfc_9557_s_grammar_is_refused_at_its_place() {
    for (text, at, why) in [
        (
            "2026-07-01T00:00:00Z[a=1][Europe/Berlin]",
            27,
            Why::Expected(Part::Tag),
        ),
        (
            "2026-07-01T00:00:00Z[Europe/Berlin",
            35,
            Why::Expected(Part::Bracket),
        ),
        (
            "2026-07-01T00:00:00Z[Europe Berlin]",
            22,
            Why::Expected(Part::TimeZone),
        ),
        ("2026-07-01T00:00:00Z[]", 22, Why::Expected(Part::TimeZone)),
        (
            "2026-07-01T00:00:00Z[Europe/..]",
            22,
            Why::Expected(Part::TimeZone),
        ),
        (
            "2026-07-01T00:00:00Z[1x]",
            22,
            Why::Expected(Part::TimeZone),
        ),
        ("2026-07-01T00:00:00Z[+01]", 25, Why::Expected(Part::Colon)),
        (
            "2026-07-01T00:00:00Z[+01:00x]",
            28,
            Why::Expected(Part::Bracket),
        ),
        (
            "2026-07-01T00:00:00Z[U-ca=gregory]",
            22,
            Why::Expected(Part::Tag),
        ),
        ("2026-07-01T00:00:00Z[u-ca=]", 27, Why::Expected(Part::Tag)),
        (
            "2026-07-01T00:00:00Z[u-ca=a--b]",
            27,
            Why::Expected(Part::Tag),
        ),
        (
            "2026-07-01T00:00:00Z[Europe/Berlin]x",
            36,
            Why::Expected(Part::SuffixOrEnd),
        ),
    ] {
        let refused = refusal(text);
        assert_eq!((refused.at(), refused.why()), (at, &why), "{text}");
    }
}

/// Verifies: REQ-FORMAT-308, REQ-FORMAT-309. Technique: partition (each
/// refusal's words). Oracle: the words a refusal is to say.
#[test]
fn a_refusal_says_what_was_expected_and_where() {
    let said = |text: &str| atomos_error::said(&refusal(text));
    assert_eq!(
        said("2026-07-01T00:00:00+01"),
        "not a date-time of RFC 3339 or RFC 9557: expected `:`, at character 23"
    );
    assert_eq!(
        said("2022-07-08T00:14:07+01:00[!Europe/Paris]"),
        "not a date-time of RFC 3339 or RFC 9557: a critical time zone whose offset at the \
         instant, +02:00, is not the offset written, +01:00 (RFC 9557 3.4), at character 28"
    );
    for (part, words) in [
        (Part::Year, "a year of four digits"),
        (Part::Hyphen, "`-`"),
        (Part::Month, "a month, 01 to 12"),
        (Part::Day, "a day of two digits"),
        (Part::TimeSeparator, "`T`"),
        (Part::Hour, "an hour, 00 to 23"),
        (Part::Minute, "a minute, 00 to 59"),
        (Part::Second, "a second, 00 to 60"),
        (Part::Fraction, "a digit after the point"),
        (Part::Offset, "an offset, `Z` or `+` or `-`"),
        (Part::OffsetHour, "an offset's hour, 00 to 23"),
        (Part::OffsetMinute, "an offset's minute, 00 to 59"),
        (
            Part::SuffixOrEnd,
            "the end, or a suffix in brackets (RFC 9557)",
        ),
        (
            Part::TimeZone,
            "a time zone's name or offset (RFC 9557 4.1)",
        ),
        (
            Part::Tag,
            "a suffix tag, a key of small letters, `=` and a value (RFC 9557 4.1)",
        ),
        (Part::Bracket, "`]`"),
    ] {
        assert_eq!(part.to_string(), words);
    }
    for (why, words) in [
        (Why::NoSuchDay, "a day its month does not have"),
        (
            Why::LeapSecond,
            "a leap second, :60, outside the last minute of a month's last day in UTC",
        ),
        (
            Why::Experimental,
            "an experimental suffix key, which is refused outside its experiment (RFC 9557 3.2)",
        ),
        (
            Why::CriticalKey,
            "a critical suffix tag whose key atomos does not act on (RFC 9557 3.3)",
        ),
        (
            Why::CriticalCalendar,
            "a critical calendar other than the Gregorian, which atomos does not present (RFC \
             9557 5)",
        ),
        (
            Why::CriticalRepeated,
            "a key written again with another value, one of them critical (RFC 9557 3.3)",
        ),
        (
            Why::CriticalUnknownZone,
            "a critical time zone this machine's time zone database does not hold (RFC 9557 4.1)",
        ),
    ] {
        assert_eq!(why.to_string(), words);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-308, REQ-FORMAT-310. Technique: property.
    /// Oracle: jiff's own printer of RFC 3339 and its instants: any instant
    /// jiff holds from year 0000 on, written by it at any offset RFC 3339
    /// writes and to its fraction, is read back as the same instant.
    #[test]
    fn any_instant_jiff_writes_reads_back_as_itself(
        second in -62_167_132_800..=jiff::Timestamp::MAX.as_second(),
        nanosecond in 0..1_000_000_000_i32,
        minutes in -(23 * 60 + 59)..=(23 * 60 + 59_i32),
    ) {
        let instant = jiff::Timestamp::new(second, nanosecond).expect("within jiff's range");
        let offset = jiff::tz::Offset::from_seconds(minutes * 60).expect("an offset");
        let written = instant.display_with_offset(offset).to_string();
        let read = read(&written).map_err(|refused| TestCaseError::fail(atomos_error::said(&refused)))?;
        prop_assert_eq!(read.timestamp(), instant, "{}", written);
    }

    /// Verifies: REQ-FORMAT-308. Technique: property (texts within the
    /// grammar's alphabet, and near it). Oracle: the reader ends on any
    /// text, and a text it takes names the second jiff's parser names where
    /// jiff takes it too.
    #[test]
    fn any_text_is_read_or_refused_and_agrees_with_jiff_where_both_read(
        text in "[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,12})?([Zz]|[+-][0-9]{2}:?[0-9]{0,2})(\\[!?[a-zA-Z_/+:=0-9.-]{0,14}\\]){0,2}",
    ) {
        // The second at or before each instant: jiff's `as_second` counts
        // toward zero, and reads a leap second as its second's start.
        if let (Ok(ours), Ok(theirs)) = (read(&text), text.parse::<jiff::Timestamp>()) {
            let floor = theirs.as_second() - i64::from(theirs.subsec_nanosecond() < 0);
            prop_assert_eq!(ours.seconds(), floor, "{}", text);
        }
    }
}
