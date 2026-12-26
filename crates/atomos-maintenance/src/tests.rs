// SPDX-License-Identifier: Apache-2.0

//! The spelling's reader and writer (requirement: one spelling, read and
//! written; fleet-management-complete §4.2.1) and the windows' arithmetic
//! (requirement: a restart in a written window, in the machine's civil
//! time; the owner's fleet question 5), each against its oracle: the
//! grammar of [`super::EXPECTED`], and a window's definition in local civil
//! time with the tz database as its source.

#![cfg(test)]

use jiff::Timestamp;
use jiff::civil::{DateTime, Weekday};
use jiff::tz::TimeZone;
use proptest::prelude::*;

use super::{Clock, DAYS, Days, Maintenance, SWALLOWED, Window};

/// `text` read, which the test expects to read.
fn read(text: &str) -> Maintenance {
    text.parse()
        .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)))
}

/// Why `text` is refused.
fn refused(text: &str) -> String {
    text.parse::<Maintenance>()
        .expect_err("refused")
        .to_string()
}

/// The instant `text`, RFC 3339.
fn instant(text: &str) -> Timestamp {
    text.parse().expect("an instant")
}

/// The zone `name` of the system's tz database.
fn zone(name: &str) -> TimeZone {
    TimeZone::get(name).expect("a zone")
}

#[test]
fn each_spelling_reads_as_what_it_says_and_is_written_back_as_itself() {
    // Technique: equivalence partitioning over the spelling's forms --
    // `any`, each word of days, a day, a range, one across the week's end,
    // several windows -- against the grammar as the oracle.
    for (text, expected) in [
        ("any", Maintenance::Any),
        (
            "weekdays 02:00-04:00",
            Maintenance::Windows(vec![Window {
                days: Days::Weekdays,
                opens: Clock::new(2, 0).expect("a time"),
                closes: Clock::new(4, 0).expect("a time"),
            }]),
        ),
        (
            "sat 22:00-02:00, fri-mon 00:00-23:59",
            Maintenance::Windows(vec![
                Window {
                    days: Days::Range(Weekday::Saturday, Weekday::Saturday),
                    opens: Clock::new(22, 0).expect("a time"),
                    closes: Clock::new(2, 0).expect("a time"),
                },
                Window {
                    days: Days::Range(Weekday::Friday, Weekday::Monday),
                    opens: Clock::new(0, 0).expect("a time"),
                    closes: Clock::new(23, 59).expect("a time"),
                },
            ]),
        ),
        (
            "daily 12:30-13:00, weekends 09:05-10:00",
            Maintenance::Windows(vec![
                Window {
                    days: Days::Daily,
                    opens: Clock::new(12, 30).expect("a time"),
                    closes: Clock::new(13, 0).expect("a time"),
                },
                Window {
                    days: Days::Weekends,
                    opens: Clock::new(9, 5).expect("a time"),
                    closes: Clock::new(10, 0).expect("a time"),
                },
            ]),
        ),
    ] {
        assert_eq!(read(text), expected, "{text}");
        assert_eq!(expected.to_string(), text);
    }
}

#[test]
fn what_is_not_the_one_spelling_is_refused_naming_the_window_and_why() {
    // Technique: equivalence partitioning over the ways a text fails the
    // grammar, one class each; boundary values at the clock's ends.
    for (text, expected) in [
        ("", "window 1, \"\", not days, a space and two clock times"),
        (
            "Any",
            "window 1, \"Any\", not days, a space and two clock times",
        ),
        (
            "daily 02:00",
            "window 1, \"daily 02:00\", not two clock times, `hh:mm-hh:mm`",
        ),
        (
            "daily 24:00-01:00",
            "window 1, \"daily 24:00-01:00\", not a clock time of two digits each, `00:00` to \
             `23:59`",
        ),
        (
            "daily 02:60-03:00",
            "window 1, \"daily 02:60-03:00\", not a clock time of two digits each, `00:00` to \
             `23:59`",
        ),
        (
            "daily 2:00-03:00",
            "window 1, \"daily 2:00-03:00\", not a clock time of two digits each, `00:00` to \
             `23:59`",
        ),
        (
            "daily 02:00-02:00",
            "window 1, \"daily 02:00-02:00\", open no time, or every hour: its two clock times \
             are one",
        ),
        (
            "any, daily 02:00-03:00",
            "window 1, \"any\", not days, a space and two clock times",
        ),
        (
            "daily 02:00-03:00,sat 01:00-02:00",
            "window 1, \"daily 02:00-03:00,sat 01:00-02:00\", not a clock time of two digits \
             each, `00:00` to `23:59`",
        ),
        (
            "daily 02:00-03:00, monday 01:00-02:00",
            "window 2, \"monday 01:00-02:00\", not days: daily, weekdays, weekends, a day (mon \
             to sun) or a range (fri-mon)",
        ),
        (
            "mon-mon 01:00-02:00",
            "window 1, \"mon-mon 01:00-02:00\", a range of one day, which is written as the day \
             alone",
        ),
        (
            "mon-fri 01:00-02:00",
            "window 1, \"mon-fri 01:00-02:00\", a range written as a word: daily, weekdays or \
             weekends",
        ),
        (
            "sat-sun 01:00-02:00",
            "window 1, \"sat-sun 01:00-02:00\", a range written as a word: daily, weekdays or \
             weekends",
        ),
        (
            "wed-tue 01:00-02:00",
            "window 1, \"wed-tue 01:00-02:00\", a range written as a word: daily, weekdays or \
             weekends",
        ),
        (
            "mon-sun 01:00-02:00",
            "window 1, \"mon-sun 01:00-02:00\", a range written as a word: daily, weekdays or \
             weekends",
        ),
        (
            "fri-xyz 01:00-02:00",
            "window 1, \"fri-xyz 01:00-02:00\", not days: daily, weekdays, weekends, a day (mon \
             to sun) or a range (fri-mon)",
        ),
    ] {
        assert_eq!(refused(text), expected, "{text}");
    }
}

#[test]
fn a_file_s_maintenance_is_read_by_its_reader_and_a_refusal_says_what_is_expected() {
    // Technique: equivalence partitioning, through serde as a machine
    // file's reader takes it: a text read, a text refused, no text.
    use serde::de::IntoDeserializer as _;
    use serde::de::value::{Error, StrDeserializer, U32Deserializer};
    let from = |text: &str| {
        let deserializer: StrDeserializer<'_, Error> = text.into_deserializer();
        <Maintenance as serde::Deserialize>::deserialize(deserializer)
    };
    assert_eq!(from("any").expect("read"), Maintenance::Any);
    let why = from("whenever").expect_err("refused").to_string();
    assert!(
        why.starts_with(&format!("expected {}; window 1", super::EXPECTED)),
        "{why}"
    );
    let number: U32Deserializer<Error> = 3_u32.into_deserializer();
    let why = <Maintenance as serde::Deserialize>::deserialize(number)
        .expect_err("refused")
        .to_string();
    assert!(why.contains(super::EXPECTED), "{why}");
}

#[test]
fn days_contain_the_days_they_name_around_the_week_s_end() {
    // Technique: decision table over the four kinds of days and the seven
    // days of the week; oracle: the words' meaning.
    let weekday = |day: Weekday| !matches!(day, Weekday::Saturday | Weekday::Sunday);
    for (_, day) in DAYS {
        assert!(Days::Daily.contains(day));
        assert_eq!(Days::Weekdays.contains(day), weekday(day), "{day:?}");
        assert_eq!(Days::Weekends.contains(day), !weekday(day), "{day:?}");
        let around = Days::Range(Weekday::Friday, Weekday::Monday);
        assert_eq!(
            around.contains(day),
            matches!(
                day,
                Weekday::Friday | Weekday::Saturday | Weekday::Sunday | Weekday::Monday
            ),
            "{day:?}"
        );
        let one = Days::Range(Weekday::Wednesday, Weekday::Wednesday);
        assert_eq!(one.contains(day), day == Weekday::Wednesday);
    }
    assert_eq!(Clock::new(24, 0), None);
    assert_eq!(Clock::new(23, 60), None);
    let clock = Clock::new(7, 9).expect("a time");
    assert_eq!((clock.hour(), clock.minute()), (7, 9));
}

#[test]
fn any_opens_at_once() {
    // Technique: boundary value -- the moment itself.
    let now = instant("2027-03-28T01:30:00Z");
    assert_eq!(Maintenance::Any.opening(now, &zone("Europe/Berlin")), now);
}

#[test]
fn a_window_the_clocks_jump_over_is_taken_once_at_the_jump() {
    // Technique: boundary values at Berlin's spring change of 2027 (03-28,
    // 02:00 CET to 03:00 CEST, 01:00 UTC); oracle: the window's definition
    // in civil time, a window the jump swallows being the minute of the
    // jump.
    let berlin = zone("Europe/Berlin");
    let swallowed = read("daily 02:00-03:00");
    let jump = instant("2027-03-28T01:00:00Z");
    assert_eq!(
        swallowed.opening(instant("2027-03-27T23:00:00Z"), &berlin),
        jump
    );
    // Open the one minute, then the next day's 02:00 CEST.
    let minute_on = instant("2027-03-28T01:00:59Z");
    assert_eq!(swallowed.opening(minute_on, &berlin), minute_on);
    assert_eq!(
        swallowed.opening(instant("2027-03-28T01:01:00Z"), &berlin),
        instant("2027-03-29T00:00:00Z")
    );
    // A window that opens in the gap opens at the jump, and stays open
    // until its closing time.
    let half = read("daily 02:30-04:00");
    assert_eq!(half.opening(instant("2027-03-28T00:00:00Z"), &berlin), jump);
    let inside = instant("2027-03-28T01:59:59Z");
    assert_eq!(half.opening(inside, &berlin), inside);
    assert_eq!(
        half.opening(instant("2027-03-28T02:00:00Z"), &berlin),
        instant("2027-03-29T00:30:00Z")
    );
}

#[test]
fn a_window_the_clocks_show_twice_is_taken_once_from_its_first_opening() {
    // Technique: boundary values at Berlin's autumn change of 2027 (10-31,
    // 03:00 CEST to 02:00 CET, 01:00 UTC): 02:00-03:00 is shown twice, and
    // the window is one interval from the first 02:00 to the first 03:00,
    // which is CET's.
    let berlin = zone("Europe/Berlin");
    let twice = read("daily 02:00-03:00");
    assert_eq!(
        twice.opening(instant("2027-10-30T22:00:00Z"), &berlin),
        instant("2027-10-31T00:00:00Z")
    );
    // The second showing of 02:30 lies inside the one interval.
    let second = instant("2027-10-31T01:30:00Z");
    assert_eq!(twice.opening(second, &berlin), second);
    let last = instant("2027-10-31T01:59:59Z");
    assert_eq!(twice.opening(last, &berlin), last);
    assert_eq!(
        twice.opening(instant("2027-10-31T02:00:00Z"), &berlin),
        instant("2027-11-01T01:00:00Z")
    );
    // Closing in the fold: at the first 02:30, CEST's; the second showing
    // is not opened again.
    let closing = read("daily 01:00-02:30");
    assert_eq!(
        closing.opening(instant("2027-10-31T00:30:00Z"), &berlin),
        instant("2027-11-01T00:00:00Z")
    );
}

#[test]
fn a_window_the_clocks_go_back_before_stays_open_after_they_show_its_opening_again() {
    // Technique: boundary values at Berlin's autumn change of 2027 (10-31,
    // 03:00 CEST to 02:00 CET, 01:00 UTC) for `daily 02:30-05:00`, the
    // review's case: open from 02:30 CEST (00:30 UTC); the clocks go back
    // to 02:00, before its opening time, which closes it until they show
    // 02:30 again (01:30 UTC), and it stays open until its first 05:00 (CET,
    // 04:00 UTC). Oracle: the window's definition in civil time, taken once
    // (the brief: a window that occurs twice is taken once, not cut short).
    let berlin = zone("Europe/Berlin");
    let late = read("daily 02:30-05:00");
    let before = instant("2027-10-31T00:59:59Z");
    assert_eq!(late.opening(before, &berlin), before);
    // 02:00-02:30 CET: outside, until 02:30 is shown again.
    assert_eq!(
        late.opening(instant("2027-10-31T01:00:00Z"), &berlin),
        instant("2027-10-31T01:30:00Z")
    );
    let again = instant("2027-10-31T01:30:00Z");
    assert_eq!(late.opening(again, &berlin), again);
    let last = instant("2027-10-31T03:59:59Z");
    assert_eq!(late.opening(last, &berlin), last);
    assert_eq!(
        late.opening(instant("2027-10-31T04:00:00Z"), &berlin),
        instant("2027-11-01T01:30:00Z")
    );
    let day = jiff::civil::date(2027, 10, 31);
    assert_eq!(
        windows(&late)[0].occurrence(day, &berlin),
        [
            (
                instant("2027-10-31T00:30:00Z"),
                instant("2027-10-31T01:00:00Z")
            ),
            (
                instant("2027-10-31T01:30:00Z"),
                instant("2027-10-31T04:00:00Z")
            ),
        ]
    );
    // A day it does not open on has no occurrence.
    let weekend = read("weekends 02:30-05:00");
    assert_eq!(
        windows(&weekend)[0].occurrence(jiff::civil::date(2027, 11, 1), &berlin),
        []
    );
}

/// The windows of `maintenance`; none of `any`.
fn windows(maintenance: &Maintenance) -> Vec<Window> {
    match maintenance {
        Maintenance::Windows(windows) => windows.clone(),
        Maintenance::Any => Vec::new(),
    }
}

#[test]
fn a_window_the_clocks_go_back_and_forward_in_is_open_only_where_they_show_its_hours() {
    // Technique: boundary values in a zone of the test's own whose clocks
    // go back an hour at 03:00 and forward an hour at 02:30, both on day
    // 100 (2027-04-10): `daily 02:50-04:00` opens at 02:50 before the
    // change back (01:50 UTC), is closed while the clock shows 02:00-02:30
    // (02:00-02:30 UTC), and opens again where it jumps to 03:30 (02:30
    // UTC), until its first 04:00 (03:00 UTC). Oracle: the window's
    // definition in civil time, [`in_a_window`].
    let zone = TimeZone::posix("STD0DST-1,J100/2:30,J100/3").expect("a zone");
    let window = read("daily 02:50-04:00");
    assert_eq!(
        windows(&window)[0].occurrence(jiff::civil::date(2027, 4, 10), &zone),
        [
            (
                instant("2027-04-10T01:50:00Z"),
                instant("2027-04-10T02:00:00Z")
            ),
            (
                instant("2027-04-10T02:30:00Z"),
                instant("2027-04-10T03:00:00Z")
            ),
        ]
    );
    let closed = instant("2027-04-10T02:15:00Z");
    assert!(!in_a_window(&window, closed, &zone));
    assert_eq!(
        window.opening(closed, &zone),
        instant("2027-04-10T02:30:00Z")
    );
    assert!(in_a_window(&window, instant("2027-04-10T02:30:00Z"), &zone));
}

/// Every minute from `after` until `opening`, none of which may lie in a
/// window by the oracle: the opening is the first moment that does.
fn first_by_the_oracle(
    maintenance: &Maintenance,
    after: Timestamp,
    opening: Timestamp,
    zone: &TimeZone,
) -> Option<Timestamp> {
    (after.as_second()..opening.as_second())
        .step_by(60)
        .map(|second| Timestamp::from_second(second).expect("in range"))
        .find(|moment| in_a_window(maintenance, *moment, zone))
}

#[test]
fn a_window_across_midnight_is_one_interval_opening_on_its_days() {
    // Technique: boundary values around midnight; the days are those it
    // opens on: `fri 23:00-01:00` is open early on Saturday, not on Friday.
    let utc = zone("UTC");
    let night = read("fri 23:00-01:00");
    // 2027-01-01 is a Friday.
    let early_friday = instant("2027-01-01T00:30:00Z");
    assert_eq!(
        night.opening(early_friday, &utc),
        instant("2027-01-01T23:00:00Z")
    );
    let early_saturday = instant("2027-01-02T00:59:59Z");
    assert_eq!(night.opening(early_saturday, &utc), early_saturday);
    assert_eq!(
        night.opening(instant("2027-01-02T01:00:00Z"), &utc),
        instant("2027-01-08T23:00:00Z")
    );
    // The earliest of several windows.
    let two = read("sun 10:00-11:00, sat 22:00-23:00");
    assert_eq!(
        two.opening(early_friday, &utc),
        instant("2027-01-02T22:00:00Z")
    );
}

/// The oracle: whether `moment` lies in a window of `maintenance` by the
/// window's definition in `zone`'s civil time -- its clock shows a time
/// between the opening and the closing one on a day the window opens on,
/// or the next day before the closing time of one across midnight, and has
/// not shown the closing time before: an occurrence is taken once -- or is
/// the minute of a jump that swallowed a window whole.
fn in_a_window(maintenance: &Maintenance, moment: Timestamp, zone: &TimeZone) -> bool {
    let Maintenance::Windows(windows) = maintenance else {
        return true;
    };
    let shown = zone.to_datetime(moment);
    let day = shown.date();
    windows.iter().any(|window| {
        let civil = [day.yesterday().ok(), Some(day)]
            .into_iter()
            .flatten()
            .filter(|opened| window.days.contains(opened.weekday()))
            .any(|opened| {
                let opens = opened.to_datetime(window.opens.time());
                let closing_day = if window.closes > window.opens {
                    Ok(opened)
                } else {
                    opened.tomorrow()
                };
                closing_day.is_ok_and(|closing_day| {
                    let closes = closing_day.to_datetime(window.closes.time());
                    opens <= shown && shown < closes && !shown_before(closes, moment, zone)
                })
            });
        civil || swallowed_at(*window, moment, zone)
    })
}

/// Whether `zone`'s clock showed `civil` or a later time in the three days
/// before `moment`: the clock rises between its changes, so the latest
/// time it showed is the one a second before `moment` or before a change.
fn shown_before(civil: DateTime, moment: Timestamp, zone: &TimeZone) -> bool {
    let second_before = |at: Timestamp| {
        zone.to_datetime(Timestamp::from_second(at.as_second() - 1).expect("in range"))
    };
    let since = moment.as_second() - 3 * 86_400;
    second_before(moment) >= civil
        || zone
            .preceding(moment)
            .take_while(|change| change.timestamp().as_second() > since)
            .any(|change| second_before(change.timestamp()) >= civil)
}

/// Whether `moment` is in the minute of a jump of `zone`'s clocks that
/// skipped a whole occurrence of `window`.
fn swallowed_at(window: Window, moment: Timestamp, zone: &TimeZone) -> bool {
    let Some(jump) = zone
        .preceding(Timestamp::from_second(moment.as_second() + 1).expect("in range"))
        .next()
    else {
        return false;
    };
    let since = moment.as_second() - jump.timestamp().as_second();
    let before: DateTime = zone
        .to_datetime(Timestamp::from_second(jump.timestamp().as_second() - 1).expect("in range"));
    let after = zone.to_datetime(jump.timestamp());
    // An occurrence opening on either side's day whose opening and closing
    // civil times both lie in what the clocks skipped.
    let skipped = [before.date(), after.date()].into_iter().any(|day| {
        let opens = day.to_datetime(window.opens.time());
        let closing_day = if window.closes > window.opens {
            Ok(day)
        } else {
            day.tomorrow()
        };
        window.days.contains(day.weekday())
            && before < opens
            && closing_day.is_ok_and(|closing| closing.to_datetime(window.closes.time()) <= after)
    });
    (0..SWALLOWED).contains(&since) && skipped
}

/// Every zone of the system's tz database.
fn zones() -> Vec<TimeZone> {
    jiff::tz::db()
        .available()
        .filter_map(|name| TimeZone::get(name.as_str()).ok())
        .collect()
}

/// A window, generated over every spelling of days and every clock time.
fn a_window() -> impl Strategy<Value = Window> {
    (0..7_i8, 0..7_i8, 0..24_u8, 0..60_u8, 0..24_u8, 0..60_u8)
        .prop_filter("open some time", |(_, _, h1, m1, h2, m2)| {
            (h1, m1) != (h2, m2)
        })
        .prop_map(|(first, last, h1, m1, h2, m2)| {
            let day = |offset| Weekday::from_monday_zero_offset(offset).expect("a day");
            Window {
                days: Days::spelled(day(first), day(last)),
                opens: Clock::new(h1, m1).expect("a time"),
                closes: Clock::new(h2, m2).expect("a time"),
            }
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_is_written_reads_back_as_itself(windows in proptest::collection::vec(a_window(), 1..4)) {
        // Technique: property (round trip); oracle: the reader is the
        // writer's inverse, on every value the type can hold.
        let maintenance = Maintenance::Windows(windows);
        let written = maintenance.to_string();
        prop_assert_eq!(read(&written), maintenance);
    }

    #[test]
    fn the_opening_lies_in_a_window_never_before_the_moment_and_within_a_week(
        windows in proptest::collection::vec(a_window(), 1..3),
        zone_index in 0..usize::MAX,
        seconds in 1_577_836_800_i64..2_208_988_800,
    ) {
        // Technique: property over every zone of the tz database and
        // instants of 2020 to 2040; oracle: the window's definition in
        // local civil time ([`in_a_window`]).
        let zones = zones();
        let zone = &zones[zone_index % zones.len()];
        let maintenance = Maintenance::Windows(windows);
        let after = Timestamp::from_second(seconds).expect("in range");
        let opening = maintenance.opening(after, zone);
        prop_assert!(opening >= after);
        prop_assert!(opening.as_second() - after.as_second() <= 8 * 86_400);
        prop_assert!(in_a_window(&maintenance, opening, zone), "{maintenance} {opening} in {zone:?}");
        // Minimal: no minute before it lies in a window by the oracle.
        let missed = first_by_the_oracle(&maintenance, after, opening, zone);
        prop_assert_eq!(missed, None, "{} opens at {} from {} in {:?}", maintenance, opening, after, zone);
        // Metamorphic: the opening of an opening is itself, and a later
        // moment opens no earlier.
        prop_assert_eq!(maintenance.opening(opening, zone), opening);
        let later = Timestamp::from_second(seconds + 3_600).expect("in range");
        prop_assert!(maintenance.opening(later, zone) >= opening);
    }
}

#[test]
fn around_every_change_of_every_zone_the_opening_lies_in_a_window() {
    // Technique: boundary values at each daylight-saving change of every
    // zone of the tz database from 2025 to 2030, a window opening at the
    // civil time just before each change, at it and just after it; oracle:
    // [`in_a_window`].
    let (from, until) = (
        instant("2025-01-01T00:00:00Z"),
        instant("2031-01-01T00:00:00Z"),
    );
    let mut changes = 0;
    for zone in zones() {
        for change in zone
            .following(from)
            .take_while(|change| change.timestamp() < until)
        {
            changes += 1;
            let at = change.timestamp();
            for shift in [-60_i64, 0, 30] {
                let shown = zone.to_datetime(
                    at.checked_add(jiff::SignedDuration::from_mins(shift))
                        .expect("in range"),
                );
                let hour = u8::try_from(shown.hour()).expect("an hour");
                let opens = Clock::new(hour, 0).expect("a time");
                let closes = Clock::new((hour + 1) % 24, 0).expect("a time");
                let day = Days::Range(shown.date().weekday(), shown.date().weekday());
                let maintenance = Maintenance::Windows(vec![Window {
                    days: day,
                    opens,
                    closes,
                }]);
                for step in -8_i64..8 {
                    let moment = at
                        .checked_add(jiff::SignedDuration::from_mins(step * 15))
                        .expect("in range");
                    let opening = maintenance.opening(moment, &zone);
                    assert!(opening >= moment);
                    assert!(
                        in_a_window(&maintenance, opening, &zone),
                        "{maintenance} from {moment}: {opening} in {zone:?}"
                    );
                    // Minimal around the change: no minute of the two hours
                    // after the moment, before the opening, lies in it.
                    let near = opening
                        .min(Timestamp::from_second(moment.as_second() + 7_200).expect("in range"));
                    assert_eq!(
                        first_by_the_oracle(&maintenance, moment, near, &zone),
                        None,
                        "{maintenance} from {moment}: {opening} in {zone:?}"
                    );
                }
            }
        }
    }
    // The database has its changes: the sweep is no empty loop.
    assert!(changes > 1_000, "{changes} changes");
}
