// SPDX-License-Identifier: Apache-2.0

//! A weekly time, a site's `hours` (decision 0084; research
//! `continuity-model.md` §2.2): the reader's partitions, its refusals, and
//! what a value read holds.
//!
//! The oracle is the grammar written in the reader's module documentation,
//! the shape of OpenStreetMap's `opening_hours` with whole English day
//! names: a window holds its days from its first time to its second, a
//! span that ends before it begins runs past midnight (OSM's reading of
//! `22:00-06:00`), `always` is the whole week, and one value has one form
//! (rules.md, S-VALUE-1). Counts of minutes are worked out by hand here.

use atomos_config::schema::weekly_time::{WEEK, WeeklyTime, read};
use proptest::prelude::*;

/// The minutes of an hour.
const HOUR: u32 = 60;

/// What `text` reads as, which the grammar takes.
fn read_as_weekly_time(text: &str) -> WeeklyTime {
    read(text).unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)))
}

/// Why `text` is refused, which the grammar refuses.
fn why_no_weekly_time(text: &str) -> String {
    match read(text) {
        Ok(hours) => panic!("{text:?} was taken as {hours}"),
        Err(error) => error.why,
    }
}

/// Technique: equivalence partitioning, the reserved word. Oracle: the
/// grammar -- `always` is the whole week, OSM's `24/7`.
#[test]
fn always_is_the_whole_week() {
    let always = read_as_weekly_time("always");
    assert!(always.is_always());
    assert_eq!(always.minutes().get(), WEEK);
    assert_eq!(WEEK, 7 * 24 * HOUR);
    assert_eq!(always, WeeklyTime::always());
    assert_eq!(always.to_string(), "always");
}

/// Technique: equivalence partitioning, one window of one day and of a
/// range of days. Oracle: the grammar; the hours counted by hand.
#[test]
fn a_single_window_holds_its_days_from_its_first_time_to_its_second() {
    for (text, minutes) in [
        ("monday 07:00-19:00", 12 * HOUR),
        ("monday-friday 07:00-19:00", 5 * 12 * HOUR),
        ("saturday 08:30-12:15", 3 * HOUR + 45),
        ("sunday 00:00-24:00", 24 * HOUR),
        ("wednesday 23:59-24:00", 1),
        ("thursday 09:00-17:00", 8 * HOUR),
    ] {
        let hours = read_as_weekly_time(text);
        assert!(!hours.is_always(), "{text}");
        assert_eq!(hours.minutes().get(), minutes, "{text}");
        assert_eq!(hours.to_string(), text);
    }
}

/// Technique: equivalence partitioning, several windows. Oracle: the
/// grammar -- windows joined by ", " add up; windows that meet without
/// sharing a minute are taken.
#[test]
fn several_windows_add_up() {
    for (text, minutes) in [
        (
            "monday-friday 07:00-19:00, saturday 08:00-12:00",
            5 * 12 * HOUR + 4 * HOUR,
        ),
        ("monday 08:00-12:00, monday 12:00-18:00", 10 * HOUR),
        (
            "saturday 10:00-14:00, monday-friday 09:00-17:00",
            4 * HOUR + 5 * 8 * HOUR,
        ),
    ] {
        assert_eq!(read_as_weekly_time(text).minutes().get(), minutes, "{text}");
    }
}

/// Technique: boundary value analysis at midnight and at the week's end.
/// Oracle: OSM's reading of a span that ends before it begins -- it runs
/// into the next day, past Sunday into Monday; a range of days runs
/// forward past Sunday too.
#[test]
fn a_span_past_midnight_and_a_range_past_sunday_run_on() {
    assert_eq!(
        read_as_weekly_time("monday 22:00-06:00").minutes().get(),
        8 * HOUR
    );
    assert_eq!(
        read_as_weekly_time("sunday 22:00-06:00").minutes().get(),
        8 * HOUR
    );
    assert_eq!(
        read_as_weekly_time("friday-monday 09:00-17:00")
            .minutes()
            .get(),
        4 * 8 * HOUR
    );
    // Sunday night's span reaches into Monday morning's, which a window of
    // Monday from 05:00 would share.
    assert!(why_no_weekly_time("sunday 22:00-06:00, monday 05:00-07:00").contains("share"));
    assert_eq!(
        read_as_weekly_time("sunday 22:00-06:00, monday 06:00-07:00")
            .minutes()
            .get(),
        9 * HOUR
    );
}

/// Technique: equivalence partitioning, windows that share minutes.
/// Oracle: rules.md S-CLASS-15, nothing is said twice -- refused, naming
/// both windows.
#[test]
fn overlapping_windows_are_refused_naming_both() {
    let why = why_no_weekly_time("monday-friday 07:00-19:00, wednesday 18:00-20:00");
    assert!(why.contains("\"monday-friday 07:00-19:00\""), "{why}");
    assert!(why.contains("\"wednesday 18:00-20:00\""), "{why}");
    assert!(why_no_weekly_time("monday 08:00-12:00, monday 08:00-12:00").contains("share"));
    assert!(why_no_weekly_time("monday 08:00-12:00, monday 11:59-13:00").contains("share"));
}

/// Technique: equivalence partitioning, the whole week said otherwise.
/// Oracle: rules.md S-VALUE-1 -- a value is written in its one form,
/// `always`.
#[test]
fn the_whole_week_in_windows_is_refused_for_always() {
    for text in [
        "monday-sunday 00:00-24:00",
        "tuesday-monday 00:00-24:00",
        "monday-friday 00:00-24:00, saturday-sunday 00:00-24:00",
        "monday-sunday 06:00-05:59, monday-sunday 05:59-06:00",
    ] {
        assert!(why_no_weekly_time(text).contains("`always`"), "{text}");
    }
}

/// Technique: equivalence partitioning, every malformed part. Oracle: the
/// grammar -- whole English day names in lower case, `HH:MM` on 24 hours,
/// `24:00` only as an end, ", " alone between windows, one space between
/// days and span, a range of two days, a span of some length.
#[test]
fn a_malformed_weekly_time_is_refused_saying_what_is_wrong() {
    for (text, said) in [
        ("", "no window"),
        ("monday", "no window"),
        ("Monday 07:00-19:00", "no day"),
        ("mo-fr 07:00-19:00", "no day"),
        ("mon 07:00-19:00", "no day"),
        ("monday 07:00", "no span"),
        ("monday 7:00-19:00", "no time of day"),
        ("monday 07:00-25:00", "no time of day"),
        ("monday 07:60-19:00", "no time of day"),
        ("monday 24:00-06:00", "no time of day"),
        ("monday 07:00-19:00 ", "no time of day"),
        ("monday  07:00-19:00", "no time of day"),
        ("monday 07:00-19:00,tuesday 07:00-19:00", "no time of day"),
        ("monday 07:00-19:00;tuesday 07:00-19:00", "no time of day"),
        ("monday 07:00-19:00, ", "no window"),
        ("monday-monday 07:00-19:00", "range of one day"),
        ("monday 07:00-07:00", "begins where it ends"),
        ("always, monday 07:00-19:00", "no window"),
        ("24/7", "no window"),
    ] {
        let why = why_no_weekly_time(text);
        assert!(why.contains(said), "{text:?}: {why}");
    }
}

/// Technique: equivalence partitioning. Oracle: the error says what a
/// weekly time is, as every value's reader says what it expected.
#[test]
fn a_refusal_says_what_a_weekly_time_is() {
    let error = read("weekdays").expect_err("no weekly time");
    assert!(error.to_string().contains(WeeklyTime::EXPECTED));
}

/// The days as the grammar writes them.
const DAYS: [&str; 7] = [
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];

/// One window: its days and its span, each from the grammar's alphabet.
fn windows() -> impl Strategy<Value = String> {
    (
        0_usize..7,
        0_usize..7,
        0_u32..24,
        0_u32..60,
        0_u32..=24,
        0_u32..60,
    )
        .prop_map(|(first, last, begins, begins_minute, ends, ends_minute)| {
            let days = if first == last {
                DAYS[first].to_owned()
            } else {
                format!("{}-{}", DAYS[first], DAYS[last])
            };
            let ends_minute = if ends == 24 { 0 } else { ends_minute };
            format!("{days} {begins:02}:{begins_minute:02}-{ends:02}:{ends_minute:02}")
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Technique: property. Oracle: the grammar -- a weekly time read is
    /// written as its text and reads back as itself, and it holds some of
    /// the week and never more than the whole.
    #[test]
    fn a_weekly_time_read_reads_back_as_itself(
        parts in proptest::collection::vec(windows(), 1..=4)
    ) {
        let text = parts.join(", ");
        if let Ok(hours) = read(&text) {
            prop_assert_eq!(hours.to_string(), text.clone());
            prop_assert_eq!(read(&hours.to_string()), Ok(hours.clone()));
            prop_assert!(hours.minutes().get() < WEEK);
            prop_assert!(!hours.is_always());
        }
    }

    /// Technique: property, metamorphic. Oracle: windows add up -- two
    /// windows taken together hold what each holds alone, summed.
    #[test]
    fn two_windows_hold_the_sum_of_each(first in windows(), second in windows()) {
        if let (Ok(one), Ok(other), Ok(both)) = (
            read(&first),
            read(&second),
            read(&format!("{first}, {second}")),
        ) {
            prop_assert_eq!(both.minutes().get(), one.minutes().get() + other.minutes().get());
        }
    }
}

/// Technique: equivalence partitioning, a value that is no text at all.
/// Oracle: serde's contract -- a reader handed another kind of value says
/// what it expected, here what a weekly time is.
#[test]
fn a_value_that_is_no_text_is_refused_saying_what_a_weekly_time_is() {
    use serde::Deserialize as _;
    use serde::de::IntoDeserializer as _;
    let number: serde::de::value::U32Deserializer<serde::de::value::Error> =
        5_u32.into_deserializer();
    let refused = WeeklyTime::deserialize(number).expect_err("a number is no weekly time");
    let said = atomos_error::said(&refused);
    assert!(said.contains(WeeklyTime::EXPECTED), "{said}");
}
