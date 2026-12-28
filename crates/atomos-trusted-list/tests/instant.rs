// SPDX-License-Identifier: Apache-2.0

//! An instant read from XML Schema's `dateTime` as the lists write it, and
//! written as RFC 3339 in UTC.

use atomos_trusted_list::instant::{Instant, Malformed};
use proptest::prelude::*;

/// Verifies: REQ-SIGN-155. Technique: equivalence partitioning and
/// boundary values of the forms an instant is written in. Oracle: the
/// seconds since the epoch of each, as `date -u -d <text> +%s` gives them.
#[test]
fn an_instant_is_read_in_utc_from_each_form_the_lists_write() {
    for (text, seconds) in [
        ("1970-01-01T00:00:00Z", 0),
        ("2016-06-30T22:00:00Z", 1_467_324_000),
        ("2016-07-01T00:00:00+02:00", 1_467_324_000),
        ("2016-06-30T21:30:00-00:30", 1_467_324_000),
        ("2016-06-30T22:00:00.123Z", 1_467_324_000),
        ("2024-02-29T23:59:59Z", 1_709_251_199),
        ("2000-02-29T00:00:00Z", 951_782_400),
        ("1969-12-31T23:59:59Z", -1),
        ("2099-12-31T23:59:59+14:00", 4_102_394_399),
        ("0000-01-01T00:00:00Z", -62_167_219_200),
        ("0000-01-01T01:00:00+01:00", -62_167_219_200),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ] {
        assert_eq!(Instant::parsed(text), Ok(Instant(seconds)), "{text}");
    }
}

/// Verifies: REQ-SIGN-155. Technique: equivalence partitioning of what is
/// no instant. Oracle: XML Schema's `dateTime` and the calendar -- each
/// refused, its text said.
#[test]
fn what_is_no_instant_is_refused() {
    for text in [
        "",
        "2016-06-30",
        "2016-06-30T22:00:00",
        "2016-06-30 22:00:00Z",
        "2016/06/30T22:00:00Z",
        "2016-13-01T00:00:00Z",
        "2016-00-01T00:00:00Z",
        "2016-04-31T00:00:00Z",
        "2016-06-00T00:00:00Z",
        "2023-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2016-06-30T24:00:00Z",
        "2016-06-30T22:60:00Z",
        "2016-06-30T22:00:60Z",
        "2016-06-30T22:00:00.Z",
        "2016-06-30T22:00:00+15:00",
        "2016-06-30T22:00:00+14:01",
        "0000-01-01T00:00:00+01:00",
        "9999-12-31T23:59:59-00:01",
        "2016-06-30T22:00:00+02:60",
        "2016-06-30T22:00:00+0200",
        "2016-06-30T22:00:00z",
        "2016-06-30T22:00:\u{e4}0Z",
    ] {
        let refused = Instant::parsed(text).expect_err(text);
        assert_eq!(refused, Malformed(text.chars().take(40).collect()));
        assert!(
            atomos_error::said(&refused).contains("no instant"),
            "{text}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIGN-156. Technique: property-based testing over
    /// every instant of a year of four digits, the bounds included.
    /// Oracle: the round trip -- an instant written reads back as itself.
    #[test]
    fn an_instant_written_reads_back_as_itself(seconds in -62_167_219_200_i64..=253_402_300_799) {
        let instant = Instant(seconds);
        prop_assert_eq!(Instant::parsed(&instant.to_string()), Ok(instant));
    }

    /// Verifies: REQ-SIGN-155. Technique: property-based testing over any
    /// text. Oracle: the reader's contract -- an instant, which writes
    /// back as one that reads as itself, or a refusal that says the text.
    #[test]
    fn any_text_is_an_instant_or_refused(text in "\\PC{0,30}") {
        match Instant::parsed(&text) {
            Ok(instant) => prop_assert_eq!(Instant::parsed(&instant.to_string()), Ok(instant)),
            Err(refused) => prop_assert_eq!(refused, Malformed(text.chars().take(40).collect())),
        }
    }
}
