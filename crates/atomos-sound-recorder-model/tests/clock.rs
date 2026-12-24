// SPDX-License-Identifier: GPL-3.0-or-later

//! The clock of a duration, held to upstream's `formatTime` row by row
//! (`tests/fixtures/clock/rows.tsv`), and to its fields for any duration.

use atomos_sound_recorder_model::clock::{Clock, SECOND};
use proptest::prelude::*;

/// The rows of the table: the nanoseconds and the markup.
fn clocks() -> Vec<(u64, String)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/clock/rows.tsv");
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('\t');
            let nanoseconds = fields
                .next()
                .and_then(|field| field.parse().ok())
                .unwrap_or_else(|| panic!("{line}: no nanoseconds"));
            let markup = fields
                .next()
                .unwrap_or_else(|| panic!("{line}: no markup"))
                .replace("\\u2236", "\u{2236}");
            (nanoseconds, markup)
        })
        .collect()
}

#[test]
fn every_row_of_upstream_s_clock_is_written_so() {
    let rows = clocks();
    assert_eq!(rows.len(), 13, "the table has its rows");
    for (nanoseconds, markup) in rows {
        assert_eq!(Clock::of(nanoseconds).markup(), markup, "{nanoseconds} ns");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_clock_s_fields_add_up_to_its_duration(nanoseconds in any::<u64>()) {
        let clock = Clock::of(nanoseconds);
        prop_assert!(clock.minutes < 60 && clock.seconds < 60 && clock.tenths < 10);
        let tenths = ((clock.hours * 60 + clock.minutes) * 60 + clock.seconds) * 10 + clock.tenths;
        prop_assert_eq!(tenths, nanoseconds / (SECOND / 10));
    }
}
