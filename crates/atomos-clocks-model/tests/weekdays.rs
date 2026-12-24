// SPDX-License-Identifier: GPL-3.0-or-later

//! The days an alarm repeats on, row by row against upstream's
//! `Weekdays.get_label` (`src/utils.vala:389-423`, the rows in
//! `tests/fixtures/weekdays/labels.tsv`), and every set of days written as
//! ISO 8601 numbers and read back.

mod common;

use atomos_clocks_model::Weekday;
use atomos_clocks_model::locale::Words;
use atomos_clocks_model::weekdays::Weekdays;
use proptest::prelude::*;

use common::fixtures::{number, rows};

/// The rows of upstream's labels.
const WEEKDAY_ROWS: &str = include_str!("fixtures/weekdays/labels.tsv");

#[test]
fn every_row_is_labelled_as_upstream_labels_it() {
    let rows = rows(WEEKDAY_ROWS, 4);
    assert_eq!(rows.len(), 13);
    for (line, row) in rows {
        let numbers: Vec<i64> = if row[1] == "-" {
            Vec::new()
        } else {
            row[1].split(',').map(|day| number(line, day)).collect()
        };
        let days = Weekdays::from_iso_numbers(&numbers)
            .unwrap_or_else(|error| panic!("line {line}: {}", atomos_error::said(&error)));
        let mut words = Words::english();
        words.first_weekday = Weekday::from_monday_one_offset(number(line, row[2]))
            .unwrap_or_else(|error| panic!("line {line}: {}", atomos_error::said(&error)));
        let expected = (row[3] != "-").then_some(row[3]);
        assert_eq!(
            days.label(&words).map(|text| text.to_string()).as_deref(),
            expected,
            "line {line} (utils.vala:{})",
            row[0]
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_set_reads_back_from_its_numbers(bits in 0_u8..128) {
        let days = Weekdays::from_iso_numbers(
            &(1..=7).filter(|day| bits & (1 << (day - 1)) != 0).collect::<Vec<i64>>(),
        );
        let days = days.unwrap_or_default();
        prop_assert_eq!(Weekdays::from_iso_numbers(&days.iso_numbers()).ok(), Some(days));
        prop_assert_eq!(days.iso_numbers().len(), usize::try_from(bits.count_ones()).unwrap_or_default());
        prop_assert_eq!(days.is_empty(), bits == 0);
        prop_assert_eq!(days.label(&Words::english()).is_none(), bits == 0);
    }

    #[test]
    fn a_number_outside_the_week_is_refused(numbers: Vec<i64>) {
        let valid = numbers.iter().all(|number| (1..=7).contains(number));
        prop_assert_eq!(Weekdays::from_iso_numbers(&numbers).is_ok(), valid);
    }
}
