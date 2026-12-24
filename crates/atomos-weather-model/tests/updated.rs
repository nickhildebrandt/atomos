// SPDX-License-Identifier: GPL-3.0-or-later

//! "Updated ... ago.", row by row against GNOME Weather's
//! `formatUpdatedTime` (`src/app/city.ts:283-329`; the rows in
//! `tests/fixtures/updated/rows.tsv`), and for any two instants a message
//! of upstream's.

mod common;

use atomos_weather_model::text::{self, Text};
use atomos_weather_model::updated::updated;
use proptest::prelude::*;

use common::fixtures::{number, rows};
use common::forecasts::instant;

/// The rows of upstream's thresholds.
const ROWS: &str = include_str!("fixtures/updated/rows.tsv");

#[test]
fn every_row_is_said_as_upstream_says_it() {
    let rows = rows(ROWS, 3);
    assert_eq!(rows.len(), 14);
    let fetched = instant(1_797_816_664);
    for (line, row) in rows {
        let now = instant(1_797_816_664 + number::<i64>(line, row[1]));
        assert_eq!(
            updated(fetched, now).to_string(),
            row[2],
            "line {line} (city.ts:{})",
            row[0]
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_two_instants_give_one_of_upstream_s_messages(
        fetched in 0..4_000_000_000_i64,
        now in 0..4_000_000_000_i64,
    ) {
        let said = updated(instant(fetched), instant(now));
        let Text::Message { message, .. } = &said else {
            return Err(TestCaseError::fail("a message"));
        };
        prop_assert!(text::messages().contains(message));
        prop_assert!(said.to_string().starts_with("Updated "));
    }
}
