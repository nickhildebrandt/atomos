// SPDX-License-Identifier: GPL-3.0-or-later

//! The time until an alarm rings, row by row against what upstream 51.0's
//! toast says through ICU in English (`src/alarm-face.vala:149-157`,
//! `src/utils.vala:85-90`, `src/cutils.c:115-137`; the rows in
//! `tests/fixtures/span/rows.tsv`), and for every span: a phrase of one,
//! two or three units, never empty.

mod common;

use atomos_clocks_model::SignedDuration;
use atomos_clocks_model::span::until;
use atomos_clocks_model::text::{THREE_UNITS, TWO_UNITS, Text};
use proptest::prelude::*;

use common::fixtures::{number, rows};
use common::moments::span;

/// The rows of ICU's English.
const SPAN_ROWS: &str = include_str!("fixtures/span/rows.tsv");

#[test]
fn every_row_is_said_as_icu_says_it() {
    let rows = rows(SPAN_ROWS, 3);
    assert_eq!(rows.len(), 15);
    for (line, row) in rows {
        assert_eq!(
            until(span(number(line, row[1]))).to_string(),
            row[2],
            "line {line} (alarm-face.vala:{})",
            row[0]
        );
    }
}

#[test]
fn units_are_joined_by_the_list_patterns() {
    let Text::Message {
        message, values, ..
    } = until(span(93_900))
    else {
        panic!("three units are a message");
    };
    assert_eq!(message, THREE_UNITS);
    assert_eq!(values.len(), 3);
    let Text::Message { message, .. } = until(span(3_660)) else {
        panic!("two units are a message");
    };
    assert_eq!(message, TWO_UNITS);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_span_is_one_to_three_units(seconds: i64, nanoseconds in 0..1_000_000_000_i32) {
        let said = until(SignedDuration::new(seconds, nanoseconds)).to_string();
        prop_assert!(!said.is_empty());
        prop_assert!(said.split(", ").count() <= 3);
        prop_assert!(said.ends_with("minute") || said.ends_with("minutes")
            || said.ends_with("hour") || said.ends_with("hours")
            || said.ends_with("day") || said.ends_with("days"));
    }
}
