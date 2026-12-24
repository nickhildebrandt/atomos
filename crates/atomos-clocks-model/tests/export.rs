// SPDX-License-Identifier: GPL-3.0-or-later

//! A stopwatch's laps exported: for any laps, the file is RFC 4180 as a
//! reader of the grammar's own, written here apart from the writer, reads
//! it -- every record of three fields, the header first, the numbers the
//! laps' to the millisecond, at the cuts where rounding would carry too;
//! the table copied has a row a lap, each of three cells.

use std::time::Duration;

use atomos_clocks_model::export::{CSV_HEADER, csv, table};
use atomos_clocks_model::stopwatch::{Lap, Stopwatch};
use proptest::prelude::*;

/// The laps of a stopwatch that took one of each of `durations`, in
/// nanoseconds.
fn laps(durations: &[u64]) -> Vec<Lap> {
    let mut stopwatch = Stopwatch::new();
    let mut now = Duration::ZERO;
    stopwatch.start(now);
    for duration in durations {
        now += Duration::from_nanos(*duration);
        let _ = stopwatch.lap(now);
    }
    stopwatch.laps().to_vec()
}

/// The records of an RFC 4180 file, each its fields: a field quoted or
/// not, a quote in a quoted field written twice, every record ended by
/// CR LF. None where the text breaks the grammar.
fn records(text: &str) -> Option<Vec<Vec<String>>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut characters = text.chars().peekable();
    let mut quoted = false;
    while let Some(character) = characters.next() {
        match (quoted, character) {
            (true, '"') if characters.peek() == Some(&'"') => {
                characters.next();
                field.push('"');
            }
            (true, '"') => quoted = false,
            (false, '"') if field.is_empty() => quoted = true,
            (false, ',') => record.push(std::mem::take(&mut field)),
            (false, '\r') => {
                if characters.next() != Some('\n') {
                    return None;
                }
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            (false, '"' | '\n') => return None,
            (_, other) => field.push(other),
        }
    }
    (!quoted && record.is_empty() && field.is_empty()).then_some(records)
}

/// Seconds as the file writes them, a millisecond's three decimals, read
/// back in milliseconds.
fn milliseconds(field: &str) -> Option<u128> {
    let (whole, part) = field.split_once('.')?;
    (part.len() == 3 && !whole.is_empty()).then_some(())?;
    Some(whole.parse::<u128>().ok()? * 1_000 + part.parse::<u128>().ok()?)
}

/// A span in milliseconds, cut, never rounded.
fn cut(span: Duration) -> u128 {
    span.as_millis()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_file_is_rfc_4180_with_a_record_a_lap(
        durations in proptest::collection::vec(0_u64..10_000_000_000_000, 0..30),
    ) {
        let laps = laps(&durations);
        let file = csv(&laps);
        let records = records(&file);
        prop_assert!(records.is_some(), "{file:?} is no RFC 4180");
        let records = records.unwrap_or_default();
        prop_assert_eq!(records.len(), laps.len() + 1);
        prop_assert_eq!(records[0].join(","), CSV_HEADER);
        let mut total = Duration::ZERO;
        for (lap, record) in laps.iter().zip(&records[1..]) {
            total += lap.duration;
            prop_assert_eq!(record.len(), 3);
            prop_assert_eq!(&record[0], &lap.index.to_string());
            prop_assert_eq!(milliseconds(&record[1]), Some(cut(lap.duration)));
            prop_assert_eq!(milliseconds(&record[2]), Some(cut(total)));
        }
    }

    #[test]
    fn the_table_copied_has_a_row_of_three_cells_a_lap(
        durations in proptest::collection::vec(0_u64..10_000_000_000_000, 0..30),
        heading in "\\PC{0,12}",
        radix in prop_oneof![Just('.'), Just(','), Just('\u{66b}')],
    ) {
        let laps = laps(&durations);
        let text = table(&laps, [&heading, "b", "c"], radix);
        let rows: Vec<&str> = text.lines().collect();
        prop_assert_eq!(rows.len(), laps.len() + 1);
        prop_assert!(text.ends_with('\n'));
        for (row, lap) in rows.iter().skip(1).zip(&laps) {
            let cells: Vec<&str> = row.split('\t').collect();
            prop_assert_eq!(cells.len(), 3);
            prop_assert_eq!(cells[0], lap.index.to_string());
            prop_assert!(cells[1].contains(radix) && cells[2].contains(radix));
        }
        prop_assert_eq!(rows[0].split('\t').count(), 3);
    }
}

#[test]
fn the_laps_file_holds_every_lap_at_the_cuts_where_rounding_would_carry() {
    // Laps from a nanosecond to past a day, one cut at the millisecond
    // where rounding would carry.
    let durations = [
        1,
        999_999,
        1_000_000,
        12_345_678_901,
        59_999_999_999,
        86_400_000_000_001,
        3_600_000_000_000,
    ];
    let laps = laps(&durations);
    let file = csv(&laps);
    let records = records(&file).unwrap_or_else(|| panic!("{file:?} is no RFC 4180"));
    assert_eq!(records.len(), laps.len() + 1);
    let mut total = Duration::ZERO;
    let mut expected = Vec::new();
    let mut read = Vec::new();
    for (lap, record) in laps.iter().zip(&records[1..]) {
        total += lap.duration;
        expected.push((
            lap.index.to_string(),
            Some(cut(lap.duration)),
            Some(cut(total)),
        ));
        read.push((
            record[0].clone(),
            milliseconds(&record[1]),
            milliseconds(&record[2]),
        ));
    }
    assert_eq!(read, expected);
}
