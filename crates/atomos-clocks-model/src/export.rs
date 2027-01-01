// SPDX-License-Identifier: GPL-3.0-or-later

//! A stopwatch's laps as text for other programs (the owner, 2026-12-20;
//! desktop-unification §5.2): Copy Laps puts a table on the clipboard, and
//! Export Laps writes a file. Upstream had neither.
//!
//! - **The table copied** ([`table`]) is tab-separated values, which a
//!   spreadsheet pastes as cells: a header row of the columns' headings in
//!   the person's language ([`HEADINGS`]), then a row a lap, the oldest
//!   first -- its number, its duration and the time counted at its end,
//!   each written `H:MM:SS.t` with the locale's decimal mark, for a person
//!   to read.
//! - **The file exported** ([`csv`]) is RFC 4180's comma-separated values,
//!   for programs: UTF-8, every record ended by CR LF, a header row
//!   `lap,lap seconds,total seconds` in English whatever the language, and
//!   seconds written with a `.` and three decimals, a millisecond, so that
//!   every program reads them the same in every locale. No field of it is
//!   ever quoted: it holds the header's fixed words and numbers alone, none
//!   with a comma, a quote or a line break.

use std::fmt::Write as _;
use std::time::Duration;

use atomos_gettext::Message;

use crate::stopwatch::Lap;
use crate::text::{LAP_COLUMN, LAP_TIME_COLUMN, TOTAL_COLUMN};

/// The headings of the table's columns, translated by the program.
pub const HEADINGS: [Message; 3] = [LAP_COLUMN, LAP_TIME_COLUMN, TOTAL_COLUMN];

/// The header of the file exported.
pub const CSV_HEADER: &str = "lap,lap seconds,total seconds";

/// The nanoseconds of a millisecond.
const MILLISECOND: u32 = 1_000_000;

/// The nanoseconds of a tenth of a second.
const TENTH: u32 = 100_000_000;

/// The laps as the table copied: the header row of `headings`, the
/// headings translated, then a row a lap, the oldest first, its times
/// written with the locale's `radix`, its decimal mark, as the program
/// reads it of the locale. A tab or a line break in a heading,
/// which would move a cell, is written as a space.
#[must_use]
pub fn table(laps: &[Lap], headings: [&str; 3], radix: char) -> String {
    let mut text = headings.map(cell).join("\t");
    text.push('\n');
    let mut total = Duration::ZERO;
    for lap in laps {
        total = total.saturating_add(lap.duration);
        let _ = writeln!(
            text,
            "{}\t{}\t{}",
            lap.index,
            clock(lap.duration, radix),
            clock(total, radix)
        );
    }
    text
}

/// The laps as the file exported, RFC 4180: the header, then a record a
/// lap, the oldest first, each ended by CR LF.
#[must_use]
pub fn csv(laps: &[Lap]) -> String {
    let mut text = format!("{CSV_HEADER}\r\n");
    let mut total = Duration::ZERO;
    for lap in laps {
        total = total.saturating_add(lap.duration);
        let _ = write!(
            text,
            "{},{},{}\r\n",
            lap.index,
            seconds(lap.duration),
            seconds(total)
        );
    }
    text
}

/// A time as a person reads it in the table: hours, minutes of two digits,
/// seconds of two digits, the mark and the tenth, cut, not rounded, as the
/// stopwatch counts it -- with ASCII colons, which a spreadsheet reads as a
/// duration, where the stopwatch's face (`atomos_time_notation::duration`)
/// writes the ratio sign, which none reads.
fn clock(span: Duration, radix: char) -> String {
    let seconds = span.as_secs();
    format!(
        "{}:{:02}:{:02}{radix}{}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60,
        span.subsec_nanos() / TENTH
    )
}

/// A span in seconds for a program: a `.` and three decimals, the
/// millisecond cut.
fn seconds(span: Duration) -> String {
    format!(
        "{}.{:03}",
        span.as_secs(),
        span.subsec_nanos() / MILLISECOND
    )
}

/// A text as one cell of the table: its tabs and line breaks spaces.
fn cell(text: &str) -> String {
    text.replace(['\t', '\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{CSV_HEADER, HEADINGS, clock, csv, seconds, table};
    use crate::stopwatch::Stopwatch;

    /// The laps of a stopwatch lapped after each span, in milliseconds.
    fn laps(spans: &[u64]) -> Vec<crate::stopwatch::Lap> {
        let mut stopwatch = Stopwatch::new();
        stopwatch.start(Duration::ZERO);
        let mut now = Duration::ZERO;
        for span in spans {
            now += Duration::from_millis(*span);
            let _ = stopwatch.lap(now);
        }
        stopwatch.laps().to_vec()
    }

    #[test]
    fn the_table_has_a_header_and_a_row_a_lap_oldest_first() {
        let copied = table(
            &laps(&[61_250, 3_599_999]),
            ["Runde", "Rundenzeit", "Gesamt"],
            ',',
        );
        assert_eq!(
            copied,
            "Runde\tRundenzeit\tGesamt\n\
             1\t0:01:01,2\t0:01:01,2\n\
             2\t0:59:59,9\t1:01:01,2\n"
        );
        assert_eq!(
            table(&[], ["Lap", "Lap time", "Total"], '.'),
            "Lap\tLap time\tTotal\n",
            "no laps, a header alone"
        );
    }

    #[test]
    fn a_tab_or_a_break_in_a_heading_moves_no_cell() {
        assert_eq!(
            table(&[], ["La\tp", "Lap\ntime", "To\rtal"], '.'),
            "La p\tLap time\tTo tal\n"
        );
        assert_eq!(
            clock(Duration::new(1, 500_000_000), '\u{66b}'),
            "0:00:01\u{66b}5"
        );
    }

    #[test]
    fn the_file_is_rfc_4180_with_milliseconds_and_a_point() {
        assert_eq!(
            csv(&laps(&[1, 61_250, 10])),
            "lap,lap seconds,total seconds\r\n\
             1,0.001,0.001\r\n\
             2,61.250,61.251\r\n\
             3,0.010,61.261\r\n"
        );
        assert_eq!(csv(&[]), format!("{CSV_HEADER}\r\n"));
        assert_eq!(seconds(Duration::new(5, 999_999_999)), "5.999", "cut");
    }

    #[test]
    fn the_headings_are_the_three_columns_in_english_without_a_catalogue() {
        let english: Vec<String> = HEADINGS
            .iter()
            .map(|heading| heading.english(None).to_owned())
            .collect();
        assert_eq!(english, ["Lap", "Lap time", "Total"]);
    }
}
