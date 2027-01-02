// SPDX-License-Identifier: Apache-2.0

//! A date-time another writes (roadmap M3.422), as atomos's one reader of
//! one reads it: RFC 3339's form and RFC 9557's suffix after it. What reads
//! is held to the grammar's own bounds -- a second within the years 0000
//! to 9999 and a day either side for the offset, its nanosecond within the
//! second -- and to jiff's count of the same text where jiff reads it too;
//! what is refused names a character within the text.
//!
//! Checksums: none.

use atomos_timestamp::read;

/// The first second of 0000-01-01 in UTC less a day's offset, and the last
/// of 9999-12-31 with one: the bounds of any instant RFC 3339 writes.
const FIRST: i64 = -62_167_219_200 - 86_400;
const LAST: i64 = 253_402_300_799 + 86_400;

/// One run: read the input as a date-time.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match read(text) {
        Ok(read) => {
            assert!((FIRST..=LAST).contains(&read.seconds()), "{text}");
            assert!(read.nanosecond() < 1_000_000_000, "{text}");
            assert_eq!(read.has_suffix(), text.contains('['), "{text}");
            // A second the standard library and jiff both hold, jiff's held
            // at its last instant, never past it.
            let _ = read.system_time();
            assert!(read.timestamp() <= jiff::Timestamp::MAX);
            let _ = read.utc_date();
            // The second jiff's parser names, where it reads the text too:
            // the second at or before its instant, as `seconds` counts one
            // -- jiff's own `as_second` counts toward zero -- jiff reading a
            // leap second as the second's start, the reader as its end.
            if let Ok(theirs) = text.parse::<jiff::Timestamp>() {
                let floor = theirs.as_second() - i64::from(theirs.subsec_nanosecond() < 0);
                assert_eq!(read.seconds(), floor, "{text}");
            }
        }
        Err(refused) => {
            assert!(
                (1..=text.chars().count() + 1).contains(&refused.at()),
                "{text}: {refused}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
