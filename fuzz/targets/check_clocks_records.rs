// SPDX-License-Identifier: GPL-3.0-or-later

//! The records of the atomos Clocks' alarms, timers and stopwatches, read
//! by `atomos-clocks-model` (CONTRIBUTING.md 7: every parser boundary;
//! rules R18.2): the input decoded as a record -- keys and typed values,
//! the encoding below -- through `record::alarm`, `record::timer` and
//! `record::stopwatch`: each refuses or reads, never panics, and what reads
//! is written and reads back equal -- a timer read and written at one
//! moment --; a stopwatch read holds no more laps than the limit, and the
//! moment it started exactly while it runs. The table of places and its
//! search are `read_places_table`'s.
//!
//! A record's encoding: entries one after the other, each a key byte (an
//! index into `KEYS`), a type byte (`% 4`: a string, a number, an array of
//! numbers, another type) and its payload: a string or a type string is a
//! length byte and that many bytes; a number is one byte, signed, or `0x7f`
//! and eight bytes little-endian; an array is a count byte (`% 16`) and as
//! many numbers.
//!
//! Checksums: none.

use atomos_clocks_model::Timestamp;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record::{self, Value};
use atomos_clocks_model::stopwatch::{LAP_LIMIT, State};

/// The keys an entry's first byte chooses from: every key of the three
/// records -- `colour` among them, which was a key of none before the
/// label colours (decision 0267) and keeps its index, so that the corpus's
/// entries keep their keys.
const KEYS: [&str; 21] = [
    "id",
    "name",
    "hour",
    "minute",
    "days",
    "ring-time",
    "snooze-minutes",
    "ring-minutes",
    "sound",
    "duration",
    "colour",
    "state",
    "counted",
    "started-boot",
    "started",
    "started-wall",
    "laps",
    "remaining",
    "ends-boot",
    "ends",
    "ends-wall",
];

/// The moment a timer is read and written at: a boot of its own, a day
/// into it, at the start of 2026.
fn now() -> Moment {
    Moment {
        boot: "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b".to_owned(),
        since_boot: std::time::Duration::from_secs(86_400),
        wall: Timestamp::from_second(1_767_225_600).unwrap_or(Timestamp::UNIX_EPOCH),
    }
}

/// The bytes of a run, read from the front.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    /// The next byte, if any.
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    /// The next `count` bytes, as many as there are.
    fn take(&mut self, count: usize) -> &[u8] {
        let (taken, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        taken
    }

    /// A number: one byte, signed, or `0x7f` and eight bytes.
    fn number(&mut self) -> Option<i64> {
        let first = self.byte()?;
        if first == 0x7f {
            let mut bytes = [0; 8];
            for (place, byte) in bytes.iter_mut().zip(self.take(8)) {
                *place = *byte;
            }
            Some(i64::from_le_bytes(bytes))
        } else {
            Some(i64::from(i8::from_le_bytes([first])))
        }
    }

    /// A text of a length byte and that many bytes.
    fn text(&mut self) -> Option<String> {
        let length = usize::from(self.byte()?);
        Some(String::from_utf8_lossy(self.take(length)).into_owned())
    }

    /// One entry of a record.
    fn entry(&mut self) -> Option<(String, Value)> {
        let key = KEYS[usize::from(self.byte()?) % KEYS.len()].to_owned();
        let value = match self.byte()? % 4 {
            0 => Value::Text(self.text()?),
            1 => Value::Integer(self.number()?),
            2 => {
                let count = self.byte()? % 16;
                Value::Integers((0..count).map_while(|_| self.number()).collect())
            }
            _ => Value::Other(self.text()?),
        };
        Some((key, value))
    }
}

/// One run: the input as a record of each kind.
fn exercise(data: &[u8]) {
    let mut bytes = Bytes(data);
    let mut entries = Vec::new();
    while let Some(entry) = bytes.entry() {
        entries.push(entry);
    }
    if let Ok(alarm) = record::alarm(&entries) {
        let again = record::alarm(&record::alarm_record(&alarm));
        assert_eq!(again.ok(), Some(alarm), "an alarm written reads back equal");
    }
    let now = now();
    if let Ok(timer) = record::timer(&entries, &now) {
        let again = record::timer(&record::timer_record(&timer, &now), &now);
        assert_eq!(again.ok(), Some(timer), "a timer written reads back equal");
    }
    if let Ok(named) = record::stopwatch(&entries) {
        assert!(named.kept.laps.len() <= LAP_LIMIT, "laps within the limit");
        assert_eq!(
            named.kept.started.is_some(),
            named.kept.state == State::Running,
            "a start exactly while it runs"
        );
        let again = record::stopwatch(&record::stopwatch_record(&named));
        assert_eq!(
            again.ok(),
            Some(named),
            "a stopwatch written reads back equal"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_clocks_records: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
