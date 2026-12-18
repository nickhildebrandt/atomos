// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatch and its laps: `Stopwatch.Face`'s state machine of
//! `src/stopwatch-face.vala:151-274`, the lap of
//! `src/stopwatch-lap.vala:23-31` and the lap row's text of
//! `src/stopwatch-laps-row.vala:23-88`.
//!
//! Upstream counted with `GLib.Timer`, on the monotonic clock, which stops
//! while the machine sleeps (F7); here the time since boot is handed in.
//! Laps were `double` seconds, written through `floor(d*100)/100` and
//! `(int)(r*10)`, which wrote 0.3 s as 2 (F21); here they are whole
//! nanoseconds, written to the tenth by integer division. And a lap's
//! difference to the one before was worked out by its row, from "the lap
//! before" fetched as the list's second item when the row was made, wrong
//! for every row the list made again (F20); here each lap keeps its own.

use std::cmp::Ordering;
use std::time::Duration;

use crate::text::{LAP, Text};

/// The laps a stopwatch keeps at most: a bound on its memory (rules R4.6);
/// no lap is taken beyond it.
pub const LAP_LIMIT: usize = 10_000;

/// The nanoseconds of a tenth of a second.
const TENTH: u32 = 100_000_000;

/// Where the stopwatch is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    /// At zero, with no laps.
    #[default]
    Reset,
    /// Counting.
    Running,
    /// Stopped part way, keeping its time and laps.
    Stopped,
}

/// A lap: its number, its duration and how it compares to the lap before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lap {
    /// Its number, from 1.
    pub index: u32,
    /// How long it took.
    pub duration: Duration,
    /// Against the lap before, where there is one: `Greater` for a slower
    /// lap (written `+`, styled as an error), `Less` for a faster one
    /// (written `-`, styled as the accent), `Equal` for one as fast
    /// (written `+`); and by how much.
    pub delta: Option<(Ordering, Duration)>,
}

/// A stopwatch over the time since boot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stopwatch {
    /// Where it is.
    state: State,
    /// The time counted before it last started.
    counted: Duration,
    /// The moment since boot it last started, while it runs.
    started: Duration,
    /// Its laps, the oldest first.
    laps: Vec<Lap>,
    /// The laps' durations together.
    lapped: Duration,
}

impl Stopwatch {
    /// A stopwatch at zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Where it is.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// Starts it at `now`, from zero or from where it stopped; a running
    /// stopwatch runs on.
    pub fn start(&mut self, now: Duration) {
        if self.state != State::Running {
            self.state = State::Running;
            self.started = now;
        }
    }

    /// Stops it at `now`, keeping its time and laps; one that does not run
    /// is left as it is.
    pub fn stop(&mut self, now: Duration) {
        if self.state == State::Running {
            self.counted = self.elapsed(now);
            self.state = State::Stopped;
        }
    }

    /// Back to zero, its laps cleared.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Takes a lap at `now`, while it runs and fewer than [`LAP_LIMIT`]
    /// laps are kept: the time since the lap before, or since the start.
    pub fn lap(&mut self, now: Duration) -> Option<Lap> {
        if self.state != State::Running || self.laps.len() >= LAP_LIMIT {
            return None;
        }
        let duration = self.elapsed(now).saturating_sub(self.lapped);
        let delta = self.laps.last().map(|before| {
            (
                duration.cmp(&before.duration),
                duration.abs_diff(before.duration),
            )
        });
        let lap = Lap {
            index: u32::try_from(self.laps.len() + 1).unwrap_or(u32::MAX),
            duration,
            delta,
        };
        self.laps.push(lap);
        self.lapped = self.lapped.saturating_add(duration);
        Some(lap)
    }

    /// Its laps, the oldest first.
    #[must_use]
    pub fn laps(&self) -> &[Lap] {
        &self.laps
    }

    /// The time it counted by `now`.
    #[must_use]
    pub fn elapsed(&self, now: Duration) -> Duration {
        match self.state {
            State::Running => self
                .counted
                .saturating_add(now.saturating_sub(self.started)),
            State::Reset | State::Stopped => self.counted,
        }
    }
}

/// What the stopwatch's face shows: hours, minutes, seconds and the tenth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Face {
    /// Whole hours.
    pub hours: u64,
    /// Minutes of the hour.
    pub minutes: u8,
    /// Seconds of the minute.
    pub seconds: u8,
    /// The tenth of the second, cut, not rounded.
    pub tenths: u8,
}

/// The face of a time counted.
#[must_use]
pub fn face(elapsed: Duration) -> Face {
    let seconds = elapsed.as_secs();
    let part = |value: u64| u8::try_from(value % 60).unwrap_or_default();
    Face {
        hours: seconds / 3600,
        minutes: part(seconds / 60),
        seconds: part(seconds),
        tenths: u8::try_from(elapsed.subsec_nanos() / TENTH).unwrap_or_default(),
    }
}

/// A lap's duration as its row writes it, upstream's `render_duration`:
/// hours, minutes and seconds of two digits each, a left-to-right mark and
/// the ratio sign between them, and the tenth after a point and a space.
#[must_use]
pub fn lap_text(duration: Duration) -> String {
    let face = face(duration);
    format!(
        "{:02}\u{200e} \u{2236} {:02}\u{200e} \u{2236} {:02}. {}",
        face.hours, face.minutes, face.seconds, face.tenths
    )
}

/// A lap's difference to the one before as its row writes it: `+ ` for a
/// slower or equal lap, `- ` for a faster one, then the duration.
#[must_use]
pub fn delta_text(delta: (Ordering, Duration)) -> String {
    let sign = match delta.0 {
        Ordering::Less => '-',
        Ordering::Equal | Ordering::Greater => '+',
    };
    format!("{sign} {}", lap_text(delta.1))
}

/// A lap's label, "Lap %i".
#[must_use]
pub fn lap_label(index: u32) -> Text {
    Text::with(LAP, vec![Text::Literal(index.to_string())])
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::time::Duration;

    use super::{Face, LAP_LIMIT, Lap, State, Stopwatch, delta_text, face, lap_label, lap_text};

    /// A moment since boot, in milliseconds.
    fn at(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    #[test]
    fn a_stopwatch_counts_stops_and_resumes() {
        let mut stopwatch = Stopwatch::new();
        assert_eq!(stopwatch.state(), State::Reset);
        assert_eq!(stopwatch.elapsed(at(5_000)), Duration::ZERO);
        stopwatch.stop(at(0));
        assert_eq!(
            stopwatch.state(),
            State::Reset,
            "a reset stopwatch does not stop"
        );
        stopwatch.start(at(1_000));
        stopwatch.start(at(2_000));
        assert_eq!(stopwatch.elapsed(at(3_000)), at(2_000));
        stopwatch.stop(at(3_000));
        assert_eq!(stopwatch.state(), State::Stopped);
        assert_eq!(stopwatch.elapsed(at(9_000)), at(2_000));
        stopwatch.start(at(10_000));
        assert_eq!(stopwatch.elapsed(at(10_500)), at(2_500));
        stopwatch.reset();
        assert_eq!(stopwatch, Stopwatch::new());
    }

    #[test]
    fn laps_keep_their_difference_to_the_one_before() {
        let mut stopwatch = Stopwatch::new();
        assert_eq!(stopwatch.lap(at(0)), None, "no lap while reset");
        stopwatch.start(at(0));
        assert_eq!(
            stopwatch.lap(at(2_000)),
            Some(Lap {
                index: 1,
                duration: at(2_000),
                delta: None
            })
        );
        let second = stopwatch.lap(at(3_500));
        assert_eq!(
            second.map(|lap| lap.delta),
            Some(Some((Ordering::Less, at(500))))
        );
        let third = stopwatch.lap(at(5_000));
        assert_eq!(
            third.map(|lap| lap.delta),
            Some(Some((Ordering::Equal, at(0))))
        );
        let fourth = stopwatch.lap(at(7_000));
        assert_eq!(
            fourth.map(|lap| lap.delta),
            Some(Some((Ordering::Greater, at(500))))
        );
        assert_eq!(stopwatch.laps().len(), 4);
        stopwatch.stop(at(8_000));
        assert_eq!(stopwatch.lap(at(9_000)), None, "no lap while stopped");
    }

    #[test]
    fn no_lap_is_taken_beyond_the_limit() {
        let mut stopwatch = Stopwatch::new();
        stopwatch.start(at(0));
        for millisecond in 0..LAP_LIMIT {
            assert!(
                stopwatch
                    .lap(at(u64::try_from(millisecond).unwrap_or_default()))
                    .is_some()
            );
        }
        assert_eq!(stopwatch.lap(at(20_000)), None);
        assert_eq!(stopwatch.laps().len(), LAP_LIMIT);
    }

    #[test]
    fn the_face_cuts_to_the_tenth() {
        assert_eq!(
            face(Duration::new(3_723, 999_999_999)),
            Face {
                hours: 1,
                minutes: 2,
                seconds: 3,
                tenths: 9
            }
        );
    }

    #[test]
    fn laps_are_written_as_upstream_writes_them() {
        assert_eq!(
            lap_text(at(300)),
            "00\u{200e} \u{2236} 00\u{200e} \u{2236} 00. 3",
            "0.3 s is 3 tenths, not 2 (F21)"
        );
        assert_eq!(
            delta_text((Ordering::Less, at(61_250))),
            "- 00\u{200e} \u{2236} 01\u{200e} \u{2236} 01. 2"
        );
        assert_eq!(
            delta_text((Ordering::Equal, at(0))),
            "+ 00\u{200e} \u{2236} 00\u{200e} \u{2236} 00. 0"
        );
        assert_eq!(lap_label(12).to_string(), "Lap 12");
    }
}
