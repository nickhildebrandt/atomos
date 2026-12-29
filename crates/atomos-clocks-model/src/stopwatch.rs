// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/stopwatch-face.vala`, `src/stopwatch-lap.vala`,
//! `src/stopwatch-laps-row.vala`; ported to Rust over the time since boot, laps in whole
//! nanoseconds, several stopwatches kept across a restart.
//!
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
//!
//! Upstream kept one stopwatch, and lost it with the program (D22, issue
//! 427). Here a person keeps several ([`LIMIT`]), each with a name, and
//! each outlives a restart of the program or of the machine as a [`Kept`]
//! stopwatch: what it counted, and while it runs the moment it started on
//! both clocks ([`Moment`]), so that it counts on by the boot clock within
//! the boot and by the wall clock across a restart (decision 0138).

use std::cmp::Ordering;
use std::time::Duration;

use atomos_palette::Accent;

use crate::moment::Moment;
use crate::text::{LAP, Text};

/// The laps a stopwatch keeps at most: a bound on its memory (rules R4.6);
/// no lap is taken beyond it.
pub const LAP_LIMIT: usize = 10_000;

/// The stopwatches a person keeps at most: a bound on what the program
/// keeps and redraws, and on the file they are kept in -- each may hold
/// [`LAP_LIMIT`] laps -- far beyond the few a person times at once.
pub const LIMIT: usize = 100;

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

impl State {
    /// Every state, in the order a stopwatch goes through them.
    pub const ALL: [Self; 3] = [Self::Reset, Self::Running, Self::Stopped];

    /// The word a record keeps the state by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Running => "running",
            Self::Stopped => "stopped",
        }
    }

    /// The state of a word; none for a word no state has.
    #[must_use]
    pub(crate) fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }
}

/// A stopwatch as it is kept across a restart: a record of what it is,
/// which [`Stopwatch::kept`] makes and [`Stopwatch::restored`] counts on
/// from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Where it is.
    pub state: State,
    /// The time it counted before it last started; while it is stopped,
    /// all it counted.
    pub counted: Duration,
    /// The moment it last started, on both clocks, while it runs; none
    /// otherwise.
    pub started: Option<Moment>,
    /// Its laps' durations, the oldest first.
    pub laps: Vec<Duration>,
}

/// A person's stopwatch: what tells it from the others, its name, and the
/// stopwatch itself as it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The identifier that tells it from every other stopwatch, 32
    /// hexadecimal digits ([`crate::alarm::Identifiers`]).
    pub id: String,
    /// Its name, possibly empty.
    pub name: String,
    /// The colour of its name, if a person gave it one.
    pub colour: Option<Accent>,
    /// The stopwatch.
    pub kept: Kept,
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
            // Only a running stopwatch has a start, so that two stopwatches
            // alike are equal.
            self.started = Duration::ZERO;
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
        Some(self.push(duration))
    }

    /// Its laps, the oldest first.
    #[must_use]
    pub fn laps(&self) -> &[Lap] {
        &self.laps
    }

    /// The stopwatch as it is kept, read at `now`, the moment on both
    /// clocks whose time since boot the stopwatch has been counting by: a
    /// running one keeps the moment it last started, on the boot clock as
    /// it counted and on the wall clock as that moment was `now`'s, so that
    /// a wall clock set since does not move it.
    #[must_use]
    pub fn kept(&self, now: &Moment) -> Kept {
        let started = (self.state == State::Running).then(|| now.at(self.started));
        Kept {
            state: self.state,
            counted: self.counted,
            started,
            laps: self.laps.iter().map(|lap| lap.duration).collect(),
        }
    }

    /// The stopwatch `kept` describes, read again at `now`: its laps --
    /// [`LAP_LIMIT`] at most, their differences worked out anew -- and its
    /// time, which a running one counts on from the moment it started, by
    /// the boot clock within the boot it started in and by the wall clock
    /// across a restart, never below what it had counted ([`Moment::since`]).
    /// A running stopwatch kept without the moment it started is taken as
    /// stopped.
    #[must_use]
    pub fn restored(kept: &Kept, now: &Moment) -> Self {
        let mut stopwatch = Self {
            state: kept.state,
            counted: kept.counted,
            ..Self::default()
        };
        for duration in kept.laps.iter().take(LAP_LIMIT) {
            stopwatch.push(*duration);
        }
        match (&kept.started, kept.state) {
            (Some(started), State::Running) => {
                let carried = now.since(started);
                // What the boot clock cannot hold -- time before this boot --
                // is counted already.
                let before_boot = carried.saturating_sub(now.since_boot);
                stopwatch.counted = stopwatch.counted.saturating_add(before_boot);
                stopwatch.started = now.since_boot.saturating_sub(carried);
            }
            (None, State::Running) => stopwatch.state = State::Stopped,
            (_, State::Reset | State::Stopped) => {}
        }
        stopwatch
    }

    /// Adds a lap of `duration`, its difference to the one before worked
    /// out.
    fn push(&mut self, duration: Duration) -> Lap {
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
        lap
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

/// The fewest laps whose fastest and slowest are named: with two, the
/// difference each row shows already says which was faster.
pub const EXTREMES_FROM: usize = 3;

/// The fastest and the slowest of `laps`, the oldest first, by their
/// indexes there -- as Apple's stopwatch marks its best and worst lap
/// (new in the port, the owner, 2026-12-22): none for fewer than
/// [`EXTREMES_FROM`] laps, or for laps that all took as long. Of laps as
/// fast, or as slow, the earliest is named.
#[must_use]
pub fn extremes(laps: &[Duration]) -> Option<(usize, usize)> {
    if laps.len() < EXTREMES_FROM {
        return None;
    }
    let mut fastest = 0;
    let mut slowest = 0;
    for (index, lap) in laps.iter().enumerate().skip(1) {
        if *lap < laps[fastest] {
            fastest = index;
        }
        if *lap > laps[slowest] {
            slowest = index;
        }
    }
    (laps[fastest] != laps[slowest]).then_some((fastest, slowest))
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

    use jiff::Timestamp;

    use super::{
        Face, Kept, LAP_LIMIT, Lap, State, Stopwatch, delta_text, extremes, face, lap_label,
        lap_text,
    };
    use crate::moment::Moment;

    /// A boot's identity.
    const BOOT: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

    /// Another.
    const NEXT_BOOT: &str = "00000000-1111-2222-3333-444444444444";

    /// A moment of a boot: seconds since it, and seconds of the wall clock.
    fn moment(boot: &str, since_boot: u64, wall: i64) -> Moment {
        Moment {
            boot: boot.to_owned(),
            since_boot: Duration::from_secs(since_boot),
            wall: Timestamp::from_second(wall).unwrap_or(Timestamp::UNIX_EPOCH),
        }
    }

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
    fn a_state_is_kept_by_its_word() {
        for state in State::ALL {
            assert_eq!(State::of_word(state.word()), Some(state));
        }
        assert_eq!(State::ALL.map(State::word), ["reset", "running", "stopped"]);
        assert_eq!(State::of_word("paused"), None);
    }

    #[test]
    fn a_running_stopwatch_kept_counts_on_by_the_boot_clock_within_the_boot() {
        let mut stopwatch = Stopwatch::new();
        stopwatch.start(at(100_000));
        let _ = stopwatch.lap(at(130_000));
        let now = moment(BOOT, 160, 10_000);
        let kept = stopwatch.kept(&now);
        assert_eq!(
            kept,
            Kept {
                state: State::Running,
                counted: Duration::ZERO,
                started: Some(moment(BOOT, 100, 9_940)),
                laps: vec![at(30_000)],
            }
        );
        // The wall clock set back an hour: the boot clock counts on.
        let restored = Stopwatch::restored(&kept, &moment(BOOT, 200, 6_440));
        assert_eq!(restored.state(), State::Running);
        assert_eq!(restored.elapsed(at(200_000)), at(100_000));
        assert_eq!(
            restored, stopwatch,
            "restored in the same boot, it is as it was"
        );
    }

    #[test]
    fn a_running_stopwatch_kept_counts_on_by_the_wall_clock_across_a_restart() {
        let mut stopwatch = Stopwatch::new();
        stopwatch.start(at(0));
        stopwatch.stop(at(5_000));
        stopwatch.start(at(100_000));
        let kept = stopwatch.kept(&moment(BOOT, 160, 10_000));
        // The machine restarted; ten minutes later on the wall clock, twenty
        // seconds into the new boot.
        let now = moment(NEXT_BOOT, 20, 10_600);
        let restored = Stopwatch::restored(&kept, &now);
        assert_eq!(restored.elapsed(now.since_boot), at(5_000 + 660_000));
        assert_eq!(restored.elapsed(at(21_000)), at(5_000 + 661_000));
        // The clock set back across the restart: nothing more is counted,
        // and nothing taken away.
        let earlier = Stopwatch::restored(&kept, &moment(NEXT_BOOT, 20, 9_000));
        assert_eq!(earlier.elapsed(at(20_000)), at(5_000));
        // A start only seconds before a long boot is held on the boot clock.
        let soon = Stopwatch::restored(&kept, &moment(NEXT_BOOT, 3_600, 10_030));
        assert_eq!(soon.elapsed(at(3_600_000)), at(5_000 + 90_000));
    }

    #[test]
    fn a_kept_stopwatch_restores_its_laps_and_their_differences() {
        let kept = Kept {
            state: State::Stopped,
            counted: at(40_000),
            started: None,
            laps: vec![at(10_000), at(5_000), at(20_000)],
        };
        let restored = Stopwatch::restored(&kept, &moment(NEXT_BOOT, 1, 1));
        assert_eq!(restored.state(), State::Stopped);
        assert_eq!(restored.elapsed(at(99_000)), at(40_000));
        let deltas: Vec<_> = restored.laps().iter().map(|lap| lap.delta).collect();
        assert_eq!(
            deltas,
            [
                None,
                Some((Ordering::Less, at(5_000))),
                Some((Ordering::Greater, at(15_000)))
            ]
        );
        assert_eq!(restored.kept(&moment(NEXT_BOOT, 1, 1)), kept);
        let mut resumed = restored;
        resumed.start(at(1_000));
        let lap = resumed.lap(at(6_000));
        assert_eq!(
            lap.map(|lap| lap.duration),
            Some(at(10_000)),
            "after the 35 s lapped"
        );
    }

    #[test]
    fn a_kept_stopwatch_beyond_the_limits_is_bounded() {
        let many = Kept {
            state: State::Running,
            counted: Duration::ZERO,
            started: None,
            laps: vec![at(1); LAP_LIMIT + 5],
        };
        let restored = Stopwatch::restored(&many, &moment(BOOT, 1, 1));
        assert_eq!(restored.laps().len(), LAP_LIMIT);
        assert_eq!(
            restored.state(),
            State::Stopped,
            "running without the moment it started, it is taken as stopped"
        );
        let reset = Stopwatch::new().kept(&moment(BOOT, 1, 1));
        assert_eq!(
            Stopwatch::restored(&reset, &moment(BOOT, 9, 9)),
            Stopwatch::new()
        );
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

    #[test]
    fn the_fastest_and_the_slowest_lap_are_named_from_three_laps_on() {
        let laps = |seconds: &[u64]| -> Vec<Duration> {
            seconds.iter().copied().map(Duration::from_secs).collect()
        };
        assert_eq!(extremes(&[]), None);
        assert_eq!(
            extremes(&laps(&[3, 1])),
            None,
            "two laps say it by their difference"
        );
        assert_eq!(extremes(&laps(&[2, 1, 3])), Some((1, 2)));
        assert_eq!(extremes(&laps(&[5, 5, 5])), None, "all as fast");
        assert_eq!(
            extremes(&laps(&[4, 1, 7, 1, 7])),
            Some((1, 2)),
            "the earliest of equals"
        );
        assert_eq!(extremes(&laps(&[1, 2, 2])), Some((0, 1)));
    }
}
