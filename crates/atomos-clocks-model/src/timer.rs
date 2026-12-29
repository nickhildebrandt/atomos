// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-item.vala`, `src/timer-row.vala`, `src/timer-setup.vala`,
//! `data/ui/timer-setup.ui`; ported to Rust over the time since boot, waking only when it ends
//! or its text changes, the carry bounded.
//!
//! A countdown and its setup: `Timer.Item` of `src/timer-item.vala:23-215`,
//! the countdown's text of `src/timer-row.vala:168`, and the duration the
//! setup reads and carries (`Timer.Setup`, `src/timer-setup.vala:58-132`,
//! with the quick starts of `data/ui/timer-setup.ui:52-158`).
//!
//! Upstream counted a running timer with `GLib.Timer`, on the monotonic
//! clock, which stops while the machine sleeps (issues 283, 394), and polled
//! it every 100 ms, also with its window hidden (F8). Here a timer is a
//! state over the time since boot -- `CLOCK_BOOTTIME`, which goes on
//! through a sleep, handed in by the program -- and says when it ends
//! ([`Timer::deadline`]) and when its text next changes
//! ([`Timer::next_change`]), so that the program wakes for those alone (the
//! porting specification, section 9, F7 and F8). The setup's carry from
//! seconds and minutes into the larger fields is bounded at 99:59:59 where
//! upstream's `int.parse` overflowed (F25).

use std::cmp::Ordering;
use std::time::Duration;

use atomos_palette::Accent;

/// The longest timer, in seconds: 99:59:59, the setup's largest.
pub const MAXIMUM: u32 = 359_999;

/// The quick starts of the setup, in minutes, in upstream's order.
pub const QUICK_STARTS: [u32; 8] = [1, 2, 3, 5, 30, 15, 45, 60];

/// The largest hour the setup's hour field holds.
const MOST_HOURS: u64 = 99;

/// Where a timer is in its countdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    /// Set to its whole duration, not counting.
    #[default]
    Stopped,
    /// Counting down.
    Running,
    /// Stopped part way, keeping what remains.
    Paused,
}

impl State {
    /// Every state, in the order a timer goes through them.
    pub const ALL: [Self; 3] = [Self::Stopped, Self::Running, Self::Paused];

    /// The word a record keeps the state by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Paused => "paused",
        }
    }

    /// The state of a word; none for a word no state has.
    #[must_use]
    pub(crate) fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }
}

/// A timer's countdown, by the time since boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Progress {
    /// Not counting: what remains is the whole duration.
    #[default]
    Stopped,
    /// Counting down to the moment since boot it ends at.
    Running {
        /// The moment since boot the countdown reaches zero.
        deadline: Duration,
    },
    /// Stopped part way.
    Paused {
        /// What remained when it was paused.
        remaining: Duration,
    },
}

/// A timer: its identifier, its duration, its title and its countdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timer {
    /// The identifier that tells it from every other timer, 32 hexadecimal
    /// digits ([`crate::alarm::Identifiers`]).
    pub id: String,
    /// The whole countdown, in seconds, 1 to [`MAXIMUM`].
    pub duration: u32,
    /// The title a person gave it, possibly empty.
    pub name: String,
    /// The colour of its title, if a person gave it one.
    pub colour: Option<Accent>,
    /// Where its countdown is.
    pub progress: Progress,
}

impl Timer {
    /// A stopped timer of `id`, of a duration bounded to 1 second and
    /// [`MAXIMUM`].
    #[must_use]
    pub fn new(id: String, duration: u32, name: String) -> Self {
        Self {
            id,
            duration: duration.clamp(1, MAXIMUM),
            name,
            colour: None,
            progress: Progress::Stopped,
        }
    }

    /// Where it is in its countdown.
    #[must_use]
    pub fn state(&self) -> State {
        match self.progress {
            Progress::Stopped => State::Stopped,
            Progress::Running { .. } => State::Running,
            Progress::Paused { .. } => State::Paused,
        }
    }

    /// The whole duration.
    fn whole(&self) -> Duration {
        Duration::from_secs(u64::from(self.duration))
    }

    /// Starts it at `now`, from its whole duration or where it was paused;
    /// a running timer runs on.
    pub fn start(&mut self, now: Duration) {
        let remaining = match self.progress {
            Progress::Stopped => self.whole(),
            Progress::Paused { remaining } => remaining,
            Progress::Running { .. } => return,
        };
        self.progress = Progress::Running {
            deadline: now.saturating_add(remaining),
        };
    }

    /// Pauses it at `now`, keeping what remains; a timer that does not run
    /// is left as it is.
    pub fn pause(&mut self, now: Duration) {
        if let Progress::Running { deadline } = self.progress {
            self.progress = Progress::Paused {
                remaining: deadline.saturating_sub(now),
            };
        }
    }

    /// Stops it, set to its whole duration again.
    pub fn reset(&mut self) {
        self.progress = Progress::Stopped;
    }

    /// What remains at `now`: the whole duration while it is stopped.
    #[must_use]
    pub fn remaining(&self, now: Duration) -> Duration {
        match self.progress {
            Progress::Stopped => self.whole(),
            Progress::Running { deadline } => deadline.saturating_sub(now),
            Progress::Paused { remaining } => remaining,
        }
    }

    /// What remains at `now` as hours, minutes and seconds, rounded up to
    /// the whole second, as upstream's `Math.ceil` rounds it: a countdown
    /// shows 00:00:01 until it ends.
    #[must_use]
    pub fn countdown(&self, now: Duration) -> (u32, u8, u8) {
        let seconds = whole_seconds(self.remaining(now));
        let part = |value: u64| u8::try_from(value % 60).unwrap_or_default();
        (
            u32::try_from(seconds / 3600).unwrap_or(u32::MAX),
            part(seconds / 60),
            part(seconds),
        )
    }

    /// Whether it runs and nothing remains at `now`: it is to ring.
    #[must_use]
    pub fn ended(&self, now: Duration) -> bool {
        self.state() == State::Running && self.remaining(now).is_zero()
    }

    /// It rang: a running timer is stopped, set to its whole duration
    /// again, so that it cannot ring twice (F23).
    pub fn finish(&mut self) {
        if self.state() == State::Running {
            self.progress = Progress::Stopped;
        }
    }

    /// The moment since boot it ends at, while it runs.
    #[must_use]
    pub fn deadline(&self) -> Option<Duration> {
        match self.progress {
            Progress::Running { deadline } => Some(deadline),
            Progress::Stopped | Progress::Paused { .. } => None,
        }
    }

    /// While it runs, the moment since boot its countdown's text next
    /// changes -- when what remains falls to the next whole second below
    /// the one shown -- or its deadline, which comes first.
    #[must_use]
    pub fn next_change(&self, now: Duration) -> Option<Duration> {
        let deadline = self.deadline()?;
        let shown = whole_seconds(deadline.saturating_sub(now));
        Some(deadline.saturating_sub(Duration::from_secs(shown.saturating_sub(1))))
    }
}

/// A duration's seconds, rounded up.
fn whole_seconds(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() > 0)
}

/// The order of the timers' list (`Timer.Item.compare`): timers that run
/// or are paused first, by what remains at `now`; then stopped ones, by
/// their duration.
#[must_use]
pub fn ordering(a: &Timer, b: &Timer, now: Duration) -> Ordering {
    let stopped = |timer: &Timer| timer.state() == State::Stopped;
    match (stopped(a), stopped(b)) {
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a.remaining(now).cmp(&b.remaining(now)),
        (true, true) => a.duration.cmp(&b.duration),
    }
}

/// A countdown's text, upstream's `"%02i \u{2236} %02i \u{2236} %02i"`:
/// two digits at least for each, the ratio sign between them.
#[must_use]
pub fn countdown_text(hours: u32, minutes: u8, seconds: u8) -> String {
    format!("{hours:02} \u{2236} {minutes:02} \u{2236} {seconds:02}")
}

/// The duration the setup's fields hold, in seconds: a negative field,
/// typed on the way to a number, counts as 0, as upstream's `get_duration`
/// counts it; the sum is bounded to [`MAXIMUM`].
#[must_use]
pub fn setup_duration(hours: i64, minutes: i64, seconds: i64) -> u32 {
    let field = |value: i64| u64::try_from(value).unwrap_or(0);
    let total = field(hours)
        .saturating_mul(3600)
        .saturating_add(field(minutes).saturating_mul(60))
        .saturating_add(field(seconds));
    u32::try_from(total.min(u64::from(MAXIMUM))).unwrap_or(MAXIMUM)
}

/// The hours and minutes after `entered` minutes are typed into the minute
/// field (`input_minutes`): what is beyond 59 is carried into the hours,
/// which hold 99 at most.
#[must_use]
pub fn carry_minutes(hours: u32, entered: u64) -> (u32, u32) {
    let hours = if entered > 59 {
        carried(u64::from(hours), entered / 60)
    } else {
        hours
    };
    (hours, sixtieth(entered))
}

/// The hours, minutes and seconds after `entered` seconds are typed into
/// the second field (`input_seconds`): what is beyond 59 is carried into
/// the minutes, and what that makes beyond 59 into the hours, which hold 99
/// at most.
#[must_use]
pub fn carry_seconds(hours: u32, minutes: u32, entered: u64) -> (u32, u32, u32) {
    if entered <= 59 {
        return (hours, minutes, sixtieth(entered));
    }
    let minutes = u64::from(minutes).saturating_add(entered / 60);
    let hours = if minutes > 59 {
        carried(u64::from(hours), minutes / 60)
    } else {
        hours
    };
    (hours, sixtieth(minutes), sixtieth(entered))
}

/// Hours with more carried into them, 99 at most.
fn carried(hours: u64, more: u64) -> u32 {
    u32::try_from(hours.saturating_add(more).min(MOST_HOURS)).unwrap_or_default()
}

/// What is left of a count after its sixties are carried.
fn sixtieth(value: u64) -> u32 {
    u32::try_from(value % 60).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::time::Duration;

    use super::{
        MAXIMUM, Progress, State, Timer, carry_minutes, carry_seconds, countdown_text, ordering,
        setup_duration,
    };
    use crate::alarm::tests::new_id;

    /// A moment since boot, in milliseconds.
    fn at(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    #[test]
    fn a_timer_is_bounded_and_starts_stopped() {
        assert_eq!(Timer::new(new_id(), 0, String::new()).duration, 1);
        assert_eq!(
            Timer::new(new_id(), u32::MAX, String::new()).duration,
            MAXIMUM
        );
        let timer = Timer::new(new_id(), 90, "Tea".to_owned());
        assert_eq!(timer.state(), State::Stopped);
        assert_eq!(timer.remaining(at(5_000)), at(90_000));
        assert_eq!(timer.countdown(at(0)), (0, 1, 30));
        assert_eq!(timer.deadline(), None);
        assert_eq!(timer.next_change(at(0)), None);
    }

    #[test]
    fn every_timer_state_is_read_back_from_its_word_and_no_other_word_is() {
        for state in State::ALL {
            assert_eq!(State::of_word(state.word()), Some(state));
        }
        assert_eq!(State::of_word("reset"), None);
        assert_eq!(State::of_word("Running"), None);
    }

    #[test]
    fn a_timer_counts_down_pauses_and_ends() {
        let mut timer = Timer::new(new_id(), 3, String::new());
        timer.pause(at(0));
        assert_eq!(
            timer.state(),
            State::Stopped,
            "a stopped timer is not paused"
        );
        timer.start(at(1_000));
        timer.start(at(1_500));
        assert_eq!(timer.deadline(), Some(at(4_000)));
        assert_eq!(timer.countdown(at(1_500)), (0, 0, 3), "2.5 s show as 3");
        assert_eq!(timer.next_change(at(1_500)), Some(at(2_000)));
        assert_eq!(timer.next_change(at(2_000)), Some(at(3_000)));
        timer.pause(at(2_500));
        assert_eq!(
            timer.progress,
            Progress::Paused {
                remaining: at(1_500)
            }
        );
        assert_eq!(timer.deadline(), None);
        assert_eq!(timer.remaining(at(9_000)), at(1_500));
        timer.start(at(10_000));
        assert!(!timer.ended(at(11_499)));
        assert_eq!(timer.next_change(at(11_499)), Some(at(11_500)));
        assert!(timer.ended(at(11_500)));
        assert_eq!(
            timer.next_change(at(12_000)),
            Some(at(11_500)),
            "the deadline"
        );
        timer.finish();
        assert_eq!(timer.state(), State::Stopped);
        timer.finish();
        assert_eq!(
            timer.state(),
            State::Stopped,
            "a stopped timer rings no more"
        );
        timer.start(at(0));
        timer.reset();
        assert_eq!(timer.remaining(at(0)), at(3_000));
    }

    #[test]
    fn the_longest_countdown_shows_99_hours() {
        assert_eq!(
            Timer::new(new_id(), MAXIMUM, String::new()).countdown(at(0)),
            (99, 59, 59)
        );
    }

    #[test]
    fn running_timers_come_first_by_what_remains() {
        let now = at(0);
        let mut short = Timer::new(new_id(), 60, String::new());
        let mut long = Timer::new(new_id(), 120, String::new());
        let stopped = Timer::new(new_id(), 10, String::new());
        let other = Timer::new(new_id(), 20, String::new());
        assert_eq!(ordering(&stopped, &other, now), Ordering::Less);
        short.start(now);
        long.start(now);
        assert_eq!(ordering(&short, &long, now), Ordering::Less);
        assert_eq!(ordering(&stopped, &short, now), Ordering::Greater);
        assert_eq!(ordering(&short, &stopped, now), Ordering::Less);
        long.pause(at(60_000));
        assert_eq!(
            ordering(&long, &short, now),
            Ordering::Equal,
            "a minute kept against a minute to run"
        );
    }

    #[test]
    fn a_countdown_is_written_with_ratio_signs() {
        assert_eq!(countdown_text(1, 2, 3), "01 \u{2236} 02 \u{2236} 03");
        assert_eq!(countdown_text(100, 0, 0), "100 \u{2236} 00 \u{2236} 00");
    }

    #[test]
    fn the_setup_reads_its_fields_bounded() {
        assert_eq!(setup_duration(1, 2, 3), 3723);
        assert_eq!(setup_duration(-1, -5, 30), 30);
        assert_eq!(setup_duration(i64::MAX, i64::MAX, i64::MAX), MAXIMUM);
        assert_eq!(setup_duration(0, 0, 0), 0);
    }

    #[test]
    fn typed_minutes_and_seconds_carry_into_the_larger_fields() {
        assert_eq!(carry_minutes(1, 30), (1, 30));
        assert_eq!(carry_minutes(1, 150), (3, 30));
        assert_eq!(
            carry_minutes(98, u64::MAX),
            (99, u32::try_from(u64::MAX % 60).unwrap_or_default())
        );
        assert_eq!(carry_seconds(0, 0, 45), (0, 0, 45));
        assert_eq!(carry_seconds(0, 10, 125), (0, 12, 5));
        assert_eq!(carry_seconds(1, 59, 61), (2, 0, 1));
        assert_eq!(carry_seconds(99, 59, u64::MAX).0, 99);
    }
}
