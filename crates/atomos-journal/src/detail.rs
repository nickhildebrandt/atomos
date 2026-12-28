// SPDX-License-Identifier: Apache-2.0

//! How much a process says: normal detail, or debug detail where systemd
//! tells it so -- the one gate every program of atomos says through
//! (decision 0352).
//!
//! **The one signal is systemd's.** systemd sets `DEBUG_INVOCATION=1` in a
//! service's environment where the service is to log at debug
//! (`systemd.exec(5)`, v257): for the run after a failure under
//! `RestartMode=debug`, and, on a machine whose image file raises the
//! detail of a component (`diagnostics.debug`), in every unit of that
//! component, which the unit builder writes. A child inherits it, so a
//! helper of a debugged program is debugged too. A program reads it once,
//! at its first entry, and holds the answer in one atomic the gate loads
//! relaxed: a debug line whose level is off costs a load and a branch,
//! below one cycle (measurement 0351), and its fields are not made
//! ([`crate::debug`]). Nothing raises it while the process runs: the
//! detail of a machine is raised by an image built, tested and rolled out
//! (D-20261224-1421).
//!
//! **And it ends on its day.** Where the image raises it, the build writes
//! the day the raised detail ends beside the signal ([`EXPIRES`], the
//! block's `expires`). A process started on that day or after says its
//! normal detail; one that runs across it says its normal detail from the
//! first question after it: while the detail is debug, each question reads
//! the clock -- a debug line costs that, a normal one nothing more. A day
//! that does not read is one that has ended. Where systemd sets the signal
//! itself, for a run after a failure, no day is written, and the run's
//! detail ends with it.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Priority;

/// The variable systemd sets for a service that is to log at debug.
pub const SIGNAL: &str = "DEBUG_INVOCATION";

/// The variable the build writes beside [`SIGNAL`] where the image raises a
/// component's detail: the day it ends, `YYYY-MM-DD`, in UTC.
pub const EXPIRES: &str = "ATOMOS_DIAGNOSTICS_EXPIRES";

/// How much a process says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Detail {
    /// What somebody needs the morning after: every priority but debug.
    #[default]
    Normal,
    /// Every priority, debug too: what whoever looks for a fault needs.
    Debug,
}

impl Detail {
    /// The detail the value of [`SIGNAL`] asks, read as systemd reads a
    /// truth (`parse_boolean()`: `1`, `yes`, `y`, `true`, `t` or `on`, in
    /// any case): debug where it is one, normal where it is anything else
    /// or not set.
    #[must_use]
    pub fn of_signal(value: Option<&str>) -> Self {
        let truth = value.is_some_and(|value| {
            ["1", "yes", "y", "true", "t", "on"]
                .iter()
                .any(|word| value.eq_ignore_ascii_case(word))
        });
        if truth { Self::Debug } else { Self::Normal }
    }

    /// Whether an entry at `priority` is said at this detail.
    #[must_use]
    pub fn admits(self, priority: Priority) -> bool {
        priority < crate::DEBUG || self == Self::Debug
    }
}

/// The process's detail, not yet read.
const UNREAD: u8 = 0;
/// [`Detail::Normal`], read.
const NORMAL: u8 = 1;
/// [`Detail::Debug`], read.
const DEBUG: u8 = 2;

/// The process's detail: [`UNREAD`] until its first question.
static PROCESS: AtomicU8 = AtomicU8::new(UNREAD);

/// When the process's debug detail ends, in seconds since the epoch: never,
/// until a day is read.
static ENDS: AtomicU64 = AtomicU64::new(u64::MAX);

/// The process's detail, read from its environment at the first question,
/// and ended by its day ([`EXPIRES`]). Two threads that ask first both read
/// the same environment and store the same answer.
#[must_use]
pub fn process() -> Detail {
    held(
        (&PROCESS, &ENDS),
        || (std::env::var(SIGNAL).ok(), std::env::var(EXPIRES).ok()),
        SystemTime::now,
    )
}

/// The detail `cell` holds until the second `ends` holds, or, where it
/// holds none yet, the one the signal and the day `read` asks, stored
/// there; judged at `now` while it is debug.
fn held(
    (cell, ends): (&AtomicU8, &AtomicU64),
    read: impl FnOnce() -> (Option<String>, Option<String>),
    now: impl FnOnce() -> SystemTime,
) -> Detail {
    match cell.load(Ordering::Relaxed) {
        NORMAL => return Detail::Normal,
        DEBUG => {}
        _ => {
            let (signal, expires) = read();
            if Detail::of_signal(signal.as_deref()) == Detail::Normal {
                cell.store(NORMAL, Ordering::Relaxed);
                return Detail::Normal;
            }
            let end = expires.map_or(Some(u64::MAX), |day| start_of(&day));
            ends.store(end.unwrap_or(0), Ordering::Relaxed);
            cell.store(DEBUG, Ordering::Relaxed);
        }
    }
    let seconds = now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    if seconds >= ends.load(Ordering::Relaxed) {
        cell.store(NORMAL, Ordering::Relaxed);
        return Detail::Normal;
    }
    Detail::Debug
}

/// The first second of `day`, `YYYY-MM-DD` in UTC, since the epoch; none
/// where it is no day of the calendar from 1970 on.
fn start_of(day: &str) -> Option<u64> {
    let digits = |text: &str, width: usize| {
        (text.len() == width && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    let mut parts = day.split('-');
    let (year, month, date) = (
        digits(parts.next()?, 4)?,
        digits(parts.next()?, 2)?,
        digits(parts.next()?, 2)?,
    );
    if parts.next().is_some() || year < 1970 || !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let months = usize::try_from(month - 1).ok()?;
    if date == 0 || date > *lengths.get(months)? {
        return None;
    }
    // Days before the year, from 1970: 365 each, and a day for each leap
    // year among them (Gregorian: every fourth, but not the hundredth
    // unless the four hundredth).
    let leaps = |before: u64| before / 4 - before / 100 + before / 400;
    let days = (year - 1970) * 365 + leaps(year - 1) - leaps(1969)
        + lengths.iter().take(months).sum::<u64>()
        + (date - 1);
    Some(days * 86_400)
}

/// Whether the process says an entry at `priority`: every priority but
/// debug always, debug where systemd asked for it.
#[must_use]
pub fn enabled(priority: Priority) -> bool {
    process().admits(priority)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU8, AtomicU64};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{Detail, UNREAD, enabled, held, process, start_of};
    use crate::Priority;

    /// A fresh process's cells: unread, and never ending.
    fn cells() -> (AtomicU8, AtomicU64) {
        (AtomicU8::new(UNREAD), AtomicU64::new(u64::MAX))
    }

    /// The moment `seconds` after the epoch.
    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    /// systemd's truths, in any case, and everything else (equivalence
    /// partition: each truth, a falsehood, a word that is none, empty, not
    /// set; oracle: systemd's `parse_boolean()`).
    #[test]
    fn the_signal_asks_debug_where_systemd_reads_it_as_true() {
        for truth in ["1", "yes", "y", "true", "t", "on", "YES", "On"] {
            assert_eq!(Detail::of_signal(Some(truth)), Detail::Debug, "{truth}");
        }
        for other in ["0", "no", "false", "off", "2", "debug", "", " 1"] {
            assert_eq!(Detail::of_signal(Some(other)), Detail::Normal, "{other}");
        }
        assert_eq!(Detail::of_signal(None), Detail::Normal);
    }

    /// Every priority against every detail: normal admits all but debug,
    /// debug admits all.
    #[test]
    fn every_priority_but_debug_is_said_at_normal_detail_and_every_one_at_debug() {
        for priority in Priority::ALL {
            assert_eq!(
                Detail::Normal.admits(priority),
                priority != crate::DEBUG,
                "{priority:?}"
            );
            assert!(Detail::Debug.admits(priority), "{priority:?}");
        }
    }

    /// Read once, and held: the second question is answered by the atomic,
    /// whatever the environment says by then (both details).
    #[test]
    fn a_detail_is_read_once_and_held() {
        for (signal, then, detail) in [("1", "0", Detail::Debug), ("0", "1", Detail::Normal)] {
            let (cell, ends) = cells();
            let read = |value: &str| {
                let value = value.to_owned();
                move || (Some(value), None)
            };
            assert_eq!(held((&cell, &ends), read(signal), SystemTime::now), detail);
            assert_eq!(held((&cell, &ends), read(then), SystemTime::now), detail);
        }
    }

    /// Verifies: decision 0352 (the coordinator's ruling on the review's
    /// finding 4). Technique: boundary-value-analysis. Oracle: specification.
    ///
    /// Raised until its day: debug the last second before it, normal from
    /// its first -- for a process started on it, and for one that runs
    /// across it, which stays normal after; a day that does not read ends
    /// it at once, and none written -- systemd's own run after a failure --
    /// never.
    #[test]
    fn raised_detail_ends_on_its_day_for_a_process_started_then_and_one_running_across_it() {
        let day = start_of("2027-01-31").expect("a day");
        assert_eq!(day, 1_801_353_600);
        let raised = || (Some("1".to_owned()), Some("2027-01-31".to_owned()));
        for (now, detail) in [(day - 1, Detail::Debug), (day, Detail::Normal)] {
            let (cell, ends) = cells();
            assert_eq!(held((&cell, &ends), raised, || at(now)), detail, "{now}");
        }
        let (cell, ends) = cells();
        assert_eq!(held((&cell, &ends), raised, || at(day - 60)), Detail::Debug);
        assert_eq!(held((&cell, &ends), raised, || at(day - 1)), Detail::Debug);
        assert_eq!(held((&cell, &ends), raised, || at(day + 1)), Detail::Normal);
        assert_eq!(
            held((&cell, &ends), raised, || at(day - 60)),
            Detail::Normal
        );
        let (cell, ends) = cells();
        let unread = || (Some("1".to_owned()), Some("someday".to_owned()));
        assert_eq!(held((&cell, &ends), unread, || at(0)), Detail::Normal);
        let (cell, ends) = cells();
        let undated = || (Some("1".to_owned()), None);
        assert_eq!(
            held((&cell, &ends), undated, || at(day * 100)),
            Detail::Debug
        );
    }

    /// The first second of a day, against `date +%s` of the same day
    /// (oracle: GNU date): the epoch, a leap day, the turn of a century and
    /// of 2400; and every text that is no day, refused.
    #[test]
    fn a_day_starts_at_its_first_second_in_utc() {
        for (day, seconds) in [
            ("1970-01-01", 0),
            ("2000-02-29", 951_782_400),
            ("2024-03-01", 1_709_251_200),
            ("2100-03-01", 4_107_542_400),
            ("2400-02-29", 13_574_563_200),
        ] {
            assert_eq!(start_of(day), Some(seconds), "{day}");
        }
        for other in [
            "1969-12-31",
            "2027-02-29",
            "2100-02-29",
            "2027-13-01",
            "2027-00-10",
            "2027-01-00",
            "2027-1-31",
            "27-01-31",
            "2027-01-31-1",
            "2027/01/31",
            "",
        ] {
            assert_eq!(start_of(other), None, "{other}");
        }
    }

    /// The process's own, as its environment says -- the tests' driver
    /// sets no signal -- asked twice, the second time from the atomic.
    #[test]
    fn the_process_s_detail_is_its_environment_s_read_once() {
        let detail = Detail::of_signal(std::env::var(super::SIGNAL).ok().as_deref());
        assert_eq!(process(), detail);
        assert_eq!(process(), detail);
        for priority in Priority::ALL {
            assert_eq!(enabled(priority), detail.admits(priority), "{priority:?}");
        }
    }
}
