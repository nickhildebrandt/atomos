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
//! block's `expires`), and that day's first second ([`ENDS`]), worked out
//! by the configuration's reader that judged the day: the journal, which
//! every program links, reads a number and keeps no calendar of its own
//! (decision 0107). A process started on that day or after says its
//! normal detail; one that runs across it says its normal detail from the
//! first question after it: while the detail is debug, each question reads
//! the clock -- a debug line costs that, a normal one nothing more. A first
//! second that does not read is one that has passed. Where systemd sets the signal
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

/// The variable the build writes beside [`EXPIRES`]: the first second of
/// that day, in seconds since 1970 at UTC, which the process's detail is
/// judged against.
pub const ENDS: &str = "ATOMOS_DIAGNOSTICS_ENDS";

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
/// until its first second is read.
static ENDING: AtomicU64 = AtomicU64::new(u64::MAX);

/// The process's detail, read from its environment at the first question,
/// and ended by its day's first second ([`ENDS`]). Two threads that ask
/// first both read the same environment and store the same answer.
#[must_use]
pub fn process() -> Detail {
    held(
        (&PROCESS, &ENDING),
        || (std::env::var(SIGNAL).ok(), std::env::var(ENDS).ok()),
        SystemTime::now,
    )
}

/// The detail `cell` holds until the second `ends` holds, or, where it
/// holds none yet, the one the signal and the first second `read` asks,
/// stored there; judged at `now` while it is debug.
fn held(
    (cell, ends): (&AtomicU8, &AtomicU64),
    read: impl FnOnce() -> (Option<String>, Option<String>),
    now: impl FnOnce() -> SystemTime,
) -> Detail {
    // Ordering: Acquire -- pairs with the Release store of DEBUG below: a
    // thread that reads DEBUG reads the end stored before it.
    match cell.load(Ordering::Acquire) {
        NORMAL => return Detail::Normal,
        DEBUG => {}
        _ => {
            let (signal, first_second) = read();
            if Detail::of_signal(signal.as_deref()) == Detail::Normal {
                // Ordering: Relaxed -- NORMAL publishes nothing: a thread
                // that reads it reads nothing else.
                cell.store(NORMAL, Ordering::Relaxed);
                return Detail::Normal;
            }
            let end = first_second.map_or(Some(u64::MAX), |second| second.parse::<u64>().ok());
            // Ordering: Relaxed -- published by the Release store of DEBUG
            // that follows it.
            ends.store(end.unwrap_or(0), Ordering::Relaxed);
            // Ordering: Release -- publishes the end stored above to the
            // thread that reads DEBUG.
            cell.store(DEBUG, Ordering::Release);
        }
    }
    let seconds = now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    // Ordering: Relaxed -- the end was made visible by the Acquire load of
    // DEBUG above, or stored by this thread.
    if seconds >= ends.load(Ordering::Relaxed) {
        // Ordering: Relaxed -- NORMAL publishes nothing: a thread that reads
        // it reads nothing else.
        cell.store(NORMAL, Ordering::Relaxed);
        return Detail::Normal;
    }
    Detail::Debug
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

    use super::{Detail, UNREAD, enabled, held, process};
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
    /// across it, which stays normal after; a first second that does not
    /// read ends it at once, and none written -- systemd's own run after a
    /// failure -- never.
    #[test]
    fn raised_detail_ends_on_its_day_for_a_process_started_then_and_one_running_across_it() {
        // 2027-01-31's first second, as `date -u -d 2027-01-31 +%s` says.
        let day = 1_801_353_600;
        let raised = || (Some("1".to_owned()), Some(day.to_string()));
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
