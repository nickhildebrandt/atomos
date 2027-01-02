// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/timer.rs`; its times held as durations and never
//! below zero, its column the Shell's name, and its tests added.
//!
//! The `time` prefix's measurement: the wall-clock time a job took, and the
//! user and system processor times of the Shell and of its children, taken
//! as a snapshot before the job and again after it, the difference printed
//! as a table to standard error.
//!
//! The wall-clock time is read from [`Instant`], which is monotonic, so a
//! clock set while the job runs does not change it; the processor times
//! from `getrusage(2)` for the process and for its waited-for children. A
//! shell cannot take its own processor time alone: its builtins and
//! functions run in it, and the commands it starts run in children, so it
//! shows both.

use std::time::{Duration, Instant};

use nix::sys::resource::{Usage, UsageWho, getrusage};
use nix::sys::time::TimeVal;

use crate::eprintf;

/// The unit a time is shown in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// Minutes, from 900 seconds on.
    Minutes,
    /// Seconds, from 999,995 microseconds on (below, milliseconds keep the
    /// six-wide field).
    Seconds,
    /// Milliseconds, from 1,000 microseconds on.
    Millis,
    /// Microseconds.
    Micros,
}

/// The user and system processor times of a process, or of its children.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ProcessorTimes {
    /// The time spent in user mode.
    user: Duration,
    /// The time spent in the kernel on its behalf.
    system: Duration,
}

/// The times at one moment.
#[derive(Debug, Clone, Copy)]
struct TimerSnapshot {
    /// The moment.
    wall_time: Instant,
    /// The Shell's own processor times.
    shell: ProcessorTimes,
    /// The processor times of the Shell's children it waited for.
    children: ProcessorTimes,
}

/// Takes a snapshot of the times now; what is returned prints the times
/// passed since to standard error when it is dropped.
#[must_use]
pub fn push_timer() -> PrintElapsedOnDrop {
    PrintElapsedOnDrop {
        start: TimerSnapshot::take(),
    }
}

impl ProcessorTimes {
    /// The times `getrusage(2)` reports for `who`.
    fn of(who: UsageWho) -> Self {
        // POSIX: getrusage fails only for an unknown `who` (EINVAL) or a
        // pointer outside the process (EFAULT); nix passes neither, so a
        // failure is a broken assumption about the C library.
        let usage: Usage = getrusage(who).unwrap_or_else(|error| {
            unreachable!(
                "getrusage of a valid `who` into nix's own buffer failed with errno {}: {}",
                error as i32,
                error.desc()
            )
        });
        Self {
            user: duration(usage.user_time()),
            system: duration(usage.system_time()),
        }
    }

    /// The times spent from `earlier` to `self`, none less than zero: the
    /// kernel's figures may be a few microseconds old.
    fn since(self, earlier: Self) -> Self {
        Self {
            user: self.user.saturating_sub(earlier.user),
            system: self.system.saturating_sub(earlier.system),
        }
    }

    /// The larger of the two times.
    fn larger(self) -> Duration {
        self.user.max(self.system)
    }
}

/// A `timeval` as a duration; the kernel reports no negative time, and a
/// negative part would be taken as zero.
fn duration(time: TimeVal) -> Duration {
    let seconds = u64::try_from(time.tv_sec()).unwrap_or_default();
    let micros = u64::try_from(time.tv_usec()).unwrap_or_default();
    Duration::from_secs(seconds).saturating_add(Duration::from_micros(micros))
}

impl TimerSnapshot {
    /// The times now.
    fn take() -> Self {
        Self {
            shell: ProcessorTimes::of(UsageWho::RUSAGE_SELF),
            children: ProcessorTimes::of(UsageWho::RUSAGE_CHILDREN),
            wall_time: Instant::now(),
        }
    }

    /// The table of the times from `start` to `end`: the wall-clock time,
    /// and the user and system times, in total and of the Shell and of its
    /// children apart.
    fn table(start: &Self, end: &Self) -> String {
        let shell = end.shell.since(start.shell);
        let children = end.children.since(start.children);
        // An Instant is monotonic: the end is never before the start.
        let wall = end.wall_time.saturating_duration_since(start.wall_time);
        let total = ProcessorTimes {
            user: shell.user.saturating_add(children.user),
            system: shell.system.saturating_add(children.system),
        };

        let wall_unit = Unit::for_duration(wall);
        // The processor times of a column share one unit.
        let total_unit = Unit::for_duration(total.larger());
        let shell_unit = Unit::for_duration(shell.larger());
        let children_unit = Unit::for_duration(children.larger());

        let unit_width = wall_unit
            .short_name()
            .len()
            .max(total_unit.short_name().len());
        let wall_name = wall_unit.short_name();
        let total_name = total_unit.short_name();
        let shell_name = shell_unit.short_name();
        let children_name = children_unit.short_name();
        let shell_width = shell_name.len() + 7;
        let wall = wall_unit.convert(wall);
        let total_user = total_unit.convert(total.user);
        let total_system = total_unit.convert(total.system);
        let shell_user = shell_unit.convert(shell.user);
        let shell_system = shell_unit.convert(shell.system);
        let children_user = children_unit.convert(children.user);
        let children_system = children_unit.convert(children.system);

        format!(
            "\n________________________________________________________\
             \nExecuted in  {wall:6.2} {wall_name:<unit_width$}    {aosh:<shell_width$}  external\
             \n   usr time  {total_user:6.2} {total_name:<unit_width$}  {shell_user:6.2} {shell_name}  {children_user:6.2} {children_name}\
             \n   sys time  {total_system:6.2} {total_name:<unit_width$}  {shell_system:6.2} {shell_name}  {children_system:6.2} {children_name}\
             \n",
            aosh = "aosh",
        )
    }
}

/// Prints the times passed since it was made to standard error when it is
/// dropped: the `time` prefix's measurement of a job.
#[derive(Debug)]
pub struct PrintElapsedOnDrop {
    /// The times when the job began.
    start: TimerSnapshot,
}

impl Drop for PrintElapsedOnDrop {
    fn drop(&mut self) {
        let end = TimerSnapshot::take();
        // `time` is a decorator, not a builtin, so it has no stream of its
        // own: its table goes to the Shell's standard error, and a failed
        // write has nowhere to be said.
        eprintf!("%s\n", TimerSnapshot::table(&self.start, &end));
    }
}

impl Unit {
    /// The unit `time` is shown in.
    fn for_duration(time: Duration) -> Self {
        match time.as_micros() {
            900_000_001.. => Self::Minutes,
            // From here on, milliseconds would overflow the six-wide field.
            999_995.. => Self::Seconds,
            1000.. => Self::Millis,
            _ => Self::Micros,
        }
    }

    /// The unit's short name, in the detailed table.
    fn short_name(self) -> &'static str {
        match self {
            Self::Minutes => "mins",
            Self::Seconds => "secs",
            Self::Millis => "millis",
            Self::Micros => "micros",
        }
    }

    /// `time` in this unit.
    fn convert(self, time: Duration) -> f64 {
        let seconds = time.as_secs_f64();
        match self {
            Self::Minutes => seconds / 60.0,
            Self::Seconds => seconds,
            Self::Millis => seconds * 1e3,
            Self::Micros => seconds * 1e6,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use nix::sys::time::TimeVal;

    use super::{ProcessorTimes, TimerSnapshot, Unit, duration};

    /// A snapshot at `wall_time` with the processor times given in
    /// microseconds: the Shell's user and system, its children's.
    fn snapshot(wall_time: Instant, micros: [u64; 4]) -> TimerSnapshot {
        let [shell_user, shell_system, children_user, children_system] =
            micros.map(Duration::from_micros);
        TimerSnapshot {
            wall_time,
            shell: ProcessorTimes {
                user: shell_user,
                system: shell_system,
            },
            children: ProcessorTimes {
                user: children_user,
                system: children_system,
            },
        }
    }

    /// Verifies: REQ-SHELL-59. Technique: boundary. Oracle: specification.
    #[test]
    fn the_table_aligns_its_columns_whatever_their_units() {
        let start = snapshot(Instant::now(), [0; 4]);
        let mut end = snapshot(start.wall_time, [999_995, 999_994, 1000, 500]);
        end.wall_time = start.wall_time + Duration::from_micros(500);
        // (a) the columns align whatever their units; (b) a time that
        // would overflow the six-wide field takes the next unit; (c) a
        // column's unit is its larger time's.
        let expected = "
________________________________________________________
Executed in  500.00 micros    aosh         external
   usr time    1.00 secs      1.00 secs    1.00 millis
   sys time    1.00 secs      1.00 secs    0.50 millis
";
        assert_eq!(TimerSnapshot::table(&start, &end), expected);
    }

    /// Verifies: REQ-SHELL-59. Technique: boundary. Oracle: specification.
    #[test]
    fn each_unit_begins_where_the_smaller_one_would_overflow() {
        let unit = |micros| Unit::for_duration(Duration::from_micros(micros));
        assert_eq!(unit(0), Unit::Micros);
        assert_eq!(unit(999), Unit::Micros);
        assert_eq!(unit(1000), Unit::Millis);
        assert_eq!(unit(999_994), Unit::Millis);
        assert_eq!(unit(999_995), Unit::Seconds);
        assert_eq!(unit(900_000_000), Unit::Seconds);
        assert_eq!(unit(900_000_001), Unit::Minutes);
        assert!((Unit::Minutes.convert(Duration::from_secs(90)) - 1.5).abs() < f64::EPSILON);
        assert_eq!(Unit::Minutes.short_name(), "mins");
    }

    /// Verifies: REQ-SHELL-59. Technique: boundary. Oracle: specification.
    #[test]
    fn a_time_reported_lower_than_before_counts_as_zero() {
        let start = snapshot(Instant::now(), [10, 10, 10, 10]);
        let end = snapshot(start.wall_time, [5, 5, 5, 5]);
        let table = TimerSnapshot::table(&start, &end);
        assert_eq!(table.matches("  0.00 micros").count(), 7, "{table}");
        assert_eq!(duration(TimeVal::new(-1, -1)), Duration::ZERO);
        assert_eq!(
            duration(TimeVal::new(2, 5)),
            Duration::from_micros(2_000_005)
        );
    }

    /// Verifies: REQ-SHELL-59. Technique: partition. Oracle: observation.
    #[test]
    fn a_snapshot_reads_the_processor_times_the_kernel_reports() {
        let earlier = ProcessorTimes::of(nix::sys::resource::UsageWho::RUSAGE_SELF);
        // Spend processor time the kernel must account to this process.
        let mut sum = 0_u64;
        for value in 0..2_000_000_u64 {
            sum = std::hint::black_box(sum.wrapping_add(value));
        }
        let later = TimerSnapshot::take();
        assert!(later.shell.user + later.shell.system >= earlier.user + earlier.system);
        drop(super::push_timer());
    }
}
