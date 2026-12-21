// SPDX-License-Identifier: Apache-2.0

//! The machine's clock as the steerer changes it and `atomos-time wait`
//! reads it: `clock_adjtime(2)` on the wall clock, through atomos-syscall.
//!
//! What each change asks of the kernel is worked out by [`timex`], a pure
//! function its tests hold to the kernel's units -- the frequency in parts
//! per million scaled by 2^16, the error estimates in microseconds, a step
//! in nanoseconds (`ADJ_NANO`), the status word rewritten whole from the
//! one read before it. The one call that makes it needs `CAP_SYS_TIME`,
//! which no test of the workspace holds: the image's claims hold it on a
//! running machine, where the steerer is the one process that has it.

use atomos_syscall::Errno;
use atomos_syscall::time::{
    ClockId, Timespec, Timex, TimexModes, TimexStatus, clock_adjtime, clock_gettime,
};

use crate::steering::{Change, Kernel, Leap, Moment};

/// Nanoseconds in a second.
const NANOSECONDS: i64 = 1_000_000_000;

/// The kernel's unit of frequency per part per million: 2^16.
const SCALED_PPM: f64 = 65_536.0;

/// The status bits of the kernel's own discipline, which the controller
/// replaces.
const DISCIPLINE: TimexStatus = TimexStatus::PLL
    .union(TimexStatus::FLL)
    .union(TimexStatus::PPSFREQ)
    .union(TimexStatus::PPSTIME);

/// The status bits a [`Leap`] says.
const LEAP: TimexStatus = TimexStatus::UNSYNC
    .union(TimexStatus::INS)
    .union(TimexStatus::DEL);

/// The machine's wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct Clock;

impl Kernel for Clock {
    fn now(&mut self) -> Result<Moment, i32> {
        clock_gettime(ClockId::Realtime)
            .map(moment)
            .map_err(Errno::raw_os_error)
    }

    fn since_boot(&mut self) -> Result<i64, i32> {
        clock_gettime(ClockId::Boottime)
            .map(nanoseconds)
            .map_err(Errno::raw_os_error)
    }

    fn marked_synchronised(&mut self) -> Result<bool, i32> {
        synchronisation()
            .map(|(unsynchronised, _)| !unsynchronised)
            .map_err(Errno::raw_os_error)
    }

    fn suspended(&mut self) -> Result<i64, i32> {
        let since_boot = self.since_boot()?;
        let running = clock_gettime(ClockId::Monotonic)
            .map(nanoseconds)
            .map_err(Errno::raw_os_error)?;
        Ok(suspended_of(since_boot, running))
    }

    fn change(&mut self, change: Change) -> Result<(), i32> {
        let (_, current) = clock_adjtime(&Timex::READ).map_err(Errno::raw_os_error)?;
        timex(change, current.status)
            .iter()
            .try_for_each(|asked| clock_adjtime(asked).map(drop).map_err(Errno::raw_os_error))
    }
}

/// What the kernel says of the clock's synchronisation: whether it is
/// marked unsynchronised, and its maximum error in microseconds.
///
/// # Errors
///
/// The kernel's error, where it would not say.
pub fn synchronisation() -> Result<(bool, i64), Errno> {
    let (_, read) = clock_adjtime(&Timex::READ)?;
    Ok((read.status.contains(TimexStatus::UNSYNC), read.maxerror))
}

/// A time the kernel read, in nanoseconds.
const fn nanoseconds(time: Timespec) -> i64 {
    time.tv_sec
        .saturating_mul(NANOSECONDS)
        .saturating_add(time.tv_nsec)
}

/// The time suspended where the boot clock reads `since_boot` and the
/// monotonic clock, read after it, `running`: their difference, which the
/// moment between the two readings may make a little negative -- taken as
/// none.
const fn suspended_of(since_boot: i64, running: i64) -> i64 {
    let suspended = since_boot.saturating_sub(running);
    if suspended < 0 { 0 } else { suspended }
}

/// A time the kernel read, as a moment.
fn moment(time: Timespec) -> Moment {
    Moment {
        seconds: time.tv_sec,
        nanoseconds: u32::try_from(time.tv_nsec).unwrap_or(0),
    }
}

/// What `clock_adjtime(2)` is asked for `change`, call by call, where the
/// status word reads `status` now.
#[must_use]
pub fn timex(change: Change, status: TimexStatus) -> Vec<Timex> {
    let one = match change {
        Change::Frequency(fraction) => Timex {
            modes: TimexModes::FREQUENCY,
            // At most 500 parts per million times 2^16: 32,768,000.
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the steerer bounds the fraction to 500e-6, far inside an i64"
            )]
            freq: (fraction * 1e6 * SCALED_PPM).round() as i64,
            ..Timex::READ
        },
        Change::Step(nanoseconds) => Timex {
            modes: TimexModes::SETOFFSET,
            time: Timespec {
                tv_sec: nanoseconds.div_euclid(NANOSECONDS),
                tv_nsec: nanoseconds.rem_euclid(NANOSECONDS),
            },
            ..Timex::READ
        },
        Change::Errors { estimated, maximum } => Timex {
            modes: TimexModes::ESTERROR.union(TimexModes::MAXERROR),
            esterror: estimated,
            maxerror: maximum,
            ..Timex::READ
        },
        Change::Status(leap) => Timex {
            modes: TimexModes::STATUS,
            status: status.difference(LEAP).union(match leap {
                Leap::None => TimexStatus::empty(),
                Leap::Insert => TimexStatus::INS,
                Leap::Delete => TimexStatus::DEL,
                Leap::Unsynchronised => TimexStatus::UNSYNC,
            }),
            ..Timex::READ
        },
        // The kernel slews what its phase-locked loop still has to correct
        // whether the loop runs or not, and drops it only while the loop
        // runs (`ntp_update_offset`): the loop is run for the one call that
        // drops it, and then stopped with the rest of its discipline.
        Change::Release => {
            return vec![
                Timex {
                    modes: TimexModes::STATUS.union(TimexModes::OFFSET),
                    status: status.union(TimexStatus::PLL),
                    offset: 0,
                    ..Timex::READ
                },
                Timex {
                    modes: TimexModes::STATUS,
                    status: status.difference(DISCIPLINE),
                    ..Timex::READ
                },
            ];
        }
    };
    vec![one]
}

#[cfg(test)]
mod tests {
    use atomos_syscall::time::{Timespec, TimexModes, TimexStatus};

    use super::{Clock, moment, nanoseconds, suspended_of, synchronisation, timex};
    use crate::steering::{Change, Kernel, Leap, Moment};

    /// What `change` asks of the kernel, in the one call it is.
    fn only(change: Change, status: TimexStatus) -> atomos_syscall::time::Timex {
        let [one] = timex(change, status).try_into().expect("one call");
        one
    }

    #[test]
    fn a_frequency_is_scaled_parts_per_million() {
        let asked = only(Change::Frequency(500e-6), TimexStatus::empty());
        assert_eq!(asked.modes, TimexModes::FREQUENCY);
        assert_eq!(asked.freq, 32_768_000);
        assert_eq!(
            only(Change::Frequency(-1e-6), TimexStatus::empty()).freq,
            -65_536
        );
    }

    #[test]
    fn a_step_back_is_whole_seconds_back_and_nanoseconds_forward() {
        let asked = only(Change::Step(-1_500_000_000), TimexStatus::empty());
        assert_eq!(asked.modes, TimexModes::SETOFFSET);
        assert_eq!(
            asked.time,
            Timespec {
                tv_sec: -2,
                tv_nsec: 500_000_000
            }
        );
        assert_eq!(
            only(Change::Step(3_000_000_001), TimexStatus::empty()).time,
            Timespec {
                tv_sec: 3,
                tv_nsec: 1
            }
        );
    }

    #[test]
    fn errors_go_to_the_kernel_in_microseconds_as_given() {
        let asked = only(
            Change::Errors {
                estimated: 12,
                maximum: 2_000,
            },
            TimexStatus::empty(),
        );
        assert_eq!(asked.modes, TimexModes::ESTERROR | TimexModes::MAXERROR);
        assert_eq!((asked.esterror, asked.maxerror), (12, 2_000));
    }

    #[test]
    fn a_state_rewrites_the_leap_bits_and_keeps_the_rest() {
        let now = TimexStatus::UNSYNC | TimexStatus::DEL | TimexStatus::NANO;
        for (leap, bits) in [
            (Leap::None, TimexStatus::NANO),
            (Leap::Insert, TimexStatus::NANO | TimexStatus::INS),
            (Leap::Delete, TimexStatus::NANO | TimexStatus::DEL),
            (
                Leap::Unsynchronised,
                TimexStatus::NANO | TimexStatus::UNSYNC,
            ),
        ] {
            let asked = only(Change::Status(leap), now);
            assert_eq!(asked.modes, TimexModes::STATUS);
            assert_eq!(asked.status, bits, "{leap:?}");
        }
    }

    #[test]
    fn the_release_clears_the_kernel_s_own_discipline_alone() {
        let now = TimexStatus::PLL
            | TimexStatus::FLL
            | TimexStatus::PPSFREQ
            | TimexStatus::PPSTIME
            | TimexStatus::UNSYNC;
        let [dropped, released] = timex(Change::Release, now).try_into().expect("two calls");
        // The loop's offset dropped while it runs, then the loop stopped.
        assert_eq!(dropped.modes, TimexModes::STATUS | TimexModes::OFFSET);
        assert_eq!(dropped.offset, 0);
        assert!(dropped.status.contains(TimexStatus::PLL));
        assert_eq!(released.modes, TimexModes::STATUS);
        assert_eq!(released.status, TimexStatus::UNSYNC);
    }

    #[test]
    fn a_change_needs_the_capability_to_set_the_clock() {
        // The errors the kernel holds now, asked again: nothing moves even
        // where this process may set the clock. Without CAP_SYS_TIME -- a
        // test's lot -- the kernel refuses with EPERM.
        let (_, now) = atomos_syscall::time::clock_adjtime(&atomos_syscall::time::Timex::READ)
            .expect("the kernel says");
        let asked = Change::Errors {
            estimated: now.esterror,
            maximum: now.maxerror,
        };
        let status = std::fs::read_to_string("/proc/self/status").expect("the process's status");
        let effective = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|bits| u64::from_str_radix(bits.trim(), 16).ok())
            .expect("its effective capabilities");
        // CAP_SYS_TIME is capability 25.
        let privileged = effective & (1 << 25) != 0;
        let made = Clock.change(asked);
        if privileged {
            assert_eq!(made, Ok(()));
        } else {
            assert_eq!(made, Err(1), "EPERM");
        }
    }

    #[test]
    fn the_time_suspended_is_the_boot_clock_ahead_of_the_monotonic_one() {
        // An hour suspended.
        assert_eq!(
            suspended_of(7_200_000_000_000, 3_600_000_000_000),
            3_600_000_000_000
        );
        // Never suspended, read in the one moment.
        assert_eq!(suspended_of(5, 5), 0);
        // The monotonic clock read a moment after the boot clock: never
        // suspended, not a negative time.
        assert_eq!(suspended_of(5, 6), 0);
        assert_eq!(
            nanoseconds(Timespec {
                tv_sec: 2,
                tv_nsec: 5
            }),
            2_000_000_005
        );
    }

    #[test]
    fn the_machine_s_clocks_are_read_without_privilege() {
        let mut clock = Clock;
        let now = clock.now().expect("the wall clock reads");
        // After 2020, whatever this machine's clock says.
        assert!(now.seconds > 1_577_836_800, "{now:?}");
        let boot = clock.since_boot().expect("the boot clock reads");
        assert!(boot > 0);
        assert!(clock.since_boot().expect("again") >= boot);
        // The boot clock runs at least as long as the monotonic one, the
        // difference what the machine spent suspended.
        assert!(clock.suspended().expect("the clocks read") >= 0);
        let (unsynchronised, maximum_error) = synchronisation().expect("the kernel says");
        assert!(maximum_error >= 0);
        // Marked synchronised as the kernel says, read either side of it:
        // another daemon may mark this machine's clock in between.
        let marked = clock.marked_synchronised().expect("the kernel says");
        let (after, _) = synchronisation().expect("the kernel says again");
        assert!(marked != unsynchronised || marked != after);
        assert_eq!(
            moment(Timespec {
                tv_sec: 5,
                tv_nsec: -1
            }),
            Moment {
                seconds: 5,
                nanoseconds: 0
            }
        );
    }
}
