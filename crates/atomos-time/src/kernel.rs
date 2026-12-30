// SPDX-License-Identifier: Apache-2.0

//! The machine's clock as the steerer changes it and the synchronising
//! process reads it: `clock_adjtime(2)` on the wall clock, through
//! atomos-syscall.
//!
//! What each change asks of the kernel is worked out by [`timex`], a pure
//! function its tests hold to the kernel's units -- the frequency in parts
//! per million scaled by 2^16, the error estimates in microseconds, a step
//! in nanoseconds (`ADJ_NANO`), the status word rewritten whole from the
//! one read before it. The one call that makes it needs `CAP_SYS_TIME`,
//! which no test of the workspace holds: the image's claims hold it on a
//! running machine, where the steerer is the one process that has it.

use atomos_syscall::time::{
    ClockId, Timespec, Timex, TimexModes, TimexStatus, clock_adjtime, clock_gettime,
};
use atomos_syscall_process::Errno;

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

/// The machine's wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct Clock;

impl Kernel for Clock {
    fn now(&mut self) -> Result<Moment, i32> {
        clock_gettime(ClockId::Realtime)
            .map(moment)
            .map_err(Errno::raw_os_error)
    }

    fn marked_synchronised(&mut self) -> Result<bool, i32> {
        synchronisation()
            .map(|(unsynchronised, _)| !unsynchronised)
            .map_err(Errno::raw_os_error)
    }

    fn boottime(&mut self) -> Result<i64, i32> {
        clock_gettime(ClockId::Boottime)
            .map(|time| moment(time).nanoseconds_since_1970())
            .map_err(Errno::raw_os_error)
    }

    fn change(&mut self, change: Change) -> Result<(), i32> {
        let (_, current) = clock_adjtime(&Timex::READ).map_err(Errno::raw_os_error)?;
        timex(change, current.status)
            .iter()
            .try_for_each(|asked| clock_adjtime(asked).map(drop).map_err(Errno::raw_os_error))
    }
}

/// What the kernel says of the clock's synchronisation -- `clock_adjtime(2)`
/// on the wall clock, read and never changed: whether it is marked
/// unsynchronised, and its maximum error in microseconds. The synchronising
/// process's own reading, which it says the clock synchronised by beside
/// the quorum (decision 0207); every other program learns how the clock
/// stands from the time service's interface ([`atomos_time_interface`]).
///
/// # Errors
///
/// The kernel's error, where it would not say.
pub fn synchronisation() -> Result<(bool, i64), Errno> {
    let (_, read) = clock_adjtime(&Timex::READ)?;
    Ok((read.status.contains(TimexStatus::UNSYNC), read.maxerror))
}

impl crate::program::Clocks for Clock {
    fn synchronisation(&mut self) -> Result<(bool, i64), Errno> {
        synchronisation()
    }

    fn reading(&mut self) -> Result<crate::program::Reading, Errno> {
        let realtime = clock_gettime(ClockId::Realtime)?;
        let monotonic = clock_gettime(ClockId::Monotonic)?;
        Ok(crate::program::Reading {
            realtime: microseconds(realtime),
            monotonic: microseconds(monotonic),
        })
    }
}

/// A time the kernel read, in microseconds; none before its clock's start.
fn microseconds(time: Timespec) -> u64 {
    u64::try_from(time.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000_000)
        .saturating_add(u64::try_from(time.tv_nsec).unwrap_or(0) / 1_000)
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
        Change::Status(leap) => Timex::marking(
            status,
            match leap {
                Leap::None => TimexStatus::empty(),
                Leap::Insert => TimexStatus::INS,
                Leap::Delete => TimexStatus::DEL,
                Leap::Unsynchronised => TimexStatus::UNSYNC,
            },
        ),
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

    use super::{Clock, moment, synchronisation, timex};
    use crate::steering::{Change, Kernel, Leap, Moment};

    /// What `change` asks of the kernel, in the one call it is.
    fn only(change: Change, status: TimexStatus) -> atomos_syscall::time::Timex {
        let [one] = timex(change, status).try_into().expect("one call");
        one
    }

    /// Verifies: REQ-TIME-189. Technique: boundary, partition. Oracle: specification.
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

    /// Verifies: REQ-TIME-189. Technique: boundary, partition. Oracle: specification.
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

    /// Verifies: REQ-TIME-189. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-TIME-162. Technique: decision-table. Oracle: specification.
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

    /// Verifies: REQ-TIME-188. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-TIME-161. Technique: fault-injection. Oracle: observation.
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

    /// Verifies: REQ-TIME-24. Technique: partition. Oracle: observation.
    #[test]
    fn the_machine_s_clocks_are_read_without_privilege() {
        let mut clock = Clock;
        let now = clock.now().expect("the wall clock reads");
        // After 2020, whatever this machine's clock says.
        assert!(now.seconds > 1_577_836_800, "{now:?}");
        // The boot's time, which the steerer's hold runs on: since the
        // boot, and never back.
        let booted = clock.boottime().expect("the boot's time reads");
        assert!(booted > 0, "{booted}");
        assert!(clock.boottime().is_ok_and(|again| again >= booted));
        let (unsynchronised, maximum_error) = synchronisation().expect("the kernel says");
        assert!(maximum_error >= 0);
        // Marked synchronised as the kernel says, read either side of it:
        // another daemon may mark this machine's clock in between.
        let marked = clock.marked_synchronised().expect("the kernel says");
        let (after, _) = synchronisation().expect("the kernel says again");
        assert!(marked != unsynchronised || marked != after);
        // The retention asks the same through the clocks it is handed, the
        // machine's this one.
        let (handed, handed_error) =
            crate::program::Clocks::synchronisation(&mut clock).expect("the kernel says");
        let (last, _) = synchronisation().expect("the kernel says once more");
        assert!(handed == after || handed == last);
        assert!(handed_error >= 0);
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

    /// Verifies: REQ-TIME-24. Technique: scenario, fault-injection. Oracle: specification.
    ///
    /// Scenario: what the synchronising process does with the kernel's
    /// discipline of the clock as it starts (`synchronise`): the frequency
    /// correction read (`synchronise::frequency`), the mark and the maximum
    /// error read (`synchronisation`), the wall clock read. Fault injected:
    /// `CAP_SYS_TIME` taken out of one thread's effective, permitted and
    /// inheritable sets -- as the unit's empty `CapabilityBoundingSet=`
    /// leaves the process none -- and out of no other thread's. Judged by
    /// the row: every read is answered, and every change the steerer makes,
    /// asked of the kernel by that thread itself, is refused with `EPERM`:
    /// `SystemCallFilter=@clock` without `ProtectClock=` lets
    /// `clock_adjtime(2)` through, and the missing capability alone refuses
    /// it. The changes are asked only once the thread is seen to lack the
    /// capability, and with the kernel's own values where they have one (a
    /// step of nought), so that nothing would move even where it was not.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test thread without CAP_SYS_TIME: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
    )]
    fn a_thread_without_the_capability_reads_the_clock_s_discipline_and_sets_none_of_it() {
        use atomos_syscall::thread::{
            CapabilitySet, CapabilitySets, capabilities, set_capabilities,
        };
        use atomos_syscall::time::{Timex, clock_adjtime};

        let (held, read, refused) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let sets = capabilities().expect("the thread's capabilities");
                    set_capabilities(CapabilitySets {
                        effective: sets.effective.difference(CapabilitySet::SYS_TIME),
                        permitted: sets.permitted.difference(CapabilitySet::SYS_TIME),
                        inheritable: sets.inheritable.difference(CapabilitySet::SYS_TIME),
                    })
                    .expect("the capability taken away");
                    let held = capabilities().expect("the thread's capabilities again");
                    let mut clock = Clock;
                    let fraction = crate::synchronise::frequency();
                    let discipline = clock_adjtime(&Timex::READ).map(|(_, now)| now);
                    let read = [
                        discipline.is_ok(),
                        synchronisation().is_ok(),
                        clock.marked_synchronised().is_ok(),
                        clock.now().is_ok(),
                    ];
                    let refused = (!held.effective.contains(CapabilitySet::SYS_TIME)).then(|| {
                        let now = discipline.expect("the kernel says");
                        let leap = if now.status.contains(TimexStatus::UNSYNC) {
                            Leap::Unsynchronised
                        } else if now.status.contains(TimexStatus::INS) {
                            Leap::Insert
                        } else if now.status.contains(TimexStatus::DEL) {
                            Leap::Delete
                        } else {
                            Leap::None
                        };
                        [
                            Change::Frequency(fraction),
                            Change::Step(0),
                            Change::Errors {
                                estimated: now.esterror,
                                maximum: now.maxerror,
                            },
                            Change::Status(leap),
                            Change::Release,
                        ]
                        .map(|change| clock.change(change))
                    });
                    (held, read, refused)
                })
                .join()
                .expect("the thread ends")
        });
        assert!(
            !held.effective.contains(CapabilitySet::SYS_TIME),
            "{held:?}"
        );
        assert!(
            !held.permitted.contains(CapabilitySet::SYS_TIME),
            "{held:?}"
        );
        assert_eq!(read, [true; 4]);
        // EPERM, each of them.
        assert_eq!(refused, Some([Err(1); 5]));
    }
}
