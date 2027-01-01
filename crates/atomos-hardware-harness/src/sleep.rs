// SPDX-License-Identifier: Apache-2.0

//! A sleep measured by the wall clock (the rulebook's R22.55, SP-16;
//! decision 0263), written once for the claims that sleep the machine --
//! by asking the kernel ([`crate::claims::suspend`]) and by closing the lid
//! ([`crate::claims::lid`]).
//!
//! The machine is woken by its real-time clock's alarm. The RTC counts
//! whole seconds, so an alarm set to one fires at that second's tick; the
//! tick is found on the wall clock before the alarm is set, by reading the
//! RTC every millisecond until its second changes ([`arm`]). The tick lies
//! between the start of the last read that saw the old second and the end
//! of the first that saw the new one -- the poll's gap, about a
//! millisecond with the reads -- and is taken at that span's middle, so
//! the alarm's wall-clock time is known to half the span
//! ([`Alarm::uncertainty`]), which every sleep says with it. The
//! resume's latency is the wall clock when the program runs again less the
//! alarm's time: the kernel's resume and the processes' thaw, which the
//! machine's own counters cannot see because their clock stopped.
//!
//! Beside it, what the platform says of its own sleep:
//! `/sys/power/suspend_stats/last_hw_sleep`, the microseconds the last
//! sleep spent in the deepest hardware state the platform reports (S0ix on
//! Intel's, from `intel_pmc_core`), read against the wall clock's time
//! asleep as a share. A platform whose firmware does not say it idles in
//! low power (`ACPI_FADT_LOW_POWER_S0`) reports none -- the kernel shows
//! the file only where it does --, as QEMU's, which sleeps in S3; its
//! sleep is held to every other bound.

use std::time::Duration;

use crate::machine::{self, Machine};
use crate::pace::Pace;

/// The RTC's seconds since the epoch.
pub const RTC_SECONDS: &str = "/sys/class/rtc/rtc0/since_epoch";

/// The RTC's wake alarm: an absolute second, or 0 to clear it.
pub const WAKE_ALARM: &str = "/sys/class/rtc/rtc0/wakealarm";

/// Where the kernel counts its sleeps.
pub const STATISTICS: &str = "/sys/power/suspend_stats";

/// The longest a resume may take, from the alarm to the program running
/// again, in microseconds: the rulebook's R22.48 allows the laptop 1.0 s
/// from resume to the lock screen's first frame, and the thaw is the first
/// part of that.
pub const RESUME_MOST_US: i64 = 1_000_000;

/// The least share of the time asleep, in thousandths, the platform must
/// spend in its deepest state for a sleep to count as one. The share grows
/// with the sleep's length: some time at each sleep's start is spent
/// before the platform gets there -- on the test laptop 1 to 2 s, 0.87 s of
/// it the file systems' sync (measurement 0184) -- so the bound is held
/// over sleeps of a minute, where the laptop reached 966 to 981 thousandths
/// (874 to 930 over 15 s). A sleep that never reaches S0ix has none; one
/// that a device holds awake for seconds longer falls below it.
pub const HARDWARE_SLEEP_LEAST: i64 = 900;

/// How long the RTC's second is waited for to change.
const TICK: Duration = Duration::from_secs(3);

/// How often the RTC is read while its tick is waited for.
const POLL: Duration = Duration::from_millis(1);

atomos_error::error! {
    /// Why a sleep could not be set up.
    #[derive(Debug)]
    pub enum Error {
        /// A file of the machine's could not be read or written.
        #[error(transparent)]
        Machine(#[from] machine::Error),
        /// The RTC's second did not change while it was watched.
        #[error("the real-time clock stood still at second {second} for {waited:?}")]
        Still {
            /// The second it showed.
            second: i64,
            /// How long it was watched.
            waited: Duration,
        },
    }
}

/// An armed wake alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alarm {
    /// When it fires, on the wall clock, in nanoseconds since the epoch.
    pub at: i64,
    /// How far `at` may be off, in nanoseconds: half the span between the
    /// start of the last read of the old second and the end of the first
    /// read of the new.
    pub uncertainty: i64,
}

/// The RTC's tick found on the wall clock, and its wake alarm set
/// `seconds` after it.
///
/// # Errors
///
/// [`Error::Machine`] where the RTC cannot be read or its alarm set,
/// [`Error::Still`] where its second does not change.
pub fn arm(machine: &Machine, pace: &mut impl Pace, seconds: u32) -> Result<Alarm, Error> {
    let watched = pace.now();
    let first = machine.integer(RTC_SECONDS)?;
    let mut earlier = watched;
    let (second, from, to) = loop {
        let before = pace.now();
        let second = machine.integer(RTC_SECONDS)?;
        let after = pace.now();
        if second != first {
            break (second, earlier, after);
        }
        earlier = before;
        let waited = Duration::from_nanos(u64::try_from(after - watched).unwrap_or(0));
        if waited >= TICK {
            return Err(Error::Still {
                second: first,
                waited,
            });
        }
        pace.pause(POLL);
    };
    let alarm = second + i64::from(seconds);
    machine.write(WAKE_ALARM, "0")?;
    machine.write(WAKE_ALARM, &alarm.to_string())?;
    Ok(Alarm {
        at: from + (to - from) / 2 + i64::from(seconds) * 1_000_000_000,
        uncertainty: (to - from + 1) / 2,
    })
}

/// The wake alarm cleared.
///
/// # Errors
///
/// Where the alarm cannot be written.
pub fn disarm(machine: &Machine) -> Result<(), machine::Error> {
    machine.write(WAKE_ALARM, "0")
}

/// The kernel's counts of its sleeps at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statistics {
    /// Sleeps that succeeded.
    pub success: i64,
    /// Sleeps that failed.
    pub fail: i64,
    /// The microseconds the last sleep spent in the deepest hardware state;
    /// none on a platform that reports none, one whose firmware does not
    /// idle in low power.
    pub last_hardware_sleep: Option<i64>,
}

impl Statistics {
    /// `machine`'s counts now.
    ///
    /// # Errors
    ///
    /// Where a count cannot be read.
    pub fn of(machine: &Machine) -> Result<Self, machine::Error> {
        Ok(Self {
            success: machine.integer(&format!("{STATISTICS}/success"))?,
            fail: machine.integer(&format!("{STATISTICS}/fail"))?,
            last_hardware_sleep: {
                let reported = format!("{STATISTICS}/last_hw_sleep");
                if machine.path(&reported).exists() {
                    Some(machine.integer(&reported)?)
                } else {
                    None
                }
            },
        })
    }
}

/// One sleep, measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slept {
    /// Nanoseconds from the sleep's start to the alarm.
    pub asleep: i64,
    /// Nanoseconds from the alarm to the program running again: negative
    /// where the machine woke before its alarm.
    pub resume: i64,
    /// Microseconds the platform spent in its deepest state; none where it
    /// reports none ([`Statistics::last_hardware_sleep`]).
    pub hardware: Option<i64>,
    /// Whether the kernel counted exactly one more successful sleep and no
    /// failed one.
    pub counted: bool,
    /// How far the alarm's time, and so `asleep` and `resume`, may be off,
    /// in nanoseconds ([`Alarm::uncertainty`]).
    pub uncertainty: i64,
    /// When the alarm fired, on the wall clock, in nanoseconds since the
    /// epoch ([`Alarm::at`]): the resume ran from it, so that the program
    /// ran again at `alarm + resume`.
    pub alarm: i64,
}

impl Slept {
    /// The sleep begun at `start` and ended at `back` on the wall clock,
    /// against `alarm`, with the kernel's counts `before` and `after` it.
    #[must_use]
    pub fn measured(
        alarm: &Alarm,
        start: i64,
        back: i64,
        before: &Statistics,
        after: &Statistics,
    ) -> Self {
        Self {
            asleep: alarm.at - start,
            resume: back - alarm.at,
            hardware: after.last_hardware_sleep,
            counted: after.success == before.success + 1 && after.fail == before.fail,
            uncertainty: alarm.uncertainty,
            alarm: alarm.at,
        }
    }

    /// The share of the time asleep spent in the deepest state, in
    /// thousandths -- 0 of a sleep of no time --; none where the platform
    /// reports no deepest state.
    #[must_use]
    pub fn hardware_share(&self) -> Option<i64> {
        let hardware = self.hardware?;
        Some(if self.asleep <= 0 {
            0
        } else {
            hardware.saturating_mul(1_000_000) / self.asleep
        })
    }

    /// The microseconds of the time asleep the platform was not in its
    /// deepest state: what the share leaves out, whatever the sleep's
    /// length; none where it reports no deepest state.
    #[must_use]
    pub fn awake(&self) -> Option<i64> {
        Some(self.asleep / 1_000 - self.hardware?)
    }

    /// The deepest state's share as a sentence's words: `<n> per mille`, or
    /// that the platform reports none.
    #[must_use]
    pub fn said_share(&self) -> String {
        self.hardware_share().map_or_else(
            || "not reported by the platform, whose firmware does not idle in low power".to_owned(),
            |share| format!("{share} per mille"),
        )
    }

    /// Whether the resume took longer than its bound,
    /// [`RESUME_MOST_US`].
    #[must_use]
    pub fn over(&self) -> bool {
        self.resume / 1_000 > RESUME_MOST_US
    }

    /// What is wrong with the sleep, a sentence each: none where it held.
    #[must_use]
    pub fn faults(&self) -> Vec<String> {
        let mut faults = Vec::new();
        if !self.counted {
            faults.push("the kernel did not count exactly one more successful sleep".to_owned());
        }
        if self.resume < 0 {
            faults.push(format!(
                "the machine woke {} ms before its alarm: something else woke it",
                -self.resume / 1_000_000
            ));
        } else if self.over() {
            faults.push(format!(
                "the resume took {} ms, more than {} ms",
                self.resume / 1_000_000,
                RESUME_MOST_US / 1_000
            ));
        }
        if let Some(share) = self.hardware_share()
            && share < HARDWARE_SLEEP_LEAST
        {
            faults.push(format!(
                "the platform's deepest state held {share} per mille of the time asleep, less than {HARDWARE_SLEEP_LEAST}"
            ));
        }
        faults
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        Alarm, Error, HARDWARE_SLEEP_LEAST, RTC_SECONDS, Slept, Statistics, WAKE_ALARM, arm, disarm,
    };
    use crate::machine::Machine;
    use crate::pace::Pace;

    /// A clock of a test's own: each reading moves it on by `step`, a pause
    /// by its length, and the RTC laid out under `machine` ticks once its
    /// second has passed.
    pub(crate) struct Ticking {
        pub(crate) machine: Machine,
        pub(crate) now: i64,
        pub(crate) step: i64,
    }

    impl Ticking {
        /// The RTC's second, as the clock says it is.
        fn second(&self) -> i64 {
            self.now / 1_000_000_000
        }

        /// The RTC written as the clock says it is.
        pub(crate) fn tick(&self) {
            self.machine
                .write(RTC_SECONDS, &format!("{}\n", self.second()))
                .expect("the RTC written");
        }
    }

    impl Pace for Ticking {
        fn now(&mut self) -> i64 {
            self.now += self.step;
            self.tick();
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("short");
            self.tick();
        }
    }

    /// A machine with an RTC and the kernel's counts laid out.
    pub(crate) fn laid_out(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path("/sys/class/rtc/rtc0")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/power/suspend_stats")).expect("laid out");
        machine.write(RTC_SECONDS, "1000\n").expect("written");
        for (name, value) in [("success", "4"), ("fail", "1"), ("last_hw_sleep", "0")] {
            machine
                .write(&format!("/sys/power/suspend_stats/{name}"), value)
                .expect("written");
        }
        machine
    }

    #[test]
    fn the_alarm_is_set_seconds_after_the_tick_the_clock_saw() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        // 0.7 s into second 1000, each reading 20 us.
        let mut clock = Ticking {
            machine: machine.clone(),
            now: 1_000_700_000_000,
            step: 20_000,
        };
        clock.tick();
        let alarm = arm(&machine, &mut clock, 15).expect("armed");
        assert_eq!(machine.text(WAKE_ALARM).expect("set"), "1016");
        // The tick, at 1001.000 s, lies within the alarm's uncertainty: half
        // the span from the last read of second 1000 to the first of 1001 --
        // a millisecond's pause and the reads' 20 us each.
        assert!(
            (alarm.at - 1_016_000_000_000).abs() <= alarm.uncertainty,
            "{alarm:?}"
        );
        assert!(
            (500_000..=600_000).contains(&alarm.uncertainty),
            "{alarm:?}"
        );
        disarm(&machine).expect("cleared");
        assert_eq!(machine.text(WAKE_ALARM).expect("cleared"), "0");
    }

    #[test]
    fn an_rtc_that_stands_still_is_said_and_sets_no_alarm() {
        struct Frozen(i64);
        impl Pace for Frozen {
            fn now(&mut self) -> i64 {
                self.0 += 1_000;
                self.0
            }
            fn pause(&mut self, duration: Duration) {
                self.0 += i64::try_from(duration.as_nanos()).expect("short");
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        machine.write(RTC_SECONDS, "1000\n").expect("written");
        let refused = arm(&machine, &mut Frozen(0), 15).expect_err("still");
        assert!(
            matches!(refused, Error::Still { second: 1000, .. }),
            "{refused:?}"
        );
        assert!(
            refused
                .to_string()
                .starts_with("the real-time clock stood still at second 1000")
        );
        assert!(machine.text(WAKE_ALARM).is_err());
        let none = Machine::under(directory.path().join("none"));
        assert!(matches!(
            arm(&none, &mut Frozen(0), 15),
            Err(Error::Machine(_))
        ));
    }

    #[test]
    fn the_kernel_s_counts_are_read_whole_or_not_at_all() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        assert_eq!(
            Statistics::of(&machine).expect("read"),
            Statistics {
                success: 4,
                fail: 1,
                last_hardware_sleep: Some(0)
            }
        );
        // A platform whose firmware does not idle in low power has no
        // deepest state to report.
        std::fs::remove_file(machine.path("/sys/power/suspend_stats/last_hw_sleep"))
            .expect("removed");
        assert_eq!(
            Statistics::of(&machine).expect("read").last_hardware_sleep,
            None
        );
        std::fs::remove_file(machine.path("/sys/power/suspend_stats/fail")).expect("removed");
        assert!(Statistics::of(&machine).is_err());
    }

    fn slept(resume_ms: i64, hardware_ms: i64, success: i64, fail: i64) -> Slept {
        let alarm = Alarm {
            at: 20_000_000_000,
            uncertainty: 0,
        };
        let before = Statistics {
            success: 4,
            fail: 1,
            last_hardware_sleep: Some(0),
        };
        let after = Statistics {
            success,
            fail,
            last_hardware_sleep: Some(hardware_ms * 1_000),
        };
        Slept::measured(
            &alarm,
            5_000_000_000,
            20_000_000_000 + resume_ms * 1_000_000,
            &before,
            &after,
        )
    }

    #[test]
    fn a_good_sleep_has_no_fault() {
        let sleep = slept(640, 14_900, 5, 1);
        assert_eq!(sleep.alarm, 20_000_000_000);
        assert_eq!(sleep.asleep, 15_000_000_000);
        assert_eq!(sleep.resume, 640_000_000);
        assert_eq!(sleep.hardware_share(), Some(993));
        assert_eq!(sleep.awake(), Some(100_000));
        assert_eq!(sleep.said_share(), "993 per mille");
        assert!(sleep.faults().is_empty(), "{:?}", sleep.faults());
    }

    #[test]
    fn each_fault_of_a_sleep_is_said() {
        assert_eq!(
            slept(1_200, 14_900, 5, 2).faults(),
            [
                "the kernel did not count exactly one more successful sleep",
                "the resume took 1200 ms, more than 1000 ms"
            ]
        );
        assert_eq!(
            slept(-3_000, 100, 4, 1).faults(),
            [
                "the kernel did not count exactly one more successful sleep",
                "the machine woke 3000 ms before its alarm: something else woke it",
                "the platform's deepest state held 6 per mille of the time asleep, less than 900"
            ]
        );
        let instant = Slept {
            asleep: 0,
            resume: 0,
            hardware: Some(5),
            counted: true,
            uncertainty: 0,
            alarm: 0,
        };
        assert_eq!(instant.hardware_share(), Some(0));
        // A sleep in S3, which reports no deepest state, is held to every
        // other bound, and says so.
        let deep = Slept {
            hardware: None,
            ..slept(640, 0, 5, 1)
        };
        assert_eq!(deep.hardware_share(), None);
        assert_eq!(deep.awake(), None);
        assert!(deep.faults().is_empty(), "{:?}", deep.faults());
        assert_eq!(
            deep.said_share(),
            "not reported by the platform, whose firmware does not idle in low power"
        );
        assert_eq!(
            Slept {
                hardware: None,
                ..slept(1_200, 0, 5, 1)
            }
            .faults(),
            ["the resume took 1200 ms, more than 1000 ms"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_share_below_the_least_is_always_a_fault(
            hardware_ms in 0_i64..20_000, resume_ms in 0_i64..1_000
        ) {
            let sleep = slept(resume_ms, hardware_ms, 5, 1);
            let low = sleep.hardware_share().is_some_and(|share| share < HARDWARE_SLEEP_LEAST);
            prop_assert_eq!(low, !sleep.faults().is_empty());
        }
    }
}
