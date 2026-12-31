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
//! asleep as a share; and, where the firmware's low-power idle table
//! (ACPI's LPIT) names one, the processor package's residency in its
//! deepest idle state over the sleep ([`PACKAGE_C10`]) -- the package's C10
//! on Intel's platforms, which S0ix needs, so that a sleep short of S0ix
//! says whether the processor's package or the platform beyond it held it
//! awake (the order Intel's own S0ix debugging follows: PC10 first, then
//! the platform's blockers).
//!
//! What woke a sleep is read once it ended ([`Wakeup`]): the interrupt the
//! kernel says woke the machine and the handlers it serves, and every
//! wakeup source whose count of events grew over the sleep.

use std::collections::BTreeMap;
use std::fmt;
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

/// The microseconds the processor package spent in its deepest idle state
/// since the boot, as the firmware's low-power idle table counts them: its
/// first residency counter, which on Intel's platforms is the package's C10
/// counter, `MSR_PKG_C10_RESIDENCY` (`drivers/acpi/acpi_lpit.c`). A
/// machine whose firmware has no such table has no file.
pub const PACKAGE_C10: &str = "/sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us";

/// The least share of the time asleep, in thousandths, the processor
/// package must spend in C10 ([`PACKAGE_C10`]) for a sleep to count as
/// one. S0ix is a state of the platform reached only while the package is
/// in C10, so the package's share is never below the platform's
/// ([`HARDWARE_SLEEP_LEAST`]); it is held to the same least share over the
/// same minute, and the two judged apart tell which of them a sleep fell
/// short in. A first value: the 200 cycles of M22.33 on the test laptop
/// are its first measure.
pub const PACKAGE_C10_LEAST: i64 = 900;

/// The interrupt the kernel says woke the machine from its last sleep:
/// a number, or no data where none did (`CONFIG_PM_SLEEP_DEBUG`'s file).
pub const WAKEUP_IRQ: &str = "/sys/power/pm_wakeup_irq";

/// Where an interrupt's handlers are named, by its number: `actions`
/// under it, the names joined by commas.
pub const IRQS: &str = "/sys/kernel/irq";

/// The kernel's wakeup sources, a directory each, `name` and `event_count`
/// in it: the events each signalled since the boot.
pub const WAKEUP_SOURCES: &str = "/sys/class/wakeup";

/// How long the RTC's second is waited for to change.
const TICK: Duration = Duration::from_secs(3);

/// How often the RTC is read while its tick is waited for.
const POLL: Duration = Duration::from_millis(1);

/// Why a sleep could not be set up.
#[derive(Debug, thiserror::Error)]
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
    /// The microseconds the last sleep spent in the deepest hardware state.
    pub last_hardware_sleep: i64,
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
            last_hardware_sleep: machine.integer(&format!("{STATISTICS}/last_hw_sleep"))?,
        })
    }
}

/// The microseconds `machine`'s processor package spent in C10 since the
/// boot ([`PACKAGE_C10`]); none where the machine does not say them -- its
/// firmware names no low-power idle residency, as AMD's and a virtual
/// machine's do not.
#[must_use]
pub fn package_c10(machine: &Machine) -> Option<i64> {
    machine.integer(PACKAGE_C10).ok()
}

/// The kernel's wakeup sources at one moment: each one's name, by its
/// directory, and the events it signalled since the boot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sources(BTreeMap<String, (String, i64)>);

impl Sources {
    /// `machine`'s wakeup sources now; one whose name or count does not
    /// read is left out, and so none where the machine lists none.
    #[must_use]
    pub fn of(machine: &Machine) -> Self {
        Self(
            machine
                .names(WAKEUP_SOURCES)
                .into_iter()
                .filter_map(|source| {
                    let at = format!("{WAKEUP_SOURCES}/{source}");
                    let name = machine.text(&format!("{at}/name")).ok()?;
                    let events = machine.integer(&format!("{at}/event_count")).ok()?;
                    Some((source, (name.trim().to_owned(), events)))
                })
                .collect(),
        )
    }

    /// The names of the sources whose count of events grew since `before`,
    /// or that were not there before and counted any, in their
    /// directories' order.
    #[must_use]
    pub fn grown_since(&self, before: &Self) -> Vec<String> {
        self.0
            .iter()
            .filter(|(source, (_, events))| {
                *events > before.0.get(*source).map_or(0, |(_, events)| *events)
            })
            .map(|(_, (name, _))| name.clone())
            .collect()
    }
}

/// What woke a sleep, as the kernel says it once the machine runs again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wakeup {
    /// The interrupt that woke it ([`WAKEUP_IRQ`]) and its handlers' names
    /// ([`IRQS`]), empty where they do not read; none where the kernel says
    /// none, or does not say.
    pub irq: Option<(i64, String)>,
    /// The wakeup sources that signalled an event over the sleep, by name.
    pub sources: Vec<String>,
}

impl Wakeup {
    /// What woke `machine`'s last sleep, its wakeup sources read against
    /// `before`, their state as the sleep began.
    #[must_use]
    pub fn of(machine: &Machine, before: &Sources) -> Self {
        let irq = machine.integer(WAKEUP_IRQ).ok().map(|irq| {
            let handlers = machine
                .text(&format!("{IRQS}/{irq}/actions"))
                .map_or_else(|_| String::new(), |actions| actions.trim().to_owned());
            (irq, handlers)
        });
        Self {
            irq,
            sources: Sources::of(machine).grown_since(before),
        }
    }
}

impl fmt::Display for Wakeup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.irq {
            Some((irq, handlers)) if handlers.is_empty() => write!(formatter, "IRQ {irq}")?,
            Some((irq, handlers)) => write!(formatter, "IRQ {irq} ({handlers})")?,
            None => formatter.write_str("no interrupt the kernel names")?,
        }
        match self.sources.as_slice() {
            [] => formatter.write_str(", no wakeup source counting an event"),
            sources => write!(
                formatter,
                ", the wakeup sources that counted an event over it: {}",
                sources.join(", ")
            ),
        }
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
    /// Microseconds the platform spent in its deepest state.
    pub hardware: i64,
    /// Microseconds the processor package spent in C10 over the sleep
    /// ([`PACKAGE_C10`]), read just before the sleep was asked and just
    /// after it ended ([`Slept::with_package`]); none where it was not
    /// read, the machine did not say it before and after, or said less
    /// after.
    pub package: Option<i64>,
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
            package: None,
            counted: after.success == before.success + 1 && after.fail == before.fail,
            uncertainty: alarm.uncertainty,
            alarm: alarm.at,
        }
    }

    /// The share of the time asleep spent in the deepest state, in
    /// thousandths; none of a sleep of no time.
    #[must_use]
    pub fn hardware_share(&self) -> i64 {
        if self.asleep <= 0 {
            0
        } else {
            self.hardware.saturating_mul(1_000_000) / self.asleep
        }
    }

    /// The sleep with the package's C10 residency read `before` and
    /// `after` it ([`package_c10`]): what it spent, where both were said
    /// and the counter did not go back.
    #[must_use]
    pub fn with_package(self, before: Option<i64>, after: Option<i64>) -> Self {
        Self {
            package: before
                .zip(after)
                .map(|(before, after)| after - before)
                .filter(|spent| *spent >= 0),
            ..self
        }
    }

    /// The share of the time asleep the processor package spent in C10,
    /// in thousandths; none where it was not measured, and none of a sleep
    /// of no time.
    #[must_use]
    pub fn package_share(&self) -> Option<i64> {
        self.package
            .filter(|_| self.asleep > 0)
            .map(|package| package.saturating_mul(1_000_000) / self.asleep)
    }

    /// The microseconds of the time asleep the platform was not in its
    /// deepest state: what the share leaves out, whatever the sleep's
    /// length.
    #[must_use]
    pub fn awake(&self) -> i64 {
        self.asleep / 1_000 - self.hardware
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
        let package = self.package_share();
        if self.hardware_share() < HARDWARE_SLEEP_LEAST {
            faults.push(format!(
                "the platform's deepest state held {} per mille of the time asleep, less than {HARDWARE_SLEEP_LEAST}{}",
                self.hardware_share(),
                match package {
                    Some(share) if share >= PACKAGE_C10_LEAST => {
                        ": the processor's package was in C10, so the platform beyond it held the sleep out of S0ix"
                    }
                    Some(_) => ": the processor's package itself was out of C10",
                    None => "",
                }
            ));
        }
        if let Some(share) = package.filter(|share| *share < PACKAGE_C10_LEAST) {
            faults.push(format!(
                "the processor's package was in C10 for {share} per mille of the time asleep, less than {PACKAGE_C10_LEAST}"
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
        Alarm, Error, HARDWARE_SLEEP_LEAST, PACKAGE_C10, PACKAGE_C10_LEAST, RTC_SECONDS, Slept,
        Sources, Statistics, WAKE_ALARM, WAKEUP_IRQ, Wakeup, arm, disarm, package_c10,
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
                last_hardware_sleep: 0,
            }
        );
        // The package's residency, where the firmware's table names it.
        assert_eq!(package_c10(&machine), None);
        std::fs::create_dir_all(machine.path("/sys/devices/system/cpu/cpuidle")).expect("laid out");
        machine.write(PACKAGE_C10, "81234567\n").expect("written");
        assert_eq!(package_c10(&machine), Some(81_234_567));
        std::fs::remove_file(machine.path("/sys/power/suspend_stats/last_hw_sleep"))
            .expect("removed");
        assert!(Statistics::of(&machine).is_err());
    }

    /// A machine's wakeup sources laid out under `machine`: each its
    /// directory, its name and its count of events.
    fn sources(machine: &Machine, laid: &[(&str, &str, &str)]) {
        for (source, name, events) in laid {
            let at = format!("/sys/class/wakeup/{source}");
            std::fs::create_dir_all(machine.path(&at)).expect("laid out");
            machine
                .write(&format!("{at}/name"), &format!("{name}\n"))
                .expect("written");
            machine
                .write(&format!("{at}/event_count"), &format!("{events}\n"))
                .expect("written");
        }
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn what_woke_a_sleep_is_its_interrupt_and_the_sources_that_counted_an_event() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        sources(
            &machine,
            &[
                ("wakeup0", "PNP0C0D:00", "2"),
                ("wakeup1", "rtc0", "7"),
                ("wakeup2", "0000:00:14.0", "11"),
            ],
        );
        let before = Sources::of(&machine);
        sources(
            &machine,
            &[
                ("wakeup1", "rtc0", "8"),
                ("wakeup3", "alarmtimer.0.auto", "1"),
                ("wakeup4", "unread", "never"),
            ],
        );
        std::fs::create_dir_all(machine.path("/sys/kernel/irq/9")).expect("laid out");
        machine.write(WAKEUP_IRQ, "9\n").expect("written");
        machine
            .write("/sys/kernel/irq/9/actions", "acpi\n")
            .expect("written");
        let woke = Wakeup::of(&machine, &before);
        assert_eq!(
            woke,
            Wakeup {
                irq: Some((9, "acpi".to_owned())),
                sources: vec!["rtc0".to_owned(), "alarmtimer.0.auto".to_owned()],
            }
        );
        assert_eq!(
            woke.to_string(),
            "IRQ 9 (acpi), the wakeup sources that counted an event over it: rtc0, \
             alarmtimer.0.auto"
        );
        // An interrupt whose handlers do not read, and none at all.
        std::fs::remove_file(machine.path("/sys/kernel/irq/9/actions")).expect("removed");
        let unnamed = Wakeup::of(&machine, &Sources::of(&machine));
        assert_eq!(
            unnamed.to_string(),
            "IRQ 9, no wakeup source counting an event"
        );
        std::fs::remove_file(machine.path(WAKEUP_IRQ)).expect("removed");
        assert_eq!(
            Wakeup::of(&machine, &Sources::of(&machine)).to_string(),
            "no interrupt the kernel names, no wakeup source counting an event"
        );
    }

    fn slept(resume_ms: i64, hardware_ms: i64, success: i64, fail: i64) -> Slept {
        slept_in(resume_ms, (hardware_ms, None), success, fail)
    }

    /// A sleep of 15 s whose platform spent `hardware_ms` in its deepest
    /// state and whose package spent `package_ms` in C10, where measured.
    fn slept_in(
        resume_ms: i64,
        (hardware_ms, package_ms): (i64, Option<i64>),
        success: i64,
        fail: i64,
    ) -> Slept {
        let alarm = Alarm {
            at: 20_000_000_000,
            uncertainty: 0,
        };
        let before = Statistics {
            success: 4,
            fail: 1,
            last_hardware_sleep: 0,
        };
        let after = Statistics {
            success,
            fail,
            last_hardware_sleep: hardware_ms * 1_000,
        };
        Slept::measured(
            &alarm,
            5_000_000_000,
            20_000_000_000 + resume_ms * 1_000_000,
            &before,
            &after,
        )
        .with_package(
            package_ms.map(|_| 3_000_000),
            package_ms.map(|package| 3_000_000 + package * 1_000),
        )
    }

    #[test]
    fn a_good_sleep_has_no_fault() {
        let sleep = slept(640, 14_900, 5, 1);
        assert_eq!(sleep.alarm, 20_000_000_000);
        assert_eq!(sleep.asleep, 15_000_000_000);
        assert_eq!(sleep.resume, 640_000_000);
        assert_eq!(sleep.hardware_share(), 993);
        assert_eq!(sleep.awake(), 100_000);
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
            hardware: 5,
            package: Some(5),
            counted: true,
            uncertainty: 0,
            alarm: 0,
        };
        assert_eq!(instant.hardware_share(), 0);
        assert_eq!(instant.package_share(), None);
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn the_package_s_c10_says_which_side_held_a_sleep_out_of_s0ix() {
        // The package in C10 and the platform in S0ix: no fault.
        let held = slept_in(640, (14_900, Some(14_950)), 5, 1);
        assert_eq!(held.package, Some(14_950_000));
        assert_eq!(held.package_share(), Some(996));
        assert!(held.faults().is_empty(), "{:?}", held.faults());
        // The package in C10, the platform not in S0ix: the platform's.
        assert_eq!(
            slept_in(640, (1_500, Some(14_950)), 5, 1).faults(),
            [
                "the platform's deepest state held 100 per mille of the time asleep, less than \
                 900: the processor's package was in C10, so the platform beyond it held the \
                 sleep out of S0ix"
            ]
        );
        // Neither: the package's own, and said as its own fault.
        assert_eq!(
            slept_in(640, (1_500, Some(3_000)), 5, 1).faults(),
            [
                "the platform's deepest state held 100 per mille of the time asleep, less than \
                 900: the processor's package itself was out of C10",
                "the processor's package was in C10 for 200 per mille of the time asleep, less \
                 than 900"
            ]
        );
        // A counter that went back -- a machine that lost it -- is no
        // measure.
        let alarm = Alarm {
            at: 20_000_000_000,
            uncertainty: 0,
        };
        let counts = |success| Statistics {
            success,
            fail: 1,
            last_hardware_sleep: 14_900_000,
        };
        let measured = Slept::measured(
            &alarm,
            5_000_000_000,
            20_500_000_000,
            &counts(4),
            &counts(5),
        );
        assert_eq!(measured.package, None);
        let back = measured.with_package(Some(9_000), Some(10));
        assert_eq!(back.package, None);
        assert_eq!(measured.with_package(Some(9_000), None).package, None);
        assert!(back.faults().is_empty(), "{:?}", back.faults());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_share_below_the_least_is_always_a_fault(
            hardware_ms in 0_i64..20_000, resume_ms in 0_i64..1_000
        ) {
            let sleep = slept(resume_ms, hardware_ms, 5, 1);
            let low = sleep.hardware_share() < HARDWARE_SLEEP_LEAST;
            prop_assert_eq!(low, !sleep.faults().is_empty());
        }

        #[test]
        fn a_package_share_below_the_least_is_always_a_fault_of_its_own(
            package_ms in 0_i64..20_000, resume_ms in 0_i64..1_000
        ) {
            let sleep = slept_in(resume_ms, (14_900, Some(package_ms)), 5, 1);
            let low = sleep.package_share().is_some_and(|share| share < PACKAGE_C10_LEAST);
            prop_assert_eq!(low, !sleep.faults().is_empty());
        }
    }
}
