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

/// Where the kernel lists the devices `intel_pmc_core` serves, by its
/// platform driver's name (`drivers/platform/x86/intel/pmc/core.c:1673`):
/// of the kernel's two reporters of the deepest state's time asleep
/// (`pm_report_hw_sleep_time`), the one that reports the platform's
/// `SLP_S0` (`core.c:1584`), the other AMD's `amd_pmc`
/// (`drivers/platform/x86/amd/pmc/pmc.c:250`).
pub const SLP_S0_DRIVER: &str = "/sys/bus/platform/drivers/intel_pmc_core";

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
/// residency counter of fixed hardware, the register at the address the
/// table names (`drivers/acpi/acpi_lpit.c:42`, `:112`), which on Intel's
/// platforms is the package's C10 ("CPU PKG C10 (Read via FFH interface)",
/// Linux's `Documentation/firmware-guide/acpi/lpit.rst:18`) --
/// `MSR_PKG_C10_RESIDENCY`, 0x632 (`arch/x86/include/asm/msr-index.h:441`),
/// counting at the rate of the TSC (turbostat's share of it is
/// `100.0 * p->pc10 / tsc`, `tools/power/x86/turbostat/turbostat.c:2976`).
/// A machine whose firmware has no such table has no file.
///
/// The file does not say the count itself. The kernel masks the register to
/// the table's bits and says `div64_u64(*counter * 1000000ULL,
/// residency_info_ffh.frequency)` (`acpi_lpit.c:44-50`): the product is
/// taken in 64 bits, so it wraps each time the count passes a multiple of
/// 2^64 / 10^6 -- at a TSC of 2 GHz, every two and a half hours in C10 --
/// and the microseconds said fall back to near nought every
/// 2^64 / frequency of them. The frequency is the table's own, or where the
/// table names none `tsc_khz * 1000` (`acpi_lpit.c:107-108`): the kernel's
/// calibration of the TSC, which no file gives. The harness reads no ACPI
/// table, so the modulus is not known to it exactly, and it counts no
/// sleep across a wrap ([`Package::Wrapped`]). Nor does it know the
/// table's width of the count: a width below 44 bits would wrap the count
/// itself before the product, more than once a minute where it is narrow
/// enough, which nothing the file says shows. Read in Linux 6.12.123's
/// source, Debian's `linux-source-6.12`; Linux 7.3's, which the laptop
/// runs, is not read.
pub const PACKAGE_C10: &str = "/sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us";

/// The least share of the time asleep, in thousandths, the processor
/// package must spend in C10 ([`PACKAGE_C10`]) for a sleep to count as
/// one. S0ix is a state of the platform reached only while the package is
/// in C10, so the package's share is never below the platform's
/// ([`HARDWARE_SLEEP_LEAST`]); it is held to the same least share over the
/// same minute, and the two judged apart tell which of them a sleep fell
/// short in. A first value: the 200 cycles of M22.33 on the test laptop
/// are its first measure.
///
/// Never above [`HARDWARE_SLEEP_LEAST`]: a deepest state held to its least
/// share holds the package to this one ([`Slept::package_by_deepest_state`]).
pub const PACKAGE_C10_LEAST: i64 = 900;

const _: () = assert!(PACKAGE_C10_LEAST <= HARDWARE_SLEEP_LEAST);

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

/// Whether `machine`'s deepest state is its platform's `SLP_S0`, as
/// `intel_pmc_core` counts it ([`SLP_S0_DRIVER`]): a device is bound to the
/// driver, an entry of its directory beside the driver's own files.
#[must_use]
pub fn deepest_state_is_slp_s0(machine: &Machine) -> bool {
    machine
        .names(SLP_S0_DRIVER)
        .iter()
        .any(|name| !matches!(name.as_str(), "bind" | "unbind" | "uevent" | "module"))
}

/// The package's C10 counter ([`PACKAGE_C10`]) read once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Residency {
    /// The microseconds it said.
    Said(i64),
    /// The machine has no file: its firmware names no low-power idle
    /// residency, as AMD's and a virtual machine's do not.
    NoFile,
    /// The file is there and could not be read as a number: the kernel
    /// answers with `-ENODATA` where its read of the register failed
    /// (`acpi_lpit.c:54`).
    Unread,
}

/// The microseconds `machine`'s processor package spent in C10 since the
/// boot ([`PACKAGE_C10`]), or why it did not say them.
#[must_use]
pub fn package_c10(machine: &Machine) -> Residency {
    match machine.integer(PACKAGE_C10) {
        Ok(microseconds) => Residency::Said(microseconds),
        Err(machine::Error::Reached { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Residency::NoFile
        }
        Err(_) => Residency::Unread,
    }
}

/// What the package's C10 counter said of one sleep, read just before it
/// was asked and just after it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Package {
    /// Not read: a sleep whose package is not judged, the lid's.
    Unasked,
    /// The microseconds it spent in C10: the second reading less the
    /// first.
    Spent(i64),
    /// The counter said less after than before, and after no more
    /// microseconds than passed between the two readings: what the
    /// kernel's wrap leaves ([`PACKAGE_C10`]), whose product with 10^6
    /// starts again below 10^6 at the wrap, so that what it says after is
    /// below the time in C10 since the wrap and one count more -- under a
    /// microsecond at the rate of the TSC. A counter set back to nought
    /// between the readings would read the same; nothing the machine says
    /// tells the two apart.
    Wrapped {
        /// What it said before the sleep, in microseconds.
        before: i64,
        /// What it said after the sleep.
        after: i64,
    },
    /// The counter said less after than before, and after more than
    /// passed between the two readings: no wrap leaves that, so the counter
    /// went back.
    WentBack {
        /// What it said before the sleep, in microseconds.
        before: i64,
        /// What it said after the sleep.
        after: i64,
    },
    /// The machine has no file, at either reading.
    NoFile,
    /// The file is there and could not be read as a number, at either
    /// reading.
    Unread,
}

impl Package {
    /// What the counter said of a sleep, read `before` and `after` it
    /// with `window` nanoseconds on the wall clock from just before the
    /// first reading to just after the second.
    #[must_use]
    pub fn between(before: Residency, after: Residency, window: i64) -> Self {
        match (before, after) {
            (Residency::Said(before), Residency::Said(after)) if after >= before => {
                Self::Spent(after - before)
            }
            (Residency::Said(before), Residency::Said(after)) if after <= window / 1_000 + 1 => {
                Self::Wrapped { before, after }
            }
            (Residency::Said(before), Residency::Said(after)) => Self::WentBack { before, after },
            (Residency::NoFile, _) | (_, Residency::NoFile) => Self::NoFile,
            (Residency::Unread, _) | (_, Residency::Unread) => Self::Unread,
        }
    }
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
    /// What the processor package's C10 counter said of the sleep
    /// ([`PACKAGE_C10`]), read just before the sleep was asked and just
    /// after it ended ([`Slept::with_package`]).
    pub package: Package,
    /// Whether the platform's deepest state is its `SLP_S0` as
    /// `intel_pmc_core` counts it ([`deepest_state_is_slp_s0`]), which
    /// holds the package in C10 ([`Slept::package_by_deepest_state`]).
    pub slp_s0: bool,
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
            package: Package::Unasked,
            slp_s0: false,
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
    /// `after` it ([`package_c10`]), `window` nanoseconds apart on the wall
    /// clock ([`Package::between`]), on a machine whose deepest state is
    /// `SLP_S0` as `intel_pmc_core` counts it where `slp_s0` says so.
    #[must_use]
    pub fn with_package(
        self,
        (before, after): (Residency, Residency),
        window: i64,
        slp_s0: bool,
    ) -> Self {
        Self {
            package: Package::between(before, after, window),
            slp_s0,
            ..self
        }
    }

    /// The share of the time asleep the processor package spent in C10,
    /// in thousandths; none where its counter did not say it, and none of
    /// a sleep of no time.
    #[must_use]
    pub fn package_share(&self) -> Option<i64> {
        match self.package {
            Package::Spent(spent) if self.asleep > 0 => {
                Some(spent.saturating_mul(1_000_000) / self.asleep)
            }
            _ => None,
        }
    }

    /// Whether the package was in C10 for at least [`PACKAGE_C10_LEAST`]
    /// of the time asleep by the platform's deepest state, where its own
    /// counter was read and did not say it: the deepest state held at least
    /// [`HARDWARE_SLEEP_LEAST`], which is never below the package's least.
    ///
    /// Where `intel_pmc_core` counts the deepest state ([`Slept::slp_s0`]),
    /// it is the time the platform's `SLP_S0#` signal was asserted over the
    /// sleep (`pm_report_hw_sleep_time((u32)(s0ix_counter -
    /// pmcdev->s0ix_counter))` of the `SLP_S0` counter,
    /// `drivers/platform/x86/intel/pmc/core.c:1584`, `:191`), and `SLP_S0` is
    /// "the lowest possible system power state, achieved only when CPU is
    /// in PKG C10 and all functional blocks in PCH are in a low power
    /// state" (`Documentation/firmware-guide/acpi/lpit.rst:30-33`): each
    /// microsecond of it is one of the package's in C10. Elsewhere -- AMD's
    /// `amd_pmc` reports the deepest state too
    /// (`drivers/platform/x86/amd/pmc/pmc.c:250`) -- no source says what
    /// the deepest state asks of the package, and it holds none; nor on a
    /// machine without the counter's file.
    #[must_use]
    pub fn package_by_deepest_state(&self) -> bool {
        matches!(
            self.package,
            Package::Wrapped { .. } | Package::WentBack { .. } | Package::Unread
        ) && self.slp_s0
            && self.hardware_share() >= HARDWARE_SLEEP_LEAST
    }

    /// The package's C10 over the sleep, said: its share, or why its
    /// counter did not say it and whether the deepest state held it.
    #[must_use]
    pub fn package_said(&self) -> String {
        let unsaid = match self.package {
            Package::Spent(_) => {
                return self.package_share().map_or_else(
                    || "unsaid over no time asleep".to_owned(),
                    |share| format!("{share} per mille"),
                );
            }
            Package::Unasked => return "unasked".to_owned(),
            Package::NoFile => return format!("unsaid: the machine has no {PACKAGE_C10}"),
            Package::Wrapped { before, after } => format!(
                "unsaid by its counter, which wrapped: {before} us before the sleep, {after} us after"
            ),
            Package::WentBack { before, after } => format!(
                "unsaid by its counter, which went back: {before} us before the sleep, {after} us after"
            ),
            Package::Unread => format!("unsaid: {PACKAGE_C10} could not be read as a number"),
        };
        if self.package_by_deepest_state() {
            format!("{unsaid}; held by the deepest state, reached only with the package in C10")
        } else {
            unsaid
        }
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
        Alarm, Error, HARDWARE_SLEEP_LEAST, PACKAGE_C10, PACKAGE_C10_LEAST, Package, RTC_SECONDS,
        Residency, SLP_S0_DRIVER, Slept, Sources, Statistics, WAKE_ALARM, WAKEUP_IRQ, Wakeup, arm,
        deepest_state_is_slp_s0, disarm, package_c10,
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
        assert_eq!(package_c10(&machine), Residency::NoFile);
        std::fs::create_dir_all(machine.path("/sys/devices/system/cpu/cpuidle")).expect("laid out");
        machine.write(PACKAGE_C10, "81234567\n").expect("written");
        assert_eq!(package_c10(&machine), Residency::Said(81_234_567));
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
            (
                package_ms.map_or(Residency::NoFile, |_| Residency::Said(3_000_000)),
                package_ms.map_or(Residency::NoFile, |package| {
                    Residency::Said(3_000_000 + package * 1_000)
                }),
            ),
            16_000_000_000,
            true,
        )
    }

    /// The microseconds of the window the test laptop's counter is read
    /// over: a sleep of a minute, its resume and the two readings.
    const WINDOW_US: i64 = 61_000_000;

    /// A sleep of a minute, as the test laptop's, whose platform spent
    /// `hardware_per_mille` of it in its deepest state, `SLP_S0` as
    /// `intel_pmc_core` counts it, and whose package's counter said `before`
    /// and `after` it, [`WINDOW_US`] apart.
    fn a_minute(hardware_per_mille: i64, before: Residency, after: Residency) -> Slept {
        let alarm = Alarm {
            at: 65_000_000_000,
            uncertainty: 0,
        };
        let counts = |success, hardware| Statistics {
            success,
            fail: 1,
            last_hardware_sleep: hardware,
        };
        Slept::measured(
            &alarm,
            5_000_000_000,
            65_750_000_000,
            &counts(4, 0),
            &counts(5, 60_000 * hardware_per_mille),
        )
        .with_package((before, after), WINDOW_US * 1_000, true)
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
            package: Package::Spent(5),
            slp_s0: true,
            counted: true,
            uncertainty: 0,
            alarm: 0,
        };
        assert_eq!(instant.hardware_share(), 0);
        assert_eq!(instant.package_share(), None);
        assert_eq!(instant.package_said(), "unsaid over no time asleep");
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn the_package_s_c10_says_which_side_held_a_sleep_out_of_s0ix() {
        // The package in C10 and the platform in S0ix: no fault.
        let held = slept_in(640, (14_900, Some(14_950)), 5, 1);
        assert_eq!(held.package, Package::Spent(14_950_000));
        assert_eq!(held.package_share(), Some(996));
        assert_eq!(held.package_said(), "996 per mille");
        assert!(!held.package_by_deepest_state());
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
    }

    /// Verifies: REQ-TEST-905. Technique: boundary. Oracle: specification.
    #[test]
    fn a_counter_that_wrapped_over_a_sleep_is_said_with_its_two_readings() {
        // Shaped as cycle 121 of the laptop's 200 (2026-12-31), whose
        // readings the run did not keep: at a TSC of 2.1 GHz the kernel's
        // microseconds wrap at 8784 s, and fell back to near nought within
        // the minute.
        let wrapped = a_minute(
            978,
            Residency::Said(8_783_950_000),
            Residency::Said(58_700_000),
        );
        assert_eq!(
            wrapped.package,
            Package::Wrapped {
                before: 8_783_950_000,
                after: 58_700_000,
            }
        );
        assert_eq!(wrapped.package_share(), None);
        // At the window's bound and one microsecond above the count's.
        assert_eq!(
            Package::between(
                Residency::Said(8_783_950_000),
                Residency::Said(WINDOW_US + 1),
                WINDOW_US * 1_000
            ),
            Package::Wrapped {
                before: 8_783_950_000,
                after: WINDOW_US + 1,
            }
        );
        // The deepest state held its bound: the package's C10 is held by
        // it, and the cycle has no fault.
        assert!(wrapped.package_by_deepest_state());
        assert_eq!(
            wrapped.package_said(),
            "unsaid by its counter, which wrapped: 8783950000 us before the sleep, 58700000 us \
             after; held by the deepest state, reached only with the package in C10"
        );
        assert!(wrapped.faults().is_empty(), "{:?}", wrapped.faults());
        // A deepest state `intel_pmc_core` does not count holds no package.
        let elsewhere = Slept {
            slp_s0: false,
            ..wrapped
        };
        assert!(!elsewhere.package_by_deepest_state());
        assert_eq!(
            elsewhere.package_said(),
            "unsaid by its counter, which wrapped: 8783950000 us before the sleep, 58700000 us \
             after"
        );
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn the_deepest_state_is_slp_s0_where_intel_pmc_core_serves_a_device() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        assert!(!deepest_state_is_slp_s0(&machine));
        // The driver registered, with only its own files.
        std::fs::create_dir_all(machine.path(SLP_S0_DRIVER)).expect("laid out");
        for file in ["bind", "unbind", "uevent", "module"] {
            machine
                .write(&format!("{SLP_S0_DRIVER}/{file}"), "")
                .expect("written");
        }
        assert!(!deepest_state_is_slp_s0(&machine));
        // A device bound to it.
        std::fs::create_dir_all(machine.path(&format!("{SLP_S0_DRIVER}/INT33A1:00")))
            .expect("laid out");
        assert!(deepest_state_is_slp_s0(&machine));
    }

    /// Verifies: REQ-TEST-905. Technique: boundary. Oracle: specification.
    #[test]
    fn a_counter_that_fell_further_than_a_wrap_leaves_went_back() {
        let back = a_minute(
            978,
            Residency::Said(90_000_000),
            Residency::Said(WINDOW_US + 2),
        );
        assert_eq!(
            back.package,
            Package::WentBack {
                before: 90_000_000,
                after: WINDOW_US + 2,
            }
        );
        assert_eq!(
            back.package_said(),
            "unsaid by its counter, which went back: 90000000 us before the sleep, 61000002 us \
             after; held by the deepest state, reached only with the package in C10"
        );
        assert!(back.faults().is_empty(), "{:?}", back.faults());
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn a_deepest_state_short_of_its_bound_holds_no_package_whose_counter_did_not_say_it() {
        let short = a_minute(899, Residency::Said(8_783_950_000), Residency::Said(1_000));
        assert!(!short.package_by_deepest_state());
        assert_eq!(
            short.package_said(),
            "unsaid by its counter, which wrapped: 8783950000 us before the sleep, 1000 us after"
        );
        // The cycle fails on the deepest state, the package left unsaid.
        assert_eq!(
            short.faults(),
            ["the platform's deepest state held 899 per mille of the time asleep, less than 900"]
        );
        // At the bound, it holds the package.
        assert!(
            a_minute(900, Residency::Said(8_783_950_000), Residency::Said(1_000))
                .package_by_deepest_state()
        );
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_without_the_counter_has_no_file_and_its_deepest_state_holds_no_package() {
        for (before, after) in [
            (Residency::NoFile, Residency::Said(5)),
            (Residency::Said(5), Residency::NoFile),
            (Residency::Unread, Residency::NoFile),
        ] {
            let none = a_minute(978, before, after);
            assert_eq!(none.package, Package::NoFile);
            assert!(!none.package_by_deepest_state());
            assert_eq!(
                none.package_said(),
                "unsaid: the machine has no \
                 /sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us"
            );
        }
        // A sleep whose package is not asked, the lid's.
        let lid = a_minute(978, Residency::NoFile, Residency::NoFile);
        let unasked = Slept {
            package: Package::Unasked,
            ..lid
        };
        assert!(!unasked.package_by_deepest_state());
        assert_eq!(unasked.package_said(), "unasked");
    }

    /// Verifies: REQ-TEST-905. Technique: partition. Oracle: specification.
    #[test]
    fn a_counter_whose_file_said_no_number_is_unread_and_held_by_the_deepest_state() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        std::fs::create_dir_all(machine.path("/sys/devices/system/cpu/cpuidle")).expect("laid out");
        machine.write(PACKAGE_C10, "\n").expect("written");
        assert_eq!(package_c10(&machine), Residency::Unread);
        // A file that does not read at all is no missing one either.
        std::fs::remove_file(machine.path(PACKAGE_C10)).expect("removed");
        std::fs::create_dir(machine.path(PACKAGE_C10)).expect("made");
        assert_eq!(package_c10(&machine), Residency::Unread);
        let unread = a_minute(978, Residency::Said(5), Residency::Unread);
        assert_eq!(unread.package, Package::Unread);
        assert!(unread.package_by_deepest_state());
        assert_eq!(
            unread.package_said(),
            "unsaid: /sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us could not be \
             read as a number; held by the deepest state, reached only with the package in C10"
        );
        assert_eq!(
            Package::between(Residency::Unread, Residency::Said(5), 0),
            Package::Unread
        );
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

        /// Verifies: REQ-TEST-905. Technique: property. Oracle: specification.
        ///
        /// Whatever the modulus the kernel's microseconds wrap at -- a
        /// TSC's from 1 to 20 GHz, 2^64 / frequency -- a counter that
        /// passed it within the window is said to have wrapped, with its
        /// two readings, and one that did not counted what it spent.
        #[test]
        fn a_counter_is_spent_or_wrapped_at_any_modulus_the_harness_does_not_know(
            modulus in 922_337_203_i64..=18_446_744_073,
            spent in 0_i64..=WINDOW_US,
            before_wrap in 1_i64..=WINDOW_US,
            hardware_per_mille in HARDWARE_SLEEP_LEAST..=1_000,
        ) {
            // The counter `before_wrap` short of the modulus as the sleep
            // began.
            let before = modulus - before_wrap;
            let after = (before + spent) % modulus;
            let sleep =
                a_minute(hardware_per_mille, Residency::Said(before), Residency::Said(after));
            if spent < before_wrap {
                prop_assert_eq!(sleep.package, Package::Spent(spent));
            } else {
                prop_assert_eq!(sleep.package, Package::Wrapped { before, after });
                // Held by the deepest state at its bound: no fault.
                prop_assert!(sleep.package_by_deepest_state());
                prop_assert!(sleep.faults().is_empty(), "{:?}", sleep.faults());
            }
        }
    }
}
