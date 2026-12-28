// SPDX-License-Identifier: Apache-2.0

//! `power`: what the machine draws at idle (roadmap M22.33's battery case;
//! the rulebook's SP-20, battery life against GNOME 48, and SP-11, idle
//! wakeups; decision 0263).
//!
//! For `seconds` the machine is left alone and three things are counted:
//! the processor package's power by RAPL ([`crate::energy`]), always
//! there on Intel's; the battery's drain, from its energy before and after
//! and the power it reports, only where it discharges -- on mains power a
//! battery reports nothing drawn, and that measure is unmet, said so; and
//! the interrupts a second, every processor's together, the proxy for its
//! wakeups ([`crate::interrupts`]). No bound holds them yet: SP-20's is
//! against GNOME 48's power on the same machine, measured once and frozen,
//! which is not measured yet, so the claim is recorded for the trend.
//!
//! Idle is a session with nothing started (rulebook R22.63): the apps that
//! run as the window opens and as it closes are read from the persons'
//! control groups and said, and a window where any app ran says nothing of
//! the idle machine -- its measures are kept, its verdict invalid. The
//! empty session's power (QA's run of this claim on the test laptop, roadmap
//! M22.430) is held to the 298 mW measured before the apps stopped starting
//! at login only so.

use std::time::Duration;

use atomos_app_id::app_named;
use atomos_peer::unit::APP_SLICE;
use atomos_syscall_process::control_group::group_events;

use crate::command::Settings;
use crate::energy::{self, Reading};
use crate::interrupts;
use crate::machine::{self, Machine};
use crate::pace::{Pace, Wall};
use crate::power_counters::{self, Counters};
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "power";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 5] = ["SP-20", "SP-11", "M22.33", "0263", "R22.63"];

/// Seconds at idle where none are given.
pub const SECONDS: u32 = 60;

/// Where the machine's power supplies are.
pub const SUPPLIES: &str = "/sys/class/power_supply";

/// Where the persons' control groups are: a person's service manager's
/// below each, `user-<uid>.slice/user@<uid>.service`, her apps in its
/// [`APP_SLICE`].
pub const PERSONS: &str = "/sys/fs/cgroup/user.slice";

/// The apps that run on `machine`, by their units' names, sorted: each
/// unit of a person's app slice that names an app
/// ([`atomos_app_id::app_named`]) and whose control group holds a
/// process (`populated 1` in its `cgroup.events`).
fn apps_running(machine: &Machine) -> Vec<String> {
    let mut apps = Vec::new();
    for person in machine.names(PERSONS) {
        let slice = format!("{PERSONS}/{person}");
        for manager in machine.names(&slice) {
            if !manager.starts_with("user@") {
                continue;
            }
            let group = format!("{slice}/{manager}/{APP_SLICE}");
            for unit in machine.names(&group) {
                let events = machine.text(&format!("{group}/{unit}/cgroup.events"));
                if app_named(&unit).is_some()
                    && events.is_ok_and(|events| {
                        group_events::read(&events).is_ok_and(|said| said.populated)
                    })
                {
                    apps.push(unit);
                }
            }
        }
    }
    apps.sort();
    apps.dedup();
    apps
}

/// A battery's state at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Battery {
    /// Its name, `BAT0`.
    name: String,
    /// What it says it does: `Discharging`, `Charging`, `Not charging`,
    /// `Full`.
    status: String,
    /// Its energy, in microwatt hours.
    energy: Option<i64>,
    /// The power it reports, in microwatts.
    power: Option<i64>,
}

/// The machine's batteries, by their names.
fn batteries(machine: &Machine) -> Vec<Battery> {
    machine
        .names(SUPPLIES)
        .into_iter()
        .filter(|name| {
            machine
                .text(&format!("{SUPPLIES}/{name}/type"))
                .is_ok_and(|kind| kind.trim() == "Battery")
        })
        .map(|name| {
            let file = |file: &str| format!("{SUPPLIES}/{name}/{file}");
            Battery {
                status: machine
                    .text(&file("status"))
                    .map_or_default(|status| status.trim().to_owned()),
                energy: machine.integer(&file("energy_now")).ok(),
                power: machine.integer(&file("power_now")).ok(),
                name,
            }
        })
        .collect()
}

/// Why the interrupts were not counted.
#[derive(Debug, thiserror::Error)]
enum Uncounted {
    /// `/proc/interrupts` could not be read.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// It was read and does not read as the kernel writes it.
    #[error("/proc/interrupts does not read")]
    Unread(#[from] interrupts::Error),
}

/// Every interrupt counted so far, where `/proc/interrupts` reads.
fn interrupts(machine: &Machine) -> Result<u64, Uncounted> {
    let text = machine.text("/proc/interrupts")?;
    Ok(interrupts::read(&text)?.total())
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    measured(machine, settings, &mut Wall)
}

/// The claim asked of `machine`, its time read and its wait made by `pace`.
pub fn measured(machine: &Machine, settings: &Settings, pace: &mut impl Pace) -> Record {
    let seconds = settings.seconds.unwrap_or(SECONDS);
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Recorded,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    let counted = Counted::of(machine, pace);
    let settling = counted.settling(Duration::ZERO);
    if !settling.is_zero() {
        pace.pause(settling);
    }
    let start = Start::of(machine, pace, counted);
    let opening = apps_running(machine);
    pace.pause(Duration::from_secs(u64::from(seconds)));
    let closing = apps_running(machine);
    start.ended(machine, pace, &mut record);
    stated(machine, &mut record);
    if record.measures.is_empty() {
        record.verdict = Verdict::Unmet;
    }
    let mut ran = opening;
    ran.extend(closing);
    ran.sort();
    ran.dedup();
    if ran.is_empty() {
        record
            .evidence
            .push("no app ran as the window opened or as it closed".to_owned());
    } else {
        record.evidence.push(format!(
            "apps ran over the window, so it says nothing of the idle machine: {}",
            ran.join(" ")
        ));
        record.verdict = Verdict::Invalid;
    }
    record
}

/// How much longer than the GPU's autosuspend delay a span's settling
/// waits, so that a GPU the counters' reading woke has suspended again
/// before the span opens.
pub const SETTLED_AFTER: Duration = Duration::from_secs(1);

/// The machine's power counters ([`crate::power_counters`]) read before a
/// span's settling wait, and how long that reading keeps the GPU awake
/// ([`power_counters::awake_after`]).
#[derive(Debug)]
pub struct Counted {
    counters: Counters,
    awake: Result<Duration, power_counters::Unsettled>,
}

impl Counted {
    /// `machine`'s counters read now, by `pace`'s clock.
    pub fn of(machine: &Machine, pace: &mut impl Pace) -> Self {
        let at = pace.now();
        Self {
            awake: power_counters::awake_after(machine),
            counters: Counters::of(machine, at),
        }
    }

    /// How long to wait before the span opens: `least`, or
    /// [`SETTLED_AFTER`] longer than the GPU's autosuspend delay where
    /// that is longer. A delay not read waits `least`, and the span's end
    /// says the run `invalid` ([`Start::ended`]).
    #[must_use]
    pub fn settling(&self, least: Duration) -> Duration {
        match &self.awake {
            Ok(awake) if !awake.is_zero() => least.max(*awake + SETTLED_AFTER),
            _ => least,
        }
    }
}

/// What a measured span reads at its start -- the package's counter, the
/// interrupts, the batteries, and the machine's power counters read
/// before its settling ([`Counted`]) -- to be measured against at its end:
/// written once for `power`, for the desktop's idle workloads
/// ([`super::idle`]) and for its measured workloads
/// ([`super::workload`]).
#[derive(Debug)]
pub struct Start {
    at: i64,
    package: Result<Reading, machine::Error>,
    counted: Result<u64, Uncounted>,
    charged: Vec<Battery>,
    counters: Counted,
}

impl Start {
    /// `machine` read now, by `pace`'s clock, the span opening; its power
    /// counters `counted` before.
    pub fn of(machine: &Machine, pace: &mut impl Pace, counted: Counted) -> Self {
        let at = pace.now();
        Self {
            at,
            package: Reading::of(machine, at),
            counted: interrupts(machine),
            charged: batteries(machine),
            counters: counted,
        }
    }

    /// `machine` read again now, and what it drew since the start measured
    /// into `record`, or why not said: the milliseconds that passed.
    pub fn ended(self, machine: &Machine, pace: &mut impl Pace, record: &mut Record) -> i64 {
        let end = pace.now();
        let milliseconds = (end - self.at) / 1_000_000;
        record
            .evidence
            .push(format!("the machine was measured for {milliseconds} ms"));
        match self
            .package
            .and_then(|before| Ok((before, Reading::of(machine, end)?)))
        {
            Ok((before, after)) => {
                if let Some(power) = energy::milliwatts(&before, &after) {
                    record
                        .measures
                        .push(Measure::new("package-power", power, Unit::Milliwatts));
                }
            }
            Err(error) => record.evidence.push(format!(
                "the processor package's power was not measured: {}",
                atomos_error::said(&error)
            )),
        }
        match self
            .counted
            .and_then(|before| Ok((before, interrupts(machine)?)))
        {
            Ok((before, after)) if milliseconds > 0 => {
                let raised = i64::try_from(after.saturating_sub(before)).unwrap_or(i64::MAX);
                record.measures.push(Measure::new(
                    "interrupts-per-second",
                    raised.saturating_mul(1_000) / milliseconds,
                    Unit::Count,
                ));
            }
            Ok(_) => {}
            Err(error) => record.evidence.push(format!(
                "the interrupts were not counted: {}",
                atomos_error::said(&error)
            )),
        }
        battery(record, &self.charged, &batteries(machine), milliseconds);
        if let Err(unsettled) = &self.counters.awake {
            record.verdict = Verdict::Invalid;
            record.evidence.push(atomos_error::said(unsettled));
        }
        counted(
            &self.counters.counters,
            &Counters::of(machine, pace.now()),
            record,
        );
        milliseconds
    }
}

/// The machine's power counters from `before` to `after` measured into
/// `record`, with what could not be said; that none was read where none
/// was.
fn counted(before: &Counters, after: &Counters, record: &mut Record) {
    if before.counters.is_empty() {
        record.evidence.push(
            "no counter of the processors', the platform's or the devices' power states could be read"
                .to_owned(),
        );
        return;
    }
    let (measures, unsaid) = before.measured(after);
    record.measures.extend(measures);
    record.evidence.extend(unsaid);
}

/// What the display engine says of its state and which devices the
/// runtime figures count, said into `record` once a run's last figure is
/// taken: the display engine's files hold the GPU awake to answer
/// ([`power_counters::statuses`]).
pub fn stated(machine: &Machine, record: &mut Record) {
    record.evidence.extend(power_counters::statuses(machine));
    record.evidence.extend(power_counters::devices(machine));
}

/// The batteries' drain from `before` to `after`, `milliseconds` apart,
/// measured into `record`, or why not said.
fn battery(record: &mut Record, before: &[Battery], after: &[Battery], milliseconds: i64) {
    if before.is_empty() {
        record
            .evidence
            .push("the machine has no battery".to_owned());
        return;
    }
    for battery in before {
        let Some(later) = after.iter().find(|later| later.name == battery.name) else {
            continue;
        };
        if battery.status != "Discharging" || later.status != "Discharging" {
            record.evidence.push(format!(
                "{} was {:?} and then {:?}: on mains power, so its drain is not measured",
                battery.name, battery.status, later.status
            ));
            continue;
        }
        // Microwatt hours a millisecond are 3.6 milliwatts each.
        if let (Some(from), Some(to)) = (battery.energy, later.energy)
            && milliseconds > 0
        {
            record.measures.push(Measure::new(
                "battery-drain",
                (from - to).saturating_mul(3_600) / milliseconds,
                Unit::Milliwatts,
            ));
        }
        if let (Some(from), Some(to)) = (battery.power, later.power) {
            record.measures.push(Measure::new(
                "battery-power",
                i64::midpoint(from, to) / 1_000,
                Unit::Milliwatts,
            ));
        }
        record
            .evidence
            .push(format!("{} discharged throughout", battery.name));
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{SECONDS, SUPPLIES, measured};
    use crate::command::Settings;
    use crate::energy::PACKAGE;
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::record::{Unit, Verdict};

    /// A clock that, at its one pause, moves the laid-out machine on as a
    /// minute at idle would: the package's counter, the interrupts and the
    /// battery's energy.
    struct Idle {
        machine: Machine,
        now: i64,
        after: Vec<(&'static str, &'static str)>,
    }

    impl Pace for Idle {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("short");
            for (path, contents) in &self.after {
                self.machine.write(path, contents).expect("written");
            }
        }
    }

    fn laid_out(directory: &std::path::Path, status: &str) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path(PACKAGE)).expect("laid out");
        std::fs::create_dir_all(machine.path(&format!("{SUPPLIES}/BAT0"))).expect("laid out");
        std::fs::create_dir_all(machine.path(&format!("{SUPPLIES}/AC"))).expect("laid out");
        std::fs::create_dir_all(machine.path("/proc")).expect("laid out");
        for (path, contents) in [
            ("/sys/class/powercap/intel-rapl:0/energy_uj", "1000000\n"),
            (
                "/sys/class/powercap/intel-rapl:0/max_energy_range_uj",
                "262143328850\n",
            ),
            (
                "/proc/interrupts",
                "  CPU0 CPU1\n LOC: 100 100 Local timer\n",
            ),
            ("/sys/class/power_supply/AC/type", "Mains\n"),
            ("/sys/class/power_supply/BAT0/type", "Battery\n"),
            ("/sys/class/power_supply/BAT0/status", status),
            ("/sys/class/power_supply/BAT0/energy_now", "33825000\n"),
            ("/sys/class/power_supply/BAT0/power_now", "4100000\n"),
        ] {
            machine.write(path, contents).expect("written");
        }
        machine
    }

    fn idle(machine: &Machine) -> Idle {
        Idle {
            machine: machine.clone(),
            now: 1_000_000_000,
            after: vec![
                // 10 s: 15 J, 1.5 W; 2,000 interrupts, 200 a second;
                // 15 mWh, 5.4 W.
                ("/sys/class/powercap/intel-rapl:0/energy_uj", "16000000\n"),
                (
                    "/proc/interrupts",
                    "  CPU0 CPU1\n LOC: 1100 1100 Local timer\n",
                ),
                ("/sys/class/power_supply/BAT0/energy_now", "33810000\n"),
                ("/sys/class/power_supply/BAT0/power_now", "5900000\n"),
            ],
        }
    }

    fn value(record: &crate::record::Record, name: &str) -> Option<(i64, Unit)> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| (measure.value, measure.unit))
    }

    fn ten_seconds() -> Settings {
        Settings {
            seconds: Some(10),
            ..Settings::default()
        }
    }

    #[test]
    fn on_battery_every_measure_is_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        let record = measured(&machine, &ten_seconds(), &mut idle(&machine));
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(
            value(&record, "package-power"),
            Some((1_500, Unit::Milliwatts))
        );
        assert_eq!(
            value(&record, "interrupts-per-second"),
            Some((200, Unit::Count))
        );
        assert_eq!(
            value(&record, "battery-drain"),
            Some((5_400, Unit::Milliwatts))
        );
        assert_eq!(
            value(&record, "battery-power"),
            Some((5_000, Unit::Milliwatts))
        );
        assert!(
            record
                .evidence
                .contains(&"BAT0 discharged throughout".to_owned())
        );
    }

    #[test]
    fn on_mains_power_the_battery_is_said_and_not_measured() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Not charging\n");
        let record = measured(&machine, &ten_seconds(), &mut idle(&machine));
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(value(&record, "battery-drain"), None);
        assert!(record.evidence.contains(
            &"BAT0 was \"Not charging\" and then \"Not charging\": on mains power, so its drain is not measured".to_owned()
        ));
    }

    #[test]
    fn a_machine_with_nothing_to_measure_is_unmet_and_says_why() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let mut pace = Idle {
            machine: machine.clone(),
            now: 0,
            after: Vec::new(),
        };
        let record = measured(&machine, &ten_seconds(), &mut pace);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the machine was measured for 10000 ms",
                "the processor package's power was not measured: /sys/class/powercap/intel-rapl:0/energy_uj could not be read: No such file or directory (os error 2)",
                "the interrupts were not counted: /proc/interrupts could not be read: No such file or directory (os error 2)",
                "the machine has no battery",
                "no counter of the processors', the platform's or the devices' power states could be read",
                "no app ran as the window opened or as it closed"
            ]
        );
    }

    #[test]
    fn unreadable_interrupts_a_vanished_battery_and_no_time_are_said_or_left_out() {
        struct Unplugged(Machine);
        impl Pace for Unplugged {
            fn now(&mut self) -> i64 {
                0
            }
            fn pause(&mut self, _duration: Duration) {
                std::fs::remove_dir_all(self.0.path("/sys/class/power_supply/BAT0"))
                    .expect("removed");
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        machine
            .write("/proc/interrupts", "garbage\n")
            .expect("written");
        let mut pace = Idle {
            machine: machine.clone(),
            now: 0,
            after: Vec::new(),
        };
        let record = measured(&machine, &Settings::default(), &mut pace);
        assert!(record.evidence.contains(
            &"the interrupts were not counted: /proc/interrupts does not read: the first line names no processor".to_owned()
        ));
        // A battery gone between the readings is not measured.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        let record = measured(&machine, &ten_seconds(), &mut Unplugged(machine.clone()));
        assert_eq!(value(&record, "battery-drain"), None);
        assert_eq!(
            value(&record, "interrupts-per-second"),
            None,
            "no time passed"
        );
        assert_eq!(value(&record, "package-power"), None, "no time passed");
        assert_eq!(record.verdict, Verdict::Unmet);
    }

    #[test]
    fn a_battery_that_says_its_power_alone_or_its_energy_alone_is_measured_by_it() {
        for (missing, kept) in [
            ("energy_now", "battery-power"),
            ("power_now", "battery-drain"),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = laid_out(directory.path(), "Discharging\n");
            std::fs::remove_file(machine.path(&format!("/sys/class/power_supply/BAT0/{missing}")))
                .expect("removed");
            let mut pace = idle(&machine);
            pace.after.retain(|(path, _)| !path.ends_with(missing));
            let record = measured(&machine, &ten_seconds(), &mut pace);
            assert!(value(&record, kept).is_some(), "{record:?}");
            assert_eq!(
                record
                    .measures
                    .iter()
                    .filter(|measure| measure.name.starts_with("battery-"))
                    .count(),
                1
            );
        }
    }

    /// A clock that keeps its pauses and, at each, writes the GPU's RC6
    /// residency `rc6` says for it, in turn.
    struct Waits {
        machine: Machine,
        now: i64,
        pauses: Vec<Duration>,
        rc6: Vec<&'static str>,
    }

    impl Pace for Waits {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("short");
            self.pauses.push(duration);
            if !self.rc6.is_empty() {
                let residency = self.rc6.remove(0);
                self.machine.write(RC6, residency).expect("written");
            }
        }
    }

    /// The GPU's RC6 residency of the tests' card.
    const RC6: &str = "/sys/class/drm/card1/gt/gt0/rc6_residency_ms";

    /// The autosuspend delay of the tests' card's device.
    const DELAY: &str = "/sys/class/drm/card1/device/power/autosuspend_delay_ms";

    /// Verifies: M22.750's counters read outside the span, the GPU their
    /// reading woke asleep again before it opens (the coordinator's ruling
    /// on the review's finding 2). Technique: a GPU in RC6 throughout the
    /// settling and awake throughout the span. Oracle: the residency over
    /// the counters' span, read before the settling; the settling, the
    /// device's own delay and a second more.
    #[test]
    fn the_counters_are_read_before_a_settling_that_outlasts_the_gpu_s_autosuspend_delay() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        std::fs::create_dir_all(machine.path("/sys/class/drm/card1/gt/gt0")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/drm/card1/device/power"))
            .expect("laid out");
        // The device's delay in milliseconds, the span's seconds.
        let (delay, seconds) = (10_000, 10);
        let span = Duration::from_secs(u64::from(seconds));
        machine.write(RC6, "0\n").expect("written");
        machine
            .write(DELAY, &format!("{delay}\n"))
            .expect("written");
        let mut pace = Waits {
            machine: machine.clone(),
            now: 0,
            pauses: Vec::new(),
            // In RC6 the 11 s of the settling, out of it the 10 s of the
            // span.
            rc6: vec!["11000\n", "11000\n"],
        };
        let record = measured(
            &machine,
            &Settings {
                seconds: Some(seconds),
                ..Settings::default()
            },
            &mut pace,
        );
        assert_eq!(
            pace.pauses,
            [Duration::from_millis(delay) + super::SETTLED_AFTER, span]
        );
        // 11 s of RC6 in the counters' 21 s: read before the settling.
        assert_eq!(
            value(&record, "gpu-card1-gt0-rc6-residency"),
            Some((523, Unit::PerMille)),
            "{record:?}"
        );
        assert_ne!(record.verdict, Verdict::Invalid, "{record:?}");
        // A delay the device does not say leaves the span unknown.
        std::fs::remove_file(machine.path(DELAY)).expect("removed");
        let record = measured(
            &machine,
            &Settings {
                seconds: Some(seconds),
                ..Settings::default()
            },
            &mut Waits {
                machine: machine.clone(),
                now: 0,
                pauses: Vec::new(),
                rc6: Vec::new(),
            },
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence.iter().any(|said| said.starts_with(
                "/sys/class/drm/card1/device/power/autosuspend_delay_ms could not be read: how long reading the GPU's RC6 keeps it awake is not known"
            )),
            "{record:?}"
        );
        // A device that never suspends at runtime keeps nothing awake.
        machine.write(DELAY, "-1\n").expect("written");
        let mut pace = Waits {
            machine: machine.clone(),
            now: 0,
            pauses: Vec::new(),
            rc6: Vec::new(),
        };
        let record = measured(
            &machine,
            &Settings {
                seconds: Some(seconds),
                ..Settings::default()
            },
            &mut pace,
        );
        assert_ne!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(pace.pauses, [span]);
    }

    #[test]
    fn the_claim_is_asked_for_the_seconds_given() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = super::run(
            &Machine::under(directory.path()),
            &Settings {
                seconds: Some(1),
                ..Settings::default()
            },
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        let left_alone: i64 = record.evidence[0]
            .strip_prefix("the machine was measured for ")
            .and_then(|said| said.strip_suffix(" ms"))
            .and_then(|milliseconds| milliseconds.parse().ok())
            .expect("the time measured said first");
        // The wall clock's pause of the second given, and not of the minute
        // asked where none is: the record says the time that passed, at
        // least that second -- a lower bound, which load only lengthens --
        // and short of the minute. How far past the second the claim was
        // given a processor again is the machine's load, and no part of
        // what the claim was asked.
        assert!(
            (1_000..i64::from(SECONDS) * 1_000).contains(&left_alone),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn a_battery_without_energy_or_power_reports_what_it_has() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        std::fs::remove_file(machine.path("/sys/class/power_supply/BAT0/energy_now"))
            .expect("removed");
        std::fs::remove_file(machine.path("/sys/class/power_supply/BAT0/power_now"))
            .expect("removed");
        std::fs::remove_file(machine.path("/sys/class/power_supply/BAT0/status")).expect("removed");
        let mut pace = idle(&machine);
        pace.after.retain(|(path, _)| !path.contains("BAT0"));
        pace.after
            .push(("/sys/class/power_supply/BAT0/status", "Discharging\n"));
        let record = measured(&machine, &ten_seconds(), &mut pace);
        assert_eq!(value(&record, "battery-drain"), None);
        assert_eq!(value(&record, "battery-power"), None);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("BAT0 was \"\""))
        );
    }

    /// `unit`'s control group in the app slice of the person 1000's
    /// manager, holding a process or not.
    fn an_app_group(machine: &Machine, unit: &str, populated: bool) {
        let group = format!(
            "{}/user-1000.slice/user@1000.service/app.slice/{unit}",
            super::PERSONS
        );
        std::fs::create_dir_all(machine.path(&group)).expect("laid out");
        machine
            .write(
                &format!("{group}/cgroup.events"),
                &format!("populated {}\nfrozen 0\n", u8::from(populated)),
            )
            .expect("written");
    }

    #[test]
    fn a_window_where_an_app_ran_says_nothing_of_the_idle_machine_and_names_it() {
        // Verifies: R22.63. Technique: equivalence classes of a person's
        // app slice -- an app's unit holding a process, an app's unit
        // emptied, a unit of no app holding one -- and of the person's
        // slice: an app's unit below a group that is no service manager's,
        // a login session's scope, is no app the manager runs. Oracle:
        // specification, the verdict and the units named.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        an_app_group(&machine, "app-de.ts13.atomos.Calculator.service", true);
        an_app_group(&machine, "app-de.ts13.atomos.Clocks.service", false);
        an_app_group(&machine, "dbus.service", true);
        let session = format!(
            "{}/user-1000.slice/session-2.scope/app.slice/app-de.ts13.atomos.Weather.service",
            super::PERSONS
        );
        std::fs::create_dir_all(machine.path(&session)).expect("laid out");
        machine
            .write(
                &format!("{session}/cgroup.events"),
                "populated 1\nfrozen 0\n",
            )
            .expect("written");
        let record = measured(&machine, &ten_seconds(), &mut idle(&machine));
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "apps ran over the window, so it says nothing of the idle machine: \
                 app-de.ts13.atomos.Calculator.service"
            )
        );
        // Its measures are kept, for whoever reads why.
        assert_eq!(
            value(&record, "package-power"),
            Some((1_500, Unit::Milliwatts))
        );
    }

    #[test]
    fn a_window_where_no_app_ran_is_recorded_and_says_so() {
        // Verifies: R22.63. Technique: equivalence class -- an app's unit
        // emptied, the empty session. Oracle: specification.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        an_app_group(&machine, "app-de.ts13.atomos.Clocks.service", false);
        let record = measured(&machine, &ten_seconds(), &mut idle(&machine));
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("no app ran as the window opened or as it closed")
        );
    }
}
