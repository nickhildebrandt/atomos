// SPDX-License-Identifier: Apache-2.0

//! `thermal`: under a load on every processor the machine stays cool enough
//! and does not throttle for heat (roadmap M22.33's thermals; decision
//! 0263).
//!
//! The harness loads every processor for `seconds` with threads of its own
//! ([`crate::load`]: an integer spin, the same at every x86-64 level) and
//! reads, every half second, each thermal zone the kernel has --
//! skipping one whose temperature cannot be read, as `iwlwifi`'s with its
//! radio off says `ENODATA` -- and, before and after, the thermal
//! throttling the processors counted and the package's energy
//! ([`crate::energy`]).
//!
//! Each zone is held to its own trip points: the lowest of type `critical`
//! or `hot` above 0 °C (firmware writes -274 °C for a trip it does not set),
//! less [`MARGIN`]. A zone with no such trip is read and said, and holds to
//! nothing. The claim holds when every zone stayed below its bound and no
//! processor counted a throttle for heat.
//!
//! **Throttling is counted once per physical core and per package.** Each
//! processor counts its core's events itself (`core_throttle_count`,
//! `core_throttle_total_time_ms`), on its own thermal interrupt into its
//! own state of the kernel's (`therm_throt.c`) -- both threads of a core
//! with SMT count the same events -- and each processor of a package the
//! package's, so each count is taken once, the largest, for the processors
//! the kernel lists as one core (`topology/core_cpus_list`) or one package
//! (`topology/package_cpus_list`): summed over the processors, the test
//! laptop's 167 events of one core were said as 334 (measurement 0336). The
//! record carries the time throttled beside the events, and names each
//! core and package that throttled. The kernel counts that time in its
//! ticks (jiffies) as milliseconds, so a throttle shorter than a tick may
//! read as none or as a whole tick.
//!
//! **What the load started from is recorded.** Whether a short load at the
//! all-core turbo ratio reaches the processor's own regulation point
//! follows the temperature it starts at: on the test laptop a 30 s load
//! throttled for 0 to 8 ms whenever the package started at 30 °C or more,
//! and never from 27 to 29 °C (measurement 0336). So every zone's temperature at
//! the load's start is said, the package's own sensor
//! ([`PACKAGE_ZONE`]) measured where the kernel has it, and the fans' state
//! at the start and the end: a verdict that follows the room is seen as
//! one.
//!
//! **The load stops before the firmware has to act.** It is ended at the
//! first reading that finds any zone within [`MARGIN`] of its trip -- the
//! claim has failed by then, and a longer load would only bring the machine
//! nearer to its passive and critical trips -- and it never runs longer than
//! [`MOST`], whatever `seconds` asks.

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_hardware::throttling;

use crate::command::Settings;
use crate::energy::{self, Reading};
use crate::load::{Load, Spinning};
use crate::machine::Machine;
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "thermal";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 2] = ["M22.33", "0263"];

/// Seconds of load where none are given.
pub const SECONDS: u32 = 30;

/// The longest load, in seconds: ten minutes, the cap. A processor package
/// reaches its sustained power limit within seconds, and a heat sink's
/// temperature settles within minutes -- its thermal time constant is
/// minutes, not hours -- so ten minutes reach the steady state the claim is
/// about; a longer load measures nothing more and only keeps the machine
/// near its limits.
pub const MOST: u32 = 600;

/// How far below its lowest hot or critical trip a zone must stay, in
/// thousandths of a degree: the 5 K the firmware's own passive trips sit
/// below its critical ones on the test laptop (TCPU's 104.55 °C active and
/// 110.05 °C critical), so that a zone the firmware would begin to act on
/// fails the claim before the firmware has to.
pub const MARGIN: i64 = 5_000;

/// Where the kernel's thermal zones and cooling devices are.
pub const ZONES: &str = "/sys/class/thermal";

/// Where the kernel's processors are.
pub const PROCESSORS: &str = "/sys/devices/system/cpu";

/// Where the kernel's hardware monitors are, a fan's speed among what they
/// read.
pub const MONITORS: &str = "/sys/class/hwmon";

/// The type of the zone that reads the processor package's own sensor:
/// Intel's package thermal driver's, the temperature the processor itself
/// regulates by.
pub const PACKAGE_ZONE: &str = "x86_pkg_temp";

/// The type of a cooling device that is a fan: ACPI's fan driver's, for
/// every fan the firmware describes (`PNP0C0B`, and Intel's `INT3404` and
/// `INTC10xx` fans).
pub const FAN: &str = "Fan";

/// How often the zones are read under load.
const SAMPLE: Duration = Duration::from_millis(500);

/// A thermal zone: its name, its kind and its bound.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Zone {
    /// `thermal_zoneN`.
    name: String,
    /// What the firmware calls it: `x86_pkg_temp`, `TCPU`, `acpitz`.
    kind: String,
    /// Its lowest hot or critical trip above 0 °C, if any.
    trip: Option<i64>,
    /// What it read as the load began, if it was read.
    start: Option<i64>,
    /// The hottest it was read under the load, if it was read at all.
    hottest: Option<i64>,
}

impl Zone {
    /// Whether the zone has come within [`MARGIN`] of its trip.
    fn near(&self) -> bool {
        matches!((self.trip, self.hottest), (Some(trip), Some(hottest)) if trip - hottest < MARGIN)
    }

    /// Its temperature now, where it can be read.
    fn temperature(&self, machine: &Machine) -> Option<i64> {
        machine.integer(&format!("{ZONES}/{}/temp", self.name)).ok()
    }
}

/// The machine's zones, their trips read.
fn zones(machine: &Machine) -> Vec<Zone> {
    machine
        .names(ZONES)
        .into_iter()
        .filter(|name| name.starts_with("thermal_zone"))
        .map(|name| {
            let directory = format!("{ZONES}/{name}");
            let trip = machine
                .names(&directory)
                .iter()
                .filter_map(|file| file.strip_suffix("_type"))
                .filter(|trip| {
                    machine
                        .text(&format!("{directory}/{trip}_type"))
                        .is_ok_and(|kind| matches!(kind.trim(), "critical" | "hot"))
                })
                .filter_map(|trip| machine.integer(&format!("{directory}/{trip}_temp")).ok())
                .filter(|temperature| *temperature > 0)
                .min();
            Zone {
                kind: machine
                    .text(&format!("{directory}/type"))
                    .map_or_default(|kind| kind.trim().to_owned()),
                trip,
                start: None,
                hottest: None,
                name,
            }
        })
        .collect()
}

/// The machine's fans as the kernel shows them, a phrase each: every
/// cooling device of the type [`FAN`] by its state of its most, and every
/// hardware monitor's fan by its speed (`fan<N>_input`).
fn fans(machine: &Machine) -> Vec<String> {
    let mut fans = Vec::new();
    for device in machine
        .names(ZONES)
        .into_iter()
        .filter(|name| name.starts_with("cooling_device"))
    {
        let directory = format!("{ZONES}/{device}");
        if !machine
            .text(&format!("{directory}/type"))
            .is_ok_and(|kind| kind.trim() == FAN)
        {
            continue;
        }
        fans.push(
            match (
                machine.integer(&format!("{directory}/cur_state")),
                machine.integer(&format!("{directory}/max_state")),
            ) {
                (Ok(state), Ok(most)) => format!("{device} ({FAN}) at state {state} of {most}"),
                _ => format!("{device} ({FAN}) with a state that could not be read"),
            },
        );
    }
    for monitor in machine.names(MONITORS) {
        let directory = format!("{MONITORS}/{monitor}");
        let named = machine
            .text(&format!("{directory}/name"))
            .map_or_else(|_| monitor.clone(), |name| name.trim().to_owned());
        for file in machine.names(&directory) {
            let Some(fan) = file
                .strip_suffix("_input")
                .filter(|fan| fan.starts_with("fan"))
            else {
                continue;
            };
            fans.push(match machine.integer(&format!("{directory}/{file}")) {
                Ok(speed) => format!("{monitor} ({named}) {fan} at {speed} rpm"),
                Err(_) => format!("{monitor} ({named}) {fan} with a speed that could not be read"),
            });
        }
    }
    fans
}

/// The sentence that says the fans `when`.
fn fanned(machine: &Machine, when: &str) -> String {
    let fans = fans(machine);
    if fans.is_empty() {
        format!("the kernel shows no fan at the load's {when}")
    } else {
        format!("the fans at the load's {when}: {}", fans.join("; "))
    }
}

/// What a physical core or a package counted of its throttling for heat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Throttling {
    /// The times it began to throttle.
    events: i64,
    /// How long it throttled, in milliseconds.
    milliseconds: i64,
}

/// Each physical core's throttling and each package's, once each, by the
/// processors the kernel lists as it; and what of them could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Throttles {
    /// The physical cores', by `topology/core_cpus_list`.
    cores: BTreeMap<String, Throttling>,
    /// The packages', by `topology/package_cpus_list`.
    packages: BTreeMap<String, Throttling>,
    /// What could not be read, each said with its file.
    unread: Vec<String>,
}

/// The throttling for heat every core and package of the machine has
/// counted, as atomos-hardware's one reader of the hardware's throttling
/// takes it once per core and per package
/// ([`atomos_hardware::throttling`]): a processor whose topology says
/// nothing is a core and a package by itself, and a file that does not say
/// what the kernel writes is said, with its processor's counts left out.
fn throttles(machine: &Machine) -> Throttles {
    let read = throttling::Throttling::of(machine.root(), throttling::Gpus::Unasked);
    let mut throttles = Throttles::default();
    let counts = read
        .counts
        .iter()
        .filter(|count| count.reason == throttling::Reason::PROCESSOR_THERMAL)
        .filter_map(|count| Some((count.part.processors()?, count)));
    for (processors, count) in counts {
        let counted = if matches!(count.part, throttling::Part::Core(_)) {
            &mut throttles.cores
        } else {
            &mut throttles.packages
        };
        let kept = counted.entry(processors.to_owned()).or_default();
        let value = i64::try_from(count.value).unwrap_or(i64::MAX);
        if count.measure == throttling::Measure::Events {
            kept.events = value;
        } else {
            kept.milliseconds = value;
        }
    }
    throttles.unread = read
        .unsaid
        .iter()
        .filter(|unsaid| matches!(unsaid.silence, throttling::Silence::Unread(_)))
        .map(ToString::to_string)
        .collect();
    throttles
}

/// What `after` counted since `before`: the cores' and the packages'
/// throttling together, and a sentence for each core and package that
/// throttled and for each file that could not be read.
fn counted(before: &Throttles, after: &Throttles) -> (Throttling, Throttling, Vec<String>) {
    let mut said: Vec<String> = before.unread.clone();
    for unread in &after.unread {
        if !said.contains(unread) {
            said.push(unread.clone());
        }
    }
    let mut since = |what: &str,
                     before: &BTreeMap<String, Throttling>,
                     after: &BTreeMap<String, Throttling>| {
        let mut total = Throttling::default();
        for (processors, now) in after {
            let was = before.get(processors).copied().unwrap_or_default();
            let events = now.events - was.events;
            let milliseconds = now.milliseconds - was.milliseconds;
            if events != 0 || milliseconds != 0 {
                said.push(format!(
                    "the {what} of processors {processors} throttled {events} times, for {milliseconds} ms"
                ));
            }
            total.events += events;
            total.milliseconds += milliseconds;
        }
        total
    };
    let cores = since("core", &before.cores, &after.cores);
    let packages = since("package", &before.packages, &after.packages);
    (cores, packages, said)
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    measured(machine, settings, &mut Wall, &mut Spinning::default())
}

/// The claim asked of `machine`, its time read and its waits made by
/// `pace`, the load made by `load`.
pub fn measured(
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    load: &mut impl Load,
) -> Record {
    let asked = settings.seconds.unwrap_or(SECONDS);
    let seconds = asked.min(MOST);
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Held,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    if asked > seconds {
        record.evidence.push(format!(
            "{asked} s of load were asked; the load is capped at {MOST} s, past the steady state it measures"
        ));
    }
    let mut zones = zones(machine);
    if zones.is_empty() {
        record.verdict = Verdict::Unmet;
        record
            .evidence
            .push("the machine has no thermal zone".to_owned());
        return record;
    }
    for zone in &mut zones {
        zone.start = zone.temperature(machine);
    }
    record.evidence.push(started(&zones));
    if let Some(package) = zones
        .iter()
        .find(|zone| zone.kind == PACKAGE_ZONE)
        .and_then(|zone| zone.start)
    {
        record.measures.push(Measure::new(
            "package-at-start",
            package,
            Unit::Millicelsius,
        ));
    }
    record.evidence.push(fanned(machine, "start"));
    let before = throttles(machine);
    let start = pace.now();
    let energy_before = Reading::of(machine, start);
    let until = start + i64::from(seconds) * 1_000_000_000;
    load.begin();
    let near = loop {
        for zone in &mut zones {
            if let Some(temperature) = zone.temperature(machine) {
                zone.hottest = Some(
                    zone.hottest
                        .map_or(temperature, |hottest| hottest.max(temperature)),
                );
            }
        }
        if let Some(zone) = zones.iter().find(|zone| zone.near()) {
            break Some(format!("{} ({})", zone.name, zone.kind));
        }
        if pace.now() >= until {
            break None;
        }
        pace.pause(SAMPLE);
    };
    // The claim judges the heat the load made; how much of each processor
    // the load held is the latency claims' to judge.
    let _held = load.end();
    let end = pace.now();
    if let Some(zone) = near {
        record.evidence.push(format!(
            "the load was ended after {} ms of the {seconds} s, as {zone} came within {MARGIN} mK of its trip",
            (end - start) / 1_000_000
        ));
    }
    if let (Ok(before), Ok(after)) = (energy_before, Reading::of(machine, end))
        && let Some(power) = energy::milliwatts(&before, &after)
    {
        record.measures.push(Measure::new(
            "package-power-under-load",
            power,
            Unit::Milliwatts,
        ));
    }
    let (cores, packages, throttled) = counted(&before, &throttles(machine));
    record.evidence.push(fanned(machine, "end"));
    record.evidence.extend(throttled);
    judged(record, &zones, cores, packages, (end - start) / 1_000_000)
}

/// The sentence that says what each zone read as the load began.
fn started(zones: &[Zone]) -> String {
    let read: Vec<String> = zones
        .iter()
        .filter_map(|zone| {
            zone.start
                .map(|start| format!("{} ({}) {start} mC", zone.name, zone.kind))
        })
        .collect();
    if read.is_empty() {
        "no zone could be read as the load began".to_owned()
    } else {
        format!("as the load began: {}", read.join(", "))
    }
}

/// The record judged from what `zones` reached and the throttling the
/// cores and the packages counted. `loaded` is how long the load ran, in
/// milliseconds.
fn judged(
    mut record: Record,
    zones: &[Zone],
    cores: Throttling,
    packages: Throttling,
    loaded: i64,
) -> Record {
    record.evidence.push(format!(
        "every processor loaded for {loaded} ms; each zone held to its lowest hot or critical trip less {MARGIN} mK"
    ));
    let mut faults = Vec::new();
    let mut least: Option<i64> = None;
    for zone in zones {
        let Some(hottest) = zone.hottest else {
            record
                .evidence
                .push(format!("{} ({}) could not be read", zone.name, zone.kind));
            continue;
        };
        match zone.trip {
            Some(trip) => {
                let margin = trip - hottest;
                least = Some(least.map_or(margin, |least| least.min(margin)));
                record.evidence.push(format!(
                    "{} ({}) reached {} mC, its trip at {} mC",
                    zone.name, zone.kind, hottest, trip
                ));
                if zone.near() {
                    faults.push(format!(
                        "{} ({}) came within {} mK of its trip",
                        zone.name, zone.kind, margin
                    ));
                }
            }
            None => record.evidence.push(format!(
                "{} ({}) reached {} mC, with no trip to hold it to",
                zone.name, zone.kind, hottest
            )),
        }
    }
    let Some(hottest) = zones.iter().filter_map(|zone| zone.hottest).max() else {
        record.verdict = Verdict::Unmet;
        record
            .evidence
            .push("no thermal zone could be read".to_owned());
        return record;
    };
    record
        .measures
        .push(Measure::new("hottest", hottest, Unit::Millicelsius));
    if let Some(least) = least {
        record
            .measures
            .push(Measure::new("least-margin", least, Unit::Millicelsius));
    }
    for (name, value, unit) in [
        ("core-throttles", cores.events, Unit::Count),
        ("core-throttle-time", cores.milliseconds, Unit::Milliseconds),
        ("package-throttles", packages.events, Unit::Count),
        (
            "package-throttle-time",
            packages.milliseconds,
            Unit::Milliseconds,
        ),
    ] {
        record.measures.push(Measure::new(name, value, unit));
    }
    if cores.events > 0 || packages.events > 0 {
        faults.push(format!(
            "the processors throttled for heat: {} core and {} package events, each core and package counted once",
            cores.events, packages.events
        ));
    }
    if !faults.is_empty() {
        record.verdict = Verdict::Failed;
        record.evidence.extend(faults);
    }
    record
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{PROCESSORS, Throttles, ZONES, counted, measured};
    use crate::command::Settings;
    use crate::energy::PACKAGE;
    use crate::load::{Load, Spun};
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::record::{Record, Unit, Verdict};

    /// What could not be read before the load and after it is said once
    /// each, the earlier first: a file unread at both ends once.
    #[test]
    fn a_file_unread_before_or_after_the_load_is_said_once() {
        let unread = |files: &[&str]| Throttles {
            unread: files.iter().map(|file| (*file).to_owned()).collect(),
            ..Throttles::default()
        };
        let (_, _, said) = counted(&unread(&["a", "b"]), &unread(&["b", "c"]));
        assert_eq!(said, ["a", "b", "c"]);
    }

    /// A load of a test's own, whose begin and end are counted.
    #[derive(Default)]
    struct Counted {
        begun: u32,
        ended: u32,
    }

    impl Load for Counted {
        fn begin(&mut self) {
            self.begun += 1;
        }

        fn end(&mut self) -> Spun {
            self.ended += 1;
            Spun::default()
        }
    }

    /// A load that, as it ends, sets each of `counts` -- a processor's
    /// thermal-throttle file and its value -- as the kernel would have
    /// counted under it.
    struct Throttled {
        machine: Machine,
        counts: Vec<(&'static str, &'static str)>,
    }

    impl Load for Throttled {
        fn begin(&mut self) {}

        fn end(&mut self) -> Spun {
            for (file, value) in &self.counts {
                self.machine
                    .write(&format!("{PROCESSORS}/{file}"), value)
                    .expect("written");
            }
            Spun::default()
        }
    }

    /// A clock whose pauses heat the package's zone by a degree each and
    /// spend a joule.
    struct Heating {
        machine: Machine,
        now: i64,
        temperature: i64,
        microjoules: i64,
    }

    impl Heating {
        fn on(machine: &Machine) -> Self {
            Self {
                machine: machine.clone(),
                now: 0,
                temperature: 60_000,
                microjoules: 0,
            }
        }
    }

    impl Pace for Heating {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("short");
            self.temperature += 1_000;
            self.microjoules += 1_000_000;
            self.machine
                .write(
                    &format!("{ZONES}/thermal_zone1/temp"),
                    &self.temperature.to_string(),
                )
                .expect("written");
            self.machine
                .write(
                    &format!("{PACKAGE}/energy_uj"),
                    &self.microjoules.to_string(),
                )
                .expect("written");
        }
    }

    /// A machine laid out as the kernel shows the test laptop's, in small:
    /// a zone with trips, one that cannot be read and one with none; the
    /// package's sensor; a fan; and three processors in one package, the
    /// first two the threads of one physical core, each core's and the
    /// package's throttling shown under every processor of it.
    fn laid_out(directory: &std::path::Path, critical: &str) -> Machine {
        let machine = Machine::under(directory);
        for zone in [
            "thermal_zone1",
            "thermal_zone16",
            "thermal_zone17",
            "thermal_zone2",
            "cooling_device12",
            "cooling_device3",
        ] {
            std::fs::create_dir_all(machine.path(&format!("{ZONES}/{zone}"))).expect("laid out");
        }
        std::fs::create_dir_all(machine.path(PACKAGE)).expect("laid out");
        for (path, contents) in [
            ("thermal_zone1/type", "TCPU\n"),
            ("thermal_zone1/temp", "60000\n"),
            ("thermal_zone1/trip_point_0_type", "critical\n"),
            ("thermal_zone1/trip_point_0_temp", critical),
            ("thermal_zone1/trip_point_1_type", "passive\n"),
            ("thermal_zone1/trip_point_1_temp", "70000\n"),
            ("thermal_zone1/trip_point_2_type", "hot\n"),
            ("thermal_zone1/trip_point_2_temp", "-274000\n"),
            ("thermal_zone16/type", "iwlwifi_1\n"),
            ("thermal_zone17/type", "x86_pkg_temp\n"),
            ("thermal_zone17/temp", "31000\n"),
            ("thermal_zone2/type", "INT3400 Thermal\n"),
            ("thermal_zone2/temp", "20000\n"),
            ("cooling_device12/type", "Fan\n"),
            ("cooling_device12/cur_state", "1\n"),
            ("cooling_device12/max_state", "3\n"),
            ("cooling_device3/type", "Processor\n"),
            ("cooling_device3/cur_state", "0\n"),
        ] {
            machine
                .write(&format!("{ZONES}/{path}"), contents)
                .expect("written");
        }
        for (path, contents) in [
            ("/sys/class/powercap/intel-rapl:0/energy_uj", "0\n"),
            (
                "/sys/class/powercap/intel-rapl:0/max_energy_range_uj",
                "262143328850\n",
            ),
        ] {
            machine.write(path, contents).expect("written");
        }
        // cpu2 is one thread of a core whose other is offline.
        for (processor, core) in [("cpu0", "0-1"), ("cpu1", "0-1"), ("cpu2", "2-3")] {
            for directory in ["thermal_throttle", "topology"] {
                std::fs::create_dir_all(
                    machine.path(&format!("{PROCESSORS}/{processor}/{directory}")),
                )
                .expect("laid out");
            }
            for (file, value) in [
                ("topology/core_cpus_list", core),
                ("topology/package_cpus_list", "0-2"),
                ("thermal_throttle/core_throttle_count", "2"),
                ("thermal_throttle/core_throttle_total_time_ms", "4"),
                ("thermal_throttle/package_throttle_count", "1"),
                ("thermal_throttle/package_throttle_total_time_ms", "3"),
            ] {
                machine
                    .write(
                        &format!("{PROCESSORS}/{processor}/{file}"),
                        &format!("{value}\n"),
                    )
                    .expect("written");
            }
        }
        std::fs::create_dir_all(machine.path(&format!("{PROCESSORS}/cpufreq"))).expect("laid out");
        machine
    }

    fn value(record: &Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    fn settings(seconds: u32) -> Settings {
        Settings {
            seconds: Some(seconds),
            ..Settings::default()
        }
    }

    fn asked(machine: &Machine) -> (Record, Counted) {
        let mut load = Counted::default();
        let record = measured(machine, &settings(10), &mut Heating::on(machine), &mut load);
        (record, load)
    }

    #[test]
    fn a_zone_well_below_its_trip_and_no_throttle_hold() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        let (record, load) = asked(&machine);
        assert_eq!((load.begun, load.ended), (1, 1));
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        // 20 pauses of half a second: 80 degrees at the end.
        assert_eq!(value(&record, "hottest"), Some(80_000));
        assert_eq!(value(&record, "least-margin"), Some(30_050));
        assert_eq!(value(&record, "core-throttles"), Some(0));
        assert_eq!(value(&record, "core-throttle-time"), Some(0));
        assert_eq!(value(&record, "package-throttles"), Some(0));
        assert_eq!(value(&record, "package-throttle-time"), Some(0));
        // 20 J in 10 s.
        assert_eq!(value(&record, "package-power-under-load"), Some(2_000));
        assert!(
            record
                .measures
                .iter()
                .any(|measure| measure.unit == Unit::Millicelsius)
        );
        let said = record.evidence.join("\n");
        assert!(
            said.contains("thermal_zone16 (iwlwifi_1) could not be read"),
            "{said}"
        );
        assert!(
            said.contains("thermal_zone2 (INT3400 Thermal) reached 20000 mC, with no trip"),
            "{said}"
        );
        assert!(
            said.contains("thermal_zone1 (TCPU) reached 80000 mC, its trip at 110050 mC"),
            "{said}"
        );
    }

    #[test]
    fn the_temperatures_and_the_fans_the_load_started_from_are_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        std::fs::create_dir_all(machine.path("/sys/class/hwmon/hwmon4")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/hwmon/hwmon5")).expect("laid out");
        for (path, contents) in [
            ("/sys/class/hwmon/hwmon4/name", "acpi_fan\n"),
            ("/sys/class/hwmon/hwmon4/fan1_input", "2150\n"),
            ("/sys/class/hwmon/hwmon4/fan1_label", "the fan\n"),
            ("/sys/class/hwmon/hwmon4/temp1_input", "40000\n"),
            ("/sys/class/hwmon/hwmon5/fan2_input", "spinning\n"),
        ] {
            machine.write(path, contents).expect("written");
        }
        let (record, _) = asked(&machine);
        assert_eq!(value(&record, "package-at-start"), Some(31_000));
        assert_eq!(
            record.evidence[0],
            "as the load began: thermal_zone1 (TCPU) 60000 mC, thermal_zone17 (x86_pkg_temp) \
             31000 mC, thermal_zone2 (INT3400 Thermal) 20000 mC"
        );
        let fans = "cooling_device12 (Fan) at state 1 of 3; hwmon4 (acpi_fan) fan1 at 2150 rpm; \
                    hwmon5 (hwmon5) fan2 with a speed that could not be read";
        assert_eq!(
            record.evidence[1],
            format!("the fans at the load's start: {fans}")
        );
        assert_eq!(
            record.evidence[2],
            format!("the fans at the load's end: {fans}")
        );
    }

    #[test]
    fn a_machine_without_a_fan_or_a_package_sensor_says_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        for device in ["cooling_device12", "thermal_zone17"] {
            std::fs::remove_dir_all(machine.path(&format!("{ZONES}/{device}"))).expect("removed");
        }
        let (record, _) = asked(&machine);
        assert_eq!(value(&record, "package-at-start"), None);
        assert_eq!(
            record.evidence[1],
            "the kernel shows no fan at the load's start"
        );
        assert_eq!(
            record.evidence[2],
            "the kernel shows no fan at the load's end"
        );
        // A fan whose state does not read is said as one.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        std::fs::remove_file(machine.path(&format!("{ZONES}/cooling_device12/max_state")))
            .expect("removed");
        let (record, _) = asked(&machine);
        assert_eq!(
            record.evidence[1],
            "the fans at the load's start: cooling_device12 (Fan) with a state that could not be read"
        );
    }

    #[test]
    fn a_core_s_throttling_is_counted_once_though_each_of_its_processors_shows_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        // The test laptop's round 3: one P-core's 167 events, shown under
        // both of its threads, and the package's 31.
        let mut load = Throttled {
            machine: machine.clone(),
            counts: vec![
                ("cpu0/thermal_throttle/core_throttle_count", "169\n"),
                ("cpu1/thermal_throttle/core_throttle_count", "169\n"),
                ("cpu0/thermal_throttle/core_throttle_total_time_ms", "12\n"),
                ("cpu1/thermal_throttle/core_throttle_total_time_ms", "12\n"),
                ("cpu0/thermal_throttle/package_throttle_count", "32\n"),
                ("cpu1/thermal_throttle/package_throttle_count", "32\n"),
                ("cpu2/thermal_throttle/package_throttle_count", "32\n"),
                (
                    "cpu0/thermal_throttle/package_throttle_total_time_ms",
                    "55\n",
                ),
            ],
        };
        let record = measured(
            &machine,
            &settings(10),
            &mut Heating::on(&machine),
            &mut load,
        );
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(value(&record, "core-throttles"), Some(167));
        assert_eq!(value(&record, "core-throttle-time"), Some(8));
        assert_eq!(value(&record, "package-throttles"), Some(31));
        assert_eq!(value(&record, "package-throttle-time"), Some(52));
        let said = record.evidence.join("\n");
        for line in [
            "the core of processors 0-1 throttled 167 times, for 8 ms",
            "the package of processors 0-2 throttled 31 times, for 52 ms",
            "the processors throttled for heat: 167 core and 31 package events, each core and \
             package counted once",
        ] {
            assert!(said.contains(line), "{said}");
        }
        assert!(!said.contains("processors 2-3 throttled"), "{said}");
        let time = record
            .measures
            .iter()
            .find(|measure| measure.name == "core-throttle-time")
            .map(|measure| measure.unit);
        assert_eq!(time, Some(Unit::Milliseconds));
    }

    /// Requirement: M22.33, M7.83 -- a count that does not say what the
    /// kernel writes is said once, with its file, and its processor's
    /// counts are left out, never taken as none. Technique: a malformed
    /// count before and after the load. Oracle: `therm_throt.c`'s `%lu\n`.
    #[test]
    fn a_count_that_does_not_read_is_said_once_and_its_processor_left_out() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        let file = format!("{PROCESSORS}/cpu2/thermal_throttle/core_throttle_count");
        machine.write(&file, "many\n").expect("written");
        let mut load = Throttled {
            machine: machine.clone(),
            counts: vec![("cpu0/thermal_throttle/core_throttle_count", "3\n")],
        };
        let record = measured(
            &machine,
            &settings(10),
            &mut Heating::on(&machine),
            &mut load,
        );
        let said = format!(
            "processors: {} says \"many\\n\", which is not what the kernel writes there",
            machine.path(&file).display()
        );
        let times = record
            .evidence
            .iter()
            .filter(|sentence| **sentence == said)
            .count();
        assert_eq!(times, 1, "{:?}", record.evidence);
        // The core of processors 0-1 counted on; that of 2-3, unread, not.
        assert_eq!(value(&record, "core-throttles"), Some(1));
    }

    #[test]
    fn a_processor_whose_topology_does_not_read_is_a_core_and_a_package_by_itself() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        std::fs::remove_dir_all(machine.path(&format!("{PROCESSORS}/cpu2/topology")))
            .expect("removed");
        // Its package's count is its own: one the others do not show.
        let mut load = Throttled {
            machine: machine.clone(),
            counts: vec![
                ("cpu2/thermal_throttle/core_throttle_count", "5\n"),
                ("cpu2/thermal_throttle/package_throttle_count", "4\n"),
            ],
        };
        let record = measured(
            &machine,
            &settings(10),
            &mut Heating::on(&machine),
            &mut load,
        );
        assert_eq!(value(&record, "core-throttles"), Some(3));
        assert_eq!(value(&record, "package-throttles"), Some(3));
        for sentence in [
            "the core of processors 2 throttled 3 times, for 0 ms",
            "the package of processors 2 throttled 3 times, for 0 ms",
        ] {
            assert!(
                record.evidence.contains(&sentence.to_owned()),
                "{sentence}: {:?}",
                record.evidence
            );
        }
        assert!(
            !record
                .evidence
                .iter()
                .any(|sentence| sentence.contains("processors 0-2 throttled")),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn a_zone_near_its_trip_or_a_throttle_fails_the_claim() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "83000\n");
        let mut load = Throttled {
            machine: machine.clone(),
            counts: vec![("cpu2/thermal_throttle/core_throttle_count", "5\n")],
        };
        let record = measured(
            &machine,
            &settings(10),
            &mut Heating::on(&machine),
            &mut load,
        );
        assert_eq!(record.verdict, Verdict::Failed);
        // Ended at the first reading within 5 K of the 83 degree trip: 79
        // degrees after 19 pauses, not 80 after the 20 asked.
        assert_eq!(value(&record, "hottest"), Some(79_000));
        assert_eq!(value(&record, "least-margin"), Some(4_000));
        assert_eq!(value(&record, "core-throttles"), Some(3));
        let said = record.evidence.join("\n");
        assert!(
            said.contains(
                "the load was ended after 9500 ms of the 10 s, as thermal_zone1 (TCPU) came within 5000 mK of its trip"
            ),
            "{said}"
        );
        assert!(
            said.contains("thermal_zone1 (TCPU) came within 4000 mK of its trip"),
            "{said}"
        );
        assert!(
            said.contains("throttled for heat: 3 core and 0 package events"),
            "{said}"
        );
    }

    #[test]
    fn a_load_asked_past_the_cap_ends_at_the_cap() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "10000000\n");
        let mut load = Counted::default();
        let mut pace = Heating::on(&machine);
        let record = measured(&machine, &settings(3_600), &mut pace, &mut load);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(pace.now, 600_000_000_000, "ten minutes and no more");
        assert_eq!((load.begun, load.ended), (1, 1));
        assert_eq!(
            record.evidence[0],
            "3600 s of load were asked; the load is capped at 600 s, past the steady state it measures"
        );
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("every processor loaded for 600000 ms"))
        );
    }

    #[test]
    fn a_machine_without_zones_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let (record, load) = asked(&machine);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.evidence, ["the machine has no thermal zone"]);
        assert_eq!(load.begun, 0);
    }

    #[test]
    fn zones_none_of_which_reads_leave_the_claim_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        for zone in ["thermal_zone1", "thermal_zone17", "thermal_zone2"] {
            std::fs::remove_file(machine.path(&format!("{ZONES}/{zone}/temp"))).expect("removed");
        }
        std::fs::remove_dir_all(machine.path(PACKAGE)).expect("removed");
        let mut pace = crate::pace::Wall;
        let record = measured(&machine, &settings(1), &mut pace, &mut Counted::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence[0],
            "no zone could be read as the load began"
        );
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("no thermal zone could be read")
        );
        assert_eq!(value(&record, "package-power-under-load"), None);
    }

    #[test]
    fn a_zone_with_no_trip_alone_holds_with_no_margin_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "110050\n");
        for trip in ["trip_point_0", "trip_point_1", "trip_point_2"] {
            std::fs::remove_file(machine.path(&format!("{ZONES}/thermal_zone1/{trip}_type")))
                .expect("removed");
        }
        let (record, _) = asked(&machine);
        assert_eq!(record.verdict, Verdict::Held);
        assert_eq!(value(&record, "least-margin"), None);
        assert_eq!(value(&record, "hottest"), Some(80_000));
    }

    #[test]
    fn the_claim_on_a_machine_without_zones_is_unmet_at_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = super::run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
    }
}
