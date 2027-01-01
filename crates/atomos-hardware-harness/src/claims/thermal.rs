// SPDX-License-Identifier: Apache-2.0

//! `thermal`: under a load on every processor the machine stays cool enough
//! and does not throttle for heat (roadmap M22.33's thermals; decision
//! 0263).
//!
//! The harness loads every processor for `seconds` with threads of its own
//! and reads, every half second, each thermal zone the kernel has --
//! skipping one whose temperature cannot be read, as `iwlwifi`'s with its
//! radio off says `ENODATA` -- and, before and after, the thermal
//! throttling the processors counted and the package's energy
//! ([`crate::energy`]).
//!
//! **The load is an integer spin, the same at every x86-64 level.** Each
//! thread turns a count in memory and reads whether it is to stop (`spin`):
//! an increment, a load, a test and a branch -- general-purpose integer
//! instructions of x86-64's baseline alone, no vector instruction and none
//! a later level adds. atomos builds everything for x86-64-v3 (decision
//! 0301); a copy built for v2 only to compare held byte for byte the same
//! four instructions (measurement 0336), so a verdict would not follow the
//! level; a test holds the loop as built to that.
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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_hardware::throttling;

use crate::command::Settings;
use crate::energy::{self, Reading};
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

/// A load on the machine's processors.
pub trait Load {
    /// The load begun.
    fn begin(&mut self);

    /// The load ended.
    fn end(&mut self);
}

/// The harness's own threads, one a processor, each spinning until it is
/// ended.
#[derive(Debug, Default)]
pub struct Spinning {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<u64>>,
}

impl Load for Spinning {
    fn begin(&mut self) {
        // Ordering: Relaxed -- a stop flag that publishes no data; the threads that read it
        // are spawned after this store, and spawning synchronises.
        self.stop.store(false, Ordering::Relaxed);
        let processors = std::thread::available_parallelism().map_or(1, usize::from);
        self.threads = (0..processors)
            .map(|_| {
                let stop = Arc::clone(&self.stop);
                std::thread::spawn(move || spin(&stop))
            })
            .collect();
    }

    fn end(&mut self) {
        // Ordering: Relaxed -- a stop flag that publishes no data: the threads that poll it
        // only end, and `join` below synchronises with each.
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            // A spinning thread cannot panic; one that did is no load the
            // harness lost a measure by.
            let _turned = thread.join();
        }
    }
}

/// One processor's load: a count turned in memory until `stop` is set, a
/// turn at least -- a thread ended before it began turns once all the same
/// -- and the turns made.
///
/// A function of its own, never inlined, so that the loop the machine runs
/// is one piece of code, which a test reads as it was built: an increment
/// of the count (kept in memory by `black_box`), a load of `stop`, a test
/// and a branch back, each a general-purpose integer instruction of
/// x86-64's baseline.
#[inline(never)]
fn spin(stop: &AtomicBool) -> u64 {
    let mut turns: u64 = 0;
    loop {
        turns = std::hint::black_box(turns.wrapping_add(1));
        // Ordering: Relaxed -- a stop flag only polled; it publishes no data, and on seeing it
        // the thread only ends.
        if stop.load(Ordering::Relaxed) {
            break turns;
        }
    }
}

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
    load.end();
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

    use super::{Load, Spinning, Throttles, ZONES, counted, measured};
    use crate::command::Settings;
    use crate::energy::PACKAGE;
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::record::{Record, Unit, Verdict};

    /// Where the kernel's processors are, which atomos-hardware's reader of
    /// their throttling reads ([`atomos_hardware::throttling`]).
    const PROCESSORS: &str = "/sys/devices/system/cpu";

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

        fn end(&mut self) {
            self.ended += 1;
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

        fn end(&mut self) {
            for (file, value) in &self.counts {
                self.machine
                    .write(&format!("{PROCESSORS}/{file}"), value)
                    .expect("written");
            }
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

    #[test]
    fn the_harness_s_own_load_spins_every_processor_until_ended() {
        let mut load = Spinning::default();
        load.begin();
        assert_eq!(
            load.threads.len(),
            std::thread::available_parallelism().map_or(1, usize::from)
        );
        load.end();
        assert!(load.threads.is_empty());
        // Ended before it began, a spin turns once.
        let stop = std::sync::atomic::AtomicBool::new(true);
        assert_eq!(super::spin(&stop), 1);
    }

    /// The load's loop as this build compiled it -- optimised as the
    /// harness the laptop runs is (the workspace's manifest builds the
    /// crate's tests at `opt-level` 3, for `x86-64-v3` as every build) --
    /// read from the test's own memory and decoded: general-purpose
    /// integer instructions of x86-64's baseline alone, the whole loop in
    /// the one function, so that the load is the same at every level a
    /// harness is built for.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_load_s_loop_is_baseline_integer_instructions_alone() {
        use std::io::{Read as _, Seek as _, SeekFrom};

        let entry = super::spin as fn(&std::sync::atomic::AtomicBool) -> u64 as usize;
        let mut memory = std::fs::File::open("/proc/self/mem").expect("the test's own memory");
        memory
            .seek(SeekFrom::Start(u64::try_from(entry).expect("an address")))
            .expect("the function's address");
        // Up to 256 bytes: fewer where the mapping of the code ends
        // sooner, which the decoder says as code that ends within an
        // instruction.
        let mut code = Vec::new();
        let _ended = memory.take(256).read_to_end(&mut code);
        let decoded = instructions::reachable(&code)
            .unwrap_or_else(|why| panic!("{why}; the function's code: {code:02x?}"));
        assert!(
            decoded.iter().any(|instruction| matches!(
                instruction.flow,
                instructions::Flow::Branch(target) | instructions::Flow::Jump(target)
                    if target <= instruction.offset
            )),
            "no branch back, so no loop: {decoded:?}"
        );
    }

    /// A decoder of the general-purpose integer instructions of x86-64's
    /// baseline, of the test's own (Intel's Software Developer's Manual,
    /// volume 2, appendix A's opcode maps), which knows nothing else: a
    /// vector instruction (VEX, EVEX, and the `0F` map's SSE rows), x87, a
    /// call, and any instruction a level after the baseline adds (`POPCNT`,
    /// `LZCNT` and `TZCNT`, `MOVBE`, BMI's) are refused by name or as
    /// unknown.
    #[cfg(target_arch = "x86_64")]
    mod instructions {
        /// Where an instruction leaves the code to go on.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Flow {
            /// On to the next instruction.
            Next,
            /// A conditional jump to the instruction at this offset, or on
            /// to the next.
            Branch(usize),
            /// A jump to the instruction at this offset.
            Jump(usize),
            /// Back to the caller.
            Return,
        }

        /// One instruction decoded.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) struct Instruction {
            /// Where it starts in the code.
            pub(super) offset: usize,
            /// Its length in bytes.
            pub(super) length: usize,
            /// Where it goes on.
            pub(super) flow: Flow,
        }

        /// Every instruction of `code` that its start reaches, by every
        /// way on of each, in the order of their offsets: a return ends a
        /// way, a jump goes on at its target alone, a conditional one at
        /// its target and at the next. Two instructions that overlap -- a
        /// jump into the middle of one -- are refused, for the bytes would
        /// be two instructions at once.
        pub(super) fn reachable(code: &[u8]) -> Result<Vec<Instruction>, String> {
            let mut decoded = std::collections::BTreeMap::new();
            let mut ahead = vec![0];
            while let Some(offset) = ahead.pop() {
                if decoded.contains_key(&offset) {
                    continue;
                }
                let instruction = one(code, offset)?;
                let next = offset + instruction.length;
                match instruction.flow {
                    Flow::Next => ahead.push(next),
                    Flow::Branch(target) => ahead.extend([next, target]),
                    Flow::Jump(target) => ahead.push(target),
                    Flow::Return => {}
                }
                decoded.insert(offset, instruction);
            }
            let decoded: Vec<Instruction> = decoded.into_values().collect();
            match decoded
                .windows(2)
                .find(|pair| pair[0].offset + pair[0].length > pair[1].offset)
            {
                Some(pair) => Err(format!(
                    "the instructions at bytes {} and {} overlap",
                    pair[0].offset, pair[1].offset
                )),
                None => Ok(decoded),
            }
        }

        /// The byte at `at`.
        fn byte(code: &[u8], at: usize) -> Result<u8, String> {
            code.get(at)
                .copied()
                .ok_or_else(|| format!("the code ends at byte {at} within an instruction"))
        }

        /// The length of a `ModRM` byte at `at` and what follows it of the
        /// address -- a SIB byte and a displacement -- and its `reg` field.
        fn addressed(code: &[u8], at: usize) -> Result<(usize, u8), String> {
            let modrm = byte(code, at)?;
            let mode = modrm >> 6;
            let rm = modrm & 7;
            let mut length = 1;
            if mode != 3 && rm == 4 {
                let sib = byte(code, at + 1)?;
                length += 1;
                if mode == 0 && sib & 7 == 5 {
                    length += 4;
                }
            }
            length += match (mode, rm) {
                // RIP-relative.
                (0, 5) | (2, _) => 4,
                (1, _) => 1,
                _ => 0,
            };
            Ok((length, (modrm >> 3) & 7))
        }

        /// A relative jump's target: `width` bytes of signed displacement
        /// at `at`, counted from `next`.
        fn target(code: &[u8], at: usize, width: usize, next: usize) -> Result<usize, String> {
            let bytes = code
                .get(at..at + width)
                .ok_or_else(|| format!("the code ends at byte {at} within a branch"))?;
            let displacement = match width {
                1 => i64::from(i8::from_le_bytes([bytes[0]])),
                _ => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
            };
            let target = i64::try_from(next).map_err(|_| "a long code".to_owned())? + displacement;
            usize::try_from(target)
                .map_err(|_| format!("a branch at byte {at} leaves the code backwards"))
        }

        /// The instruction at `offset`.
        fn one(code: &[u8], offset: usize) -> Result<Instruction, String> {
            let mut at = offset;
            let mut operand_word = false;
            let mut repeated = false;
            // The legacy prefixes x86-64's integer instructions take.
            loop {
                match byte(code, at)? {
                    0x66 => operand_word = true,
                    0xF3 => repeated = true,
                    0xF0 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65 => {}
                    _ => break,
                }
                at += 1;
            }
            let mut opcode = byte(code, at)?;
            let mut wide = false;
            if (0x40..=0x4F).contains(&opcode) {
                wide = opcode & 8 != 0;
                at += 1;
                opcode = byte(code, at)?;
            }
            at += 1;
            // REX.W outweighs the operand-size prefix.
            let full = if operand_word && !wide { 2 } else { 4 };
            let refused = |what: &str| Err(format!("byte {offset}: {what}"));
            let (length, flow) = match opcode {
                0xC4 | 0xC5 | 0x62 => return refused("a VEX or EVEX vector instruction"),
                0xD8..=0xDF => return refused("an x87 instruction"),
                0xE8 => return refused("a call: the loop is not all in the function"),
                0x0F => return escaped(code, offset, at, repeated),
                // The arithmetic rows: to and from memory, and with AL or
                // eAX and an immediate.
                0x00..=0x3F if opcode & 7 < 4 => (addressed(code, at)?.0, Flow::Next),
                0x00..=0x3F if opcode & 7 == 4 => (1, Flow::Next),
                0x00..=0x3F if opcode & 7 == 5 => (full, Flow::Next),
                0x50..=0x5F | 0x90..=0x99 | 0xC9 | 0xCC => (0, Flow::Next),
                0x63 | 0x84..=0x8B | 0x8D | 0x8F | 0xD0..=0xD3 | 0xFE => {
                    (addressed(code, at)?.0, Flow::Next)
                }
                0x68 | 0xA9 => (full, Flow::Next),
                0x6A | 0xA8 | 0xB0..=0xB7 => (1, Flow::Next),
                0x69 | 0x81 | 0xC7 => (addressed(code, at)?.0 + full, Flow::Next),
                0x6B | 0x80 | 0x83 | 0xC0 | 0xC1 | 0xC6 => (addressed(code, at)?.0 + 1, Flow::Next),
                0x70..=0x7F => (1, Flow::Branch(target(code, at, 1, at + 1)?)),
                0xEB => (1, Flow::Jump(target(code, at, 1, at + 1)?)),
                0xE9 => (4, Flow::Jump(target(code, at, 4, at + 4)?)),
                0xB8..=0xBF => (if wide { 8 } else { full }, Flow::Next),
                0xC3 => (0, Flow::Return),
                0xF6 | 0xF7 => {
                    let (length, operation) = addressed(code, at)?;
                    // TEST takes an immediate; NOT, NEG, MUL and DIV none.
                    let immediate = match (operation, opcode) {
                        (0 | 1, 0xF6) => 1,
                        (0 | 1, _) => full,
                        _ => 0,
                    };
                    (length + immediate, Flow::Next)
                }
                0xFF => match addressed(code, at)? {
                    (length, 0 | 1 | 6) => (length, Flow::Next),
                    _ => return refused("an indirect call or jump"),
                },
                other => return refused(&format!("{other:#04x}, no baseline integer instruction")),
            };
            Ok(Instruction {
                offset,
                length: at + length - offset,
                flow,
            })
        }

        /// The instruction at `offset` whose opcode, at `at`, follows the
        /// `0F` escape.
        fn escaped(
            code: &[u8],
            offset: usize,
            at: usize,
            repeated: bool,
        ) -> Result<Instruction, String> {
            let opcode = byte(code, at)?;
            let at = at + 1;
            let (length, flow) = match opcode {
                // TZCNT and LZCNT, BMI's and ABM's, are BSF and BSR with
                // F3; POPCNT is F3 0F B8.
                0xB8 | 0xBC | 0xBD if repeated => {
                    return Err(format!(
                        "byte {offset}: POPCNT, TZCNT or LZCNT, which a level after the baseline adds"
                    ));
                }
                // The hint NOPs, ENDBR64 among them, and the prefetches.
                0x18..=0x1F
                | 0x40..=0x4F
                | 0x90..=0x9F
                | 0xA3
                | 0xA5
                | 0xAB
                | 0xAD
                | 0xAF
                | 0xB0
                | 0xB1
                | 0xB3
                | 0xB6
                | 0xB7
                | 0xBB
                | 0xBC
                | 0xBD
                | 0xBE
                | 0xBF
                | 0xC0
                | 0xC1 => (addressed(code, at)?.0, Flow::Next),
                0xA4 | 0xAC | 0xBA => (addressed(code, at)?.0 + 1, Flow::Next),
                0xC8..=0xCF => (0, Flow::Next),
                0x80..=0x8F => (4, Flow::Branch(target(code, at, 4, at + 4)?)),
                other => {
                    return Err(format!(
                        "byte {offset}: 0x0f {other:#04x}, a vector instruction or none of the baseline's integer ones"
                    ));
                }
            };
            Ok(Instruction {
                offset,
                length: at + length - offset,
                flow,
            })
        }

        #[test]
        fn the_decoder_knows_the_loop_measurement_0336_disassembled_and_refuses_the_rest() {
            // `incq (%rsp); movzbl 0x10(%rdi),%ecx; test %cl,%cl; je`
            // back to the first, then `mov (%rsp),%rax; ret`.
            let built = [
                0x48, 0xFF, 0x04, 0x24, 0x0F, 0xB6, 0x4F, 0x10, 0x84, 0xC9, 0x74, 0xF4, 0x48, 0x8B,
                0x04, 0x24, 0xC3,
            ];
            let decoded = reachable(&built).expect("decoded");
            assert_eq!(
                decoded
                    .iter()
                    .map(|instruction| (instruction.offset, instruction.flow))
                    .collect::<Vec<_>>(),
                [
                    (0, Flow::Next),
                    (4, Flow::Next),
                    (8, Flow::Next),
                    (10, Flow::Branch(0)),
                    (12, Flow::Next),
                    (16, Flow::Return)
                ]
            );
            for (code, expected) in [
                (&[0xC5, 0xF8, 0x77][..], "a VEX or EVEX vector instruction"),
                (&[0x0F, 0x28, 0xC1], "0x0f 0x28, a vector instruction"),
                (&[0xF3, 0x48, 0x0F, 0xB8, 0xC0], "POPCNT, TZCNT or LZCNT"),
                (&[0xE8, 0, 0, 0, 0], "a call"),
                (&[0xFF, 0xD0], "an indirect call or jump"),
                (&[0xD9, 0xE8], "an x87 instruction"),
                (&[0xF4], "0xf4, no baseline integer instruction"),
                (&[0xEB, 0x80], "leaves the code backwards"),
                (&[0x48, 0x8B], "the code ends at byte 2"),
                // A jump into the middle of itself.
                (
                    &[0xEB, 0xFF, 0xC0, 0xC3],
                    "the instructions at bytes 0 and 1 overlap",
                ),
            ] {
                let why = reachable(code).expect_err("refused");
                assert!(why.contains(expected), "{code:02x?}: {why}");
            }
        }

        #[test]
        fn every_form_of_the_baseline_s_integer_instructions_is_measured_whole() {
            // Each instruction and its length; a RET ends them.
            for (code, length) in [
                (&[0x01, 0xC8][..], 2),
                (&[0x48, 0x83, 0x05, 1, 2, 3, 4, 1], 8),
                (&[0x05, 1, 2, 3, 4], 5),
                (&[0x66, 0x05, 1, 2], 4),
                (&[0x3C, 1], 2),
                (&[0x8B, 0x44, 0x24, 8], 4),
                (&[0x8B, 0x04, 0x25, 1, 2, 3, 4], 7),
                (&[0x8B, 0x80, 1, 2, 3, 4], 6),
                (&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8], 10),
                (&[0xB8, 1, 2, 3, 4], 5),
                (&[0xF6, 0xC1, 1], 3),
                (&[0xF7, 0xC1, 1, 2, 3, 4], 6),
                (&[0xF7, 0xD8], 2),
                (&[0xFF, 0xC0], 2),
                (&[0x69, 0xC0, 1, 2, 3, 4], 6),
                (&[0x6B, 0xC0, 1], 3),
                (&[0x55], 1),
                (&[0xF0, 0x48, 0x0F, 0xC1, 0x07], 5),
                (&[0xF3, 0x0F, 0x1E, 0xFA], 4),
                (&[0x0F, 0x1F, 0x44, 0, 0], 5),
                (&[0x0F, 0xBA, 0xE0, 1], 4),
                (&[0x0F, 0xC8], 2),
                (&[0x0F, 0x94, 0xC0], 3),
                (&[0x68, 1, 2, 3, 4], 5),
                (&[0xA9, 1, 2, 3, 4], 5),
                (&[0x6A, 1], 2),
                (&[0xA8, 1], 2),
                (&[0xB0, 1], 2),
                (&[0x66, 0xB8, 1, 2], 4),
                (&[0x66, 0x48, 0x05, 1, 2, 3, 4], 7),
            ] {
                let mut with_return = code.to_vec();
                with_return.push(0xC3);
                let decoded =
                    reachable(&with_return).unwrap_or_else(|why| panic!("{code:02x?}: {why}"));
                assert_eq!(decoded[0].length, length, "{code:02x?}");
                assert_eq!(decoded[0].flow, Flow::Next, "{code:02x?}");
                assert_eq!(decoded[1].flow, Flow::Return, "{code:02x?}");
            }
            // A conditional jump goes on at the next and at its target.
            let branched = reachable(&[0x0F, 0x84, 2, 0, 0, 0, 0x90, 0xC3, 0xC3]).expect("decoded");
            assert_eq!(
                branched
                    .iter()
                    .map(|instruction| (instruction.offset, instruction.flow))
                    .collect::<Vec<_>>(),
                [
                    (0, Flow::Branch(8)),
                    (6, Flow::Next),
                    (7, Flow::Return),
                    (8, Flow::Return)
                ]
            );
            // A jump goes on at its target alone: the bytes it jumps over,
            // a VEX prefix here, are no instruction of the code's.
            assert_eq!(
                reachable(&[0xE9, 1, 0, 0, 0, 0xC4, 0xC3]).expect("decoded")[0].flow,
                Flow::Jump(6)
            );
        }
    }
}
