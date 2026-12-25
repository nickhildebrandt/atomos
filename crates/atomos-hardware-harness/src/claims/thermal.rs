// SPDX-License-Identifier: Apache-2.0

//! `thermal`: under a load on every processor the machine stays cool enough
//! and does not throttle for heat (roadmap M22.33's thermals; decision
//! 0263).
//!
//! The harness loads every processor for `seconds` with threads of its own
//! and reads, every half second, each thermal zone the kernel has --
//! skipping one whose temperature cannot be read, as `iwlwifi`'s with its
//! radio off says `ENODATA` -- and, before and after, every processor's
//! thermal-throttle counts and the package's energy ([`crate::energy`]).
//!
//! Each zone is held to its own trip points: the lowest of type `critical`
//! or `hot` above 0 °C (firmware writes -274 °C for a trip it does not set),
//! less [`MARGIN`]. A zone with no such trip is read and said, and holds to
//! nothing. The claim holds when every zone stayed below its bound and no
//! processor counted a throttle for heat.
//!
//! **The load stops before the firmware has to act.** It is ended at the
//! first reading that finds any zone within [`MARGIN`] of its trip -- the
//! claim has failed by then, and a longer load would only bring the machine
//! nearer to its passive and critical trips -- and it never runs longer than
//! [`MOST`], whatever `seconds` asks.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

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

/// The longest load, in seconds: ten minutes. A laptop's processor
/// package reaches its sustained power limit within seconds and its heat
/// sink and chassis settle within minutes -- their thermal time constants
/// are minutes, not hours -- so ten minutes reach the steady state the
/// claim is about; a longer load measures nothing more and only keeps the
/// machine near its limits.
pub const MOST: u32 = 600;

/// How far below its lowest hot or critical trip a zone must stay, in
/// thousandths of a degree: the 5 K the firmware's own passive trips sit
/// below its critical ones on the test laptop (TCPU's 104.55 °C active and
/// 110.05 °C critical), so that a zone the firmware would begin to act on
/// fails the claim before the firmware has to.
pub const MARGIN: i64 = 5_000;

/// Where the kernel's thermal zones are.
pub const ZONES: &str = "/sys/class/thermal";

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
                // A turn at least, then until it is ended: a thread
                // ended before it began turns once all the same.
                std::thread::spawn(move || {
                    let mut turns: u64 = 0;
                    loop {
                        turns = std::hint::black_box(turns.wrapping_add(1));
                        // Ordering: Relaxed -- a stop flag that is only polled and publishes
                        // no data: on seeing it the thread only ends, reading nothing more.
                        if stop.load(Ordering::Relaxed) {
                            break turns;
                        }
                    }
                })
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

/// A thermal zone: its name, its kind and its bound.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Zone {
    /// `thermal_zoneN`.
    name: String,
    /// What the firmware calls it: `x86_pkg_temp`, `TCPU`, `acpitz`.
    kind: String,
    /// Its lowest hot or critical trip above 0 °C, if any.
    trip: Option<i64>,
    /// The hottest it was read, if it was read at all.
    hottest: Option<i64>,
}

impl Zone {
    /// Whether the zone has come within [`MARGIN`] of its trip.
    fn near(&self) -> bool {
        matches!((self.trip, self.hottest), (Some(trip), Some(hottest)) if trip - hottest < MARGIN)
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
                hottest: None,
                name,
            }
        })
        .collect()
}

/// Every processor's thermal-throttle counts together: the cores' and the
/// package's, the package's being one count every processor of it shows,
/// taken once as the largest.
fn throttles(machine: &Machine) -> (i64, i64) {
    let processors = "/sys/devices/system/cpu";
    machine
        .names(processors)
        .iter()
        .filter(|name| {
            name.strip_prefix("cpu").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
        .fold((0, 0), |(cores, package), name| {
            let count = |file: &str| {
                machine
                    .integer(&format!("{processors}/{name}/thermal_throttle/{file}"))
                    .unwrap_or(0)
            };
            (
                cores + count("core_throttle_count"),
                package.max(count("package_throttle_count")),
            )
        })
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
    let (cores_before, package_before) = throttles(machine);
    let start = pace.now();
    let energy_before = Reading::of(machine, start);
    let until = start + i64::from(seconds) * 1_000_000_000;
    load.begin();
    let near = loop {
        for zone in &mut zones {
            if let Ok(temperature) = machine.integer(&format!("{ZONES}/{}/temp", zone.name)) {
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
    let (cores_after, package_after) = throttles(machine);
    judged(
        record,
        &zones,
        cores_after - cores_before,
        package_after - package_before,
        (end - start) / 1_000_000,
    )
}

/// The record judged from what `zones` reached and the throttles counted.
/// `loaded` is how long the load ran, in milliseconds.
fn judged(mut record: Record, zones: &[Zone], cores: i64, package: i64, loaded: i64) -> Record {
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
    record
        .measures
        .push(Measure::new("core-throttles", cores, Unit::Count));
    record
        .measures
        .push(Measure::new("package-throttles", package, Unit::Count));
    if cores > 0 || package > 0 {
        faults.push(format!(
            "the processors throttled for heat: {cores} core and {package} package events"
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

    use super::{Load, Spinning, ZONES, measured};
    use crate::command::Settings;
    use crate::energy::PACKAGE;
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::record::{Unit, Verdict};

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

    /// A clock whose pauses heat the package's zone by a degree each and
    /// spend a joule.
    struct Heating {
        machine: Machine,
        now: i64,
        temperature: i64,
        microjoules: i64,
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

    fn laid_out(directory: &std::path::Path, critical: &str) -> Machine {
        let machine = Machine::under(directory);
        for zone in ["thermal_zone1", "thermal_zone16", "thermal_zone2"] {
            std::fs::create_dir_all(machine.path(&format!("{ZONES}/{zone}"))).expect("laid out");
        }
        std::fs::create_dir_all(machine.path(PACKAGE)).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/devices/system/cpu/cpu0/thermal_throttle"))
            .expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/devices/system/cpu/cpu1/thermal_throttle"))
            .expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/devices/system/cpu/cpufreq")).expect("laid out");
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
            ("thermal_zone2/type", "INT3400 Thermal\n"),
            ("thermal_zone2/temp", "20000\n"),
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
            (
                "/sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_count",
                "2\n",
            ),
            (
                "/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
                "1\n",
            ),
            (
                "/sys/devices/system/cpu/cpu1/thermal_throttle/core_throttle_count",
                "0\n",
            ),
            (
                "/sys/devices/system/cpu/cpu1/thermal_throttle/package_throttle_count",
                "1\n",
            ),
        ] {
            machine.write(path, contents).expect("written");
        }
        machine
    }

    fn value(record: &crate::record::Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    fn asked(machine: &Machine) -> (crate::record::Record, Counted) {
        let mut load = Counted::default();
        let mut pace = Heating {
            machine: machine.clone(),
            now: 0,
            temperature: 60_000,
            microjoules: 0,
        };
        let record = measured(
            machine,
            &Settings {
                seconds: Some(10),
                ..Settings::default()
            },
            &mut pace,
            &mut load,
        );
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
        assert_eq!(value(&record, "package-throttles"), Some(0));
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
    fn a_zone_near_its_trip_or_a_throttle_fails_the_claim() {
        struct Throttling(Machine);
        impl Load for Throttling {
            fn begin(&mut self) {}
            fn end(&mut self) {
                self.0
                    .write(
                        "/sys/devices/system/cpu/cpu1/thermal_throttle/core_throttle_count",
                        "3\n",
                    )
                    .expect("written");
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "83000\n");
        let mut pace = Heating {
            machine: machine.clone(),
            now: 0,
            temperature: 60_000,
            microjoules: 0,
        };
        let record = measured(
            &machine,
            &Settings {
                seconds: Some(10),
                ..Settings::default()
            },
            &mut pace,
            &mut Throttling(machine.clone()),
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
        let mut pace = Heating {
            machine: machine.clone(),
            now: 0,
            temperature: 60_000,
            microjoules: 0,
        };
        let record = measured(
            &machine,
            &Settings {
                seconds: Some(3_600),
                ..Settings::default()
            },
            &mut pace,
            &mut load,
        );
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(pace.now, 600_000_000_000, "ten minutes and no more");
        assert_eq!((load.begun, load.ended), (1, 1));
        assert_eq!(
            record.evidence[0],
            "3600 s of load were asked; the load is capped at 600 s, past the steady state it measures"
        );
        assert!(record.evidence[1].starts_with("every processor loaded for 600000 ms"));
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
        for zone in ["thermal_zone1", "thermal_zone2"] {
            std::fs::remove_file(machine.path(&format!("{ZONES}/{zone}/temp"))).expect("removed");
        }
        std::fs::remove_dir_all(machine.path(PACKAGE)).expect("removed");
        let mut pace = crate::pace::Wall;
        let record = measured(
            &machine,
            &Settings {
                seconds: Some(1),
                ..Settings::default()
            },
            &mut pace,
            &mut Counted::default(),
        );
        assert_eq!(record.verdict, Verdict::Unmet);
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
    }
}
