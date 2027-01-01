// SPDX-License-Identifier: Apache-2.0

//! The machine's power counters: what its processors, its platform, its
//! devices and its display engine count of the power they drew and the
//! states they slept in, read once at a run's start and once at its end
//! and said as the run's measures (decision 0263; roadmap M22.33's
//! measured workloads, study energywhole). One place reads them, for every
//! claim that measures a span of the machine's time: `power`, `idle-lit`,
//! `idle-blanked`, `typing` and `scrolling` ([`crate::claims::power::Start`]).
//!
//! What is read, each a counter the kernel keeps since boot:
//!
//! | Counter | Where | Said as |
//! | --- | --- | --- |
//! | every RAPL zone's energy but the package's, which `package-power` says: the package's parts and the platform's own (`psys`) | `/sys/class/powercap/intel-rapl:*` ([`crate::energy`], its wrap) | `rapl-<zone's numbers>-<zone>-power`, mW |
//! | each idle state's time and entries, every processor's together | `/sys/devices/system/cpu/cpu<n>/cpuidle/state<k>/{time,usage}` | `cpuidle-<state>-residency`, per mille of the processors' time; `cpuidle-<state>-entries-per-hour` |
//! | the firmware's low-power idle, processors' and system's | `/sys/devices/system/cpu/cpuidle/low_power_idle_{cpu,system}_residency_us` | `lpi-processor-residency`, `lpi-system-residency`, per mille |
//! | S0ix, as the PMC counts it | debugfs `pmc_core/slp_s0_residency_usec` | `s0ix-residency`, per mille |
//! | its substates | debugfs `pmc_core/substate_residencies` (µs) | `s0ix-<substate>-residency`, per mille |
//! | the package's C-states, which `pmc_core` writes in microseconds (the register's count of the TSC's ticks over its kilohertz, a thousand times) | debugfs `pmc_core/package_cstate_show` | `package-c<n>-residency`, per mille |
//! | each PCI and USB device's runtime suspend | `/sys/bus/{pci,usb}/devices/<device>/power/runtime_suspended_time` (ms) | `<bus>-<device>-runtime-suspended`, per mille |
//! | the GPU's RC6, each GT's where the card has them, else the card's | `/sys/class/drm/card<n>/gt/gt<k>/rc6_residency_ms`, `/sys/class/drm/card<n>/power/rc6_residency_ms` | `gpu-<card>[-<gt>]-rc6-residency`, per mille |
//!
//! A counter is said only where it was read at both ends: a machine
//! without it -- no Intel PMC, no RAPL, debugfs not mounted -- has it not,
//! and a counter read at one end alone is named. A counter that went back
//! (a device that went and came, a counter reset) says nothing of the run
//! and is named, never said as a negative figure. RAPL's wraps once at most
//! between two readings ([`crate::energy`]): a zone's range is some 262 kJ,
//! more than an hour of a laptop's platform at 50 W, so a run longer than
//! that at such a power is not said right, which no claim's default
//! comes near.
//!
//! **What reading costs.** Every file here but one is a counter the kernel
//! keeps without waking anything to read it. The one is the GPU's RC6
//! residency: i915 reads it holding the GPU awake (its runtime power
//! management's wakeref), so that a GPU suspended at runtime is resumed,
//! and stays up for its autosuspend delay after. So the counters are read
//! outside the package's span at both ends
//! ([`crate::claims::power::Counted`]), and at its start before a wait
//! longer than that delay, which is read from each card's device
//! ([`awake_after`]); where it cannot be read, the run is `invalid`. The
//! display engine's own files in debugfs hold the GPU awake as well, and
//! are read once, after the run's last figure and its frames
//! ([`statuses`]).
//!
//! **Their state, as text.** What the display engine says of its state --
//! PSR's mode and state, FBC's, the DMC's firmware and its DC counts -- is
//! said at the run's end as evidence, a line a file ([`statuses`]); and
//! which device each runtime figure is, by its vendor and product, once
//! ([`devices`]).

use std::fmt::Write as _;

use crate::energy::{self, Reading};
use crate::machine::Machine;
use crate::record::{Measure, Unit};

/// Where the processors are.
pub const PROCESSORS: &str = "/sys/devices/system/cpu";

/// The firmware's low-power idle, the processors' and the system's.
pub const LOW_POWER_IDLE: [(&str, &str); 2] = [
    (
        "/sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us",
        "lpi-processor-residency",
    ),
    (
        "/sys/devices/system/cpu/cpuidle/low_power_idle_system_residency_us",
        "lpi-system-residency",
    ),
];

/// Intel's PMC driver's directory in debugfs.
pub const PMC_CORE: &str = "/sys/kernel/debug/pmc_core";

/// Where the DRM devices' debugfs directories are.
pub const DRI: &str = "/sys/kernel/debug/dri";

/// Where the DRM cards are.
pub const DRM: &str = "/sys/class/drm";

/// The buses whose devices' runtime suspend is read.
pub const BUSES: [&str; 2] = ["pci", "usb"];

/// The display engine's and the PMC's files of their state, said as
/// evidence: i915's under each DRM device's debugfs directory, PSR's also
/// under each eDP connector's.
pub const STATES: [&str; 3] = ["i915_edp_psr_status", "i915_fbc_status", "i915_dmc_info"];

/// The longest a state's file is said, in bytes: its first lines.
pub const STATE_SAID: usize = 400;

/// How a counter's difference is said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// Microjoules that wrap at `range`: said in milliwatts.
    Energy {
        /// Where it wraps.
        range: i64,
    },
    /// Time in a state in `unit` nanoseconds, summed over `parts`
    /// processors or devices: said per mille of their time.
    Time {
        /// Nanoseconds a count.
        unit: i64,
        /// How many counted it together.
        parts: i64,
    },
    /// Events: said an hour.
    Events,
}

/// One counter at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counter {
    /// The measure it is said as.
    pub name: String,
    /// Its value.
    pub value: i64,
    /// How its difference is said.
    pub scale: Scale,
}

/// Every counter of a machine at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counters {
    /// When they were read, on the wall clock, in nanoseconds.
    pub at: i64,
    /// Each, in the order read.
    pub counters: Vec<Counter>,
}

/// `text` as a word of a measure's name: its letters and digits in lower
/// case, every run of anything else one hyphen, none at either end.
#[must_use]
pub fn word(text: &str) -> String {
    let mut said = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            said.push(character.to_ascii_lowercase());
        } else if !said.is_empty() && !said.ends_with('-') {
            said.push('-');
        }
    }
    while said.ends_with('-') {
        said.pop();
    }
    said
}

/// The lines of `text` that end in a number after a label -- `Package C2
/// : 412233`, `S0i2.0     9211` --, each label trimmed of its colon, the
/// number decimal or, after `0x`, hexadecimal.
#[must_use]
pub fn labelled(text: &str) -> Vec<(String, i64)> {
    text.lines()
        .filter_map(|line| {
            let (label, number) = line
                .trim()
                .rsplit_once(|c: char| c.is_whitespace() || c == ':')?;
            let number = number.trim();
            let value = match number.strip_prefix("0x") {
                Some(hexadecimal) => i64::from_str_radix(hexadecimal, 16).ok()?,
                None => number.parse().ok()?,
            };
            let label = label.trim_end_matches(|c: char| c == ':' || c.is_whitespace());
            (!label.is_empty()).then(|| (label.to_owned(), value))
        })
        .collect()
}

/// The processors of `machine` with idle states: `cpu<n>` each.
fn processors(machine: &Machine) -> Vec<String> {
    machine
        .names(PROCESSORS)
        .into_iter()
        .filter(|name| {
            name.strip_prefix("cpu").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
            })
        })
        .filter(|name| {
            !machine
                .names(&format!("{PROCESSORS}/{name}/cpuidle"))
                .is_empty()
        })
        .collect()
}

/// Adds `value` to the counter `name` of `scale` in `counters`, or puts it
/// there.
fn add(counters: &mut Vec<Counter>, name: String, value: i64, scale: Scale) {
    match counters.iter_mut().find(|counter| counter.name == name) {
        Some(counter) => counter.value = counter.value.saturating_add(value),
        None => counters.push(Counter { name, value, scale }),
    }
}

/// Every RAPL zone's counter.
fn rapl(machine: &Machine, at: i64, counters: &mut Vec<Counter>) {
    for (directory, name) in energy::zones(machine) {
        let zone = format!("{}/{directory}", energy::POWERCAP);
        // The package's own, `package-power`, is read once by its claim.
        if zone == energy::PACKAGE {
            continue;
        }
        if let Ok(reading) = Reading::of_zone(machine, &zone, at) {
            let numbers = directory.trim_start_matches("intel-rapl:");
            counters.push(Counter {
                name: format!("rapl-{}-{}-power", word(numbers), word(&name)),
                value: reading.microjoules,
                scale: Scale::Energy {
                    range: reading.range,
                },
            });
        }
    }
}

/// Every idle state's time and entries, every processor's together.
fn idle_states(machine: &Machine, counters: &mut Vec<Counter>) {
    let processors = processors(machine);
    let parts = i64::try_from(processors.len()).unwrap_or(i64::MAX);
    for processor in &processors {
        let states = format!("{PROCESSORS}/{processor}/cpuidle");
        for state in machine.names(&states) {
            let file = |file: &str| format!("{states}/{state}/{file}");
            let Ok(name) = machine.text(&file("name")) else {
                continue;
            };
            let name = word(&name);
            if let Ok(time) = machine.integer(&file("time")) {
                let scale = Scale::Time { unit: 1_000, parts };
                add(counters, format!("cpuidle-{name}-residency"), time, scale);
            }
            if let Ok(entries) = machine.integer(&file("usage")) {
                add(
                    counters,
                    format!("cpuidle-{name}-entries-per-hour"),
                    entries,
                    Scale::Events,
                );
            }
        }
    }
}

/// The firmware's low-power idle and the PMC's S0ix, its substates and
/// the package's C-states.
fn platform(machine: &Machine, counters: &mut Vec<Counter>) {
    let microseconds = Scale::Time {
        unit: 1_000,
        parts: 1,
    };
    let residencies = LOW_POWER_IDLE.into_iter().chain([(
        "/sys/kernel/debug/pmc_core/slp_s0_residency_usec",
        "s0ix-residency",
    )]);
    for (file, name) in residencies {
        if let Ok(value) = machine.integer(file) {
            counters.push(Counter {
                name: name.to_owned(),
                value,
                scale: microseconds,
            });
        }
    }
    if let Ok(text) = machine.text(&format!("{PMC_CORE}/substate_residencies")) {
        for (substate, value) in labelled(&text) {
            add(
                counters,
                format!("s0ix-{}-residency", word(&substate)),
                value,
                microseconds,
            );
        }
    }
    if let Ok(text) = machine.text(&format!("{PMC_CORE}/package_cstate_show")) {
        for (state, value) in labelled(&text) {
            add(
                counters,
                format!("{}-residency", word(&state)),
                value,
                microseconds,
            );
        }
    }
}

/// Every PCI and USB device's time runtime-suspended.
fn runtime(machine: &Machine, counters: &mut Vec<Counter>) {
    for bus in BUSES {
        let devices = format!("/sys/bus/{bus}/devices");
        for device in machine.names(&devices) {
            // A USB interface, `<device>:<configuration>.<number>`, has
            // no runtime of its own.
            if bus == "usb" && device.contains(':') {
                continue;
            }
            let file = format!("{devices}/{device}/power/runtime_suspended_time");
            if let Ok(value) = machine.integer(&file) {
                counters.push(Counter {
                    name: format!("{bus}-{}-runtime-suspended", word(&device)),
                    value,
                    scale: Scale::Time {
                        unit: 1_000_000,
                        parts: 1,
                    },
                });
            }
        }
    }
}

atomos_error::error! {
    /// Why how long reading the counters keeps a GPU awake is not known.
    #[error(
        "{path} could not be read: how long reading the GPU's RC6 keeps it awake is not known, so the span may hold its wake"
    )]
    #[derive(Debug)]
    pub struct Unsettled {
        /// The autosuspend delay's file.
        pub path: String,
        /// Why it was not read.
        #[source]
        pub source: crate::machine::Error,
    }
}

/// How long the counters' reading keeps `machine`'s GPUs awake: the
/// longest autosuspend delay of the devices of the cards whose RC6 is
/// read, as each device's `power/autosuspend_delay_ms`
/// says it -- none where a card has no RC6 to read, or a device never
/// suspends at runtime (a negative delay).
///
/// # Errors
///
/// [`Unsettled`] where a card's RC6 is read and its device's delay is
/// not.
pub fn awake_after(machine: &Machine) -> Result<std::time::Duration, Unsettled> {
    let mut longest = 0_u64;
    for card in cards(machine) {
        let base = format!("{DRM}/{card}");
        // Whether the file is there, not what it says: reading it would
        // wake the GPU.
        let there = |file: &str| machine.path(file).exists();
        let read = there(&format!("{base}/power/rc6_residency_ms"))
            || machine
                .names(&format!("{base}/gt"))
                .iter()
                .any(|gt| there(&format!("{base}/gt/{gt}/rc6_residency_ms")));
        if !read {
            continue;
        }
        let path = format!("{base}/device/power/autosuspend_delay_ms");
        let delay = machine
            .integer(&path)
            .map_err(|source| Unsettled { path, source })?;
        longest = longest.max(u64::try_from(delay).unwrap_or(0));
    }
    Ok(std::time::Duration::from_millis(longest))
}

/// The DRM cards of `machine`, not their connectors: `card<n>` each.
fn cards(machine: &Machine) -> Vec<String> {
    machine
        .names(DRM)
        .into_iter()
        .filter(|card| card.starts_with("card") && !card.contains('-'))
        .collect()
}

/// Every DRM card's RC6 residency: each GT's where the card has them, the
/// card's own file else, which on such a card says the first GT's again.
fn graphics(machine: &Machine, counters: &mut Vec<Counter>) {
    let milliseconds = Scale::Time {
        unit: 1_000_000,
        parts: 1,
    };
    for card in cards(machine) {
        let base = format!("{DRM}/{card}");
        let by_gt: Vec<Counter> = machine
            .names(&format!("{base}/gt"))
            .into_iter()
            .filter_map(|gt| {
                let value = machine
                    .integer(&format!("{base}/gt/{gt}/rc6_residency_ms"))
                    .ok()?;
                Some(Counter {
                    name: format!("gpu-{}-{}-rc6-residency", word(&card), word(&gt)),
                    value,
                    scale: milliseconds,
                })
            })
            .collect();
        if by_gt.is_empty() {
            if let Ok(value) = machine.integer(&format!("{base}/power/rc6_residency_ms")) {
                counters.push(Counter {
                    name: format!("gpu-{}-rc6-residency", word(&card)),
                    value,
                    scale: milliseconds,
                });
            }
        } else {
            counters.extend(by_gt);
        }
    }
}

impl Counters {
    /// `machine`'s counters, read at `at`.
    #[must_use]
    pub fn of(machine: &Machine, at: i64) -> Self {
        let mut counters = Vec::new();
        rapl(machine, at, &mut counters);
        idle_states(machine, &mut counters);
        platform(machine, &mut counters);
        runtime(machine, &mut counters);
        graphics(machine, &mut counters);
        Self { at, counters }
    }

    /// What `self` to `later` counted, said as measures, and what could
    /// not be said, a sentence each: a counter read at one end alone, or
    /// one that went back.
    #[must_use]
    pub fn measured(&self, later: &Self) -> (Vec<Measure>, Vec<String>) {
        let mut measures = Vec::new();
        let mut unsaid = Vec::new();
        let nanoseconds = later.at.saturating_sub(self.at);
        if nanoseconds <= 0 {
            return (measures, unsaid);
        }
        for counter in &later.counters {
            if !self
                .counters
                .iter()
                .any(|before| before.name == counter.name && before.scale == counter.scale)
            {
                unsaid.push(format!("{} was not read at the run's start", counter.name));
            }
        }
        for counter in &self.counters {
            let Some(after) = later
                .counters
                .iter()
                .find(|after| after.name == counter.name && after.scale == counter.scale)
            else {
                unsaid.push(format!("{} was not read at the run's end", counter.name));
                continue;
            };
            match said(counter, after, nanoseconds) {
                Some(measure) => measures.push(measure),
                None => unsaid.push(format!(
                    "{} went back from {} to {}: it says nothing of the run",
                    counter.name, counter.value, after.value
                )),
            }
        }
        (measures, unsaid)
    }
}

/// `before` to `after`, `nanoseconds` apart, said as its measure: none
/// where the counter went back.
fn said(before: &Counter, after: &Counter, nanoseconds: i64) -> Option<Measure> {
    let name = before.name.as_str();
    match before.scale {
        Scale::Energy { range } => energy::milliwatts(
            &Reading {
                at: 0,
                microjoules: before.value,
                range,
            },
            &Reading {
                at: nanoseconds,
                microjoules: after.value,
                range,
            },
        )
        .map(|milliwatts| Measure::new(name, milliwatts, Unit::Milliwatts)),
        Scale::Time { unit, parts } => {
            let grown = i128::from(after.value) - i128::from(before.value);
            (grown >= 0).then(|| {
                let span = i128::from(nanoseconds) * i128::from(parts.max(1));
                let permille = grown * i128::from(unit) * 1_000 / span;
                Measure::new(name, clamped(permille), Unit::PerMille)
            })
        }
        Scale::Events => {
            let grown = i128::from(after.value) - i128::from(before.value);
            (grown >= 0).then(|| {
                Measure::new(
                    name,
                    clamped(grown * 3_600_000_000_000 / i128::from(nanoseconds)),
                    Unit::Count,
                )
            })
        }
    }
}

/// `value` within an `i64`.
fn clamped(value: i128) -> i64 {
    i64::try_from(value).unwrap_or(if value < 0 { i64::MIN } else { i64::MAX })
}

/// What the display engine and the PMC say of their state on `machine`, a
/// line a file: its path and its first [`STATE_SAID`] bytes, lines joined
/// by `; `.
#[must_use]
pub fn statuses(machine: &Machine) -> Vec<String> {
    let mut files = Vec::new();
    // A device's directory is named for its bus address; its minors
    // (`0`, `128`) link to it, and are not read again.
    for device in machine.names(DRI) {
        let base = format!("{DRI}/{device}");
        if machine.path(&base).is_symlink() {
            continue;
        }
        files.extend(STATES.iter().map(|file| format!("{base}/{file}")));
        for connector in machine.names(&base) {
            if connector.starts_with("eDP") {
                files.push(format!("{base}/{connector}/i915_psr_status"));
            }
        }
    }
    files
        .into_iter()
        .filter_map(|file| {
            let text = machine.text(&file).ok()?;
            let joined = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
                .join("; ");
            let mut cut = joined.len().min(STATE_SAID);
            while !joined.is_char_boundary(cut) {
                cut = cut.saturating_sub(1);
            }
            Some(format!("{file}: {}", &joined[..cut]))
        })
        .collect()
}

/// Which device each runtime figure of `machine` is: `<bus> <device>
/// <vendor>:<product>` a device whose runtime suspend is counted, in one
/// line; none where no device's is.
#[must_use]
pub fn devices(machine: &Machine) -> Option<String> {
    let mut line = String::new();
    for bus in BUSES {
        let directory = format!("/sys/bus/{bus}/devices");
        let (vendor, product) = if bus == "usb" {
            ("idVendor", "idProduct")
        } else {
            ("vendor", "device")
        };
        for device in machine.names(&directory) {
            let file = |file: &str| format!("{directory}/{device}/{file}");
            if machine.text(&file("power/runtime_suspended_time")).is_err()
                || (bus == "usb" && device.contains(':'))
            {
                continue;
            }
            let id = |name: &str| {
                machine.text(&file(name)).map_or_else(
                    |_| "?".to_owned(),
                    |id| id.trim().trim_start_matches("0x").to_owned(),
                )
            };
            if !line.is_empty() {
                line.push_str(", ");
            }
            let _ = write!(line, "{bus} {device} {}:{}", id(vendor), id(product));
        }
    }
    (!line.is_empty()).then(|| format!("the devices' runtime suspend is counted of: {line}"))
}

#[cfg(test)]
mod tests {
    use super::{Counter, Counters, Scale, devices, labelled, statuses, word};
    use crate::machine::Machine;
    use crate::record::{Measure, Unit};

    const PACKAGE_CSTATES: &str = include_str!("../tests/fixtures/power/package_cstate_show");
    const SUBSTATES: &str = include_str!("../tests/fixtures/power/substate_residencies");
    const DMC: &str = include_str!("../tests/fixtures/power/i915_dmc_info");
    const PSR: &str = include_str!("../tests/fixtures/power/i915_psr_status");
    const FBC: &str = include_str!("../tests/fixtures/power/i915_fbc_status");

    /// Verifies: M22.750's readings, named as measures. Technique:
    /// equivalence classes of the kernel's labels. Oracle: the module's
    /// table of names.
    #[test]
    fn a_label_becomes_a_word_of_a_measure_s_name() {
        assert_eq!(word("Package C10"), "package-c10");
        assert_eq!(word("S0i2.0"), "s0i2-0");
        assert_eq!(word("DC3 -> DC5"), "dc3-dc5");
        assert_eq!(word("0000:00:02.0"), "0000-00-02-0");
        assert_eq!(word("--C1E--"), "c1e");
        assert_eq!(word(""), "");
    }

    /// Verifies: M22.750's readings. Technique: the files as the test
    /// laptop's `pmc_core` wrote them (study energywhole's round of
    /// 2026-12-29, `rest-defaults/raw-start.txt`). Oracle: the files.
    #[test]
    fn the_pmc_s_counts_are_read_by_their_labels() {
        assert_eq!(
            labelled(PACKAGE_CSTATES)
                .iter()
                .map(|(label, value)| (label.as_str(), *value))
                .collect::<Vec<_>>(),
            [
                ("Package C2", 109_241_978),
                ("Package C3", 1_308_012),
                ("Package C6", 5_042_240),
                ("Package C7", 0),
                ("Package C8", 486_419_900),
                ("Package C9", 0),
                ("Package C10", 0),
            ]
        );
        // The header names no number.
        assert_eq!(labelled(SUBSTATES), [("S0i2.0".to_owned(), 0)]);
        assert_eq!(
            labelled("Package C2 : 0x1f\n: 3\n"),
            [("Package C2".to_owned(), 31)]
        );
        // Colons and blanks before the number, however many, are no part
        // of the label.
        assert_eq!(labelled("a: : 3\n"), [("a".to_owned(), 3)]);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.750's readings. Technique: property -- a label
        /// and a number, decimal or hexadecimal, however `pmc_core` spaces
        /// them. Oracle: the label and the number written.
        #[test]
        fn a_labelled_line_reads_as_its_label_and_number(
            label in "[A-Za-z][A-Za-z0-9 .]{0,12}[A-Za-z0-9]",
            value in 0_i64..=i64::MAX,
            colon in proptest::bool::ANY,
            hexadecimal in proptest::bool::ANY,
            spaces in 1_usize..8,
        ) {
            let number = if hexadecimal { format!("0x{value:x}") } else { value.to_string() };
            let gap = " ".repeat(spaces);
            let line = if colon { format!("{label}{gap}:{gap}{number}\n") } else { format!("{label}{gap}{number}\n") };
            proptest::prop_assert_eq!(labelled(&line), [(label.clone(), value)]);
            let said = word(&label);
            proptest::prop_assert!(!said.is_empty());
            proptest::prop_assert!(!said.starts_with('-') && !said.ends_with('-') && !said.contains("--"));
        }
    }

    /// A machine laid out with two processors of two idle states each,
    /// RAPL's package, its cores and the platform, the firmware's
    /// low-power idle, the PMC's files, a PCI and a USB device and an
    /// interface, a card with RC6 by its GT and the card's own besides, a
    /// card with the card's alone, and i915's debugfs files under a
    /// device's directory and a minor's link to it; each counter at its
    /// value `at` the run's start (`0`) or end (`1`): a run of ten seconds.
    fn laid_out(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        for path in [
            "/sys/class/powercap/intel-rapl:0",
            "/sys/class/powercap/intel-rapl:1",
            "/sys/class/powercap/intel-rapl:0:0",
            "/sys/devices/system/cpu/cpu0/cpuidle/state0",
            "/sys/devices/system/cpu/cpu0/cpuidle/state1",
            "/sys/devices/system/cpu/cpu0/cpuidle/state2",
            "/sys/devices/system/cpu/cpu1/cpuidle/state0",
            "/sys/devices/system/cpu/cpu1/cpuidle/state1",
            "/sys/devices/system/cpu/cpuidle",
            "/sys/devices/system/cpu/cpufreq",
            "/sys/kernel/debug/pmc_core",
            "/sys/bus/pci/devices/0000:00:02.0/power",
            "/sys/bus/usb/devices/3-6/power",
            "/sys/bus/usb/devices/3-6:1.0/power",
            "/sys/class/drm/card1/gt/gt0",
            "/sys/class/drm/card1/power",
            "/sys/class/drm/card2/power",
            "/sys/class/drm/card1-eDP-1",
            "/sys/kernel/debug/dri/0000:00:02.0/eDP-1",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, contents) in [
            ("/sys/class/powercap/intel-rapl:0/name", "package-0\n"),
            (
                "/sys/class/powercap/intel-rapl:0/max_energy_range_uj",
                "262143328850\n",
            ),
            ("/sys/class/powercap/intel-rapl:1/name", "psys\n"),
            ("/sys/class/powercap/intel-rapl:0:0/name", "core\n"),
            (
                "/sys/class/powercap/intel-rapl:0:0/max_energy_range_uj",
                "262143328850\n",
            ),
            (
                "/sys/class/powercap/intel-rapl:1/max_energy_range_uj",
                "262143328850\n",
            ),
            ("/sys/devices/system/cpu/cpu0/cpuidle/state0/name", "POLL\n"),
            ("/sys/devices/system/cpu/cpu0/cpuidle/state1/name", "C10\n"),
            ("/sys/devices/system/cpu/cpu1/cpuidle/state0/name", "POLL\n"),
            ("/sys/devices/system/cpu/cpu1/cpuidle/state1/name", "C10\n"),
            // A state the kernel names not: no counter of it.
            ("/sys/devices/system/cpu/cpu0/cpuidle/state2/time", "5\n"),
            (
                "/sys/kernel/debug/pmc_core/package_cstate_show",
                PACKAGE_CSTATES,
            ),
            ("/sys/kernel/debug/pmc_core/substate_residencies", SUBSTATES),
            ("/sys/bus/pci/devices/0000:00:02.0/vendor", "0x8086\n"),
            ("/sys/bus/pci/devices/0000:00:02.0/device", "0x46a6\n"),
            ("/sys/bus/usb/devices/3-6/idVendor", "046d\n"),
            ("/sys/bus/usb/devices/3-6/idProduct", "c077\n"),
            (
                "/sys/bus/usb/devices/3-6:1.0/power/runtime_suspended_time",
                "5\n",
            ),
            ("/sys/kernel/debug/dri/0000:00:02.0/i915_dmc_info", DMC),
            ("/sys/kernel/debug/dri/0000:00:02.0/i915_fbc_status", FBC),
            (
                "/sys/kernel/debug/dri/0000:00:02.0/eDP-1/i915_psr_status",
                PSR,
            ),
        ] {
            machine.write(path, contents).expect("written");
        }
        // As the kernel lays them: the device's directory by its bus
        // address, its minors links to it.
        for minor in ["0", "128"] {
            std::os::unix::fs::symlink(
                "0000:00:02.0",
                machine.path(&format!("/sys/kernel/debug/dri/{minor}")),
            )
            .expect("linked");
        }
        counted(&machine, 0);
        machine
    }

    /// The counters of [`laid_out`] at the run's start (`0`) or end
    /// (`1`).
    fn counted(machine: &Machine, end: i64) {
        for (path, start, grown) in [
            // 15 J in 10 s: 1.5 W; the platform's 50 J: 5 W, across its
            // wrap at 262,143,328,850 uJ.
            (
                "/sys/class/powercap/intel-rapl:0/energy_uj",
                1_000_000,
                15_000_000,
            ),
            (
                "/sys/class/powercap/intel-rapl:1/energy_uj",
                262_133_328_850,
                40_000_000 - 262_133_328_850,
            ),
            // 5 J of the cores: 500 mW.
            ("/sys/class/powercap/intel-rapl:0:0/energy_uj", 0, 5_000_000),
            // 18 s of C10 of the two processors' 20 s: 900 per mille; 40
            // entries in 10 s, 14,400 an hour.
            (
                "/sys/devices/system/cpu/cpu0/cpuidle/state1/time",
                500,
                9_000_000,
            ),
            (
                "/sys/devices/system/cpu/cpu1/cpuidle/state1/time",
                700,
                9_000_000,
            ),
            ("/sys/devices/system/cpu/cpu0/cpuidle/state1/usage", 7, 20),
            ("/sys/devices/system/cpu/cpu1/cpuidle/state1/usage", 9, 20),
            ("/sys/devices/system/cpu/cpu0/cpuidle/state0/time", 3, 0),
            ("/sys/devices/system/cpu/cpu1/cpuidle/state0/time", 3, 0),
            // 2.5 s of 10 s: 250 per mille.
            (
                "/sys/devices/system/cpu/cpuidle/low_power_idle_system_residency_us",
                100,
                2_500_000,
            ),
            (
                "/sys/kernel/debug/pmc_core/slp_s0_residency_usec",
                0,
                1_000_000,
            ),
            // 9.9 s of 10 s suspended: 990 per mille; the USB device's
            // counter went back.
            (
                "/sys/bus/pci/devices/0000:00:02.0/power/runtime_suspended_time",
                100,
                9_900,
            ),
            (
                "/sys/bus/usb/devices/3-6/power/runtime_suspended_time",
                500,
                -400,
            ),
            // 5 s of 10 s in RC6: 500 per mille; the card's own file
            // says its first GT's again and is not read, a card without
            // GTs is read by its own: 2.5 s, 250 per mille.
            ("/sys/class/drm/card1/gt/gt0/rc6_residency_ms", 40, 5_000),
            ("/sys/class/drm/card1/power/rc6_residency_ms", 40, 5_000),
            ("/sys/class/drm/card2/power/rc6_residency_ms", 0, 2_500),
        ] {
            machine
                .write(path, &(start + grown * end).to_string())
                .expect("written");
        }
    }

    fn value(measures: &[Measure], name: &str) -> Option<(i64, Unit)> {
        measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| (measure.value, measure.unit))
    }

    /// Verifies: M22.750's readings, every kind said as the module's table
    /// says it. Technique: one run over every kind, a wrap and a counter
    /// that went back among them. Oracle: the arithmetic written beside
    /// each value.
    #[test]
    fn every_counter_read_at_both_ends_is_said_by_its_scale() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let before = Counters::of(&machine, 0);
        counted(&machine, 1);
        let after = Counters::of(&machine, 10_000_000_000);
        let (measures, unsaid) = before.measured(&after);
        for (name, expected) in [
            ("rapl-1-psys-power", (5_000, Unit::Milliwatts)),
            ("rapl-0-0-core-power", (500, Unit::Milliwatts)),
            ("cpuidle-c10-residency", (900, Unit::PerMille)),
            ("cpuidle-poll-residency", (0, Unit::PerMille)),
            ("cpuidle-c10-entries-per-hour", (14_400, Unit::Count)),
            ("lpi-system-residency", (250, Unit::PerMille)),
            ("s0ix-residency", (100, Unit::PerMille)),
            ("s0ix-s0i2-0-residency", (0, Unit::PerMille)),
            ("package-c10-residency", (0, Unit::PerMille)),
            ("pci-0000-00-02-0-runtime-suspended", (990, Unit::PerMille)),
            ("gpu-card1-gt0-rc6-residency", (500, Unit::PerMille)),
            ("gpu-card2-rc6-residency", (250, Unit::PerMille)),
        ] {
            assert_eq!(
                value(&measures, name),
                Some(expected),
                "{name}: {measures:?}"
            );
        }
        assert_eq!(value(&measures, "lpi-processor-residency"), None);
        assert!(
            measures
                .iter()
                .all(|measure| !measure.name.starts_with("cpuidle--")),
            "{measures:?}"
        );
        // The package's own is `package-power`'s; the card's own beside
        // its GT's would say the GT again.
        assert_eq!(value(&measures, "rapl-0-package-0-power"), None);
        assert_eq!(value(&measures, "gpu-card1-rc6-residency"), None);
        assert!(
            measures
                .iter()
                .all(|measure| !measure.name.starts_with("display-")),
            "{measures:?}"
        );
        assert_eq!(
            unsaid,
            ["usb-3-6-runtime-suspended went back from 500 to 100: it says nothing of the run"]
        );
        // A counter gone at the end is named; no time, nothing said.
        std::fs::remove_dir_all(machine.path("/sys/kernel/debug/pmc_core")).expect("removed");
        let (_, unsaid) = before.measured(&Counters::of(&machine, 10_000_000_000));
        assert!(
            unsaid.contains(&"s0ix-residency was not read at the run's end".to_owned()),
            "{unsaid:?}"
        );
        assert_eq!(before.measured(&before), (Vec::new(), Vec::new()));
        // A counter come at the end is named too.
        let (_, unsaid) = Counters::of(&machine, 0).measured(&after);
        assert!(
            unsaid.contains(&"s0ix-residency was not read at the run's start".to_owned()),
            "{unsaid:?}"
        );
    }

    /// Verifies: M22.750's counters read outside the span (the
    /// coordinator's ruling on the review's finding 2). Technique:
    /// equivalence classes of cards -- RC6 by its GT, by the card, none --
    /// and of delays -- a time, none at runtime, not said. Oracle: each
    /// device's `power/autosuspend_delay_ms`.
    #[test]
    fn reading_the_counters_keeps_a_gpu_awake_for_its_device_s_longest_delay() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        counted(&machine, 0);
        for card in ["card1", "card2", "card3"] {
            std::fs::create_dir_all(machine.path(&format!("/sys/class/drm/{card}/device/power")))
                .expect("laid out");
        }
        for (path, delay) in [
            (
                "/sys/class/drm/card1/device/power/autosuspend_delay_ms",
                "10000\n",
            ),
            (
                "/sys/class/drm/card2/device/power/autosuspend_delay_ms",
                "-1\n",
            ),
        ] {
            machine.write(path, delay).expect("written");
        }
        // card3 has no RC6 to read, so no delay is asked of it; the
        // longest, in milliseconds.
        assert_eq!(
            super::awake_after(&machine)
                .ok()
                .map(|awake| awake.as_millis()),
            Some(10_000)
        );
        std::fs::remove_file(
            machine.path("/sys/class/drm/card2/device/power/autosuspend_delay_ms"),
        )
        .expect("removed");
        let unsettled = super::awake_after(&machine).expect_err("not said");
        assert_eq!(
            atomos_error::said(&unsettled),
            "/sys/class/drm/card2/device/power/autosuspend_delay_ms could not be read: how long reading the GPU's RC6 keeps it awake is not known, so the span may hold its wake: No such file or directory (os error 2)"
        );
        let empty = tempfile::tempdir().expect("a directory");
        assert_eq!(
            super::awake_after(&Machine::under(empty.path())).ok(),
            Some(std::time::Duration::ZERO)
        );
    }

    /// Verifies: M22.750's readings, never wrapped into a wrong figure.
    /// Technique: boundary values of `i64`. Oracle: saturation.
    #[test]
    fn a_count_past_64_bits_is_said_at_its_most() {
        let at = |at: i64, value: i64| Counters {
            at,
            counters: vec![Counter {
                name: "x".to_owned(),
                value,
                scale: Scale::Events,
            }],
        };
        let (measures, _) = at(0, i64::MIN).measured(&at(1, i64::MAX));
        assert_eq!(measures, [Measure::new("x", i64::MAX, Unit::Count)]);
        assert_eq!(super::clamped(-i128::from(u64::MAX)), i64::MIN);
    }

    /// Verifies: M22.750's readings (PSR, FBC and the DMC said as text).
    /// Technique: the files as i915 writes them. Oracle: the files.
    #[test]
    fn the_display_engine_s_state_is_said_a_line_a_file_and_the_devices_by_their_ids() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let said = statuses(&machine);
        assert_eq!(
            said,
            [
                format!(
                    "/sys/kernel/debug/dri/0000:00:02.0/i915_fbc_status: {}",
                    FBC.lines().collect::<Vec<_>>().join("; ")
                ),
                format!(
                    "/sys/kernel/debug/dri/0000:00:02.0/i915_dmc_info: {}",
                    DMC.lines().collect::<Vec<_>>().join("; ")
                ),
                format!(
                    "/sys/kernel/debug/dri/0000:00:02.0/eDP-1/i915_psr_status: {}",
                    PSR.lines().collect::<Vec<_>>().join("; ")
                ),
            ]
        );
        // A cut never splits a character.
        machine
            .write(
                "/sys/kernel/debug/dri/0000:00:02.0/i915_fbc_status",
                &format!("{}\u{e9}", "x".repeat(super::STATE_SAID - 1)),
            )
            .expect("written");
        assert!(statuses(&machine)[0].ends_with(&"x".repeat(super::STATE_SAID - 1)));
        assert_eq!(
            devices(&machine).as_deref(),
            Some(
                "the devices' runtime suspend is counted of: pci 0000:00:02.0 8086:46a6, usb 3-6 046d:c077"
            )
        );
        std::fs::remove_file(machine.path("/sys/bus/usb/devices/3-6/idProduct")).expect("removed");
        assert!(devices(&machine).is_some_and(|line| line.ends_with("usb 3-6 046d:?")));
        let empty = tempfile::tempdir().expect("a directory");
        assert_eq!(devices(&Machine::under(empty.path())), None);
        assert_eq!(
            statuses(&Machine::under(empty.path())),
            Vec::<String>::new()
        );
        assert_eq!(
            Counters::of(&Machine::under(empty.path()), 0).counters,
            Vec::<Counter>::new()
        );
    }
}
