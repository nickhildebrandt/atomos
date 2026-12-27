// SPDX-License-Identifier: Apache-2.0

//! `undriven-graphics`: an NVIDIA card no driver takes sleeps, cut from
//! its power (decision 0407, roadmap M22.666).
//!
//! atomos 1.0 drives no NVIDIA card: the kernel refuses nouveau and nova,
//! and the card stays without a driver. On a laptop whose panel Intel's or
//! AMD's card draws, the NVIDIA card beside it must not hold the battery:
//! atomos's udev rule (`hardening`'s `72-atomos-undriven-graphics.rules`)
//! sets its graphics function's `power/control` to `auto`, which lets the
//! kernel's runtime power management suspend a function no driver is
//! bound to (`pci_pm_runtime_suspend`, `drivers/pci/pci-driver.c`), its
//! audio, USB and UCSI functions following it (`quirk_gpu_*`,
//! `drivers/pci/quirks.c`), and the port above them -- once every function
//! under it sleeps -- into D3cold, where the platform gives the port its
//! power resources (ACPI `_PR0` and `_PR3`, `pci_bridge_d3_possible`).
//!
//! Every PCI function of every NVIDIA card is read
//! ([`atomos_hardware::graphics::cards`], the one reader of them): its
//! driver, its `power/control` and `power/runtime_status`, and the card's
//! `power_state` with its port's, and the port's ACPI `real_power_state`
//! where it has one. The claim holds when no driver is bound to a graphics
//! function, every function is suspended and every card whose port has
//! ACPI power resources reads D3cold -- a port without them, a desktop
//! tower's slot, cannot cut its card's power, which the claim says and
//! does not ask (decision 0407); it is unmet on a machine with no NVIDIA
//! card but the one the firmware booted on (`boot_vga`), which keeps the
//! console's framebuffer and which the rule leaves on. It is asked of a
//! machine at
//! rest, as every claim of the harness is: the port suspends 100 ms after
//! the last function under it does, which waits the function's own
//! autosuspend delay.
//!
//! Its breaker is the rule undone: a function whose `power/control` reads
//! `on` -- the kernel's own default for every PCI function
//! (`pm_runtime_forbid` in `pci_pm_init`) -- stays active, and the claim
//! fails naming it.

use std::path::Path;

use atomos_hardware::graphics::{self, Card, FUNCTIONS, Maker};
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::machine::Machine;

/// The claim's word.
pub const CLAIM: &str = "undriven-graphics";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["0263", "0407", "M22.666"];

/// The state the kernel's runtime power management says a sleeping
/// function is in (`rpm_status_str`, `drivers/base/power/sysfs.c`).
const SUSPENDED: &str = "suspended";

/// The power state of a card cut from its power (`pci_power_names`,
/// `drivers/pci/pci.c`).
const D3COLD: &str = "D3cold";

/// One PCI function of an NVIDIA card.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Function {
    /// Its address: `0000:01:00.1`.
    address: String,
    /// The driver bound to it, if any.
    driver: Option<String>,
    /// Its `power/control`: `auto` or `on`.
    control: String,
    /// Its `power/runtime_status`.
    status: String,
}

/// The text of the file `at`, trimmed; `unknown` where it cannot be read,
/// which the claim judges as not what it asks.
fn said(at: &Path) -> String {
    std::fs::read_to_string(at).map_or_else(|_| "unknown".to_owned(), |text| text.trim().to_owned())
}

/// The name of the driver bound to the device at `at`, if any.
fn driver(at: &Path) -> Option<String> {
    std::fs::read_link(at.join("driver"))
        .ok()
        .and_then(|driver| {
            driver
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
}

/// The functions of `card`: every function on its device's slot, the
/// graphics function first.
fn functions(machine: &Machine, card: &Card) -> Vec<Function> {
    let slot = card
        .address
        .rsplit_once('.')
        .map_or(card.address.as_str(), |(slot, _)| slot);
    machine
        .names(&format!("/{FUNCTIONS}"))
        .into_iter()
        .filter(|address| {
            address
                .rsplit_once('.')
                .is_some_and(|(theirs, _)| theirs == slot)
        })
        .map(|address| {
            let at = machine.path(&format!("/{FUNCTIONS}/{address}"));
            Function {
                driver: driver(&at),
                control: said(&at.join("power/control")),
                status: said(&at.join("power/runtime_status")),
                address,
            }
        })
        .collect()
}

/// What the claim found of the cards it judged.
#[derive(Debug, Default)]
struct Found {
    /// What it read, a line each.
    evidence: Vec<String>,
    /// What does not hold, a line each.
    failures: Vec<String>,
    /// The functions read.
    functions: usize,
    /// Those not suspended.
    awake: usize,
    /// The cards in D3cold.
    cut: usize,
}

impl Found {
    /// `card`, its functions and its port, read under `machine`.
    fn judge(&mut self, machine: &Machine, card: &Card) {
        let at = machine.path(&format!("/{FUNCTIONS}/{}", card.address));
        for function in functions(machine, card) {
            self.functions += 1;
            self.evidence.push(format!(
                "{}: driver {}, control {}, {}",
                function.address,
                function.driver.as_deref().unwrap_or("none"),
                function.control,
                function.status
            ));
            if function.address == card.address
                && let Some(driver) = &function.driver
            {
                self.failures
                    .push(format!("{driver} drives {card}, which no driver may take"));
            }
            if function.status != SUSPENDED {
                self.awake += 1;
                self.failures.push(format!(
                    "{} is {} with control {}, not {SUSPENDED}",
                    function.address, function.status, function.control
                ));
            }
        }
        let state = said(&at.join("power_state"));
        // The port above: `..` of the function's own directory, which the
        // kernel resolves from where the link leads, in `/sys/devices`.
        let port = at.join("..");
        let port_state = said(&port.join("power_state"));
        let real = port.join("firmware_node/real_power_state");
        let resources = real.exists();
        let firmware = if resources {
            said(&real)
        } else {
            "none: the port has no ACPI power resources, so D3cold is not asked".to_owned()
        };
        self.evidence.push(format!(
            "{card}: {state}, its port {port_state}, the port's ACPI real power state {firmware}"
        ));
        if state == D3COLD {
            self.cut += 1;
        } else if resources {
            self.failures
                .push(format!("{card} is in {state}, not {D3COLD}"));
        }
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let record = |verdict, measures, evidence| Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures,
        evidence,
    };
    let cards = match graphics::cards(machine.root()) {
        Ok(cards) => cards,
        Err(unread) => {
            return record(
                Verdict::Invalid,
                Vec::new(),
                vec![format!(
                    "the graphics cards could not be read: {}",
                    atomos_error::said(&unread)
                )],
            );
        }
    };
    // The card the firmware booted on keeps the console's framebuffer, and
    // the rule leaves it on.
    let (booted, nvidia): (Vec<Card>, Vec<Card>) = cards
        .into_iter()
        .filter(|card| card.maker() == Maker::Nvidia)
        .partition(|card| {
            said(&machine.path(&format!("/{FUNCTIONS}/{}/boot_vga", card.address))) == "1"
        });
    let mut found = Found {
        evidence: booted
            .iter()
            .map(|card| format!("{card} is the one the firmware booted on, and stays on"))
            .collect(),
        ..Found::default()
    };
    if nvidia.is_empty() {
        found
            .evidence
            .push("the machine has no NVIDIA card but the one it booted on, if any".to_owned());
        return record(Verdict::Unmet, Vec::new(), found.evidence);
    }
    for card in &nvidia {
        found.judge(machine, card);
    }
    let count = |number: usize| i64::try_from(number).unwrap_or(i64::MAX);
    let measures = vec![
        Measure::new("awake-functions", count(found.awake), Unit::Count),
        Measure::new("functions", count(found.functions), Unit::Count),
        Measure::new("cards-cut", count(found.cut), Unit::Count),
    ];
    let verdict = if found.failures.is_empty() {
        Verdict::Held
    } else {
        found.evidence.extend(found.failures);
        Verdict::Failed
    };
    record(verdict, measures, found.evidence)
}

#[cfg(test)]
mod tests {
    use atomos_test_record::Verdict;

    use super::run;
    use crate::command::Settings;
    use crate::machine::Machine;

    /// A PCI function laid out as the kernel shows one: its directory
    /// under its port's in `/sys/devices`, linked from `/sys/bus/pci`.
    fn function(
        machine: &Machine,
        address: &str,
        class: &str,
        vendor: &str,
        power: (&str, &str, &str),
    ) {
        let (control, status, state) = power;
        let device = format!("/sys/devices/pci0000:00/0000:00:01.0/{address}");
        std::fs::create_dir_all(machine.path(&format!("{device}/power"))).expect("laid out");
        for (file, said) in [
            ("class", class),
            ("vendor", vendor),
            ("device", "0x25a2"),
            ("power/control", control),
            ("power/runtime_status", status),
            ("power_state", state),
        ] {
            machine
                .write(&format!("{device}/{file}"), &format!("{said}\n"))
                .expect("written");
        }
        std::fs::create_dir_all(machine.path("/sys/bus/pci/devices")).expect("laid out");
        std::os::unix::fs::symlink(
            machine.path(&device),
            machine.path(&format!("/sys/bus/pci/devices/{address}")),
        )
        .expect("linked");
    }

    /// The port above the card, with its ACPI power state.
    fn port(machine: &Machine, state: &str) {
        let port = "/sys/devices/pci0000:00/0000:00:01.0";
        std::fs::create_dir_all(machine.path(&format!("{port}/firmware_node"))).expect("laid out");
        machine
            .write(&format!("{port}/power_state"), &format!("{state}\n"))
            .expect("written");
        machine
            .write(
                &format!("{port}/firmware_node/real_power_state"),
                &format!("{state}\n"),
            )
            .expect("written");
    }

    /// An Optimus laptop: Intel's card draws, NVIDIA's has its graphics and
    /// audio functions.
    fn laptop(machine: &Machine, nvidia: (&str, &str, &str)) {
        function(
            machine,
            "0000:00:02.0",
            "0x030000",
            "0x8086",
            ("on", "active", "D0"),
        );
        function(machine, "0000:01:00.0", "0x030200", "0x10de", nvidia);
        function(machine, "0000:01:00.1", "0x040300", "0x10de", nvidia);
        port(machine, nvidia.2);
    }

    /// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
    #[test]
    fn an_nvidia_card_no_driver_takes_asleep_and_cut_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        laptop(&machine, ("auto", "suspended", "D3cold"));
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Held, "{:?}", record.evidence);
        let values: Vec<i64> = record
            .measures
            .iter()
            .map(|measure| measure.value)
            .collect();
        assert_eq!(values, [0, 2, 1]);
        assert_eq!(
            record.evidence,
            [
                "0000:01:00.0: driver none, control auto, suspended",
                "0000:01:00.1: driver none, control auto, suspended",
                "NVIDIA's card 10de:25a2 at 0000:01:00.0: D3cold, its port D3cold, the port's ACPI real power state D3cold",
            ]
        );
    }

    /// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
    /// The breaker: the rule undone, the kernel's default `on` left on the
    /// card's functions, which stay awake and powered.
    #[test]
    fn an_nvidia_card_left_awake_fails_naming_each_function() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        laptop(&machine, ("on", "active", "D0"));
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(record.measures[0].value, 2);
        for failure in [
            "0000:01:00.0 is active with control on, not suspended",
            "0000:01:00.1 is active with control on, not suspended",
            "NVIDIA's card 10de:25a2 at 0000:01:00.0 is in D0, not D3cold",
        ] {
            assert!(
                record.evidence.contains(&failure.to_owned()),
                "{failure} in {:?}",
                record.evidence
            );
        }
    }

    /// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
    #[test]
    fn a_driver_bound_to_an_nvidia_card_fails_naming_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        laptop(&machine, ("auto", "suspended", "D3cold"));
        std::fs::create_dir_all(machine.path("/sys/bus/pci/drivers/nouveau")).expect("laid out");
        std::os::unix::fs::symlink(
            machine.path("/sys/bus/pci/drivers/nouveau"),
            machine.path("/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/driver"),
        )
        .expect("linked");
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.contains(
                &"nouveau drives NVIDIA's card 10de:25a2 at 0000:01:00.0, which no driver may take"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_without_an_nvidia_card_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        function(
            &machine,
            "0000:00:02.0",
            "0x030000",
            "0x8086",
            ("on", "active", "D0"),
        );
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            ["the machine has no NVIDIA card but the one it booted on, if any"]
        );
    }

    /// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_asleep_under_a_port_without_acpi_power_resources_holds_uncut() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        function(
            &machine,
            "0000:01:00.0",
            "0x030200",
            "0x10de",
            ("auto", "suspended", "D0"),
        );
        machine
            .write(
                "/sys/devices/pci0000:00/0000:00:01.0/power_state",
                "D3hot\n",
            )
            .expect("written");
        // A desktop tower's slot: the function asleep, the card powered,
        // which no port without power resources can change.
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Held, "{:?}", record.evidence);
        assert_eq!(record.measures[2].value, 0, "no card cut");
        assert_eq!(
            record.evidence,
            [
                "0000:01:00.0: driver none, control auto, suspended",
                "NVIDIA's card 10de:25a2 at 0000:01:00.0: D0, its port D3hot, the port's ACPI real \
                 power state none: the port has no ACPI power resources, so D3cold is not asked"
            ]
        );
    }

    /// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
    #[test]
    fn graphics_cards_that_cannot_be_read_make_the_record_invalid() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/bus/pci/devices/0000:01:00.0"))
            .expect("laid out");
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[0].starts_with("the graphics cards could not be read: "),
            "{:?}",
            record.evidence
        );
        assert_eq!(record.measures, []);
    }

    /// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
    #[test]
    fn an_nvidia_card_the_firmware_booted_on_stays_on_and_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        function(
            &machine,
            "0000:01:00.0",
            "0x030000",
            "0x10de",
            ("on", "active", "D0"),
        );
        machine
            .write("/sys/bus/pci/devices/0000:01:00.0/boot_vga", "1\n")
            .expect("written");
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "NVIDIA's card 10de:25a2 at 0000:01:00.0 is the one the firmware booted on, and \
                 stays on",
                "the machine has no NVIDIA card but the one it booted on, if any"
            ]
        );
    }
}
