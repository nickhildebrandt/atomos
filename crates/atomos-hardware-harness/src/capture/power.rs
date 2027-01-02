// SPDX-License-Identifier: Apache-2.0

//! `capture power`: the machine's power and thermal files -- the
//! decemberplan's #10, for `atomos-power`'s fixture of the laptop
//! (`tests/fixtures/machines/`, M12.48, M12.50), which its tests read as a
//! machine's `/sys`.
//!
//! - every file of the directories `atomos-power` reads the processor's
//!   and the firmware's settings in: the frequency policies and their
//!   driver's directory, each processor's power directory, the firmware's
//!   ACPI directory (its files, never its tables), the platform directory
//!   of `thinkpad_acpi` (its lap sensor) -- whole, so that this
//!   capture names none of the settings' files `atomos-power` alone names
//!   (decision 0202), and its `make-fixtures.sh` picks from the tree what
//!   it reads -- and the power supplies, each one's `uevent` and the files
//!   of its charge control beside it ([`CONTROL`]), which its fuel gauge
//!   reads (`atomos_power::gauge`);
//! - the thermal zones with their trips, and the cooling devices;
//! - RAPL's power zones and their limits (`/sys/class/powercap`);
//! - the backlights.
//!
//! A power supply's `uevent` is kept without the lines of its serial
//! number and of the date of its make, and its `serial_number` file not
//! at all: the privacy check knows a battery's serial, and the date's
//! numbers are too short to search for; the capture never holds either.

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// The directories whose files are copied whole, beside each policy's
/// (`cpufreq/policy<n>`) and each processor's power directory
/// (`cpu<n>/power`).
pub const WHOLE: [&str; 4] = [
    "/sys/devices/system/cpu/cpufreq",
    "/sys/devices/system/cpu/intel_pstate",
    "/sys/firmware/acpi",
    "/sys/devices/platform/thinkpad_acpi",
];

/// A thermal zone's files, besides its trips.
pub const ZONE: [&str; 5] = ["type", "temp", "policy", "available_policies", "mode"];

/// A cooling device's files.
pub const COOLING: [&str; 3] = ["type", "max_state", "cur_state"];

/// A power zone's files, besides its constraints.
pub const POWER_ZONE: [&str; 3] = ["name", "enabled", "max_energy_range_uj"];

/// A backlight's files.
pub const BACKLIGHT: [&str; 5] = [
    "type",
    "max_brightness",
    "brightness",
    "actual_brightness",
    "scale",
];

/// A power supply's files of its charge control
/// (`Documentation/ABI/testing/sysfs-class-power`): no line of its
/// `uevent` where a firmware driver adds them to the battery.
pub const CONTROL: [&str; 5] = [
    "charge_control_start_threshold",
    "charge_control_end_threshold",
    "charge_behaviour",
    "charge_types",
    "charge_type",
];

/// A power supply's `uevent` lines that identify the one battery, left
/// out by their names: its serial number, and the date of its make
/// (`Documentation/ABI/testing/sysfs-class-power`), whose numbers are far
/// too short for the privacy check to search for.
const WITHHELD_LINES: [&str; 4] = [
    "POWER_SUPPLY_SERIAL_NUMBER=",
    "POWER_SUPPLY_MANUFACTURE_YEAR=",
    "POWER_SUPPLY_MANUFACTURE_MONTH=",
    "POWER_SUPPLY_MANUFACTURE_DAY=",
];

/// The power and thermal files captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let mut archive = Archive::default();
    for directory in WHOLE {
        archive.copied_directory(machine, directory);
    }
    let frequency = WHOLE[0];
    for policy in machine.names(frequency) {
        if policy.starts_with("policy") {
            archive.copied_directory(machine, &format!("{frequency}/{policy}"));
        }
    }
    for processor in machine.names("/sys/devices/system/cpu") {
        if processor
            .strip_prefix("cpu")
            .is_some_and(|rest| rest.parse::<u32>().is_ok())
        {
            archive.copied_directory(
                machine,
                &format!("/sys/devices/system/cpu/{processor}/power"),
            );
        }
    }
    let supplies = machine.names("/sys/class/power_supply");
    for supply in &supplies {
        let path = format!("/sys/class/power_supply/{supply}/uevent");
        if let Ok(uevent) = machine.text(&path) {
            let mut kept = String::new();
            for line in uevent.lines() {
                if !WITHHELD_LINES.iter().any(|name| line.starts_with(name)) {
                    kept.push_str(line);
                    kept.push('\n');
                }
            }
            archive.put(path.trim_start_matches('/'), kept.into_bytes());
        }
        archive.copied_all(
            machine,
            &format!("/sys/class/power_supply/{supply}"),
            &CONTROL,
        );
    }
    let mut zones = 0;
    for zone in machine.names("/sys/class/thermal") {
        let at = format!("/sys/class/thermal/{zone}");
        if zone.starts_with("thermal_zone") {
            zones += 1;
            archive.copied_all(machine, &at, &ZONE);
            for name in machine.names(&at) {
                if name.starts_with("trip_point_") {
                    archive.copied(machine, &format!("{at}/{name}"));
                }
            }
        } else if zone.starts_with("cooling_device") {
            archive.copied_all(machine, &at, &COOLING);
        }
    }
    let mut power_zones = 0;
    for zone in machine.names("/sys/class/powercap") {
        let at = format!("/sys/class/powercap/{zone}");
        power_zones += usize::from(archive.copied_all(machine, &at, &POWER_ZONE) > 0);
        for name in machine.names(&at) {
            if name.starts_with("constraint_") {
                archive.copied(machine, &format!("{at}/{name}"));
            }
        }
    }
    let backlights = machine.names("/sys/class/backlight");
    for backlight in &backlights {
        archive.copied_all(
            machine,
            &format!("/sys/class/backlight/{backlight}"),
            &BACKLIGHT,
        );
    }
    let evidence = vec![format!(
        "{} power supplies, {zones} thermal zones, {power_zones} power zones, {} backlights",
        supplies.len(),
        backlights.len()
    )];
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

#[cfg(test)]
mod tests {
    use super::captured;
    use crate::machine::Machine;

    /// A laptop's power files under `directory`: a frequency policy and
    /// its governor's directory, a processor's power directory, the ACPI
    /// directory with a table, `thinkpad_acpi`'s platform directory with
    /// its lap sensor and its device's `uevent`, a battery with its serial
    /// and a USB-C source without a `uevent`, a thermal zone, a cooling
    /// device and an entry of neither kind, a power zone, a backlight.
    fn laptop(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        for path in [
            "/sys/devices/system/cpu/cpufreq/policy0/stats",
            "/sys/devices/system/cpu/cpufreq/ondemand",
            "/sys/class/power_supply/ucsi-source-psy-USBC000:001",
            "/sys/class/thermal/other",
            "/sys/devices/system/cpu/cpu0/power",
            "/sys/devices/system/cpu/intel_pstate",
            "/sys/devices/platform/thinkpad_acpi",
            "/sys/devices/system/cpu/cpuidle",
            "/sys/firmware/acpi/tables",
            "/sys/class/power_supply/BAT0",
            "/sys/class/thermal/thermal_zone0",
            "/sys/class/thermal/cooling_device0",
            "/sys/class/powercap/intel-rapl:0",
            "/sys/class/backlight/intel_backlight",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, text) in [
            (
                "/sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
                "intel_pstate\n",
            ),
            (
                "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq",
                "4600000\n",
            ),
            (
                "/sys/devices/system/cpu/cpufreq/policy0/stats/total_trans",
                "12\n",
            ),
            (
                "/sys/devices/system/cpu/cpu0/power/pm_qos_resume_latency_us",
                "0\n",
            ),
            ("/sys/devices/system/cpu/intel_pstate/status", "active\n"),
            ("/sys/firmware/acpi/pm_profile", "2\n"),
            ("/sys/firmware/acpi/tables/DSDT", "the firmware's code"),
            ("/sys/devices/platform/thinkpad_acpi/dytc_lapmode", "0\n"),
            (
                "/sys/devices/platform/thinkpad_acpi/uevent",
                "DRIVER=thinkpad_acpi\nMODALIAS=platform:thinkpad_acpi\n",
            ),
            (
                "/sys/class/power_supply/BAT0/uevent",
                "POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_SERIAL_NUMBER=41167 2023/05/04\nPOWER_SUPPLY_MANUFACTURE_YEAR=2023\nPOWER_SUPPLY_MANUFACTURE_MONTH=5\nPOWER_SUPPLY_MANUFACTURE_DAY=4\nPOWER_SUPPLY_ENERGY_FULL=51000000\n",
            ),
            (
                "/sys/class/power_supply/BAT0/serial_number",
                "41167 2023/05/04\n",
            ),
            (
                "/sys/class/power_supply/BAT0/charge_control_end_threshold",
                "80\n",
            ),
            (
                "/sys/class/power_supply/BAT0/charge_behaviour",
                "[auto] inhibit-charge force-discharge\n",
            ),
            ("/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n"),
            (
                "/sys/class/thermal/thermal_zone0/trip_point_0_temp",
                "100000\n",
            ),
            ("/sys/class/thermal/cooling_device0/type", "Processor\n"),
            ("/sys/class/powercap/intel-rapl:0/name", "package-0\n"),
            (
                "/sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
                "25000000\n",
            ),
            (
                "/sys/class/backlight/intel_backlight/max_brightness",
                "96000\n",
            ),
        ] {
            machine.write(path, text).expect("written");
        }
        machine
    }

    #[test]
    fn the_power_files_are_captured_and_a_battery_s_serial_never() {
        let directory = tempfile::tempdir().expect("a directory");
        let captured = captured(&laptop(directory.path()));
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "sys/class/backlight/intel_backlight/max_brightness",
                "sys/class/power_supply/BAT0/charge_behaviour",
                "sys/class/power_supply/BAT0/charge_control_end_threshold",
                "sys/class/power_supply/BAT0/uevent",
                "sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
                "sys/class/powercap/intel-rapl:0/name",
                "sys/class/thermal/cooling_device0/type",
                "sys/class/thermal/thermal_zone0/trip_point_0_temp",
                "sys/class/thermal/thermal_zone0/type",
                "sys/devices/platform/thinkpad_acpi/dytc_lapmode",
                "sys/devices/platform/thinkpad_acpi/uevent",
                "sys/devices/system/cpu/cpu0/power/pm_qos_resume_latency_us",
                "sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq",
                "sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
                "sys/devices/system/cpu/intel_pstate/status",
                "sys/firmware/acpi/pm_profile",
            ]
        );
        let uevent = captured
            .archive
            .members()
            .find(|(name, _)| name.ends_with("BAT0/uevent"))
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("the battery");
        assert_eq!(
            uevent,
            "POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_ENERGY_FULL=51000000\n"
        );
        assert_eq!(
            captured.evidence,
            ["2 power supplies, 1 thermal zones, 1 power zones, 1 backlights"]
        );
        assert_eq!(captured.unmet, None);
    }
}
