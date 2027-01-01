// SPDX-License-Identifier: Apache-2.0

//! What the tests of `atomos-power` share: a machine's sysfs as a test's
//! directory -- copied from a fixture taken from a real machine, or made
//! after the kernel's ABI documents where no such machine was at hand --
//! its files written and read, each supply laid below its device where the
//! kernel lays it ([`placed`]), and systemd's manager played
//! ([`manager`]).

#![allow(
    dead_code,
    reason = "each test file links what it uses of the helpers, and no file all"
)]

pub(crate) mod manager;

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_device_place::laying::{self, ACPI_ADAPTER, ACPI_BATTERY};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use tempfile::TempDir;

/// A test's directory under Cargo's for integration tests (§5d rule 31).
pub(crate) fn directory() -> TempDir {
    tempfile::Builder::new()
        .prefix("power-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `text` written at `place` under `root`, its directories made: its
/// content replaced whole, so that the service, reading at the same time,
/// reads the one or the other whole, as it reads sysfs.
pub(crate) fn write(root: &Path, place: impl AsRef<Path>, text: &str) {
    let file = root.join(place);
    let parent = file.parent().unwrap_or(root);
    std::fs::create_dir_all(parent)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    replace(
        &file,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut written| written.write_all(text.as_bytes()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// What the file at `place` under `root` holds, its newline taken off.
pub(crate) fn read(root: &Path, place: impl AsRef<Path>) -> String {
    std::fs::read_to_string(root.join(place))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .trim_end()
        .to_owned()
}

/// The fixture `name` under `tests/fixtures/machines`, copied into `root`:
/// its supplies' files below their devices, where the kernel lays them, and
/// the links sysfs lays laid here ([`linked`]), as git keeps no links.
pub(crate) fn copied(name: &str, root: &Path) {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/machines")
        .join(name);
    copy(&fixture, root);
    linked(root);
}

/// The links sysfs lays for every supply below `root/devices` -- its class
/// entry, its `device` and the devices' subsystems --, each at a place the
/// tests lay as the kernel does: the ACPI adapter or an ACPI battery, the
/// places of the test laptop's own ([`placed`]). A supply at any other
/// place stops the test, so that a fixture's new place is laid on purpose
/// and no supply of it is left out unseen.
pub(crate) fn linked(root: &Path) {
    let mut found = Vec::new();
    supplies(&root.join("devices"), Path::new(""), &mut found);
    for (device, supply) in found {
        let place = [ACPI_ADAPTER, ACPI_BATTERY]
            .into_iter()
            .find(|place| place.iter().map(|step| step.name).collect::<PathBuf>() == device)
            .unwrap_or_else(|| {
                panic!(
                    "the power supply {supply} is below devices/{}, a place the tests do not lay",
                    device.display()
                )
            });
        laying::member(root, "power_supply", &supply, place)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// Each supply below `directory`, which is `device` below `devices`, into
/// `found`: the device it hangs from and its name. Links are not followed,
/// as the kernel's `subsystem` and `device` lead out of the tree.
fn supplies(directory: &Path, device: &Path, found: &mut Vec<(PathBuf, String)>) {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("{}", atomos_error::said(&error)),
    };
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let kind = entry
            .file_type()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if !kind.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if name == "power_supply" {
            let members = std::fs::read_dir(entry.path())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            for member in members {
                let member =
                    member.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                found.push((
                    device.to_owned(),
                    member.file_name().to_string_lossy().into_owned(),
                ));
            }
        } else {
            supplies(&entry.path(), &device.join(name), found);
        }
    }
}

/// Every file under `from` copied to the same place under `to`.
fn copy(from: &Path, to: &Path) {
    let entries =
        std::fs::read_dir(from).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            std::fs::create_dir_all(&target)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
    }
}

/// The supply `name` laid where the test laptop's kernel lays its own
/// (the capture of 2026-12-30): `AC` the ACPI adapter on the platform bus,
/// any other name a battery in the ACPI namespace -- each placed in the
/// machine by its firmware, so that it counts as the machine's.
pub(crate) fn placed(root: &Path, name: &str) {
    let place = if name == "AC" {
        ACPI_ADAPTER
    } else {
        ACPI_BATTERY
    };
    laying::member(root, "power_supply", name, place)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The battery a DS2760 monitor gives the kernel through a USB 1-Wire
/// adapter (the finding attack-r70-1), where the kernel lays it
/// (`laying::ONE_WIRE_GAUGE`): `ds2760_battery` registers a `Battery` with no
/// `POWER_SUPPLY_SCOPE`, `Discharging` wherever nothing supplies it, its
/// charge the chip's registers -- here empty (Linux 6.12
/// `drivers/power/supply/ds2760_battery.c`).
pub(crate) fn one_wire_battery(root: &Path) {
    laying::member(
        root,
        "power_supply",
        "ds2760-battery.0",
        laying::ONE_WIRE_GAUGE,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    write(
        root,
        "class/power_supply/ds2760-battery.0/uevent",
        "DEVTYPE=power_supply\nPOWER_SUPPLY_NAME=ds2760-battery.0\nPOWER_SUPPLY_TYPE=Battery\n\
         POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_VOLTAGE_NOW=3700000\n\
         POWER_SUPPLY_CURRENT_NOW=-250000\nPOWER_SUPPLY_CHARGE_FULL_DESIGN=1000000\n\
         POWER_SUPPLY_CHARGE_FULL=1000000\nPOWER_SUPPLY_CHARGE_EMPTY=0\n\
         POWER_SUPPLY_CHARGE_NOW=0\nPOWER_SUPPLY_TEMP=250\n\
         POWER_SUPPLY_TIME_TO_EMPTY_NOW=0\nPOWER_SUPPLY_CAPACITY=0\n",
    );
}

/// An Intel laptop's sysfs, after the kernel's ABI documents
/// (`sysfs-devices-system-cpu`, `sysfs-platform_profile`,
/// `sysfs-class-power`, `thinkpad-acpi`): four processors under
/// `intel_pstate` with hardware P-states, each with its bias, the turbo
/// on, a platform profile, a lap sensor, a mains adapter on line, a
/// battery charging at 64 %, and a mouse's battery at 5 %, below its
/// receiver on a USB port.
pub(crate) fn intel_laptop(root: &Path) {
    for number in 0..4 {
        let policy = format!("devices/system/cpu/cpufreq/policy{number}");
        write(root, format!("{policy}/scaling_driver"), "intel_pstate\n");
        write(root, format!("{policy}/scaling_governor"), "powersave\n");
        write(
            root,
            format!("{policy}/scaling_available_governors"),
            "performance powersave\n",
        );
        write(
            root,
            format!("{policy}/energy_performance_preference"),
            "balance_performance\n",
        );
        write(
            root,
            format!("{policy}/energy_performance_available_preferences"),
            "default performance balance_performance balance_power power \n",
        );
        write(root, format!("{policy}/scaling_min_freq"), "400000\n");
        write(root, format!("{policy}/cpuinfo_min_freq"), "400000\n");
        write(
            root,
            format!("devices/system/cpu/cpu{number}/power/energy_perf_bias"),
            "6\n",
        );
    }
    write(root, "devices/system/cpu/intel_pstate/no_turbo", "0\n");
    write(root, "firmware/acpi/platform_profile", "balanced\n");
    write(
        root,
        "firmware/acpi/platform_profile_choices",
        "low-power balanced performance\n",
    );
    write(root, "devices/platform/thinkpad_acpi/dytc_lapmode", "0\n");
    placed(root, "AC");
    write(
        root,
        "class/power_supply/AC/uevent",
        "DEVTYPE=power_supply\nPOWER_SUPPLY_NAME=AC\nPOWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE=1\n",
    );
    battery(root, "BAT0", "Charging", 32_000_000);
    laying::member(root, "power_supply", "hidpp_battery_0", laying::PLUGGED_USB)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    write(
        root,
        "class/power_supply/hidpp_battery_0/uevent",
        "POWER_SUPPLY_NAME=hidpp_battery_0\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SCOPE=Device\n\
         POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_PRESENT=1\nPOWER_SUPPLY_CAPACITY=5\n",
    );
}

/// Battery `name` under `root` ([`placed`]), `status`, holding `energy`
/// µWh of 50 Wh and saying it gives or takes `power` µW now.
pub(crate) fn flowing(root: &Path, name: &str, status: &str, energy: u64, power: u64) {
    placed(root, name);
    write(
        root,
        format!("class/power_supply/{name}/uevent"),
        &format!(
            "DEVTYPE=power_supply\nPOWER_SUPPLY_NAME={name}\nPOWER_SUPPLY_TYPE=Battery\n\
             POWER_SUPPLY_STATUS={status}\nPOWER_SUPPLY_PRESENT=1\n\
             POWER_SUPPLY_ENERGY_FULL=50000000\nPOWER_SUPPLY_ENERGY_NOW={energy}\n\
             POWER_SUPPLY_POWER_NOW={power}\n"
        ),
    );
}

/// Battery `name` under `root` ([`placed`]), `status` and holding
/// `energy` µWh of 50 Wh.
pub(crate) fn battery(root: &Path, name: &str, status: &str, energy: u64) {
    placed(root, name);
    write(
        root,
        format!("class/power_supply/{name}/uevent"),
        &format!(
            "DEVTYPE=power_supply\nPOWER_SUPPLY_NAME={name}\nPOWER_SUPPLY_TYPE=Battery\n\
             POWER_SUPPLY_STATUS={status}\nPOWER_SUPPLY_PRESENT=1\n\
             POWER_SUPPLY_ENERGY_FULL=50000000\nPOWER_SUPPLY_ENERGY_NOW={energy}\n"
        ),
    );
}

/// The adapter of [`intel_laptop`] ([`placed`]) plugged in or out.
pub(crate) fn mains(root: &Path, online: bool) {
    placed(root, "AC");
    write(
        root,
        "class/power_supply/AC/uevent",
        &format!(
            "POWER_SUPPLY_NAME=AC\nPOWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE={}\n",
            u8::from(online)
        ),
    );
}

/// An older desktop's sysfs: two policies under `acpi-cpufreq`, its one
/// boost switch, and no supply -- set as no profile's row sets it, the
/// governor `ondemand` and the boost off, so that a row written shows.
pub(crate) fn older_desktop(root: &Path) {
    for number in 0..2 {
        let policy = format!("devices/system/cpu/cpufreq/policy{number}");
        write(root, format!("{policy}/scaling_driver"), "acpi-cpufreq\n");
        write(root, format!("{policy}/scaling_governor"), "ondemand\n");
        write(
            root,
            format!("{policy}/scaling_available_governors"),
            "conservative ondemand userspace powersave performance schedutil \n",
        );
    }
    write(root, "devices/system/cpu/cpufreq/boost", "0\n");
}
