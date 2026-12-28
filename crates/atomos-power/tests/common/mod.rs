// SPDX-License-Identifier: Apache-2.0

//! What the tests of `atomos-power` share: a machine's sysfs as a test's
//! directory -- copied from a fixture taken from a real machine, or made
//! after the kernel's ABI documents where no such machine was at hand --
//! its files written and read, and systemd's manager played
//! ([`manager`]).

#![allow(
    dead_code,
    reason = "each test file links what it uses of the helpers, and no file all"
)]

pub(crate) mod manager;

use std::io::Write as _;
use std::path::{Path, PathBuf};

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

/// The fixture `name` under `tests/fixtures/machines`, copied into `root`.
pub(crate) fn copied(name: &str, root: &Path) {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/machines")
        .join(name);
    copy(&fixture, root);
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

/// An Intel laptop's sysfs, after the kernel's ABI documents
/// (`sysfs-devices-system-cpu`, `sysfs-platform_profile`,
/// `sysfs-class-power`, `thinkpad-acpi`): four processors under
/// `intel_pstate` with hardware P-states, each with its bias, the turbo
/// on, a platform profile, a lap sensor, a mains adapter on line, a
/// battery charging at 64 %, and a mouse's battery at 5 %.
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
    write(
        root,
        "class/power_supply/AC/uevent",
        "DEVTYPE=power_supply\nPOWER_SUPPLY_NAME=AC\nPOWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE=1\n",
    );
    battery(root, "BAT0", "Charging", 32_000_000);
    write(
        root,
        "class/power_supply/hidpp_battery_0/uevent",
        "POWER_SUPPLY_NAME=hidpp_battery_0\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SCOPE=Device\n\
         POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_PRESENT=1\nPOWER_SUPPLY_CAPACITY=5\n",
    );
}

/// Battery `name` under `root`, `status`, holding `energy` µWh of 50 Wh
/// and saying it gives or takes `power` µW now.
pub(crate) fn flowing(root: &Path, name: &str, status: &str, energy: u64, power: u64) {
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

/// Battery `name` under `root`, `status` and holding `energy` µWh of
/// 50 Wh.
pub(crate) fn battery(root: &Path, name: &str, status: &str, energy: u64) {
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

/// The adapter of [`intel_laptop`] plugged in or out.
pub(crate) fn mains(root: &Path, online: bool) {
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
