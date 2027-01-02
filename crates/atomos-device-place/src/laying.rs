// SPDX-License-Identifier: Apache-2.0

//! Devices laid in a test's sysfs as the kernel lays them (the
//! testing-only feature `laying`): each device a directory below the one
//! it hangs from under `devices`, its `subsystem` a link to its bus or
//! class, and a class device below its device, with its `device` link back
//! and its class's entry a link to it
//! (`class/power_supply/BAT0 -> ../../devices/.../power_supply/BAT0`).
//! The tests of every reader of [`part_of_the_machine`](crate::part_of_the_machine)
//! lay their trees by it, so that no test lays a form the kernel does not.
//!
//! ```
//! use atomos_device_place::laying::{self, ACPI_BATTERY};
//!
//! let sys = tempfile::tempdir()?;
//! let battery = laying::member(sys.path(), "power_supply", "BAT0", ACPI_BATTERY)?;
//! std::fs::write(battery.join("uevent"), "POWER_SUPPLY_TYPE=Battery\n")?;
//! let device = sys.path().join("class/power_supply/BAT0/device");
//! assert!(atomos_device_place::part_of_the_machine(sys.path(), &device).is_ok());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// One device on a place's way down from `/sys/devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step<'a> {
    /// Its directory's name.
    pub name: &'a str,
    /// Where its `subsystem` link points, below `/sys` (`bus/usb`,
    /// `class/bluetooth`); none where it has no subsystem.
    pub subsystem: Option<&'a str>,
    /// Files of its, each its path below the device's directory and its
    /// text (`removable`, `port/connect_type`, `uevent`).
    pub files: &'a [(&'a str, &'a str)],
}

impl<'a> Step<'a> {
    /// A device named `name` of no subsystem, with no file.
    #[must_use]
    pub const fn bare(name: &'a str) -> Self {
        Self {
            name,
            subsystem: None,
            files: &[],
        }
    }

    /// A device named `name` of the subsystem at `subsystem`, with no file.
    #[must_use]
    pub const fn of(name: &'a str, subsystem: &'a str) -> Self {
        Self {
            name,
            subsystem: Some(subsystem),
            files: &[],
        }
    }
}

/// An ACPI battery (`PNP0C0A`), in the ACPI namespace as the test laptop's
/// kernel lays it (`/sys/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00`).
pub const ACPI_BATTERY: &[Step<'static>] = &[
    Step::of("LNXSYSTM:00", "bus/acpi"),
    Step::of("LNXSYBUS:00", "bus/acpi"),
    Step::of("PNP0C0A:00", "bus/acpi"),
];

/// An ACPI adapter (`ACPI0003`), on the platform bus as the test laptop's
/// kernel lays it (`/sys/devices/platform/ACPI0003:00`).
pub const ACPI_ADAPTER: &[Step<'static>] = &[
    Step::bare("platform"),
    Step::of("ACPI0003:00", "bus/platform"),
];

/// A USB device on a port a person plugs into -- a mouse's receiver, a
/// charger, a keyboard --, below the xHCI controller on the PCI root and
/// its root hub, with an interface of it and a HID device below that: no
/// part of the machine.
pub const PLUGGED_USB: &[Step<'static>] = &[
    Step::bare("pci0000:00"),
    Step::of("0000:00:14.0", "bus/pci"),
    Step {
        name: "usb1",
        subsystem: Some("bus/usb"),
        files: &[(
            "uevent",
            "MAJOR=189\nMINOR=0\nDEVTYPE=usb_device\nDRIVER=usb\n",
        )],
    },
    Step {
        name: "1-2",
        subsystem: Some("bus/usb"),
        files: &[
            (
                "uevent",
                "MAJOR=189\nMINOR=3\nDEVTYPE=usb_device\nDRIVER=usb\n",
            ),
            ("port/connect_type", "hotplug\n"),
            ("removable", "removable\n"),
        ],
    },
    Step {
        name: "1-2:1.0",
        subsystem: Some("bus/usb"),
        files: &[("uevent", "DEVTYPE=usb_interface\nDRIVER=usbhid\n")],
    },
    Step::of("0003:046D:C52B.0003", "bus/hid"),
];

/// A 1-Wire bus master, which the w1 core registers with no parent (Linux
/// 6.12 `drivers/w1/w1.c`, `w1_master_device`) whatever port its USB
/// adapter (`ds2490`) is plugged into, and a DS2760 battery monitor found
/// on its bus (family `0x30`): no part of the machine (the finding
/// attack-r70-1).
pub const ONE_WIRE_GAUGE: &[Step<'static>] = &[
    Step::bare("w1_bus_master1"),
    Step::of("30-0000000a1b2c", "bus/w1"),
];

/// A built-in stylus's digitiser, an I2C HID device on the machine's own
/// I2C controller on the platform bus: part of the machine.
pub const I2C_DIGITISER: &[Step<'static>] = &[
    Step::bare("platform"),
    Step::of("AMDI0010:00", "bus/platform"),
    Step::of("i2c-0", "bus/i2c"),
    Step::of("i2c-WACF2200:00", "bus/i2c"),
    Step::of("0018:056A:5215.0001", "bus/hid"),
];

/// The devices `steps` laid under `sys`'s `devices`, each below the one
/// before, and the last one's directory; a device laid already is kept,
/// with its files written anew.
///
/// # Errors
///
/// Where a directory, a link or a file cannot be made, or something else
/// stands where a link is to be.
pub fn laid(sys: &Path, steps: &[Step<'_>]) -> Result<PathBuf, std::io::Error> {
    let mut path = sys.join("devices");
    for (depth, step) in steps.iter().enumerate() {
        path.push(step.name);
        std::fs::create_dir_all(&path)?;
        if let Some(subsystem) = step.subsystem {
            // Up from the device to `devices`, and one more to `sys`.
            let target = format!("{}{subsystem}", "../".repeat(depth + 2));
            linked(&target, &path.join("subsystem"))?;
        }
        for (file, text) in step.files {
            let place = path.join(file);
            std::fs::create_dir_all(place.parent().unwrap_or(&path))?;
            std::fs::write(place, text)?;
        }
    }
    Ok(path)
}

/// `name` of the class `class` laid below the device `steps` lay, as the
/// kernel registers a class device with a parent: its directory
/// `<device>/<class>/<name>`, its `device` link back to the device, and
/// `class/<class>/<name>` a link to it. The class device's directory is
/// returned, for its files to be written in.
///
/// # Errors
///
/// Where a directory or a link cannot be made, or something else stands
/// where a link is to be.
pub fn member(
    sys: &Path,
    class: &str,
    name: &str,
    steps: &[Step<'_>],
) -> Result<PathBuf, std::io::Error> {
    let device = laid(sys, steps)?;
    let directory = device.join(class).join(name);
    std::fs::create_dir_all(&directory)?;
    let parent = steps.last().map_or("devices", |step| step.name);
    // From `<device>/<class>/<name>` up past the device; counted, as a
    // climb written out reads as one of this crate's own directory.
    let back = format!("{}{parent}", "../".repeat(3));
    linked(&back, &directory.join("device"))?;
    let below: Vec<&str> = steps.iter().map(|step| step.name).collect();
    entered(
        sys,
        class,
        name,
        &format!("{}/{class}/{name}", below.join("/")),
    )?;
    Ok(directory)
}

/// `name` of the class `class` laid as the kernel registers a class device
/// with no parent: below `devices/virtual/<class>`, with no `device` link.
/// The class device's directory is returned.
///
/// # Errors
///
/// Where a directory or a link cannot be made, or something else stands
/// where a link is to be.
pub fn unparented(sys: &Path, class: &str, name: &str) -> Result<PathBuf, std::io::Error> {
    let directory = sys.join("devices/virtual").join(class).join(name);
    std::fs::create_dir_all(&directory)?;
    entered(sys, class, name, &format!("virtual/{class}/{name}"))?;
    Ok(directory)
}

/// The entry `class/<class>/<name>` under `sys`, a link to `below`, its
/// place under `devices`.
fn entered(sys: &Path, class: &str, name: &str, below: &str) -> Result<(), std::io::Error> {
    let classes = sys.join("class").join(class);
    std::fs::create_dir_all(&classes)?;
    linked(&format!("../../devices/{below}"), &classes.join(name))
}

/// `link` made to point at `target`, where it is not there yet; one there
/// already pointing at `target` is kept, and anything else there refused,
/// so that a test that wrote a class device's file before it laid the
/// device learns it at once.
///
/// # Errors
///
/// `AlreadyExists` where something else stands at `link`, and the errors
/// of making it.
fn linked(target: &str, link: &Path) -> Result<(), std::io::Error> {
    match std::fs::read_link(link) {
        Ok(pointed) if pointed == Path::new(target) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => symlink(target, link),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "{} is there already, and no link to {target}",
                link.display()
            ),
        )),
    }
}
