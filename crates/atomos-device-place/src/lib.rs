// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's `Documentation/ABI/testing/
// sysfs-devices-removable`, `sysfs-bus-usb` and `drivers/base/core.c`,
// `drivers/usb/core/hcd.c` and `drivers/w1/w1.c` (Linux 6.12).

//! Whether a kernel device is part of the machine: one fact, read from the
//! device's place in sysfs's tree of devices ([`part_of_the_machine`]), by
//! which the power service counts a supply as the machine's, the hardware's
//! census counts a battery, and PID 1 admits a USB device fixed in the
//! machine ([`fixed_in_the_machine`], decision 0310).
//!
//! A device is part of the machine where all three hold:
//!
//! - **Its tree hangs from what the firmware describes.** The top of its
//!   path below `/sys/devices` is a PCI root (`pci0000:00`), the platform
//!   bus (`platform`), the ACPI namespace (`LNXSYSTM:00`) or the Plug and
//!   Play bus (`pnp0`). A device the kernel registers with no parent sits
//!   elsewhere: under `virtual` -- `uinput`'s input, `test_power`'s
//!   supplies -- or at the top itself, as a 1-Wire bus master does
//!   (`w1_bus_master1`, `w1_master_device` has no parent), whatever port
//!   its adapter is plugged into. A platform device the kernel itself
//!   makes, with no firmware node, counts: no device a person plugs in
//!   brings one.
//! - **Every USB device on its way is fixed in the machine:** the port it
//!   is plugged into is hard-wired as the firmware describes it
//!   (`port/connect_type` `hardwired`) and the device is not removable
//!   from it (`removable` `fixed`). A root hub is its controller's own
//!   (`usb<N>`, whose parent is the controller, `hcd.c`) and is judged by
//!   the controller's place.
//! - **No Bluetooth device is on its way** (subsystem `bluetooth`: a
//!   controller, and a connection below it, under which a Bluetooth HID
//!   device hangs), **and no PCI device on it says it is removable**
//!   (`removable` `removable`): a device behind a Thunderbolt or USB4
//!   tunnel, or in an `ExpressCard` slot, where the firmware marks the
//!   port it hangs from external.
//!
//! What cannot be read is no part of the machine: a device named by no
//! link, a place outside the root's `devices`, or a file of the way that
//! does not read, each said as an [`Error`].
//!
//! The fact knows a device by the bus it hangs from and by no port of
//! another kind: a keyboard or a mouse at a desktop's PS/2 port
//! (`platform/i8042/serio*`), or one attached through a serial port
//! (`pnp0/.../ttyS*`), is part of the machine by it, and so is a PCI
//! device behind a tunnel whose port the firmware does not mark external
//! (an older Thunderbolt 3 machine's) -- though a USB device behind such
//! a dock is not, its ports being no machine's hard-wired ones.
//!
//! ```
//! use std::os::unix::fs::symlink;
//!
//! // An ACPI battery laid as the kernel lays it: its device below the
//! // ACPI namespace, and the supply's `device` link to it.
//! let sys = tempfile::tempdir()?;
//! let battery = sys.path().join("devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00");
//! std::fs::create_dir_all(battery.join("power_supply/BAT0"))?;
//! symlink("../../../PNP0C0A:00", battery.join("power_supply/BAT0/device"))?;
//! let device = battery.join("power_supply/BAT0/device");
//! assert!(atomos_device_place::part_of_the_machine(sys.path(), &device).is_ok());
//!
//! // A 1-Wire bus master has no parent: whatever sits below it is apart.
//! let gauge = sys.path().join("devices/w1_bus_master1/30-0000000a1b2c");
//! std::fs::create_dir_all(gauge.join("power_supply/ds2760-battery.0"))?;
//! symlink("../../../30-0000000a1b2c", gauge.join("power_supply/ds2760-battery.0/device"))?;
//! let device = gauge.join("power_supply/ds2760-battery.0/device");
//! let judged = atomos_device_place::part_of_the_machine(sys.path(), &device);
//! assert_eq!(
//!     judged.map_err(|error| error.to_string()),
//!     Err("it hangs from w1_bus_master1, which no firmware places in the machine".to_owned())
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

#[cfg(feature = "laying")]
pub mod laying;

use std::io::Read as _;
use std::path::Path;

/// The most bytes of one file of a device read: a sysfs attribute is at
/// most a page.
const MOST: u64 = 4096;

atomos_error::error! {
    /// Why a device is not part of the machine.
    #[derive(Debug)]
    pub enum Error {
        /// Nothing at the place it was to be named by: a class device the
        /// kernel registered with no parent has no `device` link.
        #[error("it is linked to no device")]
        Unlinked,
        /// Its tree hangs from a top of `/sys/devices` the firmware does not
        /// describe, or from none below the root at all.
        #[error("it hangs from {top}, which no firmware places in the machine")]
        Unplaced {
            /// The top it hangs from, or where it is where that is not below
            /// the root's `devices`.
            top: String,
        },
        /// A USB device on its way is plugged into a port the firmware does
        /// not describe as hard-wired, or can be removed from it.
        #[error("it is below the USB device {device}, which is not fixed in the machine")]
        Pluggable {
            /// The USB device, by its name on the bus.
            device: String,
        },
        /// A Bluetooth device is on its way.
        #[error("it is below the Bluetooth device {device}")]
        Wireless {
            /// The Bluetooth device: a controller, or a connection.
            device: String,
        },
        /// A PCI device on its way says it is removable.
        #[error("it is below the PCI device {device}, which can be removed from the machine")]
        Removable {
            /// The PCI device, by its address.
            device: String,
        },
        /// A file of its way could not be read.
        #[error("its place {place} could not be read")]
        Unread {
            /// The file, or the link.
            place: String,
            /// Why.
            #[source]
            source: std::io::Error,
        },
    }
}

/// Whether the device `device` names is part of the machine whose sysfs is
/// at `sys` -- `/sys` on a machine, a test's directory in the tests:
/// `device` is a link to it, such as a class device's `device`
/// (`class/power_supply/BAT0/device`), or its own directory. Every link is
/// followed, and the device must then lie below `sys`'s `devices`.
///
/// # Errors
///
/// [`Error`], saying why it is not part of the machine.
pub fn part_of_the_machine(sys: &Path, device: &Path) -> Result<(), Error> {
    match std::fs::symlink_metadata(device) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(Error::Unlinked),
        Err(source) => return Err(unread(device, source)),
        Ok(_) => {}
    }
    let devices = sys.join("devices");
    let root = std::fs::canonicalize(&devices).map_err(|source| unread(&devices, source))?;
    let at = std::fs::canonicalize(device).map_err(|source| unread(device, source))?;
    let Ok(below) = at.strip_prefix(&root) else {
        return Err(Error::Unplaced {
            top: at.display().to_string(),
        });
    };
    // A canonical path below another's: its names alone, no `.` or `..`.
    let names: Vec<String> = below
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    let top = names.first().map_or("devices", String::as_str);
    if !described_by_firmware(top) {
        return Err(Error::Unplaced {
            top: top.to_owned(),
        });
    }
    // Each device of the way read under the root as it was given, so that
    // a place that does not read is said under it.
    let mut path = devices;
    let mut below_usb_device = false;
    for name in names {
        path.push(&name);
        let subsystem = subsystem(&path)?;
        below_usb_device = match subsystem.as_deref() {
            Some("usb") => {
                let usb_device = fact(&path, "uevent")?.is_some_and(|uevent| {
                    uevent
                        .split(|byte| *byte == b'\n')
                        .any(|line| line == b"DEVTYPE=usb_device")
                });
                // A root hub hangs from its controller, no USB device: it
                // is judged by the controller's place.
                if usb_device
                    && below_usb_device
                    && !fixed_in_the_machine(
                        fact(&path, "port/connect_type")?.as_deref(),
                        fact(&path, "removable")?.as_deref(),
                    )
                {
                    return Err(Error::Pluggable { device: name });
                }
                usb_device
            }
            Some("bluetooth") => return Err(Error::Wireless { device: name }),
            Some("pci") => {
                if fact(&path, "removable")?.is_some_and(|said| said.trim_ascii() == b"removable") {
                    return Err(Error::Removable { device: name });
                }
                false
            }
            _ => false,
        };
    }
    Ok(())
}

/// Whether a USB device is fixed in the machine (decision 0310): the port
/// it is plugged into hard-wired as the firmware describes it -- its
/// `port/connect_type`, given as `connect_type`, says `hardwired` -- and
/// the device not removable from it -- its `removable`, given as
/// `removable`, says `fixed`; none where a file does not read. An external
/// hub's ports are never hard-wired, so no device a person plugs in can
/// claim it.
///
/// ```
/// use atomos_device_place::fixed_in_the_machine;
///
/// assert!(fixed_in_the_machine(Some(b"hardwired\n"), Some(b"fixed\n")));
/// assert!(!fixed_in_the_machine(Some(b"hotplug\n"), Some(b"removable\n")));
/// assert!(!fixed_in_the_machine(None, Some(b"fixed\n")));
/// ```
#[must_use]
pub fn fixed_in_the_machine(connect_type: Option<&[u8]>, removable: Option<&[u8]>) -> bool {
    connect_type.is_some_and(|said| said.trim_ascii() == b"hardwired")
        && removable.is_some_and(|said| said.trim_ascii() == b"fixed")
}

/// Whether `top`, a directory right below `/sys/devices`, is one the
/// firmware's description of the machine hangs from: a PCI root, the
/// platform bus, the ACPI namespace or the Plug and Play bus.
fn described_by_firmware(top: &str) -> bool {
    top == "platform"
        || top.starts_with("pci")
        || top.starts_with("LNXSYSTM:")
        || top.starts_with("pnp")
}

/// The subsystem of the device at `path`, by its `subsystem` link's last
/// name (`bus/usb`, `class/bluetooth`); none where it has none.
fn subsystem(path: &Path) -> Result<Option<String>, Error> {
    let link = path.join("subsystem");
    match std::fs::read_link(&link) {
        Ok(target) => Ok(target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(unread(&link, source)),
    }
}

/// The file `file` of the device at `path`, at most [`MOST`] bytes of it;
/// none where the device has no such file.
fn fact(path: &Path, file: &str) -> Result<Option<Vec<u8>>, Error> {
    let place = path.join(file);
    let mut bytes = Vec::new();
    match std::fs::File::open(&place).and_then(|opened| opened.take(MOST).read_to_end(&mut bytes)) {
        Ok(_) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(unread(&place, source)),
    }
}

/// `place` that could not be read, and why.
fn unread(place: &Path, source: std::io::Error) -> Error {
    Error::Unread {
        place: place.display().to_string(),
        source,
    }
}
