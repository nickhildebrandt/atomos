// SPDX-License-Identifier: Apache-2.0

//! A person's own input at the machine's seat, counted, so that a
//! measurement a person's touch spoilt is told apart (decision 0263; the
//! measured workloads, [`crate::claims::workload`]).
//!
//! The harness's own devices are virtual: what they send reaches the
//! compositor through uinput and raises no interrupt. A person's hand on
//! the machine's own keyboard, touchpad or a mouse does, and that is what
//! is counted, from the kernel's files alone:
//!
//! - the interrupts of the PS/2 controller, whose lines the kernel's
//!   `i8042` driver takes -- a laptop's built-in keyboard, and a touchpad
//!   on PS/2 -- by the description `/proc/interrupts` gives each line
//!   ([`crate::interrupts`]);
//! - the interrupts of every HID device on I2C -- the test laptop's
//!   touchpad, `ELAN07A4:00` -- each named by its device under the
//!   `i2c_hid_acpi` and `i2c_hid_of` drivers, whose interrupt lines carry
//!   the device's name;
//! - the requests of every USB device with a keyboard's or a mouse's
//!   interface -- the HID class, `bInterfaceClass` 03, of the boot
//!   protocol's keyboard or mouse, `bInterfaceProtocol` 01 or 02, which
//!   every USB keyboard and mouse offers and a UPS or a sensor hub, whose
//!   reports come without a person, does not -- its `urbnum`, which grows
//!   with every report the host takes from it: the count the laptop's
//!   nightly seat check read a person's USB mouse by (2026-12-24).
//!
//! Each count is said with its source, so that a moved count names what
//! moved. A line shared by several handlers names them apart by commas,
//! which are no part of a name.

use std::fmt::Write as _;

use crate::interrupts;
use crate::machine::{self, Machine};

/// Where the kernel lists the HID devices on I2C, by their drivers.
pub const I2C_HID_DRIVERS: [&str; 2] = [
    "/sys/bus/i2c/drivers/i2c_hid_acpi",
    "/sys/bus/i2c/drivers/i2c_hid_of",
];

/// Where the USB devices are.
pub const USB_DEVICES: &str = "/sys/bus/usb/devices";

/// The class of a USB interface that is a human interface device.
pub const HID_CLASS: &str = "03";

/// The boot protocols of a USB HID interface that a person's hand moves:
/// the keyboard's and the mouse's.
pub const BOOT_PROTOCOLS: [&str; 2] = ["01", "02"];

/// The driver of the PS/2 controller, as the interrupts' descriptions name
/// it.
pub const PS2: &str = "i8042";

/// What a person's input has counted so far, source by source, sorted by
/// the source's name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Input {
    /// Each source, `irq <line> <driver>` or `usb <device>`, and its
    /// count.
    pub sources: Vec<(String, u64)>,
}

impl Input {
    /// The sources whose count moved from `self` to `later`, each with how
    /// far, said as `<source> +<n>`; a source that came or went is said
    /// too.
    #[must_use]
    pub fn moved(&self, later: &Self) -> Vec<String> {
        let mut said = Vec::new();
        for (source, count) in &later.sources {
            match self.sources.iter().find(|(before, _)| before == source) {
                Some((_, before)) if before == count => {}
                Some((_, before)) => {
                    said.push(format!("{source} +{}", count.saturating_sub(*before)));
                }
                None => said.push(format!("{source} came")),
            }
        }
        for (source, _) in &self.sources {
            if !later.sources.iter().any(|(after, _)| after == source) {
                said.push(format!("{source} went"));
            }
        }
        said
    }

    /// The sources, said in one line.
    #[must_use]
    pub fn said(&self) -> String {
        let mut line = String::new();
        for (index, (source, count)) in self.sources.iter().enumerate() {
            if index > 0 {
                line.push_str(", ");
            }
            let _ = write!(line, "{source} {count}");
        }
        line
    }
}

atomos_error::error! {
    /// Why a person's input was not counted.
    #[derive(Debug)]
    pub enum Error {
        /// `/proc/interrupts` could not be read.
        #[error(transparent)]
        Machine(#[from] machine::Error),
        /// It was read and does not read as the kernel writes it.
        #[error("/proc/interrupts does not read")]
        Unread(#[from] interrupts::Error),
    }
}

/// The names the interrupt lines of `machine`'s HID devices on I2C carry:
/// each device's name less its bus's `i2c-`, as `ELAN07A4:00`.
fn i2c_hid(machine: &Machine) -> Vec<String> {
    I2C_HID_DRIVERS
        .iter()
        .flat_map(|driver| machine.names(driver))
        .filter_map(|device| device.strip_prefix("i2c-").map(str::to_owned))
        .collect()
}

/// Whether the USB device `device` of `machine` is a keyboard or a mouse:
/// one of its interfaces, `<device>:<configuration>.<number>`, says
/// [`HID_CLASS`] and one of [`BOOT_PROTOCOLS`].
fn is_hid(machine: &Machine, device: &str) -> bool {
    let prefix = format!("{device}:");
    machine
        .names(USB_DEVICES)
        .iter()
        .filter(|interface| interface.starts_with(&prefix))
        .any(|interface| {
            let says = |file: &str| {
                machine
                    .text(&format!("{USB_DEVICES}/{interface}/{file}"))
                    .map(|said| said.trim().to_owned())
            };
            says("bInterfaceClass").is_ok_and(|class| class == HID_CLASS)
                && says("bInterfaceProtocol")
                    .is_ok_and(|protocol| BOOT_PROTOCOLS.contains(&protocol.as_str()))
        })
}

/// `machine`'s count of a person's input, source by source, as the module
/// says.
///
/// # Errors
///
/// [`Error`] where `/proc/interrupts` does not read.
pub fn counted(machine: &Machine) -> Result<Input, Error> {
    let read = interrupts::read(&machine.text("/proc/interrupts")?)?;
    let devices = i2c_hid(machine);
    let mut sources: Vec<(String, u64)> = read
        .sources
        .iter()
        .filter_map(|source| {
            let words: Vec<&str> = source
                .description
                .split_whitespace()
                .map(|word| word.trim_end_matches(','))
                .collect();
            let driver = words
                .iter()
                .find(|word| **word == PS2 || devices.iter().any(|device| device == *word))?;
            Some((format!("irq {} {driver}", source.name), source.count))
        })
        .collect();
    for device in machine.names(USB_DEVICES) {
        if device.contains(':') || !is_hid(machine, &device) {
            continue;
        }
        if let Ok(requests) = machine.integer(&format!("{USB_DEVICES}/{device}/urbnum")) {
            sources.push((
                format!("usb {device}"),
                u64::try_from(requests).unwrap_or(0),
            ));
        }
    }
    sources.sort();
    Ok(Input { sources })
}

#[cfg(test)]
mod tests {
    use super::{Input, USB_DEVICES, counted};
    use crate::machine::Machine;

    /// `/proc/interrupts` in the kernel's format with every line of the test
    /// laptop's, as study energywhole's round kept them (2026-12-29,
    /// `typing-defaults/counters.tsv`): its keyboard on the PS/2
    /// controller, its touchpad's line on the pin controller, a line three
    /// handlers share, and the lines that are no person's. The round kept
    /// each line's sum, which stands in the first processor's column of
    /// twelve.
    const LAPTOP: &str = include_str!("../tests/fixtures/power/interrupts.txt");

    fn laid_out(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        for path in [
            "/proc",
            "/sys/bus/i2c/drivers/i2c_hid_acpi/i2c-ELAN07A4:00",
            "/sys/bus/usb/devices/3-6",
            "/sys/bus/usb/devices/3-6:1.0",
            "/sys/bus/usb/devices/3-7",
            "/sys/bus/usb/devices/3-7:1.0",
            "/sys/bus/usb/devices/3-8",
            "/sys/bus/usb/devices/3-8:1.0",
            "/sys/bus/usb/devices/usb3",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, contents) in [
            ("/proc/interrupts", LAPTOP),
            ("/sys/bus/usb/devices/3-6/urbnum", "11\n"),
            ("/sys/bus/usb/devices/3-6:1.0/bInterfaceClass", "03\n"),
            ("/sys/bus/usb/devices/3-6:1.0/bInterfaceProtocol", "02\n"),
            // A disk: mass storage, no person's.
            ("/sys/bus/usb/devices/3-7/urbnum", "90210\n"),
            ("/sys/bus/usb/devices/3-7:1.0/bInterfaceClass", "08\n"),
            // A UPS: HID, but of no boot protocol; it reports by itself.
            ("/sys/bus/usb/devices/3-8/urbnum", "7713\n"),
            ("/sys/bus/usb/devices/3-8:1.0/bInterfaceClass", "03\n"),
            ("/sys/bus/usb/devices/3-8:1.0/bInterfaceProtocol", "00\n"),
            ("/sys/bus/usb/devices/usb3/urbnum", "4\n"),
        ] {
            machine.write(path, contents).expect("written");
        }
        machine
    }

    /// Verifies: M22.750's measured workloads (a person's input spoils a
    /// run). Technique: equivalence classes of interrupt lines -- the
    /// PS/2 controller's, an I2C HID device's, no person's -- and of USB
    /// devices -- a mouse, a HID device of no boot protocol, a disk, a
    /// hub. Oracle: the laptop's file.
    #[test]
    fn a_person_s_input_is_counted_by_the_keyboard_s_the_touchpad_s_and_a_mouse_s_sources() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let input = counted(&machine).expect("counted");
        assert_eq!(
            input.sources,
            [
                ("irq 1 i8042".to_owned(), 6),
                ("irq 172 ELAN07A4:00".to_owned(), 1),
                ("usb 3-6".to_owned(), 11),
            ]
        );
        assert_eq!(
            input.said(),
            "irq 1 i8042 6, irq 172 ELAN07A4:00 1, usb 3-6 11"
        );
    }

    /// Verifies: M22.750's measured workloads. Technique: state transition
    /// -- a count unchanged, grown, a source come and gone. Oracle:
    /// specification.
    #[test]
    fn what_moved_is_named_with_how_far() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let before = counted(&machine).expect("counted");
        assert_eq!(before.moved(&before), Vec::<String>::new());
        machine
            .write(&format!("{USB_DEVICES}/3-6/urbnum"), "586\n")
            .expect("written");
        let after = counted(&machine).expect("counted");
        assert_eq!(before.moved(&after), ["usb 3-6 +575"]);
        let gone = Input {
            sources: vec![("usb 3-6".to_owned(), 1)],
        };
        let come = Input {
            sources: vec![("usb 1-2".to_owned(), 1)],
        };
        assert_eq!(gone.moved(&come), ["usb 1-2 came", "usb 3-6 went"]);
    }

    /// Verifies: M22.750's measured workloads. Technique: a line two
    /// handlers share, as the kernel joins them. Oracle: the kernel's
    /// `show_interrupts`, which writes `", "` between handlers.
    #[test]
    fn a_line_shared_by_handlers_is_named_by_each() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        machine
            .write(
                "/proc/interrupts",
                "           CPU0\n  1:          6   IO-APIC    1-edge      i8042, ELAN07A4:00\n",
            )
            .expect("written");
        assert_eq!(
            counted(&machine).expect("counted").sources,
            [("irq 1 i8042".to_owned(), 6), ("usb 3-6".to_owned(), 11)]
        );
    }

    /// Verifies: M22.750's measured workloads. Technique: error guessing.
    /// Oracle: the error's words.
    #[test]
    fn interrupts_that_do_not_read_are_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(
            atomos_error::said(&counted(&machine).expect_err("no file")),
            "/proc/interrupts could not be read: No such file or directory (os error 2)"
        );
        std::fs::create_dir_all(machine.path("/proc")).expect("laid out");
        machine.write("/proc/interrupts", "x\n").expect("written");
        assert_eq!(
            atomos_error::said(&counted(&machine).expect_err("garbage")),
            "/proc/interrupts does not read: the first line names no processor"
        );
    }
}
