// SPDX-License-Identifier: Apache-2.0

//! `capture input`: what each input device is -- the decemberplan's #8,
//! for an injector that makes a virtual touchpad and keyboard with the
//! real ones' capabilities (M22.102) and M22.163's internal and external
//! devices. Never an event a device sent: no typing, no motion.
//!
//! - each device's name, physical path, identity, properties and
//!   capabilities, as sysfs says them; its unique id (`uniq`) only where
//!   it is empty, the privacy check's `unique id of an input device` otherwise;
//! - its event node's properties in udev's database, its serials left out;
//! - its HID report descriptor, where it is a HID device;
//! - each absolute axis's range, fuzz, flat and resolution, read from the
//!   event node by `EVIOCGABS` -- the node opened to read, never grabbed,
//!   and nothing read from it.

use std::fmt::Write as _;
use std::path::Path;

use atomos_syscall::evdev::AbsoluteAxis;
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::Errno;

use super::archive::Archive;
use super::{Captured, identifiers};
use crate::machine::Machine;

/// What sysfs says of an input device.
pub const DEVICE: [&str; 4] = ["name", "phys", "properties", "modalias"];

/// Its identity.
pub const IDENTITY: [&str; 4] = ["bustype", "vendor", "product", "version"];

/// Its capabilities, a bitmap each.
pub const CAPABILITIES: [&str; 9] = ["ev", "key", "rel", "abs", "msc", "sw", "led", "snd", "ff"];

/// The properties of udev's database that hold a serial.
pub const SERIALS: [&str; 4] = [
    "ID_SERIAL",
    "ID_SERIAL_SHORT",
    "ID_USB_SERIAL",
    "ID_USB_SERIAL_SHORT",
];

/// What reads an event device's absolute axis: its node, and the axis.
pub type Reader = dyn Fn(&Path, u16) -> Result<AbsoluteAxis, Errno>;

/// The bits set in a capability bitmap as sysfs writes it: words of the
/// kernel's `unsigned long`, 64 bits here, in hexadecimal, the most
/// significant first, apart by spaces. A word that is no hexadecimal sets
/// none.
#[must_use]
pub fn set_bits(bitmap: &str) -> Vec<u16> {
    let words: Vec<&str> = bitmap.split_whitespace().collect();
    let mut bits = Vec::new();
    for (index, word) in words.iter().rev().enumerate() {
        let Ok(value) = u64::from_str_radix(word, 16) else {
            continue;
        };
        for bit in 0..64 {
            if value & (1 << bit) != 0
                && let Ok(number) = u16::try_from(index * 64 + bit)
            {
                bits.push(number);
            }
        }
    }
    bits
}

/// The input devices captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    captured_through(machine, &absolute_axis)
}

/// The absolute axis `axis` of the event device whose node is `node`: the
/// node opened to read, without waiting, and asked.
///
/// # Errors
///
/// Where the node cannot be opened, or is no event device's, or has no
/// such axis.
pub fn absolute_axis(node: &Path, axis: u16) -> Result<AbsoluteAxis, Errno> {
    let device = atomos_syscall::fs::open(
        node,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    atomos_syscall::evdev::absolute_axis(&device, axis)
}

/// The input devices captured, each absolute axis read by `read`: the
/// event device's own on a machine, a test's in a test.
#[must_use]
pub fn captured_through(machine: &Machine, read: &Reader) -> Captured {
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    let devices: Vec<String> = machine
        .names("/sys/class/input")
        .into_iter()
        .filter(|name| name.starts_with("input"))
        .collect();
    let mut withheld = 0;
    let mut descriptors = 0;
    for device in &devices {
        let at = format!("/sys/class/input/{device}");
        archive.copied_all(machine, &at, &DEVICE);
        archive.copied_all(machine, &format!("{at}/id"), &IDENTITY);
        archive.copied_all(machine, &format!("{at}/capabilities"), &CAPABILITIES);
        match machine.text(&format!("{at}/uniq")) {
            Ok(uniq) if uniq.trim().is_empty() => {
                archive.put(
                    format!("{}/uniq", at.trim_start_matches('/')),
                    uniq.into_bytes(),
                );
            }
            Ok(_) => withheld += 1,
            Err(_) => {}
        }
        descriptors +=
            usize::from(archive.copied(machine, &format!("{at}/device/report_descriptor")));
        for node in machine.names(&at) {
            if node.starts_with("event") {
                event_node(machine, &at, &node, read, &mut archive, &mut evidence);
            }
        }
    }
    evidence.insert(
        0,
        format!(
            "{} input devices, {descriptors} HID report descriptors; {withheld} unique ids withheld",
            devices.len()
        ),
    );
    let unmet = devices
        .is_empty()
        .then(|| "the machine has no input device".to_owned());
    Captured {
        archive,
        evidence,
        unmet,
    }
}

/// The event node `node` of the device at `at`: its properties in udev's
/// database and its absolute axes.
fn event_node(
    machine: &Machine,
    at: &str,
    node: &str,
    read: &Reader,
    archive: &mut Archive,
    evidence: &mut Vec<String>,
) {
    if let Ok(numbers) = machine.text(&format!("{at}/{node}/dev")) {
        let database = format!("/run/udev/data/c{}", numbers.trim());
        if let Ok(text) = machine.text(&database) {
            let mut kept = String::new();
            for (key, value) in identifiers::properties(&text) {
                if !SERIALS.contains(&key) {
                    let _ = writeln!(kept, "E:{key}={value}");
                }
            }
            archive.put(database.trim_start_matches('/'), kept.into_bytes());
        }
    }
    let axes = machine
        .text(&format!("{at}/capabilities/abs"))
        .map_or_else(|_| Vec::new(), |bitmap| set_bits(&bitmap));
    if axes.is_empty() {
        return;
    }
    let path = machine.path(&format!("/dev/input/{node}"));
    let mut table = String::from("axis\tminimum\tmaximum\tfuzz\tflat\tresolution\n");
    let asked = axes.iter().try_for_each(|axis| {
        let found = read(&path, *axis)?;
        let _ = writeln!(
            table,
            "{axis}\t{}\t{}\t{}\t{}\t{}",
            found.minimum, found.maximum, found.fuzz, found.flat, found.resolution
        );
        Ok::<(), Errno>(())
    });
    match asked {
        Ok(()) => archive.put(
            format!("capture/input/{node}/absolute.tsv"),
            table.into_bytes(),
        ),
        Err(error) => evidence.push(format!(
            "{node}'s {} absolute axes were not read: {}",
            axes.len(),
            atomos_error::said(&error)
        )),
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::evdev::AbsoluteAxis;
    use atomos_syscall_process::Errno;

    use super::{absolute_axis, captured, captured_through, set_bits};
    use crate::machine::Machine;

    #[test]
    fn a_bitmap_s_words_count_from_the_last_and_what_is_no_word_sets_nothing() {
        assert_eq!(set_bits("3"), [0, 1]);
        assert_eq!(set_bits("1 0"), [64]);
        assert_eq!(set_bits("2 zz 1"), [0, 129]);
        assert_eq!(set_bits("0"), Vec::<u16>::new());
        assert_eq!(set_bits("6e18000 0"), [79, 80, 85, 86, 87, 89, 90]);
    }

    #[test]
    fn a_touchpad_is_captured_by_what_it_is_its_serial_and_its_id_withheld() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for path in [
            "/sys/class/input/input12/id",
            "/sys/class/input/input12/capabilities",
            "/sys/class/input/input12/device",
            "/sys/class/input/input12/event7",
            "/sys/class/input/input3/id",
            "/sys/class/input/input9",
            "/sys/class/input/event7",
            "/run/udev/data",
            "/dev/input",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, text) in [
            (
                "/sys/class/input/input12/name",
                "ELAN07A4:00 04F3:3242 Touchpad\n",
            ),
            ("/sys/class/input/input12/uniq", "\n"),
            ("/sys/class/input/input12/id/vendor", "04f3\n"),
            ("/sys/class/input/input12/capabilities/abs", "6e18000 3\n"),
            (
                "/sys/class/input/input12/device/report_descriptor",
                "\u{5}\u{1}\u{9}\u{2}",
            ),
            ("/sys/class/input/input12/event7/dev", "13:71\n"),
            ("/sys/class/input/input3/name", "Logitech Receiver\n"),
            ("/sys/class/input/input3/uniq", "3c:52:82:0a:bc:de\n"),
            (
                "/run/udev/data/c13:71",
                "I:123\nE:ID_INPUT_TOUCHPAD=1\nE:ID_SERIAL=noserial\nE:LIBINPUT_DEVICE_GROUP=18/4f3/3242\n",
            ),
            ("/dev/input/event7", ""),
        ] {
            machine.write(path, text).expect("written");
        }
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        let members: Vec<(&str, String)> = captured
            .archive
            .members()
            .map(|(name, bytes)| (name, String::from_utf8_lossy(bytes).into_owned()))
            .collect();
        let names: Vec<&str> = members.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "run/udev/data/c13:71",
                "sys/class/input/input12/capabilities/abs",
                "sys/class/input/input12/device/report_descriptor",
                "sys/class/input/input12/id/vendor",
                "sys/class/input/input12/name",
                "sys/class/input/input12/uniq",
                "sys/class/input/input3/name",
            ]
        );
        assert_eq!(
            members[0].1,
            "E:ID_INPUT_TOUCHPAD=1\nE:LIBINPUT_DEVICE_GROUP=18/4f3/3242\n"
        );
        // A laid-out node is no event device: its axes are said unread.
        assert_eq!(captured.evidence.len(), 2, "{:?}", captured.evidence);
        assert_eq!(
            captured.evidence[0],
            "3 input devices, 1 HID report descriptors; 1 unique ids withheld"
        );
        assert!(
            captured.evidence[1].starts_with("event7's 9 absolute axes were not read: "),
            "{:?}",
            captured.evidence
        );
    }

    #[test]
    fn each_absolute_axis_is_read_from_the_event_node_into_its_table() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class/input/input12/event7")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/input/input12/capabilities"))
            .expect("laid out");
        machine
            .write("/sys/class/input/input12/capabilities/abs", "3\n")
            .expect("written");
        // Its node's numbers, and no record of udev's for them; and a
        // keyboard with a node and no absolute axis, asked nothing.
        machine
            .write("/sys/class/input/input12/event7/dev", "13:71\n")
            .expect("written");
        std::fs::create_dir_all(machine.path("/sys/class/input/input13/event8")).expect("laid out");
        // And a node whose numbers are not there, as when it goes away.
        std::fs::create_dir_all(machine.path("/sys/class/input/input14/event9")).expect("laid out");
        machine
            .write("/sys/class/input/input13/event8/dev", "13:72\n")
            .expect("written");
        let node = machine.path("/dev/input/event7");
        let read = move |path: &std::path::Path, axis: u16| {
            assert_eq!(path, node);
            Ok(AbsoluteAxis {
                value: 9,
                minimum: 0,
                maximum: 3_000 + i32::from(axis),
                fuzz: 0,
                flat: 0,
                resolution: 31,
            })
        };
        let captured = captured_through(&machine, &read);
        let table = captured
            .archive
            .members()
            .find(|(name, _)| *name == "capture/input/event7/absolute.tsv")
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("the table");
        assert_eq!(
            table,
            "axis\tminimum\tmaximum\tfuzz\tflat\tresolution\n0\t0\t3000\t0\t0\t31\n1\t0\t3001\t0\t0\t31\n"
        );
        assert!(
            captured
                .archive
                .members()
                .all(|(name, _)| !name.starts_with("run/udev")
                    && !name.contains("event8")
                    && !name.contains("event9")),
            "{:?}",
            captured
                .archive
                .members()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        );
        // A node that is no event device's, asked of the kernel.
        assert_eq!(
            absolute_axis(
                &machine.path("/sys/class/input/input12/capabilities/abs"),
                0
            ),
            Err(Errno::NOTTY)
        );
    }

    #[test]
    fn a_machine_without_input_devices_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let captured = captured(&Machine::under(directory.path()));
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no input device")
        );
    }
}
