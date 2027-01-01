// SPDX-License-Identifier: Apache-2.0

//! A device's recording as `libinput record` writes it: libinput's own
//! interchange format for an input device and its events (the FILE FORMAT
//! of `libinput-record(1)`, version 1, libinput 1.28), which `libinput
//! replay` makes a uinput device of and replays -- the form the
//! decemberplan's #9 asks of the gestures' recording (decision 0263).
//!
//! A recording is one YAML file a device, its devices' list one long:
//!
//! - the header: the format's version and the kernel's;
//! - the device's description: its event node; its evdev description as
//!   libevdev says it -- its name, its identity, every type's codes,
//!   every absolute axis's range, fuzz, flat and resolution, and its
//!   properties; its HID report descriptor, where it is a HID device's;
//!   and the udev properties libinput reads, those `libinput record`
//!   keeps ([`UDEV`]);
//! - its events, in the order they came: each evdev frame, its events to
//!   the synchronisation that ends it, and each HID report read of its
//!   `hidraw` node, each time since the recording began.
//!
//! The description is read where the kernel says it ([`Description::of`]):
//! sysfs's name, identity, capabilities and properties of the input
//! device, the event node's `EVIOCGABS` for each absolute axis, the HID
//! device's report descriptor in sysfs, and udev's database.

use std::fmt::Write as _;

use atomos_syscall::evdev::AbsoluteAxis;
use atomos_syscall_process::Errno;

use super::gestures::Event;
use super::identifiers;
use super::input::{self, Reader};
use crate::machine::{self, Machine};

/// The file format's version, `libinput record`'s `FILE_VERSION_NUMBER`.
pub const VERSION: u32 = 1;

/// The beginnings of the udev properties a recording keeps, as `libinput
/// record` keeps them: what libinput reads of a device.
pub const UDEV: [&str; 6] = [
    "ID_INPUT",
    "HID_BPF",
    "LIBINPUT",
    "EVDEV_ABS",
    "MOUSE_DPI",
    "POINTINGSTICK_",
];

/// `EV_SYN` and `SYN_MAX`: libevdev says every device has each
/// synchronisation code up to it.
pub const SYNCHRONISATION: (u16, u16) = (0, 15);

/// `EV_REP`: libevdev says a device that repeats has both its codes,
/// `REP_DELAY` and `REP_PERIOD`.
pub const REPEAT: u16 = 20;

/// `EV_ABS`.
pub const ABSOLUTE: u16 = 3;

/// The event types whose codes sysfs's capabilities say, each with its
/// file in `capabilities/`.
pub const CAPABILITIES: [(u16, &str); 8] = [
    (1, "key"),
    (2, "rel"),
    (ABSOLUTE, "abs"),
    (4, "msc"),
    (5, "sw"),
    (17, "led"),
    (18, "snd"),
    (21, "ff"),
];

/// What a device is, as a recording describes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Description {
    /// Its event node's name, `event5`.
    pub node: String,
    /// Its name.
    pub name: String,
    /// `struct input_id`: its bus, vendor, product and version.
    pub id: [u32; 4],
    /// Each event type it has, in order, with its codes.
    pub codes: Vec<(u16, Vec<u16>)>,
    /// Each absolute axis it has, in order, as `EVIOCGABS` read it.
    pub axes: Vec<(u16, AbsoluteAxis)>,
    /// Its properties, `INPUT_PROP_*`.
    pub properties: Vec<u16>,
    /// Its HID device's report descriptor, where it is a HID device's.
    pub descriptor: Option<Vec<u8>>,
    /// The udev properties kept, each `KEY=value`.
    pub udev: Vec<String>,
}

atomos_error::error! {
    /// Why a device was not described.
    #[derive(Debug)]
    pub enum Undescribed {
        /// A file of its sysfs did not read.
        #[error("its sysfs did not read")]
        Sysfs(#[source] machine::Error),
        /// Its identity in sysfs holds no hexadecimal number.
        #[error("its {0} in sysfs is no hexadecimal number")]
        Identity(&'static str),
        /// An absolute axis it has was not read.
        #[error("its absolute axis {axis} was not read")]
        Axis {
            /// The axis, `ABS_*`.
            axis: u16,
            /// What its event node answered.
            #[source]
            source: Errno,
        },
    }
}

impl Description {
    /// The device at `at` -- `/sys/class/input/inputN` -- whose event node
    /// is `node`, each absolute axis read by `read`.
    ///
    /// # Errors
    ///
    /// [`Undescribed`], where its sysfs does not read or an axis it has
    /// was not read: a recording without them cannot be replayed.
    pub fn of(machine: &Machine, at: &str, node: &str, read: &Reader) -> Result<Self, Undescribed> {
        let text = |name: &str| {
            machine
                .text(&format!("{at}/{name}"))
                .map_err(Undescribed::Sysfs)
        };
        let name = text("name")?.trim_end().to_owned();
        let mut id = [0; 4];
        for (slot, field) in id.iter_mut().zip(input::IDENTITY) {
            *slot = u32::from_str_radix(text(&format!("id/{field}"))?.trim(), 16)
                .map_err(|_| Undescribed::Identity(field))?;
        }
        let mut codes = Vec::new();
        for kind in input::set_bits(&text("capabilities/ev")?) {
            let listed = if kind == SYNCHRONISATION.0 {
                (0..=SYNCHRONISATION.1).collect()
            } else if kind == REPEAT {
                vec![0, 1]
            } else if let Some((_, file)) = CAPABILITIES.iter().find(|(each, _)| *each == kind) {
                input::set_bits(&text(&format!("capabilities/{file}"))?)
            } else {
                continue;
            };
            codes.push((kind, listed));
        }
        let path = machine.path(&format!("/dev/input/{node}"));
        let axes = codes
            .iter()
            .filter(|(kind, _)| *kind == ABSOLUTE)
            .flat_map(|(_, axes)| axes.iter().copied())
            .map(|axis| {
                read(&path, axis)
                    .map(|found| (axis, found))
                    .map_err(|source| Undescribed::Axis { axis, source })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let properties = input::set_bits(&text("properties")?);
        let descriptor =
            std::fs::read(machine.path(&format!("{at}/device/report_descriptor"))).ok();
        let udev = machine
            .text(&format!("{at}/{node}/dev"))
            .and_then(|numbers| machine.text(&format!("/run/udev/data/c{}", numbers.trim())))
            .map_or_default(|database| {
                identifiers::properties(&database)
                    .into_iter()
                    .filter(|(key, _)| UDEV.iter().any(|beginning| key.starts_with(beginning)))
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect()
            });
        Ok(Self {
            node: node.to_owned(),
            name,
            id,
            codes,
            axes,
            properties,
            descriptor,
            udev,
        })
    }
}

/// What a recording holds of a device, in the order it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// An evdev frame: its events, each time since the recording began,
    /// the last the synchronisation that ends it.
    Frame(Vec<Event>),
    /// A HID report: when it was read since the recording began, the
    /// `hidraw` node it was read of, and its bytes.
    Report {
        /// When, in microseconds since the recording began.
        microseconds: i64,
        /// The node, `hidraw0`.
        node: String,
        /// The report.
        bytes: Vec<u8>,
    },
}

impl Entry {
    /// When it came, in microseconds since the recording began: a frame's
    /// first event's time.
    #[must_use]
    pub fn microseconds(&self) -> i64 {
        match self {
            Self::Frame(events) => events.first().map_or(0, |event| event.microseconds),
            Self::Report { microseconds, .. } => *microseconds,
        }
    }
}

/// `values` as a YAML flow list's items, apart by a comma and a space.
fn listed<T: std::fmt::Display>(values: impl IntoIterator<Item = T>) -> String {
    values
        .into_iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `microseconds` as a recording's time: its seconds and microseconds.
fn time(microseconds: i64) -> String {
    format!(
        "{}, {}",
        microseconds.div_euclid(1_000_000),
        microseconds.rem_euclid(1_000_000)
    )
}

/// `text` as a YAML double-quoted scalar: JSON's string, which YAML reads
/// as the same text.
fn quoted(text: &str) -> String {
    atomos_json::Value::from(text).to_string()
}

/// The recording of the device `description` and its `entries`, on the
/// machine whose kernel is `kernel` where it is known: the YAML file
/// `libinput replay` reads.
#[must_use]
pub fn written(kernel: Option<&str>, description: &Description, entries: &[Entry]) -> String {
    let mut text = String::from(
        "# libinput record\n\
         # Written by atomos-hardware-harness's `capture gestures` (decision 0263): of the\n\
         # keys, only the script's and the buttons; every other frame left out whole.\n",
    );
    let _ = writeln!(text, "version: {VERSION}\nndevices: 1");
    if let Some(kernel) = kernel {
        let _ = writeln!(text, "system:\n  kernel: {}", quoted(kernel.trim()));
    }
    let _ = writeln!(
        text,
        "devices:\n  - node: /dev/input/{}\n    evdev:\n      name: {}\n      id: [{}]\n      codes:",
        description.node,
        quoted(&description.name),
        listed(description.id)
    );
    for (kind, codes) in &description.codes {
        let _ = writeln!(text, "        {kind}: [{}]", listed(codes));
    }
    if !description.axes.is_empty() {
        text.push_str("      absinfo:\n");
        for (axis, found) in &description.axes {
            let _ = writeln!(
                text,
                "        {axis}: [{}]",
                listed([
                    found.minimum,
                    found.maximum,
                    found.fuzz,
                    found.flat,
                    found.resolution
                ])
            );
        }
    }
    let _ = writeln!(
        text,
        "      properties: [{}]",
        listed(&description.properties)
    );
    if let Some(descriptor) = &description.descriptor {
        let _ = writeln!(text, "    hid: [{}]", listed(descriptor));
    }
    if description.udev.is_empty() {
        text.push_str("    udev:\n      properties: []\n");
    } else {
        text.push_str("    udev:\n      properties:\n");
        for property in &description.udev {
            let _ = writeln!(text, "      - {}", quoted(property));
        }
    }
    if entries.is_empty() {
        text.push_str("    events: []\n");
        return text;
    }
    text.push_str("    events:\n");
    for entry in entries {
        match entry {
            Entry::Frame(events) => {
                text.push_str("      - evdev:\n");
                for event in events {
                    let _ = writeln!(
                        text,
                        "        - [{}, {}, {}, {}]",
                        time(event.microseconds),
                        event.kind,
                        event.code,
                        event.value
                    );
                }
            }
            Entry::Report {
                microseconds,
                node,
                bytes,
            } => {
                let _ = writeln!(
                    text,
                    "      - hid:\n          time: [{}]\n          {node}: [{}]",
                    time(*microseconds),
                    listed(bytes)
                );
            }
        }
    }
    text
}

#[cfg(test)]
pub(crate) mod tests {
    //! `libinput replay`'s rules of the file it reads (libinput's
    //! `tools/libinput-replay.py`, 1.28), as a reader of a recording: no
    //! reader of recordings exists yet in atomos (roadmap M22.102's cloned
    //! devices will be one), so the recordings are held to the rules of
    //! the one that replays them.

    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_syscall::evdev::AbsoluteAxis;
    use atomos_syscall_process::Errno;
    use serde::Deserialize;

    use super::{Description, Entry, Undescribed, written};
    use crate::capture::gestures::Event;
    use crate::machine::Machine;

    /// A recording as YAML says it.
    #[derive(Debug, Deserialize)]
    pub(crate) struct Recording {
        /// The format's version.
        pub(crate) version: u32,
        /// How many devices it says it holds.
        pub(crate) ndevices: usize,
        /// The machine's kernel, where it is said.
        pub(crate) system: Option<BTreeMap<String, String>>,
        /// Its devices.
        pub(crate) devices: Vec<Recorded>,
    }

    /// A device of a recording.
    #[derive(Debug, Deserialize)]
    pub(crate) struct Recorded {
        /// Its event node.
        pub(crate) node: String,
        /// Its evdev description.
        pub(crate) evdev: Evdev,
        /// Its report descriptor.
        pub(crate) hid: Option<Vec<u8>>,
        /// Its udev properties.
        pub(crate) udev: BTreeMap<String, Vec<String>>,
        /// Its events.
        pub(crate) events: Vec<Happened>,
    }

    /// A device's evdev description.
    #[derive(Debug, Deserialize)]
    pub(crate) struct Evdev {
        /// Its name.
        pub(crate) name: String,
        /// Its identity.
        pub(crate) id: Vec<u32>,
        /// Each type's codes, by the type's number.
        pub(crate) codes: BTreeMap<String, Vec<u16>>,
        /// Each absolute axis's minimum, maximum, fuzz, flat and resolution.
        pub(crate) absinfo: Option<BTreeMap<String, Vec<i32>>>,
        /// Its properties.
        pub(crate) properties: Vec<u16>,
    }

    /// An event of a recording: an evdev frame, or a HID report.
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub(crate) enum Happened {
        /// An evdev frame: each event's seconds, microseconds, type, code
        /// and value.
        Evdev(Vec<[i64; 5]>),
        /// A HID report: `time` and the node's bytes.
        Hid(BTreeMap<String, Vec<i64>>),
    }

    /// What `libinput replay` would replay of a device: each evdev
    /// frame's events, at their times since the first frame's.
    pub(crate) type Replayed = Vec<Vec<Event>>;

    /// `text` replayed as `libinput replay` reads it: its version 1, as
    /// many devices as it says, each made -- a name, an identity of four,
    /// an axis's information of five for each absolute code, properties,
    /// and udev properties each `KEY=value` -- and each event a frame of
    /// events of five that ends in `SYN_REPORT` at a time no earlier than
    /// the frame before, or a HID report of a time and a `hidraw` node's
    /// bytes.
    ///
    /// # Errors
    ///
    /// Which rule the recording breaks.
    pub(crate) fn replayed(text: &str) -> Result<Vec<(Recorded, Replayed)>, String> {
        let recording: Recording =
            atomos_yaml::read(text).map_err(|error| atomos_error::said(&error))?;
        if recording.version != super::VERSION {
            return Err(format!("version {}", recording.version));
        }
        if recording.ndevices != recording.devices.len() {
            return Err("ndevices is not the devices' number".to_owned());
        }
        if recording
            .system
            .as_ref()
            .is_some_and(|system| !system.contains_key("kernel"))
        {
            return Err("system names no kernel".to_owned());
        }
        let mut replayed = Vec::new();
        for device in recording.devices {
            if !device.node.starts_with("/dev/input/event") || device.evdev.id.len() != 4 {
                return Err(format!(
                    "{}: no event node, or an identity not of four",
                    device.node
                ));
            }
            let axes = device.evdev.absinfo.clone().unwrap_or_default();
            for axis in device.evdev.codes.get("3").into_iter().flatten() {
                if axes
                    .get(&axis.to_string())
                    .is_none_or(|found| found.len() != 5)
                {
                    return Err(format!(
                        "{}: axis {axis} without its information",
                        device.node
                    ));
                }
            }
            if device
                .udev
                .get("properties")
                .is_none_or(|properties| properties.iter().any(|property| !property.contains('=')))
            {
                return Err(format!(
                    "{}: udev properties not each KEY=value",
                    device.node
                ));
            }
            let mut frames = Vec::new();
            let mut last = 0;
            for event in &device.events {
                match event {
                    Happened::Evdev(frame) => {
                        let ends = frame.last().is_some_and(|end| end[2..] == [0, 0, 0]);
                        let first = frame
                            .first()
                            .map_or(0, |event| event[0] * 1_000_000 + event[1]);
                        if !ends || first < last {
                            return Err(format!(
                                "{}: a frame out of order or without its end",
                                device.node
                            ));
                        }
                        last = first;
                        frames.push(
                            frame
                                .iter()
                                .map(|[seconds, microseconds, kind, code, value]| Event {
                                    microseconds: seconds * 1_000_000 + microseconds,
                                    kind: u16::try_from(*kind).unwrap_or(u16::MAX),
                                    code: u16::try_from(*code).unwrap_or(u16::MAX),
                                    value: i32::try_from(*value).unwrap_or(i32::MAX),
                                })
                                .collect(),
                        );
                    }
                    Happened::Hid(report) => {
                        let bytes = report.iter().find(|(key, _)| key.starts_with("hidraw"));
                        if report.get("time").is_none_or(|time| time.len() != 2)
                            || bytes.is_none_or(|(_, bytes)| {
                                bytes.iter().any(|byte| !(0..=255).contains(byte))
                            })
                        {
                            return Err(format!(
                                "{}: a HID report without its time or bytes",
                                device.node
                            ));
                        }
                    }
                }
            }
            replayed.push((device, frames));
        }
        Ok(replayed)
    }

    fn event(microseconds: i64, kind: u16, code: u16, value: i32) -> Event {
        Event {
            microseconds,
            kind,
            code,
            value,
        }
    }

    /// A touchpad of a HID device, as sysfs and udev say it.
    fn laid_out(directory: &Path) -> Machine {
        let machine = Machine::under(directory);
        for (path, text) in [
            (
                "/sys/class/input/input5/name",
                "ELAN07A4:00 04F3:3244 Touchpad\n",
            ),
            ("/sys/class/input/input5/id/bustype", "0018\n"),
            ("/sys/class/input/input5/id/vendor", "04f3\n"),
            ("/sys/class/input/input5/id/product", "3244\n"),
            ("/sys/class/input/input5/id/version", "0100\n"),
            ("/sys/class/input/input5/capabilities/ev", "10000b\n"),
            (
                "/sys/class/input/input5/capabilities/key",
                "e520 10000 0 0 0 0\n",
            ),
            (
                "/sys/class/input/input5/capabilities/abs",
                "2e0800000000003\n",
            ),
            ("/sys/class/input/input5/properties", "5\n"),
            ("/sys/class/input/input5/event5/dev", "13:69\n"),
            (
                "/run/udev/data/c13:69",
                "E:ID_INPUT=1\nE:ID_INPUT_TOUCHPAD=1\nE:ID_SERIAL=a-serial\nE:LIBINPUT_DEVICE_GROUP=18/4f3/3244\n",
            ),
        ] {
            std::fs::create_dir_all(machine.path(path).parent().expect("a parent"))
                .expect("laid out");
            machine.write(path, text).expect("written");
        }
        std::fs::create_dir_all(machine.path("/sys/class/input/input5/device")).expect("laid out");
        std::fs::write(
            machine.path("/sys/class/input/input5/device/report_descriptor"),
            [0x05, 0x0d, 0x09, 0x05],
        )
        .expect("written");
        machine
    }

    /// The axes of a test's touchpad: each axis's number its maximum.
    fn axes() -> impl Fn(&Path, u16) -> Result<AbsoluteAxis, Errno> {
        |_, axis| {
            Ok(AbsoluteAxis {
                maximum: i32::from(axis) * 100,
                resolution: 31,
                ..AbsoluteAxis::default()
            })
        }
    }

    #[test]
    fn a_device_is_described_as_libevdev_says_it_and_its_serial_left_out() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let description = Description::of(&machine, "/sys/class/input/input5", "event5", &axes())
            .expect("described");
        assert_eq!(description.name, "ELAN07A4:00 04F3:3244 Touchpad");
        assert_eq!(description.id, [0x18, 0x4f3, 0x3244, 0x100]);
        let types: Vec<u16> = description.codes.iter().map(|(kind, _)| *kind).collect();
        // EV_SYN, EV_KEY, EV_ABS and EV_REP; EV_SYN's every code.
        assert_eq!(types, [0, 1, 3, 20]);
        assert_eq!(description.codes[0].1, (0..=15).collect::<Vec<u16>>());
        assert_eq!(description.codes[1].1, [272, 325, 328, 330, 333, 334, 335]);
        assert_eq!(description.codes[2].1, [0, 1, 47, 53, 54, 55, 57]);
        assert_eq!(description.codes[3].1, [0, 1]);
        assert_eq!(description.axes.len(), 7);
        assert_eq!(description.axes[3].1.maximum, 5_300);
        assert_eq!(description.properties, [0, 2]);
        assert_eq!(description.descriptor, Some(vec![0x05, 0x0d, 0x09, 0x05]));
        assert_eq!(
            description.udev,
            [
                "ID_INPUT=1",
                "ID_INPUT_TOUCHPAD=1",
                "LIBINPUT_DEVICE_GROUP=18/4f3/3244"
            ]
        );
    }

    #[test]
    fn a_device_whose_sysfs_or_axes_do_not_read_is_not_described() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let refused = |_: &Path, _: u16| Err(Errno::NOTTY);
        assert!(matches!(
            Description::of(&machine, "/sys/class/input/input5", "event5", &refused),
            Err(Undescribed::Axis {
                axis: 0,
                source: Errno::NOTTY
            })
        ));
        machine
            .write("/sys/class/input/input5/id/vendor", "elan\n")
            .expect("written");
        assert!(matches!(
            Description::of(&machine, "/sys/class/input/input5", "event5", &axes()),
            Err(Undescribed::Identity("vendor"))
        ));
        assert!(matches!(
            Description::of(&machine, "/sys/class/input/input9", "event9", &axes()),
            Err(Undescribed::Sysfs(_))
        ));
        assert_eq!(
            atomos_error::said(&Undescribed::Identity("vendor")),
            "its vendor in sysfs is no hexadecimal number"
        );
        // A device of types sysfs says no codes of, no udev data and no
        // HID device: described without them.
        for (path, text) in [
            ("/sys/class/input/input5/id/vendor", "04f3\n"),
            ("/sys/class/input/input5/capabilities/ev", "400001\n"),
        ] {
            machine.write(path, text).expect("written");
        }
        std::fs::remove_file(machine.path("/run/udev/data/c13:69")).expect("removed");
        std::fs::remove_file(machine.path("/sys/class/input/input5/device/report_descriptor"))
            .expect("removed");
        let bare = Description::of(&machine, "/sys/class/input/input5", "event5", &refused)
            .expect("described");
        assert_eq!(bare.codes.len(), 1);
        assert_eq!((bare.descriptor, bare.udev), (None, Vec::<String>::new()));
    }

    #[test]
    fn a_recording_is_what_libinput_replay_reads_and_replays_its_frames() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let description = Description::of(&machine, "/sys/class/input/input5", "event5", &axes())
            .expect("described");
        let touch = vec![
            event(1_250_000, 3, 57, -1),
            event(1_250_000, 1, 330, 0),
            event(1_250_000, 0, 0, 0),
        ];
        let entries = [
            Entry::Frame(vec![event(20, 3, 53, 900), event(20, 0, 0, 0)]),
            Entry::Report {
                microseconds: 300,
                node: "hidraw0".to_owned(),
                bytes: vec![4, 1, 255],
            },
            Entry::Frame(touch.clone()),
        ];
        assert_eq!(entries[1].microseconds(), 300);
        assert_eq!(entries[2].microseconds(), 1_250_000);
        let text = written(Some("6.12.57+deb13-amd64\n"), &description, &entries);
        let read = replayed(&text).expect("replayed");
        assert_eq!(read.len(), 1, "{text}");
        let (device, frames) = &read[0];
        assert_eq!(device.node, "/dev/input/event5");
        assert_eq!(device.evdev.name, "ELAN07A4:00 04F3:3244 Touchpad");
        assert_eq!(device.evdev.id, [24, 1267, 12868, 256]);
        assert_eq!(
            device
                .evdev
                .absinfo
                .as_ref()
                .and_then(|axes| axes.get("53")),
            Some(&vec![0, 5_300, 0, 0, 31])
        );
        assert_eq!(device.hid, Some(vec![0x05, 0x0d, 0x09, 0x05]));
        assert_eq!(device.evdev.properties, [0, 2]);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1], touch);
        assert!(text.contains("\n    events:\n      - evdev:\n        - [0, 20, 3, 53, 900]\n"));
        assert!(
            text.contains(
                "      - hid:\n          time: [0, 300]\n          hidraw0: [4, 1, 255]\n"
            )
        );
        // A device of no events and no udev data: lists of nothing; no
        // kernel known: no system.
        let bare = Description {
            node: "event3".to_owned(),
            ..Description::default()
        };
        let text = written(None, &bare, &[]);
        assert!(
            text.contains("    udev:\n      properties: []\n    events: []\n"),
            "{text}"
        );
        assert!(!text.contains("system:"));
        assert!(!text.contains("absinfo:"));
        let replayed = replayed(&text).expect("replayed");
        assert_eq!(replayed[0].1.len(), 0);
        assert_eq!(Entry::Frame(Vec::new()).microseconds(), 0);
    }

    #[test]
    fn a_file_that_breaks_replay_s_rules_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let description = Description::of(&machine, "/sys/class/input/input5", "event5", &axes())
            .expect("described");
        let good = written(
            Some("6.12"),
            &description,
            &[Entry::Frame(vec![event(5, 3, 0, 1), event(5, 0, 0, 0)])],
        );
        assert!(replayed(&good).is_ok());
        for (from, to) in [
            ("version: 1", "version: 2"),
            ("ndevices: 1", "ndevices: 2"),
            ("system:\n  kernel:", "system:\n  release:"),
            ("node: /dev/input/event5", "node: /dev/hidraw0"),
            ("id: [24, 1267, 12868, 256]", "id: [24, 1267]"),
            ("        53: [0, 5300, 0, 0, 31]\n", ""),
            ("- \"ID_INPUT=1\"", "- \"ID_INPUT\""),
            ("- [0, 5, 0, 0, 0]", "- [0, 5, 0, 0, 1]"),
            ("hid: [", "hid: [256, "),
            ("version", "versions"),
        ] {
            let broken = good.replacen(from, to, 1);
            assert_ne!(broken, good, "{from}");
            assert!(replayed(&broken).is_err(), "{from} -> {to}");
        }
        // Frames out of order, and a report without its time or bytes.
        let late = written(
            None,
            &description,
            &[
                Entry::Frame(vec![event(9, 0, 0, 0)]),
                Entry::Frame(vec![event(5, 0, 0, 0)]),
            ],
        );
        assert!(replayed(&late).is_err());
        let report = written(
            None,
            &description,
            &[Entry::Report {
                microseconds: 1,
                node: "hidraw0".to_owned(),
                bytes: vec![1],
            }],
        );
        assert!(replayed(&report).is_ok());
        assert!(replayed(&report.replace("time: [0, 1]", "time: [1]")).is_err());
        assert!(replayed(&report.replace("hidraw0: [1]", "hidraw0: [300]")).is_err());
    }
}
