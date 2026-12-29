// SPDX-License-Identifier: Apache-2.0

//! The kernel's hardware monitors (`hwmon`): each chip that measures a
//! temperature, a fan, a voltage or a current, as the kernel's interface
//! for them lays it out under `/sys/class/hwmon/hwmon<N>`
//! (`Documentation/hwmon/sysfs-interface.rst`,
//! `Documentation/ABI/testing/sysfs-class-hwmon`): the chip's `name`, every
//! alarm its driver keeps (`*_alarm`, nought or one), and each temperature's
//! input with the critical marks the driver gives it.
//!
//! [`devices`] lists the monitors under a root the caller hands in, and
//! what each offers, with the label a driver gives a sensor
//! (`<type><N>_label`), by which a person is told of it; the values are
//! read by [`raised`] and [`millidegrees`], each taking exactly what the
//! kernel writes and nothing else, held to any input by the fuzz target
//! `read_hwmon_attributes`. Nothing here judges:
//! which alarm is critical is the interface's own grammar ([`Severity`]),
//! and what a reading means for a machine is its watcher's
//! (`atomos-node-health`).
//!
//! # Example
//!
//! ```
//! use atomos_hardware::hwmon::{self, Severity};
//!
//! // A fan's own alarm is critical; a temperature's high mark is not.
//! assert_eq!(hwmon::severity("fan1_alarm"), Some(Severity::Critical));
//! assert_eq!(hwmon::severity("temp1_max_alarm"), Some(Severity::Limit));
//! assert_eq!(hwmon::millidegrees("-5500\n"), Some(-5500));
//! ```

use std::path::{Path, PathBuf};

use crate::inventory::{Unread, entries, malformed, present, text};

/// Where the monitors are, under the root of sysfs.
pub const CLASS: &str = "class/hwmon";

/// The longest chip name read: the kernel names a chip in a short word
/// (`hwmon_device_register_with_info`'s `name`), and no driver's is near.
const LONGEST_NAME: usize = 64;

/// How much an alarm of a monitor matters, by the interface's own grammar
/// of its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// A limit past which the hardware is in danger: a critical, a lower
    /// critical or an emergency mark (`*_crit_alarm`, `*_lcrit_alarm`,
    /// `*_emergency_alarm`), a fan's alarm of any kind -- a fan that stops
    /// is heat to come --, and a temperature's own alarm (`temp<N>_alarm`),
    /// which a chip raises in place of alarms of each mark.
    Critical,
    /// A high or a low mark (`*_max_alarm`, `*_min_alarm`, a power cap's), a
    /// voltage's or a current's own alarm, and a chassis opened
    /// (`intrusion<N>_alarm`).
    Limit,
}

impl Severity {
    /// Both, in the order they are said.
    pub const ALL: [Self; 2] = [Self::Critical, Self::Limit];

    /// Its word, as the runtime catalogue's checks of an alarm read it
    /// (`fan-alarm`'s states): `critical`, `limit`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Limit => "limit",
        }
    }
}

/// A critical mark of a temperature, as the interface names it beside the
/// input: `temp<N>_crit`, `temp<N>_lcrit`, `temp<N>_emergency`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mark {
    /// `temp<N>_crit`: the highest the temperature should reach.
    Critical,
    /// `temp<N>_lcrit`: the lowest.
    LowerCritical,
    /// `temp<N>_emergency`: above the critical mark, where a chip offers
    /// more than two.
    Emergency,
}

impl Mark {
    /// Every mark, in the order they are said.
    pub const ALL: [Self; 3] = [Self::Critical, Self::LowerCritical, Self::Emergency];

    /// The word after the channel in the mark's attribute.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Critical => "crit",
            Self::LowerCritical => "lcrit",
            Self::Emergency => "emergency",
        }
    }

    /// Whether `reading` is at or past this mark, `limit`: at or above an
    /// upper one, at or below the lower.
    #[must_use]
    pub const fn passed(self, reading: i64, limit: i64) -> bool {
        match self {
            Self::Critical | Self::Emergency => reading >= limit,
            Self::LowerCritical => reading <= limit,
        }
    }
}

/// One temperature a monitor measures and marks: its channel, the
/// critical marks its driver gives it, and its label.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Temperature {
    /// The channel, `<N>` of `temp<N>_input`.
    pub channel: u32,
    /// Its marks, in [`Mark::ALL`]'s order.
    pub marks: Vec<Mark>,
    /// What its driver labels it (`temp<N>_label`, [`label`]): `Tctl`,
    /// `Package id 0`; none where it gives none.
    pub label: Option<String>,
}

impl Temperature {
    /// The input's attribute: `temp<N>_input`.
    #[must_use]
    pub fn input(&self) -> String {
        format!("temp{}_input", self.channel)
    }

    /// The attribute of `mark`: `temp<N>_crit`.
    #[must_use]
    pub fn mark(&self, mark: Mark) -> String {
        format!("temp{}_{}", self.channel, mark.word())
    }
}

/// An alarm a monitor's driver keeps: its attribute, what it means, and
/// the label of its sensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarm {
    /// The attribute, `fan1_alarm`.
    pub attribute: String,
    /// How much it matters.
    pub severity: Severity,
    /// What the driver labels its sensor (`fan1_label` of `fan1_alarm`,
    /// [`label`]); none where it gives none.
    pub label: Option<String>,
}

/// One monitor, as its directory lays it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its directory, under the root handed in.
    pub path: PathBuf,
    /// The kernel's name of it, `hwmon<N>`.
    pub name: String,
    /// The chip's name, as its `name` says it; none where it says none in
    /// the kernel's form.
    pub chip: Option<String>,
    /// Its alarms, in the order of their attributes.
    pub alarms: Vec<Alarm>,
    /// Its temperatures that carry a critical mark, in the order of their
    /// channels.
    pub temperatures: Vec<Temperature>,
}

impl Device {
    /// The temperature `attribute` of this monitor says, in millidegrees
    /// Celsius.
    ///
    /// # Errors
    ///
    /// [`Unread`] where the file cannot be read or says what the kernel
    /// never writes there: a driver may refuse a reading it cannot make.
    pub fn millidegrees(&self, attribute: &str) -> Result<i64, Unread> {
        let path = self.path.join(attribute);
        let said = text(&path)?;
        millidegrees(&said).ok_or_else(|| malformed(&path, &said))
    }
}

/// Every monitor under `sysfs`, the root of a sysfs, in the order of their
/// names; none where the kernel has no `hwmon` class at all.
///
/// # Errors
///
/// [`Unread`] where the class's directory or a monitor's that is there
/// cannot be listed.
pub fn devices(sysfs: &Path) -> Result<Vec<Device>, Unread> {
    let class = sysfs.join(CLASS);
    let mut devices = Vec::new();
    for name in entries(&class, true)? {
        let name = name.to_string_lossy().into_owned();
        let path = class.join(&name);
        // A monitor taken out between the two listings is not there.
        let Some(listed) = present(&path)? else {
            continue;
        };
        let attributes: Vec<String> = listed
            .into_iter()
            .map(|attribute| attribute.to_string_lossy().into_owned())
            .collect();
        let chip = text(&path.join("name"))
            .ok()
            .and_then(|said| chip(&said).map(str::to_owned));
        let labelled = |kind: &str, channel: u32| {
            let attribute = format!("{kind}{channel}_label");
            attributes
                .contains(&attribute)
                .then(|| text(&path.join(&attribute)).ok())
                .flatten()
                .and_then(|said| label(&said).map(str::to_owned))
        };
        let alarms = attributes
            .iter()
            .filter_map(|attribute| {
                let severity = severity(attribute)?;
                let (kind, channel) = sensor(attribute)?;
                Some(Alarm {
                    attribute: attribute.clone(),
                    severity,
                    label: labelled(kind, channel),
                })
            })
            .collect();
        let mut temperatures: Vec<Temperature> = attributes
            .iter()
            .filter_map(|attribute| temperature_channel(attribute))
            .filter_map(|channel| {
                let marks: Vec<Mark> = Mark::ALL
                    .into_iter()
                    .filter(|mark| attributes.contains(&format!("temp{channel}_{}", mark.word())))
                    .collect();
                (!marks.is_empty()).then(|| Temperature {
                    channel,
                    marks,
                    label: labelled("temp", channel),
                })
            })
            .collect();
        // By channel: a listing's order puts `temp10_input` before
        // `temp1_input`.
        temperatures.sort();
        devices.push(Device {
            path,
            name,
            chip,
            alarms,
            temperatures,
        });
    }
    Ok(devices)
}

/// The channel of a temperature's input, `temp<N>_input`.
fn temperature_channel(attribute: &str) -> Option<u32> {
    channel(attribute.strip_prefix("temp")?.strip_suffix("_input")?)
}

/// A channel's number as the interface writes it in a name: decimal,
/// without a leading nought.
fn channel(digits: &str) -> Option<u32> {
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    canonical.then(|| digits.parse().ok()).flatten()
}

/// The sensor an attribute, `<type><N>_<rest>`, is of: its type and its
/// channel, `fan` and 1 of `fan1_alarm`, `temp` and 2 of `temp2_input`;
/// none for an attribute of no sensor (`name`, `update_interval`).
#[must_use]
pub fn sensor(attribute: &str) -> Option<(&str, u32)> {
    let (sensor, _) = attribute.split_once('_')?;
    let kind_ends = sensor
        .find(|character: char| character.is_ascii_digit())
        .filter(|at| *at > 0)?;
    let (kind, number) = sensor.split_at(kind_ends);
    if !lowercase(kind) {
        return None;
    }
    Some((kind, channel(number)?))
}

/// Whether `word` is one of the interface's in a name: lowercase letters,
/// and something.
fn lowercase(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase())
}

/// What an alarm's attribute, `<type><N>[_<limit>]_alarm`, means; none for
/// an attribute that is no alarm.
#[must_use]
pub fn severity(attribute: &str) -> Option<Severity> {
    let named = attribute.strip_suffix("_alarm")?;
    let limit = named.split_once('_').map(|(_, limit)| limit);
    let (kind, _) = sensor(attribute)?;
    if !limit.is_none_or(lowercase) {
        return None;
    }
    let critical = matches!(limit, Some("crit" | "lcrit" | "emergency"))
        || kind == "fan"
        || (kind == "temp" && limit.is_none());
    Some(if critical {
        Severity::Critical
    } else {
        Severity::Limit
    })
}

/// Whether an alarm is raised, as its attribute says it: `0` or `1` and a
/// line's end.
#[must_use]
pub fn raised(text: &str) -> Option<bool> {
    crate::sysfs::switch(text)
}

/// A temperature in millidegrees Celsius, as an input or a mark says it:
/// decimal with a sign where it is below nought, no leading nought, and a
/// line's end (`%d` or `%ld` and `\n`).
#[must_use]
pub fn millidegrees(text: &str) -> Option<i64> {
    let said = text.strip_suffix('\n')?;
    let (negative, digits) = match said.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, said),
    };
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && !(negative && digits == "0");
    canonical.then(|| said.parse().ok()).flatten()
}

/// A chip's name, as `name` says it: a word of printable ASCII and a
/// line's end, at most 64 bytes long.
#[must_use]
pub fn chip(text: &str) -> Option<&str> {
    let name = text.strip_suffix('\n')?;
    let fits = !name.is_empty()
        && name.len() <= LONGEST_NAME
        && name.bytes().all(|byte| byte.is_ascii_graphic());
    fits.then_some(name)
}

/// A sensor's label, as `<type><N>_label` says it: printable ASCII words
/// parted by one space, and a line's end, at most 64 bytes long; none for
/// any other text, which no person is told.
#[must_use]
pub fn label(text: &str) -> Option<&str> {
    let label = text.strip_suffix('\n')?;
    let fits = label.len() <= LONGEST_NAME
        && label
            .split(' ')
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_graphic()));
    fits.then_some(label)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Mark, Severity, chip, devices, label, millidegrees, raised, sensor, severity};

    /// `contents` written at `path` under `root`.
    fn put(root: &Path, path: &str, contents: &str) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, contents).expect("written");
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of alarm names by the interface's table of
    /// alarms (`Documentation/hwmon/sysfs-interface.rst`, "Alarms"): the
    /// critical marks, every fan's and a temperature's own are critical; the
    /// high and low marks, a voltage's and the chassis' are limits; anything
    /// else is no alarm.
    #[test]
    fn an_alarm_is_critical_or_a_limit_by_the_interface_s_names() {
        for critical in [
            "temp1_crit_alarm",
            "temp2_lcrit_alarm",
            "temp3_emergency_alarm",
            "in0_crit_alarm",
            "curr1_lcrit_alarm",
            "fan1_alarm",
            "fan2_min_alarm",
            "fan10_max_alarm",
            "temp1_alarm",
            "temp12_alarm",
        ] {
            assert_eq!(severity(critical), Some(Severity::Critical), "{critical}");
        }
        for limit in [
            "temp1_max_alarm",
            "temp1_min_alarm",
            "in0_alarm",
            "in7_max_alarm",
            "power1_cap_alarm",
            "curr1_alarm",
            "intrusion0_alarm",
            "humidity1_alarm",
        ] {
            assert_eq!(severity(limit), Some(Severity::Limit), "{limit}");
        }
        for none in [
            "temp1_input",
            "temp1_crit",
            "fan1_fault",
            "name",
            "_alarm",
            "temp_alarm",
            "1_alarm",
            "temp01_alarm",
            "temp1__alarm",
            "temp1_Max_alarm",
            "temp1_max2_alarm",
            "temp1_max_alarm_alarm",
            "temp1x_alarm",
            "beep_enable",
        ] {
            assert_eq!(severity(none), None, "{none}");
        }
    }

    /// Verifies: REQ-OBSERVE-4. Technique: boundary. Oracle: specification.
    /// Boundary values of a temperature as the kernel writes one
    /// (millidegrees, `%d` and a line's end): nought, below it, the largest
    /// a 64-bit reading holds; every other spelling refused.
    #[test]
    fn a_temperature_is_signed_millidegrees_in_the_kernel_s_one_spelling() {
        assert_eq!(millidegrees("45000\n"), Some(45_000));
        assert_eq!(millidegrees("0\n"), Some(0));
        assert_eq!(millidegrees("-5500\n"), Some(-5_500));
        assert_eq!(millidegrees("9223372036854775807\n"), Some(i64::MAX));
        assert_eq!(millidegrees("-9223372036854775808\n"), Some(i64::MIN));
        for refused in [
            "45000",
            "045000\n",
            "-0\n",
            "+5\n",
            "\n",
            "-\n",
            "45.0\n",
            " 45000\n",
            "9223372036854775808\n",
            "45000\n\n",
        ] {
            assert_eq!(millidegrees(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// An alarm is `0` or `1` and a line's end; a chip's name a printable
    /// word.
    #[test]
    fn an_alarm_and_a_chip_s_name_read_as_the_kernel_writes_them() {
        assert_eq!(raised("1\n"), Some(true));
        assert_eq!(raised("0\n"), Some(false));
        assert_eq!(raised("2\n"), None);
        assert_eq!(chip("k10temp\n"), Some("k10temp"));
        assert_eq!(chip("acpitz\n"), Some("acpitz"));
        let longest = format!("{}\n", "a".repeat(64));
        assert_eq!(chip(&longest), Some(&longest[..64]));
        for refused in [
            "k10temp".to_owned(),
            "\n".to_owned(),
            "two words\n".to_owned(),
            "tab\there\n".to_owned(),
            "k\u{e4}\n".to_owned(),
            format!("{}\n", "a".repeat(65)),
        ] {
            assert_eq!(chip(&refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// A sensor's label is what a person is told of it: words of printable
    /// ASCII parted by one space -- `Package id 0` -- and a line's end, at
    /// most 64 bytes; nothing else, so that no label read says what is not
    /// a name.
    #[test]
    fn a_label_is_printable_words_parted_by_one_space() {
        assert_eq!(label("Tctl\n"), Some("Tctl"));
        assert_eq!(label("Package id 0\n"), Some("Package id 0"));
        assert_eq!(label("CPU_FAN\n"), Some("CPU_FAN"));
        let longest = format!("{} b\n", "a".repeat(62));
        assert_eq!(label(&longest).map(str::len), Some(64), "{longest:?}");
        for refused in [
            "Tctl".to_owned(),
            "\n".to_owned(),
            " Tctl\n".to_owned(),
            "Tctl \n".to_owned(),
            "two  spaces\n".to_owned(),
            "tab\there\n".to_owned(),
            "line\nbreak\n".to_owned(),
            "k\u{e4}\n".to_owned(),
            format!("{} b\n", "a".repeat(63)),
        ] {
            assert_eq!(label(&refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// The sensor of an attribute is its type and channel, by the
    /// interface's names (`<type><N>_<item>`); an attribute of no sensor
    /// has none. A severity's word is the runtime catalogue's state.
    #[test]
    fn an_attribute_names_its_sensor_s_type_and_channel() {
        assert_eq!(sensor("fan1_alarm"), Some(("fan", 1)));
        assert_eq!(sensor("temp12_crit_alarm"), Some(("temp", 12)));
        assert_eq!(sensor("temp2_input"), Some(("temp", 2)));
        assert_eq!(sensor("in0_alarm"), Some(("in", 0)));
        assert_eq!(sensor("intrusion0_alarm"), Some(("intrusion", 0)));
        for none in [
            "name",
            "update_interval",
            "temp1",
            "Temp1_input",
            "temp01_input",
            "1_input",
        ] {
            assert_eq!(sensor(none), None, "{none}");
        }
        let words: Vec<&str> = Severity::ALL
            .iter()
            .map(|severity| severity.word())
            .collect();
        assert_eq!(words, ["critical", "limit"]);
    }

    /// Verifies: REQ-OBSERVE-4. Technique: boundary. Oracle: specification.
    /// An upper mark is passed at it and above, the lower at it and below.
    #[test]
    fn a_mark_is_passed_at_it_and_beyond() {
        assert!(Mark::Critical.passed(90_000, 90_000));
        assert!(Mark::Critical.passed(90_001, 90_000));
        assert!(!Mark::Critical.passed(89_999, 90_000));
        assert!(Mark::Emergency.passed(105_000, 105_000));
        assert!(!Mark::Emergency.passed(104_999, 105_000));
        assert!(Mark::LowerCritical.passed(-40_000, -40_000));
        assert!(Mark::LowerCritical.passed(-40_001, -40_000));
        assert!(!Mark::LowerCritical.passed(-39_999, -40_000));
        let words: Vec<&str> = Mark::ALL.iter().map(|mark| mark.word()).collect();
        assert_eq!(words, ["crit", "lcrit", "emergency"]);
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// A sysfs laid out as the kernel lays out two monitors -- a processor's
    /// with a critical mark, a board's with fans' and voltages' alarms --
    /// and one whose `name` is no name: each listed with its alarms and its
    /// marked temperatures, a temperature without a mark left out.
    #[test]
    fn the_monitors_are_listed_with_their_alarms_and_marked_temperatures() {
        let root = tempfile::tempdir().expect("a directory");
        let sysfs = root.path();
        for (path, contents) in [
            ("class/hwmon/hwmon0/name", "k10temp\n"),
            ("class/hwmon/hwmon0/temp1_input", "45000\n"),
            ("class/hwmon/hwmon0/temp1_crit", "90000\n"),
            ("class/hwmon/hwmon0/temp1_label", "Tctl\n"),
            ("class/hwmon/hwmon0/temp3_label", "\n"),
            ("class/hwmon/hwmon0/temp2_input", "40000\n"),
            ("class/hwmon/hwmon0/temp3_input", "-1000\n"),
            ("class/hwmon/hwmon0/temp3_lcrit", "-40000\n"),
            ("class/hwmon/hwmon0/temp3_emergency", "110000\n"),
            ("class/hwmon/hwmon0/temp10_input", "30000\n"),
            ("class/hwmon/hwmon0/temp10_crit", "100000\n"),
            ("class/hwmon/hwmon1/name", "nct6775\n"),
            ("class/hwmon/hwmon1/fan1_alarm", "0\n"),
            ("class/hwmon/hwmon1/fan1_label", "CPU fan\n"),
            ("class/hwmon/hwmon1/in0_alarm", "0\n"),
            ("class/hwmon/hwmon1/fan1_input", "1200\n"),
            ("class/hwmon/hwmon2/name", "bad name\n"),
        ] {
            put(sysfs, path, contents);
        }
        let found = devices(sysfs).expect("listed");
        let names: Vec<(&str, Option<&str>)> = found
            .iter()
            .map(|device| (device.name.as_str(), device.chip.as_deref()))
            .collect();
        assert_eq!(
            names,
            [
                ("hwmon0", Some("k10temp")),
                ("hwmon1", Some("nct6775")),
                ("hwmon2", None)
            ]
        );
        let processor = &found[0];
        assert_eq!(processor.alarms.len(), 0);
        let marked: Vec<(u32, Vec<Mark>, Option<&str>)> = processor
            .temperatures
            .iter()
            .map(|temperature| {
                (
                    temperature.channel,
                    temperature.marks.clone(),
                    temperature.label.as_deref(),
                )
            })
            .collect();
        // The label the driver gives is read; one that is no label is none.
        assert_eq!(
            marked,
            [
                (1, vec![Mark::Critical], Some("Tctl")),
                (3, vec![Mark::LowerCritical, Mark::Emergency], None),
                (10, vec![Mark::Critical], None)
            ]
        );
        assert_eq!(processor.temperatures[0].input(), "temp1_input");
        assert_eq!(
            processor.temperatures[1].mark(Mark::Emergency),
            "temp3_emergency"
        );
        assert_eq!(processor.millidegrees("temp3_input").ok(), Some(-1000));
        let board = &found[1];
        let alarms: Vec<(&str, Severity, Option<&str>)> = board
            .alarms
            .iter()
            .map(|alarm| {
                (
                    alarm.attribute.as_str(),
                    alarm.severity,
                    alarm.label.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            alarms,
            [
                ("fan1_alarm", Severity::Critical, Some("CPU fan")),
                ("in0_alarm", Severity::Limit, None)
            ]
        );
        assert_eq!(board.temperatures.len(), 0);
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// The partitions of what a listing meets besides a monitor: a kernel
    /// without the class has no monitors; a monitor taken out between the
    /// class's listing and its own -- the class's link left pointing at
    /// nothing -- is not there; a reading that is no temperature, or a file
    /// that is not there, is unread and named; a monitor that is there and
    /// cannot be listed is unread.
    #[test]
    fn no_class_is_no_monitor_and_an_unreadable_reading_is_named() {
        let root = tempfile::tempdir().expect("a directory");
        assert_eq!(devices(root.path()).expect("listed").len(), 0);
        put(root.path(), "class/hwmon/hwmon0/temp1_input", "hot\n");
        std::os::unix::fs::symlink(
            root.path().join("devices/gone"),
            root.path().join("class/hwmon/hwmon5"),
        )
        .expect("linked");
        put(root.path(), "class/hwmon/hwmon0/temp1_crit", "90000\n");
        let found = devices(root.path()).expect("listed");
        let names: Vec<&str> = found.iter().map(|device| device.name.as_str()).collect();
        assert_eq!(names, ["hwmon0"]);
        let refused = found[0]
            .millidegrees("temp1_input")
            .expect_err("no temperature");
        let said = atomos_error::said(&refused);
        assert!(
            said.ends_with(
                "temp1_input says \"hot\\n\", which is not what the kernel writes there"
            ),
            "{said}"
        );
        let missing = found[0].millidegrees("temp9_input").expect_err("no file");
        let said = atomos_error::said(&missing);
        assert!(said.contains("temp9_input cannot be read"), "{said}");
        // A monitor's directory that is a file cannot be listed.
        put(root.path(), "class/hwmon/hwmon1", "");
        assert!(devices(root.path()).is_err());
    }
}
