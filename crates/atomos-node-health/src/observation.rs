// SPDX-License-Identifier: Apache-2.0

//! What the machine's sensors and memory controllers say at one moment:
//! every alarm a hardware monitor's driver has raised, every temperature at
//! or past a critical mark its driver gives it, and every memory
//! controller's counts of errors -- read through `atomos-hardware`, the one
//! reader of them, under the root of a sysfs.
//!
//! The alarms are held open ([`Monitors`]): the kernel tells a file held
//! open that its driver changed it (`sysfs_notify`, seen by `poll(2)` as
//! `POLLPRI`), once the file was read (`Documentation/filesystems/sysfs.rst`).
//! A file is read again from its start each round, which is also what a
//! driver that latches an alarm until it is read needs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Seek as _, SeekFrom};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;

use atomos_hardware::edac::{self, Controller};
use atomos_hardware::hwmon::{self, Alarm, Device, Severity};
use atomos_hardware::inventory::Unread;
use atomos_syscall_process::Errno;
use atomos_syscall_process::bounded;

/// The most alarms held open to be told of a change: a board with several
/// monitors has some dozens. Beyond it an alarm is read each period alone,
/// and the process stays far below the file descriptors systemd gives a
/// service (1,024).
pub const HELD: usize = 512;

/// The longest an alarm's file is read: `0` or `1` and a line's end.
const ALARM_READ: u64 = 64;

/// A sensor, by its monitor and its attribute: `hwmon2` and `fan1_alarm`,
/// or `hwmon0` and `temp1_input` for a temperature at a mark.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sensor {
    /// The kernel's name of the monitor, `hwmon<N>`.
    pub device: String,
    /// The attribute.
    pub attribute: String,
}

/// A temperature at or past a mark: the mark's attribute, the reading and
/// the mark, in millidegrees Celsius.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marked {
    /// The mark's attribute, `temp1_crit`.
    pub attribute: String,
    /// Which mark it is.
    pub mark: hwmon::Mark,
    /// What the input read.
    pub reading: i64,
    /// What the mark is.
    pub limit: i64,
}

/// What a sensor past a limit is past.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Past {
    /// The monitor's chip, as its `name` says it.
    pub chip: Option<String>,
    /// What its driver labels the sensor (`temp1_label`), by which a person
    /// is told of it; none where it gives none.
    pub label: Option<String>,
    /// How much it matters by the interface's grammar: an alarm's by its
    /// name, a temperature's every mark a critical one. Its verdict is
    /// [`crate::verdict::judged`]'s.
    pub severity: Severity,
    /// The mark a temperature is at or past; none for an alarm.
    pub mark: Option<Marked>,
}

/// What the sensors and the memory controllers say at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Observed {
    /// Every monitor there is, by the kernel's name.
    pub monitors: BTreeSet<String>,
    /// Every sensor past a limit.
    pub sensors: BTreeMap<Sensor, Past>,
    /// Every memory controller there is whose counts were ever read, by its
    /// name, with the counts last read.
    pub memory: BTreeMap<String, Controller>,
    /// Every memory controller there is whose counts cannot be read now, by
    /// its name: never taken for a count of nought.
    pub unread: BTreeSet<String>,
}

impl Observed {
    /// The moment `now` is after `before`: the monitors listed but those
    /// whose held files said they went, with what the sensors say; every
    /// memory controller `listed` and no other, one whose counts cannot be
    /// read now unread, with the counts it last had where it had any, so
    /// that a reading missed is neither a rise nor a reset.
    #[must_use]
    pub fn after(
        before: &Self,
        monitors: &Monitors,
        sensors: Sensors,
        listed: Vec<Controller>,
    ) -> Self {
        let mut memory = BTreeMap::new();
        let mut unread = BTreeSet::new();
        for controller in listed {
            if controller.counts.is_none() {
                unread.insert(controller.name.clone());
                if let Some(last) = before.memory.get(&controller.name) {
                    memory.insert(controller.name.clone(), last.clone());
                }
            } else {
                memory.insert(controller.name.clone(), controller);
            }
        }
        Self {
            monitors: monitors
                .names()
                .into_iter()
                .filter(|name| !sensors.gone.contains(name))
                .collect(),
            sensors: sensors.past,
            memory,
            unread,
        }
    }
}

/// An alarm, held open where it is among the first [`HELD`].
#[derive(Debug)]
struct Held {
    alarm: Alarm,
    file: Option<File>,
}

/// One monitor and its alarms.
#[derive(Debug)]
struct Watched {
    device: Device,
    alarms: Vec<Held>,
}

/// The sensors of what the monitors say, and the monitors a file held open
/// said are gone, so that they are listed again.
#[derive(Debug, Default)]
pub struct Sensors {
    /// Every sensor past a limit, of the monitors not gone.
    pub past: BTreeMap<Sensor, Past>,
    /// Every monitor a file held open of answered that it is gone
    /// (`ENODEV`): the kernel removes its files before it announces it
    /// went, so a round may fall between the two.
    pub gone: BTreeSet<String>,
}

/// Every hardware monitor of a machine, with its alarms held open.
#[derive(Debug)]
pub struct Monitors {
    watched: Vec<Watched>,
}

impl Monitors {
    /// Every monitor under `sysfs`, at most `most` of their alarms held
    /// open.
    ///
    /// # Errors
    ///
    /// [`Unread`] where the monitors cannot be listed.
    pub fn listed(sysfs: &Path, most: usize) -> Result<Self, Unread> {
        let mut left = most;
        let mut watched = Vec::new();
        for device in hwmon::devices(sysfs)? {
            let alarms = device
                .alarms
                .iter()
                .map(|alarm| {
                    let file = (left > 0)
                        .then(|| File::open(device.path.join(&alarm.attribute)).ok())
                        .flatten();
                    left -= usize::from(file.is_some());
                    Held {
                        alarm: alarm.clone(),
                        file,
                    }
                })
                .collect();
            watched.push(Watched { device, alarms });
        }
        Ok(Self { watched })
    }

    /// Whether any monitor has a sensor to read: an alarm, or a
    /// temperature with a mark.
    #[must_use]
    pub fn reads_anything(&self) -> bool {
        self.watched
            .iter()
            .any(|watched| !watched.alarms.is_empty() || !watched.device.temperatures.is_empty())
    }

    /// The alarms held open, for `poll(2)`.
    #[must_use]
    pub fn held(&self) -> Vec<BorrowedFd<'_>> {
        self.watched
            .iter()
            .flat_map(|watched| &watched.alarms)
            .filter_map(|held| held.file.as_ref().map(File::as_fd))
            .collect()
    }

    /// The kernel's names of the monitors.
    #[must_use]
    pub fn names(&self) -> BTreeSet<String> {
        self.watched
            .iter()
            .map(|watched| watched.device.name.clone())
            .collect()
    }

    /// Every sensor past a limit now: each alarm raised, each temperature
    /// at or past a mark. A reading the driver refuses is no limit passed.
    pub fn read(&mut self) -> Sensors {
        let mut past = BTreeMap::new();
        let mut gone = BTreeSet::new();
        for watched in &mut self.watched {
            let device = &watched.device;
            for held in &mut watched.alarms {
                let path = device.path.join(&held.alarm.attribute);
                let said = match held.file.as_mut() {
                    Some(file) => from_start(file, &path),
                    None => File::open(&path).and_then(|mut file| from_start(&mut file, &path)),
                };
                match said {
                    Ok(said) if hwmon::raised(&said) == Some(true) => {
                        past.insert(
                            sensor(device, &held.alarm.attribute),
                            Past {
                                chip: device.chip.clone(),
                                label: held.alarm.label.clone(),
                                severity: held.alarm.severity,
                                mark: None,
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(error) => gone.extend(vanished(&error).then(|| device.name.clone())),
                }
            }
            for temperature in &device.temperatures {
                let input = temperature.input();
                let Ok(reading) = device.millidegrees(&input) else {
                    continue;
                };
                // Past where the mark is judged so (`verdict::temperature`):
                // by the runtime catalogue's check of its way, an upper
                // mark's or the lower critical one's.
                let marked = temperature.marks.iter().find_map(|mark| {
                    let attribute = temperature.mark(*mark);
                    let limit = device.millidegrees(&attribute).ok()?;
                    let past = crate::verdict::temperature(&input, *mark, reading, limit);
                    past.is_some().then_some(Marked {
                        attribute,
                        mark: *mark,
                        reading,
                        limit,
                    })
                });
                if let Some(marked) = marked {
                    past.insert(
                        sensor(device, &input),
                        Past {
                            chip: device.chip.clone(),
                            label: temperature.label.clone(),
                            severity: Severity::Critical,
                            mark: Some(marked),
                        },
                    );
                }
            }
        }
        past.retain(|sensor: &Sensor, _| !gone.contains(&sensor.device));
        Sensors { past, gone }
    }
}

/// The sensor `attribute` of `device` is.
fn sensor(device: &Device, attribute: &str) -> Sensor {
    Sensor {
        device: device.name.clone(),
        attribute: attribute.to_owned(),
    }
}

/// What `file` says from its start: sysfs makes an attribute's text anew
/// for a read from its start. Read through the one bounded read
/// (`atomos_syscall_process::bounded`), refused past [`ALARM_READ`].
fn from_start(file: &mut File, path: &Path) -> Result<String, std::io::Error> {
    file.seek(SeekFrom::Start(0))?;
    Ok(bounded::read_text(file, ALARM_READ).map_err(|error| error.at(path))?)
}

/// Every memory controller under `sysfs`, its counts none where they
/// cannot be read.
///
/// # Errors
///
/// [`Unread`] where the controllers cannot be listed.
pub fn memory(sysfs: &Path) -> Result<Vec<Controller>, Unread> {
    edac::controllers(sysfs)
}

/// Whether a read failed as a held file of a device that went fails:
/// `ENODEV`, which the kernel answers once the device's attributes are
/// removed -- before it announces the device gone.
fn vanished(error: &std::io::Error) -> bool {
    Errno::from_io_error(error) == Some(Errno::NODEV)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use atomos_hardware::edac::{Controller, Counts};
    use atomos_hardware::hwmon::{Mark, Severity};
    use atomos_syscall_process::Errno;

    use super::{Marked, Monitors, Observed, Past, Sensor, Sensors, memory, vanished};

    /// `contents` written at `path` under `root`.
    fn put(root: &Path, path: &str, contents: &str) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, contents).expect("written");
    }

    /// The sensor `attribute` of `device`.
    fn sensor(device: &str, attribute: &str) -> Sensor {
        Sensor {
            device: device.to_owned(),
            attribute: attribute.to_owned(),
        }
    }

    /// Verifies: REQ-OBSERVE-1. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of a machine's sensors as the interface
    /// lays them out (`Documentation/hwmon/sysfs-interface.rst`): an alarm
    /// raised and one down, held open or read by its path; a temperature
    /// under its mark, at it, past an upper and a lower one, above a mark
    /// of nought, which the runtime catalogue takes for none; a reading the
    /// driver refuses. Each past one is said by its monitor and attribute,
    /// with what it is past.
    #[test]
    fn every_alarm_raised_and_every_temperature_at_a_mark_is_past() {
        let root = tempfile::tempdir().expect("a directory");
        let sysfs = root.path();
        for (path, contents) in [
            ("class/hwmon/hwmon0/name", "k10temp\n"),
            ("class/hwmon/hwmon0/temp1_input", "90000\n"),
            ("class/hwmon/hwmon0/temp1_crit", "90000\n"),
            ("class/hwmon/hwmon0/temp2_input", "89999\n"),
            ("class/hwmon/hwmon0/temp2_crit", "90000\n"),
            ("class/hwmon/hwmon0/temp3_input", "-45000\n"),
            ("class/hwmon/hwmon0/temp3_lcrit", "-40000\n"),
            ("class/hwmon/hwmon0/temp3_label", "Tctl\n"),
            ("class/hwmon/hwmon0/temp4_input", "busy\n"),
            ("class/hwmon/hwmon0/temp4_crit", "90000\n"),
            // A chip that states nought states no mark, as the runtime
            // catalogue takes it: no limit passed.
            ("class/hwmon/hwmon0/temp5_input", "30000\n"),
            ("class/hwmon/hwmon0/temp5_crit", "0\n"),
            ("class/hwmon/hwmon1/name", "nct6775\n"),
            ("class/hwmon/hwmon1/fan1_alarm", "1\n"),
            ("class/hwmon/hwmon1/fan1_label", "CPU fan\n"),
            ("class/hwmon/hwmon1/fan2_alarm", "0\n"),
            ("class/hwmon/hwmon1/in0_max_alarm", "1\n"),
            ("class/hwmon/hwmon1/in1_alarm", "garbage\n"),
        ] {
            put(sysfs, path, contents);
        }
        // One alarm held open, the others read by their path.
        let mut monitors = Monitors::listed(sysfs, 1).expect("listed");
        assert_eq!(monitors.held().len(), 1);
        assert!(monitors.reads_anything());
        let read = monitors.read();
        assert_eq!(read.gone.len(), 0);
        // Each sensor past a limit carries its driver's label, where it
        // gives one.
        let critical = |label: Option<&str>, mark| Past {
            chip: Some("k10temp".to_owned()),
            label: label.map(str::to_owned),
            severity: Severity::Critical,
            mark,
        };
        let board = |label: Option<&str>, severity| Past {
            chip: Some("nct6775".to_owned()),
            label: label.map(str::to_owned),
            severity,
            mark: None,
        };
        assert_eq!(
            read.past.into_iter().collect::<Vec<_>>(),
            [
                (
                    sensor("hwmon0", "temp1_input"),
                    critical(
                        None,
                        Some(Marked {
                            attribute: "temp1_crit".to_owned(),
                            mark: Mark::Critical,
                            reading: 90_000,
                            limit: 90_000,
                        })
                    )
                ),
                (
                    sensor("hwmon0", "temp3_input"),
                    critical(
                        Some("Tctl"),
                        Some(Marked {
                            attribute: "temp3_lcrit".to_owned(),
                            mark: Mark::LowerCritical,
                            reading: -45_000,
                            limit: -40_000,
                        })
                    )
                ),
                (
                    sensor("hwmon1", "fan1_alarm"),
                    board(Some("CPU fan"), Severity::Critical)
                ),
                (
                    sensor("hwmon1", "in0_max_alarm"),
                    board(None, Severity::Limit)
                ),
            ]
        );
        assert_eq!(
            monitors.names().into_iter().collect::<Vec<_>>(),
            ["hwmon0", "hwmon1"]
        );
        // A held alarm read again from its start sees its new value.
        put(sysfs, "class/hwmon/hwmon1/fan1_alarm", "0\n");
        assert!(
            !monitors
                .read()
                .past
                .contains_key(&sensor("hwmon1", "fan1_alarm"))
        );
    }

    /// Verifies: REQ-OBSERVE-1. Technique: partition. Oracle: specification.
    /// A machine with no monitor -- a virtual one -- has nothing to read,
    /// and a monitor with neither an alarm nor a marked temperature none
    /// either; an alarm whose file went with its monitor is no alarm.
    #[test]
    fn a_machine_without_sensors_has_nothing_to_read() {
        let root = tempfile::tempdir().expect("a directory");
        let none = Monitors::listed(root.path(), super::HELD).expect("listed");
        assert!(!none.reads_anything());
        assert_eq!(none.held().len(), 0);
        put(root.path(), "class/hwmon/hwmon0/name", "acpitz\n");
        put(root.path(), "class/hwmon/hwmon0/temp1_input", "27800\n");
        let unmarked = Monitors::listed(root.path(), super::HELD).expect("listed");
        assert!(!unmarked.reads_anything());
        put(root.path(), "class/hwmon/hwmon1/fan1_alarm", "1\n");
        let mut held = Monitors::listed(root.path(), 0).expect("listed");
        std::fs::remove_file(root.path().join("class/hwmon/hwmon1/fan1_alarm")).expect("gone");
        let read = held.read();
        assert_eq!(read.past.len(), 0);
        // A file that is gone is no monitor gone: the kernel says that by
        // `ENODEV`, which only a held file of a removed monitor answers.
        assert_eq!(read.gone.len(), 0);
    }

    /// Verifies: REQ-OBSERVE-3. Technique: partition. Oracle: specification.
    /// Every controller, by its name; one whose counts cannot be read is
    /// listed with none, never taken for nought.
    #[test]
    fn the_memory_is_every_controller_its_counts_none_where_unread() {
        let root = tempfile::tempdir().expect("a directory");
        assert_eq!(memory(root.path()).expect("listed").len(), 0);
        put(root.path(), "devices/system/edac/mc/mc0/ce_count", "2\n");
        put(root.path(), "devices/system/edac/mc/mc0/ue_count", "0\n");
        put(root.path(), "devices/system/edac/mc/mc1/ce_count", "x\n");
        let read = memory(root.path()).expect("listed");
        let counted: Vec<(&str, Option<u64>)> = read
            .iter()
            .map(|controller| {
                (
                    controller.name.as_str(),
                    controller.counts.map(|counts| counts.corrected),
                )
            })
            .collect();
        assert_eq!(counted, [("mc0", Some(2)), ("mc1", None)]);
        put(root.path(), "devices/system/edac/mc/mc2", "");
        assert!(memory(root.path()).is_err());
    }

    /// A controller `name` counting `counts`, none where unread.
    fn controller(name: &str, counts: Option<Counts>) -> Controller {
        Controller {
            name: name.to_owned(),
            counts,
            modules: Vec::new(),
        }
    }

    /// Verifies: REQ-OBSERVE-2. Technique: partition. Oracle: specification.
    /// A device is gone where a held file of it answers `ENODEV`, and only
    /// then: another failure of a read is no device gone.
    #[test]
    fn a_device_is_gone_where_its_held_file_answers_enodev_alone() {
        assert!(vanished(&Errno::NODEV.into()));
        assert!(!vanished(&Errno::IO.into()));
        assert!(!vanished(&std::io::Error::other("no number")));
    }

    /// Verifies: REQ-OBSERVE-2, REQ-OBSERVE-368. Technique: decision-table. Oracle: specification.
    /// The rules of one moment after another: a monitor whose held file
    /// said it went is no monitor now, so its sensors are not said back
    /// within their limits; a controller still there whose counts cannot be
    /// read is unread and keeps its last counts; one never read is unread
    /// with none; one no longer listed is gone, its counts with it.
    #[test]
    fn a_monitor_gone_is_not_back_and_a_controller_unread_is_unread() {
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "class/hwmon/hwmon0/fan1_alarm", "0\n");
        put(root.path(), "class/hwmon/hwmon1/fan1_alarm", "1\n");
        let monitors = Monitors::listed(root.path(), super::HELD).expect("listed");
        let counted = Counts {
            corrected: 2,
            uncorrected: 0,
        };
        let before = Observed {
            monitors: ["hwmon0", "hwmon1"].map(str::to_owned).into(),
            sensors: [(
                sensor("hwmon1", "fan1_alarm"),
                Past {
                    chip: None,
                    label: None,
                    severity: Severity::Critical,
                    mark: None,
                },
            )]
            .into(),
            memory: [
                ("mc0".to_owned(), controller("mc0", Some(counted))),
                ("mc9".to_owned(), controller("mc9", Some(counted))),
            ]
            .into(),
            unread: BTreeSet::new(),
        };
        let now = Observed::after(
            &before,
            &monitors,
            Sensors {
                past: BTreeMap::new(),
                gone: ["hwmon1".to_owned()].into(),
            },
            vec![controller("mc0", None), controller("mc1", None)],
        );
        assert_eq!(now.monitors.into_iter().collect::<Vec<_>>(), ["hwmon0"]);
        assert_eq!(
            now.memory.into_iter().collect::<Vec<_>>(),
            [("mc0".to_owned(), controller("mc0", Some(counted)))]
        );
        assert_eq!(now.unread.into_iter().collect::<Vec<_>>(), ["mc0", "mc1"]);
        // Read again, a controller's own counts stand.
        let later = Observed::after(
            &before,
            &monitors,
            Sensors::default(),
            vec![controller("mc0", Some(Counts::default()))],
        );
        assert_eq!(later.memory["mc0"].counts, Some(Counts::default()));
        assert_eq!(later.unread.len(), 0);
        assert_eq!(
            later.monitors.into_iter().collect::<Vec<_>>(),
            ["hwmon0", "hwmon1"]
        );
    }

    #[test]
    fn an_alarm_past_its_read_is_refused_naming_its_file() {
        // Requirement: roadmap M3.403 -- a bounded read's refusal says the
        // bound and the file. Technique: an alarm's file one byte past
        // `ALARM_READ`. Oracle: the refusal names the file and the bound.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("in0_alarm");
        let most = usize::try_from(super::ALARM_READ).expect("a size");
        std::fs::write(&path, vec![b'0'; most + 1]).expect("written");
        let mut file = std::fs::File::open(&path).expect("opened");
        let refused = super::from_start(&mut file, &path).expect_err("past its read");
        assert_eq!(
            refused.to_string(),
            format!(
                "{} holds more than the {} bytes it is read to",
                path.display(),
                super::ALARM_READ
            )
        );
    }
}
