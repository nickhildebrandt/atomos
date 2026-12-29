// SPDX-License-Identifier: Apache-2.0

//! What the watch keeps over a restart of its unit: the last moment it
//! read, in a file of its runtime directory, which systemd keeps over a
//! restart and removes when the unit stops (`RuntimeDirectoryPreserve=
//! restart`). A restart -- the watchdog's, or the unit's after a failure --
//! says nothing again that it said before; a boot, or a stop and a start,
//! starts clean and says what stands once (roadmap M7.16).
//!
//! The file is text, one fact a line, its words parted by one space, each
//! word printable ASCII:
//!
//! - `monitor <name>`: a monitor there was;
//! - `alarm <monitor> <attribute> <critical|limit> [<chip>]`: an alarm
//!   raised;
//! - `mark <monitor> <attribute> <crit|lcrit|emergency> <mark's attribute>
//!   <reading> <mark> [<chip>]`: a temperature at or past a mark, in
//!   millidegrees Celsius;
//! - `label <monitor> <attribute> <label>`: the label of a sensor of an
//!   `alarm` or a `mark` line before it, its words as they are
//!   ([`atomos_hardware::hwmon::label`]);
//! - `memory <controller> <corrected> <uncorrected>`: a controller's counts
//!   last read;
//! - `unread <controller>`: a controller whose counts could not be read.
//!
//! What [`read`] cannot read is no moment at all: the watch says so, and
//! counts it as none, so that it says everything that stands once more
//! rather than keep silent about it.

use std::fmt::Write as _;
use std::path::Path;

use atomos_hardware::edac::{Controller, Counts};
use atomos_hardware::hwmon::{Mark, Severity};

use crate::observation::{Marked, Observed, Past, Sensor};

/// The file's name in the runtime directory.
pub const FILE: &str = "observed";

/// The longest label read back: the longest
/// [`atomos_hardware::hwmon::label`] reads.
const LONGEST_LABEL: usize = 64;

/// `observed` as the file keeps it.
#[must_use]
pub fn text(observed: &Observed) -> String {
    let mut text = String::new();
    for monitor in &observed.monitors {
        let _ = writeln!(text, "monitor {monitor}");
    }
    for (sensor, past) in &observed.sensors {
        match &past.mark {
            None => {
                let _ = write!(
                    text,
                    "alarm {} {} {}",
                    sensor.device,
                    sensor.attribute,
                    past.severity.word()
                );
            }
            Some(marked) => {
                let _ = write!(
                    text,
                    "mark {} {} {} {} {} {}",
                    sensor.device,
                    sensor.attribute,
                    marked.mark.word(),
                    marked.attribute,
                    marked.reading,
                    marked.limit
                );
            }
        }
        if let Some(chip) = &past.chip {
            let _ = write!(text, " {chip}");
        }
        text.push('\n');
        if let Some(label) = &past.label {
            let _ = writeln!(text, "label {} {} {label}", sensor.device, sensor.attribute);
        }
    }
    for (name, controller) in &observed.memory {
        let counts = controller.counts.unwrap_or_default();
        let _ = writeln!(
            text,
            "memory {name} {} {}",
            counts.corrected, counts.uncorrected
        );
    }
    for name in &observed.unread {
        let _ = writeln!(text, "unread {name}");
    }
    text
}

/// The moment `text` keeps; none where a line is not one [`text`] writes.
#[must_use]
pub fn read(text: &str) -> Option<Observed> {
    let mut observed = Observed::default();
    for line in text.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        if !words.iter().all(|word| is_word(word)) {
            return None;
        }
        match words.as_slice() {
            ["monitor", name] => {
                observed.monitors.insert((*name).to_owned());
            }
            ["alarm", device, attribute, severity, chip @ ..] if chip.len() <= 1 => {
                observed.sensors.insert(
                    sensor(device, attribute),
                    Past {
                        chip: chip.first().map(|chip| (*chip).to_owned()),
                        label: None,
                        severity: Severity::ALL
                            .into_iter()
                            .find(|known| known.word() == *severity)?,
                        mark: None,
                    },
                );
            }
            [
                "mark",
                device,
                attribute,
                mark,
                marking,
                reading,
                limit,
                chip @ ..,
            ] if chip.len() <= 1 => {
                observed.sensors.insert(
                    sensor(device, attribute),
                    Past {
                        chip: chip.first().map(|chip| (*chip).to_owned()),
                        label: None,
                        severity: Severity::Critical,
                        mark: Some(Marked {
                            attribute: (*marking).to_owned(),
                            mark: Mark::ALL.into_iter().find(|known| known.word() == *mark)?,
                            reading: reading.parse().ok()?,
                            limit: limit.parse().ok()?,
                        }),
                    },
                );
            }
            ["label", device, attribute, label @ ..] if !label.is_empty() => {
                let label = label.join(" ");
                let past = observed.sensors.get_mut(&sensor(device, attribute))?;
                if label.len() > LONGEST_LABEL || past.label.replace(label).is_some() {
                    return None;
                }
            }
            ["memory", name, corrected, uncorrected] => {
                observed.memory.insert(
                    (*name).to_owned(),
                    Controller {
                        name: (*name).to_owned(),
                        counts: Some(Counts {
                            corrected: corrected.parse().ok()?,
                            uncorrected: uncorrected.parse().ok()?,
                        }),
                        modules: Vec::new(),
                    },
                );
            }
            ["unread", name] => {
                observed.unread.insert((*name).to_owned());
            }
            _ => return None,
        }
    }
    Some(observed)
}

/// What became of the kept moment at `path` as the watch starts.
#[derive(Debug, PartialEq, Eq)]
pub enum Loaded {
    /// None was kept: the unit's first start since the machine booted, or
    /// since it was stopped.
    Nothing,
    /// The moment kept.
    Kept(Observed),
    /// One was kept that cannot be read, and why.
    Unreadable(String),
}

/// The moment kept at `path`.
#[must_use]
pub fn load(path: &Path) -> Loaded {
    match std::fs::read_to_string(path) {
        Ok(kept) => read(&kept).map_or_else(
            || Loaded::Unreadable("it is not what the watch writes".to_owned()),
            Loaded::Kept,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Loaded::Nothing,
        Err(error) => Loaded::Unreadable(atomos_error::said(&error)),
    }
}

/// `observed` kept at `path`, whole or not at all: written beside it,
/// synced, then put in its place
/// ([`atomos_syscall_process::replacement::replace`]).
///
/// # Errors
///
/// Where it cannot be written or put in its place.
pub fn store(path: &Path, observed: &Observed) -> Result<(), std::io::Error> {
    use atomos_syscall_process::replacement::{Attributes, Existing, replace};
    replace(
        path,
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut file| std::io::Write::write_all(&mut file, text(observed).as_bytes()),
    )
}

/// The sensor `attribute` of `device`.
fn sensor(device: &str, attribute: &str) -> Sensor {
    Sensor {
        device: device.to_owned(),
        attribute: attribute.to_owned(),
    }
}

/// Whether `word` is one: printable ASCII, and something.
fn is_word(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_hardware::edac::{Controller, Counts};
    use atomos_hardware::hwmon::{Mark, Severity};
    use proptest::prelude::*;

    use super::{Loaded, load, read, store, text};
    use crate::observation::{Marked, Observed, Past, Sensor};

    /// A moment with one of each fact the file keeps.
    fn every_fact() -> Observed {
        Observed {
            monitors: ["hwmon0", "hwmon1"].map(str::to_owned).into(),
            sensors: [
                (
                    Sensor {
                        device: "hwmon0".to_owned(),
                        attribute: "temp1_input".to_owned(),
                    },
                    Past {
                        chip: Some("k10temp".to_owned()),
                        label: Some("Package id 0".to_owned()),
                        severity: Severity::Critical,
                        mark: Some(Marked {
                            attribute: "temp1_lcrit".to_owned(),
                            mark: Mark::LowerCritical,
                            reading: -45_500,
                            limit: -40_000,
                        }),
                    },
                ),
                (
                    Sensor {
                        device: "hwmon1".to_owned(),
                        attribute: "in0_alarm".to_owned(),
                    },
                    Past {
                        chip: None,
                        label: None,
                        severity: Severity::Limit,
                        mark: None,
                    },
                ),
            ]
            .into(),
            memory: [(
                "mc0".to_owned(),
                Controller {
                    name: "mc0".to_owned(),
                    counts: Some(Counts {
                        corrected: 3,
                        uncorrected: 1,
                    }),
                    modules: Vec::new(),
                },
            )]
            .into(),
            unread: ["mc1".to_owned()].into(),
        }
    }

    /// Verifies: REQ-OBSERVE-367. Technique: syntax. Oracle: specification.
    /// The file as the watch writes it, one line a fact, read back as the
    /// moment it was; nothing kept is the moment of nothing.
    #[test]
    fn the_moment_kept_is_read_back_as_it_was() {
        let written = text(&every_fact());
        assert_eq!(
            written,
            "monitor hwmon0\nmonitor hwmon1\n\
             mark hwmon0 temp1_input lcrit temp1_lcrit -45500 -40000 k10temp\n\
             label hwmon0 temp1_input Package id 0\n\
             alarm hwmon1 in0_alarm limit\n\
             memory mc0 3 1\nunread mc1\n"
        );
        assert_eq!(read(&written), Some(every_fact()));
        assert_eq!(read(""), Some(Observed::default()));
        assert_eq!(
            read("alarm hwmon2 fan1_alarm critical nct6775\n")
                .map(|observed| observed.sensors.into_values().collect::<Vec<_>>()),
            Some(vec![Past {
                chip: Some("nct6775".to_owned()),
                label: None,
                severity: Severity::Critical,
                mark: None,
            }])
        );
    }

    /// Verifies: REQ-OBSERVE-367. Technique: syntax. Oracle: specification.
    /// Every line that is not one the watch writes makes the whole file
    /// unreadable: an unknown fact, a word too few or too many, an empty or
    /// unprintable word, a severity, a mark or a number that is none.
    #[test]
    fn a_line_the_watch_never_writes_is_no_moment() {
        for refused in [
            "monitors hwmon0",
            "monitor",
            "monitor hwmon0 hwmon1",
            "monitor  hwmon0",
            "monitor hwm\u{f6}n0",
            "monitor hwmon0\t",
            "alarm hwmon1 fan1_alarm",
            "alarm hwmon1 fan1_alarm severe",
            "alarm hwmon1 fan1_alarm critical nct6775 more",
            "mark hwmon0 temp1_input crit temp1_crit 95000",
            "mark hwmon0 temp1_input hot temp1_crit 95000 90000",
            "mark hwmon0 temp1_input crit temp1_crit warm 90000",
            "mark hwmon0 temp1_input crit temp1_crit 95000 cold",
            "mark hwmon0 temp1_input crit temp1_crit 95000 90000 k10temp more",
            // A label of no sensor before it, none, too long, or twice.
            "label hwmon9 fan1_alarm CPU fan",
            "alarm hwmon9 fan1_alarm critical\nlabel hwmon9 fan1_alarm",
            &format!(
                "alarm hwmon9 fan1_alarm critical\nlabel hwmon9 fan1_alarm {} b",
                "a".repeat(63)
            ),
            "alarm hwmon9 fan1_alarm critical\nlabel hwmon9 fan1_alarm a\nlabel hwmon9 fan1_alarm b",
            "memory mc0 3",
            "memory mc0 -3 1",
            "memory mc0 3 one",
            "unread",
        ] {
            assert_eq!(
                read(&format!("monitor hwmon9\n{refused}\n")),
                None,
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-OBSERVE-367. Technique: partition. Oracle: specification.
    /// What a start finds: nothing kept; a moment kept, put there whole; a
    /// file that is no moment; a path that cannot be read as a file.
    #[test]
    fn a_start_finds_nothing_a_moment_or_what_cannot_be_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(super::FILE);
        assert_eq!(load(&path), Loaded::Nothing);
        store(&path, &every_fact()).expect("kept");
        assert_eq!(load(&path), Loaded::Kept(every_fact()));
        let left: Vec<_> = std::fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(
            left,
            [std::ffi::OsString::from(super::FILE)],
            "put in its place"
        );
        std::fs::write(&path, "monitor\n").expect("written");
        assert_eq!(
            load(&path),
            Loaded::Unreadable("it is not what the watch writes".to_owned())
        );
        assert!(matches!(load(directory.path()), Loaded::Unreadable(_)));
        assert!(store(&directory.path().join("none/observed"), &every_fact()).is_err());
    }

    /// A word the watch keeps: of the kernel's names' kind.
    fn any_word() -> impl Strategy<Value = String> {
        "[a-z0-9_]{1,12}"
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-367. Technique: property. Oracle: relation.
        /// Any moment of names the kernel gives, kept and read back, is the
        /// moment it was.
        #[test]
        fn any_moment_kept_is_read_back_as_it_was(
            monitors in proptest::collection::btree_set(any_word(), 0..4),
            alarms in proptest::collection::btree_map(
                (any_word(), any_word()),
                (
                    proptest::option::of(any_word()),
                    proptest::option::of("[!-~]{1,10}( [!-~]{1,10}){0,4}"),
                    any::<bool>(),
                ),
                0..4,
            ),
            marks in proptest::collection::btree_map(
                (any_word(), any_word()),
                (any_word(), 0_usize..3, any::<i64>(), any::<i64>()),
                0..3,
            ),
            memory in proptest::collection::btree_map(any_word(), (any::<u64>(), any::<u64>()), 0..3),
            unread in proptest::collection::btree_set(any_word(), 0..3),
        ) {
            let mut sensors = BTreeMap::new();
            for ((device, attribute), (chip, label, critical)) in alarms {
                sensors.insert(
                    Sensor { device, attribute },
                    Past {
                        chip,
                        label,
                        severity: if critical { Severity::Critical } else { Severity::Limit },
                        mark: None,
                    },
                );
            }
            for ((device, attribute), (marking, mark, reading, limit)) in marks {
                sensors.insert(
                    Sensor { device, attribute },
                    Past {
                        chip: None,
                        label: None,
                        severity: Severity::Critical,
                        mark: Some(Marked { attribute: marking, mark: Mark::ALL[mark], reading, limit }),
                    },
                );
            }
            let observed = Observed {
                monitors,
                sensors,
                memory: memory
                    .into_iter()
                    .map(|(name, (corrected, uncorrected))| {
                        (
                            name.clone(),
                            Controller {
                                name,
                                counts: Some(Counts { corrected, uncorrected }),
                                modules: Vec::new(),
                            },
                        )
                    })
                    .collect(),
                unread: unread.into_iter().collect::<BTreeSet<_>>(),
            };
            prop_assert_eq!(read(&text(&observed)), Some(observed));
        }
    }
}
