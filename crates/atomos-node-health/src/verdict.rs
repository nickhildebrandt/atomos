// SPDX-License-Identifier: Apache-2.0

//! What the watch says, decided from two moments: each sensor that passed
//! a limit since the moment before, at its severity; each that is within
//! its limit again; every sensor within its limits again, once; each rise
//! of a memory controller's counts, corrected errors as a warning and
//! uncorrected ones as critical; and counts that fell, which only a reset
//! does. Nothing at all when nothing changed (decision 0256 §6, roadmap
//! M7.16): a moment is compared with the one before, never with a time.
//!
//! The limits are the kernel's alone -- the driver's alarms and marks, and
//! a count above nought -- and each is judged by the runtime catalogue's
//! check of it, through its evaluator (`atomos_catalogue::runtime::evaluate`,
//! roadmap M7.16 as decision 0302 amended it: the watch's judgements are the
//! catalogue's checks, not a second set; roadmap M0.613 added the last of
//! them): a temperature at an upper mark by `temperature-high`, at
//! its lower critical mark by `temperature-low`, a fan's, a voltage's and a
//! current's alarm and a chassis opened by `fan-alarm`, `voltage-alarm`,
//! `current-alarm` and `intrusion-detected`, any other alarm by
//! `sensor-alarm`, and the memory's counts by `memory-errors-corrected` and
//! `memory-errors-uncorrected`. The entry that judges a sensor past a limit
//! or a count's rise is the one the watch says it as ([`judged`]), with the
//! check's own explanation and remedies in the journal's catalogue: no
//! message of the watch's says what a check says.
//!
//! [`status`] says the verdict in a line, which the program tells systemd
//! (`STATUS=`) and the claims of a test image read back
//! (`health:sensors_within_limits`, `health:memory_errors`), in the
//! catalogue's words ([`SENSORS_WITHIN`], [`MEMORY_NOUGHT`]).

use std::fmt::Write as _;

use atomos_catalogue::runtime::evaluate;
use atomos_catalogue::runtime::health::{MEMORY_NOUGHT, SENSORS_WITHIN};
use atomos_catalogue::runtime::{Exact, Judged, Marked as Reading, Measure};
use atomos_catalogue::status::Verdict;
use atomos_hardware::edac::{Controller, Counts};
use atomos_hardware::hwmon::{self, Mark};
use atomos_journal::Priority;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::node_health::{
    MEMORY_ERROR_COUNTS_READ_AGAIN, MEMORY_ERROR_COUNTS_RESET, MEMORY_ERROR_COUNTS_UNREAD,
    SENSOR_WITHIN_LIMIT, SENSORS_WITHIN_LIMITS,
};

use crate::observation::{Observed, Past, Sensor};

/// The monitor an entry names: `ATOMOS_DEVICE`, `hwmon2`.
pub const DEVICE: FieldName = FieldName::new("ATOMOS_DEVICE");

/// Its chip: `ATOMOS_CHIP`, `nct6775`.
pub const CHIP: FieldName = FieldName::new("ATOMOS_CHIP");

/// The alarm or input: `ATOMOS_ATTRIBUTE`, `fan1_alarm`.
pub const ATTRIBUTE: FieldName = FieldName::new("ATOMOS_ATTRIBUTE");

/// What its driver labels the sensor, where it gives a label:
/// `ATOMOS_LABEL`, `Tctl`.
pub const LABEL: FieldName = FieldName::new("ATOMOS_LABEL");

/// The mark a temperature is at or past: `ATOMOS_MARK`, `temp1_crit`.
pub const MARK: FieldName = FieldName::new("ATOMOS_MARK");

/// The temperature read, in millidegrees Celsius: `ATOMOS_READING`.
pub const READING: FieldName = FieldName::new("ATOMOS_READING");

/// The mark, in millidegrees Celsius: `ATOMOS_LIMIT`.
pub const LIMIT: FieldName = FieldName::new("ATOMOS_LIMIT");

/// The memory controller: `ATOMOS_CONTROLLER`, `mc0`.
pub const CONTROLLER: FieldName = FieldName::new("ATOMOS_CONTROLLER");

/// Its count of corrected errors now: `ATOMOS_CORRECTED`.
pub const CORRECTED: FieldName = FieldName::new("ATOMOS_CORRECTED");

/// Its count of uncorrected errors now: `ATOMOS_UNCORRECTED`.
pub const UNCORRECTED: FieldName = FieldName::new("ATOMOS_UNCORRECTED");

/// By how much the count the entry is about rose: `ATOMOS_ADDED`.
pub const ADDED: FieldName = FieldName::new("ATOMOS_ADDED");

/// A module with errors, its label, its place and its counts, one field
/// each: `ATOMOS_MODULE`.
pub const MODULE: FieldName = FieldName::new("ATOMOS_MODULE");

/// One entry the watch says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// How much it matters.
    pub priority: Priority,
    /// The catalogue's message it is.
    pub message: &'static atomos_catalogue::Entry,
    /// Its text.
    pub text: String,
    /// Its fields.
    pub fields: Vec<Field>,
}

/// Everything that changed from `before` to `now`, in the order it is
/// said: the sensors that passed a limit, those within it again, every
/// sensor within its limits again, then the memory controllers' counts,
/// and each controller whose counts can no longer be read, or can be read
/// again. A monitor that is gone takes its sensors with it, said by nothing here:
/// the kernel says that it went. Every sensor is within its limits again
/// only where one of them came back within its limit, not where the last
/// went with its monitor.
#[must_use]
pub fn changes(before: &Observed, now: &Observed) -> Vec<Said> {
    let mut said = Vec::new();
    for (sensor, past) in &now.sensors {
        if !before.sensors.contains_key(sensor) {
            said.extend(judged(sensor, past).map(|judged| passed(sensor, past, &judged)));
        }
    }
    for (sensor, past) in &before.sensors {
        if !now.sensors.contains_key(sensor) && now.monitors.contains(&sensor.device) {
            said.push(Said {
                priority: Priority::Notice,
                message: &SENSOR_WITHIN_LIMIT,
                text: format!("{} is within its limit again", who(sensor, past)),
                fields: named(sensor, past),
            });
        }
    }
    let back = before
        .sensors
        .keys()
        .any(|sensor| now.monitors.contains(&sensor.device));
    if back && now.sensors.is_empty() {
        said.push(Said {
            priority: Priority::Notice,
            message: &SENSORS_WITHIN_LIMITS,
            text: "every sensor is within its limits again".to_owned(),
            fields: Vec::new(),
        });
    }
    for (name, controller) in &now.memory {
        let Some(counts) = controller.counts else {
            continue;
        };
        let was = before
            .memory
            .get(name)
            .and_then(|controller| controller.counts)
            .unwrap_or_default();
        said.extend(counted(controller, was, counts));
    }
    for name in now.unread.difference(&before.unread) {
        said.push(Said {
            priority: Priority::Warning,
            message: &MEMORY_ERROR_COUNTS_UNREAD,
            text: format!("{name}: its error counts cannot be read"),
            fields: vec![Field::new(CONTROLLER, &Technical(name))],
        });
    }
    for name in before.unread.difference(&now.unread) {
        let Some(counts) = now
            .memory
            .get(name)
            .and_then(|controller| controller.counts)
        else {
            // Gone with its controller.
            continue;
        };
        said.push(Said {
            priority: Priority::Notice,
            message: &MEMORY_ERROR_COUNTS_READ_AGAIN,
            text: format!("{name}: its error counts can be read again"),
            fields: vec![
                Field::new(CONTROLLER, &Technical(name)),
                Field::new(CORRECTED, &counts.corrected),
                Field::new(UNCORRECTED, &counts.uncorrected),
            ],
        });
    }
    said
}

/// Whether a temperature read at `reading` is past its mark `mark`, at
/// `limit` -- both in millidegrees Celsius --, and the verdict it is given
/// where it is; none where it is not past. The mark is the critical mark
/// of the runtime catalogue's check of its way: an upper mark -- the
/// critical one, or the emergency one above it, each where the part is
/// harmed -- `temperature-high`'s ([`evaluate::temperature_high`]), the
/// lower critical mark, too cold, `temperature-low`'s
/// ([`evaluate::temperature_low`]): a fault at or past it, and a mark the
/// catalogue takes for none -- a chip's nought above, below -273 degrees
/// Celsius below -- none.
#[must_use]
pub fn temperature(sensor: &str, mark: Mark, reading: i64, limit: i64) -> Option<Verdict> {
    marked(sensor, mark, Some((reading, limit)))
        .map(|judged| judged.verdict)
        .filter(|verdict| matches!(verdict, Verdict::Warning | Verdict::Fault))
}

/// A temperature at the mark `mark` judged by the catalogue's check of its
/// way, its reading and the mark's limit -- in millidegrees Celsius --,
/// `read`, none where there is none to be had:
/// [`evaluate::temperature_high`] for an upper mark,
/// [`evaluate::temperature_low`] for the lower critical one. None where the
/// check takes the mark for none.
fn marked(sensor: &str, mark: Mark, read: Option<(i64, i64)>) -> Option<Judged> {
    let read = read.map(|(reading, limit)| Reading {
        value: celsius(reading),
        warning: None,
        critical: Some(celsius(limit)),
        alarm: false,
    });
    match mark {
        Mark::Critical | Mark::Emergency => evaluate::temperature_high(sensor, read),
        Mark::LowerCritical => evaluate::temperature_low(sensor, read),
    }
}

/// `millidegrees` Celsius as the exact number of degrees the catalogue
/// judges.
const fn celsius(millidegrees: i64) -> Exact {
    Exact::decimal(millidegrees, 3)
}

/// The verdict on an alarm a monitor's driver raised: by the runtime
/// catalogue's check of the sensor its name is of -- a fan's, a voltage's
/// (`in`), a current's (`curr`), a chassis's intrusion switch, any other's
/// -- of the word the interface's grammar of its name reads it as
/// ([`Severity::word`]).
fn alarm(sensor: &Sensor, past: &Past) -> Judged {
    let named = Some(past.severity.word());
    let subject = who(sensor, past);
    match hwmon::sensor(&sensor.attribute).map(|(kind, _)| kind) {
        Some("fan") => evaluate::fan_alarm(&subject, named),
        Some("in") => evaluate::voltage_alarm(&subject, named),
        Some("curr") => evaluate::current_alarm(&subject, named),
        Some("intrusion") => evaluate::intrusion_detected(&subject, named),
        _ => evaluate::sensor_alarm(&subject, named),
    }
}

/// `sensor`, past a limit as `past` says, judged by the runtime catalogue's
/// check of it -- a temperature at a mark as [`temperature`] judges it, an
/// alarm by the check of its sensor's type -- whose entry is the one the
/// watch says it as. A mark that is judged past no more -- read back from a
/// moment kept by hand -- is unknown, never fine: its check's verdict where
/// its reading is not to be had. None where the check leaves even that
/// unjudged, which the catalogue's checks of temperatures never do.
#[must_use]
pub fn judged(sensor: &Sensor, past: &Past) -> Option<Judged> {
    let Some(mark) = &past.mark else {
        return Some(alarm(sensor, past));
    };
    let subject = who(sensor, past);
    marked(&subject, mark.mark, Some((mark.reading, mark.limit)))
        .filter(|judged| matches!(judged.verdict, Verdict::Warning | Verdict::Fault))
        .or_else(|| marked(&subject, mark.mark, None))
}

/// The priority an entry of the watch is said at by its verdict: a fault
/// critical, anything else a warning.
const fn priority(verdict: Verdict) -> Priority {
    match verdict {
        Verdict::Fault => Priority::Critical,
        Verdict::Fine | Verdict::Notice | Verdict::Warning | Verdict::Unknown => Priority::Warning,
    }
}

/// The entry of `sensor` that passed a limit, `past`, judged so: said as
/// its check's entry, critical where it is judged a fault, and as a warning
/// otherwise.
fn passed(sensor: &Sensor, past: &Past, judged: &Judged) -> Said {
    let verdict = judged.verdict;
    let message = judged.entry;
    let priority = priority(verdict);
    let what = match (&past.mark, verdict) {
        (Some(marked), _) => format!(
            "{}, at or {} its {} of {}",
            Measure::Celsius.said(celsius(marked.reading)),
            if marked.mark == Mark::LowerCritical {
                "below"
            } else {
                "past"
            },
            mark_words(marked.mark),
            Measure::Celsius.said(celsius(marked.limit))
        ),
        (None, critical) => format!(
            "its driver raised {}{}",
            if critical == Verdict::Fault {
                "a critical alarm"
            } else {
                "an alarm"
            },
            limit_words(&sensor.attribute)
                .map_or_else(String::new, |limit| format!(" of its {limit}"))
        ),
    };
    let mut fields = named(sensor, past);
    if let Some(marked) = &past.mark {
        fields.extend([
            Field::new(MARK, &Technical(&marked.attribute)),
            Field::new(READING, &marked.reading),
            Field::new(LIMIT, &marked.limit),
        ]);
    }
    Said {
        priority,
        message,
        text: format!("{}: {what}", who(sensor, past)),
        fields,
    }
}

/// The fields that name `sensor`.
fn named(sensor: &Sensor, past: &Past) -> Vec<Field> {
    let mut fields = vec![Field::new(DEVICE, &Technical(&sensor.device))];
    if let Some(chip) = &past.chip {
        fields.push(Field::new(CHIP, &Technical(chip)));
    }
    fields.push(Field::new(ATTRIBUTE, &Technical(&sensor.attribute)));
    if let Some(label) = &past.label {
        fields.push(Field::new(LABEL, &Technical(label)));
    }
    fields
}

/// The sensor `sensor` is, as a person is told of it -- no monitor's index,
/// no attribute's name (roadmap M7.16, clarity A31-1): its chip's name and
/// the label its driver gives it, `k10temp, Tctl` -- the chip as well, since
/// a label repeats on every chip of a kind, `Composite` on each disk --;
/// else its chip's name and its type and channel in words, `k10temp,
/// temperature 1`.
fn who(sensor: &Sensor, past: &Past) -> String {
    let chip = past.chip.as_deref().unwrap_or("an unnamed chip");
    if let Some(label) = &past.label {
        return format!("{chip}, {label}");
    }
    hwmon::sensor(&sensor.attribute).map_or_else(
        || chip.to_owned(),
        |(kind, channel)| format!("{chip}, {} {channel}", kind_words(kind)),
    )
}

/// A sensor's type, `<type>` of `<type><N>_input`, in words: the
/// interface's names (`Documentation/hwmon/sysfs-interface.rst`) said
/// where they are short of a word, as they are where they are one.
fn kind_words(kind: &str) -> &str {
    match kind {
        "temp" => "temperature",
        "in" => "voltage",
        "curr" => "current",
        "intrusion" => "intrusion switch",
        "pwm" => "fan control",
        other => other,
    }
}

/// A temperature's critical mark, in words.
const fn mark_words(mark: Mark) -> &'static str {
    match mark {
        Mark::Critical => "critical mark",
        Mark::LowerCritical => "lower critical mark",
        Mark::Emergency => "emergency mark",
    }
}

/// The limit an alarm's attribute, `<type><N>_<limit>_alarm`, names, in
/// words: `high mark` of `in0_max_alarm`; none for a sensor's own alarm
/// and a limit the interface names no other way.
fn limit_words(attribute: &str) -> Option<&'static str> {
    let named = attribute.strip_suffix("_alarm")?;
    let (_, limit) = named.split_once('_')?;
    if let Some(mark) = Mark::ALL.into_iter().find(|mark| mark.word() == limit) {
        return Some(mark_words(mark));
    }
    match limit {
        "max" => Some("high mark"),
        "min" => Some("low mark"),
        "cap" => Some("power cap"),
        _ => None,
    }
}

/// What `controller` counted since `was`, now `counts`: each count that
/// rose, said as the entry the runtime catalogue's check of it is, at the
/// priority of its verdict -- uncorrected errors a fault, critical,
/// corrected ones a warning ([`evaluate::memory_errors_uncorrected`],
/// [`evaluate::memory_errors_corrected`]) --, and counts that fell.
fn counted(controller: &Controller, was: Counts, counts: Counts) -> Vec<Said> {
    let mut said = Vec::new();
    let fields = |added: u64| {
        let mut fields = vec![
            Field::new(CONTROLLER, &Technical(&controller.name)),
            Field::new(CORRECTED, &counts.corrected),
            Field::new(UNCORRECTED, &counts.uncorrected),
            Field::new(ADDED, &added),
        ];
        for module in &controller.modules {
            let Some(own) = module.counts.filter(|own| *own != Counts::default()) else {
                continue;
            };
            let mut text = module.label.clone().unwrap_or_else(|| module.name.clone());
            if let Some(location) = &module.location {
                let _ = write!(text, " ({location})");
            }
            let _ = write!(
                text,
                ": {} corrected, {} uncorrected",
                own.corrected, own.uncorrected
            );
            fields.push(Field::new(MODULE, &Technical(&text)));
        }
        fields
    };
    let name = controller.name.as_str();
    for (now, then, judged, kind) in [
        (
            counts.uncorrected,
            was.uncorrected,
            evaluate::memory_errors_uncorrected(name, Some(counts.uncorrected)),
            "uncorrected",
        ),
        (
            counts.corrected,
            was.corrected,
            evaluate::memory_errors_corrected(name, Some(counts.corrected)),
            "corrected",
        ),
    ] {
        if now > then {
            let added = now - then;
            said.push(Said {
                priority: priority(judged.verdict),
                message: judged.entry,
                text: format!(
                    "{}: {added} more {kind} memory {}, {now} in all",
                    controller.name,
                    if added == 1 { "error" } else { "errors" }
                ),
                fields: fields(added),
            });
        }
    }
    if counts.corrected < was.corrected || counts.uncorrected < was.uncorrected {
        said.push(Said {
            priority: Priority::Notice,
            message: &MEMORY_ERROR_COUNTS_RESET,
            text: format!(
                "{}: its error counts were reset, to {} corrected and {} uncorrected",
                controller.name, counts.corrected, counts.uncorrected
            ),
            fields: fields(0),
        });
    }
    said
}

/// The verdict of `now` in a line: how many sensors are past a critical
/// limit -- judged a fault ([`judged`]) -- and how many past another, and
/// how many errors the memory
/// controllers counted and how many cannot be read -- [`SENSORS_WITHIN`]
/// at its start where no sensor is past a critical limit, [`MEMORY_NOUGHT`]
/// at its end where no controller counted an error and none is unread.
#[must_use]
pub fn status(now: &Observed) -> String {
    let critical = now
        .sensors
        .iter()
        .filter(|(sensor, past)| {
            judged(sensor, past).is_some_and(|judged| judged.verdict == Verdict::Fault)
        })
        .count();
    let other = now.sensors.len() - critical;
    let mut line = match critical {
        0 => SENSORS_WITHIN.to_owned(),
        1 => "1 sensor past a critical limit,".to_owned(),
        _ => format!("{critical} sensors past a critical limit,"),
    };
    match other {
        0 => line.push_str(" none past another"),
        _ => {
            let _ = write!(line, " {other} past another");
        }
    }
    let total = now
        .memory
        .values()
        .filter_map(|controller| controller.counts)
        .fold(Counts::default(), |sum, counts| Counts {
            corrected: sum.corrected.saturating_add(counts.corrected),
            uncorrected: sum.uncorrected.saturating_add(counts.uncorrected),
        });
    let unread = now.unread.len();
    if total == Counts::default() && unread == 0 {
        line.push_str(MEMORY_NOUGHT);
    } else if total == Counts::default() {
        let _ = write!(line, "; {}", controllers_unread(unread));
    } else {
        let _ = write!(
            line,
            "; {} corrected and {} uncorrected memory errors counted",
            total.corrected, total.uncorrected
        );
        if unread > 0 {
            let _ = write!(line, ", {}", controllers_unread(unread));
        }
    }
    line
}

/// `unread` memory controllers, said as unread.
fn controllers_unread(unread: usize) -> String {
    match unread {
        1 => "1 memory controller unread".to_owned(),
        _ => format!("{unread} memory controllers unread"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_hardware::edac::{Controller, Counts, Module};
    use atomos_hardware::hwmon::{Mark, Severity};
    use atomos_journal::Priority;
    use proptest::prelude::*;

    use super::{MEMORY_NOUGHT, SENSORS_WITHIN, Said, changes, status};
    use crate::observation::{Marked, Observed, Past, Sensor};

    /// The sensor `attribute` of `device`.
    fn sensor(device: &str, attribute: &str) -> Sensor {
        Sensor {
            device: device.to_owned(),
            attribute: attribute.to_owned(),
        }
    }

    /// A moment of the monitors `hwmon0` to `hwmon2` with `past` past.
    fn sensors(past: &[(Sensor, Past)]) -> Observed {
        Observed {
            monitors: ["hwmon0", "hwmon1", "hwmon2"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            sensors: past.iter().cloned().collect(),
            memory: BTreeMap::new(),
            unread: BTreeSet::new(),
        }
    }

    /// An alarm of `severity` raised on the chip `chip`.
    fn alarm(chip: Option<&str>, severity: Severity) -> Past {
        Past {
            chip: chip.map(str::to_owned),
            label: None,
            severity,
            mark: None,
        }
    }

    /// A moment of the controller `mc0` counting `counts`, its module
    /// `DIMM_A1` all of them, its rank `rank2` -- no label, no place -- one
    /// corrected error once any is counted, and `dimm1` none.
    fn memory(counts: Counts) -> Observed {
        Observed {
            memory: [(
                "mc0".to_owned(),
                Controller {
                    name: "mc0".to_owned(),
                    counts: Some(counts),
                    modules: vec![
                        Module {
                            name: "dimm0".to_owned(),
                            label: Some("DIMM_A1".to_owned()),
                            location: Some("channel 0 slot 0".to_owned()),
                            counts: Some(counts),
                        },
                        Module {
                            name: "dimm1".to_owned(),
                            label: None,
                            location: None,
                            counts: Some(Counts::default()),
                        },
                        Module {
                            name: "rank2".to_owned(),
                            label: None,
                            location: None,
                            counts: (counts != Counts::default()).then_some(Counts {
                                corrected: 1,
                                uncorrected: 0,
                            }),
                        },
                    ],
                },
            )]
            .into(),
            ..Observed::default()
        }
    }

    /// What `said` is, in short: its priority, its message's name and its
    /// text.
    fn short(said: &[Said]) -> Vec<(Priority, &'static str, String)> {
        said.iter()
            .map(|said| (said.priority, said.message.id, said.text.clone()))
            .collect()
    }

    /// Verifies: REQ-OBSERVE-1, REQ-OBSERVE-2. Technique: state-transition. Oracle: specification.
    /// Every transition of a sensor -- within to past a critical limit, to
    /// past another, past to within -- said once at its level, with the
    /// monitor, the chip, the attribute and the label as fields, its text
    /// naming the sensor by its label, else by its chip, type and channel,
    /// the temperatures in degrees Celsius; every sensor within again said
    /// once more; nothing for a moment like the one before.
    #[test]
    fn each_sensor_s_change_is_said_once_at_its_level() {
        let fan = sensor("hwmon1", "fan1_alarm");
        let voltage = sensor("hwmon1", "in0_max_alarm");
        let processor = sensor("hwmon0", "temp1_input");
        let hot = Past {
            chip: Some("k10temp".to_owned()),
            label: Some("Tctl".to_owned()),
            severity: Severity::Critical,
            mark: Some(Marked {
                attribute: "temp1_crit".to_owned(),
                mark: Mark::Critical,
                reading: 95_000,
                limit: 90_000,
            }),
        };
        let within = sensors(&[]);
        let past = sensors(&[
            (fan.clone(), alarm(Some("nct6775"), Severity::Critical)),
            (voltage.clone(), alarm(None, Severity::Limit)),
            (processor.clone(), hot.clone()),
        ]);
        let said = changes(&within, &past);
        assert_eq!(
            short(&said),
            [
                (
                    Priority::Critical,
                    "temperature-high",
                    "k10temp, Tctl: 95 degrees Celsius, at or past its critical mark of 90 degrees Celsius"
                        .to_owned()
                ),
                (
                    Priority::Critical,
                    "fan-alarm",
                    "nct6775, fan 1: its driver raised a critical alarm".to_owned()
                ),
                (
                    Priority::Warning,
                    "voltage-alarm",
                    "an unnamed chip, voltage 0: its driver raised an alarm of its high mark"
                        .to_owned()
                ),
            ]
        );
        let fields: Vec<(&str, &str)> = said[0]
            .fields
            .iter()
            .map(|field| (field.name().word(), field.value()))
            .collect();
        assert_eq!(
            fields,
            [
                ("ATOMOS_DEVICE", "hwmon0"),
                ("ATOMOS_CHIP", "k10temp"),
                ("ATOMOS_ATTRIBUTE", "temp1_input"),
                ("ATOMOS_LABEL", "Tctl"),
                ("ATOMOS_MARK", "temp1_crit"),
                ("ATOMOS_READING", "95000"),
                ("ATOMOS_LIMIT", "90000"),
            ]
        );
        assert_eq!(changes(&past, &past).len(), 0, "nothing changed");
        // The voltage back, then everything.
        let fan_alone = sensors(&[
            (fan.clone(), alarm(Some("nct6775"), Severity::Critical)),
            (processor.clone(), hot),
        ]);
        assert_eq!(
            short(&changes(&past, &fan_alone)),
            [(
                Priority::Notice,
                "sensor-within-limit",
                "an unnamed chip, voltage 0 is within its limit again".to_owned()
            )]
        );
        let back = changes(&fan_alone, &within);
        assert_eq!(
            short(&back),
            [
                (
                    Priority::Notice,
                    "sensor-within-limit",
                    "k10temp, Tctl is within its limit again".to_owned()
                ),
                (
                    Priority::Notice,
                    "sensor-within-limit",
                    "nct6775, fan 1 is within its limit again".to_owned()
                ),
                (
                    Priority::Notice,
                    "sensors-within-limits",
                    "every sensor is within its limits again".to_owned()
                ),
            ]
        );
    }

    /// Verifies: REQ-OBSERVE-1. Technique: partition. Oracle: specification.
    /// A temperature at a lower mark is below it, one at an emergency mark
    /// past it; a monitor that is gone takes its sensors with it unsaid.
    #[test]
    fn a_lower_mark_is_passed_below_and_a_monitor_gone_is_said_by_nothing() {
        let cold = sensor("hwmon2", "temp3_input");
        let marked = |mark, attribute: &str, reading, limit| Past {
            chip: Some("drivetemp".to_owned()),
            label: None,
            severity: Severity::Critical,
            mark: Some(Marked {
                attribute: attribute.to_owned(),
                mark,
                reading,
                limit,
            }),
        };
        let frozen = sensors(&[(
            cold.clone(),
            marked(Mark::LowerCritical, "temp3_lcrit", -45_500, -40_000),
        )]);
        let said = changes(&sensors(&[]), &frozen);
        assert_eq!(
            said[0].text,
            "drivetemp, temperature 3: -45.5 degrees Celsius, at or below its lower critical mark of -40 degrees Celsius"
        );
        let burning = sensors(&[(
            cold.clone(),
            marked(Mark::Emergency, "temp3_emergency", 120_000, 110_000),
        )]);
        assert!(
            changes(&sensors(&[]), &burning)[0]
                .text
                .ends_with("at or past its emergency mark of 110 degrees Celsius")
        );
        let gone = Observed {
            monitors: BTreeSet::new(),
            ..Observed::default()
        };
        // Nothing came back within its limit: nothing is said.
        assert_eq!(changes(&frozen, &gone).len(), 0);
    }

    /// Verifies: REQ-OBSERVE-1. Technique: decision-table. Oracle:
    /// specification -- the interface's names
    /// (`Documentation/hwmon/sysfs-interface.rst`) and clarity A31-1.
    /// Each sensor an alarm is of named in words -- no monitor's index, no
    /// attribute's name --, and the limit an alarm names said; a sensor the
    /// interface names no way the watch reads, read back from a moment kept
    /// by hand, named by its chip alone.
    #[test]
    fn a_sensor_is_named_in_words_without_its_index_or_attribute() {
        for (attribute, severity, text) in [
            (
                "curr1_lcrit_alarm",
                Severity::Critical,
                "nct6775, current 1: its driver raised a critical alarm of its lower critical mark",
            ),
            (
                "intrusion0_alarm",
                Severity::Limit,
                "nct6775, intrusion switch 0: its driver raised an alarm",
            ),
            (
                "pwm2_alarm",
                Severity::Limit,
                "nct6775, fan control 2: its driver raised an alarm",
            ),
            (
                "power1_cap_alarm",
                Severity::Limit,
                "nct6775, power 1: its driver raised an alarm of its power cap",
            ),
            (
                "temp4_min_alarm",
                Severity::Limit,
                "nct6775, temperature 4: its driver raised an alarm of its low mark",
            ),
            (
                "humidity1_rated_alarm",
                Severity::Limit,
                "nct6775, humidity 1: its driver raised an alarm",
            ),
            (
                "beeping",
                Severity::Limit,
                "nct6775: its driver raised an alarm",
            ),
        ] {
            let said = changes(
                &sensors(&[]),
                &sensors(&[(
                    sensor("hwmon1", attribute),
                    alarm(Some("nct6775"), severity),
                )]),
            );
            assert_eq!(said[0].text, text, "{attribute}");
            assert!(!said[0].text.contains("hwmon"), "{attribute}");
            assert!(!said[0].text.contains(attribute), "{attribute}");
        }
    }

    /// Verifies: REQ-OBSERVE-1, REQ-OBSERVE-372. Technique: boundary. Oracle: specification
    /// -- the runtime catalogue's check `temperature-high`
    /// (docs/warnings/runtime/temperature-high.md).
    /// A temperature at an upper mark is judged by the catalogue's check:
    /// a fault at its critical or emergency mark, nothing a millidegree
    /// below it, and nothing at a mark below the 1 degree the catalogue
    /// takes as the least mark -- a chip that states nought states none --,
    /// where the mark's own rule alone would say past; the lower mark by
    /// `temperature-low`: a fault at or below it. An alarm is judged by the
    /// catalogue's check of its sensor's type, of the interface's grammar's
    /// word: a critical one a fault, a limit a warning.
    #[test]
    fn a_temperature_is_judged_by_the_catalogue_s_check_of_its_marks() {
        use atomos_catalogue::status::Verdict;

        use super::{judged, temperature};

        for mark in [Mark::Critical, Mark::Emergency] {
            assert_eq!(
                temperature("temp1_input", mark, 90_000, 90_000),
                Some(Verdict::Fault)
            );
            assert_eq!(temperature("temp1_input", mark, 89_999, 90_000), None);
            assert_eq!(
                temperature("temp1_input", mark, 1_000, 1_000),
                Some(Verdict::Fault)
            );
            assert!(mark.passed(30_000, 999), "the mark's rule alone");
            assert_eq!(temperature("temp1_input", mark, 30_000, 999), None);
            assert_eq!(temperature("temp1_input", mark, 30_000, 0), None);
        }
        assert_eq!(
            temperature("temp3_input", Mark::LowerCritical, -40_000, -40_000),
            Some(Verdict::Fault)
        );
        assert_eq!(
            temperature("temp3_input", Mark::LowerCritical, -39_999, -40_000),
            None
        );
        for attribute in [
            "fan1_alarm",
            "in0_alarm",
            "curr1_alarm",
            "intrusion0_alarm",
            "temp1_alarm",
            "beeping",
        ] {
            let raised = sensor("hwmon1", attribute);
            assert_eq!(
                judged(&raised, &alarm(None, Severity::Critical)).map(|judged| judged.verdict),
                Some(Verdict::Fault),
                "{attribute}"
            );
            assert_eq!(
                judged(&raised, &alarm(None, Severity::Limit)).map(|judged| judged.verdict),
                Some(Verdict::Warning),
                "{attribute}"
            );
        }
        // A mark kept by hand that is judged past no more is unknown.
        let cool = Past {
            chip: None,
            label: None,
            severity: Severity::Critical,
            mark: Some(Marked {
                attribute: "temp1_crit".to_owned(),
                mark: Mark::Critical,
                reading: 30_000,
                limit: 0,
            }),
        };
        let unknown = judged(&sensor("hwmon0", "temp1_input"), &cool);
        assert_eq!(
            unknown.map(|judged| (judged.entry.id, judged.verdict)),
            Some(("temperature-high", Verdict::Unknown))
        );
        let thawed = Past {
            mark: Some(Marked {
                attribute: "temp1_lcrit".to_owned(),
                mark: Mark::LowerCritical,
                reading: 30_000,
                limit: 0,
            }),
            ..cool
        };
        let unknown = judged(&sensor("hwmon0", "temp1_input"), &thawed);
        assert_eq!(
            unknown.map(|judged| (judged.entry.id, judged.verdict)),
            Some(("temperature-low", Verdict::Unknown))
        );
    }

    /// Verifies: REQ-OBSERVE-7. Technique: decision-table. Oracle:
    /// specification -- the claims' words (`health:sensors_within_limits`,
    /// `health:memory_errors`, docs/modules/health.md).
    /// What the claims read of the verdict, in the catalogue's words: a
    /// sensor past a high mark is the journal's warning and leaves both
    /// holding; a fan's alarm breaks the sensors' and leaves the memory's;
    /// a counted memory error breaks the memory's and leaves the sensors'.
    #[test]
    fn the_claims_hold_or_break_by_the_catalogue_s_words_of_the_verdict() {
        let raised = |attribute: &str, severity| {
            sensors(&[(
                sensor("hwmon1", attribute),
                alarm(Some("nct6775"), severity),
            )])
        };
        let high = raised("temp1_max_alarm", Severity::Limit);
        let fan = raised("fan1_alarm", Severity::Critical);
        let counted = memory(Counts {
            corrected: 1,
            uncorrected: 0,
        });
        let within = |now: &Observed| status(now).starts_with(SENSORS_WITHIN);
        let nought = |now: &Observed| status(now).ends_with(MEMORY_NOUGHT);
        for now in [Observed::default(), high, counted.clone()] {
            assert!(within(&now), "{}", status(&now));
        }
        assert!(!within(&fan));
        for now in [Observed::default(), fan] {
            assert!(nought(&now), "{}", status(&now));
        }
        assert!(!nought(&counted));
    }

    /// Verifies: REQ-OBSERVE-3. Technique: state-transition. Oracle: specification.
    /// A controller's counts at the start and each rise -- corrected as a
    /// warning, uncorrected as critical, both at once -- said once with the
    /// modules that hold errors; a fall said as a reset; the same counts
    /// again said by nothing.
    #[test]
    fn each_rise_of_a_memory_count_is_said_once_at_its_level() {
        let none = Observed::default();
        let corrected = memory(Counts {
            corrected: 1,
            uncorrected: 0,
        });
        let said = changes(&none, &corrected);
        assert_eq!(
            short(&said),
            [(
                Priority::Warning,
                "memory-errors-corrected",
                "mc0: 1 more corrected memory error, 1 in all".to_owned()
            )]
        );
        let fields: Vec<(&str, &str)> = said[0]
            .fields
            .iter()
            .map(|field| (field.name().word(), field.value()))
            .collect();
        assert_eq!(
            fields,
            [
                ("ATOMOS_CONTROLLER", "mc0"),
                ("ATOMOS_CORRECTED", "1"),
                ("ATOMOS_UNCORRECTED", "0"),
                ("ATOMOS_ADDED", "1"),
                (
                    "ATOMOS_MODULE",
                    "DIMM_A1 (channel 0 slot 0): 1 corrected, 0 uncorrected"
                ),
                ("ATOMOS_MODULE", "rank2: 1 corrected, 0 uncorrected"),
            ]
        );
        assert_eq!(changes(&corrected, &corrected).len(), 0);
        let both = memory(Counts {
            corrected: 4,
            uncorrected: 2,
        });
        assert_eq!(
            short(&changes(&corrected, &both)),
            [
                (
                    Priority::Critical,
                    "memory-errors-uncorrected",
                    "mc0: 2 more uncorrected memory errors, 2 in all".to_owned()
                ),
                (
                    Priority::Warning,
                    "memory-errors-corrected",
                    "mc0: 3 more corrected memory errors, 4 in all".to_owned()
                ),
            ]
        );
        assert_eq!(
            short(&changes(&both, &memory(Counts::default()))),
            [(
                Priority::Notice,
                "memory-error-counts-reset",
                "mc0: its error counts were reset, to 0 corrected and 0 uncorrected".to_owned()
            )]
        );
        // A controller whose counts are not known says nothing.
        let mut unknown = memory(Counts::default());
        if let Some(controller) = unknown.memory.get_mut("mc0") {
            controller.counts = None;
        }
        assert_eq!(changes(&none, &unknown).len(), 0);
    }

    /// Verifies: REQ-OBSERVE-7. Technique: partition. Oracle: specification.
    /// The verdict's line for each class of moment: all well; past
    /// another limit alone; past a critical one, once and more; errors
    /// counted -- the verdicts the claims read at its start and its end.
    #[test]
    fn the_verdict_says_how_many_sensors_are_past_and_how_many_errors_were_counted() {
        assert_eq!(
            status(&Observed::default()),
            "No sensor past a critical limit, none past another; no memory error counted"
        );
        let warm = sensors(&[(
            sensor("hwmon0", "temp1_max_alarm"),
            alarm(None, Severity::Limit),
        )]);
        let line = status(&warm);
        assert_eq!(
            line,
            "No sensor past a critical limit, 1 past another; no memory error counted"
        );
        assert!(line.starts_with(SENSORS_WITHIN) && line.ends_with(MEMORY_NOUGHT));
        let one = sensors(&[(
            sensor("hwmon1", "fan1_alarm"),
            alarm(None, Severity::Critical),
        )]);
        assert!(status(&one).starts_with("1 sensor past a critical limit, none past another"));
        let two = sensors(&[
            (
                sensor("hwmon1", "fan1_alarm"),
                alarm(None, Severity::Critical),
            ),
            (
                sensor("hwmon1", "fan2_alarm"),
                alarm(None, Severity::Critical),
            ),
        ]);
        assert!(status(&two).starts_with("2 sensors past a critical limit,"));
        let counted = status(&memory(Counts {
            corrected: 3,
            uncorrected: 1,
        }));
        assert!(
            counted.ends_with("; 3 corrected and 1 uncorrected memory errors counted"),
            "{counted}"
        );
    }

    /// Verifies: REQ-OBSERVE-368, REQ-OBSERVE-7. Technique: partition. Oracle: specification.
    /// A controller whose counts cannot be read is never counted as none:
    /// the verdict names it unread, alone or beside the errors counted, and
    /// no longer ends as the claim on the memory's errors reads it.
    #[test]
    fn a_controller_unread_is_named_and_never_nought() {
        let mut alone = Observed::default();
        alone.unread.insert("mc1".to_owned());
        let line = status(&alone);
        assert_eq!(
            line,
            "No sensor past a critical limit, none past another; 1 memory controller unread"
        );
        assert!(!line.contains(MEMORY_NOUGHT));
        alone.unread.insert("mc2".to_owned());
        assert!(status(&alone).ends_with("; 2 memory controllers unread"));
        let mut beside = memory(Counts {
            corrected: 2,
            uncorrected: 0,
        });
        beside.unread.insert("mc0".to_owned());
        assert!(
            status(&beside).ends_with(
                "; 2 corrected and 0 uncorrected memory errors counted, 1 memory controller unread"
            ),
            "{}",
            status(&beside)
        );
    }

    /// Verifies: REQ-OBSERVE-368. Technique: state-transition. Oracle: specification.
    /// Each transition of a controller's counts between read and unread,
    /// said once: read to unread, a warning that names it; unread to read,
    /// a notice with its counts, and a rise since it was last read said
    /// beside it; unread to gone, nothing; unread and still unread, nothing.
    #[test]
    fn a_controller_unread_is_said_once_and_its_return_too() {
        let read = memory(Counts {
            corrected: 2,
            uncorrected: 0,
        });
        let mut unread = read.clone();
        unread.unread.insert("mc0".to_owned());
        assert_eq!(
            short(&changes(&read, &unread)),
            [(
                Priority::Warning,
                "memory-error-counts-unread",
                "mc0: its error counts cannot be read".to_owned()
            )]
        );
        assert_eq!(changes(&unread, &unread).len(), 0);
        let again = memory(Counts {
            corrected: 3,
            uncorrected: 0,
        });
        let said = changes(&unread, &again);
        assert_eq!(
            short(&said),
            [
                (
                    Priority::Warning,
                    "memory-errors-corrected",
                    "mc0: 1 more corrected memory error, 3 in all".to_owned()
                ),
                (
                    Priority::Notice,
                    "memory-error-counts-read-again",
                    "mc0: its error counts can be read again".to_owned()
                ),
            ]
        );
        let fields: Vec<(&str, &str)> = said[1]
            .fields
            .iter()
            .map(|field| (field.name().word(), field.value()))
            .collect();
        assert_eq!(
            fields,
            [
                ("ATOMOS_CONTROLLER", "mc0"),
                ("ATOMOS_CORRECTED", "3"),
                ("ATOMOS_UNCORRECTED", "0")
            ]
        );
        assert_eq!(changes(&unread, &Observed::default()).len(), 0);
    }

    /// A sensor of a small set, so that sequences meet again.
    fn any_sensor() -> impl Strategy<Value = (Sensor, Past)> {
        (0_usize..3, 0_usize..3, any::<bool>()).prop_map(|(device, attribute, critical)| {
            (
                sensor(
                    &format!("hwmon{device}"),
                    ["fan1_alarm", "in0_alarm", "temp1_input"][attribute],
                ),
                alarm(
                    None,
                    if critical {
                        Severity::Critical
                    } else {
                        Severity::Limit
                    },
                ),
            )
        })
    }

    /// The chips and labels of the fixtures' machines and of the drivers
    /// the watch meets most, and none: a chip without a name, a sensor
    /// without a label.
    const CHIPS: [Option<&str>; 7] = [
        Some("k10temp"),
        Some("nct6775"),
        Some("drivetemp"),
        Some("coretemp"),
        Some("amdgpu"),
        Some("nvme"),
        None,
    ];
    const LABELS: [Option<&str>; 6] = [
        Some("Tctl"),
        Some("Composite"),
        Some("Core 0"),
        Some("Package id 0"),
        Some("edge"),
        None,
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-1; clarity A31-1; review onecatalogue 1,
        /// finding 5. Technique: property. Oracle: specification.
        /// A temperature past any of its marks, of any fixture chip, any
        /// monitor's index and channel, is said naming its sensor by its
        /// chip and its label -- else by its chip and its channel in words
        /// -- and both temperatures with their unit, by the catalogue's own
        /// words of a degree; never by the monitor's index or an attribute's
        /// name, which stay in its fields.
        #[test]
        fn a_temperature_is_said_by_its_sensor_s_label_and_both_degrees_with_their_unit(
            chip in 0..CHIPS.len(),
            label in 0..LABELS.len(),
            index in 0_u32..64,
            channel in 1_u32..16,
            mark in 0_usize..3,
            limit in 1_000_i64..120_000,
            past in 0_i64..30_000,
        ) {
            use atomos_catalogue::runtime::{Exact, Measure};

            let (chip, label) = (CHIPS[chip], LABELS[label]);
            let mark = [Mark::Critical, Mark::Emergency, Mark::LowerCritical][mark];
            let (reading, limit) = if mark == Mark::LowerCritical {
                (-limit / 2 - past, -limit / 2)
            } else {
                (limit + past, limit)
            };
            let device = format!("hwmon{index}");
            let input = format!("temp{channel}_input");
            let marked = format!("temp{channel}_{}", mark.word());
            let hot = Past {
                chip: chip.map(str::to_owned),
                label: label.map(str::to_owned),
                severity: Severity::Critical,
                mark: Some(Marked {
                    attribute: marked.clone(),
                    mark,
                    reading,
                    limit,
                }),
            };
            let said = changes(&sensors(&[]), &{
                let mut now = sensors(&[]);
                now.monitors.insert(device.clone());
                now.sensors.insert(sensor(&device, &input), hot);
                now
            });
            prop_assert_eq!(said.len(), 1);
            let text = &said[0].text;
            let named = chip.unwrap_or("an unnamed chip");
            match label {
                Some(label) => prop_assert!(
                    text.starts_with(&format!("{named}, {label}: ")),
                    "{}",
                    text
                ),
                None => prop_assert!(
                    text.starts_with(&format!("{named}, temperature {channel}: ")),
                    "{}",
                    text
                ),
            }
            for degrees in [reading, limit] {
                let words = Measure::Celsius.said(Exact::decimal(degrees, 3));
                prop_assert!(words.ends_with(" degrees Celsius"), "{}", words);
                prop_assert!(text.contains(&words), "{} lacks {}", text, words);
            }
            prop_assert!(!text.contains("hwmon"), "{}", text);
            prop_assert!(!text.contains(&input) && !text.contains(&marked), "{}", text);
            let fields: Vec<(&str, &str)> =
                said[0].fields.iter().map(|field| (field.name().word(), field.value())).collect();
            prop_assert!(fields.contains(&("ATOMOS_DEVICE", device.as_str())));
            prop_assert!(fields.contains(&("ATOMOS_ATTRIBUTE", input.as_str())));
            prop_assert!(fields.contains(&("ATOMOS_MARK", marked.as_str())));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-1, REQ-OBSERVE-2, REQ-OBSERVE-3. Technique: property. Oracle: relation.
        /// Over any sequence of moments, of any of the monitors present,
        /// each step says exactly the set difference of its sensors -- each
        /// that came, each that went on a monitor still there, none that
        /// went with its monitor -- the return of every sensor once where
        /// the set empties and one came back, and each rise of a count once
        /// by its rise; nothing where the moment is the one before.
        #[test]
        fn every_change_of_any_sequence_is_said_exactly_once(
            moments in proptest::collection::vec(
                (
                    proptest::collection::btree_map(
                        any_sensor().prop_map(|(sensor, _)| sensor),
                        any_sensor().prop_map(|(_, past)| past),
                        0..5,
                    ),
                    0_u64..4,
                    0_u64..4,
                    0_u8..8,
                ),
                1..12,
            )
        ) {
            let mut before = Observed::default();
            for (past, corrected, uncorrected, present) in moments {
                let mut now = memory(Counts { corrected, uncorrected });
                now.monitors = (0..3)
                    .filter(|monitor| present & (1 << monitor) != 0)
                    .map(|monitor| format!("hwmon{monitor}"))
                    .collect();
                now.sensors = past
                    .into_iter()
                    .filter(|(sensor, _)| now.monitors.contains(&sensor.device))
                    .collect();
                let said = changes(&before, &now);
                let came = now.sensors.keys().filter(|key| !before.sensors.contains_key(*key)).count();
                let went = before
                    .sensors
                    .keys()
                    .filter(|key| !now.sensors.contains_key(*key) && now.monitors.contains(&key.device))
                    .count();
                let name = |message: &str| said.iter().filter(|said| said.message.id == message).count();
                let judged: usize = [
                    "temperature-high",
                    "temperature-low",
                    "fan-alarm",
                    "voltage-alarm",
                    "current-alarm",
                    "intrusion-detected",
                    "sensor-alarm",
                ]
                .into_iter()
                .map(name)
                .sum();
                prop_assert_eq!(judged, came);
                prop_assert_eq!(name("sensor-within-limit"), went);
                prop_assert_eq!(
                    name("sensors-within-limits"),
                    usize::from(went > 0 && now.sensors.is_empty())
                );
                let was = before.memory.get("mc0").and_then(|controller| controller.counts).unwrap_or_default();
                prop_assert_eq!(name("memory-errors-corrected"), usize::from(corrected > was.corrected));
                prop_assert_eq!(name("memory-errors-uncorrected"), usize::from(uncorrected > was.uncorrected));
                prop_assert_eq!(
                    name("memory-error-counts-reset"),
                    usize::from(corrected < was.corrected || uncorrected < was.uncorrected)
                );
                prop_assert_eq!(changes(&now, &now).len(), 0);
                before = now;
            }
        }
    }
}
