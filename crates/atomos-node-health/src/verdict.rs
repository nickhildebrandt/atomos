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
//! a count above nought -- and each sensor's is judged in the runtime
//! catalogue's verdicts ([`judged`]): a temperature at an upper mark by
//! the catalogue's own check, `temperature-high`, through its evaluator
//! (`atomos_catalogue::runtime::evaluate`, roadmap M7.16 as decision 0302
//! amended it: the watch's judgements are the catalogue's checks, not a
//! second set). What the catalogue has no entry for yet -- a fan's,
//! a voltage's, a current's alarm, a chassis opened, a temperature's own
//! alarm, its lower mark, the memory's counts -- the watch still judges
//! itself, in the same verdicts, until those entries are added
//! (05-onecatalogue) and it calls their evaluators too.
//!
//! [`status`] says the verdict in a line, which the program tells systemd
//! (`STATUS=`) and the claims of a test image read back
//! (`health:sensors_within_limits`, `health:memory_errors`), in the
//! catalogue's words ([`SENSORS_WITHIN`], [`MEMORY_NOUGHT`]).

use std::fmt::Write as _;

use atomos_catalogue::runtime::evaluate;
use atomos_catalogue::runtime::health::{MEMORY_NOUGHT, SENSORS_WITHIN};
use atomos_catalogue::runtime::{Exact, Marked as Reading};
use atomos_catalogue::status::Verdict;
use atomos_hardware::edac::{Controller, Counts};
use atomos_hardware::hwmon::{Mark, Severity};
use atomos_journal::Priority;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::Message;
use atomos_journal::message::node_health::{
    MEMORY_ERROR_COUNTS_READ_AGAIN, MEMORY_ERROR_COUNTS_RESET, MEMORY_ERROR_COUNTS_UNREAD,
    MEMORY_ERRORS_CORRECTED, MEMORY_ERRORS_UNCORRECTED, SENSOR_PAST_CRITICAL_LIMIT,
    SENSOR_PAST_LIMIT, SENSOR_WITHIN_LIMIT, SENSORS_WITHIN_LIMITS,
};

use crate::observation::{Observed, Past, Sensor};

/// The monitor an entry names: `ATOMOS_DEVICE`, `hwmon2`.
pub const DEVICE: FieldName = FieldName::new("ATOMOS_DEVICE");

/// Its chip: `ATOMOS_CHIP`, `nct6775`.
pub const CHIP: FieldName = FieldName::new("ATOMOS_CHIP");

/// The alarm or input: `ATOMOS_ATTRIBUTE`, `fan1_alarm`.
pub const ATTRIBUTE: FieldName = FieldName::new("ATOMOS_ATTRIBUTE");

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
    pub message: &'static Message,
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
            said.push(passed(sensor, past));
        }
    }
    for (sensor, past) in &before.sensors {
        if !now.sensors.contains_key(sensor) && now.monitors.contains(&sensor.device) {
            said.push(Said {
                priority: Priority::Notice,
                message: &SENSOR_WITHIN_LIMIT,
                text: format!(
                    "{}: {} is within its limit again",
                    who(sensor, past),
                    sensor.attribute
                ),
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
/// where it is; none where it is not past. An upper mark -- the critical
/// one, or the emergency one above it, each where the part is harmed -- is
/// judged by the runtime catalogue's check `temperature-high`, the mark
/// its critical mark ([`evaluate::temperature_high`]): a fault at or past
/// it, and a mark below the least the catalogue takes, a chip's nought,
/// none. The lower critical mark, too cold, which no entry of the
/// catalogue judges yet, the watch judges itself: a fault at or below it.
#[must_use]
pub fn temperature(sensor: &str, mark: Mark, reading: i64, limit: i64) -> Option<Verdict> {
    match mark {
        Mark::Critical | Mark::Emergency => {
            let read = Reading {
                value: celsius(reading),
                high: None,
                critical: Some(celsius(limit)),
                alarm: false,
            };
            evaluate::temperature_high(sensor, Some(read))
                .map(|judged| judged.verdict)
                .filter(|verdict| matches!(verdict, Verdict::Warning | Verdict::Fault))
        }
        Mark::LowerCritical => mark.passed(reading, limit).then_some(Verdict::Fault),
    }
}

/// `millidegrees` Celsius as the exact number of degrees the catalogue
/// judges.
const fn celsius(millidegrees: i64) -> Exact {
    Exact::decimal(millidegrees, 3)
}

/// The verdict on an alarm a monitor's driver raised, by the interface's
/// grammar of its name ([`Severity`]): a critical mark's, a fan's or a
/// temperature's own a fault, any other a warning. The watch's own
/// judgement, in the catalogue's verdicts, of what no entry of the
/// catalogue holds yet -- the alarm says no reading for `temperature-high`
/// to judge --, until 05-onecatalogue adds those entries.
const fn alarm(severity: Severity) -> Verdict {
    match severity {
        Severity::Critical => Verdict::Fault,
        Severity::Limit => Verdict::Warning,
    }
}

/// The verdict on `sensor`, past a limit as `past` says: a temperature at
/// a mark as [`temperature`] judges it, an alarm as `alarm` does. A mark
/// that is judged past no more -- read back from a moment kept by hand --
/// is unknown, never fine.
#[must_use]
pub fn judged(sensor: &Sensor, past: &Past) -> Verdict {
    match &past.mark {
        Some(marked) => temperature(&sensor.attribute, marked.mark, marked.reading, marked.limit)
            .unwrap_or(Verdict::Unknown),
        None => alarm(past.severity),
    }
}

/// The entry of `sensor` that passed a limit, `past`: said as critical
/// where it is judged a fault, and as a warning otherwise.
fn passed(sensor: &Sensor, past: &Past) -> Said {
    let verdict = judged(sensor, past);
    let (priority, message) = match verdict {
        Verdict::Fault => (Priority::Critical, &SENSOR_PAST_CRITICAL_LIMIT),
        Verdict::Fine | Verdict::Notice | Verdict::Warning | Verdict::Unknown => {
            (Priority::Warning, &SENSOR_PAST_LIMIT)
        }
    };
    let what = match (&past.mark, verdict) {
        (Some(marked), _) => format!(
            "{} is {} degrees Celsius, at or {} its {} {}, {}",
            sensor.attribute,
            degrees(marked.reading),
            if marked.mark == Mark::LowerCritical {
                "below"
            } else {
                "past"
            },
            match marked.mark {
                Mark::Critical => "critical mark",
                Mark::LowerCritical => "lower critical mark",
                Mark::Emergency => "emergency mark",
            },
            marked.attribute,
            degrees(marked.limit)
        ),
        (None, Verdict::Fault) => {
            format!("its driver raised {}, a critical alarm", sensor.attribute)
        }
        (None, _) => format!("its driver raised {}", sensor.attribute),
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
    fields
}

/// The monitor of `sensor`, as a person reads it: `k10temp (hwmon0)`.
fn who(sensor: &Sensor, past: &Past) -> String {
    format!(
        "{} ({})",
        past.chip.as_deref().unwrap_or("an unnamed chip"),
        sensor.device
    )
}

/// `millidegrees` as degrees, to a tenth.
fn degrees(millidegrees: i64) -> String {
    let sign = if millidegrees < 0 { "-" } else { "" };
    let magnitude = millidegrees.unsigned_abs();
    format!("{sign}{}.{}", magnitude / 1000, magnitude % 1000 / 100)
}

/// What `controller` counted since `was`, now `counts`: each count that
/// rose, and counts that fell.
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
    for (now, then, priority, message, kind) in [
        (
            counts.uncorrected,
            was.uncorrected,
            Priority::Critical,
            &MEMORY_ERRORS_UNCORRECTED,
            "uncorrected",
        ),
        (
            counts.corrected,
            was.corrected,
            Priority::Warning,
            &MEMORY_ERRORS_CORRECTED,
            "corrected",
        ),
    ] {
        if now > then {
            let added = now - then;
            said.push(Said {
                priority,
                message,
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
        .filter(|(sensor, past)| judged(sensor, past) == Verdict::Fault)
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

    use super::{MEMORY_NOUGHT, SENSORS_WITHIN, Said, changes, degrees, status};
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
            .map(|said| (said.priority, said.message.name, said.text.clone()))
            .collect()
    }

    /// Verifies: REQ-OBSERVE-1, REQ-OBSERVE-2. Technique: state-transition. Oracle: specification.
    /// Every transition of a sensor -- within to past a critical limit, to
    /// past another, past to within -- said once at its level, with the
    /// monitor, the chip and the attribute as fields; every sensor within
    /// again said once more; nothing for a moment like the one before.
    #[test]
    fn each_sensor_s_change_is_said_once_at_its_level() {
        let fan = sensor("hwmon1", "fan1_alarm");
        let voltage = sensor("hwmon1", "in0_max_alarm");
        let processor = sensor("hwmon0", "temp1_input");
        let hot = Past {
            chip: Some("k10temp".to_owned()),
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
                    "sensor-past-critical-limit",
                    "k10temp (hwmon0): temp1_input is 95.0 degrees Celsius, at or past its critical mark temp1_crit, 90.0".to_owned()
                ),
                (
                    Priority::Critical,
                    "sensor-past-critical-limit",
                    "nct6775 (hwmon1): its driver raised fan1_alarm, a critical alarm".to_owned()
                ),
                (
                    Priority::Warning,
                    "sensor-past-limit",
                    "an unnamed chip (hwmon1): its driver raised in0_max_alarm".to_owned()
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
                "an unnamed chip (hwmon1): in0_max_alarm is within its limit again".to_owned()
            )]
        );
        let back = changes(&fan_alone, &within);
        assert_eq!(
            short(&back),
            [
                (
                    Priority::Notice,
                    "sensor-within-limit",
                    "k10temp (hwmon0): temp1_input is within its limit again".to_owned()
                ),
                (
                    Priority::Notice,
                    "sensor-within-limit",
                    "nct6775 (hwmon1): fan1_alarm is within its limit again".to_owned()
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
            "drivetemp (hwmon2): temp3_input is -45.5 degrees Celsius, at or below its lower critical mark temp3_lcrit, -40.0"
        );
        let burning = sensors(&[(
            cold.clone(),
            marked(Mark::Emergency, "temp3_emergency", 120_000, 110_000),
        )]);
        assert!(
            changes(&sensors(&[]), &burning)[0]
                .text
                .ends_with("at or past its emergency mark temp3_emergency, 110.0")
        );
        let gone = Observed {
            monitors: BTreeSet::new(),
            ..Observed::default()
        };
        // Nothing came back within its limit: nothing is said.
        assert_eq!(changes(&frozen, &gone).len(), 0);
        assert_eq!(degrees(-500), "-0.5");
        assert_eq!(degrees(0), "0.0");
        assert_eq!(degrees(i64::MIN), "-9223372036854775.8");
    }

    /// Verifies: REQ-OBSERVE-1, REQ-OBSERVE-372. Technique: boundary. Oracle: specification
    /// -- the runtime catalogue's check `temperature-high`
    /// (docs/warnings/runtime/temperature-high.md).
    /// A temperature at an upper mark is judged by the catalogue's check:
    /// a fault at its critical or emergency mark, nothing a millidegree
    /// below it, and nothing at a mark below the 1 degree the catalogue
    /// takes as the least mark -- a chip that states nought states none --,
    /// where the mark's own rule alone would say past; the lower mark, which
    /// no entry judges yet, the watch's own: a fault at or below it. An
    /// alarm is judged by the interface's grammar, in the same verdicts.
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
        let fan = sensor("hwmon1", "fan1_alarm");
        assert_eq!(
            judged(&fan, &alarm(None, Severity::Critical)),
            Verdict::Fault
        );
        assert_eq!(
            judged(&fan, &alarm(None, Severity::Limit)),
            Verdict::Warning
        );
        // A mark kept by hand that is judged past no more is unknown.
        let cool = Past {
            chip: None,
            severity: Severity::Critical,
            mark: Some(Marked {
                attribute: "temp1_crit".to_owned(),
                mark: Mark::Critical,
                reading: 30_000,
                limit: 0,
            }),
        };
        assert_eq!(
            judged(&sensor("hwmon0", "temp1_input"), &cool),
            Verdict::Unknown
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
                let name = |message: &str| said.iter().filter(|said| said.message.name == message).count();
                prop_assert_eq!(name("sensor-past-critical-limit") + name("sensor-past-limit"), came);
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
