// SPDX-License-Identifier: Apache-2.0

//! `capture discharge`: what the machine draws on battery, as a series --
//! the decemberplan's tier 3, #11 -- for the battery case's offline
//! replay (`test_power`, M22.73) and the baseline SP-20 is held to.
//!
//! For `--seconds` ([`SECONDS`] where none are given), ten times a second
//! ([`INTERVAL`], each sample timed from the first, so that a late one
//! does not move the rest), each of RAPL's counters
//! (`/sys/class/powercap/intel-rapl:*/energy_uj`, the package's and its
//! parts', the platform's where the firmware has it) and each battery's
//! state -- what it holds (`energy_now`, or `charge_now`), what it gives
//! (`power_now`, or `current_now`), its voltage, its capacity and its
//! status -- a line each, read as the power claim reads them
//! ([`crate::claims::power`], decision 0202: no setting is read here, which
//! is atomos-power's alone). Only on battery: a machine on mains charges or
//! holds its battery, and its drain says nothing, so the capture is unmet
//! until the mains is unplugged -- a person's act, which no program makes.
//! The machine is left as it is: the series is what it draws doing what it
//! does, idle where nothing runs.

use std::fmt::Write as _;
use std::time::Duration;

use super::Captured;
use super::archive::Archive;
use crate::claims::power::SUPPLIES;
use crate::command::Settings;
use crate::machine::Machine;
use crate::pace::{Pace, Steady};

/// Seconds of the series where none are given.
pub const SECONDS: u32 = 60;

/// How far apart two samples are: ten a second.
pub const INTERVAL: Duration = Duration::from_millis(100);

/// Where RAPL's counters are.
pub const POWERCAP: &str = "/sys/class/powercap";

/// The member the series is kept as.
pub const MEMBER: &str = "discharge/series.tsv";

/// A battery's files read each sample, each the first of its
/// alternatives that is there: what it holds, in energy or in charge as
/// its gauge counts; what it gives, in power or in current; its voltage;
/// its capacity.
pub const BATTERY_FILES: [&[&str]; 4] = [
    &["energy_now", "charge_now"],
    &["power_now", "current_now"],
    &["voltage_now"],
    &["capacity"],
];

/// What a battery says while it gives the machine its power.
pub const DISCHARGING: &str = "Discharging";

/// One column of the series: its heading and the machine's file it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Column {
    heading: String,
    path: String,
}

/// The series captured on `machine` for `settings`' seconds.
#[must_use]
pub fn captured(machine: &Machine, settings: &Settings) -> Captured {
    captured_by(machine, settings, &mut Steady)
}

/// [`captured`], timed and paced by `pace`.
pub fn captured_by(machine: &Machine, settings: &Settings, pace: &mut impl Pace) -> Captured {
    let batteries: Vec<String> = machine
        .names(SUPPLIES)
        .into_iter()
        .filter(|supply| {
            machine
                .text(&format!("{SUPPLIES}/{supply}/type"))
                .is_ok_and(|kind| kind.trim() == "Battery")
        })
        .collect();
    let status = |battery: &str| {
        machine
            .text(&format!("{SUPPLIES}/{battery}/status"))
            .map_or_else(|_| "unsaid".to_owned(), |status| status.trim().to_owned())
    };
    let at_start: Vec<String> = batteries
        .iter()
        .map(|battery| format!("{battery}: {}", status(battery)))
        .collect();
    if !batteries
        .iter()
        .any(|battery| status(battery) == DISCHARGING)
    {
        return Captured {
            unmet: Some(format!(
                "no battery gives the machine its power ({}): the series is taken on battery alone, the mains unplugged",
                if at_start.is_empty() {
                    "it has none".to_owned()
                } else {
                    at_start.join(", ")
                }
            )),
            ..Captured::default()
        };
    }
    let columns = columns(machine, &batteries);
    let seconds = settings.seconds.unwrap_or(SECONDS);
    let samples = u64::from(seconds) * 10;
    let (series, unread) = sampled(machine, &columns, samples, pace);
    let ended: Vec<String> = batteries
        .iter()
        .map(|battery| format!("{battery}: {}", status(battery)))
        .collect();
    let mut evidence = vec![
        format!(
            "{} samples of {} columns over {seconds} s, ten a second; at the start {}, at the end {}",
            samples + 1,
            columns.len(),
            at_start.join(", "),
            ended.join(", ")
        ),
        format!(
            "the columns: {}",
            columns
                .iter()
                .map(|column| column.heading.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ];
    let ranges = ranges(machine, &columns);
    if !ranges.is_empty() {
        evidence.push(format!(
            "each RAPL counter goes back to nought past its range, in microjoules: {}",
            ranges.join(", ")
        ));
    }
    if unread > 0 {
        evidence.push(format!(
            "{unread} readings could not be made, each an empty field"
        ));
    }
    let mut archive = Archive::default();
    archive.put(MEMBER, series.into_bytes());
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// `samples` and one more of `columns` on `machine`, a tenth of a second
/// apart by `pace`, each a line timed from the first; and how many
/// readings could not be made, each an empty field.
fn sampled(
    machine: &Machine,
    columns: &[Column],
    samples: u64,
    pace: &mut impl Pace,
) -> (String, usize) {
    let mut series = String::from("microseconds");
    for column in columns {
        let _ = write!(series, "\t{}", column.heading);
    }
    series.push('\n');
    let start = pace.now();
    let mut unread = 0_usize;
    for sample in 0..=samples {
        let due =
            start + i64::try_from(u128::from(sample) * INTERVAL.as_nanos()).unwrap_or(i64::MAX);
        let now = pace.now();
        if due > now {
            pace.pause(Duration::from_nanos(
                u64::try_from(due - now).unwrap_or_default(),
            ));
        }
        let _ = write!(series, "{}", (pace.now() - start) / 1_000);
        for column in columns {
            if let Ok(value) = machine.text(&column.path) {
                let _ = write!(series, "\t{}", value.trim());
            } else {
                unread += 1;
                series.push('\t');
            }
        }
        series.push('\n');
    }
    (series, unread)
}

/// Each RAPL zone among `columns` with the range its counter goes back
/// to nought past (`max_energy_range_uj`), `unread` where it is not read:
/// what undoes a wrap in the series offline.
fn ranges(machine: &Machine, columns: &[Column]) -> Vec<String> {
    columns
        .iter()
        .filter_map(|column| column.path.strip_suffix("/energy_uj"))
        .map(|zone| {
            let range = machine
                .text(&format!("{zone}/max_energy_range_uj"))
                .map_or_else(|_| "unread".to_owned(), |range| range.trim().to_owned());
            format!("{} {range}", zone.rsplit('/').next().unwrap_or(zone))
        })
        .collect()
}

/// The series' columns on `machine`: each RAPL zone's counter, named by
/// its zone and its name (`intel-rapl:0 package-0`), and each of
/// `batteries`' files there ([`BATTERY_FILES`]), then its status.
fn columns(machine: &Machine, batteries: &[String]) -> Vec<Column> {
    let mut columns = Vec::new();
    for zone in machine.names(POWERCAP) {
        let counter = format!("{POWERCAP}/{zone}/energy_uj");
        if !zone.starts_with("intel-rapl:") || !machine.path(&counter).exists() {
            continue;
        }
        let name = machine
            .text(&format!("{POWERCAP}/{zone}/name"))
            .map_or_else(|_| "unnamed".to_owned(), |name| name.trim().to_owned());
        columns.push(Column {
            heading: format!("{zone} {name} energy_uj"),
            path: counter,
        });
    }
    for battery in batteries {
        for alternatives in BATTERY_FILES {
            if let Some(file) = alternatives.iter().find(|file| {
                machine
                    .path(&format!("{SUPPLIES}/{battery}/{file}"))
                    .exists()
            }) {
                columns.push(Column {
                    heading: format!("{battery} {file}"),
                    path: format!("{SUPPLIES}/{battery}/{file}"),
                });
            }
        }
        columns.push(Column {
            heading: format!("{battery} status"),
            path: format!("{SUPPLIES}/{battery}/status"),
        });
    }
    columns
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{MEMBER, POWERCAP, captured, captured_by};
    use crate::claims::power::SUPPLIES;
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::pace::Pace;

    /// A clock that moves by each pause, and once by `late` more at the
    /// third sample, and drains the battery a step each pause.
    struct Draining {
        machine: Machine,
        now: i64,
        pauses: u32,
        late: i64,
    }

    impl Pace for Draining {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("short");
            self.pauses += 1;
            if self.pauses == 2 {
                self.now += self.late;
            }
            let energy = 30_000_000 - 1_000 * i64::from(self.pauses);
            self.machine
                .write(
                    &format!("{SUPPLIES}/BAT0/energy_now"),
                    &format!("{energy}\n"),
                )
                .expect("written");
        }
    }

    fn laid_out(directory: &std::path::Path, status: &str) -> Machine {
        let machine = Machine::under(directory);
        for (path, contents) in [
            (format!("{POWERCAP}/intel-rapl:0/energy_uj"), "1000\n"),
            (format!("{POWERCAP}/intel-rapl:0/name"), "package-0\n"),
            (
                format!("{POWERCAP}/intel-rapl:0/max_energy_range_uj"),
                "262143328850\n",
            ),
            (format!("{POWERCAP}/intel-rapl:0:0/energy_uj"), "400\n"),
            (format!("{POWERCAP}/intel-rapl-mmio:0/energy_uj"), "7\n"),
            (format!("{POWERCAP}/intel-rapl:1/name"), "psys\n"),
            (format!("{SUPPLIES}/BAT0/type"), "Battery\n"),
            (format!("{SUPPLIES}/BAT0/status"), status),
            (format!("{SUPPLIES}/BAT0/energy_now"), "30000000\n"),
            (format!("{SUPPLIES}/BAT0/power_now"), "4200000\n"),
            (format!("{SUPPLIES}/BAT0/voltage_now"), "12000000\n"),
            (format!("{SUPPLIES}/AC/type"), "Mains\n"),
        ] {
            let at = machine.path(&path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("laid out");
            std::fs::write(at, contents).expect("written");
        }
        machine
    }

    #[test]
    fn a_series_on_battery_is_kept_ten_samples_a_second_each_timed_from_the_first() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        let mut pace = Draining {
            machine: machine.clone(),
            now: 5_000_000_000,
            pauses: 0,
            late: 150_000_000,
        };
        let captured = captured_by(
            &machine,
            &Settings {
                seconds: Some(1),
                ..Settings::default()
            },
            &mut pace,
        );
        assert_eq!(captured.unmet, None);
        let series = captured
            .archive
            .members()
            .find(|(name, _)| *name == MEMBER)
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("the series");
        let lines: Vec<&str> = series.lines().collect();
        assert_eq!(
            lines[0],
            "microseconds\tintel-rapl:0 package-0 energy_uj\tintel-rapl:0:0 unnamed energy_uj\tBAT0 energy_now\tBAT0 power_now\tBAT0 voltage_now\tBAT0 status"
        );
        assert_eq!(lines.len(), 12);
        assert_eq!(
            lines[1],
            "0\t1000\t400\t30000000\t4200000\t12000000\tDischarging"
        );
        assert_eq!(
            lines[2],
            "100000\t1000\t400\t29999000\t4200000\t12000000\tDischarging"
        );
        // The second pause ran 150 ms late: the third sample is late, the
        // fourth is due at once and the fifth on time again.
        assert!(lines[3].starts_with("350000\t"), "{}", lines[3]);
        assert!(lines[4].starts_with("350000\t"), "{}", lines[4]);
        assert!(lines[5].starts_with("400000\t"), "{}", lines[5]);
        assert!(lines[11].starts_with("1000000\t"), "{}", lines[11]);
        assert_eq!(
            captured.evidence,
            [
                "11 samples of 6 columns over 1 s, ten a second; at the start BAT0: Discharging, at the end BAT0: Discharging",
                "the columns: intel-rapl:0 package-0 energy_uj, intel-rapl:0:0 unnamed energy_uj, BAT0 energy_now, BAT0 power_now, BAT0 voltage_now, BAT0 status",
                "each RAPL counter goes back to nought past its range, in microjoules: intel-rapl:0 262143328850, intel-rapl:0:0 unread",
            ]
        );
    }

    #[test]
    fn a_reading_gone_is_an_empty_field_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Discharging\n");
        std::fs::remove_file(machine.path(&format!("{POWERCAP}/intel-rapl:0:0/energy_uj")))
            .expect("removed");
        std::fs::create_dir_all(machine.path(&format!("{POWERCAP}/intel-rapl:0:0/energy_uj")))
            .expect("laid out");
        let mut pace = Draining {
            machine: machine.clone(),
            now: 0,
            pauses: 0,
            late: 0,
        };
        let captured = captured_by(
            &machine,
            &Settings {
                seconds: Some(1),
                ..Settings::default()
            },
            &mut pace,
        );
        assert_eq!(
            captured.evidence[3],
            "11 readings could not be made, each an empty field"
        );
    }

    #[test]
    fn on_mains_or_without_a_battery_the_series_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "Not charging\n");
        assert_eq!(
            captured(&machine, &Settings::default()).unmet.as_deref(),
            Some(
                "no battery gives the machine its power (BAT0: Not charging): the series is taken on battery alone, the mains unplugged"
            )
        );
        std::fs::remove_file(machine.path(&format!("{SUPPLIES}/BAT0/status"))).expect("removed");
        assert_eq!(
            captured(&machine, &Settings::default()).unmet.as_deref(),
            Some(
                "no battery gives the machine its power (BAT0: unsaid): the series is taken on battery alone, the mains unplugged"
            )
        );
        let empty = tempfile::tempdir().expect("a directory");
        assert_eq!(
            captured(&Machine::under(empty.path()), &Settings::default())
                .unmet
                .as_deref(),
            Some(
                "no battery gives the machine its power (it has none): the series is taken on battery alone, the mains unplugged"
            )
        );
    }
}
