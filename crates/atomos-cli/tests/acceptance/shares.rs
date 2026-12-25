// SPDX-License-Identifier: Apache-2.0

//! What each part of a machine held at most (decision 0099, measurement
//! 0240): read on its daemon's line once every claim was answered -- each
//! unit's memory peak, the ARC's counters, the kernel's account -- printed
//! under lines that start [`READ`], so that a run is read back, not only
//! judged.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::path::Path;

use atomos_config::requirements::{Counted, MEASURED, Measured, Peaks, THE_REST};
use atomos_testkit::qemu::{self, Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;

/// What starts every line of the readout this module prints.
pub(crate) const READ: &str = "READ shares";

/// What the machine said it held: each number by its kind -- `unit`, `now`,
/// `arc`, `meminfo` or `machine` -- and its name.
pub(crate) struct MemoryHeld {
    numbers: BTreeMap<(String, String), u64>,
}

impl MemoryHeld {
    /// Each number of `kind`, by its name.
    pub(crate) fn of(&self, kind: &str) -> impl Iterator<Item = (&str, u64)> {
        self.numbers
            .iter()
            .filter(move |((of, _), _)| of == kind)
            .map(|((_, name), value)| (name.as_str(), *value))
    }
}

/// What `machine` -- called `name` in what is printed -- held at most,
/// asked on its daemon's line ([`held_by_its_parts`]), each part of
/// `carried` and every other it showed held to its share beside a UKI of
/// `uki` bytes ([`every_part_within_its_share`]).
///
/// # Panics
///
/// As both do.
pub(crate) fn every_part_held_within_its_share(
    machine: &mut Machine,
    name: &str,
    carried: &[Measured],
    uki: u64,
) -> MemoryHeld {
    let held = held_by_its_parts(machine, name);
    every_part_within_its_share(&held, name, carried, uki);
    held
}

/// What `machine` -- called `name` in what is printed -- held at most,
/// asked on its daemon's line: every line printed under [`READ`], and read.
///
/// # Panics
///
/// Where the machine said nothing in time, or could not read a part.
fn held_by_its_parts(machine: &mut Machine, name: &str) -> MemoryHeld {
    let said = plain(&machine.told("memory", qemu::memory, Timeout::Scenario.duration()));
    for line in said.lines() {
        println!("{READ} {name}: {line}");
    }
    let mut numbers = BTreeMap::new();
    for line in said.lines() {
        let Some(at) = line.find("TESTD memory ") else {
            continue;
        };
        let words: Vec<&str> = line[at + "TESTD memory ".len()..]
            .split_whitespace()
            .collect();
        match words[..] {
            ["done"] => {}
            [kind, name, value] => {
                let value = value
                    .parse()
                    .unwrap_or_else(|_| panic!("no number in {line:?}"));
                numbers.insert((kind.to_owned(), name.to_owned()), value);
            }
            _ => panic!("{name} could not say what it held: {line}\n{}", tail(&said)),
        }
    }
    // A unit that ended and was unloaded before the readout -- a oneshot
    // with nothing after it -- has no peak systemd still says: the one it
    // said on the console as the unit stopped stands for it.
    as_they_stopped(&mut numbers, &plain(&machine.said()), name);
    MemoryHeld { numbers }
}

/// What each unit of the machine whose console said `said` -- called
/// `name` in what is printed -- held at most, as systemd said it there as
/// the unit stopped ([`consumed`]): what a machine that was rebooted held
/// before.
pub(crate) fn held_as_its_units_stopped(said: &str, name: &str) -> MemoryHeld {
    let mut numbers = BTreeMap::new();
    as_they_stopped(&mut numbers, said, name);
    MemoryHeld { numbers }
}

/// `numbers` with each unit's peak systemd said on the console `said` as
/// the unit stopped ([`consumed`]), the larger standing where a readout
/// said one too -- an instance of a template's standing for the slice
/// systemd keeps the template's instances in as well, which a readout
/// names, and which systemd may have unloaded with its last instance.
fn as_they_stopped(numbers: &mut BTreeMap<(String, String), u64>, said: &str, name: &str) {
    for (unit, peak) in consumed(said, name) {
        let slice = unit
            .split_once('@')
            .map(|(template, _)| format!("system-{}.slice", template.replace('-', "\\x2d")));
        for unit in std::iter::once(unit).chain(slice) {
            let kept = numbers.entry(("unit".to_owned(), unit)).or_insert(peak);
            *kept = (*kept).max(peak);
        }
    }
}

/// Each unit's peak as systemd said it on the console of `said` as the unit
/// stopped -- `<unit>: Consumed 1.2s CPU time, 12.3M memory peak.` -- in
/// bytes, as exact as systemd says it, printed under [`READ`] with `name`:
/// what a unit that ended before a readout could ask held at most, the
/// writer of a push among them, which the machine reboots after.
pub(crate) fn consumed(said: &str, name: &str) -> Vec<(String, u64)> {
    let mut peaks = Vec::new();
    for line in said.lines() {
        let Some((before, after)) = line.split_once(": Consumed ") else {
            continue;
        };
        let Some(peak) = after
            .split(", ")
            .find_map(|part| part.trim_end_matches('.').strip_suffix(" memory peak"))
        else {
            continue;
        };
        let unit = before.rsplit(' ').next().unwrap_or(before);
        let bytes = in_bytes(peak).unwrap_or_else(|| panic!("no size in {line:?}"));
        println!("{READ} {name}: consumed {unit} {bytes}");
        peaks.push((unit.to_owned(), bytes));
    }
    peaks
}

/// A size as systemd writes one, `12.3M` -- its tenths cut, not rounded --
/// in bytes: the most it stands for, so that a part judged by it is never
/// judged below what it held.
fn in_bytes(written: &str) -> Option<u64> {
    let (number, unit) = written.split_at(written.find(|c: char| c.is_ascii_alphabetic())?);
    let shift = match unit {
        "B" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        _ => return None,
    };
    let (whole, tenths) = number.split_once('.').unwrap_or((number, "0"));
    let (whole, tenths): (u64, u64) = (whole.parse().ok()?, tenths.parse().ok()?);
    Some(((whole * 10 + tenths + 1) << shift).div_ceil(10))
}

/// The bytes of the UKI the build whose record is at `record` wrote: what
/// a part that holds the UKI whole counts beside its share
/// ([`Measured::uki`]).
///
/// # Panics
///
/// Where there is no record there, or it names no UKI.
pub(crate) fn its_uki(record: &Path) -> u64 {
    let text = std::fs::read_to_string(record)
        .unwrap_or_else(|error| panic!("{}: {}", record.display(), atomos_error::said(&error)));
    atomos_engine::manifest::Finished::read(&text)
        .unwrap_or_else(|error| panic!("{}: {}", record.display(), atomos_error::said(&error)))
        .outputs
        .into_iter()
        .find(|output| output.format == "uki")
        .map_or_else(
            || panic!("{} names no UKI", record.display()),
            |output| output.bytes,
        )
}

/// Every part atomos measured that `held` shows on the machine called
/// `name` -- a unit of it with a peak -- held to what the requirements count
/// it by (measurement 0240): its units together no more than its share for
/// as many of what it is counted by as the machine runs, the largest of
/// them where they run in turn, and a UKI of `uki` bytes beside it where
/// it holds one. Each part judged is printed under [`READ`], with what it held
/// and its share, and the UKI's bytes before them.
///
/// # Panics
///
/// Where a part held more than its share, naming it and both numbers, or a
/// part of `carried` -- what the machine runs -- showed no unit to judge.
pub(crate) fn every_part_within_its_share(
    held: &MemoryHeld,
    name: &str,
    carried: &[Measured],
    uki: u64,
) {
    println!("{READ} {name}: its UKI {uki}");
    let mut over = Vec::new();
    let mut judged = Vec::new();
    if let Some((rest, share)) = the_rest(held, name) {
        judged.push(THE_REST.name);
        if rest > share {
            over.push(format!(
                "the rest of the machine held {rest} bytes, more than the {share} the \
                 requirements count it by"
            ));
        }
    }
    for part in MEASURED {
        let peaks = of_its_units(held, "unit", part);
        if peaks.is_empty() {
            continue;
        }
        judged.push(part.name);
        let each = peaks.iter().map(|(_, peak)| *peak);
        let (together, count) = match part.counted {
            Counted::Once => (each.sum(), 1),
            Counted::InTurn => (each.max().unwrap_or_default(), 1),
            Counted::Each { unit: begins, .. } => (
                each.sum(),
                u32::try_from(
                    held.of("unit")
                        .filter(|(unit, _)| unit.starts_with(begins) && unit.ends_with(".service"))
                        .count(),
                )
                .unwrap_or(u32::MAX),
            ),
        };
        let share = part.share_with(count, uki);
        println!(
            "{READ} {name}: part {} held {together} of its share {share} ({count} counted): \
             {peaks:?}",
            part.name
        );
        if together > share {
            over.push(format!(
                "{} held {together} bytes, more than the {share} the requirements count it by \
                 ({count} counted): {peaks:?}",
                part.name
            ));
        }
    }
    let unjudged: Vec<&str> = carried
        .iter()
        .map(|part| part.name)
        .filter(|part| !judged.contains(part))
        .collect();
    assert!(
        unjudged.is_empty(),
        "{name} runs parts no unit of which said a peak: {unjudged:?}"
    );
    assert!(over.is_empty(), "{name}: {over:#?}");
}

/// Each number of `kind` `held` says of a unit of `part`: by its name, or,
/// where the part names one ending in `-`, by its name's beginning.
fn of_its_units<'a>(held: &'a MemoryHeld, kind: &str, part: &Measured) -> Vec<(&'a str, u64)> {
    held.of(kind)
        .filter(|(unit, _)| {
            part.units.iter().any(|named| {
                if named.ends_with('-') {
                    unit.starts_with(named)
                } else {
                    unit == named
                }
            })
        })
        .collect()
}

/// What the rest of the machine `held` says -- called `name` in what is
/// printed -- held when it was read (measurement 0240): the memory it was
/// given, less what it had available, less what every part that peaks
/// while it runs held then that is not available -- its group's anonymous
/// and shared memory and the kernel's for it, not its cache -- and less as
/// much of the test's own daemon, which no machine atomos ships runs. A
/// part that peaks in a phase of its own stays in it: what it holds after
/// its peak counts while the machine runs. Beside it, its share on a machine
/// of the memory it was given ([`atomos_config::requirements::the_rest`]).
/// Nothing where the machine said no readout of the kernel's.
fn the_rest(held: &MemoryHeld, name: &str) -> Option<(u64, u64)> {
    let given = held.of("machine").find(|(of, _)| *of == "given")?.1;
    let available = held.of("meminfo").find(|(of, _)| *of == "MemAvailable")?.1;
    let parts: u64 = MEASURED
        .iter()
        .filter(|part| part.peaks == Peaks::Running)
        .flat_map(|part| of_its_units(held, "used", part))
        .map(|(_, used)| used)
        .sum();
    let test = held
        .of("used")
        .find(|(unit, _)| *unit == TEST_SLICE)
        .map_or(0, |(_, used)| used);
    let rest = given
        .saturating_sub(available)
        .saturating_sub(parts)
        .saturating_sub(test);
    let share = atomos_config::requirements::the_rest(given);
    println!(
        "{READ} {name}: part {} held {rest} of its share {share}: given {given}, available \
         {available}, the parts while it runs {parts}, the test's own {test}",
        THE_REST.name,
    );
    Some((rest, share))
}

/// The slice the test's own daemon runs in, which no machine atomos ships
/// runs.
const TEST_SLICE: &str = "atomos.slice";
