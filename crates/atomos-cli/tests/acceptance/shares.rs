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

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_config::requirements::{Counted, MEASURED, Measured, Peaks, THE_REST};
use atomos_testkit::qemu::{self, Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_attack_left_to_its_round, tail};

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

/// What the parts of a machine were judged to hold, kept to the test's end:
/// dropped there, it turns a test red whose machine held more than its
/// shares, or ran a part that showed no unit to judge. So every step after
/// the reading is judged too: no share hides another step's red, and where
/// such a step turned the test red, this one is said beside it.
#[must_use = "the shares are judged at the test's end: bind it there"]
pub(crate) struct JudgedShares {
    found: Vec<String>,
}

impl Drop for JudgedShares {
    fn drop(&mut self) {
        match ending(&self.found, std::thread::panicking()) {
            Ending::Held => {}
            // A second panic while one unwinds would abort the run.
            Ending::Said(found) => println!("{found}"),
            Ending::Red(found) => panic!("{found}"),
        }
    }
}

/// How a test whose machine's shares were judged ends, as far as they go.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    /// Every part held within its share.
    Held,
    /// Another step turned the test red: what was found is said beside it.
    Said(String),
    /// What was found turns the test red.
    Red(String),
}

/// How a test ends whose judging found `found`, and which another step
/// turned red already where `red`.
fn ending(found: &[String], red: bool) -> Ending {
    if found.is_empty() {
        return Ending::Held;
    }
    let found = found.join("\n");
    if red {
        Ending::Said(format!("{READ}, red beside the step that failed: {found}"))
    } else {
        Ending::Red(found)
    }
}

/// What `machine` -- called `name` in what is printed -- held at most,
/// asked on its daemon's line ([`held_by_its_parts`]) on a start that asked
/// no attack round ([`every_attack_left_to_its_round`]), each part of
/// `carried` and every other it showed held to its share beside a UKI of
/// `uki` bytes ([`every_part_within_its_share`]): what it held, and what was
/// found, which the test keeps to its end ([`JudgedShares`]).
///
/// # Panics
///
/// As the first two do.
pub(crate) fn every_part_held_within_its_share(
    machine: &mut Machine,
    name: &str,
    carried: &[Measured],
    uki: u64,
) -> (MemoryHeld, JudgedShares) {
    every_attack_left_to_its_round(&machine.transcript());
    let held = held_by_its_parts(machine, name);
    let judged = every_part_within_its_share(&held, name, carried, uki);
    (held, judged)
}

/// What `machine` -- called `name` in what is printed -- held at most,
/// asked on its daemon's line: every line printed under [`READ`], and read.
///
/// # Panics
///
/// Where the machine said nothing in time, or could not read a part.
fn held_by_its_parts(machine: &mut Machine, name: &str) -> MemoryHeld {
    let said = machine.told(
        "memory",
        |said| qemu::memory(said).map(str::to_owned),
        Timeout::Scenario.duration(),
    );
    for line in said.lines() {
        println!("{READ} {name}: {line}");
    }
    let mut numbers = BTreeMap::new();
    for line in said.lines() {
        let Some(held) = line.strip_prefix("TESTD memory ") else {
            continue;
        };
        let words: Vec<&str> = held.split_whitespace().collect();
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
    // with nothing after it, an instance for one connection -- has no peak
    // systemd still says: the one said on the console as it ended stands
    // for it.
    as_they_stopped(&mut numbers, &plain(&machine.said()), name);
    MemoryHeld { numbers }
}

/// What each unit of the machine whose console said `said` -- called
/// `name` in what is printed -- held at most, as it was said there as the
/// unit ended ([`as_they_stopped`]): what a machine that was rebooted held
/// before.
pub(crate) fn held_as_its_units_stopped(said: &str, name: &str) -> MemoryHeld {
    let mut numbers = BTreeMap::new();
    as_they_stopped(&mut numbers, said, name);
    MemoryHeld { numbers }
}

/// `numbers` with each unit's peak said on the console `said` as the unit
/// ended -- by its own program, every part of the updater
/// ([`atomos_peer::peak::Peak::said_in`]), or by systemd as it stopped
/// ([`consumed`]) -- the largest standing where a unit said several or a
/// readout said one too.
fn as_they_stopped(numbers: &mut BTreeMap<(String, String), u64>, said: &str, name: &str) {
    for (unit, peak) in consumed(said, name)
        .into_iter()
        .chain(self_reported(said, name))
    {
        let kept = numbers.entry(("unit".to_owned(), unit)).or_insert(peak);
        *kept = (*kept).max(peak);
    }
}

/// Each unit's peak as its own program said it on the console of `said` as
/// it ended -- `<unit> held at most 2621440 bytes`, every part of the
/// updater, whatever systemd says ([`atomos_peer::peak`]) -- printed under
/// [`READ`] with `name`.
fn self_reported(said: &str, name: &str) -> Vec<(String, u64)> {
    said.lines()
        .filter_map(atomos_peer::peak::Peak::said_in)
        .map(|peak| {
            println!("{READ} {name}: held {} {}", peak.unit, peak.bytes);
            (peak.unit, peak.bytes)
        })
        .collect()
}

/// Each unit's peak as systemd said it on the console of `said` as the unit
/// stopped -- `<unit>: Consumed 1.2s CPU time, 12.3M memory peak.` -- in
/// bytes, as exact as systemd says it, printed under [`READ`] with `name`:
/// what a unit that ended before a readout could ask held at most, where
/// systemd says it -- where the unit used a second of processor time,
/// [`MENTIONED`], or a mebibyte of a disk it counts: the keyring, whose key
/// derivation alone takes more, every time.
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

/// The memory peak above which systemd 257 says a stopped unit's line at
/// its default level (`MENTIONWORTHY_MEMORY_BYTES`, `src/core/unit.c`): 64
/// MiB.
const MENTIONED: u64 = 64 << 20;

// The keyring is read where systemd says its line, which its key
// derivation alone makes it say on every machine it opens a vault on: the
// pushed run, whose machine reboots before any readout, reads it there.
const _: () = assert!(atomos_config::requirements::KEYRING.exact > MENTIONED);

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
/// them where they run in turn -- a template's instances of a part counted
/// once among them ([`once`]) --, and a UKI of `uki` bytes beside it where
/// it holds one. Each part judged is printed under [`READ`], with what it held
/// and its share, and the UKI's bytes before them.
///
/// Found are each part that held more than its share, named with both
/// numbers, and each part of `carried` -- what the machine runs -- that showed
/// no unit to judge: the test is red for them at its end ([`JudgedShares`]).
pub(crate) fn every_part_within_its_share(
    held: &MemoryHeld,
    name: &str,
    carried: &[Measured],
    uki: u64,
) -> JudgedShares {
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
            Counted::Once => (once(&peaks, part), 1),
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
        if let Some(readout) = at_the_readout(held, part) {
            println!(
                "{READ} {name}: part {} holds {} at the readout, of {} of its {} units that said \
                 both: {} it cannot give back -- its anonymous and shared memory and the \
                 kernel's --, {} the kernel can take back -- its file pages and its reclaimable \
                 slab",
                part.name,
                readout.now,
                readout.read,
                readout.said,
                readout.kept,
                readout.reclaimable(),
            );
        }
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
    let mut found = Vec::new();
    if !unjudged.is_empty() {
        found.push(format!(
            "{name} runs parts no unit of which said a peak: {unjudged:?}"
        ));
    }
    if !over.is_empty() {
        found.push(format!("{name}: {over:#?}"));
    }
    JudgedShares { found }
}

/// What a part counted once held, of the `peaks` of its units: the sum of
/// what each unit it names held, as if all held it at once, a template's
/// instances -- each serving one connection, a report's or a push's, in
/// turn -- by the largest of them (measurement 0240, amended 2026-12-26).
fn once(peaks: &[(&str, u64)], part: &Measured) -> u64 {
    part.units
        .iter()
        .map(|named| {
            let each = peaks
                .iter()
                .filter(|(unit, _)| named_by(unit, named))
                .map(|(_, peak)| *peak);
            if named.ends_with('@') {
                each.max().unwrap_or_default()
            } else {
                each.sum()
            }
        })
        .sum()
}

/// Whether `unit` is one `named` names: itself, or, where `named` ends in
/// `-` -- or in `@`, a template whose instances it names --, by its name's
/// beginning.
fn named_by(unit: &str, named: &str) -> bool {
    if named.ends_with(['-', '@']) {
        unit.starts_with(named)
    } else {
        unit == named
    }
}

/// Each number of `kind` `held` says of a unit of `part`: by its name, or,
/// where the part names one ending in `-` -- or in `@`, a template whose
/// instances it names --, by its name's beginning.
fn of_its_units<'a>(held: &'a MemoryHeld, kind: &str, part: &Measured) -> Vec<(&'a str, u64)> {
    held.of(kind)
        .filter(|(unit, _)| part.units.iter().any(|named| named_by(unit, named)))
        .collect()
}

/// What a part's units hold at the readout ([`at_the_readout`]).
#[derive(Debug, PartialEq, Eq)]
struct HeldAtTheReadout {
    /// All they hold: each unit's `memory.current`, as systemd says it.
    now: u64,
    /// Of it, what the kernel cannot take back: each unit's anonymous and
    /// shared memory and the kernel's for it but its reclaimable slab, read
    /// from its group a moment after `now`.
    kept: u64,
    /// The units both numbers are of.
    read: usize,
    /// The units of the part that said either.
    said: usize,
}

impl HeldAtTheReadout {
    /// Of what they hold, what the kernel can take back under pressure: their
    /// file pages and their reclaimable slab (measurement 0240, amended
    /// 2027-01-01). Approximate by what the group gained or gave between the
    /// two readings, and none where it gave more than it held.
    fn reclaimable(&self) -> u64 {
        self.now.saturating_sub(self.kept)
    }
}

/// What the units of `part` that `held` says both numbers of hold at the
/// readout, and of it what the kernel cannot take back, beside how many of
/// the part's units said either: so that a part's peak is read at once as
/// growth of what it cannot give back or of what the kernel can take back,
/// which its group's peak counts as well (measurement 0240, amended
/// 2027-01-01). Nothing where no unit of the part says both.
fn at_the_readout(held: &MemoryHeld, part: &Measured) -> Option<HeldAtTheReadout> {
    let now: BTreeMap<&str, u64> = of_its_units(held, "now", part).into_iter().collect();
    let kept: BTreeMap<&str, u64> = of_its_units(held, "used", part).into_iter().collect();
    let said = now.keys().chain(kept.keys()).collect::<BTreeSet<_>>().len();
    now.iter()
        .filter_map(|(unit, now)| {
            Some(HeldAtTheReadout {
                now: *now,
                kept: *kept.get(unit)?,
                read: 1,
                said,
            })
        })
        .reduce(|sum, unit| HeldAtTheReadout {
            now: sum.now + unit.now,
            kept: sum.kept + unit.kept,
            read: sum.read + unit.read,
            said,
        })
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

/// Verifies: REQ-UPDATE-228. Technique: partition. Oracle: specification.
///
/// A unit gone before any readout is judged by what was said as it ended
/// -- by its own program every time, by systemd where systemd says it --,
/// the largest standing: a console of both kinds of line, and of one unit
/// said twice.
#[test]
fn a_unit_gone_before_a_readout_is_held_to_what_was_said_as_it_ended() {
    let said = "\
[   39.70] atomos-update[1991]: [unit-memory-peak] atomos-update-receive@2-10.0.2.15:7443-10.0.2.2:37380.service held at most 2621440 bytes
[   39.83] systemd[1]: atomos-update-receive@2-10.0.2.15:7443-10.0.2.2:37380.service: Consumed 1.072s CPU time, 2.4M memory peak.
[   39.84] systemd[1]: atomos-keyring.service: Consumed 251ms CPU time, 130.7M memory peak.
[   40.01] atomos-update[1991]: [push-ended] the push of tester at [::ffff:10.0.2.2]:37380 ended: written 20261226t0422z
[   41.00] atomos-update[2000]: [unit-memory-peak] atomos-update-raise.service held at most 3100000 bytes
[   42.00] atomos-update[2001]: [unit-memory-peak] atomos-update-raise.service held at most 3300000 bytes
";
    let held = held_as_its_units_stopped(said, "test");
    let units: BTreeMap<&str, u64> = held.of("unit").collect();
    assert_eq!(
        units,
        BTreeMap::from([
            // Its own 2,621,440 against systemd's 2.4M, the most that
            // stands for: 2.5 MiB.
            (
                "atomos-update-receive@2-10.0.2.15:7443-10.0.2.2:37380.service",
                2_621_440
            ),
            ("atomos-keyring.service", in_bytes("130.7M").unwrap_or(0)),
            // Two parts of one unit, the later having seen more.
            ("atomos-update-raise.service", 3_300_000),
        ])
    );
}

/// Verifies: REQ-UPDATE-228. Technique: partition. Oracle: specification.
///
/// A part counted once holds its units as if all held their peaks at
/// once, and a template's instances by the largest: a publication asks a
/// machine one thing at a time -- its report, then its push (decision
/// 0098) --, so that one instance of each template runs for it. The sums
/// worked by hand.
#[test]
fn a_part_counted_once_sums_its_units_and_takes_a_template_s_largest_instance() {
    let push = atomos_config::requirements::PUSHES;
    let peaks = [
        (
            "atomos-update-receive@0-10.0.2.15:7443-10.0.2.2:43788.service",
            2_500_000,
        ),
        (
            "atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service",
            2_700_000,
        ),
        ("atomos-update-brake-clock.service", 2_000_000),
        ("atomos-update-report@0-4807-345.service", 1_900_000),
        ("atomos-update-report@0-533-345.service", 2_100_000),
    ];
    assert_eq!(once(&peaks, &push), 2_700_000 + 2_000_000 + 2_100_000);
    // A unit no part names counts nothing.
    assert_eq!(
        once(&[("atomos-update-push-a@0-1-345.service", 9)], &push),
        0
    );
    assert!(named_by(
        "atomos-pool-import-data.service",
        "atomos-pool-import-"
    ));
    assert!(named_by("nftables.service", "nftables.service"));
    assert!(!named_by("nftables.service.d", "nftables.service"));
}

/// Verifies: REQ-UPDATE-228. Technique: boundary. Oracle: specification.
///
/// A receiver that held more than a push's share turns the run red,
/// naming the part and both numbers (measurement 0240, decision 0099):
/// the share itself, and a byte beyond it.
#[test]
fn a_receiver_over_a_push_s_share_turns_the_run_red() {
    let push = atomos_config::requirements::PUSHES;
    let share = push.share_with(1, 0);
    let receiver = "atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service";
    let judged = |bytes: u64| {
        let said = format!("[unit-memory-peak] {receiver} held at most {bytes} bytes\n");
        std::panic::catch_unwind(|| {
            drop(every_part_within_its_share(
                &held_as_its_units_stopped(&said, "test"),
                "test",
                &[push],
                0,
            ));
        })
    };
    assert!(judged(share).is_ok());
    let over = judged(share + 1).expect_err("red");
    let said = over.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        said.contains(&format!(
            "a push held {} bytes, more than the {share}",
            share + 1
        )),
        "{said}"
    );
}

/// Verifies: REQ-UPDATE-228. Technique: state-transition. Oracle:
/// specification.
///
/// A share exceeded is red at the test's end, after every step that
/// follows the reading, and a part that showed no unit beside it; where
/// such a step is red itself, its own words turn the test red and the
/// share is said beside them.
#[test]
fn a_share_exceeded_is_red_at_the_test_s_end_and_hides_no_later_step() {
    let push = atomos_config::requirements::PUSHES;
    let over = push.share_with(1, 0) + 1;
    let said = format!(
        "[unit-memory-peak] atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service held \
         at most {over} bytes\n"
    );
    let judged = || {
        every_part_within_its_share(
            &held_as_its_units_stopped(&said, "test"),
            "test",
            &[push, atomos_config::requirements::KEYRING],
            0,
        )
    };
    let words = |red: Box<dyn std::any::Any + Send>| {
        red.downcast_ref::<String>()
            .cloned()
            .or_else(|| red.downcast_ref::<&str>().map(|said| (*said).to_owned()))
            .unwrap_or_default()
    };
    let exceeded = format!("a push held {over} bytes");

    let reached = std::cell::Cell::new(false);
    let red = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _shares = judged();
        reached.set(true);
    }))
    .expect_err("red for the share");
    assert!(reached.get(), "the step after the reading ran");
    let red = words(red);
    assert!(red.contains(&exceeded), "{red}");
    assert!(red.contains("no unit of which said a peak"), "{red}");

    let red = std::panic::catch_unwind(|| {
        let _shares = judged();
        panic!("the later step's own red");
    })
    .expect_err("red for the later step");
    assert_eq!(words(red), "the later step's own red");

    let found = [exceeded.clone()];
    let Ending::Said(beside) = ending(&found, true) else {
        panic!("what was found is not said beside another step's red");
    };
    assert!(beside.contains(&exceeded), "{beside}");
    assert_eq!(ending(&found, false), Ending::Red(exceeded));
    assert_eq!(ending(&[], true), Ending::Held);
    assert_eq!(ending(&[], false), Ending::Held);
}

/// Verifies: REQ-UPDATE-228. Technique: partition. Oracle: specification.
///
/// What a part holds at the readout is said whole and split into what the
/// kernel cannot take back and what it can, summed over every unit of the
/// part that said both numbers and counting every unit that said either:
/// the keyring's numbers of 1c56c9074cb's first probe run (measurement
/// 0240, amended 2027-01-01); a unit that said only its `memory.current`,
/// and one that said only what it cannot give back, left out of the sum
/// but counted; a group that gave more than systemd said it held, nothing
/// the kernel can take back; and a part with no unit that said both,
/// nothing said.
#[test]
fn a_part_at_the_readout_is_split_into_what_it_cannot_give_back_and_what_can_be_taken() {
    let keyring = atomos_config::requirements::KEYRING;
    let said = |numbers: &[(&str, &str, u64)]| MemoryHeld {
        numbers: numbers
            .iter()
            .map(|(kind, unit, value)| (((*kind).to_owned(), (*unit).to_owned()), *value))
            .collect(),
    };
    let held = said(&[
        ("now", "atomos-keyring.service", 4_403_200),
        ("used", "atomos-keyring.service", 2_312_896),
        ("now", "zfs-zed.service", 5_000_000),
        ("now", "atomos-pool-import-a.service", 300),
        ("used", "atomos-pool-import-a.service", 100),
        ("now", "atomos-pool-import-b.service", 50),
        ("used", "atomos-pool-import-b.service", 20),
        ("now", "atomos-pool-create-a.service", 7_000),
        ("used", "atomos-pool-create-b.service", 9_000),
    ]);
    let readout = at_the_readout(&held, &keyring);
    assert_eq!(
        readout,
        Some(HeldAtTheReadout {
            now: 4_403_200,
            kept: 2_312_896,
            read: 1,
            said: 1,
        })
    );
    assert_eq!(
        readout.map(|readout| readout.reclaimable()),
        Some(2_090_304)
    );
    assert_eq!(
        at_the_readout(&held, &atomos_config::requirements::POOL),
        Some(HeldAtTheReadout {
            now: 350,
            kept: 120,
            read: 2,
            said: 4,
        })
    );
    assert_eq!(
        at_the_readout(&held, &atomos_config::requirements::ZED),
        None
    );
    assert_eq!(
        at_the_readout(&held, &atomos_config::requirements::JOURNAL),
        None
    );
    let gave_more = at_the_readout(
        &said(&[
            ("now", "systemd-journald.service", 100),
            ("used", "systemd-journald.service", 104),
        ]),
        &atomos_config::requirements::JOURNAL,
    );
    assert_eq!(gave_more.map(|readout| readout.reclaimable()), Some(0));
}
