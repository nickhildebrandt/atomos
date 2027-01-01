// SPDX-License-Identifier: Apache-2.0

//! A power supply's `uevent` file as `atomos-power` reads it (§7: every
//! parser boundary; decision 0202): `POWER_SUPPLY_*` lines a driver
//! writes, which a battery's firmware fills; and the files of a battery's
//! charge control, its thresholds and its charging behaviour.
//!
//! What reads holds to the kernel's bounds -- a percentage at most a
//! hundred, an amount's full one above nought -- and every supply taken
//! together says a percentage of at most a hundred, low only on battery;
//! its fuel gauge a limit below a hundred, a battery held at it only
//! where none charges or discharges, a time to empty only while one
//! discharges and the machine runs on them -- the gauge's reading of a
//! drained battery the supply's own, on battery exactly where it says so
//! (decision 0448) -- and a time to full only while one charges; and a
//! supply its firmware does not place in the machine changes nothing of
//! either (decision 0202 as amended 2027-01-01, attack-r70-1).
//!
//! Checksums: none.

use std::time::Duration;

use atomos_power::critical::Moment;
use atomos_power::gauge::{Flow, Gauge, Reading};
use atomos_power::supply::{
    Control, Place, Source, Supply, behaviour, charge_type, read, threshold,
};

/// A low battery's charge in per cent, the oracle's own: the warning of the
/// runtime catalogue's battery row (Q-631 P-5, roadmap M7.18).
const LOW: u8 = 20;

/// One supply of a piece of the input: its `uevent` up to the first byte
/// 1, and after it, each after another byte 1, the files of its charge
/// control -- its start and end thresholds, its behaviour and its charge
/// type -- as `listed` lays them beside a battery placed in the machine.
fn supplied(piece: &[u8]) -> Option<Source> {
    let mut parts = piece.split(|byte| *byte == 1);
    let mut source = read(parts.next()?).ok()?;
    source.place = Place::Machine;
    let mut next = || parts.next().unwrap_or_default();
    source.control = Control {
        start: threshold(next()).ok(),
        end: threshold(next()).ok(),
        behaviour: behaviour(next()).ok(),
        charge_type: charge_type(next()).ok(),
    };
    assert!(source.control.start.is_none_or(|percent| percent <= 100));
    assert!(source.control.end.is_none_or(|percent| percent <= 100));
    Some(source)
}

/// One run: the input read as one file, and the input split at its NULs
/// as several, each with its charge control, taken together.
fn exercise(data: &[u8]) {
    if let Ok(source) = read(data) {
        assert!(source.capacity.is_none_or(|percent| percent <= 100));
        assert!(source.energy.is_none_or(|amount| amount.full > 0));
        assert!(source.charge.is_none_or(|amount| amount.full > 0));
    }
    let sources: Vec<_> = data.split(|byte| *byte == 0).filter_map(supplied).collect();
    let supply = Supply::of(&sources);
    let percent = supply.battery.and_then(|battery| battery.percent);
    assert!(percent.is_none_or(|percent| percent <= 100));
    assert_eq!(
        supply.low(),
        supply.on_battery() && percent.is_some_and(|percent| percent <= LOW)
    );
    let reading = Reading::of(&sources);
    // One fact, said twice (decision 0448): the machine runs on its
    // batteries exactly where the gauge reads one of them drained.
    assert_eq!(reading.drains, !supply.mains);
    assert!(reading.limit.is_none_or(|limit| limit < 100));
    assert!(!reading.held || reading.flow == Flow::Neither);
    let gauged = Gauge::new(Duration::ZERO).read(&reading, Moment::BOOT);
    assert!(gauged.to_empty.is_none() || reading.flow == Flow::Discharging);
    assert!(gauged.to_empty.is_none() || reading.drains);
    assert!(gauged.to_full.is_none() || reading.flow == Flow::Charging);
    // The same supplies again, each where no firmware places it: they
    // count for nothing.
    let apart = sources.iter().map(|source| Source {
        place: Place::Apart,
        ..*source
    });
    let beside: Vec<Source> = sources.iter().copied().chain(apart).collect();
    assert_eq!(Supply::of(&beside), supply);
    assert_eq!(Reading::of(&beside), reading);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
