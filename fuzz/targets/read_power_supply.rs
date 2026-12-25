// SPDX-License-Identifier: Apache-2.0

//! A power supply's `uevent` file as `atomos-power` reads it (§7: every
//! parser boundary; decision 0202): `POWER_SUPPLY_*` lines a driver
//! writes, which a battery's firmware fills.
//!
//! What reads holds to the kernel's bounds -- a percentage at most a
//! hundred, an amount's full one above nought -- and every supply taken
//! together says a percentage of at most a hundred, low only on battery.
//!
//! Checksums: none.

use atomos_power::supply::{LOW, Supply, read};

/// One run: the input read as one file, and the input split at its NULs
/// as several, taken together.
fn exercise(data: &[u8]) {
    if let Ok(source) = read(data) {
        assert!(source.capacity.is_none_or(|percent| percent <= 100));
        assert!(source.energy.is_none_or(|amount| amount.full > 0));
        assert!(source.charge.is_none_or(|amount| amount.full > 0));
    }
    let sources: Vec<_> = data
        .split(|byte| *byte == 0)
        .filter_map(|piece| read(piece).ok())
        .collect();
    let supply = Supply::of(&sources);
    let percent = supply.battery.and_then(|battery| battery.percent);
    assert!(percent.is_none_or(|percent| percent <= 100));
    assert_eq!(
        supply.low(),
        supply.on_battery() && percent.is_some_and(|percent| percent <= LOW)
    );
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_power_supply: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
