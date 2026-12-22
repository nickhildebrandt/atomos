// SPDX-License-Identifier: Apache-2.0

//! The processor package's energy, as Intel's RAPL counts it through the
//! kernel's powercap interface, and the power drawn between two readings
//! (decision 0263): written once for the power claim at idle and the heat
//! claim under load.
//!
//! `energy_uj` counts microjoules and wraps at `max_energy_range_uj`; a
//! counter lower than before has wrapped once, which a reading a minute
//! apart cannot do twice (the range is some 262 kJ, hours at a laptop's
//! package power).

use crate::machine::{self, Machine};

/// The processor's package, RAPL's first zone.
pub const PACKAGE: &str = "/sys/class/powercap/intel-rapl:0";

/// The package's counter at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// When it was read, on the wall clock, in nanoseconds.
    pub at: i64,
    /// What it counted, in microjoules.
    pub microjoules: i64,
    /// Where it wraps, in microjoules.
    pub range: i64,
}

impl Reading {
    /// `machine`'s package counter, read at `at`.
    ///
    /// # Errors
    ///
    /// Where the machine has no RAPL package, or it cannot be read.
    pub fn of(machine: &Machine, at: i64) -> Result<Self, machine::Error> {
        Ok(Self {
            at,
            microjoules: machine.integer(&format!("{PACKAGE}/energy_uj"))?,
            range: machine.integer(&format!("{PACKAGE}/max_energy_range_uj"))?,
        })
    }
}

/// The milliwatts the package drew from `before` to `after`: microjoules a
/// millisecond. None where no millisecond passed.
#[must_use]
pub fn milliwatts(before: &Reading, after: &Reading) -> Option<i64> {
    let mut used = after.microjoules - before.microjoules;
    if used < 0 {
        used += after.range;
    }
    let milliseconds = (after.at - before.at) / 1_000_000;
    (milliseconds > 0).then(|| used / milliseconds)
}

#[cfg(test)]
mod tests {
    use super::{PACKAGE, Reading, milliwatts};
    use crate::machine::Machine;

    #[test]
    fn the_package_s_counter_is_read_with_its_range() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path(PACKAGE)).expect("laid out");
        machine
            .write(&format!("{PACKAGE}/energy_uj"), "9094312411\n")
            .expect("written");
        assert!(Reading::of(&machine, 5).is_err(), "no range yet");
        machine
            .write(&format!("{PACKAGE}/max_energy_range_uj"), "262143328850\n")
            .expect("written");
        assert_eq!(
            Reading::of(&machine, 5).expect("read"),
            Reading {
                at: 5,
                microjoules: 9_094_312_411,
                range: 262_143_328_850
            }
        );
    }

    #[test]
    fn power_is_microjoules_a_millisecond_across_a_wrap_too() {
        let at = |at: i64, microjoules: i64| Reading {
            at,
            microjoules,
            range: 1_000_000_000,
        };
        // 60 s at 1.5 W: 90 J.
        assert_eq!(
            milliwatts(&at(0, 100), &at(60_000_000_000, 90_000_100)),
            Some(1_500)
        );
        assert_eq!(
            milliwatts(&at(0, 990_000_000), &at(10_000_000_000, 5_000_000)),
            Some(1_500)
        );
        assert_eq!(milliwatts(&at(0, 0), &at(999_999, 7)), None);
    }
}
