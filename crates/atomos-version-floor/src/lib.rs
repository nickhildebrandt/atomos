// SPDX-License-Identifier: Apache-2.0

//! The minimum version a machine's TPM holds (roadmap M9.19, Q-383,
//! [decision 0078]): how a day is counted in its counter, and where the
//! unit that reads it at a start leaves what it read for the units that
//! reach no TPM -- the facts the build writes into the units and
//! `atomos-update` reads and writes.
//!
//! **One NV counter**,
//! `atomos_cryptography::tpm_policy::nv::NvIndex::Minimum`, in the owner's
//! range of NV indices. A counter is the one object of a TPM whose value
//! nothing lowers: `TPM2_NV_Increment` adds one, nothing else writes it, and
//! an index taken away and defined again starts above the highest count any
//! counter of the TPM ever had -- neither `TPM2_Clear` nor a hierarchy's
//! holder lowers the minimum. atomos Setup defines it and counts it to the
//! installed version's day as it installs the machine
//! (`atomos_tpm::nv::lay`); `atomos-update` reads it, held to its Name, and
//! raises it, and nothing at run time defines it.
//!
//! **A day is counted, from [`EPOCH_DAY`]**: a count of 1 is that day, 2
//! the day after. A version is its build's moment to the minute (Q-325); a
//! counter adds one at a time, so a minute's count would take some 525,600
//! increments a year and the first definition as many since the epoch.
//! A day's takes 365, and the minimum is the day of the version marked
//! good: a version of an earlier day is refused, one of the same day is
//! held to the version that runs by the updater, as before (decision 0078,
//! "The granularity").
//!
//! **Beside it, the last version marked good** ([`proven`], decision
//! 0094): what a version is held to at every start, and in the minimum's
//! place while the minimum is ahead of the clock -- in the TPM too, so that
//! it outlives every start, with a pool or without.
//!
//! [decision 0078]: ../../../docs/decisions/0078-the-tpm-anchored-minimum-version.md
//!
//! A crate of its own, out of the image's build (repo-structure R1): the
//! build writes the units that hold the counter, `atomos-update` on the
//! machine reads what they leave, and neither links the other's side.
//!
//! The counter's count for a day, and the day back from it:
//!
//! ```
//! use atomos_version_floor::{EPOCH_DAY, count, day};
//!
//! assert_eq!(count(EPOCH_DAY), 1);
//! assert_eq!(day(count(EPOCH_DAY + 346)), EPOCH_DAY + 346);
//! ```

#![forbid(unsafe_code)]

pub mod proven;

/// The day a count of 1 is, as days since 1970-01-01: 2026-01-01, before
/// the first version atomos built (Q-325, 2026-12-13).
pub const EPOCH_DAY: i64 = 20_454;

/// Where the unit that reads the minimum leaves what it read for the units
/// that reach no TPM -- the writer of a push and the report: the count,
/// [`COUNT`], or why it was not read, [`FAILED`]; and the record beside it
/// ([`proven`]); and the check's pass, [`HELD`]. The check writes it at
/// every start, and again after the raise counted.
pub const DIRECTORY: &str = "/run/atomos-update-floor";

/// The count's file under [`DIRECTORY`]: eight bytes, most significant
/// first, as the counter holds it.
pub const COUNT: &str = "count";

/// The file under [`DIRECTORY`] that says, in a line, why the minimum was
/// not read: there in [`COUNT`]'s place.
pub const FAILED: &str = "failed";

/// The file under [`DIRECTORY`] the check of the minimum (`atomos-update
/// floor check`) leaves on its passing verdicts alone, the version that runs
/// held to the minimum, and takes away before it reads anything: what
/// `boot-complete.target` asserts (`AssertPathExists=`), so that a boot is
/// marked good on the check's own pass, never on its unit's state -- which
/// systemd 257 may count as done while the check still runs (roadmap
/// M9.101). Of `/run`, so that a pass lasts the boot it was left in and no
/// longer.
pub const HELD: &str = "held";

/// [`HELD`] under [`DIRECTORY`], whole: the path `boot-complete.target`
/// asserts.
pub const PASS: &str = "/run/atomos-update-floor/held";

/// How long the check of the minimum waits for the clock to be set, in
/// seconds: two minutes -- and only for a version of an earlier day than
/// the minimum, the one verdict the clock decides: it is told from a
/// minimum ahead of the clock by a clock that is today's, never by the
/// firmware's, which whoever reaches its setup may set back (decision
/// 0078). A version of the minimum's day or later is held without it, and
/// its boot's assessment waits for no clock (decision 0078, as amended
/// 2026-12-26). The first samples of the clock's keeper set the clock
/// within seconds of a network; a machine whose clock is not set within two
/// minutes is offline, or refused by its servers, and waiting longer delays
/// the trial's verdict without changing it.
pub const CLOCK_PATIENCE: u32 = 120;

/// How long the unit that raises the minimum waits for the clock to be set
/// before it judges a version's day, in seconds: five minutes. It raises
/// nothing without it, and its wait holds back nothing but itself and a
/// push's writer, which starts after it.
pub const RAISE_CLOCK_PATIENCE: u32 = 300;

/// The word that tells `atomos-update floor check`, `floor held` and
/// `floor outstanding` something can set the machine's clock
/// (`atomos_config::schema::time::settable`): a verdict that needs the
/// clock waits for it [`CLOCK_PATIENCE`] at most, and a raise held back is
/// the clock's to make, as it comes.
pub const SETTABLE: &str = "settable";

/// And the word that tells them nothing the machine reaches can, as the
/// configuration has it: a verdict that needs the clock asks the kernel
/// once, and a raise held back is a time source's to make, one the
/// configuration gives it.
pub const UNSETTABLE: &str = "unsettable";

/// The day number -- days since 1970-01-01 -- a count stands for.
#[must_use]
pub fn day(count: u64) -> i64 {
    EPOCH_DAY.saturating_add(i64::try_from(count).unwrap_or(i64::MAX).saturating_sub(1))
}

/// The count that stands for the day `day` -- days since 1970-01-01: 1 for
/// [`EPOCH_DAY`] and every day before it, which no version is of.
#[must_use]
pub fn count(day: i64) -> u64 {
    u64::try_from(day.saturating_sub(EPOCH_DAY).saturating_add(1))
        .unwrap_or(0)
        .max(1)
}

/// The minimum, as its counter holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// Its count.
    pub count: u64,
}

impl Floor {
    /// The day number -- days since 1970-01-01 -- the minimum version is
    /// of.
    #[must_use]
    pub fn day(self) -> i64 {
        day(self.count)
    }
}

#[cfg(test)]
mod tests {
    use super::{DIRECTORY, EPOCH_DAY, Floor, HELD, PASS, count, day};

    #[test]
    fn the_pass_boot_complete_asserts_is_the_one_the_check_leaves() {
        // Requirement: roadmap M9.101 -- the target asserts the file the
        // check leaves. Oracle: the directory and the file's own names.
        assert_eq!(PASS, format!("{DIRECTORY}/{HELD}"));
    }

    #[test]
    fn a_count_is_a_day_from_the_first_of_2026() {
        assert_eq!(day(1), EPOCH_DAY);
        assert_eq!(day(348), EPOCH_DAY + 347);
        assert_eq!(count(EPOCH_DAY), 1);
        assert_eq!(count(EPOCH_DAY + 347), 348);
        // A day before the epoch, which no version is of, counts as the
        // epoch; a count the TPM never gives, none, as the day before.
        assert_eq!(count(EPOCH_DAY - 40), 1);
        assert_eq!(day(0), EPOCH_DAY - 1);
        // Neither overflows.
        assert_eq!(day(u64::MAX), i64::MAX);
        assert_eq!(
            count(i64::MAX),
            u64::try_from(i64::MAX - EPOCH_DAY + 1).expect("fits")
        );
        for counted in [1, 2, 365, 10_000] {
            assert_eq!(count(day(counted)), counted);
        }
        assert_eq!(Floor { count: 348 }.day(), EPOCH_DAY + 347);
    }
}
