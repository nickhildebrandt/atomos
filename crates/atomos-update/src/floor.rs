// SPDX-License-Identifier: Apache-2.0

//! The minimum version the machine's TPM holds (roadmap M9.19, Q-383,
//! decision 0078), as the updater reads it: a day, counted in an NV counter
//! nothing lowers ([`atomos_image::floor`]). What its units read of the TPM
//! the program holds to what runs and to what a manifest brings:
//!
//! - **held**: before `boot-complete.target`, the version that runs -- the
//!   name the manifest beside its UKI proves ([`crate::proof`],
//!   [`crate::machine::Machine::runs`]) -- is of the minimum's day or later;
//!   one of an earlier day, started from the boot menu or an ESP changed,
//!   fails the check, and a version on trial falls back for it;
//! - **raised**: once the version that runs is marked good, the counter is
//!   counted up to its day ([`target`]), never past tomorrow's -- a build
//!   host's clock ahead raises it by a day at most past the truth;
//! - **judged**: a manifest of a version of an earlier day than the minimum
//!   is refused ([`crate::judged`]).
//!
//! A minimum after tomorrow is none of these ([`Minimum::Ahead`]): the
//! counter counted ahead, which nothing lowers. It is said loudly on every
//! start and not enforced -- never a version refused, nor a trial failed,
//! for it. In its place, the check holds the version that runs to the last
//! version a manifest proved and the machine marked good, as recorded in
//! `/var` ([`atomos_image::floor::PROVEN`]): a version of an earlier day
//! fails it -- what root may take away, unlike the counter, and so a floor
//! against a rollback by the boot menu or an offline change of the ESP,
//! not against root. After tomorrow by a clock chrony set ([`Clock`]): a
//! firmware's clock set back makes any minimum look ahead, so the check of
//! a trial holds a version below the minimum to it where chrony did not
//! set the clock -- closed, not open.

use atomos_image::floor::Floor;
use atomos_vault::administrator::Day;

/// The day the version `version`, `20261213T1200Z`, was built on; nothing
/// for a moment of no day.
#[must_use]
pub fn day_of(version: &str) -> Option<Day> {
    let digits = version.get(..8)?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..])
        .parse()
        .ok()
}

/// The day the minimum version `floor` is of.
#[must_use]
pub fn day(floor: Floor) -> Day {
    Day::at(0).days_later(floor.day())
}

/// The minimum version, as it stands against the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Minimum {
    /// Of today or before, or tomorrow -- a build host's clock a little
    /// ahead of the machine's: in force, every version of an earlier day
    /// refused.
    InForce(Day),
    /// After tomorrow: no version was marked good on a day to come, and
    /// [`target`] never counts past tomorrow -- so the counter was
    /// counted ahead by something else that may open the TPM, or a counter
    /// of another system's ran higher before atomos defined its own, which
    /// the TPM then started above it. Nothing lowers it again; so it is not
    /// enforced, rather than refuse every version until its day comes, and
    /// a version is held to the one that runs alone, as before the minimum
    /// (decision 0078, "The residual risk").
    Ahead {
        /// The day it is of.
        day: Day,
        /// The day after today.
        tomorrow: Day,
    },
}

impl Minimum {
    /// The minimum `floor` on `today`.
    #[must_use]
    pub fn of(floor: Floor, today: Day) -> Self {
        let (day, tomorrow) = (day(floor), today.days_later(1));
        if day > tomorrow {
            Self::Ahead { day, tomorrow }
        } else {
            Self::InForce(day)
        }
    }

    /// The day a version has to be of, where the minimum is in force.
    #[must_use]
    pub fn enforced(self) -> Option<Day> {
        match self {
            Self::InForce(day) => Some(day),
            Self::Ahead { .. } => None,
        }
    }
}

/// What is said, loudly and on every start, of a minimum ahead of the clock
/// (decision 0078): what it means, what is done instead, and the way back.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "this machine's TPM holds a minimum version of {day}, after tomorrow, {tomorrow}: no version \
     was marked good on a day to come, so its counter was counted ahead -- by a process that may \
     open the TPM, or a counter of another system's that ran higher before atomos defined its \
     own. The minimum is not enforced: an update is taken where it is newer than the version \
     that runs, as before the minimum was kept, and a version is held to the last one proven \
     and marked good as recorded in /var alone, which root may take away. Nothing lowers the \
     counter: the state ends by itself on {day}, or \
     with another TPM -- a firmware TPM whose NV memory the firmware's setup erases, or a \
     discrete one replaced -- and the machine installed again (decision 0078)"
)]
pub struct Ahead {
    /// The day it is of.
    pub day: Day,
    /// The day after today.
    pub tomorrow: Day,
}

/// The clock the check of the boot's assessment tells a minimum ahead of
/// the clock by (decision 0078).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    /// Set by chrony on this start, from a source that proved who it is:
    /// today is the day it gives.
    Synchronised(Day),
    /// Not set by chrony within the unit's wait
    /// ([`atomos_image::floor::CLOCK_PATIENCE`]): the firmware's, which
    /// whoever reaches its setup may set to any day.
    Unsynchronised,
}

/// Why the version that runs is not held to the minimum, or the minimum
/// not raised to it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A version of no day.
    #[error("the version that runs, {version:?}, is no moment, and is not held to the minimum")]
    Unversioned {
        /// What it is said to be.
        version: String,
    },
    /// A version built later than tomorrow.
    #[error(
        "the version that runs is said to be {version}, built after {tomorrow}: a version from \
         the future -- the build host's clock ahead -- would raise the minimum above every \
         release before it, and it is not raised"
    )]
    Future {
        /// What it is said to be.
        version: String,
        /// The day after today.
        tomorrow: Day,
    },
    /// A version of a day before the minimum.
    #[error(
        "{version} runs, and this machine's TPM holds a minimum version of {floor}: a version \
         marked good here is never gone back from -- one started on trial falls back, and one \
         started by hand from the boot menu, or by an ESP changed, is said so here"
    )]
    Below {
        /// The version that runs.
        version: String,
        /// The minimum's day.
        floor: Day,
    },
    /// A version of a day before the minimum, and no clock chrony set to
    /// tell the minimum ahead of it by.
    #[error(
        "{version} runs, and this machine's TPM holds a minimum version of {floor}, a later day, \
         and chrony did not set the clock within {seconds} seconds: a minimum ahead of the clock \
         is not enforced, and the firmware's clock, which whoever reaches its setup may set \
         back, would make any minimum look ahead -- so the version is held below it. One on \
         trial falls back; one started by hand from the boot menu is said so, and judged again \
         once the clock is set, by a start of atomos-update-floor.service",
        seconds = atomos_image::floor::CLOCK_PATIENCE
    )]
    Unsynchronised {
        /// The version that runs.
        version: String,
        /// The minimum's day.
        floor: Day,
    },
    /// A version of a day before the last version proven and marked good,
    /// while the minimum is ahead of the clock.
    #[error(
        "{version} runs, and this machine's TPM holds a minimum version after tomorrow, which \
         is not enforced: in its place the version is held to {proven}, the last version a \
         manifest proved and this machine marked good, as recorded in {}/{} -- and it is of \
         an earlier day. One on trial falls back; one started by hand from the boot menu is \
         said so (decision 0078)",
        atomos_image::floor::STATE,
        atomos_image::floor::PROVEN
    )]
    BelowProven {
        /// The version that runs.
        version: String,
        /// The last version proven and marked good.
        proven: String,
    },
    /// The minimum ahead of the clock: not raised, as nothing is to be
    /// raised past it.
    #[error(transparent)]
    Ahead(#[from] Ahead),
}

/// The version that runs, `running`, held to the minimum `floor` by
/// `clock`, as the check of the boot's assessment holds it: the minimum in
/// force where the version is of its day or later -- the clock not asked
/// -- and, where it is of an earlier day, the minimum ahead of the clock
/// rather than the version below it only where a clock chrony set says the
/// minimum is after tomorrow; then the version held to `proven`, the last
/// version proven and marked good as recorded, in its place.
///
/// # Errors
///
/// [`Error::Unversioned`] where `running` is of no day; [`Error::Below`]
/// where it is of a day before a minimum in force;
/// [`Error::Unsynchronised`] where it is of a day before the minimum and
/// chrony did not set the clock; and [`Error::BelowProven`] where the
/// minimum is ahead and `running` of a day before `proven`.
pub fn held(
    floor: Floor,
    running: &str,
    clock: Clock,
    proven: Option<&str>,
) -> Result<Minimum, Error> {
    let built = day_of(running).ok_or_else(|| Error::Unversioned {
        version: running.to_owned(),
    })?;
    let minimum = day(floor);
    if built >= minimum {
        return Ok(Minimum::InForce(minimum));
    }
    let Clock::Synchronised(today) = clock else {
        return Err(Error::Unsynchronised {
            version: running.to_owned(),
            floor: minimum,
        });
    };
    match Minimum::of(floor, today) {
        Minimum::Ahead { .. } if proven.and_then(day_of).is_some_and(|proven| built < proven) => {
            Err(Error::BelowProven {
                version: running.to_owned(),
                proven: proven.unwrap_or_default().to_owned(),
            })
        }
        ahead @ Minimum::Ahead { .. } => Ok(ahead),
        Minimum::InForce(floor) => Err(Error::Below {
            version: running.to_owned(),
            floor,
        }),
    }
}

/// The count the counter `floor` is raised to, so that the minimum is the
/// day of `running`, the version marked good, judged on `today` by the
/// clock chrony set: its own where it is that day or later already.
///
/// # Errors
///
/// [`Error::Ahead`] where the minimum is after tomorrow already, and
/// [`Error::Unversioned`] or [`Error::Future`] where `running` is of no
/// day, or of a day after tomorrow.
pub fn target(floor: Floor, running: &str, today: Day) -> Result<u64, Error> {
    if let Minimum::Ahead { day, tomorrow } = Minimum::of(floor, today) {
        return Err(Ahead { day, tomorrow }.into());
    }
    let built = day_of(running).ok_or_else(|| Error::Unversioned {
        version: running.to_owned(),
    })?;
    let tomorrow = today.days_later(1);
    if built > tomorrow {
        return Err(Error::Future {
            version: running.to_owned(),
            tomorrow,
        });
    }
    Ok(atomos_image::floor::count(built.number()).max(floor.count))
}

#[cfg(test)]
mod tests {
    use atomos_image::floor::{EPOCH_DAY, Floor};
    use atomos_vault::administrator::Day;

    use super::{Ahead, Clock, Error, Minimum, day, day_of, held, target};

    fn on(day: &str) -> Day {
        day.parse().expect("a day")
    }

    /// The counter of the day `day`.
    fn of(day: &str) -> Floor {
        Floor {
            count: atomos_image::floor::count(on(day).number()),
        }
    }

    #[test]
    fn a_version_is_of_the_day_it_was_built_on() {
        assert_eq!(day_of("20261213T1200Z"), Some(on("2026-12-13")));
        assert_eq!(day_of("20261399T0000Z"), None);
        assert_eq!(day_of("2026"), None);
        assert_eq!(day_of("2026+213T1200Z"), None);
        assert_eq!(day(Floor { count: 1 }).number(), EPOCH_DAY);
        assert_eq!(day(Floor { count: 347 }), on("2026-12-13"));
    }

    #[test]
    fn the_minimum_is_raised_to_the_day_of_the_version_that_runs_and_never_lowered() {
        let today = on("2026-12-14");
        // From the first count to the day of the version that runs.
        assert_eq!(target(Floor { count: 1 }, "20261213T1200Z", today), Ok(347));
        // That day already, or later: its own count.
        assert_eq!(
            target(Floor { count: 347 }, "20261213T2359Z", today),
            Ok(347)
        );
        assert_eq!(
            target(Floor { count: 349 }, "20261213T1200Z", today),
            Ok(349)
        );
        // Tomorrow, by a clock a little behind the build host's: taken.
        assert_eq!(
            target(Floor { count: 347 }, "20261215T0000Z", today),
            Ok(349)
        );
    }

    #[test]
    fn a_version_of_no_day_or_from_the_future_raises_nothing() {
        let today = on("2026-12-14");
        let ahead = target(Floor { count: 1 }, "20991231T0000Z", today).expect_err("ahead");
        assert!(
            matches!(ahead, Error::Future { .. }),
            "{}",
            atomos_journal::said(&ahead)
        );
        assert!(
            ahead.to_string().contains("built after 2026-12-15"),
            "{}",
            atomos_journal::said(&ahead)
        );
        assert_eq!(
            target(Floor { count: 1 }, "TODAY", today),
            Err(Error::Unversioned {
                version: "TODAY".to_owned()
            })
        );
    }

    #[test]
    fn a_minimum_after_tomorrow_is_ahead_and_not_enforced() {
        let today = on("2026-12-14");
        assert_eq!(
            Minimum::of(of("2026-12-15"), today),
            Minimum::InForce(on("2026-12-15"))
        );
        assert_eq!(
            Minimum::of(of("2026-12-15"), today).enforced(),
            Some(on("2026-12-15"))
        );
        let ahead = Minimum::of(of("2126-12-16"), today);
        assert_eq!(
            ahead,
            Minimum::Ahead {
                day: on("2126-12-16"),
                tomorrow: on("2026-12-15")
            }
        );
        assert_eq!(ahead.enforced(), None);
        // Not raised: a raise past it would be no raise, and the version
        // marked good is not held to it.
        let refused = target(of("2126-12-16"), "20261213T1200Z", today).expect_err("ahead");
        assert_eq!(
            refused,
            Error::Ahead(Ahead {
                day: on("2126-12-16"),
                tomorrow: on("2026-12-15")
            })
        );
        let said = refused.to_string();
        for told in [
            "a minimum version of 2126-12-16, after tomorrow, 2026-12-15",
            "The minimum is not enforced",
            "the state ends by itself on 2126-12-16",
        ] {
            assert!(said.contains(told), "{told}: {said}");
        }
    }

    #[test]
    fn the_version_that_runs_is_held_to_the_minimum_and_the_clock_asked_only_below_it() {
        let today = Clock::Synchronised(on("2026-12-14"));
        // Of the minimum's day or later: held, whatever the clock -- the
        // firmware's, a year behind, or none chrony set.
        for clock in [Clock::Synchronised(on("2025-01-01")), Clock::Unsynchronised] {
            assert_eq!(
                held(of("2026-12-13"), "20261213T0000Z", clock, None),
                Ok(Minimum::InForce(on("2026-12-13")))
            );
        }
        // Of a day before a minimum in force: below it.
        let below = held(of("2026-12-13"), "20261212T2359Z", today, None).expect_err("below");
        assert_eq!(
            below,
            Error::Below {
                version: "20261212T2359Z".to_owned(),
                floor: on("2026-12-13")
            }
        );
        assert!(
            below
                .to_string()
                .contains("one started on trial falls back"),
            "{}",
            atomos_journal::said(&below)
        );
        // Below a minimum after tomorrow: ahead, never a trial failed.
        assert_eq!(
            held(of("2027-03-01"), "20261212T2359Z", today, None),
            Ok(Minimum::Ahead {
                day: on("2027-03-01"),
                tomorrow: on("2026-12-15")
            })
        );
        assert_eq!(
            held(of("2026-12-13"), "NOW", today, None),
            Err(Error::Unversioned {
                version: "NOW".to_owned()
            })
        );
    }

    #[test]
    fn below_the_minimum_a_clock_chrony_did_not_set_holds_the_version_below_it() {
        // A counter pumped far ahead, and a version of an earlier day: by a
        // clock chrony set, ahead -- the check passes, said loudly -- and by
        // the firmware's, which may have been set back, below: closed.
        let pumped = of("2027-03-01");
        assert_eq!(
            held(
                pumped,
                "20261212T2359Z",
                Clock::Synchronised(on("2026-12-14")),
                None
            ),
            Ok(Minimum::Ahead {
                day: on("2027-03-01"),
                tomorrow: on("2026-12-15")
            })
        );
        let unset =
            held(pumped, "20261212T2359Z", Clock::Unsynchronised, None).expect_err("closed");
        assert_eq!(
            unset,
            Error::Unsynchronised {
                version: "20261212T2359Z".to_owned(),
                floor: on("2027-03-01")
            }
        );
        // And so for a minimum in force -- the firmware's clock set back by
        // a year, which would have made it look ahead.
        assert!(matches!(
            held(
                of("2026-12-13"),
                "20261212T2359Z",
                Clock::Unsynchronised,
                None
            ),
            Err(Error::Unsynchronised { .. })
        ));
        let said = unset.to_string();
        for told in [
            "20261212T2359Z runs, and this machine's TPM holds a minimum version of 2027-03-01, a \
             later day",
            "chrony did not set the clock within 120 seconds",
            "One on trial falls back",
        ] {
            assert!(said.contains(told), "{told}: {said}");
        }
    }

    #[test]
    fn while_the_minimum_is_ahead_a_version_below_the_last_proven_fails_the_check() {
        // Review 3, minor 6: a counter pumped ahead disables the minimum;
        // the last version proven and marked good, recorded in /var, holds
        // in its place -- by its day, as the counter would have.
        let (pumped, today) = (of("2027-03-01"), Clock::Synchronised(on("2026-12-14")));
        let below = held(pumped, "20261212T2359Z", today, Some("20261213T0000Z"))
            .expect_err("below the last proven");
        assert_eq!(
            below,
            Error::BelowProven {
                version: "20261212T2359Z".to_owned(),
                proven: "20261213T0000Z".to_owned()
            }
        );
        let said = below.to_string();
        for told in [
            "20261212T2359Z runs, and this machine's TPM holds a minimum version after tomorrow",
            "the last version a manifest proved and this machine marked good, as recorded in \
             /var/lib/atomos-update-floor/proven",
            "One on trial falls back",
        ] {
            assert!(said.contains(told), "{told}: {said}");
        }
        // Of its day or later, or nothing recorded: ahead, said, passed.
        for proven in [Some("20261212T0000Z"), Some("20261211T0000Z"), None] {
            assert!(
                matches!(
                    held(pumped, "20261212T2359Z", today, proven),
                    Ok(Minimum::Ahead { .. })
                ),
                "{proven:?}"
            );
        }
        // A minimum in force is held as it was, whatever is recorded.
        assert_eq!(
            held(
                of("2026-12-12"),
                "20261212T2359Z",
                today,
                Some("20261213T0000Z")
            ),
            Ok(Minimum::InForce(on("2026-12-12")))
        );
    }
}
