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
//! for it. Beside it, and in its place, the check holds the version that
//! runs to the last version a manifest proved and the machine marked good,
//! as the TPM records it beside the counter ([`Proven`],
//! [`atomos_image::floor::proven`], decision 0094) -- written only under
//! atomos's Secure Boot state, by a policy over PCR 7: a version of an
//! earlier day fails it. With no record to hold to -- none, taken away,
//! written under another Secure Boot state, not read -- a version passes
//! while the minimum is ahead only where a manifest an administrator signed
//! for this machine, still taken, proves it: an update to its last day, or
//! the proof of a build on the day it was signed, as the first start of a
//! machine installed that day is ([`held`]) -- closed for a rollback, and
//! open for the next update, which records itself again. After tomorrow by
//! a clock its keeper set ([`Clock`]): a
//! firmware's clock set back makes any minimum look ahead, so the check of
//! a trial holds a version below the minimum to it where its keeper did not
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
     and marked good, as the TPM records it beside the counter (decision 0094). Nothing lowers \
     the counter: the state ends by itself on {day}, or \
     with another TPM -- a firmware TPM whose NV memory the firmware's setup erases, or a \
     discrete one replaced -- and the machine installed again (decision 0078)"
)]
pub struct Ahead {
    /// The day it is of.
    pub day: Day,
    /// The day after today.
    pub tomorrow: Day,
}

/// The last version proven and marked good, as the TPM records it beside
/// the minimum (decision 0094): what a version is held to at every start,
/// and in the minimum's place while the minimum is ahead of the clock.
/// There is no "none yet": a record of no version is lost
/// ([`Lost::Absent`], [`Lost::Empty`]), as the first start of a machine and
/// a start after its counter and record were taken away are one state to
/// the TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proven {
    /// The day of the last version proven and marked good.
    Of(Day),
    /// No record a version may be held to, and why.
    Lost(Lost),
}

/// Why the TPM holds no record a version may be held to (decision 0094).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// The TPM holds no index at the record's handle: no version was
    /// marked good on it yet -- the first start of a machine -- or it was
    /// taken away, by a system that holds the owner's empty authorization,
    /// or by a TPM cleared.
    Absent,
    /// An index of the record's shape under this start's Secure Boot state
    /// that holds no version: defined and never written -- its first write
    /// refused -- or written as none, which atomos never writes.
    Empty,
    /// An index of the record's shape under another write policy: written
    /// under another Secure Boot state -- the firmware's `db` or `dbx`
    /// changed, Secure Boot switched -- or made by another system, and
    /// trusted by nothing.
    Unbound,
    /// Not read: the TPM refused for as long as the unit tried, or another
    /// program's index is at its handle -- neither read nor written.
    Unread,
}

impl std::fmt::Display for Lost {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Absent => {
                "the TPM holds none at its index: no version was marked good on this TPM yet, \
                 or it was taken away, by a system that holds the owner's empty authorization, \
                 or with the TPM cleared -- which a TPM does not tell apart"
            }
            Self::Empty => {
                "the index there holds no version's day -- never written, or written as none, \
                 which atomos never writes -- and none is no record"
            }
            Self::Unbound => {
                "the index there was written under another Secure Boot state than this start's \
                 -- the firmware's db or dbx changed, Secure Boot switched, or another system \
                 made it -- and what it holds is trusted by nothing"
            }
            Self::Unread => {
                "it was not read: the TPM refused, or another program's index is at its handle"
            }
        })
    }
}

/// The clock the check of the boot's assessment tells a minimum ahead of
/// the clock by (decision 0078).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    /// Set by the clock's keeper on this start, from a source that proved who it is:
    /// today is the day it gives.
    Synchronised(Day),
    /// Not set by the clock's keeper within the unit's wait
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
    /// A version of a day before the minimum, and no clock set to
    /// tell the minimum ahead of it by.
    #[error(
        "{version} runs, and this machine's TPM holds a minimum version of {floor}, a later day, \
         and the clock was not set when asked -- for {seconds} seconds, or once where \
         nothing this machine reaches can set it: a minimum ahead of the clock \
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
    /// A version of a day before the last version proven and marked good.
    #[error(
        "{version} runs, and this machine's TPM records {proven} as the day of the last version \
         a manifest proved and this machine marked good -- a version marked good is never gone \
         back from, and this one is of an earlier day. One on trial falls back; one started by \
         hand from the boot menu is said so (decision 0078, decision 0094)"
    )]
    BelowProven {
        /// The version that runs.
        version: String,
        /// The day of the last version proven and marked good.
        proven: Day,
    },
    /// No record of the last version proven to hold a version to while the
    /// minimum is ahead of the clock, and no manifest an administrator
    /// signed for this machine, still taken, proving the version that runs.
    #[error(
        "{version} runs, and this machine's TPM holds a minimum version after tomorrow, which \
         is not enforced, and no record of the last version proven and marked good to hold it \
         to in its place: {lost}. A version is then taken where a manifest an administrator \
         signed for this machine, and still taken, proves it -- an update to its last day, or \
         the proof of a build on the day it was signed, as a machine installed that day starts \
         -- and {version} is proven by none: a build's proof past its day, or an update's, so \
         it is held closed. One on trial falls back; one started by hand from the boot menu is \
         said so. The next update published for this machine passes its trial, and records \
         itself again once it is marked good (decision 0094)"
    )]
    Unrecorded {
        /// The version that runs.
        version: String,
        /// Why there is no record.
        lost: Lost,
    },
    /// The minimum ahead of the clock: not raised, as nothing is to be
    /// raised past it.
    #[error(transparent)]
    Ahead(#[from] Ahead),
}

/// The version that runs, `running`, held to the minimum `floor` by
/// `clock`, as the check of the boot's assessment holds it, and to
/// `proven`, the last version proven and marked good as the TPM records it
/// (decision 0094): first to the record, at every start -- the raise writes
/// it before the counter, so it is ahead of a counter whose raise the TPM
/// refused; then the minimum in force where the version is of its day or
/// later -- the clock not asked -- and, where it is of an earlier day, the
/// minimum ahead of the clock rather than the version below it only where a
/// clock its keeper set says the minimum is after tomorrow. There, with no
/// record to hold it to -- none, taken away, written under another Secure
/// Boot state, not read -- the version passes only where `taken_until` --
/// the last day the manifest that proves it is taken on
/// ([`crate::proof::Proof::taken_until`]): an update's, or the proof of a
/// build of that day or the day before -- is today or later: so a record
/// taken away locks no update out, a machine installed today records the
/// version it was installed with, and a rollback to an older build, or to
/// an update older than its manifest's month, is still held.
///
/// # Errors
///
/// [`Error::Unversioned`] where `running` is of no day;
/// [`Error::BelowProven`] where it is of a day before `proven`;
/// [`Error::Below`] where it is of a day before a minimum in force;
/// [`Error::Unsynchronised`] where it is of a day before the minimum and
/// the clock's keeper did not set the clock; and [`Error::Unrecorded`] where the
/// minimum is ahead, the record lost, and no manifest still taken proves
/// it.
pub fn held(
    floor: Floor,
    running: &str,
    clock: Clock,
    proven: Proven,
    taken_until: Option<Day>,
) -> Result<Minimum, Error> {
    let built = day_of(running).ok_or_else(|| Error::Unversioned {
        version: running.to_owned(),
    })?;
    if let Proven::Of(proven) = proven
        && built < proven
    {
        return Err(Error::BelowProven {
            version: running.to_owned(),
            proven,
        });
    }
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
    match (Minimum::of(floor, today), proven) {
        (Minimum::InForce(floor), _) => Err(Error::Below {
            version: running.to_owned(),
            floor,
        }),
        (ahead @ Minimum::Ahead { .. }, Proven::Of(_)) => Ok(ahead),
        (ahead @ Minimum::Ahead { .. }, Proven::Lost(_))
            if taken_until.is_some_and(|expires| today <= expires) =>
        {
            Ok(ahead)
        }
        (Minimum::Ahead { .. }, Proven::Lost(lost)) => Err(Error::Unrecorded {
            version: running.to_owned(),
            lost,
        }),
    }
}

/// The count the counter `floor` is raised to, so that the minimum is the
/// day of `running`, the version marked good, judged on `today` by the
/// clock its keeper set: its own where it is that day or later already.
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

    use super::{Ahead, Clock, Error, Lost, Minimum, Proven, day, day_of, held, target};

    fn on(day: &str) -> Day {
        day.parse().expect("a day")
    }

    /// The counter of the day `day`.
    fn of(day: &str) -> Floor {
        Floor {
            count: atomos_image::floor::count(on(day).number()),
        }
    }

    /// Verifies: REQ-UPDATE-74. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_version_is_of_the_day_it_was_built_on() {
        assert_eq!(day_of("20261213T1200Z"), Some(on("2026-12-13")));
        assert_eq!(day_of("20261399T0000Z"), None);
        assert_eq!(day_of("2026"), None);
        assert_eq!(day_of("2026+213T1200Z"), None);
        assert_eq!(day(Floor { count: 1 }).number(), EPOCH_DAY);
        assert_eq!(day(Floor { count: 347 }), on("2026-12-13"));
    }

    /// Verifies: REQ-UPDATE-78. Technique: boundary, partition. Oracle: specification.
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

    /// Verifies: REQ-UPDATE-79. Technique: partition. Oracle: specification.
    #[test]
    fn a_version_of_no_day_or_from_the_future_raises_nothing() {
        let today = on("2026-12-14");
        let ahead = target(Floor { count: 1 }, "20991231T0000Z", today).expect_err("ahead");
        assert!(
            matches!(ahead, Error::Future { .. }),
            "{}",
            atomos_error::said(&ahead)
        );
        assert!(
            ahead.to_string().contains("built after 2026-12-15"),
            "{}",
            atomos_error::said(&ahead)
        );
        assert_eq!(
            target(Floor { count: 1 }, "TODAY", today),
            Err(Error::Unversioned {
                version: "TODAY".to_owned()
            })
        );
    }

    /// Verifies: REQ-UPDATE-83. Technique: boundary, partition. Oracle: specification.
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

    /// Verifies: REQ-UPDATE-74, REQ-UPDATE-67. Technique: boundary, partition.
    /// Oracle: specification.
    #[test]
    fn the_version_that_runs_is_held_to_the_minimum_and_the_clock_asked_only_below_it() {
        let today = Clock::Synchronised(on("2026-12-14"));
        // Of the minimum's day or later: held, whatever the clock -- the
        // firmware's, a year behind, or none set.
        for clock in [Clock::Synchronised(on("2025-01-01")), Clock::Unsynchronised] {
            assert_eq!(
                held(
                    of("2026-12-13"),
                    "20261213T0000Z",
                    clock,
                    Proven::Lost(Lost::Absent),
                    None
                ),
                Ok(Minimum::InForce(on("2026-12-13")))
            );
        }
        // Of a day before a minimum in force: below it.
        let below = held(
            of("2026-12-13"),
            "20261212T2359Z",
            today,
            Proven::Lost(Lost::Absent),
            None,
        )
        .expect_err("below");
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
            atomos_error::said(&below)
        );
        // Below a minimum after tomorrow: ahead, never a trial failed --
        // held to the record of its own day.
        assert_eq!(
            held(
                of("2027-03-01"),
                "20261212T2359Z",
                today,
                Proven::Of(on("2026-12-12")),
                None
            ),
            Ok(Minimum::Ahead {
                day: on("2027-03-01"),
                tomorrow: on("2026-12-15")
            })
        );
        assert_eq!(
            held(
                of("2026-12-13"),
                "NOW",
                today,
                Proven::Lost(Lost::Absent),
                None
            ),
            Err(Error::Unversioned {
                version: "NOW".to_owned()
            })
        );
    }

    /// Verifies: REQ-UPDATE-75, REQ-UPDATE-74. Technique: partition. Oracle: specification.
    #[test]
    fn below_the_minimum_a_clock_not_set_holds_the_version_below_it() {
        // A counter pumped far ahead, and a version of an earlier day: by a
        // clock its keeper set, ahead -- the check passes, said loudly -- and by
        // the firmware's, which may have been set back, below: closed.
        let pumped = of("2027-03-01");
        assert_eq!(
            held(
                pumped,
                "20261212T2359Z",
                Clock::Synchronised(on("2026-12-14")),
                Proven::Of(on("2026-12-12")),
                None
            ),
            Ok(Minimum::Ahead {
                day: on("2027-03-01"),
                tomorrow: on("2026-12-15")
            })
        );
        let unset = held(
            pumped,
            "20261212T2359Z",
            Clock::Unsynchronised,
            Proven::Lost(Lost::Absent),
            None,
        )
        .expect_err("closed");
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
                Proven::Lost(Lost::Absent),
                None
            ),
            Err(Error::Unsynchronised { .. })
        ));
        let said = unset.to_string();
        for told in [
            "20261212T2359Z runs, and this machine's TPM holds a minimum version of 2027-03-01, a \
             later day",
            "the clock was not set when asked -- for 120 seconds, or once where nothing \
             this machine reaches can set it",
            "One on trial falls back",
        ] {
            assert!(said.contains(told), "{told}: {said}");
        }
    }

    /// Verifies: REQ-UPDATE-88. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_version_below_the_last_proven_fails_the_check_with_the_minimum_ahead_or_in_force() {
        // Review 3, minor 6, and decision 0094: a counter pumped ahead
        // disables the minimum; the last version proven and marked good, as
        // the TPM records it beside the counter, holds in its place -- by its
        // day, as the counter would have.
        let (pumped, today) = (of("2027-03-01"), Clock::Synchronised(on("2026-12-14")));
        let below = held(
            pumped,
            "20261212T2359Z",
            today,
            Proven::Of(on("2026-12-13")),
            None,
        )
        .expect_err("below the last proven");
        assert_eq!(
            below,
            Error::BelowProven {
                version: "20261212T2359Z".to_owned(),
                proven: on("2026-12-13")
            }
        );
        let said = below.to_string();
        for told in [
            "20261212T2359Z runs, and this machine's TPM records 2026-12-13 as the day of the last \
             version a manifest proved and this machine marked good",
            "One on trial falls back",
        ] {
            assert!(said.contains(told), "{told}: {said}");
        }
        // Of its day or later: ahead, said, passed.
        for proven in [Proven::Of(on("2026-12-12")), Proven::Of(on("2026-12-11"))] {
            assert!(
                matches!(
                    held(pumped, "20261212T2359Z", today, proven, None),
                    Ok(Minimum::Ahead { .. })
                ),
                "{proven:?}"
            );
        }
        // The review of 2026-12-16, finding 11: held to the record with the
        // minimum in force too, and with no clock asked -- the record is
        // written before the counter, and so ahead of a counter whose raise
        // the TPM refused.
        for clock in [today, Clock::Unsynchronised] {
            assert_eq!(
                held(
                    of("2026-12-12"),
                    "20261212T2359Z",
                    clock,
                    Proven::Of(on("2026-12-13")),
                    None
                ),
                Err(Error::BelowProven {
                    version: "20261212T2359Z".to_owned(),
                    proven: on("2026-12-13")
                })
            );
        }
        // A minimum in force holds a version of its day whatever else.
        for proven in [
            Proven::Of(on("2026-12-12")),
            Proven::Lost(Lost::Absent),
            Proven::Lost(Lost::Unread),
        ] {
            assert_eq!(
                held(of("2026-12-12"), "20261212T2359Z", today, proven, None),
                Ok(Minimum::InForce(on("2026-12-12")))
            );
        }
    }

    /// Verifies: REQ-UPDATE-89, REQ-UPDATE-86, REQ-UPDATE-188. Technique: combinatorial, boundary.
    /// Oracle: specification.
    #[test]
    fn with_the_minimum_ahead_and_no_record_only_an_update_still_taken_passes() {
        // Decision 0094, and the review of 2026-12-16, finding 2: with no
        // record to hold a version to, a rollback is held closed -- and the
        // next update an administrator signed for this machine passes, so
        // that a record taken away locks no update out.
        let (pumped, today) = (of("2027-03-01"), Clock::Synchronised(on("2026-12-14")));
        for lost in [Lost::Absent, Lost::Empty, Lost::Unbound, Lost::Unread] {
            // No update proves it -- a build's proof -- or one past its day.
            for published in [None, Some(on("2026-12-13"))] {
                assert_eq!(
                    held(
                        pumped,
                        "20261212T2359Z",
                        today,
                        Proven::Lost(lost),
                        published
                    ),
                    Err(Error::Unrecorded {
                        version: "20261212T2359Z".to_owned(),
                        lost
                    }),
                    "{lost:?} {published:?}"
                );
            }
            // An update still taken, to its last day.
            for published in [on("2026-12-14"), on("2027-01-11")] {
                assert!(
                    matches!(
                        held(
                            pumped,
                            "20261212T2359Z",
                            today,
                            Proven::Lost(lost),
                            Some(published)
                        ),
                        Ok(Minimum::Ahead { .. })
                    ),
                    "{lost:?} {published:?}"
                );
            }
        }
        // Each cause said as itself, and the way the next update takes.
        for (lost, told) in [
            (Lost::Absent, "or it was taken away"),
            (Lost::Empty, "written as none, which atomos never writes"),
            (Lost::Unbound, "written under another Secure Boot state"),
            (Lost::Unread, "it was not read"),
        ] {
            let said = Error::Unrecorded {
                version: "20261212T2359Z".to_owned(),
                lost,
            }
            .to_string();
            for told in [
                told,
                "and no record of the last version proven and marked good to hold it to",
                "the proof of a build on the day it was signed, as a machine installed that day",
                "held closed. One on trial falls back",
                "The next update published for this machine passes its trial",
            ] {
                assert!(said.contains(told), "{told}: {said}");
            }
        }
    }
}
