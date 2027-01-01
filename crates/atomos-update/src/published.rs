// SPDX-License-Identifier: Apache-2.0

//! The publication a machine took last, and the one a new publication
//! follows: what stops an administrator's publication from silently
//! replacing another's (the coordinator's ruling R10-1 of 2026-12-29,
//! roadmap M4.56).
//!
//! A machine's *published state* is the last publication its writer took:
//! the newest act of the class `publications` its velocity brake's ledger
//! records as done ([`Published::last`]) -- the SHA-256 of the manifest as
//! it was handed over, who signed it, the version and when, by the
//! machine's wall clock. The writer records it as it passes the brake,
//! under the ESP's lock and before a byte of the version is written
//! ([`crate::braked`]), so that of two passes the second reads the first's.
//! The report says it ([`crate::report`]); `atomos publish` reads it before
//! anything is built, and signs each manifest *following* it
//! ([`crate::manifest::Manifest::follows`]): the publication it read the
//! machine at, or the hop it pushed before.
//!
//! The writer takes a manifest only where it follows the publication the
//! machine took last, or is that publication itself, pushed again after a
//! cut ([`followed`]): a manifest signed from an older read -- another
//! administrator's publication taken since -- is refused, naming who
//! published, what and when, before anything is written. Two publications
//! begun from one read so never both win: the first one taken moves what
//! the second follows away from under it. It is the comparison an HTTP
//! server makes of a request's `If-Match` with the entity tag it holds
//! (RFC 9110, section 13.1.1), made by the one party that holds the state.
//!
//! Where the ledger holds no publication -- none taken since the machine
//! was installed, its entries past their period, or the ledger put aside
//! and begun anew -- the machine's published state is none, and only a
//! manifest that follows none is taken. That is a gap, open until the
//! machine keeps its last publication for good (roadmap M4.322): a
//! publisher whose project is months old then signs `follows none`, and
//! replaces another administrator's publication unseen.

use std::fmt;

use atomos_brake::class::Class;
use atomos_brake::ledger::{Ledger, Record};
use atomos_vault::administrator::Day;

/// What the report's line says where the machine took no publication its
/// ledger holds, and what a manifest's `follows` line says where it
/// follows none.
pub const NONE: &str = "none";

/// The publication a machine took last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The SHA-256 of its manifest, as it was handed over: its statement.
    pub statement: [u8; 32],
    /// Who signed it, by name.
    pub by: String,
    /// The version it published.
    pub version: String,
    /// When the machine took it, by its wall clock: milliseconds since
    /// 1970, UTC.
    pub at: i64,
}

impl Published {
    /// The newest publication `ledger` records as done: its last entry of
    /// the class `publications` that was executed -- planned or released by
    /// an approval among them -- and not blocked; none where it holds none.
    #[must_use]
    pub fn last(ledger: &Ledger) -> Option<Self> {
        ledger.entries().iter().rev().find_map(|entry| {
            let Record::Act(acted) = &entry.record else {
                return None;
            };
            (acted.class == Class::Publications && acted.outcome.done()).then(|| Self {
                statement: acted.statement,
                by: acted.actor.clone(),
                version: acted.objects.first().cloned().unwrap_or_default(),
                at: entry.at.wall,
            })
        })
    }

    /// Its value, as the report's line writes it: the statement, the
    /// signer, the version and the moment, a space between each.
    #[must_use]
    pub fn value(&self) -> String {
        format!(
            "{} {} {} {}",
            atomos_hexadecimal::encode(self.statement),
            self.by,
            self.version,
            self.at
        )
    }

    /// The publication `value` says, as [`Published::value`] writes it.
    #[must_use]
    pub fn read(value: &str) -> Option<Self> {
        let &[statement, by, version, written] = value.split(' ').collect::<Vec<_>>().as_slice()
        else {
            return None;
        };
        let statement = atomos_update_interface::sha256(statement)?;
        let at: i64 = written.parse().ok()?;
        let well_written = atomos_dns::name::is_name(by, atomos_dns::name::LONGEST_LABEL)
            && atomos_update_interface::is_version(version)
            && at.to_string() == written;
        well_written.then(|| Self {
            statement,
            by: by.to_owned(),
            version: version.to_owned(),
            at,
        })
    }

    /// It, said for a person: who published which version, and when.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{} published {} at {}",
            self.by,
            self.version,
            moment(self.at)
        )
    }
}

/// The moment `milliseconds` after 1970 at UTC, to the minute, said so:
/// `2026-12-31 01:02 UTC`.
#[must_use]
pub fn moment(milliseconds: i64) -> String {
    let minute = milliseconds.div_euclid(60_000).rem_euclid(24 * 60);
    format!(
        "{} {:02}:{:02} UTC",
        Day::at(milliseconds.div_euclid(1000)),
        minute / 60,
        minute % 60
    )
}

/// The statement `text` names, as a report's line, a manifest's `follows`
/// line and every refusal write one: the SHA-256 of a manifest as it was
/// handed over, in 64 lowercase hexadecimal digits; none where it is not.
#[must_use]
pub fn statement(text: &str) -> Option<[u8; 32]> {
    atomos_update_interface::sha256(text)
}

/// The published state a value of a report's line or a manifest's
/// `follows` line names, as [`said`] writes it: [`NONE`], or what
/// `some` reads.
///
/// # Errors
///
/// `refused` where it is neither.
pub(crate) fn none_or<T, E>(
    value: &str,
    some: impl FnOnce(&str) -> Option<T>,
    refused: E,
) -> Result<Option<T>, E> {
    if value == NONE {
        Ok(None)
    } else {
        some(value).map(Some).ok_or(refused)
    }
}

/// The published state `state` -- none, or a value of its own -- as a line
/// writes it: [`NONE`], or what `value` writes.
pub(crate) fn said<T>(state: Option<T>, value: impl FnOnce(T) -> String) -> String {
    state.map_or_else(|| NONE.to_owned(), value)
}

atomos_error::error! {
    /// A manifest refused as it follows another publication than the one the
    /// machine took last: another administrator published since its publisher
    /// read the machine.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Superseded {
        /// The machine.
        pub machine: String,
        /// The version refused.
        pub version: String,
        /// What it follows.
        pub follows: Option<[u8; 32]>,
        /// The publication the machine took last.
        pub last: Option<Box<Published>>,
    }
}

impl fmt::Display for Superseded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let read = self.follows.map_or_else(
            || "no publication".to_owned(),
            |follows| format!("the publication {}", atomos_hexadecimal::encode(follows)),
        );
        let (version, machine) = (&self.version, &self.machine);
        let taken = self.last.as_ref().map_or_else(
            // Only one that follows a publication is refused where the
            // machine holds none: its ledger begun anew, or kept past it.
            || {
                format!(
                    "{machine} holds no publication now: its velocity brake's ledger was begun \
                     anew, or kept past the last, since its publisher read the machine"
                )
            },
            |last| {
                format!(
                    "{}, which {machine} took last ({}): another publication for {machine} came \
                     since its publisher read the machine",
                    last.said(),
                    atomos_hexadecimal::encode(last.statement)
                )
            },
        );
        write!(
            formatter,
            "{version} was signed following {read}, and {taken}, and nothing is written -- read \
             the machine again, compare what was published with your project, then publish"
        )
    }
}

/// That a publication of `version` to `machine` whose manifest's statement
/// is `statement` and which follows `follows` is taken where the
/// publication the machine took last is `last`: where it follows that
/// one, or is that one -- pushed again once a push of it was cut.
///
/// # Errors
///
/// [`Superseded`] where it follows another.
pub fn followed(
    (machine, version): (&str, &str),
    (statement, follows): (&[u8; 32], Option<&[u8; 32]>),
    last: Option<&Published>,
) -> Result<(), Superseded> {
    let head = last.map(|last| &last.statement);
    if follows == head || head == Some(statement) {
        return Ok(());
    }
    Err(Superseded {
        machine: machine.to_owned(),
        version: version.to_owned(),
        follows: follows.copied(),
        last: last.cloned().map(Box::new),
    })
}

#[cfg(test)]
mod tests {
    use atomos_brake::class::Class;
    use atomos_brake::clock::Reading;
    use atomos_brake::ledger::{Acted, Block, Cause, Ledger, Outcome, Record};
    use proptest::prelude::*;

    use super::{Published, Superseded, followed, moment};

    /// A reading at `wall` milliseconds.
    fn at(wall: i64) -> Reading {
        Reading {
            wall,
            synchronised: true,
            boot: None,
            tpm: None,
        }
    }

    /// The acts of `class` by `actor` of `version` in the statement
    /// `statement`, decided as `outcome`.
    fn acted(
        class: Class,
        (actor, version): (&str, &str),
        statement: u8,
        outcome: Outcome,
    ) -> Record {
        Record::Act(Acted {
            class,
            actor: actor.to_owned(),
            weight: 1,
            objects: vec![version.to_owned()],
            statement: [statement; 32],
            outcome,
        })
    }

    /// A publication taken: of `version` by `by`, its statement `statement`.
    fn taken(by: &str, version: &str, statement: u8, wall: i64) -> Published {
        Published {
            statement: [statement; 32],
            by: by.to_owned(),
            version: version.to_owned(),
            at: wall,
        }
    }

    #[test]
    fn the_last_publication_taken_is_the_newest_done_and_none_where_the_ledger_holds_none() {
        // The coordinator's R10-1: the published state is the newest act
        // of `publications` done -- a block is no publication taken, an act
        // of another class none, an epoch begun none.
        let mut ledger = Ledger::default();
        assert_eq!(Published::last(&ledger), None);
        ledger
            .append(at(1_000), Record::Broken(Cause::Clock))
            .expect("kept");
        assert_eq!(Published::last(&ledger), None);
        ledger
            .append(
                at(2_000),
                acted(
                    Class::Publications,
                    ("nick", "20261213t1200z"),
                    1,
                    Outcome::Executed,
                ),
            )
            .expect("kept");
        ledger
            .append(
                at(3_000),
                acted(
                    Class::Publications,
                    ("anna", "20261214t1200z"),
                    2,
                    Outcome::Blocked(Block::Consent),
                ),
            )
            .expect("kept");
        ledger
            .append(
                at(4_000),
                acted(
                    Class::AdministratorGrants,
                    ("anna", "ben"),
                    2,
                    Outcome::Executed,
                ),
            )
            .expect("kept");
        assert_eq!(
            Published::last(&ledger),
            Some(taken("nick", "20261213t1200z", 1, 2_000))
        );
        ledger
            .append(
                at(5_000),
                acted(
                    Class::Publications,
                    ("anna", "20261214t1200z"),
                    2,
                    Outcome::Released {
                        by: vec!["nick".to_owned()],
                    },
                ),
            )
            .expect("kept");
        assert_eq!(
            Published::last(&ledger),
            Some(taken("anna", "20261214t1200z", 2, 5_000))
        );
    }

    #[test]
    fn a_statement_is_read_only_as_its_64_lowercase_digits() {
        assert_eq!(super::statement(&"0a".repeat(32)), Some([10; 32]));
        for refused in [
            "0A".repeat(32),
            "0a".repeat(31),
            "0a".repeat(33),
            "none".to_owned(),
        ] {
            assert_eq!(super::statement(&refused), None, "{refused}");
        }
    }

    #[test]
    fn a_publication_reads_back_as_its_line_writes_it_and_nothing_else_reads() {
        let published = taken("nick", "20261213t1200z", 0xab, 1_765_627_200_000);
        let value = published.value();
        assert_eq!(
            value,
            format!("{} nick 20261213t1200z 1765627200000", "ab".repeat(32))
        );
        assert_eq!(Published::read(&value), Some(published));
        let statement = "ab".repeat(32);
        for unread in [
            String::new(),
            format!("{statement} nick 20261213t1200z"),
            format!("{statement} nick 20261213t1200z 1 2"),
            format!("{} nick 20261213t1200z 1", "AB".repeat(32)),
            format!("{statement} Nick 20261213t1200z 1"),
            format!("{statement} nick 2026-12-13 1"),
            format!("{statement} nick 20261213t1200z 01"),
            format!("{statement} nick 20261213t1200z +1"),
            format!("{statement} nick 20261213t1200z one"),
        ] {
            assert_eq!(Published::read(&unread), None, "{unread:?}");
        }
        assert_eq!(
            Published::read(&format!("{statement} nick 20261213t1200z -5")).map(|read| read.at),
            Some(-5)
        );
    }

    #[test]
    fn a_moment_is_said_to_the_minute_at_utc() {
        assert_eq!(moment(0), "1970-01-01 00:00 UTC");
        assert_eq!(moment(1_798_678_920_000), "2026-12-31 01:02 UTC");
        assert_eq!(moment(1_798_678_979_999), "2026-12-31 01:02 UTC");
        // Before 1970, as a clock set back would read: the minute counted
        // down from the day's end.
        assert_eq!(moment(-60_000), "1969-12-31 23:59 UTC");
    }

    /// Verifies: REQ-UPDATE-280. Technique: state transition over a fresh
    /// publication and one pushed again. Oracle: the coordinator's R10-1.
    #[test]
    fn a_publication_following_what_the_machine_took_last_or_that_one_again_is_taken() {
        let last = taken("anna", "20261214t1200z", 2, 5_000);
        // Fresh: it follows what the machine took last.
        assert_eq!(
            followed(
                ("gw", "20261215t1200z"),
                (&[3; 32], Some(&[2; 32])),
                Some(&last)
            ),
            Ok(())
        );
        // The publication taken last, pushed again once its push was cut.
        assert_eq!(
            followed(
                ("gw", "20261214t1200z"),
                (&[2; 32], Some(&[1; 32])),
                Some(&last)
            ),
            Ok(())
        );
        // A machine that took none, and a publication that follows none.
        assert_eq!(
            followed(("gw", "20261215t1200z"), (&[3; 32], None), None),
            Ok(())
        );
    }

    /// Verifies: REQ-UPDATE-280. Technique: state transition over a stale
    /// read, against the refusal's whole text. Oracle: the coordinator's
    /// R10-1.
    #[test]
    fn a_publication_following_an_older_read_is_refused_naming_who_published_what_and_when() {
        // Stale: signed following the publication before anna's, which the
        // machine took since.
        let last = taken("anna", "20261214t1200z", 2, 1_798_678_920_000);
        let refused = followed(
            ("gw", "20261215t1200z"),
            (&[3; 32], Some(&[1; 32])),
            Some(&last),
        );
        assert_eq!(
            refused,
            Err(Superseded {
                machine: "gw".to_owned(),
                version: "20261215t1200z".to_owned(),
                follows: Some([1; 32]),
                last: Some(Box::new(last.clone())),
            })
        );
        let said = refused
            .map_err(|refused| atomos_error::said(&refused))
            .err();
        assert_eq!(
            said.as_deref(),
            Some(
                format!(
                    "20261215t1200z was signed following the publication {}, and anna published \
                     20261214t1200z at 2026-12-31 01:02 UTC, which gw took last ({}): another \
                     publication for gw came since its publisher read the machine, and nothing \
                     is written -- read the machine again, compare what was published with your \
                     project, then publish",
                    "01".repeat(32),
                    "02".repeat(32)
                )
                .as_str()
            )
        );
        // A read of a machine that held none, once it took anna's.
        let refused = followed(("gw", "20261215t1200z"), (&[3; 32], None), Some(&last))
            .map_err(|refused| atomos_error::said(&refused));
        assert!(
            refused
                .as_ref()
                .is_err_and(|said| said.contains("following no publication, and anna")),
            "{refused:?}"
        );
        // A read of a publication the machine no longer holds: its ledger
        // begun anew since.
        let refused = followed(("gw", "20261215t1200z"), (&[3; 32], Some(&[2; 32])), None)
            .map_err(|refused| atomos_error::said(&refused))
            .err();
        assert_eq!(
            refused.as_deref(),
            Some(
                format!(
                    "20261215t1200z was signed following the publication {}, and gw holds no \
                     publication now: its velocity brake's ledger was begun anew, or kept past \
                     the last, since its publisher read the machine, and nothing is written -- \
                     read the machine again, compare what was published with your project, \
                     then publish",
                    "02".repeat(32)
                )
                .as_str()
            )
        );
    }

    /// A publication in a property: its signer and version, and its
    /// statement's byte.
    fn publication() -> impl Strategy<Value = (String, String, u8)> {
        (
            prop::sample::select(vec!["anna", "ben", "nick"]),
            (1_u32..=28, 0_u32..24),
            any::<u8>(),
        )
            .prop_map(|(by, (day, hour), statement)| {
                (
                    by.to_owned(),
                    format!("202612{day:02}t{hour:02}00z"),
                    statement,
                )
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-UPDATE-280. Technique: property.
        /// Two administrators' publications begun from one read of the
        /// machine -- whatever it took before, and in either order -- the
        /// ledger the one place they meet: exactly one is taken, and the
        /// other refused naming the first. Oracle: the coordinator's R10-1,
        /// "two at the same moment cannot both win".
        #[test]
        fn of_two_publications_from_one_read_exactly_one_is_taken_and_the_other_refused_naming_it(
            before in prop::option::of(publication()),
            first in publication(),
            second in publication(),
            swapped in any::<bool>(),
        ) {
            prop_assume!(first.2 != second.2);
            prop_assume!(before.as_ref().is_none_or(|before| before.2 != first.2 && before.2 != second.2));
            let mut ledger = Ledger::default();
            if let Some((by, version, statement)) = &before {
                ledger
                    .append(at(1_000), acted(Class::Publications, (by, version), *statement, Outcome::Executed))
                    .expect("kept");
            }
            // The one read both begin from.
            let read = Published::last(&ledger).map(|last| last.statement);
            let (first, second) = if swapped { (second, first) } else { (first, second) };
            let mut outcomes = Vec::new();
            for (wall, (by, version, statement)) in [(2_000, &first), (3_000, &second)] {
                let last = Published::last(&ledger);
                let outcome = followed(("gw", version), (&[*statement; 32], read.as_ref()), last.as_ref());
                if outcome.is_ok() {
                    ledger
                        .append(at(wall), acted(Class::Publications, (by, version), *statement, Outcome::Executed))
                        .expect("kept");
                }
                outcomes.push(outcome);
            }
            prop_assert!(outcomes[0].is_ok());
            let refused = outcomes[1].clone().expect_err("the second refused");
            prop_assert_eq!(refused.last, Some(Box::new(Published {
                statement: [first.2; 32],
                by: first.0.clone(),
                version: first.1.clone(),
                at: 2_000,
            })));
            prop_assert_eq!(Published::last(&ledger).map(|last| last.statement), Some([first.2; 32]));
        }

        /// Verifies: REQ-UPDATE-280. Technique: property.
        /// What a publication follows decides alone: one that follows what
        /// the machine took last is taken whatever it brings, signs or
        /// names; one that follows anything else, and is not that
        /// publication itself, is refused.
        #[test]
        fn a_publication_is_taken_exactly_where_it_follows_the_last_or_is_it(
            last in prop::option::of(any::<u8>()),
            follows in prop::option::of(any::<u8>()),
            statement in any::<u8>(),
        ) {
            let published = last.map(|byte| taken("anna", "20261214t1200z", byte, 0));
            let outcome = followed(
                ("gw", "20261215t1200z"),
                (&[statement; 32], follows.map(|byte| [byte; 32]).as_ref()),
                published.as_ref(),
            );
            prop_assert_eq!(outcome.is_ok(), follows == last || last == Some(statement));
        }
    }
}
