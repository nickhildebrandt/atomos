// SPDX-License-Identifier: Apache-2.0

//! When a published version must be running (M9.63; D-20261229-2152-4, the
//! owner's answer to uo-1): only a version marked security-critical has a
//! deadline, and it enforces its restart within a standard time frame,
//! [`FRAME`], counted from its publication. Every other version waits for
//! the machine's next restart, which a person in front of it, or nobody,
//! decides ([`crate::restart`]): it has no deadline.
//!
//! The class is an input of a closed type, [`Class`], and this module
//! never reads a feed or a mark of its own: which known flaws a version
//! closes, in what, and whether they are exploited are facts its signature
//! covers, from which the class is computed (05-updateclass, the
//! coordinator's decision of 2026-12-29 23:12). That producer is not
//! there yet: until 05-updateclass lands every version is published
//! [`Class::Ordinary`], and no update's restart is enforced. The frame is
//! the standard one; a project's own frame, its switch off with an
//! acknowledgement and a stricter setting that enforces every update come
//! with 05-restartrule.
//!
//! [`of`] is the one function that turns the moment of publication and the
//! class into a deadline, which the publisher signs into the version's
//! manifest and the machine holds itself to from that manifest alone: its
//! writer leaves it in its reason to restart, which the restart reads. In
//! the manifest it is one line after `expires`:
//!
//! ```text
//! deadline 20261222t1200z
//! deadline none
//! ```
//!
//! The moment to the minute, written as a version is (`20261222t1200z`),
//! or `none` for a version of no deadline.

use jiff::{SignedDuration, Timestamp};

/// Whether a version is marked security-critical: the class it is
/// published in, which only says whether its restart is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Not security-critical: it waits for the machine's next restart.
    Ordinary,
    /// Security-critical: it must be running within [`FRAME`] of its
    /// publication.
    SecurityCritical,
}

/// The standard time frame within which a version marked
/// security-critical must be running after its publication: two days
/// (the owner's fleet question 5 of 2026-12-18; D-20261229-2152-4). Not a
/// project's choice until 05-restartrule makes it one.
pub const FRAME: SignedDuration = SignedDuration::from_hours(48);

/// When a version must be running: a moment of the wall clock, to the
/// minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    /// The moment.
    pub at: Timestamp,
}

/// The deadline of a version published at `published` in `class`: none
/// for an ordinary one; for one marked security-critical the moment of
/// publication and [`FRAME`], cut to the minute -- so that it never lies
/// beyond the frame. A sum past the last moment there is stands at that
/// moment.
#[must_use]
pub fn of(published: Timestamp, class: Class) -> Option<Deadline> {
    match class {
        Class::Ordinary => None,
        Class::SecurityCritical => {
            let seconds = published
                .as_second()
                .saturating_add(FRAME.as_secs())
                .min(Timestamp::MAX.as_second());
            let minute = seconds.div_euclid(60) * 60;
            Some(Deadline {
                at: Timestamp::from_second(minute).unwrap_or(Timestamp::MAX),
            })
        }
    }
}

/// The moment `at`, as the manifest writes it: `20261220t1200z`, the one
/// way a version is written (`atomos_update_interface::is_version`).
#[must_use]
pub fn written(at: Timestamp) -> String {
    at.strftime("%Y%m%dt%H%Mz").to_string()
}

/// The moment `text` says, written as [`written`] writes it: none for any
/// other way of writing it.
#[must_use]
pub fn moment(text: &str) -> Option<Timestamp> {
    if !atomos_update_interface::is_version(text) {
        return None;
    }
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i16>().ok();
    let small = |range| i8::try_from(number(range)?).ok();
    let day = jiff::civil::Date::new(number(0..4)?, small(4..6)?, small(6..8)?).ok()?;
    let time = jiff::civil::Time::new(small(9..11)?, small(11..13)?, 0, 0).ok()?;
    jiff::tz::Offset::UTC
        .to_timestamp(day.to_datetime(time))
        .ok()
}

/// The word a line says of `deadline`: its moment, or `none`.
#[must_use]
pub fn said(deadline: Option<Deadline>) -> String {
    deadline.map_or_else(|| "none".to_owned(), |deadline| written(deadline.at))
}

/// The deadline the value of its line says, as [`said`] writes it: the
/// outer none for any other way of writing it, the inner for `none`.
#[must_use]
pub fn read(text: &str) -> Option<Option<Deadline>> {
    if text == "none" {
        return Some(None);
    }
    Some(Some(Deadline { at: moment(text)? }))
}

/// The deadline a restart waits by once a version of the deadline `later`
/// is written over one of the deadline `earlier` not yet run (decision
/// 0067, amended 2026-12-29): the deadline belongs to the oldest version
/// not yet run, so a later version takes it over and never moves it later
/// -- the earlier moment of the two, and a deadline where either has one,
/// as the later version carries the fixes of the earlier.
#[must_use]
pub fn kept_over(earlier: Option<Deadline>, later: Option<Deadline>) -> Option<Deadline> {
    match (earlier, later) {
        (Some(earlier), Some(later)) => Some(Deadline {
            at: earlier.at.min(later.at),
        }),
        (Some(one), None) | (None, Some(one)) => Some(one),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use proptest::prelude::*;

    use super::{Class, Deadline, FRAME, kept_over, moment, of, read, said, written};

    fn at(text: &str) -> Timestamp {
        text.parse().expect("a moment")
    }

    #[test]
    fn a_security_critical_version_s_deadline_is_its_publication_and_the_frame() {
        // Requirement: M9.63, D-20261229-2152-4 -- a version marked
        // security-critical enforces its restart within the standard frame;
        // any other has no deadline. Technique: equivalence partitioning
        // over the class. Oracle: the row (publication plus two days, cut
        // to the minute).
        let published = at("2026-12-20T12:00:30Z");
        assert_eq!(of(published, Class::Ordinary), None);
        let deadline = of(published, Class::SecurityCritical).expect("a deadline");
        assert_eq!(deadline.at, at("2026-12-22T12:00:00Z"));
        assert_eq!(said(Some(deadline)), "20261222t1200z");
        assert_eq!(said(None), "none");
        // Boundary: past the last moment there is, it stands there.
        let far = of(Timestamp::MAX, Class::SecurityCritical).expect("a deadline");
        assert!(far.at <= Timestamp::MAX);
    }

    #[test]
    fn a_line_reads_back_as_written_and_any_other_spelling_is_refused() {
        // Technique: round trip, and equivalence partitioning over the ways
        // a value is not the one spelling.
        assert_eq!(
            read("20261227t1200z"),
            Some(Some(Deadline {
                at: at("2026-12-27T12:00:00Z")
            }))
        );
        assert_eq!(read("none"), Some(None));
        for refused in [
            "",
            "None",
            "20261227t1200z ordinary",
            "20261227t1200z exploited",
            " 20261227t1200z",
            "2026-12-27T12:00Z",
            "20261227t120z",
            "20261227T1200Z",
            "20261332t1200z",
            "20261227t1200Z",
        ] {
            assert_eq!(read(refused), None, "{refused}");
        }
        assert_eq!(moment("20261227t2460z"), None);
        assert_eq!(
            written(moment("20270101t0000z").expect("read")),
            "20270101t0000z"
        );
    }

    #[test]
    fn a_version_written_over_one_not_yet_run_keeps_the_earlier_deadline() {
        // Technique: equivalence partitioning over which of the two has a
        // deadline; oracle: decision 0067 as amended 2026-12-29 -- the
        // earlier moment, and a deadline where either version has one.
        let soon = Some(Deadline {
            at: at("2026-12-22T12:00:00Z"),
        });
        let late = Some(Deadline {
            at: at("2026-12-29T12:00:00Z"),
        });
        assert_eq!(kept_over(soon, late), soon);
        assert_eq!(kept_over(late, soon), soon);
        assert_eq!(kept_over(soon, None), soon);
        assert_eq!(kept_over(None, soon), soon);
        assert_eq!(kept_over(None, None), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_deadline_never_lies_beyond_publication_and_the_frame_nor_a_minute_before(
            published in 1_577_836_800_i64..4_102_444_800,
        ) {
            // Technique: property; oracle: the row -- publication plus the
            // frame, never beyond it, cut to the minute alone.
            let deadline = of(Timestamp::from_second(published).expect("in range"), Class::SecurityCritical)
                .expect("a deadline");
            let bound = published + FRAME.as_secs();
            prop_assert!(deadline.at.as_second() <= bound);
            prop_assert!(deadline.at.as_second() > bound - 60);
            prop_assert_eq!(deadline.at.as_second() % 60, 0);
            prop_assert_eq!(read(&said(Some(deadline))), Some(Some(deadline)));
        }

        #[test]
        fn a_later_version_takes_over_the_earlier_deadline_and_never_moves_it_later(
            pushes in proptest::collection::vec(
                proptest::option::of(1_577_836_800_i64..4_102_444_800), 1..12),
        ) {
            // Technique: property over a sequence of pushes; oracle:
            // decision 0067 as amended 2026-12-29 -- the deadline of the
            // oldest version not yet run, never later: the earliest of all,
            // none only where none had one.
            let deadlines: Vec<Option<Deadline>> = pushes
                .iter()
                .map(|second| second.map(|second| Deadline {
                    at: Timestamp::from_second(second).expect("in range"),
                }))
                .collect();
            let kept = deadlines.iter().copied().fold(None, kept_over);
            let earliest = pushes.iter().flatten().min().copied();
            prop_assert_eq!(kept.map(|kept| kept.at.as_second()), earliest);
            // And never later along the way.
            let mut so_far: Option<Deadline> = None;
            for deadline in deadlines {
                let next = kept_over(so_far, deadline);
                if let (Some(before), Some(after)) = (so_far, next) {
                    prop_assert!(after.at <= before.at);
                }
                so_far = next;
            }
        }
    }
}
