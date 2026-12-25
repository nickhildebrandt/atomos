// SPDX-License-Identifier: Apache-2.0

//! The deadline a provider ends its sessions at, learnt from the line's own
//! behaviour (research pppoe-experience section 4.2, Q-588: for every
//! provider, never from a table of providers):
//!
//! - **[`ENDINGS`] endings in a row at like ages teach it.** The
//!   concentrator's own ending -- its Terminate-Request or PADT -- of a
//!   session that carried IP for at least [`atomos_network_pppoe::STABLE`]
//!   is recorded with the session's age; three such endings whose ages lie
//!   within [`TOLERANCE`] of each other make the youngest of them the line's
//!   deadline D. Two are not enough: two maintenance endings at a like age
//!   on a line its provider never cuts would have it renewed for good,
//!   against Q-588's Q3 (the coordinator's ruling on the review of
//!   pppoerenewal1, 2026-12-25). Endings of other causes between them say
//!   nothing of the deadline and leave the row as it was.
//! - **RFC 1570's Time-Remaining sets it directly**: the session's age
//!   when it was said, and the seconds it says. The line's own behaviour
//!   comes first: endings that teach a deadline younger than the one said,
//!   by more than [`TOLERANCE`], replace it -- a concentrator that says a
//!   day and cuts at 20 hours is cut at 20 hours.
//! - **A deadline is seen to hold once in [`PROBE`].** Renewing before the
//!   deadline hides the provider's cut, and with it whether the deadline
//!   still holds; so once [`PROBE`] has passed since the cut was last seen
//!   at it, or since it was learnt, a session is left unrenewed
//!   ([`Learner::probing`]): the provider's cut at the deadline shows it
//!   holds, and a cut that does not come is a session that outlives it --
//!   the deadline forgotten, renewing ended on the line, and said.
//! - **A deadline a session outlives is forgotten.** A session that carries
//!   IP past D and [`TOLERANCE`] without its provider's ending disproves D,
//!   and the line is not renewed until a deadline is learnt again: no
//!   renewal on a line without a forced disconnect (Q-588's Q3, the owner
//!   2026-12-20 19:55). So is a session [`UNFORCED`] old without one: a
//!   line that ran 2 x 24 h without its provider ending it ends every
//!   deadline of that age or less (research section 4.2).
//! - **A cut fixed to the clock ends renewing.** After a renewal, a
//!   provider's ending when the renewed session's deadline would have been
//!   -- the cut did not move with the renewal -- shows a provider that cuts
//!   at a time of day: renewing cannot help, and the line is not renewed
//!   again ([`Verdict::FixedCut`]), said once.
//!
//! - **No deadline is longer than [`LONGEST`].** A Time-Remaining past it,
//!   or a session older than it, teaches nothing, so that what is kept is
//!   bounded and every sum of an age and a deadline is one.
//!
//! The learner is pure: the moments are the wall clock's seconds since the
//! Unix epoch, which survive a reboot as the learnt state does.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::renewal::ending::TOLERANCE;

/// How old a session gets without its provider's ending before every
/// deadline of that age or less is forgotten: 2 x 24 h (research section
/// 4.2).
pub const UNFORCED: Duration = Duration::from_hours(48);

/// The longest deadline learnt: 400 days, a year and its month's room past
/// the longest a provider is known to keep a session (A1's 31 days, research
/// section 4.2). A Time-Remaining past it is a concentrator's way of saying
/// none, and a session older than it teaches nothing.
pub const LONGEST: Duration = Duration::from_hours(400 * 24);

/// The provider's endings at like ages that teach a deadline.
pub const ENDINGS: usize = 3;

/// How long renewing goes on without the provider's cut seen at the
/// deadline before one session is left unrenewed to see it: 30 days, one
/// cut a month at the provider's own moment.
pub const PROBE: Duration = Duration::from_hours(30 * 24);

/// What the learner knows of a line.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Learner {
    /// The deadline learnt, in seconds of a session's age, and how.
    pub(crate) deadline: Option<Deadline>,
    /// The ages, in seconds, of the last provider's endings at like ages,
    /// oldest first: at most [`ENDINGS`] less one, the row the next ending
    /// completes.
    pub(crate) previous: Vec<u64>,
    /// When the provider's cut was last seen at the deadline, or the
    /// deadline was learnt, in seconds since the epoch: what
    /// [`Learner::probing`] counts [`PROBE`] from.
    pub(crate) confirmed: Option<u64>,
    /// The deadline's moment of the session the last renewal ended, in
    /// seconds since the epoch: where a cut fixed to the clock would come.
    pub(crate) renewed_deadline: Option<u64>,
    /// Whether renewing has ended on this line.
    pub(crate) verdict: Verdict,
}

/// A deadline learnt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deadline {
    /// The age, in seconds, a session is ended at.
    pub(crate) seconds: u64,
    /// How it was learnt.
    pub(crate) source: Source,
}

/// How a deadline was learnt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// [`ENDINGS`] of the provider's endings in a row at like ages.
    Endings,
    /// RFC 1570's Time-Remaining.
    TimeRemaining,
}

/// Whether the line is renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Wherever a deadline is learnt.
    #[default]
    Renewing,
    /// Never again: the provider cuts at a time of day.
    FixedCut,
}

/// What a line taught, to be said once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lesson {
    /// A deadline was learnt.
    Learnt {
        /// The age a session is ended at.
        deadline: Duration,
        /// How.
        source: Source,
    },
    /// A deadline was forgotten: a session outlived it -- a session left
    /// unrenewed to see the provider's cut, which did not come, or one no
    /// renewal ended -- and renewing ended on the line until one is learnt
    /// again.
    Forgotten {
        /// The deadline.
        deadline: Duration,
        /// The age of the session that outlived it.
        age: Duration,
    },
    /// The provider cuts at a time of day: renewing ended on the line.
    FixedCut {
        /// When the cut came, in seconds since the epoch.
        at: u64,
    },
}

impl Learner {
    /// The deadline sessions are renewed before: none where none is learnt
    /// or renewing has ended on the line.
    #[must_use]
    pub fn deadline(&self) -> Option<Duration> {
        match self.verdict {
            Verdict::Renewing => self.learnt(),
            Verdict::FixedCut => None,
        }
    }

    /// The deadline learnt, whether or not the line is renewed.
    #[must_use]
    pub fn learnt(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| Duration::from_secs(deadline.seconds))
    }

    /// Whether renewing has ended on the line.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// Whether the session carried at `now`, seconds since the epoch, is
    /// left unrenewed to see the provider's cut: a deadline renewed before,
    /// and [`PROBE`] passed since the cut was last seen at it or it was
    /// learnt.
    #[must_use]
    pub fn probing(&self, now: u64) -> bool {
        self.deadline().is_some()
            && self
                .confirmed
                .is_none_or(|confirmed| now.saturating_sub(confirmed) >= PROBE.as_secs())
    }

    /// The concentrator ended a session at `at`, seconds since the epoch,
    /// `age` after it was confirmed, having carried IP for at least
    /// [`atomos_network_pppoe::STABLE`] (`healthy`). Whether the ending is
    /// at the line's deadline, and what was learnt.
    pub fn provider_ended(
        &mut self,
        at: u64,
        age: Duration,
        healthy: bool,
    ) -> (bool, Option<Lesson>) {
        let seconds = age.as_secs();
        if let Some(renewed) = self.renewed_deadline.take()
            && self.verdict == Verdict::Renewing
            && let Some(deadline) = self.deadline
            && seconds.saturating_add(TOLERANCE.as_secs()) < deadline.seconds
            && at.abs_diff(renewed) <= TOLERANCE.as_secs()
        {
            self.verdict = Verdict::FixedCut;
            return (true, Some(Lesson::FixedCut { at }));
        }
        let near = |deadline: u64| seconds.abs_diff(deadline) <= TOLERANCE.as_secs();
        let at_deadline = self.deadline.is_some_and(|deadline| near(deadline.seconds));
        if at_deadline {
            self.confirmed = Some(at);
        }
        if !healthy || age > LONGEST {
            return (at_deadline, None);
        }
        // The row: the endings in a row before this one at ages like its
        // own, oldest first -- one at another age ends it. Each within the
        // tolerance of this one, no two of them are further apart than it.
        let unlike = self
            .previous
            .iter()
            .rposition(|previous| !near(*previous))
            .map_or(0, |last| last + 1);
        self.previous.drain(..unlike);
        self.previous.push(seconds);
        let row = std::mem::take(&mut self.previous);
        self.previous = row
            .iter()
            .skip(row.len().saturating_sub(ENDINGS - 1))
            .copied()
            .collect();
        if at_deadline || row.len() < ENDINGS {
            return (at_deadline, None);
        }
        let learnt = row.iter().copied().min().unwrap_or(seconds);
        if self.deadline.is_some_and(|deadline| {
            deadline.source == Source::TimeRemaining
                && learnt.saturating_add(TOLERANCE.as_secs()) >= deadline.seconds
        }) {
            return (false, None);
        }
        self.deadline = Some(Deadline {
            seconds: learnt,
            source: Source::Endings,
        });
        self.confirmed = Some(at);
        (
            true,
            Some(Lesson::Learnt {
                deadline: Duration::from_secs(learnt),
                source: Source::Endings,
            }),
        )
    }

    /// The concentrator said, at `at`, seconds since the epoch, and the
    /// session's `age`, that it has `seconds` left (RFC 1570): the deadline
    /// is their sum, said where it is new -- not within [`TOLERANCE`] of the
    /// one learnt so -- and none past [`LONGEST`].
    pub fn time_remaining(&mut self, at: u64, age: Duration, seconds: u32) -> Option<Lesson> {
        let learnt = age.as_secs().saturating_add(u64::from(seconds));
        if learnt > LONGEST.as_secs() {
            return None;
        }
        if self.deadline.is_some_and(|deadline| {
            deadline.source == Source::TimeRemaining
                && deadline.seconds.abs_diff(learnt) <= TOLERANCE.as_secs()
        }) {
            return None;
        }
        let deadline = Deadline {
            seconds: learnt,
            source: Source::TimeRemaining,
        };
        self.deadline = Some(deadline);
        self.confirmed = Some(at);
        Some(Lesson::Learnt {
            deadline: Duration::from_secs(learnt),
            source: Source::TimeRemaining,
        })
    }

    /// We renewed, at `at`, a session `age` old: where the provider would
    /// have cut it is remembered, so that a cut that comes there all the
    /// same is seen to be fixed to the clock.
    pub fn renewed(&mut self, at: u64, age: Duration) {
        self.renewed_deadline = self.deadline.map(|deadline| {
            at.saturating_sub(age.as_secs())
                .saturating_add(deadline.seconds)
        });
    }

    /// The session carrying IP is `age` old: a deadline it outlived by
    /// more than [`TOLERANCE`], or one of [`UNFORCED`] or less once it is
    /// that old, is forgotten with the row that taught it.
    pub fn aged(&mut self, age: Duration) -> Option<Lesson> {
        let seconds = age.as_secs();
        self.previous
            .retain(|previous| seconds <= previous.saturating_add(TOLERANCE.as_secs()));
        let deadline = self.deadline?;
        let outlived = seconds > deadline.seconds.saturating_add(TOLERANCE.as_secs())
            || (age >= UNFORCED && deadline.seconds <= UNFORCED.as_secs());
        if !outlived {
            return None;
        }
        self.deadline = None;
        self.renewed_deadline = None;
        self.confirmed = None;
        Some(Lesson::Forgotten {
            deadline: Duration::from_secs(deadline.seconds),
            age,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::proptest;

    use super::{Deadline, ENDINGS, LONGEST, Learner, Lesson, PROBE, Source, UNFORCED, Verdict};

    const DAY: u64 = 86_400;
    const HOUR: u64 = 3_600;

    fn age(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// A learner the provider's endings of healthy sessions at `ages`, a day
    /// apart from the first day on, taught.
    fn taught(ages: &[u64]) -> Learner {
        let mut learner = Learner::default();
        for (day, seconds) in (1..).zip(ages) {
            learner.provider_ended(day * DAY, age(*seconds), true);
        }
        learner
    }

    fn endings_lesson(seconds: u64) -> Lesson {
        Lesson::Learnt {
            deadline: age(seconds),
            source: Source::Endings,
        }
    }

    fn short_lesson(seconds: u64) -> Lesson {
        Lesson::Learnt {
            deadline: age(seconds),
            source: Source::TimeRemaining,
        }
    }

    /// Verifies: REQ-NET-801. Technique: state transition. Oracle: specification --
    /// research section 4.2 and the coordinator's ruling on the review of
    /// pppoerenewal1 (2026-12-25): three endings at like ages make the youngest the
    /// line's deadline.
    #[test]
    fn three_endings_at_like_ages_teach_the_youngest_as_the_deadline() {
        let mut learner = Learner::default();
        assert_eq!(learner.deadline(), None);
        assert_eq!(learner.provider_ended(DAY, age(DAY), true), (false, None));
        assert_eq!(
            learner.provider_ended(2 * DAY, age(DAY - 600), true),
            (false, None)
        );
        assert_eq!(learner.deadline(), None);
        assert_eq!(
            learner.provider_ended(3 * DAY, age(DAY - 300), true),
            (true, Some(endings_lesson(DAY - 600)))
        );
        assert_eq!(learner.deadline(), Some(age(DAY - 600)));
        assert_eq!(ENDINGS, 3);
        // A fourth at the deadline teaches nothing new and is at it.
        assert_eq!(
            learner.provider_ended(4 * DAY, age(DAY - 300), true),
            (true, None)
        );
        assert_eq!(learner.deadline(), Some(age(DAY - 600)));
    }

    /// Verifies: REQ-NET-801, REQ-NET-802. Technique: scenario. Oracle:
    /// specification -- Q-588's Q3, the review's finding 2: two maintenance
    /// endings at like ages, 5 h and 5 h 10 min, on a line its provider never cuts,
    /// teach no deadline.
    #[test]
    fn two_maintenance_endings_at_like_ages_teach_nothing() {
        let learner = taught(&[5 * HOUR, 5 * HOUR + 600]);
        assert_eq!(learner.deadline(), None);
        assert_eq!(learner.previous, vec![5 * HOUR, 5 * HOUR + 600]);
        // A third ending at another age starts the row again.
        let mut learner = learner;
        learner.provider_ended(3 * DAY, age(9 * HOUR), true);
        assert_eq!(learner.deadline(), None);
        assert_eq!(learner.previous, vec![9 * HOUR]);
    }

    /// Verifies: REQ-NET-801. Technique: boundary. Oracle: specification (three
    /// ages within 15 min of each other, inclusive).
    #[test]
    fn endings_fifteen_minutes_apart_teach_and_a_second_more_does_not() {
        let within = taught(&[DAY, DAY + 900, DAY + 450]);
        assert_eq!(within.deadline(), Some(age(DAY)));
        // The second 15 min and a second from the first: the row begins
        // again from it.
        let mut beyond = taught(&[DAY, DAY + 901, DAY + 450]);
        assert_eq!(beyond.deadline(), None);
        assert_eq!(beyond.previous, vec![DAY + 901, DAY + 450]);
        // The first and the third 15 min and a second apart: the first
        // leaves the row.
        let mut spread = taught(&[DAY, DAY + 600, DAY + 901]);
        assert_eq!(spread.deadline(), None);
        assert_eq!(spread.previous, vec![DAY + 600, DAY + 901]);
        assert!(spread.provider_ended(4 * DAY, age(DAY + 700), true).0);
        assert_eq!(spread.deadline(), Some(age(DAY + 600)));
        // An ending at another age between two like ones ends the row.
        let broken = taught(&[DAY, 5 * HOUR, DAY + 100, DAY + 200]);
        assert_eq!(broken.deadline(), None);
        // The row goes on from the later two: a third near them teaches.
        assert_eq!(
            beyond.provider_ended(4 * DAY, age(DAY + 600), true),
            (true, Some(endings_lesson(DAY + 450)))
        );
    }

    /// Verifies: REQ-NET-801. Technique: partition. Oracle: specification --
    /// research section 4.2, "an AC Terminate-Request or PADT on a line that is
    /// otherwise healthy".
    #[test]
    fn an_ending_of_a_session_that_never_carried_teaches_nothing() {
        let mut learner = taught(&[DAY, DAY]);
        assert_eq!(
            learner.provider_ended(3 * DAY, age(DAY), false),
            (false, None)
        );
        assert_eq!(learner.deadline(), None);
        assert!(learner.provider_ended(4 * DAY, age(DAY), true).0);
        assert_eq!(learner.deadline(), Some(age(DAY)));
    }

    /// Verifies: REQ-NET-801. Technique: state transition and boundary. Oracle:
    /// specification -- RFC 1570's Time-Remaining sets D directly; the line's own
    /// behaviour comes first: endings younger than it by more than 15 min replace
    /// it (the review's finding 5).
    #[test]
    fn time_remaining_sets_the_deadline_and_younger_endings_replace_it() {
        let mut learner = Learner::default();
        assert_eq!(
            learner.time_remaining(7, age(60), 86_340),
            Some(short_lesson(DAY))
        );
        assert_eq!(learner.confirmed, Some(7));
        // The same deadline said again, or within the tolerance of it, is
        // nothing new.
        assert_eq!(learner.time_remaining(8, age(120), 86_280), None);
        assert_eq!(learner.time_remaining(8, age(120), 86_281), None);
        assert_eq!(learner.time_remaining(8, age(120), 86_280 + 900), None);
        assert_eq!(learner.confirmed, Some(7));
        assert_eq!(learner.deadline(), Some(age(DAY)));
        // Endings at the deadline less the tolerance: no younger by more.
        let mut near = learner.clone();
        for day in 1..=3 {
            near.provider_ended(day * DAY, age(DAY - 900), true);
        }
        assert_eq!(near.deadline(), Some(age(DAY)));
        // Endings older than said by more than the tolerance: no younger,
        // so what was said stays.
        let mut older = learner.clone();
        for day in 1..=3 {
            assert_eq!(
                older.provider_ended(day * DAY, age(DAY + 901), true),
                (false, None)
            );
        }
        assert_eq!(older.deadline(), Some(age(DAY)));
        // A second younger: the line's cut replaces what was said.
        let mut cut = learner.clone();
        for day in 1..=2 {
            assert_eq!(
                cut.provider_ended(day * DAY, age(DAY - 901), true),
                (false, None)
            );
        }
        assert_eq!(
            cut.provider_ended(3 * DAY, age(DAY - 901), true),
            (true, Some(endings_lesson(DAY - 901)))
        );
        // Said a day, cut at 20 hours.
        let mut early = learner.clone();
        for day in 1..=3 {
            early.provider_ended(day * DAY, age(20 * HOUR), true);
        }
        assert_eq!(early.deadline(), Some(age(20 * HOUR)));
        assert_eq!(
            learner.time_remaining(9, age(120), 86_280 + 901),
            Some(short_lesson(DAY + 901))
        );
    }

    /// Verifies: REQ-NET-801. Technique: boundary. Oracle: specification -- no
    /// deadline past `LONGEST` is learnt, from a Time-Remaining or from endings.
    #[test]
    fn nothing_past_the_longest_deadline_is_learnt() {
        let longest = LONGEST.as_secs();
        let mut learner = Learner::default();
        assert_eq!(learner.time_remaining(0, age(1), u32::MAX), None);
        assert_eq!(
            learner.time_remaining(0, age(1), u32::try_from(longest).expect("400 days") - 1),
            Some(short_lesson(longest))
        );
        assert_eq!(
            learner.time_remaining(0, age(2), u32::try_from(longest).expect("400 days")),
            None
        );
        assert_eq!(learner.deadline(), Some(LONGEST));
        let mut old = Learner::default();
        for times in 1..=3 {
            assert_eq!(
                old.provider_ended(times * longest, LONGEST + Duration::from_secs(1), true),
                (false, None)
            );
        }
        assert_eq!(old.previous, Vec::<u64>::new());
    }

    /// Verifies: REQ-NET-802. Technique: boundary. Oracle: specification -- an age
    /// at the end of the range forgets nothing and wraps nowhere.
    #[test]
    fn the_largest_age_and_deadline_do_not_wrap() {
        let mut learner = Learner {
            deadline: Some(Deadline {
                seconds: u64::MAX,
                source: Source::Endings,
            }),
            previous: vec![u64::MAX],
            confirmed: Some(u64::MAX),
            ..Learner::default()
        };
        assert_eq!(learner.aged(Duration::from_secs(u64::MAX)), None);
        assert_eq!(learner.previous, vec![u64::MAX]);
        assert_eq!(
            learner.provider_ended(u64::MAX, Duration::from_secs(u64::MAX - 1), true),
            (true, None)
        );
        assert!(!learner.probing(u64::MAX));
    }

    /// Verifies: REQ-NET-802. Technique: state transition and boundary. Oracle:
    /// specification -- Q-588's Q3: no renewal on a line without a forced
    /// disconnect.
    #[test]
    fn a_session_that_outlives_the_deadline_makes_it_forgotten() {
        let mut learner = taught(&[DAY, DAY, DAY]);
        assert_eq!(learner.aged(age(DAY + 900)), None);
        assert_eq!(learner.deadline(), Some(age(DAY)));
        assert_eq!(
            learner.aged(age(DAY + 901)),
            Some(Lesson::Forgotten {
                deadline: age(DAY),
                age: age(DAY + 901)
            })
        );
        assert_eq!(learner.deadline(), None);
        assert_eq!(learner.confirmed, None);
        assert_eq!(learner.aged(age(3 * DAY)), None);
        // The row that taught it went with it: two more endings teach
        // nothing.
        learner.provider_ended(5 * DAY, age(DAY), true);
        assert_eq!(
            learner.provider_ended(6 * DAY, age(DAY), true),
            (false, None)
        );
        assert_eq!(learner.deadline(), None);
    }

    /// Verifies: REQ-NET-802. Technique: boundary. Oracle: specification --
    /// research section 4.2: a line 2 x 24 h without a provider ending is never
    /// renewed; a longer deadline, a regulator's 31 days, is kept.
    #[test]
    fn forty_eight_hours_without_an_ending_end_every_deadline_of_that_age() {
        let mut short = Learner::default();
        assert_eq!(
            short.time_remaining(0, age(0), 47 * 3_600),
            Some(short_lesson(47 * HOUR))
        );
        assert_eq!(short.aged(age(47 * HOUR + 900)), None);
        assert!(matches!(
            short.aged(age(47 * HOUR + 901)),
            Some(Lesson::Forgotten { .. })
        ));
        let mut exact = Learner::default();
        exact.time_remaining(0, age(0), 48 * 3_600);
        assert_eq!(exact.aged(age(48 * HOUR - 1)), None);
        assert!(matches!(
            exact.aged(UNFORCED),
            Some(Lesson::Forgotten { .. })
        ));
        let mut month = Learner::default();
        month.time_remaining(0, age(0), 31 * 86_400);
        assert_eq!(month.aged(UNFORCED), None);
        assert_eq!(month.aged(age(31 * DAY)), None);
        assert_eq!(month.deadline(), Some(age(31 * DAY)));
    }

    /// Verifies: REQ-NET-803. Technique: state transition. Oracle: specification --
    /// research section 4.2: "after the first renewal, check that the provider's
    /// next cut moved with it ... atomos says so and stops renewing".
    #[test]
    fn a_cut_that_did_not_move_with_the_renewal_ends_renewing_once() {
        let mut learner = taught(&[DAY, DAY, DAY]);
        // The session from 3 * DAY renewed at 4 * DAY - 2 h, 22 h old: its
        // deadline would have been 4 * DAY.
        learner.renewed(4 * DAY - 2 * HOUR, age(22 * HOUR));
        let (at_deadline, lesson) = learner.provider_ended(4 * DAY + 60, age(2 * HOUR + 60), true);
        assert!(at_deadline);
        assert_eq!(lesson, Some(Lesson::FixedCut { at: 4 * DAY + 60 }));
        assert_eq!(learner.verdict(), Verdict::FixedCut);
        assert_eq!(learner.deadline(), None);
        assert_eq!(learner.learnt(), Some(age(DAY)));
        assert!(!learner.probing(4 * DAY + PROBE.as_secs()));
        // Said once.
        learner.renewed(5 * DAY, age(HOUR));
        assert_eq!(
            learner.provider_ended(5 * DAY + 60, age(HOUR), true).1,
            None
        );
    }

    /// Verifies: REQ-NET-803. Technique: state transition. Oracle: specification (a
    /// cut that moved with the renewal is no fixed cut).
    #[test]
    fn a_cut_that_moved_with_the_renewal_keeps_renewing() {
        let mut learner = taught(&[DAY, DAY, DAY]);
        learner.renewed(4 * DAY - 2 * HOUR, age(22 * HOUR));
        // The renewed session is cut a day after the renewal: at its age D.
        let (at_deadline, lesson) = learner.provider_ended(5 * DAY - 2 * HOUR, age(DAY), true);
        assert!(at_deadline);
        assert_eq!(lesson, None);
        assert_eq!(learner.verdict(), Verdict::Renewing);
        assert_eq!(learner.deadline(), Some(age(DAY)));
    }

    /// Verifies: REQ-NET-802. Technique: state transition and boundary. Oracle:
    /// specification -- the coordinator's ruling on the review's finding 2: one
    /// renewal in 30 days is left out; the provider's cut at the deadline shows it
    /// holds, and a cut that does not come forgets it, renewing ended and said.
    #[test]
    fn a_session_a_month_is_left_unrenewed_to_see_the_cut() {
        assert_eq!(PROBE.as_secs(), 30 * DAY);
        let mut learner = taught(&[DAY, DAY, DAY]);
        let learnt = 3 * DAY;
        assert_eq!(learner.confirmed, Some(learnt));
        assert!(!learner.probing(learnt));
        assert!(!learner.probing(learnt + PROBE.as_secs() - 1));
        assert!(learner.probing(learnt + PROBE.as_secs()));
        // The cut comes at the deadline: it holds, and renewing goes on a
        // month more.
        let cut = learnt + PROBE.as_secs() + DAY;
        assert_eq!(
            learner.provider_ended(cut, age(DAY + 60), true),
            (true, None)
        );
        assert_eq!(learner.confirmed, Some(cut));
        assert!(!learner.probing(cut + DAY));
        // An ending that is not at the deadline confirms nothing.
        learner.provider_ended(cut + 2 * DAY, age(5 * HOUR), true);
        assert_eq!(learner.confirmed, Some(cut));
        // The next probe's session outlives the deadline: no cut came.
        assert!(learner.probing(cut + PROBE.as_secs()));
        assert_eq!(
            learner.aged(age(DAY + 901)),
            Some(Lesson::Forgotten {
                deadline: age(DAY),
                age: age(DAY + 901)
            })
        );
        assert_eq!(learner.deadline(), None);
        assert!(!learner.probing(cut + 2 * PROBE.as_secs()));
        // A deadline said by Time-Remaining is probed alike, and one read
        // with no moment it was confirmed is probed at once.
        let mut said = Learner::default();
        said.time_remaining(100, age(0), 86_400);
        assert!(!said.probing(100 + PROBE.as_secs() - 1));
        assert!(said.probing(100 + PROBE.as_secs()));
        said.confirmed = None;
        assert!(said.probing(100));
        assert!(!Learner::default().probing(0));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-801. Technique: property. Oracle: invariant -- a deadline
        /// is learnt from endings only by three healthy provider endings in a row
        /// whose ages lie within 15 minutes of each other, the youngest of them --
        /// research section 4.2, the coordinator's ruling of three.
        #[test]
        fn a_deadline_comes_only_from_three_endings_at_like_ages(
            ages in proptest::collection::vec((60u64..200_000, proptest::bool::ANY), 0..16),
        ) {
            let mut learner = Learner::default();
            let mut healthy_ages: Vec<u64> = Vec::new();
            for (index, (seconds, healthy)) in ages.into_iter().enumerate() {
                let at = (index as u64 + 1) * 300_000;
                let before = learner.deadline();
                let (_, lesson) = learner.provider_ended(at, age(seconds), healthy);
                if healthy {
                    healthy_ages.push(seconds);
                }
                if let Some(Lesson::Learnt { deadline, source }) = lesson {
                    proptest::prop_assert_eq!(source, Source::Endings);
                    proptest::prop_assert!(healthy);
                    let row = &healthy_ages[healthy_ages.len() - ENDINGS..];
                    let (least, most) = (
                        row.iter().copied().min().expect("a row"),
                        row.iter().copied().max().expect("a row"),
                    );
                    proptest::prop_assert!(most - least <= 900);
                    proptest::prop_assert_eq!(deadline.as_secs(), least);
                } else {
                    proptest::prop_assert_eq!(learner.deadline(), before);
                }
                proptest::prop_assert!(learner.previous.len() < ENDINGS);
            }
        }

        /// Verifies: REQ-NET-802. Technique: property. Oracle: invariant -- whatever
        /// was learnt, from endings or a Time-Remaining, a session 48 h old without
        /// its provider's ending leaves no deadline of 48 h or less -- Q-588's Q3.
        #[test]
        fn no_deadline_of_two_days_survives_a_session_of_two_days(
            remaining in 0u32..400_000,
            said_at in 0u64..100_000,
            endings in proptest::bool::ANY,
        ) {
            let mut learner = Learner::default();
            if endings {
                let seconds = said_at + u64::from(remaining);
                for day in 1..=3 {
                    learner.provider_ended(day * DAY, age(seconds), true);
                }
            } else {
                learner.time_remaining(0, age(said_at), remaining);
            }
            learner.aged(UNFORCED);
            if let Some(deadline) = learner.deadline() {
                proptest::prop_assert!(deadline > UNFORCED);
            }
        }
    }
}
