// SPDX-License-Identifier: Apache-2.0

//! When a published version must be running (M9.63; fleet-management-
//! complete §4.2.1, the owner's fleet question 5 of 2026-12-18): its
//! deadline, which the publisher computes once and signs into the version's
//! manifest, and which the machine holds itself to from that manifest alone.
//!
//! The project writes two durations, `updates.restart_within` and
//! `updates.restart_within_exploited` (decision 0100: choices, `init` writing 7d
//! and 2d): a version that fixes a finding the one urgency predicate holds
//! must run within the second, any other within the first. [`of`] is the
//! one function that turns the moment of publication, the two durations and
//! the version's [`Urgency`] into a [`Deadline`]; the urgency is its input,
//! never a reading of a feed of its own -- the image's dossier (M17.28) and
//! the findings' one `urgent()` predicate supply it (debianexit item 4).
//!
//! In the manifest it is one line after `expires`, of an update alone --
//! a build's proof is no publication and has none:
//!
//! ```text
//! deadline 20261220T1200Z ordinary
//! ```
//!
//! The moment to the minute, written as a version is, and the urgency's
//! word. The machine restarts into the version by it ([`crate::restart`]).

use std::fmt;

use jiff::Timestamp;

/// Whether a version fixes a finding that makes its deadline the short one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    /// It fixes none: `updates.restart_within`.
    Ordinary,
    /// It fixes a finding exploited in the wild: `updates.restart_within_exploited`
    /// -- and a machine without a desktop restarts by it outside its windows.
    Exploited,
}

impl Urgency {
    /// Its word in the manifest.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Exploited => "exploited",
        }
    }
}

/// The two durations a project writes: how long after its publication a
/// version must be running, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadlines {
    /// `updates.restart_within`.
    pub ordinary: u64,
    /// `updates.restart_within_exploited`.
    pub exploited: u64,
}

/// When a version must be running, and why so soon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    /// The moment, to the minute.
    pub at: Timestamp,
    /// Which of the project's two durations it is of.
    pub urgency: Urgency,
}

/// The deadline of a version published at `published` under `deadlines`,
/// fixing what `urgency` says: the moment of publication and the duration
/// its urgency chooses, cut to the minute -- so that it never lies beyond
/// what the project wrote. A sum past the last moment there is stands at
/// that moment.
#[must_use]
pub fn of(published: Timestamp, deadlines: Deadlines, urgency: Urgency) -> Deadline {
    let duration = match urgency {
        Urgency::Ordinary => deadlines.ordinary,
        Urgency::Exploited => deadlines.exploited,
    };
    let seconds = published
        .as_second()
        .saturating_add(i64::try_from(duration).unwrap_or(i64::MAX));
    let minute = seconds.min(Timestamp::MAX.as_second()).div_euclid(60) * 60;
    Deadline {
        at: Timestamp::from_second(minute).unwrap_or(Timestamp::MAX),
        urgency,
    }
}

/// The moment `at`, as the manifest writes it: `20261220T1200Z`.
#[must_use]
pub fn written(at: Timestamp) -> String {
    at.strftime("%Y%m%dT%H%MZ").to_string()
}

/// The moment `text` says, written as [`written`] writes it: none for any
/// other way of writing it.
#[must_use]
pub fn moment(text: &str) -> Option<Timestamp> {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 14
        && bytes[8] == b'T'
        && bytes[13] == b'Z'
        && bytes[..8]
            .iter()
            .chain(&bytes[9..13])
            .all(u8::is_ascii_digit);
    if !shaped {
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

impl fmt::Display for Deadline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", written(self.at), self.urgency.word())
    }
}

impl Deadline {
    /// The deadline the value of its line says, `<moment> <urgency>`: none
    /// for any other way of writing it.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let (at, word) = text.split_once(' ')?;
        let urgency = [Urgency::Ordinary, Urgency::Exploited]
            .into_iter()
            .find(|urgency| urgency.word() == word)?;
        Some(Self {
            at: moment(at)?,
            urgency,
        })
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use proptest::prelude::*;

    use super::{Deadline, Deadlines, Urgency, moment, of, written};

    /// The project's recommended durations: 7 days and 2.
    const RECOMMENDED: Deadlines = Deadlines {
        ordinary: 7 * 86_400,
        exploited: 2 * 86_400,
    };

    #[test]
    fn a_version_s_deadline_is_its_publication_and_its_urgency_s_duration() {
        // Technique: equivalence partitioning over the urgency; oracle: the
        // row (publication plus the project's choice of its urgency).
        let published: Timestamp = "2026-12-20T12:00:30Z".parse().expect("a moment");
        let ordinary = of(published, RECOMMENDED, Urgency::Ordinary);
        assert_eq!(
            ordinary.at,
            "2026-12-27T12:00:00Z"
                .parse::<Timestamp>()
                .expect("a moment")
        );
        let exploited = of(published, RECOMMENDED, Urgency::Exploited);
        assert_eq!(
            exploited.at,
            "2026-12-22T12:00:00Z"
                .parse::<Timestamp>()
                .expect("a moment")
        );
        assert_eq!(exploited.to_string(), "20261222T1200Z exploited");
        assert_eq!(ordinary.to_string(), "20261227T1200Z ordinary");
        // Boundary: past the last moment there is, it stands there.
        let far = of(Timestamp::MAX, RECOMMENDED, Urgency::Ordinary);
        assert!(far.at <= Timestamp::MAX);
    }

    #[test]
    fn a_line_reads_back_as_written_and_any_other_spelling_is_refused() {
        // Technique: round trip, and equivalence partitioning over the ways
        // a value is not the one spelling.
        let read = Deadline::read;
        let deadline = read("20261227T1200Z ordinary").expect("read");
        assert_eq!(deadline.urgency, Urgency::Ordinary);
        assert_eq!(deadline.to_string(), "20261227T1200Z ordinary");
        assert_eq!(
            read("20261222T0000Z exploited").map(|deadline| deadline.urgency),
            Some(Urgency::Exploited)
        );
        for refused in [
            "20261227T1200Z",
            "20261227T1200Z critical",
            "20261227T1200Z  ordinary",
            "2026-12-27T12:00Z ordinary",
            "20261227T120Z ordinary",
            "20261332T1200Z ordinary",
            "20261227T1200+0000 ordinary",
            "20261227t1200Z ordinary",
        ] {
            assert_eq!(read(refused), None, "{refused}");
        }
        assert_eq!(moment("20261227T2460Z"), None);
        assert_eq!(
            written(moment("20270101T0000Z").expect("read")),
            "20270101T0000Z"
        );
    }

    proptest! {
        #[test]
        fn the_deadline_never_lies_beyond_publication_and_the_choice_nor_a_minute_before(
            published in 1_577_836_800_i64..4_102_444_800,
            ordinary in 0_u64..400 * 86_400,
            exploited in 0_u64..400 * 86_400,
            urgent in any::<bool>(),
        ) {
            // Technique: property; oracle: the row -- publication plus the
            // urgency's choice, never beyond it, cut to the minute alone.
            let deadlines = Deadlines { ordinary, exploited };
            let urgency = if urgent { Urgency::Exploited } else { Urgency::Ordinary };
            let chosen = if urgent { exploited } else { ordinary };
            let at = Timestamp::from_second(published).expect("in range");
            let deadline = of(at, deadlines, urgency);
            let bound = published + i64::try_from(chosen).expect("small");
            prop_assert!(deadline.at.as_second() <= bound);
            prop_assert!(deadline.at.as_second() > bound - 60);
            prop_assert_eq!(deadline.at.as_second() % 60, 0);
            prop_assert_eq!(deadline.urgency, urgency);
            prop_assert_eq!(Deadline::read(&deadline.to_string()), Some(deadline));
        }
    }
}
