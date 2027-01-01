// SPDX-License-Identifier: Apache-2.0

//! When a `PPPoE` session is renewed before its provider's deadline (roadmap
//! M21.33, Q-588): one definition for the configuration's
//! `networks[].pppoe.renewal`, the plan and the Network Manager's scheduler.
//!
//! - **[`Renewal::Learnt`] is the standard** (Q-588's Q1 and Q2, best by
//!   default): the session is renewed wherever its deadline is learnt, in
//!   the span of the day the machine learnt to be its quietest -- never
//!   written, as atomos's standard is written only to depart from it
//!   (decision 0100).
//! - **[`Renewal::Within`]** a span of the day the configuration writes,
//!   `03:00-05:00`, in the machine's timezone: the moments a person knows
//!   the line is idle.
//! - **[`Renewal::Never`]**: the provider's own cut alone, `never`.
//!
//! A renewal is made only where a deadline was learnt, whatever is written
//! here: a line without a forced disconnect is never renewed (Q-588's Q3,
//! the owner 2026-12-20).
//!
//! The units a backup, a replication or an update runs in are [`Veto`]es:
//! derived by the build from what the machine runs, so that the scheduler
//! defers a renewal while one runs or is due, from the plan's own schedules
//! and never by watching traffic (research pppoe-experience section 4.2).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The minutes of a day.
pub const DAY: u16 = 24 * 60;

/// When a session is renewed before its provider's deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Renewal {
    /// In the span of the day the machine learnt to be its quietest: the
    /// standard, never written.
    #[default]
    Learnt,
    /// Within a span of the day, in the machine's timezone.
    Within(Span),
    /// Never: the provider's own cut alone.
    Never,
}

/// The word that leaves a session to its provider's cut.
pub const NEVER: &str = "never";

/// The word the plan says the standard in. The configuration never writes
/// it: it leaves the field out.
pub const LEARNT: &str = "learnt";

impl Renewal {
    /// What a word says: [`NEVER`], [`LEARNT`], or a span of the day,
    /// `HH:MM-HH:MM` on a clock of 24 hours.
    ///
    /// # Errors
    ///
    /// [`Unrenewable`]: a word that is none of them.
    pub fn from_word(word: &str) -> Result<Self, Unrenewable> {
        match word {
            NEVER => Ok(Self::Never),
            LEARNT => Ok(Self::Learnt),
            _ => Span::from_word(word).map(Self::Within),
        }
    }
}

impl fmt::Display for Renewal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Learnt => formatter.write_str(LEARNT),
            Self::Within(span) => span.fmt(formatter),
            Self::Never => formatter.write_str(NEVER),
        }
    }
}

impl Serialize for Renewal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Renewal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        Self::from_word(&word).map_err(serde::de::Error::custom)
    }
}

/// A span of the day: from its first minute up to, not including, its
/// last, in the machine's timezone -- across midnight where it ends before
/// it begins, `22:00-02:00`. Never empty, never the whole day: a span that
/// begins where it ends would say either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    from: u16,
    to: u16,
}

impl Span {
    /// The span from minute `from` of the day up to minute `to`.
    ///
    /// # Errors
    ///
    /// [`Unrenewable`]: a minute past the day's last, or a span that
    /// begins where it ends.
    pub const fn new(from: u16, to: u16) -> Result<Self, Unrenewable> {
        if from >= DAY || to >= DAY {
            return Err(Unrenewable::Unspanned);
        }
        if from == to {
            return Err(Unrenewable::Empty);
        }
        Ok(Self { from, to })
    }

    /// The span a word writes: two times of day, `HH:MM`, joined by `-`.
    ///
    /// # Errors
    ///
    /// [`Unrenewable`]: a word that is no such span.
    pub fn from_word(word: &str) -> Result<Self, Unrenewable> {
        let (from, to) = word.split_once('-').ok_or(Unrenewable::Unspanned)?;
        let minute = |time| minute_of_day(time).ok_or(Unrenewable::Unspanned);
        Self::new(minute(from)?, minute(to)?)
    }

    /// Its first minute of the day.
    #[must_use]
    pub fn from(self) -> u16 {
        self.from
    }

    /// The minute of the day it ends at, which is no part of it.
    #[must_use]
    pub fn to(self) -> u16 {
        self.to
    }

    /// How many minutes it holds: 1 to 1439.
    #[must_use]
    pub fn minutes(self) -> u16 {
        (self.to + DAY - self.from) % DAY
    }

    /// Whether minute `minute` of the day is in it.
    #[must_use]
    pub fn holds(self, minute: u16) -> bool {
        (minute % DAY + DAY - self.from) % DAY < self.minutes()
    }
}

impl fmt::Display for Span {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:02}:{:02}-{:02}:{:02}",
            self.from / 60,
            self.from % 60,
            self.to / 60,
            self.to % 60
        )
    }
}

/// A time of day, `HH:MM` on 24 hours, as the minute of the day; none for
/// another word. The one reader of a time of day: a span of the day's two,
/// and the configuration's weekly times' (`atomos_config::schema::weekly_time`).
#[must_use]
pub fn minute_of_day(time: &str) -> Option<u16> {
    let bytes = time.as_bytes();
    let [h1, h2, b':', m1, m2] = bytes else {
        return None;
    };
    let digits = [*h1, *h2, *m1, *m2];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let [h1, h2, m1, m2] = digits.map(|digit| u16::from(digit - b'0'));
    let (hours, minutes) = (h1 * 10 + h2, m1 * 10 + m2);
    (hours <= 23 && minutes <= 59).then_some(hours * 60 + minutes)
}

atomos_error::error! {
    /// Why a word says no renewal: each what was expected and what to write
    /// instead, as the configuration's reading of `networks[].pppoe.renewal`
    /// says it at the field's line.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unrenewable {
        /// Neither `never` nor a span of the day: not repeated, as it may be
        /// anything a person typed (decision 0126).
        #[error(
            "expected `never` or a span of the day here -- two times of day on 24 hours, each two \
             digits for the hour and two for the minute, joined by `-` alone: 03:00-05:00, or \
             23:00-01:00 across midnight -- and found another word: leave `renewal` out to renew \
             the session in the span of the day the machine learns to be its quietest"
        )]
        Unspanned,
        /// A span that begins where it ends.
        #[error(
            "a span of the day that begins where it ends, which would hold no minute, or every one: \
             end it at another time of day than it begins"
        )]
        Empty,
    }
}

/// What a renewal waits for while it runs or is due: a unit of the
/// machine's, by the work it does.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Veto {
    /// The work.
    pub work: Work,
    /// The systemd unit it runs in, `<name>.service`; its timer, where it
    /// has one, is `<name>.timer`. A template, `<name>@.service`, stands
    /// for every instance of it.
    pub unit: String,
}

/// The work a [`Veto`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    /// A backup, sent or pulled.
    Backup,
    /// A replication of a pool or a dataset to another machine.
    Replication,
    /// An update of the machine's image.
    Update,
}

/// The longest unit name systemd takes (`UNIT_NAME_MAX`).
const LONGEST_UNIT: usize = 255;

impl Veto {
    /// Whether its unit is a service's name systemd takes: 1 to 255 bytes
    /// of ASCII letters, digits, `:`, `-`, `_`, `.`, `\` and `@`, ending in
    /// `.service` (systemd.unit(5)).
    #[must_use]
    pub fn named(&self) -> bool {
        self.unit.len() <= LONGEST_UNIT
            && self
                .unit
                .strip_suffix(".service")
                .is_some_and(|name| !name.is_empty())
            && self
                .unit
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{DAY, Renewal, Span, Unrenewable, Veto, Work};

    /// Verifies: REQ-NET-807. Technique: partition. Oracle: specification
    /// (docs/schema/rules -- Q-588's Q2.md, a time of day and a span).
    #[test]
    fn a_renewal_is_never_learnt_or_a_span_of_the_day() {
        assert_eq!(Renewal::from_word("never"), Ok(Renewal::Never));
        assert_eq!(Renewal::from_word("learnt"), Ok(Renewal::Learnt));
        let span = Span::new(180, 300).expect("a span");
        assert_eq!(Renewal::from_word("03:00-05:00"), Ok(Renewal::Within(span)));
        assert_eq!(Renewal::Within(span).to_string(), "03:00-05:00");
        assert_eq!(Renewal::Never.to_string(), "never");
        assert_eq!(Renewal::Learnt.to_string(), "learnt");
        assert_eq!(Renewal::default(), Renewal::Learnt);
        for refused in [
            "",
            "3:00-05:00",
            "03:00",
            "03:00-5:00",
            "24:00-01:00",
            "03:60-04:00",
            "03:00-04:00-05:00",
            "03:00 - 05:00",
            "0300-0500",
            "03:0a-05:00",
            "Never",
            "-",
        ] {
            assert_eq!(
                Renewal::from_word(refused),
                Err(Unrenewable::Unspanned),
                "{refused:?}"
            );
        }
        assert_eq!(Renewal::from_word("04:00-04:00"), Err(Unrenewable::Empty));
        assert_eq!(Span::new(DAY, 0), Err(Unrenewable::Unspanned));
        assert_eq!(Span::new(0, DAY), Err(Unrenewable::Unspanned));
        let unspanned = Unrenewable::Unspanned.to_string();
        assert!(unspanned.contains("expected `never` or a span of the day"));
        assert!(unspanned.contains("03:00-05:00"));
        assert!(unspanned.contains("leave `renewal` out"));
        let empty = Unrenewable::Empty.to_string();
        assert!(empty.contains("begins where it ends"));
        assert!(empty.contains("end it at another time of day"));
    }

    /// Verifies: REQ-NET-807. Technique: boundary. Oracle: specification (a span
    /// holds its first minute, not its last, and crosses midnight where it ends
    /// before it begins).
    #[test]
    fn a_span_holds_its_first_minute_and_not_its_end_across_midnight_too() {
        let night = Span::from_word("03:00-05:00").expect("a span");
        assert_eq!((night.from(), night.to(), night.minutes()), (180, 300, 120));
        assert!(!night.holds(179));
        assert!(night.holds(180));
        assert!(night.holds(299));
        assert!(!night.holds(300));
        let across = Span::from_word("22:00-02:00").expect("a span");
        assert_eq!(across.minutes(), 240);
        assert!(across.holds(1320));
        assert!(across.holds(1439));
        assert!(across.holds(0));
        assert!(across.holds(119));
        assert!(!across.holds(120));
        assert!(!across.holds(1319));
        assert_eq!(across.to_string(), "22:00-02:00");
    }

    /// Requirement: a time of day is read as it is written, its minutes as
    /// its hours (`HH:MM` on 24 hours). Technique: one case, minutes other
    /// than nought. Oracle: specification (docs/schema/rules -- a time of
    /// day).
    #[test]
    fn a_time_of_day_is_read_with_its_minutes() {
        assert_eq!(super::minute_of_day("03:30"), Some(3 * 60 + 30));
    }

    /// Verifies: REQ-NET-806. Technique: partition. Oracle: specification
    /// (systemd.unit(5)'s names).
    #[test]
    fn a_veto_names_a_service_systemd_takes() {
        let veto = |unit: &str| Veto {
            work: Work::Backup,
            unit: unit.to_owned(),
        };
        assert!(veto("atomos-backup.service").named());
        assert!(veto("atomos-pull@hub.service").named());
        for unnamed in [
            "atomos-backup.timer",
            ".service",
            "atomos backup.service",
            "atomos-backup",
            &format!("{}.service", "a".repeat(250)),
        ] {
            assert!(!veto(unnamed).named(), "{unnamed:?}");
        }
        let json =
            atomos_json::to_string(&veto("atomos-backup-pull-gw01.service")).expect("written");
        assert_eq!(
            json,
            r#"{"work":"backup","unit":"atomos-backup-pull-gw01.service"}"#
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-807. Technique: property. Oracle: invariant (a span is
        /// read back as written, and holds as many minutes of the day as it says).
        #[test]
        fn a_span_is_read_as_written_and_holds_its_minutes(
            from in 0..DAY,
            to in 0..DAY,
        ) {
            let Ok(span) = Span::new(from, to) else {
                proptest::prop_assert_eq!(from, to);
                return Ok(());
            };
            proptest::prop_assert_eq!(Span::from_word(&span.to_string()), Ok(span));
            let held = (0..DAY).filter(|minute| span.holds(*minute)).count();
            proptest::prop_assert_eq!(held, usize::from(span.minutes()));
            proptest::prop_assert!(span.holds(from));
            proptest::prop_assert!(!span.holds(to));
        }

        /// Verifies: REQ-NET-807. Technique: property. Oracle: invariant (no word reads
        /// as a renewal it does not write).
        #[test]
        fn any_word_is_read_as_the_renewal_it_writes_or_refused(word in any::<String>()) {
            if let Ok(renewal) = Renewal::from_word(&word) {
                proptest::prop_assert_eq!(renewal.to_string(), word);
            }
        }
    }
}
