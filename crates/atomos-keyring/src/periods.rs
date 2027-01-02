// SPDX-License-Identifier: Apache-2.0

//! The periods the keyring keeps (Q-266): as an image ships them -- a
//! year's intermediate, renewed a month before it ends, what stands looked
//! at again every day -- or the long run's short ones, so that the hours of
//! a machine's time on the virtual clock renew it several times.
//!
//! Which it keeps is its configuration's to say
//! ([`crate::configuration`]), read once at its start and handed to what
//! issues and to the watch: nothing else chooses them, and nothing has a
//! default of its own. The start says which in one entry of the journal's
//! catalogue, [`KEYRING_PERIODS`], so that a machine keeping the short ones
//! is seen to.

use std::time::Duration;

use atomos_cryptography::policy::INTERNAL_CERTIFICATES;
use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::keyring::KEYRING_PERIODS;
use serde::Deserialize;

/// The field of the start's entry that names the periods by their word.
pub const FIELD: FieldName = FieldName::new("ATOMOS_PERIODS");

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// An hour, in the same.
const HOUR: i64 = 60 * 60;

/// What the keyring times by: the servers' intermediate's lifetime, its
/// renewal's lead and how often the watch looks again at what stands. Read
/// by its word alone
/// ([`Periods::word`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(try_from = "String")]
pub enum Periods {
    /// As an image ships them: the internal certificates' policy's
    /// intermediate lifetime ([`INTERNAL_CERTIFICATES`]), renewed
    /// [`crate::watch::RENEWED`] days before, what stands looked at again
    /// every [`crate::watch::EVERY`].
    #[default]
    Shipped,
    /// The long run's: an intermediate ending an hour after it is issued --
    /// two from the hour before, which a clock behind still takes --
    /// renewed five minutes before it ends, what stands looked at again
    /// every minute.
    Short,
}

impl Periods {
    /// Every one of them.
    pub const ALL: [Self; 2] = [Self::Shipped, Self::Short];

    /// How long a certificate the keyring issues lasts, in seconds from the
    /// hour before it is issued, never past the authority it is issued
    /// from.
    #[must_use]
    pub const fn lasts(self) -> i64 {
        match self {
            Self::Shipped => INTERNAL_CERTIFICATES.intermediate_days * DAY,
            Self::Short => 2 * HOUR,
        }
    }

    /// How long before it ends another is issued, in seconds.
    #[must_use]
    pub const fn renewed(self) -> i64 {
        match self {
            Self::Shipped => crate::watch::RENEWED * DAY,
            Self::Short => 5 * 60,
        }
    }

    /// How often the watch looks again at what stands: an authority that
    /// ends, said again; what was not issued or not restarted, tried again.
    #[must_use]
    pub const fn every(self) -> Duration {
        match self {
            Self::Shipped => crate::watch::EVERY,
            Self::Short => Duration::from_mins(1),
        }
    }

    /// The word the configuration and the start's entry name them by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Shipped => "shipped",
            Self::Short => "short",
        }
    }

    /// The entry the keyring's start says them in, handed to `record`: the
    /// catalogue's [`KEYRING_PERIODS`], [`FIELD`] their word -- at info as
    /// an image ships them, at notice where they are the long run's, which
    /// no image as built keeps. Said at every start, whether or not a unit
    /// is given what the keyring issues.
    #[track_caller]
    pub fn said(self, record: impl FnOnce(&Entry<'_>)) {
        let (priority, which) = match self {
            Self::Shipped => (Priority::Info, "the periods an image ships"),
            Self::Short => (
                Priority::Notice,
                "the long run's short periods, as its configuration says (Q-266)",
            ),
        };
        let mut sentence = format!(
            "the keyring keeps {which}: the internal CA's servers' intermediate, where a unit \
             is given one, lasts {} from the hour before it is issued, another is issued {} \
             before it ends, and the watch looks again after {}",
            span(self.lasts().unsigned_abs()),
            span(self.renewed().unsigned_abs()),
            span(self.every().as_secs()),
        );
        if self == Self::Short {
            sentence.push_str(": an image as built never keeps them");
        }
        let fields = [Field::new(FIELD, &Technical(self.word()))];
        record(&Entry::new(priority, &KEYRING_PERIODS, &sentence).with(&fields));
    }
}

atomos_error::error! {
    /// Why a word is no periods' of the keyring's.
    #[error("{0:?} names none of the periods the keyring keeps")]
    #[derive(Debug)]
    pub struct Unknown(String);
}

impl TryFrom<String> for Periods {
    type Error = Unknown;

    /// The periods `word` names, by [`Periods::word`] alone.
    fn try_from(word: String) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|periods| periods.word() == word)
            .ok_or(Unknown(word))
    }
}

/// `seconds` as a person says a span: in days, hours or minutes where it
/// is a whole number of them, a single one by its article.
fn span(seconds: u64) -> String {
    let (count, unit, article) = [
        (DAY.unsigned_abs(), "day", "a"),
        (HOUR.unsigned_abs(), "hour", "an"),
        (60, "minute", "a"),
    ]
    .into_iter()
    .find(|(length, _, _)| seconds.is_multiple_of(*length))
    .map_or((seconds, "second", "a"), |(length, unit, article)| {
        (seconds / length, unit, article)
    });
    if count == 1 {
        format!("{article} {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

// The short intermediate is renewed before it ends: it lasts longer than the
// hour it is issued back from, by more than the renewal's lead.
const _: () = assert!(Periods::Short.lasts() - HOUR > Periods::Short.renewed());

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::Priority;
    use atomos_journal::field::{Field, Technical};
    use atomos_journal::message::keyring::KEYRING_PERIODS;

    use super::{FIELD, Periods, span};

    /// Verifies: REQ-VAULT-147. Technique: every value. Oracle: the
    /// golden lines, read when they were blessed -- the entry as text says
    /// it where journald's socket is not there -- and the catalogue. What
    /// journald's socket takes is `tests/started.rs`'s.
    #[test]
    fn the_start_says_which_periods_it_keeps_as_the_catalogue_s_entry() {
        // Detect and warn (the owner, 2026-12-23): the periods a keyring
        // keeps are said at its start, the long run's above info, each an
        // instance of `keyring-periods` naming them in its field.
        let mut said = String::new();
        for periods in Periods::ALL {
            periods.said(|entry| {
                assert_eq!(entry.identity, Some(&KEYRING_PERIODS));
                assert_eq!(
                    entry.fields,
                    [Field::new(FIELD, &Technical(periods.word()))]
                );
                assert_eq!(
                    entry.priority,
                    if periods == Periods::Short {
                        Priority::Notice
                    } else {
                        Priority::Info
                    }
                );
                said.push_str(&entry.text());
            });
        }
        atomos_testkit::golden::held(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/periods/start.txt"),
            said,
        );
    }

    #[test]
    fn the_shipped_periods_are_a_year_renewed_a_month_before_looked_at_daily() {
        // Q-266, the long run's table (docs/planning/the-long-run.md):
        // shipped, a year's intermediate, renewed thirty days before it
        // ends, looked at every day; short, two hours from the hour before
        // its issue, five minutes before, every minute. Technique: the
        // partition of the two sets, each value against the table.
        assert_eq!(Periods::Shipped.lasts(), 365 * 24 * 60 * 60);
        assert_eq!(Periods::Shipped.renewed(), 30 * 24 * 60 * 60);
        assert_eq!(Periods::Shipped.every().as_secs(), 24 * 60 * 60);
        assert_eq!(Periods::Short.lasts(), 2 * 60 * 60);
        assert_eq!(Periods::Short.renewed(), 5 * 60);
        assert_eq!(Periods::Short.every().as_secs(), 60);
        assert_eq!(Periods::default(), Periods::Shipped);
    }

    #[test]
    fn each_periods_is_read_by_its_word_alone_and_another_word_is_refused_by_name() {
        // Technique: every value, and a word beside them (the case
        // changed). Oracle: `Periods::word`, the one spelling.
        for periods in Periods::ALL {
            assert_eq!(
                Periods::try_from(periods.word().to_owned()).expect("its word"),
                periods
            );
        }
        let refused = Periods::try_from("Short".to_owned()).expect_err("another word");
        assert_eq!(
            refused.to_string(),
            "\"Short\" names none of the periods the keyring keeps"
        );
    }

    #[test]
    fn a_span_is_said_in_its_largest_whole_unit() {
        // Technique: boundaries of each unit -- one, more than one, and one
        // second off a whole unit. Oracle: the arithmetic of the units.
        assert_eq!(span(86_400), "a day");
        assert_eq!(span(365 * 86_400), "365 days");
        assert_eq!(span(3_600), "an hour");
        assert_eq!(span(7_200), "2 hours");
        assert_eq!(span(60), "a minute");
        assert_eq!(span(300), "5 minutes");
        assert_eq!(span(86_401), "86401 seconds");
        assert_eq!(span(1), "a second");
    }
}
