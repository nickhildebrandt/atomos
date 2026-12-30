// SPDX-License-Identifier: Apache-2.0

//! The two profiles a plan is made by, as data (decision 0100: a choice is
//! written, never implied): `normal`, and `emergency` for a version whose
//! intake item was urgent -- a fix of a finding exploited in the wild,
//! selected by the patch pipeline (M24.12) or written by the person who
//! publishes (decision 0359).
//!
//! A profile says two things and no more: how long each wave is observed,
//! and which of the project's two deadlines the version's manifest is
//! signed with (M9.63). What halts a rollout is no part of a profile: it is
//! the one set [`crate::rollout::Kind`] names, so that an emergency halts
//! exactly where a normal rollout does.

use std::str::FromStr;

use crate::fleet::{Change, Unknown};

/// An hour, in seconds.
pub const HOUR: u64 = 3600;

/// A day, in seconds.
pub const DAY: u64 = 24 * HOUR;

/// A week, in seconds.
pub const WEEK: u64 = 7 * DAY;

/// How long after its wave was pushed a machine is given to run the
/// version, proven and marked good, before it counts as missing (M17.18's
/// arrival): a start, the boot assessment's trial window -- a quarter of an
/// hour -- and a start again where it falls back.
pub const ARRIVAL: u64 = HOUR;

/// The profile a plan is made by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Profile {
    /// The waves observed as long as the version's change asks.
    Normal,
    /// A fix of a finding exploited in the wild: every wave observed for an
    /// hour, the shortest window (fleet-management-complete §4.2.2; the
    /// patch pipeline's strand S §4), and the version signed with
    /// [`Deadline::RestartWithinExploited`].
    Emergency,
}

/// Which of the project's two deadlines (M9.63, `updates.restart_within`
/// and `updates.restart_within_exploited`) a version's manifest is signed
/// with: a profile names one, and its value is the project's, written
/// once there -- never a second value here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Deadline {
    /// `updates.restart_within`.
    RestartWithin,
    /// `updates.restart_within_exploited`.
    RestartWithinExploited,
}

impl Deadline {
    /// Its spelling in a plan's text: the project's field, as it is written
    /// there.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::RestartWithin => "restart_within",
            Self::RestartWithinExploited => "restart_within_exploited",
        }
    }
}

/// What a profile is: the data, one row for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Terms {
    /// How long a wave of a patch version is observed.
    patch: u64,
    /// How long a wave of a release is observed.
    release: u64,
    /// The deadline the version is signed with.
    deadline: Deadline,
}

/// The two profiles' terms.
const NORMAL: Terms = Terms {
    patch: DAY,
    release: WEEK,
    deadline: Deadline::RestartWithin,
};

/// The emergency's: an hour, whatever the version changes.
const EMERGENCY: Terms = Terms {
    patch: HOUR,
    release: HOUR,
    deadline: Deadline::RestartWithinExploited,
};

/// How long a wave that updates a model's firmware is observed, in any
/// profile: the longest window of all, as firmware is rarely reversible
/// (fleet-management-complete §4.10).
pub const FIRMWARE: u64 = WEEK;

impl Profile {
    /// Its terms.
    fn terms(self) -> Terms {
        match self {
            Self::Normal => NORMAL,
            Self::Emergency => EMERGENCY,
        }
    }

    /// Its spelling in a plan's text.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Emergency => "emergency",
        }
    }

    /// The deadline a version published by it is signed with.
    #[must_use]
    pub fn deadline(self) -> Deadline {
        self.terms().deadline
    }

    /// How long a wave is observed, in seconds, once its machines arrived:
    /// by what the version changes, and the longest of all where the wave
    /// updates a model's firmware.
    #[must_use]
    pub fn window(self, change: Change, firmware: bool) -> u64 {
        let terms = self.terms();
        let window = match change {
            Change::Patch => terms.patch,
            Change::Release => terms.release,
        };
        if firmware {
            window.max(FIRMWARE)
        } else {
            window
        }
    }
}

impl FromStr for Profile {
    type Err = Unknown;

    /// The profile `word` spells.
    fn from_str(word: &str) -> Result<Self, Unknown> {
        [Self::Normal, Self::Emergency]
            .into_iter()
            .find(|profile| profile.word() == word)
            .ok_or(Unknown { kind: "profile" })
    }
}

#[cfg(test)]
mod tests {
    use super::{Change, DAY, Deadline, FIRMWARE, HOUR, Profile, WEEK};

    /// Verifies: REQ-UPDATE-215. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_emergency_observes_each_wave_for_an_hour_and_signs_the_exploited_deadline() {
        for change in [Change::Patch, Change::Release] {
            assert_eq!(Profile::Emergency.window(change, false), HOUR);
        }
        assert_eq!(
            Profile::Emergency.deadline(),
            Deadline::RestartWithinExploited
        );
        assert_eq!(
            Profile::Emergency.deadline().word(),
            "restart_within_exploited"
        );
    }

    /// Verifies: REQ-UPDATE-152. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_normal_wave_waits_a_day_for_a_patch_and_a_week_for_a_release() {
        assert_eq!(Profile::Normal.window(Change::Patch, false), DAY);
        assert_eq!(Profile::Normal.window(Change::Release, false), WEEK);
        assert_eq!(Profile::Normal.deadline(), Deadline::RestartWithin);
        assert_eq!(Profile::Normal.deadline().word(), "restart_within");
    }

    /// Verifies: REQ-UPDATE-152. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_wave_that_updates_firmware_is_observed_the_longest_in_either_profile() {
        for profile in [Profile::Normal, Profile::Emergency] {
            for change in [Change::Patch, Change::Release] {
                let firmware = profile.window(change, true);
                assert_eq!(firmware, FIRMWARE);
                for other in [Change::Patch, Change::Release] {
                    assert!(firmware >= profile.window(other, false));
                }
            }
        }
    }

    /// Verifies: REQ-UPDATE-217. Technique: partition. Oracle: relation,
    /// and a refusal naming the kind, never the word it read (C-SECRET-1).
    #[test]
    fn each_word_reads_back_as_its_own_value_and_nothing_else_reads() {
        for profile in [Profile::Normal, Profile::Emergency] {
            assert_eq!(profile.word().parse(), Ok(profile));
        }
        let refused = "Q7URGENT".parse::<Profile>().expect_err("refused");
        assert_eq!(refused.to_string(), "a word that is no profile");
        assert!(!format!("{refused:?}").contains("Q7URGENT"));
    }
}
