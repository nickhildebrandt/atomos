// SPDX-License-Identifier: Apache-2.0

//! The three power profiles, named as freedesktop's power-profiles-daemon
//! names them -- `power-saver`, `balanced`, `performance` -- so that a
//! person who knows GNOME's quick settings knows atomos's (decision 0202).

use std::fmt;
use std::str::FromStr;

/// A power profile: what a person chooses, a program holds, or a low
/// battery imposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Profile {
    /// Less speed for less power: the battery lasts longer and the machine
    /// runs cooler and quieter.
    PowerSaver,
    /// The machine's own balance, leaning towards saving on battery: the
    /// profile a machine starts in.
    #[default]
    Balanced,
    /// Speed first, at the cost of power and heat.
    Performance,
}

impl Profile {
    /// Every profile, from the least power to the most.
    pub const ALL: [Self; 3] = [Self::PowerSaver, Self::Balanced, Self::Performance];

    /// The word the interface and the state file write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::PowerSaver => "power-saver",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A word that names no profile.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{0}\" is no power profile: power-saver, balanced or performance")]
pub struct Unknown(pub String);

impl FromStr for Profile {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Profile, Unknown};

    #[test]
    fn every_profile_is_read_back_from_its_word() {
        for profile in Profile::ALL {
            assert_eq!(profile.word().parse::<Profile>(), Ok(profile));
            assert_eq!(profile.to_string(), profile.word());
        }
    }

    #[test]
    fn a_word_of_no_profile_is_refused_with_the_three_named() {
        let refused = "turbo".parse::<Profile>();
        assert_eq!(refused, Err(Unknown("turbo".to_owned())));
        assert_eq!(
            Unknown("turbo".to_owned()).to_string(),
            "\"turbo\" is no power profile: power-saver, balanced or performance"
        );
    }

    #[test]
    fn the_profiles_are_ordered_from_the_least_power_to_the_most() {
        assert!(Profile::PowerSaver < Profile::Balanced);
        assert!(Profile::Balanced < Profile::Performance);
    }
}
