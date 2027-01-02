// SPDX-License-Identifier: Apache-2.0

//! How exactly an application may know where the machine is: the level it
//! asks for, as the freedesktop portal's `Location` interface numbers them
//! (`NONE` 0 to `EXACT` 5), and the grant a person gave it -- precise or
//! approximate, as Android and iOS ask -- which caps that level.
//!
//! An approximate grant never reaches above [`Accuracy::City`]: whatever an
//! application asks, what it gets is at most a city's worth, coarsened by
//! [`crate::coarsening`] on a grid that no averaging undoes.

use std::fmt;
use std::str::FromStr;

/// A level of accuracy, coarsest first, numbered as the portal numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Accuracy {
    /// No position at all.
    None,
    /// The country.
    Country,
    /// The city.
    City,
    /// The neighbourhood.
    Neighbourhood,
    /// The street.
    Street,
    /// As exact as a source can say.
    Exact,
}

atomos_error::error! {
    /// A word that names no level, or a number the portal does not have.
    #[error("{0:?} is no accuracy: none, country, city, neighbourhood, street or exact")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown(pub String);
}

impl Accuracy {
    /// Every level, coarsest first.
    pub const ALL: [Self; 6] = [
        Self::None,
        Self::Country,
        Self::City,
        Self::Neighbourhood,
        Self::Street,
        Self::Exact,
    ];

    /// The word it is written with on atomos's own interface.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Country => "country",
            Self::City => "city",
            Self::Neighbourhood => "neighbourhood",
            Self::Street => "street",
            Self::Exact => "exact",
        }
    }

    /// The number the portal gives it.
    #[must_use]
    pub fn portal(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Country => 1,
            Self::City => 2,
            Self::Neighbourhood => 3,
            Self::Street => 4,
            Self::Exact => 5,
        }
    }

    /// The level the portal numbers `number`.
    ///
    /// # Errors
    ///
    /// [`Unknown`] for a number above 5.
    pub fn of_portal(number: u32) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|level| level.portal() == number)
            .ok_or_else(|| Unknown(number.to_string()))
    }
}

impl FromStr for Accuracy {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|level| level.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

impl fmt::Display for Accuracy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// What a person granted an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Grant {
    /// About where the machine is: a city's worth, coarsened.
    Approximate,
    /// Where the machine is, as exactly as a source says.
    Precise,
}

atomos_error::error! {
    /// A word that names no grant.
    #[error("{0:?} is no grant: approximate or precise")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnknownGrant(pub String);
}

impl Grant {
    /// The word it is written with on atomos's own interface.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Approximate => "approximate",
            Self::Precise => "precise",
        }
    }

    /// The finest level it allows.
    #[must_use]
    pub fn ceiling(self) -> Accuracy {
        match self {
            Self::Approximate => Accuracy::City,
            Self::Precise => Accuracy::Exact,
        }
    }

    /// The level an application that asked for `asked` gets: what it asked,
    /// never above what it was granted.
    #[must_use]
    pub fn allows(self, asked: Accuracy) -> Accuracy {
        asked.min(self.ceiling())
    }
}

impl FromStr for Grant {
    type Err = UnknownGrant;

    fn from_str(word: &str) -> Result<Self, UnknownGrant> {
        [Self::Approximate, Self::Precise]
            .into_iter()
            .find(|grant| grant.word() == word)
            .ok_or_else(|| UnknownGrant(word.to_owned()))
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use super::{Accuracy, Grant, Unknown, UnknownGrant};

    #[test]
    fn each_level_is_its_word_and_its_portal_number_both_ways() {
        for (number, level) in Accuracy::ALL.into_iter().enumerate() {
            let number = u32::try_from(number).expect("six levels");
            assert_eq!(level.portal(), number);
            assert_eq!(Accuracy::of_portal(number), Ok(level));
            assert_eq!(level.word().parse::<Accuracy>(), Ok(level));
            assert_eq!(level.to_string(), level.word());
        }
        assert_eq!(Accuracy::of_portal(6), Err(Unknown("6".to_owned())));
        assert_eq!(
            "neighborhood".parse::<Accuracy>(),
            Err(Unknown("neighborhood".to_owned()))
        );
        assert_eq!(
            Unknown("x".to_owned()).to_string(),
            "\"x\" is no accuracy: none, country, city, neighbourhood, street or exact"
        );
    }

    #[test]
    fn an_approximate_grant_never_reaches_above_a_city() {
        for asked in Accuracy::ALL {
            let allowed = Grant::Approximate.allows(asked);
            assert!(allowed <= Accuracy::City, "{asked} gave {allowed}");
            assert!(allowed <= asked);
            assert_eq!(Grant::Precise.allows(asked), asked);
        }
        assert_eq!(
            Grant::Approximate.allows(Accuracy::Country),
            Accuracy::Country
        );
    }

    #[test]
    fn each_grant_is_its_word_both_ways() {
        for grant in [Grant::Approximate, Grant::Precise] {
            assert_eq!(grant.word().parse::<Grant>(), Ok(grant));
            assert_eq!(grant.to_string(), grant.word());
        }
        assert_eq!(
            "exact".parse::<Grant>(),
            Err(UnknownGrant("exact".to_owned()))
        );
        assert_eq!(
            UnknownGrant("x".to_owned()).to_string(),
            "\"x\" is no grant: approximate or precise"
        );
    }
}
