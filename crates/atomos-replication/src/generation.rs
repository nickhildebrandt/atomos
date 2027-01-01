// SPDX-License-Identifier: Apache-2.0

//! The fencing token of a replicated volume: its **generation**.
//!
//! A generation is a pair, compared in its order (replication-review
//! §2.4.3): the **site token**, raised where the project's site changes
//! (decision 0081's switch record, the site's part of decision 0127 rule 2),
//! then the **generation in the site**, the count of the volume's homes in
//! its site, raised by exactly one with every new home -- a planned move
//! ([`crate::moves`]) or a copy started by one administrator's declaration --
//! and written in the volume's record by compare-and-swap and on its
//! datasets as `atomos:generation` (decision 0127 as amended 2026-12-30). A machine
//! declared out of service whose volume was started elsewhere carries a lower
//! generation everywhere it looks when it comes back -- on its own datasets,
//! in the volume's record, in what a copy has received -- and becomes a copy.
//!
//! Written, a generation is `<site>.<in site>`, both decimal and canonical:
//! `0.7` is a volume at the first site in its seventh home, and
//! [`Generation::FIRST`], `0.0`, a volume that has no home yet.
//! That is how it stands in a dataset's user property `atomos:generation`,
//! which a home records it in when it takes the volume and which every
//! snapshot a copy pulls carries (REQ-STORAGE-70), and in what a copy's
//! endpoint lists, and [`read`] is its one reader.
//!
//! A generation comes into being in three ways only, so that no token exists
//! that neither a reading nor its predecessor gave: [`read`] from its written
//! form, [`Generation::next_home`] as the successor of another, and
//! [`Generation::FIRST`], the generation before any home. Its parts are read
//! by [`Generation::site`] and [`Generation::in_site`], never written.

use std::fmt;
use std::str::FromStr;

/// The highest generation in a site: the most homes a volume counts in one
/// site -- a bound of atomos's own, a count no volume reaches by planned
/// moves and declarations, and held where a successor is made
/// ([`Generation::next_home`]).
pub const MOST_IN_SITE: u32 = u32::MAX;

/// A volume's fencing token: the site's, then the one in the site.
///
/// The derived order is the token's order: the site token first, the
/// generation in the site second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation {
    /// The site token: how often the project's site changed for the volume.
    site: u32,
    /// The generation in the site: how many homes the volume had there.
    in_site: u32,
}

impl Generation {
    /// The generation a volume begins in: at the first site, with no home
    /// yet -- `0.0`, the lowest there is.
    pub const FIRST: Generation = Generation {
        site: 0,
        in_site: 0,
    };

    /// The site token: how often the project's site changed for the volume.
    #[must_use]
    pub const fn site(self) -> u32 {
        self.site
    }

    /// The generation in the site: how many homes the volume had there.
    #[must_use]
    pub const fn in_site(self) -> u32 {
        self.in_site
    }

    /// The generation a new home in the site writes: the one in the site
    /// raised by one, the site's token kept. `None` at [`MOST_IN_SITE`],
    /// where the count ends: a volume that had that many homes takes no
    /// further one.
    #[must_use]
    pub fn next_home(self) -> Option<Generation> {
        let site = self.site;
        self.in_site
            .checked_add(1)
            .map(|in_site| Generation { site, in_site })
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.site, self.in_site)
    }
}

impl FromStr for Generation {
    type Err = Error;

    fn from_str(text: &str) -> Result<Generation, Error> {
        read(text)
    }
}

/// A part of a written generation, as a refusal names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// The site token, before the dot.
    Site,
    /// The generation in the site, after it.
    InSite,
}

impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Part::Site => "site",
            Part::InSite => "in-site",
        })
    }
}

atomos_error::error! {
    /// Why a written generation was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It was not two numbers joined by one dot.
        #[error("a generation is two numbers joined by a dot, as 0.7")]
        Shape,
        /// A part was no canonical decimal number: empty, a sign, a leading
        /// nought, another character.
        #[error("the {part} part of a generation is no canonical decimal number")]
        Number {
            /// Which part.
            part: Part,
        },
        /// A part was beyond what it may count to.
        #[error("the {part} part of a generation is above its most, {most}")]
        Range {
            /// Which part.
            part: Part,
            /// The most it may be.
            most: u32,
        },
    }
}

/// Reads a generation as [`Generation`]'s `Display` writes it: two canonical
/// decimal numbers, the site's and the one in the site, joined by one dot.
///
/// # Errors
///
/// [`Error`] where the text is not exactly that, or a part is beyond its
/// most.
pub fn read(text: &str) -> Result<Generation, Error> {
    let (site, in_site) = text.split_once('.').ok_or(Error::Shape)?;
    Ok(Generation {
        site: number(site, Part::Site, u32::MAX)?,
        in_site: number(in_site, Part::InSite, MOST_IN_SITE)?,
    })
}

/// One part of a generation: digits alone, no leading nought but in `0`
/// itself, at most `most`.
fn number(text: &str, part: Part, most: u32) -> Result<u32, Error> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !canonical {
        return Err(Error::Number { part });
    }
    match text.parse::<u32>() {
        Ok(value) if value <= most => Ok(value),
        _ => Err(Error::Range { part, most }),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{Error, Generation, MOST_IN_SITE, Part, read};

    /// The generation `in_site` of the site `site`.
    fn generation(site: u32, in_site: u32) -> Generation {
        Generation { site, in_site }
    }

    /// Verifies: REQ-REPLICATION-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_generation_is_written_as_its_two_numbers_joined_by_a_dot() {
        let generation = generation(2, 7);
        assert_eq!(generation.to_string(), "2.7");
        assert_eq!(read("2.7"), Ok(generation));
        assert_eq!((generation.site(), generation.in_site()), (2, 7));
        assert_eq!("0.0".parse::<Generation>(), Ok(Generation::FIRST));
    }

    #[test]
    fn the_first_generation_is_below_every_other() {
        // Technique: boundary value; oracle: decision 0127 rule 2 (the pair
        // compared in its order, both parts from nought).
        assert_eq!(
            (Generation::FIRST.site(), Generation::FIRST.in_site()),
            (0, 0)
        );
        assert!(generation(0, 1) > Generation::FIRST);
        assert!(generation(1, 0) > Generation::FIRST);
    }

    /// Verifies: REQ-REPLICATION-5. Technique: boundary. Oracle:
    /// specification -- the count of homes ends at [`MOST_IN_SITE`], a bound
    /// of atomos's own, and only there.
    #[test]
    fn the_homes_count_up_to_the_most_in_a_site_and_no_further() {
        assert_eq!(MOST_IN_SITE, u32::MAX);
        assert_eq!(
            generation(u32::MAX, MOST_IN_SITE - 1).next_home(),
            Some(generation(u32::MAX, MOST_IN_SITE))
        );
        assert_eq!(generation(u32::MAX, MOST_IN_SITE).next_home(), None);
        assert_eq!(generation(0, MOST_IN_SITE).next_home(), None);
        assert_eq!(Generation::FIRST.next_home(), Some(generation(0, 1)));
    }

    /// Verifies: REQ-REPLICATION-5, REQ-REPLICATION-11. Technique: partition. Oracle: specification.
    #[test]
    fn the_site_token_outranks_every_generation_in_a_site() {
        let before_the_switch = generation(0, 900);
        let after_the_switch = generation(1, 3);
        assert!(after_the_switch > before_the_switch);
        assert!(generation(1, 4) > after_the_switch);
    }

    /// Verifies: REQ-REPLICATION-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_new_home_raises_the_generation_in_the_site_by_one() {
        assert_eq!(generation(3, 41).next_home(), Some(generation(3, 42)));
        assert_eq!(generation(3, MOST_IN_SITE).next_home(), None);
    }

    /// Verifies: REQ-REPLICATION-11. Technique: syntax. Oracle: specification.
    #[test]
    fn a_text_that_is_not_two_canonical_numbers_is_refused() {
        assert_eq!(read("7"), Err(Error::Shape));
        assert_eq!(read(""), Err(Error::Shape));
        for (text, part) in [
            (".7", Part::Site),
            ("1.", Part::InSite),
            ("+1.7", Part::Site),
            ("1.-7", Part::InSite),
            ("01.7", Part::Site),
            ("1.07", Part::InSite),
            ("1.7.2", Part::InSite),
            ("1 .7", Part::Site),
            ("1.\u{0665}", Part::InSite),
        ] {
            assert_eq!(read(text), Err(Error::Number { part }), "{text}");
        }
    }

    /// Verifies: REQ-REPLICATION-11. Technique: boundary. Oracle: specification.
    #[test]
    fn a_part_beyond_its_most_is_refused_with_the_most_named() {
        assert_eq!(
            read("0.4294967296"),
            Err(Error::Range {
                part: Part::InSite,
                most: MOST_IN_SITE
            })
        );
        assert_eq!(
            read("4294967296.0"),
            Err(Error::Range {
                part: Part::Site,
                most: u32::MAX
            })
        );
        assert_eq!(
            read("4294967295.4294967295").map(|generation| generation.to_string()),
            Ok("4294967295.4294967295".to_owned())
        );
        let error = read("0.99999999999").expect_err("refused");
        assert_eq!(
            error.to_string(),
            "the in-site part of a generation is above its most, 4294967295"
        );
    }

    /// Verifies: REQ-REPLICATION-11. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_says_what_a_generation_is() {
        assert_eq!(
            Error::Shape.to_string(),
            "a generation is two numbers joined by a dot, as 0.7"
        );
        assert_eq!(
            Error::Number { part: Part::Site }.to_string(),
            "the site part of a generation is no canonical decimal number"
        );
        assert_eq!(
            Error::Number { part: Part::InSite }.to_string(),
            "the in-site part of a generation is no canonical decimal number"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-REPLICATION-11. Technique: property. Oracle: relation.
        #[test]
        fn every_generation_reads_back_as_it_was_written(
            site in any::<u32>(),
            in_site in 0..=MOST_IN_SITE,
        ) {
            let generation = generation(site, in_site);
            prop_assert_eq!(read(&generation.to_string()), Ok(generation));
        }

        /// Verifies: REQ-REPLICATION-11, REQ-REPLICATION-5. Technique: property. Oracle: relation.
        #[test]
        fn the_written_order_is_the_order_of_the_pairs(
            first in (any::<u32>(), 0..=MOST_IN_SITE),
            second in (any::<u32>(), 0..=MOST_IN_SITE),
        ) {
            let one = generation(first.0, first.1);
            let other = generation(second.0, second.1);
            prop_assert_eq!(one.cmp(&other), first.cmp(&second));
        }

        /// Verifies: REQ-REPLICATION-11. Technique: property. Oracle: invariant.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_is_canonical(text in ".{0,24}") {
            if let Ok(generation) = read(&text) {
                prop_assert_eq!(generation.to_string(), text);
            }
        }

        /// Verifies: REQ-REPLICATION-5. Technique: property. Oracle: invariant.
        #[test]
        fn a_new_home_always_yields_a_later_generation(
            site in any::<u32>(),
            in_site in 0..MOST_IN_SITE,
        ) {
            let generation = generation(site, in_site);
            let next = generation.next_home();
            prop_assert!(next.is_some_and(|next| next > generation && next.site() == site));
        }

        /// The successor's half of the token's law (decision 0127 rule 2:
        /// the token only rises), over every generation, the last
        /// included: no successor is smaller than its predecessor, and only
        /// the last has none. Technique: property; oracle: rule 2.
        #[test]
        fn no_successor_is_smaller_than_its_predecessor(
            site in any::<u32>(),
            in_site in (MOST_IN_SITE - 2)..=MOST_IN_SITE,
            low in 0..=MOST_IN_SITE,
        ) {
            for generation in [generation(site, in_site), generation(site, low)] {
                let next = generation.next_home();
                prop_assert!(next.is_none_or(|next| next >= generation));
                prop_assert_eq!(next.is_none(), generation.in_site() == MOST_IN_SITE);
            }
        }
    }
}
