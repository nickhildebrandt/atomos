// SPDX-License-Identifier: Apache-2.0

//! The fencing token of a replicated volume: its **generation**.
//!
//! A generation is a pair, compared in its order (replication-review
//! §2.4.3): the **site token**, raised by a switch of the active site
//! (decision 0081's switch record), then the **generation in the site**, the
//! volume's Kubernetes Lease's `spec.leaseTransitions`, raised by every
//! takeover and every handover, which an admission policy holds to rising by
//! exactly one whenever the holder changes and never falling. A holder that
//! comes back after another took over carries a lower generation everywhere
//! it looks -- on its own datasets, in the Lease, in what a copy has
//! received -- and becomes a receiver.
//!
//! Written, a generation is `<site>.<in site>`, both decimal and canonical:
//! `0.7` is a volume at the first site whose holder changed seven times --
//! its seventh holder, as taking a Lease nobody held counts one, and
//! [`Generation::FIRST`], `0.0`, a volume nobody held yet.
//! That is how it stands in a dataset's property [`PROPERTY`] and in what a
//! copy's endpoint lists, and [`read`] is its one reader.
//!
//! A generation comes into being in four ways only, so that no token exists
//! that neither a Lease nor a reading gave: [`read`] from its written form,
//! [`Generation::of_lease`] from the Lease's count, [`Generation::taken_over`]
//! as the successor of another, and [`Generation::FIRST`], the generation
//! before any. Its parts are read by [`Generation::site`] and
//! [`Generation::in_site`], never written.
//!
//! The Lease's count is a [`Transitions`], bounded where it is made -- as
//! Kubernetes bounds it, at [`MOST_IN_SITE`] -- so that the Lease's record
//! and the generation it names hold one number of one type, and nothing
//! between them can fail.

use std::fmt;
use std::str::FromStr;

/// The dataset property a holder records its generation in when it
/// promotes its copy, received with every snapshot a copy pulls.
pub const PROPERTY: &str = "atomos:generation";

/// The highest generation in a site: Kubernetes keeps `leaseTransitions` as
/// a signed 32-bit number, so no Lease counts further.
pub const MOST_IN_SITE: u32 = 2_147_483_647;

/// A Lease's `leaseTransitions`: how often the volume's holder changed in
/// its site, from nought to at most [`MOST_IN_SITE`] -- a count no
/// Kubernetes Lease passes, held so by its type wherever it is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Transitions(u32);

impl Transitions {
    /// The count of a Lease nobody held yet: nought.
    pub const NONE: Transitions = Transitions(0);

    /// The count `count`; `None` beyond [`MOST_IN_SITE`], which no Lease
    /// counts to.
    #[must_use]
    pub const fn new(count: u32) -> Option<Transitions> {
        if count > MOST_IN_SITE {
            return None;
        }
        Some(Transitions(count))
    }

    /// The count a Lease's signed 32-bit `leaseTransitions` says; `None`
    /// below nought, which the admission policy never lets it be. Every
    /// other value is within [`MOST_IN_SITE`], the most an `i32` holds.
    #[must_use]
    pub fn of_lease(lease_transitions: i32) -> Option<Transitions> {
        u32::try_from(lease_transitions).ok().map(Transitions)
    }

    /// The count, as a number.
    #[must_use]
    pub const fn count(self) -> u32 {
        self.0
    }

    /// The count one more holder makes; `None` at [`MOST_IN_SITE`], where
    /// the Lease counts no further.
    #[must_use]
    pub const fn next(self) -> Option<Transitions> {
        Transitions::new(self.0.saturating_add(1))
    }
}

/// A volume's fencing token: the site's, then the one in the site.
///
/// The derived order is the token's order: the site token first, the
/// generation in the site second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation {
    /// The site token: how often the project's active site switched.
    site: u32,
    /// The generation in the site: the Lease's `leaseTransitions`.
    in_site: Transitions,
}

impl Generation {
    /// The generation a volume begins in: at the first site, its Lease
    /// never held -- `0.0`, the lowest there is.
    pub const FIRST: Generation = Generation {
        site: 0,
        in_site: Transitions::NONE,
    };

    /// The generation of the site whose token is `site`, its Lease counting
    /// `transitions`.
    #[must_use]
    pub const fn of_lease(site: u32, transitions: Transitions) -> Generation {
        Generation {
            site,
            in_site: transitions,
        }
    }

    /// The site token: how often the project's active site switched.
    #[must_use]
    pub const fn site(self) -> u32 {
        self.site
    }

    /// The generation in the site: the Lease's `leaseTransitions`.
    #[must_use]
    pub const fn in_site(self) -> u32 {
        self.in_site.0
    }

    /// The generation in the site as the Lease's count.
    #[must_use]
    pub const fn transitions(self) -> Transitions {
        self.in_site
    }

    /// The generation a takeover or a handover in the site writes: the one
    /// in the site raised by one, the site's token kept. `None` where the
    /// Lease counts no further ([`MOST_IN_SITE`]): a volume that changed
    /// its holder two thousand million times takes no further holder.
    #[must_use]
    pub fn taken_over(self) -> Option<Generation> {
        let site = self.site;
        self.in_site
            .next()
            .map(|transitions| Generation::of_lease(site, transitions))
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.site, self.in_site.0)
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

/// Why a written generation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
        in_site: Transitions(number(in_site, Part::InSite, MOST_IN_SITE)?),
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

    use super::{Error, Generation, MOST_IN_SITE, Part, Transitions, read};

    /// The generation `in_site` of the site `site`, as a Lease gives it.
    fn generation(site: u32, in_site: u32) -> Generation {
        Generation::of_lease(
            site,
            Transitions::new(in_site).expect("within what a Lease counts"),
        )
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

    #[test]
    fn a_lease_counts_up_to_what_kubernetes_counts_and_none_beyond() {
        // Technique: boundary value at MOST_IN_SITE and at nought; oracle:
        // decision 0127 rule 2 (the in-site part at most 2^31 - 1,
        // Kubernetes' int32, and never below nought).
        assert_eq!(
            Transitions::new(MOST_IN_SITE).map(Transitions::count),
            Some(MOST_IN_SITE)
        );
        assert_eq!(Transitions::new(MOST_IN_SITE + 1), None);
        assert_eq!(Transitions::new(u32::MAX), None);
        assert_eq!(
            Transitions::of_lease(i32::MAX).map(Transitions::count),
            Some(MOST_IN_SITE)
        );
        assert_eq!(Transitions::of_lease(0), Some(Transitions::NONE));
        assert_eq!(Transitions::of_lease(-1), None);
        assert_eq!(Transitions::of_lease(i32::MIN), None);
        let most = Transitions::new(MOST_IN_SITE).expect("the most a Lease counts");
        assert_eq!(most.next(), None);
        assert_eq!(Transitions::NONE.next().map(Transitions::count), Some(1));
        let lease = Generation::of_lease(u32::MAX, most);
        assert_eq!((lease.site(), lease.in_site()), (u32::MAX, MOST_IN_SITE));
        assert_eq!(lease.transitions(), most);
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
    fn a_takeover_raises_the_generation_in_the_site_by_one() {
        assert_eq!(generation(3, 41).taken_over(), Some(generation(3, 42)));
        assert_eq!(generation(3, MOST_IN_SITE).taken_over(), None);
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
            read("0.2147483648"),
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
            read("4294967295.2147483647").map(|generation| generation.to_string()),
            Ok("4294967295.2147483647".to_owned())
        );
        let error = read("0.99999999999").expect_err("refused");
        assert_eq!(
            error.to_string(),
            "the in-site part of a generation is above its most, 2147483647"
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
        fn a_takeover_always_yields_a_later_generation(
            site in any::<u32>(),
            in_site in 0..MOST_IN_SITE,
        ) {
            let generation = generation(site, in_site);
            let next = generation.taken_over();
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
                let next = generation.taken_over();
                prop_assert!(next.is_none_or(|next| next >= generation));
                prop_assert_eq!(next.is_none(), generation.in_site() == MOST_IN_SITE);
            }
        }
    }
}
