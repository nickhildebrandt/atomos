// SPDX-License-Identifier: Apache-2.0

//! Randomness, from one place: OpenSSL's generator, which the kernel seeds
//! through `getrandom(2)` and which therefore waits until the kernel's own
//! is ready ([decision 0040](../../../docs/decisions/0040-openssl-everywhere.md)).
//!
//! Two kinds, as OpenSSL keeps two generators apart (the standard's section
//! 3.7): [`private`] for what is secret -- a passphrase, a preshared
//! secret -- and [`public`] for what is seen -- a salt, a nonce, an
//! identifier -- so that what an attacker sees of the one tells nothing of
//! the other. A symmetric key is drawn from the private one by its kind
//! alone ([`key`]), as the register of keys says ([`crate::policy::keys`]).
//!
//! Beside them, and kept apart from them by its type, [`Seeded`]: numbers
//! that repeat from their seed, for what must be the same on every run or
//! need only be spread -- a simulation's course, a test's world, a
//! candidate address seeded by a card. It is no randomness at all, and it
//! fills no bytes, so it can stand in for neither kind.

use crate::policy::keys::{Algorithm, KeyKind};

/// The machine produced no randomness.
#[derive(Debug, thiserror::Error)]
#[error("this machine would not produce randomness: {why}")]
pub struct Unavailable {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

impl From<Unavailable> for crate::Refused {
    /// What OpenSSL said, for a caller whose errors are OpenSSL's refusals:
    /// a generator that produced nothing is one more of them.
    fn from(unavailable: Unavailable) -> Self {
        unavailable.why
    }
}

/// `bytes` filled with randomness for what is to stay secret, in their place:
/// a key's box, which a key made on the stack and moved in would leave a
/// copy of behind.
///
/// # Errors
///
/// [`Unavailable`], where the machine produced none.
pub fn private(bytes: &mut [u8]) -> Result<(), Unavailable> {
    atomos_openssl::rand::rand_priv_bytes(bytes).map_err(|why| Unavailable { why: why.into() })
}

/// A key not made: its kind's keys are of another algorithm, or the
/// machine produced no randomness.
#[derive(Debug, thiserror::Error)]
pub enum Unmade {
    /// The register makes the kind's keys of another algorithm than the
    /// generator asked makes.
    #[error("{kind} is not made as {asked}")]
    Kind {
        /// The kind.
        kind: KeyKind,
        /// What the generator makes, as a person reads it.
        asked: &'static str,
    },
    /// The register derives the kind's keys from another's, or a program
    /// that holds them makes them ([`KeyKind::is_made`]).
    #[error(
        "{kind} is not made by atomos's generators: the register says it is {}",
        .kind.row().origin
    )]
    Origin {
        /// The kind.
        kind: KeyKind,
    },
    /// The machine produced no randomness.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

/// A symmetric key nobody has seen, of the kind of the register `kind` is
/// ([`crate::policy::keys`]): [`atomos_secret::KEY`] bytes of [`private`]
/// randomness, drawn into the box that holds it. The one way to a new
/// symmetric key, so that no key is made that the register does not name;
/// [`private`] is for a secret that is no key of the register -- a
/// salt's secret, a check value.
///
/// # Errors
///
/// [`Unmade::Origin`] for a kind whose keys are derived or a program's,
/// [`Unmade::Kind`] for a kind whose keys are no symmetric keys of that
/// length, [`Unmade::Unavailable`] where the machine produced no
/// randomness.
pub fn key(kind: KeyKind) -> Result<atomos_secret::Key, Unmade> {
    drawn(
        kind,
        Algorithm::Symmetric(atomos_secret::KEY),
        "a symmetric key",
    )
}

/// [`atomos_secret::KEY`] bytes of [`private`] randomness for a key of
/// `kind`, where its algorithm is `algorithm`, which a generator that
/// makes `asked` takes.
pub(crate) fn drawn(
    kind: KeyKind,
    algorithm: Algorithm,
    asked: &'static str,
) -> Result<atomos_secret::Key, Unmade> {
    if !kind.is_made() {
        return Err(Unmade::Origin { kind });
    }
    if kind.algorithm() != Some(algorithm) {
        return Err(Unmade::Kind { kind, asked });
    }
    let mut drawn = Ok(());
    let key = atomos_secret::SecretBox::init_with_mut(|key: &mut [u8; atomos_secret::KEY]| {
        drawn = private(key);
    });
    drawn?;
    Ok(key)
}

/// `bytes` filled with randomness for what is seen: a salt, a nonce, an
/// identifier.
///
/// # Errors
///
/// [`Unavailable`], where the machine produced none.
pub fn public(bytes: &mut [u8]) -> Result<(), Unavailable> {
    atomos_openssl::rand::rand_bytes(bytes).map_err(|why| Unavailable { why: why.into() })
}

/// `N` bytes of [`public`] randomness.
///
/// # Errors
///
/// [`Unavailable`], where the machine produced none.
pub fn public_array<const N: usize>() -> Result<[u8; N], Unavailable> {
    let mut bytes = [0u8; N];
    public(&mut bytes)?;
    Ok(bytes)
}

/// A stream of numbers that repeats from its seed: `SplitMix64` (Steele,
/// Lea and Flood, 2014, in Vigna's reference form), 64 bits a draw, which
/// passes `BigCrush` from any seed, its period 2^64.
///
/// Never for a secret, nor for anything a party must not predict: one draw
/// gives away the state, and every draw after it. Such a value is
/// [`private`] or [`public`] randomness; a stream whose course nobody must
/// guess is seeded from [`public`].
#[derive(Debug, Clone)]
pub struct Seeded {
    state: u64,
}

impl Seeded {
    /// `SplitMix64`'s increment: 2^64 divided by the golden ratio, odd.
    const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

    /// The stream that begins at `seed`. Its first draw is `seed` mixed so
    /// that every bit of it moves about half of the draw's: the first draw
    /// of each of several seeds is a key to order by.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next draw, of all 64 bits.
    pub fn draw(&mut self) -> u64 {
        self.state = self.state.wrapping_add(Self::GAMMA);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    /// A draw of `0..=most`, by the multiply-shift reduction (Lemire, 2019):
    /// the high word of the draw times the range's count, with no division.
    /// Each value's chance lies within 2^-64 of an equal share.
    pub fn up_to(&mut self, most: u64) -> u64 {
        let count = u128::from(most) + 1;
        // The high word: below the count, so at most `most`.
        ((u128::from(self.draw()) * count) >> 64) as u64
    }

    /// A draw of the unit interval `[0, 1)`: the draw's 53 high bits, a
    /// double's whole precision, each value as likely as any other.
    pub fn unit(&mut self) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "53 bits fit a double's mantissa exactly"
        )]
        let mantissa = (self.draw() >> 11) as f64;
        mantissa / 9_007_199_254_740_992.0
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, proptest};

    use super::{Seeded, Unavailable, private, public, public_array};

    #[test]
    fn a_seeded_stream_draws_splitmix64_s_published_sequence() {
        // Requirement: M3.186, the one seeded generator is SplitMix64.
        // Technique: known-answer test; oracle: the output of Vigna's
        // reference implementation, splitmix64.c, for seed 0.
        let mut stream = Seeded::new(0);
        assert_eq!(
            [stream.draw(), stream.draw(), stream.draw(), stream.draw()],
            [
                0xe220_a839_7b1d_cdaf,
                0x6e78_9e6a_a1b9_65f4,
                0x06c4_5d18_8009_454f,
                0xf88b_b8a8_724c_81ec
            ]
        );
        // A copy goes on where the original is: the same draws again.
        let mut copy = stream.clone();
        assert_eq!(copy.draw(), stream.draw());
    }

    #[test]
    fn a_draw_up_to_a_bound_is_the_high_word_of_the_draw_times_the_count() {
        // Requirement: M3.186, the multiply-shift reduction. Technique:
        // known-answer test; oracle: floor(draw * count / 2^64) of the
        // reference sequence, computed apart.
        let mut stream = Seeded::new(0);
        assert_eq!(
            [
                stream.up_to(9),
                stream.up_to(9),
                stream.up_to(9),
                stream.up_to(9)
            ],
            [8, 4, 0, 9]
        );
        // The widest range is the draw itself; the narrowest, nought.
        assert_eq!(Seeded::new(0).up_to(u64::MAX), 0xe220_a839_7b1d_cdaf);
        assert_eq!(Seeded::new(0).up_to(0), 0);
    }

    #[test]
    fn a_draw_of_the_unit_interval_is_the_draw_s_53_high_bits() {
        // Requirement: M3.186, a double of the unit interval. Technique:
        // known-answer test; oracle: (draw >> 11) / 2^53 of the reference
        // sequence, computed apart.
        let mut stream = Seeded::new(0);
        assert_eq!(
            [stream.unit(), stream.unit(), stream.unit(), stream.unit()],
            [
                0.883_310_808_213_642_6,
                0.431_527_997_048_509_97,
                0.026_433_771_592_597_743,
                0.970_881_978_153_828_5
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_draw_up_to_a_bound_keeps_to_it_and_every_unit_draw_below_one(
            seed in proptest::num::u64::ANY,
            most in proptest::num::u64::ANY,
        ) {
            // Requirement: M3.186, a range never passed. Technique:
            // property test over every seed and bound; oracle: the bounds.
            let mut stream = Seeded::new(seed);
            prop_assert!(stream.up_to(most) <= most);
            let unit = stream.unit();
            prop_assert!((0.0..1.0).contains(&unit), "{}", unit);
        }
    }

    #[test]
    fn small_ranges_are_reached_at_both_ends_in_equal_shares() {
        // Requirement: M3.186, each value an equal share. Technique:
        // statistical test of a fixed seed; oracle: the binomial bound,
        // 60,000 draws of six values, each share 10,000 within five
        // standard deviations (sqrt(60,000 * 1/6 * 5/6) = 91).
        let mut stream = Seeded::new(7);
        let mut counts = [0u32; 6];
        for _ in 0..60_000 {
            let drawn = usize::try_from(stream.up_to(5)).expect("below six");
            counts[drawn] += 1;
        }
        assert!(
            counts.iter().all(|count| count.abs_diff(10_000) < 5 * 91),
            "{counts:?}"
        );
    }

    #[test]
    fn each_kind_fills_its_bytes_to_the_last_and_never_twice_the_same() {
        // A fill that stopped short would leave zeros a key is then made of.
        for fill in [private, public] {
            let (mut one, mut two) = ([0u8; 32], [0u8; 32]);
            fill(&mut one).expect("filled");
            fill(&mut two).expect("filled");
            assert_ne!(one, two);
            assert!(one[24..].iter().any(|byte| *byte != 0), "{one:?}");
        }
        assert_ne!(
            public_array::<16>().expect("filled"),
            public_array::<16>().expect("filled")
        );
    }

    #[test]
    fn a_machine_without_randomness_is_said_with_what_openssl_said() {
        let said = Unavailable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert!(
            said.starts_with("this machine would not produce randomness: "),
            "{said}"
        );
    }

    /// Requirement: a caller whose errors are OpenSSL's refusals says the
    /// generator's as OpenSSL said it, and nothing of its own. Technique:
    /// equivalence partition, one refusal carried. Oracle: the refusal's
    /// own words.
    #[test]
    fn a_machine_without_randomness_is_a_refusal_in_openssl_s_words() {
        let refused = crate::Refused::from(Unavailable {
            why: crate::Refused::policy("no randomness at all"),
        });
        assert_eq!(refused.to_string(), "no randomness at all");
    }
}
