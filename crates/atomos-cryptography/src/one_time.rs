// SPDX-License-Identifier: Apache-2.0

//! One-time passwords: HOTP (RFC 4226), a code from a seed and a counter,
//! and TOTP (RFC 6238), HOTP over the count of time steps since 1970 --
//! the codes a person's authenticator shows, as the policy's
//! [`policy::ONE_TIME`] says them.
//!
//! - **The MAC** is HMAC-SHA-256 or HMAC-SHA-512 ([`Algorithm`], RFC 6238
//!   section 1.2); HMAC-SHA-1, which RFC 4226 names and most authenticator
//!   apps compute, has no variant: it is evening item 15.8 Q2's
//!   (identitycrypto2).
//! - **A seed** is held as every secret is, wiped and never printed
//!   ([`Seed`]), drawn from the private generator as long as its MAC's
//!   digest (RFC 6238 section 5.1; one given elsewhere at least 128 bits,
//!   RFC 4226 section 4, R6), and leaves the program only sealed under a key the caller
//!   holds (DDS-902: a seed reaches no database in the clear) -- the MAC's
//!   name sealed with it, so that the two cannot be told apart.
//! - **A code** is HOTP's dynamic truncation of the MAC, in as many digits
//!   as the policy allows ([`Digits`]); TOTP's step is the policy's 30
//!   seconds, counted from 1970 (RFC 6238 section 4.1, `T0` = 0).
//! - **A code is taken** within the window a caller names -- at most the
//!   policy's one step either side of the present, for a clock's drift and
//!   the time a code takes to be typed and sent (RFC 6238 section 5.2) --
//!   and only for a step after the last one the caller took, which is what
//!   [`Totp::verify`] answers with: a code is accepted once (RFC 6238
//!   section 5.2). Codes are compared in constant time. HOTP is the
//!   function under TOTP ([`hotp`]); a counter's own verification, RFC 4226
//!   section 7.2's look-ahead for a token of a counter, has no caller and
//!   is not here.

use atomos_secret::{Bytes, Key};

use crate::{mac, policy, random, seal, secret};

/// The MAC a seed computes its codes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Algorithm {
    /// HMAC-SHA-256.
    HmacSha256,
    /// HMAC-SHA-512.
    HmacSha512,
}

impl Algorithm {
    /// Every MAC, in [`policy::ONE_TIME`]'s order: a new seed's first.
    pub const ALL: [Self; 2] = [Self::HmacSha256, Self::HmacSha512];

    /// Its name, as a row and an `otpauth` URI's `algorithm` write it
    /// (`SHA256`, `SHA512`).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::HmacSha256 => "SHA256",
            Self::HmacSha512 => "SHA512",
        }
    }

    /// The digest HMAC runs over.
    #[must_use]
    pub const fn digest(self) -> policy::Digest {
        match self {
            Self::HmacSha256 => policy::Digest::Sha256,
            Self::HmacSha512 => policy::Digest::Sha512,
        }
    }

    /// The byte a sealed seed names it by.
    const fn tag(self) -> u8 {
        match self {
            Self::HmacSha256 => 1,
            Self::HmacSha512 => 2,
        }
    }
}

atomos_error::error! {
    /// Why no code was made, or a seed was refused.
    #[derive(Debug)]
    pub enum Error {
        /// A seed shorter than RFC 4226 allows.
        #[error("a seed of {0} bytes is shorter than the 16 RFC 4226 section 4 asks for")]
        Seed(usize),
        /// A number of digits outside the policy's.
        #[error("a code of {0} digits is outside the policy's 6 to 8")]
        Digits(u8),
        /// A window wider than the policy's.
        #[error("a window of {0} steps either side is wider than the policy's 1")]
        Window(u64),
        /// No seed could be drawn.
        #[error("no seed could be drawn")]
        Random(#[source] random::Unavailable),
        /// OpenSSL would not MAC.
        #[error("the code could not be computed")]
        Mac(#[source] mac::Refused),
        /// The seed could not be sealed.
        #[error("the seed could not be sealed")]
        Sealed(#[source] seal::Error),
        /// A sealed seed did not open under the key, or is no seed sealed here.
        #[error("the sealed seed did not open")]
        Shut,
    }
}

/// The fewest bytes a seed has: RFC 4226 section 4's 128 bits.
const SHORTEST: usize = 16;

/// A seed, the secret a person's authenticator and atomos share: held
/// wiped and never printed, and leaving the program only sealed.
pub struct Seed {
    /// The MAC its codes are computed with.
    algorithm: Algorithm,
    /// The secret.
    secret: Bytes,
}

impl std::fmt::Debug for Seed {
    /// Its MAC, and nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Seed")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl Seed {
    /// A seed nobody has seen, for `algorithm`, as long as its digest, from
    /// the private generator.
    ///
    /// # Errors
    ///
    /// [`Error::Random`], where the machine produced no randomness.
    pub fn generate(algorithm: Algorithm) -> Result<Self, Error> {
        let mut secret = atomos_secret::bytes(&vec![0; algorithm.digest().length()]);
        random::private(secret.expose_secret_mut()).map_err(Error::Random)?;
        Ok(Self { algorithm, secret })
    }

    /// The seed `secret` is, for `algorithm`: one an authenticator was
    /// given elsewhere, or a test's.
    ///
    /// # Errors
    ///
    /// [`Error::Seed`] for a secret shorter than 128 bits.
    pub fn new(algorithm: Algorithm, secret: Bytes) -> Result<Self, Error> {
        let length = secret.expose_secret().len();
        if length < SHORTEST {
            return Err(Error::Seed(length));
        }
        Ok(Self { algorithm, secret })
    }

    /// The MAC its codes are computed with.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The secret, for the one moment a person's authenticator is given it.
    #[must_use]
    pub fn secret(&self) -> &[u8] {
        self.secret.expose_secret()
    }

    /// The seed sealed under `key`, bound to `about` -- the record it
    /// belongs to -- its MAC's name sealed with it: what a database holds.
    ///
    /// # Errors
    ///
    /// [`Error::Sealed`], where it could not be sealed.
    pub fn seal(&self, key: &Key, about: &[u8]) -> Result<Vec<u8>, Error> {
        let mut plain = atomos_secret::bytes(&vec![0; 1 + self.secret().len()]);
        let tag = [self.algorithm.tag()];
        for (to, from) in plain
            .expose_secret_mut()
            .iter_mut()
            .zip(tag.iter().chain(self.secret()))
        {
            *to = *from;
        }
        seal::seal(key, plain.expose_secret(), about).map_err(Error::Sealed)
    }

    /// The seed `sealed` holds, sealed by [`Seed::seal`] under `key` for
    /// `about`.
    ///
    /// # Errors
    ///
    /// [`Error::Shut`], where it does not open under `key` and `about`, or
    /// holds no seed of a MAC here.
    pub fn unseal(key: &Key, sealed: &[u8], about: &[u8]) -> Result<Self, Error> {
        let plain = seal::unseal(key, sealed, about).map_err(|_| Error::Shut)?;
        let (tag, secret) = plain.expose_secret().split_first().ok_or(Error::Shut)?;
        let algorithm = Algorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.tag() == *tag)
            .ok_or(Error::Shut)?;
        Self::new(algorithm, atomos_secret::bytes(secret)).map_err(|_| Error::Shut)
    }
}

/// How many digits a code has: the policy's six to eight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digits(u8);

impl Digits {
    /// The six digits authenticators show.
    pub const SIX: Self = Self(6);

    /// `count` digits.
    ///
    /// # Errors
    ///
    /// [`Error::Digits`] for a count outside the policy's.
    pub fn new(count: u8) -> Result<Self, Error> {
        if !(policy::ONE_TIME.fewest_digits..=policy::ONE_TIME.most_digits)
            .contains(&u32::from(count))
        {
            return Err(Error::Digits(count));
        }
        Ok(Self(count))
    }

    /// How many.
    #[must_use]
    pub const fn count(self) -> u8 {
        self.0
    }
}

/// HOTP's dynamic truncation of `mac` (RFC 4226 section 5.3): the 31 bits
/// at the offset its last byte's low four bits name.
fn truncated(mac: &[u8]) -> u32 {
    let offset = usize::from(mac.last().map_or(0, |last| last & 0x0f));
    // Every MAC here is 32 or 64 bytes, so the four bytes at an offset of
    // at most 15 are always there.
    mac.iter()
        .skip(offset)
        .take(4)
        .fold(0, |word, byte| (word << 8) | u32::from(*byte))
        & 0x7fff_ffff
}

/// The HOTP code of `seed` at `counter` (RFC 4226 section 5.3), in
/// `digits` digits, zeros before it where it is shorter.
///
/// # Errors
///
/// [`Error::Mac`], where OpenSSL would not MAC.
pub fn hotp(seed: &Seed, counter: u64, digits: Digits) -> Result<String, Error> {
    let mac = mac::hmac(
        seed.algorithm.digest(),
        seed.secret(),
        &counter.to_be_bytes(),
    )
    .map_err(Error::Mac)?;
    let code = truncated(&mac) % 10_u32.pow(u32::from(digits.0));
    Ok(format!("{code:0width$}", width = usize::from(digits.0)))
}

/// TOTP (RFC 6238): HOTP over the number of the policy's time steps since
/// 1970, in a number of digits, taken within a window of steps either side
/// of the present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totp {
    /// How many digits a code has.
    digits: Digits,
    /// How many steps before or after the present a code is still taken
    /// from.
    window: u64,
}

impl Totp {
    /// Codes of `digits` digits, taken from up to `window` steps either side
    /// of the present.
    ///
    /// # Errors
    ///
    /// [`Error::Window`] for a window wider than the policy's.
    pub fn new(digits: Digits, window: u64) -> Result<Self, Error> {
        if window > policy::ONE_TIME.window {
            return Err(Error::Window(window));
        }
        Ok(Self { digits, window })
    }

    /// The time step `at`, in seconds since 1970, falls in (RFC 6238
    /// section 4.2, `T`).
    #[must_use]
    pub const fn step(at: u64) -> u64 {
        at / policy::ONE_TIME.step
    }

    /// The code of `seed` at `at`, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`Error::Mac`], where OpenSSL would not MAC.
    pub fn code(&self, seed: &Seed, at: u64) -> Result<String, Error> {
        hotp(seed, Self::step(at), self.digits)
    }

    /// The step whose code `code` is, where it is the code of `seed` at a
    /// step within the window of `at`'s, and after `last`, the step the
    /// caller last took a code of: `None` for any other code. The caller
    /// keeps the step answered as its `last`, so that no code is taken
    /// twice. Each code is compared in constant time, and each step of the
    /// window is computed, whichever matched.
    ///
    /// # Errors
    ///
    /// [`Error::Mac`], where OpenSSL would not MAC.
    pub fn verify(
        &self,
        seed: &Seed,
        code: &str,
        at: u64,
        last: Option<u64>,
    ) -> Result<Option<u64>, Error> {
        let present = Self::step(at);
        let first = present.saturating_sub(self.window);
        let mut taken = None;
        for step in first..=present.saturating_add(self.window) {
            let expected = hotp(seed, step, self.digits)?;
            let after = last.is_none_or(|last| step > last);
            if secret::equal(expected.as_bytes(), code.as_bytes()) && after && taken.is_none() {
                taken = Some(step);
            }
        }
        Ok(taken)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Algorithm, Digits, Error, Seed, Totp, hotp, truncated};
    use crate::policy;

    /// RFC 6238 appendix B's seed for `algorithm`: the ASCII digits
    /// `1234567890` repeated to the digest's length.
    fn rfc_6238(algorithm: Algorithm) -> Seed {
        let digits: Vec<u8> = b"1234567890"
            .iter()
            .copied()
            .cycle()
            .take(algorithm.digest().length())
            .collect();
        Seed::new(algorithm, atomos_secret::bytes(&digits)).expect("the appendix's seed")
    }

    /// Verifies: REQ-CRYPTO-263. Technique: partition. Oracle: specification
    /// (RFC 6238 appendix B's SHA-256 and SHA-512 vectors, eight digits).
    #[test]
    fn rfc_6238_s_vectors_hold_for_sha_256_and_sha_512() {
        let times = [
            59,
            1_111_111_109,
            1_111_111_111,
            1_234_567_890,
            2_000_000_000,
            20_000_000_000,
        ];
        let codes = [
            (
                Algorithm::HmacSha256,
                [
                    "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
                ],
            ),
            (
                Algorithm::HmacSha512,
                [
                    "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
                ],
            ),
        ];
        let totp = Totp::new(Digits::new(8).expect("eight digits"), 0).expect("TOTP");
        for (algorithm, expected) in codes {
            let seed = rfc_6238(algorithm);
            for (at, code) in times.into_iter().zip(expected) {
                assert_eq!(
                    totp.code(&seed, at).expect("a code"),
                    code,
                    "{algorithm:?} {at}"
                );
            }
        }
        assert_eq!(Totp::step(59), 1);
        assert_eq!(Totp::step(1_111_111_109), 0x0000_0000_0235_23EC);
    }

    /// Verifies: REQ-CRYPTO-263. Technique: partition. Oracle: specification
    /// (RFC 4226 section 5.4's worked truncation of a MAC, which the
    /// algorithm does not change).
    #[test]
    fn rfc_4226_s_truncation_example_gives_its_code() {
        let mac: Vec<u8> =
            atomos_hexadecimal::decode("1f8698690e02ca16618550ef7f19da8e945b555a").expect("hex");
        assert_eq!(truncated(&mac), 0x50ef_7f19);
        assert_eq!(truncated(&mac) % 1_000_000, 872_921);
        // A code shorter than its digits has zeros before it.
        let seed = rfc_6238(Algorithm::HmacSha256);
        let codes: Vec<String> = (0..200)
            .map(|counter| hotp(&seed, counter, Digits::SIX).expect("a code"))
            .collect();
        assert!(codes.iter().all(|code| code.len() == 6));
        assert!(codes.iter().any(|code| code.starts_with('0')));
    }

    /// Verifies: REQ-CRYPTO-263. Technique: boundary. Oracle: specification
    /// (RFC 6238 section 5.2: one step either side at the most, the step's
    /// edges at multiples of 30 seconds, a code taken once).
    #[test]
    fn a_code_is_taken_only_inside_its_window_at_the_step_edges_and_once() {
        let seed = rfc_6238(Algorithm::HmacSha512);
        let totp = Totp::new(Digits::SIX, 1).expect("TOTP");
        // The first second of its step: 1,234,567,890 is a multiple of 30.
        let at = 1_234_567_890;
        let code = totp.code(&seed, at).expect("a code");
        let step = Totp::step(at);
        // The step's first and last second, and a step either side.
        for when in [at, at + 29, at - 30, at + 59, at - 1, at + 30] {
            assert_eq!(
                totp.verify(&seed, &code, when, None).expect("verified"),
                Some(step),
                "{when}"
            );
        }
        // Two steps away, on either side's edge, it is refused.
        for when in [at - 31, at + 60] {
            assert_eq!(
                totp.verify(&seed, &code, when, None).expect("verified"),
                None,
                "{when}"
            );
        }
        // Taken once: not again at its step, nor at an earlier one.
        assert_eq!(
            totp.verify(&seed, &code, at, Some(step)).expect("verified"),
            None
        );
        assert_eq!(
            totp.verify(&seed, &code, at, Some(step - 1))
                .expect("verified"),
            Some(step)
        );
        // A window of none takes the present step alone.
        let strict = Totp::new(Digits::SIX, 0).expect("TOTP");
        assert_eq!(
            strict
                .verify(&seed, &code, at + 29, None)
                .expect("verified"),
            Some(step)
        );
        assert_eq!(
            strict
                .verify(&seed, &code, at + 30, None)
                .expect("verified"),
            None
        );
        // Another code, another length, another seed's: none is taken.
        let other = Seed::generate(Algorithm::HmacSha512).expect("a seed");
        for (seed, code) in [
            (&seed, "000000x"),
            (&seed, &code[..5]),
            (&other, code.as_str()),
        ] {
            assert_eq!(totp.verify(seed, code, at, None).expect("verified"), None);
        }
        // At the start of time the window holds no step before the first.
        let first = totp.code(&seed, 0).expect("a code");
        assert_eq!(
            totp.verify(&seed, &first, 0, None).expect("verified"),
            Some(0)
        );
    }

    /// Verifies: REQ-CRYPTO-263. Technique: boundary, partition. Oracle:
    /// specification (the policy's digits, window and seed length; RFC 4226
    /// section 4).
    #[test]
    fn the_policy_s_bounds_are_held_and_said() {
        assert_eq!(
            Digits::new(5)
                .map(Digits::count)
                .map_err(|error| error.to_string()),
            Err("a code of 5 digits is outside the policy's 6 to 8".to_owned())
        );
        assert!(matches!(Digits::new(9), Err(Error::Digits(9))));
        for count in 6..=8 {
            assert_eq!(Digits::new(count).expect("digits").count(), count);
        }
        assert_eq!(
            u32::from(Digits::SIX.count()),
            policy::ONE_TIME.fewest_digits
        );
        assert!(matches!(Totp::new(Digits::SIX, 2), Err(Error::Window(2))));
        assert!(matches!(
            Seed::new(Algorithm::HmacSha256, atomos_secret::bytes(&[0; 15])),
            Err(Error::Seed(15))
        ));
        assert_eq!(
            Error::Seed(15).to_string(),
            "a seed of 15 bytes is shorter than the 16 RFC 4226 section 4 asks for"
        );
        assert_eq!(
            Algorithm::ALL.map(Algorithm::digest),
            [policy::Digest::Sha256, policy::Digest::Sha512]
        );
        assert_eq!(
            Algorithm::ALL.map(Algorithm::digest).as_slice(),
            policy::ONE_TIME.digests
        );
        assert_eq!(Algorithm::ALL.map(Algorithm::word), ["SHA256", "SHA512"]);
        assert_eq!(policy::ONE_TIME.step, 30);
    }

    /// Verifies: REQ-CRYPTO-263. Technique: partition. Oracle: specification
    /// (DDS-902: a seed leaves the program sealed, bound to its record;
    /// decision 0156: nothing of it printed).
    #[test]
    fn a_seed_is_sealed_bound_to_its_record_and_printed_by_its_mac_alone() {
        let key = atomos_secret::SecretBox::new(Box::new([7; atomos_secret::KEY]));
        for algorithm in Algorithm::ALL {
            let seed = Seed::generate(algorithm).expect("a seed");
            assert_eq!(seed.secret().len(), algorithm.digest().length());
            assert_eq!(seed.algorithm(), algorithm);
            let sealed = seed.seal(&key, b"person 1").expect("sealed");
            assert!(
                !sealed
                    .windows(seed.secret().len())
                    .any(|window| window == seed.secret())
            );
            let opened = Seed::unseal(&key, &sealed, b"person 1").expect("opened");
            assert_eq!(
                (opened.algorithm(), opened.secret()),
                (algorithm, seed.secret())
            );
            assert!(matches!(
                Seed::unseal(&key, &sealed, b"person 2"),
                Err(Error::Shut)
            ));
            assert_eq!(
                format!("{seed:?}"),
                format!("Seed {{ algorithm: {algorithm:?}, .. }}")
            );
        }
        // What opens but holds no seed of a MAC here is no seed.
        for plain in [&b""[..], b"\x09aaaaaaaaaaaaaaaa", b"\x01short"] {
            let sealed = crate::seal::seal(&key, plain, b"r").expect("sealed");
            assert!(matches!(
                Seed::unseal(&key, &sealed, b"r"),
                Err(Error::Shut)
            ));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CRYPTO-263. Technique: property. Oracle: invariant
        /// (a code is taken at every second of its own step, and at none
        /// two steps or more away).
        #[test]
        fn a_code_is_taken_in_its_window_and_nowhere_beyond(
            at in 1_000_u64..4_000_000_000,
            offset in 0_u64..300,
        ) {
            let seed = rfc_6238(Algorithm::HmacSha256);
            let totp = Totp::new(Digits::SIX, 1).expect("TOTP");
            let code = totp.code(&seed, at).expect("a code");
            let when = at - 150 + offset;
            let distance = Totp::step(when).abs_diff(Totp::step(at));
            let taken = totp.verify(&seed, &code, when, None).expect("verified");
            // A step taken is one of the window whose code this is.
            if let Some(step) = taken {
                prop_assert!(step.abs_diff(Totp::step(when)) <= 1);
                prop_assert_eq!(hotp(&seed, step, Digits::SIX).expect("a code"), code.clone());
            }
            if distance <= 1 {
                // The code's own step is taken, or an earlier one of the
                // window that shares its code by chance.
                prop_assert!(taken.is_some_and(|step| step <= Totp::step(at)));
            } else {
                prop_assert!(taken.is_none_or(|step| step != Totp::step(at)));
            }
        }
    }
}
