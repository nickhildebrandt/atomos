// SPDX-License-Identifier: Apache-2.0

//! Proof Key for Code Exchange (RFC 7636) by `S256` alone, as RFC 9700
//! section 2.1.1 makes it the floor of every client (decision 0280 section
//! 6): the client keeps a [`Verifier`] and sends its [`Challenge`] with the
//! authorisation request; the token request sends the verifier, which the
//! provider holds to the challenge ([`Challenge::verifies`]).
//!
//! `plain` cannot be named: [`Method`] has `S256` alone, and a request that
//! names no method -- which RFC 7636 section 4.3 reads as `plain` -- is
//! refused where it is read.

use std::fmt;
use std::str::FromStr;

use atomos_cryptography::base64::{decode_url, encode_url};
use atomos_cryptography::digest::{SHA256, Standard, standard};
use atomos_cryptography::random::Unavailable;

use crate::grammar;

/// The fewest characters of a verifier (RFC 7636 section 4.1).
pub const SHORTEST: usize = 43;

/// The most characters of a verifier (RFC 7636 section 4.1).
pub const LONGEST: usize = 128;

/// Why a verifier, a challenge or a method is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A verifier of fewer than 43 or more than 128 characters: its length.
    #[error("the code verifier is {0} characters long, not 43 to 128")]
    Length(usize),
    /// A verifier with a character outside RFC 3986's unreserved ones.
    #[error("the code verifier holds a character that is not unreserved")]
    Character,
    /// A challenge that is not the base64url of a SHA-256.
    #[error("the code challenge is not the base64url of a SHA-256")]
    Challenge,
    /// The method `plain`, which RFC 9700 section 2.1.1 leaves no client.
    #[error("the code challenge method plain is refused: S256 alone is taken")]
    Plain,
    /// A method that is neither `S256` nor `plain`.
    #[error("the code challenge method is not S256")]
    Method,
}

/// A code verifier: 43 to 128 unreserved characters, a secret the client
/// keeps until its token request.
#[derive(Clone, PartialEq, Eq)]
pub struct Verifier(String);

impl Verifier {
    /// The verifier `text` is.
    ///
    /// # Errors
    ///
    /// [`Error::Length`] or [`Error::Character`].
    pub fn read(text: &str) -> Result<Self, Error> {
        if !(SHORTEST..=LONGEST).contains(&text.len()) {
            return Err(Error::Length(text.chars().count()));
        }
        if !grammar::unreserved(text) {
            return Err(Error::Character);
        }
        Ok(Self(text.to_owned()))
    }

    /// A new verifier: 32 random bytes in base64url, 43 characters, as RFC
    /// 7636 section 4.1 recommends.
    ///
    /// # Errors
    ///
    /// [`Unavailable`] where the machine gave no randomness.
    pub fn new() -> Result<Self, Unavailable> {
        let mut bytes = [0_u8; 32];
        atomos_cryptography::random::private(&mut bytes)?;
        Ok(Self(encode_url(&bytes)))
    }

    /// Its text, as the token request sends it.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Verifier {
    /// Its length alone: a verifier is a secret until it is spent.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Verifier({} characters)", self.0.len())
    }
}

/// A code challenge by `S256`: the base64url of the SHA-256 of the
/// verifier's text (RFC 7636 section 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge([u8; SHA256]);

impl Challenge {
    /// The challenge of `verifier`.
    #[must_use]
    pub fn of(verifier: &Verifier) -> Self {
        Self(standard(Standard::PkceChallenge, verifier.0.as_bytes()))
    }

    /// The challenge `text` is: the base64url, without padding, of 32
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Challenge`] where it is not.
    pub fn read(text: &str) -> Result<Self, Error> {
        decode_url(text)
            .ok()
            .and_then(|bytes| <[u8; SHA256]>::try_from(bytes).ok())
            .map(Self)
            .ok_or(Error::Challenge)
    }

    /// Whether `verifier` is the one this challenge was made of, compared
    /// in constant time.
    #[must_use]
    pub fn verifies(&self, verifier: &Verifier) -> bool {
        atomos_cryptography::secret::equal(&Self::of(verifier).0, &self.0)
    }
}

impl fmt::Display for Challenge {
    /// The challenge as the authorisation request sends it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&encode_url(&self.0))
    }
}

/// A code challenge method: `S256`, the one taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// The SHA-256 of the verifier (RFC 7636 section 4.2).
    S256,
}

impl Method {
    /// Its name, as `code_challenge_method` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::S256 => "S256",
        }
    }
}

impl FromStr for Method {
    type Err = Error;

    /// The method `word` names: `S256`; `plain` is refused on its own,
    /// anything else as no method.
    fn from_str(word: &str) -> Result<Self, Error> {
        match word {
            "S256" => Ok(Self::S256),
            "plain" => Err(Error::Plain),
            _ => Err(Error::Method),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::proptest;

    use super::{Challenge, Error, LONGEST, Method, SHORTEST, Verifier};

    /// RFC 7636 appendix B's verifier.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification.
    /// RFC 7636 appendix B.
    #[test]
    fn appendix_b_s_verifier_gives_its_challenge() {
        let verifier = Verifier::read(VERIFIER).expect("a verifier");
        let challenge = Challenge::of(&verifier);
        assert_eq!(
            challenge.to_string(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(
            Challenge::read("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            Ok(challenge.clone())
        );
        assert!(challenge.verifies(&verifier));
        let other = Verifier::read(&VERIFIER.replace('d', "e")).expect("a verifier");
        assert!(!challenge.verifies(&other));
        assert_eq!(verifier.text(), VERIFIER);
        assert_eq!(format!("{verifier:?}"), "Verifier(43 characters)");
    }

    /// Verifies: REQ-IDENTITY-337. Technique: boundary, partition. Oracle: specification.
    /// Verifiers of 42, 43, 128 and 129 characters, and each class of character
    /// (RFC 7636 section 4.1).
    #[test]
    fn a_verifier_is_43_to_128_unreserved_characters() {
        assert_eq!(
            Verifier::read(&"a".repeat(SHORTEST - 1)),
            Err(Error::Length(42))
        );
        assert!(Verifier::read(&"a".repeat(SHORTEST)).is_ok());
        assert!(Verifier::read(&"-._~".repeat(LONGEST / 4)).is_ok());
        assert_eq!(
            Verifier::read(&"a".repeat(LONGEST + 1)),
            Err(Error::Length(129))
        );
        assert_eq!(
            Verifier::read(&format!("{}+", "a".repeat(42))),
            Err(Error::Character)
        );
        assert_eq!(
            Verifier::read(&format!("{}\u{e9}", "a".repeat(42))),
            Err(Error::Character)
        );
        let made = Verifier::new().expect("randomness");
        assert_eq!(made.text().len(), SHORTEST);
        assert_eq!(Verifier::read(made.text()), Ok(made.clone()));
        assert_ne!(Verifier::new().expect("randomness"), made);
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification.
    /// RFC 7636 section 4.2; RFC 9700 section 2.1.1.
    #[test]
    fn s256_alone_is_a_method_and_plain_is_refused_by_name() {
        assert_eq!("S256".parse::<Method>(), Ok(Method::S256));
        assert_eq!(Method::S256.word(), "S256");
        assert_eq!("plain".parse::<Method>(), Err(Error::Plain));
        for other in ["s256", "S384", ""] {
            assert_eq!(other.parse::<Method>(), Err(Error::Method));
        }
        // A challenge is 32 bytes of base64url, nothing shorter or longer.
        assert_eq!(Challenge::read(&"A".repeat(42)), Err(Error::Challenge));
        assert_eq!(Challenge::read(&"A".repeat(44)), Err(Error::Challenge));
        assert_eq!(
            Challenge::read(&format!("{}=", "A".repeat(43))),
            Err(Error::Challenge)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IDENTITY-337. Technique: property. Oracle: invariant, relation.
        /// A challenge verifies its own verifier and no other, and reads back
        /// as itself.
        #[test]
        fn a_challenge_verifies_its_verifier_alone(
            text in "[A-Za-z0-9._~-]{43,128}",
            other in "[A-Za-z0-9._~-]{43,128}",
        ) {
            let verifier = Verifier::read(&text).expect("a verifier");
            let challenge = Challenge::of(&verifier);
            assert!(challenge.verifies(&verifier));
            assert_eq!(Challenge::read(&challenge.to_string()), Ok(challenge.clone()));
            let second = Verifier::read(&other).expect("a verifier");
            assert_eq!(challenge.verifies(&second), text == other);
        }
    }
}
