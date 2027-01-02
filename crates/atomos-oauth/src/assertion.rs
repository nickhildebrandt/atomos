// SPDX-License-Identifier: Apache-2.0

//! A client assertion: the JWT a client authenticates with by
//! `private_key_jwt` (RFC 7523 sections 2.2 and 3, as RFC 10070 section 4
//! updates them; OpenID Connect Core section 9), read, checked and written.
//!
//! [`Assertion::read`] takes it apart and refuses what no assertion can
//! be: a JWT in the JSON serialisation, a signature by no algorithm of the
//! policy's -- `none` cannot be named --, claims that are no JSON object of
//! `iss`, `sub`, `aud` and `exp`. [`Assertion::checked`] then holds it to
//! what the provider expects, each a refusal of its own:
//!
//! 1. its signature, by a key the client registered (its JWK Set), before
//!    anything of it is believed;
//! 2. `iss` and `sub`, each the client's identifier (RFC 7523 section 3,
//!    items 1 and 2);
//! 3. `aud`, the provider's issuer identifier as its **sole** value: RFC
//!    10070 section 4 (November 2026) ended the token endpoint's URL as an
//!    audience, whose ambiguity let one provider's assertion be taken by
//!    another ("audience injection");
//! 4. `exp` not passed, and not further off than the caller's bound, so
//!    that the identifiers kept against replay are bounded where they are
//!    taken (CONTRIBUTING §12); `nbf`, where given, reached;
//! 5. `jti`, which OpenID Connect Core section 9 requires, never seen
//!    before: the caller's store of identifiers ([`Seen`]) is asked, and an
//!    identifier seen before refuses the assertion -- the one replay check,
//!    which a caller cannot pass over, since the check asks it itself.
//!
//! An assertion that is not explicitly typed (`client-authentication+jwt`,
//! RFC 10070 section 4) is taken: RFC 10070 recommends against refusing
//! one, since the audience is the protection. An assertion atomos writes
//! is typed ([`Assertion::signed`]).

use std::fmt;

use atomos_cryptography::jose::{JwkSet, Signer};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::claims::{self, Audience, Token, Unsigned, numeric_date, passed};

/// The explicit type of a client assertion (RFC 10070 section 4).
pub const TYPE: &str = "client-authentication+jwt";

/// Why a client assertion is refused: as read, or as checked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no JWT of an assertion's claims.
    #[error("the client assertion is unreadable")]
    Token(#[source] claims::Error),
    /// No key the client registered signed it.
    #[error("the client assertion is not signed by a key the client registered")]
    Signature,
    /// `iss` or `sub` is not the client's identifier.
    #[error("the client assertion's issuer or subject is not the client")]
    Client,
    /// `aud` is not the provider's issuer identifier alone.
    #[error("the client assertion's audience is not the provider's issuer identifier alone")]
    Audience,
    /// `exp` has passed.
    #[error("the client assertion has expired")]
    Expired,
    /// `exp` is further off than the caller's bound.
    #[error("the client assertion expires later than the provider takes")]
    Distant,
    /// `nbf` is not reached yet.
    #[error("the client assertion is not valid yet")]
    Early,
    /// It carries no `jti`.
    #[error("the client assertion carries no jti")]
    Unidentified,
    /// Its `jti` was seen before: a replay.
    #[error("the client assertion's jti was seen before")]
    Replayed,
}

/// An assertion's claims (RFC 7523 section 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// `iss`: the client.
    #[serde(rename = "iss")]
    pub issuer: String,
    /// `sub`: the client.
    #[serde(rename = "sub")]
    pub subject: String,
    /// `aud`: the provider's issuer identifier.
    #[serde(rename = "aud")]
    pub audience: Audience,
    /// `exp`.
    #[serde(rename = "exp", with = "numeric_date")]
    pub expires: Timestamp,
    /// `nbf`.
    #[serde(
        rename = "nbf",
        default,
        with = "numeric_date::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub not_before: Option<Timestamp>,
    /// `iat`.
    #[serde(
        rename = "iat",
        default,
        with = "numeric_date::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub issued_at: Option<Timestamp>,
    /// `jti`: the identifier replays are found by.
    #[serde(rename = "jti", default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
}

/// What the provider holds an assertion to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected<'a> {
    /// The client's identifier, the assertion's `iss` and `sub`.
    pub client_id: &'a str,
    /// The provider's issuer identifier (RFC 8414), the one audience.
    pub issuer: &'a str,
    /// The furthest off an `exp` is taken: what bounds the identifiers a
    /// replay store keeps.
    pub longest: SignedDuration,
}

/// The identifiers of the tokens taken, kept by the caller until each
/// expires: the replay check's store, of client assertions (by the client
/// that signed them) and of logout tokens (by the provider that signed
/// them).
pub trait Seen {
    /// Whether `identifier`, of the tokens `party` signed, is seen now for
    /// the first time, kept until `expires` if it is. A store that keeps
    /// the tokens of both kinds keeps each party's apart, so that one
    /// party's identifier is never taken for another's.
    fn first(&mut self, party: &str, identifier: &str, expires: Timestamp) -> bool;
}

/// A client assertion taken: the client, and the identifier the store now
/// keeps until its expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The client it authenticates.
    pub client_id: String,
    /// Its `jti`.
    pub identifier: String,
    /// Its `exp`.
    pub expires: Timestamp,
}

/// A client assertion, read.
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    token: Token<Claims>,
}

impl fmt::Debug for Assertion {
    /// Its claims, which name it, and its length: never its signed text,
    /// which whoever reads a log could present again until it expires.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Assertion")
            .field("claims", &self.token.claims)
            .field("length", &self.token.jws.compact().len())
            .finish()
    }
}

impl Assertion {
    /// The assertion `input` holds: a JWT in the compact serialisation.
    ///
    /// # Errors
    ///
    /// [`Error::Token`] where it is none.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        claims::read("a client assertion's claims", input)
            .map(|token| Self { token })
            .map_err(Error::Token)
    }

    /// `claims` signed by `signer`, typed as a client assertion, the key
    /// named by `key_id` where one is given.
    ///
    /// # Errors
    ///
    /// [`Unsigned`] where the signer did not sign.
    pub fn signed(
        claims: Claims,
        signer: &dyn Signer,
        key_id: Option<&str>,
    ) -> Result<Self, Unsigned> {
        claims::sign(signer, TYPE, key_id, claims).map(|token| Self { token })
    }

    /// Its claims, as read: nothing of them is believed before
    /// [`Assertion::checked`].
    #[must_use]
    pub const fn claims(&self) -> &Claims {
        &self.token.claims
    }

    /// Whether it is explicitly typed as a client assertion.
    #[must_use]
    pub fn is_typed(&self) -> bool {
        self.token.kind.as_deref() == Some(TYPE)
    }

    /// It in the compact serialisation, as `client_assertion` sends it.
    #[must_use]
    pub fn compact(&self) -> String {
        self.token.jws.compact()
    }

    /// It held to `expected` at `now`, signed by a key of `keys`, the
    /// client's registered JWK Set, its `jti` handed to `seen`.
    ///
    /// # Errors
    ///
    /// [`Error`], the first check it fails, in the module's order.
    pub fn checked(
        &self,
        expected: &Expected<'_>,
        keys: &JwkSet,
        now: Timestamp,
        seen: &mut dyn Seen,
    ) -> Result<Accepted, Error> {
        if !claims::signed_by(&self.token, keys) {
            return Err(Error::Signature);
        }
        let claims = &self.token.claims;
        if claims.issuer != expected.client_id || claims.subject != expected.client_id {
            return Err(Error::Client);
        }
        if !claims.audience.is_sole(expected.issuer) {
            return Err(Error::Audience);
        }
        if passed(claims.expires, now) {
            return Err(Error::Expired);
        }
        if now
            .saturating_add(expected.longest)
            .is_ok_and(|furthest| claims.expires > furthest)
        {
            return Err(Error::Distant);
        }
        if claims.not_before.is_some_and(|not_before| now < not_before) {
            return Err(Error::Early);
        }
        let identifier = claims.identifier.as_deref().ok_or(Error::Unidentified)?;
        if !seen.first(expected.client_id, identifier, claims.expires) {
            return Err(Error::Replayed);
        }
        Ok(Accepted {
            client_id: expected.client_id.to_owned(),
            identifier: identifier.to_owned(),
            expires: claims.expires,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_cryptography::jose::{IdentifiedKey, JwkSet};
    use jiff::{SignedDuration, Timestamp};

    use super::{Accepted, Assertion, Claims, Error, Expected, Seen};
    use crate::claims::Audience;
    use crate::tests::keys::Software;

    /// A replay store of the identifiers taken, none expiring.
    #[derive(Default)]
    struct Kept(BTreeSet<(String, String)>);

    impl Seen for Kept {
        fn first(&mut self, party: &str, identifier: &str, _: Timestamp) -> bool {
            self.0.insert((party.to_owned(), identifier.to_owned()))
        }
    }

    /// A change of an assertion's claims.
    type Change = fn(&mut Claims);

    /// The instant the tests stand at.
    fn now() -> Timestamp {
        Timestamp::from_second(1_752_702_206).expect("an instant")
    }

    /// What the tests' provider expects.
    fn expected() -> Expected<'static> {
        Expected {
            client_id: "https://client.example",
            issuer: "https://authz.example.net",
            longest: SignedDuration::from_mins(10),
        }
    }

    /// RFC 10070 section 4.1's claims, with a `jti`.
    fn example() -> Claims {
        Claims {
            issuer: "https://client.example".to_owned(),
            subject: "https://client.example".to_owned(),
            audience: Audience::One("https://authz.example.net".to_owned()),
            expires: now() + SignedDuration::from_mins(5),
            not_before: None,
            issued_at: Some(now()),
            identifier: Some("a1".to_owned()),
        }
    }

    /// `claims` signed by `signer` under `kid` `k1`.
    fn signed(claims: Claims, signer: &Software) -> Assertion {
        Assertion::signed(claims, signer, Some("k1")).expect("signed")
    }

    /// The set of `signer`'s key under `k1`.
    fn keys(signer: &Software) -> JwkSet {
        JwkSet::new(vec![IdentifiedKey {
            id: Some("k1".to_owned()),
            key: signer.public().clone(),
        }])
        .expect("a set")
    }

    /// Verifies: REQ-IDENTITY-338. Technique: partition. Oracle: specification, relation.
    /// RFC 10070 section 4.1's claims and RFC 9126 section 2.1's assertion,
    /// signed by ES256, read and written back.
    #[test]
    fn the_examples_claims_read_and_write_back() {
        let text = "{\"iss\":\"https://client.example\",\"sub\":\"https://client.example\",\
                    \"aud\":\"https://authz.example.net\",\"iat\":1752702206,\"exp\":1752705806}";
        let claims: Claims = atomos_json::from_str(text).expect("RFC 10070's claims");
        assert_eq!(claims.identifier, None);
        let written = crate::json::write(&claims);
        assert_eq!(
            atomos_json::from_slice::<atomos_json::Value>(&written).expect("JSON"),
            atomos_json::from_str::<atomos_json::Value>(text).expect("JSON")
        );
        let pushed = b"eyJraWQiOiI0MiIsImFsZyI6IkVTMjU2In0.eyJpc3MiOiJDTElFTlQxMjM0Iiwic3ViIjoiQ0xJRU5UMTIzNCIsImF1ZCI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tIiwiZXhwIjoxNjI1ODY4ODc4fQ.Igw8QrpAWRNPDGoWGRmJumLBMwbLjeIYwqWUu-ywgvvufl_0sQJftNs3bzjIrP0BV9rRG-3eI1Ksh0kQ1CwvzA";
        let read = Assertion::read(pushed).expect("RFC 9126's assertion");
        assert_eq!(read.claims().issuer, "CLIENT1234");
        assert_eq!(
            read.claims().audience,
            Audience::One("https://server.example.com".to_owned())
        );
        assert_eq!(read.claims().expires.as_second(), 1_625_868_878);
        assert!(!read.is_typed());
        assert_eq!(read.compact().as_bytes(), pushed);
        // Said, it names its claims and its length, never its signed text.
        let said = format!("{read:?}");
        assert!(said.contains("CLIENT1234") && said.contains(&format!("length: {}", pushed.len())));
        assert!(!said.contains(read.compact().rsplit('.').next().expect("a signature")));
        assert_eq!(Assertion::read(read.compact().as_bytes()), Ok(read));
    }

    /// Verifies: REQ-IDENTITY-338. Technique: partition. Oracle: specification.
    /// Each check passed, and each failed alone, as RFC 7523 section 3, RFC
    /// 10070 section 4 and OpenID Connect Core section 9 ask.
    #[test]
    fn an_assertion_is_taken_only_when_every_check_holds() {
        let signer = Software::new();
        let keys = keys(&signer);
        let mut seen = Kept::default();
        let good = signed(example(), &signer);
        assert!(good.is_typed());
        assert_eq!(
            good.checked(&expected(), &keys, now(), &mut seen),
            Ok(Accepted {
                client_id: "https://client.example".to_owned(),
                identifier: "a1".to_owned(),
                expires: example().expires,
            })
        );
        // The same `jti` again is a replay; another is taken.
        assert_eq!(
            good.checked(&expected(), &keys, now(), &mut seen),
            Err(Error::Replayed)
        );
        let mut again = example();
        again.identifier = Some("a2".to_owned());
        assert!(
            signed(again, &signer)
                .checked(&expected(), &keys, now(), &mut seen)
                .is_ok()
        );
        let refused = |claims: Claims, seen: &mut Kept| {
            signed(claims, &signer).checked(&expected(), &keys, now(), seen)
        };
        let mut fresh = Kept::default();
        let cases: [(Change, Error); 9] = [
            (|claims| claims.issuer = "other".to_owned(), Error::Client),
            (|claims| claims.subject = "other".to_owned(), Error::Client),
            (
                |claims| {
                    claims.audience =
                        Audience::One("https://authz.example.net/token.oauth2".to_owned());
                },
                Error::Audience,
            ),
            (
                |claims| {
                    claims.audience = Audience::Many(vec![
                        "https://authz.example.net".to_owned(),
                        "https://other.example".to_owned(),
                    ]);
                },
                Error::Audience,
            ),
            (|claims| claims.expires = now(), Error::Expired),
            (
                |claims| claims.expires = now() - SignedDuration::from_secs(1),
                Error::Expired,
            ),
            (
                |claims| claims.expires = now() + SignedDuration::from_secs(601),
                Error::Distant,
            ),
            (
                |claims| claims.not_before = Some(now() + SignedDuration::from_secs(1)),
                Error::Early,
            ),
            (|claims| claims.identifier = None, Error::Unidentified),
        ];
        for (change, why) in cases {
            let mut claims = example();
            change(&mut claims);
            assert_eq!(refused(claims, &mut fresh), Err(why.clone()), "{why:?}");
        }
        // At the bound, and a list of the issuer alone, are taken.
        let mut furthest = example();
        furthest.expires = now() + SignedDuration::from_mins(10);
        furthest.audience = Audience::Many(vec!["https://authz.example.net".to_owned()]);
        furthest.not_before = Some(now());
        furthest.identifier = Some("a3".to_owned());
        assert!(refused(furthest, &mut fresh).is_ok());
    }

    /// Verifies: REQ-IDENTITY-338. Technique: fault-injection. Oracle: specification.
    /// A signature by another key, and one changed (RFC 7523 section 3, item
    /// 9).
    #[test]
    fn an_assertion_signed_by_no_registered_key_is_refused_before_its_jti_is_kept() {
        let signer = Software::new();
        let stranger = Software::new();
        let mut seen = Kept::default();
        let forged = signed(example(), &stranger);
        assert_eq!(
            forged.checked(&expected(), &keys(&signer), now(), &mut seen),
            Err(Error::Signature)
        );
        assert!(seen.0.is_empty());
        let unnamed = Assertion::signed(example(), &signer, None).expect("signed");
        assert!(
            unnamed
                .checked(&expected(), &keys(&signer), now(), &mut seen)
                .is_ok()
        );
        let renamed = Assertion::signed(example(), &signer, Some("k2")).expect("signed");
        assert_eq!(
            renamed.checked(&expected(), &keys(&signer), now(), &mut Kept::default()),
            Err(Error::Signature)
        );
        let compact = signed(example(), &signer).compact();
        let (head, signature) = compact.rsplit_once('.').expect("three parts");
        let flipped = signature.replacen(|character: char| character != 'A', "A", 1);
        let changed = Assertion::read(format!("{head}.{flipped}").as_bytes()).expect("a JWT");
        assert_eq!(
            changed.checked(&expected(), &keys(&signer), now(), &mut Kept::default()),
            Err(Error::Signature)
        );
    }
}
