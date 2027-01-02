// SPDX-License-Identifier: Apache-2.0

//! Back-channel logout (OpenID Connect Back-Channel Logout 1.0): the
//! provider posts a logout token to a client's back-channel logout URI
//! when a person's session ends, and the client ends its own.
//!
//! [`LogoutToken::read`] refuses what no logout token can be (section 2.4):
//! a JWT not signed by an algorithm of the policy's -- `none` cannot be
//! named --, claims without `iss`, `aud`, `iat`, `exp` and `jti`, without
//! `sub` or `sid`, without the `events` member that makes it a logout token,
//! or with a `nonce`, which an ID token holds and a logout token must not,
//! so that neither is taken for the other. [`LogoutToken::checked`] then
//! holds it to what the client expects (section 2.6): signed by a key of
//! the provider's, its issuer the provider, the client among its audience,
//! not expired, and its `jti` never seen before. A token atomos writes is
//! typed `logout+jwt` ([`LogoutToken::signed`]); one that is not is taken,
//! as section 2.4 only recommends the type.

use std::collections::BTreeMap;
use std::fmt;

use atomos_cryptography::jose::{JwkSet, Signer};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Deserializer, Serialize};

use crate::assertion::Seen;
use crate::claims::{self, Audience, Token, Unsigned, numeric_date, passed};
use crate::form::{self, Parameters};

/// The event that makes a JWT a logout token (section 2.4).
pub const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The explicit type of a logout token (section 2.4).
pub const TYPE: &str = "logout+jwt";

/// Why a logout token or its request is refused: as read, or as checked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no JWT of a logout token's claims.
    #[error("the logout token is unreadable")]
    Token(#[source] claims::Error),
    /// It names neither a subject nor a session.
    #[error("the logout token names neither a subject nor a session")]
    Unnamed,
    /// Its `events` do not hold the back-channel logout event as an object.
    #[error("the logout token's events do not declare a back-channel logout")]
    Event,
    /// It holds a `nonce`.
    #[error("the logout token holds a nonce")]
    Nonce,
    /// The request is no form of parameters given once.
    #[error("the logout request's parameters are unreadable")]
    Form(#[source] form::Error),
    /// The request carries no `logout_token`.
    #[error("the logout request carries no logout token")]
    Missing,
    /// No key of the provider's signed it.
    #[error("the logout token is not signed by a key of the provider's")]
    Signature,
    /// Its issuer is not the provider.
    #[error("the logout token's issuer is not the provider")]
    Issuer,
    /// The client is not among its audience.
    #[error("the client is not among the logout token's audience")]
    Audience,
    /// It has expired.
    #[error("the logout token has expired")]
    Expired,
    /// Its `exp` is further off than the client's bound.
    #[error("the logout token expires later than the client takes")]
    Distant,
    /// Its `jti` was seen before: a replay.
    #[error("the logout token's jti was seen before")]
    Replayed,
}

/// A logout token's claims (section 2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// `iss`: the provider.
    #[serde(rename = "iss")]
    pub issuer: String,
    /// `sub`: the person, where the token names one.
    #[serde(rename = "sub", default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// `aud`: the client.
    #[serde(rename = "aud")]
    pub audience: Audience,
    /// `iat`.
    #[serde(rename = "iat", with = "numeric_date")]
    pub issued_at: Timestamp,
    /// `exp`.
    #[serde(rename = "exp", with = "numeric_date")]
    pub expires: Timestamp,
    /// `jti`.
    #[serde(rename = "jti")]
    pub identifier: String,
    /// `sid`: the session, where the token names one.
    #[serde(rename = "sid", default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// `events`: the back-channel logout event, and any other.
    pub events: BTreeMap<String, atomos_json::Value>,
}

/// Whether the claims hold a `nonce`, whatever its value.
#[derive(Deserialize)]
struct Nonced {
    #[serde(default, deserialize_with = "present")]
    nonce: bool,
}

/// That a member is there, whatever its value.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(deserializer).map(|_| true)
}

impl Claims {
    /// A logout token's claims: the back-channel logout event alone, no
    /// nonce.
    #[must_use]
    pub fn new(
        issuer: String,
        audience: Audience,
        issued_at: Timestamp,
        expires: Timestamp,
        identifier: String,
        person: Person,
    ) -> Self {
        let (subject, session) = match person {
            Person::Subject(subject) => (Some(subject), None),
            Person::Session(session) => (None, Some(session)),
            Person::Both { subject, session } => (Some(subject), Some(session)),
        };
        let mut events = BTreeMap::new();
        events.insert(
            EVENT.to_owned(),
            atomos_json::Value::Object(atomos_json::Map::new()),
        );
        Self {
            issuer,
            subject,
            audience,
            issued_at,
            expires,
            identifier,
            session,
            events,
        }
    }
}

/// Whom a logout token logs out: a person, a session, or the one session
/// of a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Person {
    /// Every session of the person `sub` names.
    Subject(String),
    /// The session `sid` names.
    Session(String),
    /// The person's session.
    Both {
        /// `sub`.
        subject: String,
        /// `sid`.
        session: String,
    },
}

/// What a client holds a logout token to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected<'a> {
    /// The provider's issuer identifier.
    pub issuer: &'a str,
    /// The client's identifier, among the audience.
    pub client_id: &'a str,
    /// The furthest off an `exp` is taken: what bounds the identifiers the
    /// client's replay store keeps (section 2.6 asks a token's `jti` be
    /// remembered, and a bound on the store asks one on the time).
    pub longest: SignedDuration,
}

/// A logout token, read.
#[derive(Clone, PartialEq, Eq)]
pub struct LogoutToken {
    token: Token<Claims>,
}

impl fmt::Debug for LogoutToken {
    /// Its claims, which name it, and its length: never its signed text,
    /// which whoever reads a log could present again until it expires.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LogoutToken")
            .field("claims", &self.token.claims)
            .field("length", &self.token.jws.compact().len())
            .finish()
    }
}

impl LogoutToken {
    /// The logout token `input` holds: a JWT in the compact serialisation.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is none.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let token: Token<Claims> =
            claims::read("a logout token's claims", input).map_err(Error::Token)?;
        let claims = &token.claims;
        if claims.subject.is_none() && claims.session.is_none() {
            return Err(Error::Unnamed);
        }
        if !matches!(
            claims.events.get(EVENT),
            Some(atomos_json::Value::Object(_))
        ) {
            return Err(Error::Event);
        }
        // The payload read once already as the claims reads again; a
        // payload not proven free of a nonce -- one holding two, which the
        // claims pass over, is refused by this second reading -- is
        // refused with one.
        let free = token
            .jws
            .payload_bytes()
            .ok()
            .map(|payload| crate::json::read::<Nonced>("a logout token's claims", &payload));
        if !matches!(free, Some(Ok(Nonced { nonce: false }))) {
            return Err(Error::Nonce);
        }
        Ok(Self { token })
    }

    /// `claims` signed by `signer`, typed as a logout token, the key named
    /// by `key_id` where one is given.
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

    /// Its claims, as read.
    #[must_use]
    pub const fn claims(&self) -> &Claims {
        &self.token.claims
    }

    /// Whether it is explicitly typed as a logout token.
    #[must_use]
    pub fn is_typed(&self) -> bool {
        self.token.kind.as_deref() == Some(TYPE)
    }

    /// It in the compact serialisation.
    #[must_use]
    pub fn compact(&self) -> String {
        self.token.jws.compact()
    }

    /// It held to `expected` at `now`, signed by a key of `keys`, the
    /// provider's JWK Set, its `jti` handed to `seen`.
    ///
    /// # Errors
    ///
    /// [`Error`], the first check it fails: the signature, the issuer, the
    /// audience, the expiry, the bound on it, then a replay.
    pub fn checked(
        &self,
        expected: &Expected<'_>,
        keys: &JwkSet,
        now: Timestamp,
        seen: &mut dyn Seen,
    ) -> Result<&Claims, Error> {
        if !claims::signed_by(&self.token, keys) {
            return Err(Error::Signature);
        }
        let claims = &self.token.claims;
        if claims.issuer != expected.issuer {
            return Err(Error::Issuer);
        }
        if !claims.audience.contains(expected.client_id) {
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
        if !seen.first(&claims.issuer, &claims.identifier, claims.expires) {
            return Err(Error::Replayed);
        }
        Ok(claims)
    }
}

/// The back-channel logout request: a form of its `logout_token` (section
/// 2.5), its other parameters passed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `logout_token`.
    pub token: LogoutToken,
}

impl Request {
    /// The request the form body `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error`] where it holds no logout token.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let form = Parameters::read(body).map_err(Error::Form)?;
        let token = form.value("logout_token").ok_or(Error::Missing)?;
        Ok(Self {
            token: LogoutToken::read(token.as_bytes())?,
        })
    }

    /// The request as a form body.
    #[must_use]
    pub fn write(&self) -> String {
        let mut form = Parameters::default();
        form.set("logout_token", self.token.compact());
        form.write()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_cryptography::jose::{IdentifiedKey, JwkSet};
    use jiff::{SignedDuration, Timestamp};

    use super::{Claims, Error, Expected, LogoutToken, Person, Request};
    use crate::assertion::Seen;
    use crate::claims::Audience;
    use crate::tests::keys::Software;

    /// The claims of section 2.4's example.
    const EXAMPLE: &str = "{\n \"iss\": \"https://server.example.com\",\n \"sub\": \"248289761001\",\n \"aud\": \"s6BhdRkqt3\",\n \"iat\": 1471566154,\n \"exp\": 1471569754,\n \"jti\": \"bWJq\",\n \"sid\": \"08a5019c-17e1-4977-8f42-65a12843ea02\",\n \"events\": {\n   \"http://schemas.openid.net/event/backchannel-logout\": {}\n   }\n}";

    /// The identifiers taken, by issuer.
    #[derive(Default)]
    struct Taken(BTreeSet<(String, String)>);

    impl Seen for Taken {
        fn first(&mut self, issuer: &str, identifier: &str, _: Timestamp) -> bool {
            self.0.insert((issuer.to_owned(), identifier.to_owned()))
        }
    }

    /// The example's instant of issue.
    fn issued() -> Timestamp {
        Timestamp::from_second(1_471_566_154).expect("an instant")
    }

    /// What the example's client expects.
    const EXPECTED: Expected<'static> = Expected {
        issuer: "https://server.example.com",
        client_id: "s6BhdRkqt3",
        longest: SignedDuration::from_secs(3_600),
    };

    /// The example's claims, as a value.
    fn example() -> Claims {
        atomos_json::from_str(EXAMPLE).expect("the example's claims")
    }

    /// `claims` as the compact JWT `signer` signs, under `kid` `p1`.
    fn token(claims: Claims, signer: &Software) -> String {
        LogoutToken::signed(claims, signer, Some("p1"))
            .expect("signed")
            .compact()
    }

    /// `signer`'s key as a set.
    fn keys(signer: &Software) -> JwkSet {
        JwkSet::new(vec![IdentifiedKey {
            id: Some("p1".to_owned()),
            key: signer.public().clone(),
        }])
        .expect("a set")
    }

    /// Verifies: REQ-IDENTITY-339. Technique: partition. Oracle: specification, relation.
    /// OpenID Connect Back-Channel Logout sections 2.4 and 2.5's token read and
    /// written back.
    #[test]
    fn the_example_s_claims_read_sign_and_read_back() {
        let claims = example();
        assert_eq!(claims.subject.as_deref(), Some("248289761001"));
        assert_eq!(claims.identifier, "bWJq");
        assert_eq!(
            atomos_json::from_slice::<atomos_json::Value>(&crate::json::write(&claims))
                .expect("JSON"),
            atomos_json::from_str::<atomos_json::Value>(EXAMPLE).expect("JSON")
        );
        let built = Claims::new(
            "https://server.example.com".to_owned(),
            Audience::One("s6BhdRkqt3".to_owned()),
            issued(),
            Timestamp::from_second(1_471_569_754).expect("an instant"),
            "bWJq".to_owned(),
            Person::Both {
                subject: "248289761001".to_owned(),
                session: "08a5019c-17e1-4977-8f42-65a12843ea02".to_owned(),
            },
        );
        assert_eq!(built, claims);
        for (person, named) in [
            (Person::Subject("s".to_owned()), (Some("s"), None)),
            (Person::Session("x".to_owned()), (None, Some("x"))),
        ] {
            let one = Claims::new(
                claims.issuer.clone(),
                claims.audience.clone(),
                issued(),
                claims.expires,
                "j".to_owned(),
                person,
            );
            assert_eq!((one.subject.as_deref(), one.session.as_deref()), named);
        }
        let signer = Software::new();
        let read =
            LogoutToken::read(token(claims.clone(), &signer).as_bytes()).expect("a logout token");
        assert!(read.is_typed());
        assert_eq!(read.claims(), &claims);
        let said = format!("{read:?}");
        assert!(said.contains("bWJq"));
        assert!(!said.contains(read.compact().rsplit('.').next().expect("a signature")));
        let request = Request {
            token: read.clone(),
        };
        assert_eq!(Request::read(request.write().as_bytes()), Ok(request));
        assert_eq!(Request::read(b"state=x"), Err(Error::Missing));
        assert!(matches!(
            Request::read(b"logout_token=%"),
            Err(Error::Form(_))
        ));
        assert_eq!(
            read.checked(&EXPECTED, &keys(&signer), issued(), &mut Taken::default()),
            Ok(&claims)
        );
    }

    /// Verifies: REQ-IDENTITY-339. Technique: partition. Oracle: specification.
    /// Each claim OpenID Connect Back-Channel Logout section 2.4 requires or
    /// forbids.
    #[test]
    fn what_no_logout_token_can_be_is_refused_as_read() {
        let signer = Software::new();
        let as_token = |text: String| {
            let claims: atomos_json::Value = atomos_json::from_str(&text).expect("JSON");
            let jws = atomos_cryptography::jose::sign(
                &signer,
                &atomos_json::Map::new(),
                &crate::json::write(&claims),
            )
            .expect("signed");
            LogoutToken::read(jws.compact().as_bytes())
        };
        assert!(as_token(EXAMPLE.to_owned()).is_ok_and(|token| !token.is_typed()));
        let session_alone = EXAMPLE.replace("\"sub\": \"248289761001\",", "");
        assert!(as_token(session_alone).is_ok());
        let subject_alone =
            EXAMPLE.replace("\"sid\": \"08a5019c-17e1-4977-8f42-65a12843ea02\",", "");
        assert!(as_token(subject_alone).is_ok());
        let neither = EXAMPLE
            .replace("\"sub\": \"248289761001\",", "")
            .replace("\"sid\": \"08a5019c-17e1-4977-8f42-65a12843ea02\",", "");
        assert_eq!(as_token(neither), Err(Error::Unnamed));
        let other_event = EXAMPLE.replace("backchannel-logout", "frontchannel-logout");
        assert_eq!(as_token(other_event), Err(Error::Event));
        let not_an_object = EXAMPLE.replace(": {}", ": true");
        assert_eq!(as_token(not_an_object), Err(Error::Event));
        let nonced = EXAMPLE.replace("\"jti\"", "\"nonce\": \"n\",\n \"jti\"");
        assert_eq!(as_token(nonced), Err(Error::Nonce));
        let null_nonce = EXAMPLE.replace("\"jti\"", "\"nonce\": null,\n \"jti\"");
        assert_eq!(as_token(null_nonce), Err(Error::Nonce));
        // Two nonces, which the claims' reading passes over as unknown,
        // signed as written: a JSON value would keep one of them.
        let twice = EXAMPLE.replace("\"jti\"", "\"nonce\": \"a\", \"nonce\": \"b\",\n \"jti\"");
        let jws =
            atomos_cryptography::jose::sign(&signer, &atomos_json::Map::new(), twice.as_bytes())
                .expect("signed");
        assert_eq!(
            LogoutToken::read(jws.compact().as_bytes()),
            Err(Error::Nonce)
        );
        for member in [
            "\"iss\"",
            "\"aud\"",
            "\"iat\"",
            "\"exp\"",
            "\"jti\"",
            "\"events\"",
        ] {
            let renamed = EXAMPLE.replace(member, "\"other\"");
            assert!(
                matches!(as_token(renamed), Err(Error::Token(_))),
                "{member}"
            );
        }
    }

    /// Verifies: REQ-IDENTITY-339. Technique: partition, boundary, fault-injection. Oracle: specification.
    /// Each check of OpenID Connect Back-Channel Logout section 2.6 failed
    /// alone, and a signature by another key.
    #[test]
    fn a_client_takes_a_logout_token_only_when_every_check_holds() {
        let signer = Software::new();
        let keys = keys(&signer);
        let mut seen = Taken::default();
        let good = LogoutToken::read(token(example(), &signer).as_bytes()).expect("a token");
        assert!(good.checked(&EXPECTED, &keys, issued(), &mut seen).is_ok());
        assert_eq!(
            good.checked(&EXPECTED, &keys, issued(), &mut seen),
            Err(Error::Replayed)
        );
        let stranger = Software::new();
        let forged = LogoutToken::read(token(example(), &stranger).as_bytes()).expect("a token");
        assert_eq!(
            forged.checked(&EXPECTED, &keys, issued(), &mut Taken::default()),
            Err(Error::Signature)
        );
        let other = Expected {
            issuer: "https://other.example.com",
            ..EXPECTED
        };
        assert_eq!(
            good.checked(&other, &keys, issued(), &mut Taken::default()),
            Err(Error::Issuer)
        );
        let elsewhere = Expected {
            client_id: "other",
            ..EXPECTED
        };
        assert_eq!(
            good.checked(&elsewhere, &keys, issued(), &mut Taken::default()),
            Err(Error::Audience)
        );
        let expiry = example().expires;
        assert_eq!(
            good.checked(&EXPECTED, &keys, expiry, &mut Taken::default()),
            Err(Error::Expired)
        );
        // The example expires an hour after its issue: at the bound taken,
        // a second before it refused.
        let early = issued() - SignedDuration::from_secs(1);
        assert_eq!(
            good.checked(&EXPECTED, &keys, early, &mut Taken::default()),
            Err(Error::Distant)
        );
        let shorter = Expected {
            longest: SignedDuration::from_secs(3_599),
            ..EXPECTED
        };
        assert_eq!(
            good.checked(&shorter, &keys, issued(), &mut Taken::default()),
            Err(Error::Distant)
        );
        let mut many = example();
        many.audience = Audience::Many(vec!["a".to_owned(), "s6BhdRkqt3".to_owned()]);
        let audience = LogoutToken::read(token(many, &signer).as_bytes()).expect("a token");
        assert!(
            audience
                .checked(&EXPECTED, &keys, issued(), &mut Taken::default())
                .is_ok()
        );
    }
}
