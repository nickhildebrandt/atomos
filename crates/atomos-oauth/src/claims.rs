// SPDX-License-Identifier: Apache-2.0

//! What every JSON Web Token this crate reads shares (RFC 7519): the
//! compact serialisation alone (section 7.2), a signature by an algorithm
//! of the policy's (`atomos_cryptography::jose`, whose closed list cannot
//! name `none`), the explicit type its header may give (RFC 8725 section
//! 3.11), an audience of one value or many (section 4.1.3), and a time as
//! a whole number of seconds since the epoch (section 2, `NumericDate`;
//! a fraction of a second, which no token of atomos's carries, is
//! refused).

use atomos_cryptography::jose::{self, Header, Jws, Signer};
use jiff::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::json::{self, Malformed};

/// Why a JWT is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is not in the compact serialisation: a JSON object.
    #[error("the JWT is not in the compact serialisation")]
    Compact,
    /// Its JWS is malformed, or its header names no algorithm of the
    /// policy's, or `crit`.
    #[error("the JWT's signature is unreadable")]
    Jws(#[source] jose::Error),
    /// Its header gives a `typ` that is no string.
    #[error("the JWT's type is no string")]
    Type(#[source] Malformed),
    /// Its claims are no JSON object of the claims this token holds.
    #[error("the JWT's claims are unreadable")]
    Claims(#[source] Malformed),
}

/// Why a JWT could not be signed.
#[derive(Debug, thiserror::Error)]
#[error("the JWT could not be signed")]
pub struct Unsigned(#[source] pub jose::Unsigned);

/// A JWT as read: its JWS, the header's registered members, its explicit
/// type where it gives one, and its claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token<C> {
    /// The JWS, as sent.
    pub jws: Jws,
    /// The header's members JOSE defines.
    pub header: Header,
    /// `typ`.
    pub kind: Option<String>,
    /// The claims.
    pub claims: C,
}

/// The header members a token of this crate writes besides `alg`, and
/// reads besides those JOSE defines.
#[derive(Serialize, Deserialize)]
struct Typed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", skip_deserializing)]
    kid: Option<String>,
}

/// `input` read as a JWT whose claims are a `C`, `what` naming them.
pub(crate) fn read<C: DeserializeOwned>(
    what: &'static str,
    input: &[u8],
) -> Result<Token<C>, Error> {
    if input.trim_ascii_start().starts_with(b"{") {
        return Err(Error::Compact);
    }
    let jws = Jws::read(input).map_err(Error::Jws)?;
    let header = jws.header().map_err(Error::Jws)?;
    let typed: Typed = json::read("a JWT's header", &jws.header_bytes().map_err(Error::Jws)?)
        .map_err(Error::Type)?;
    let claims =
        json::read(what, &jws.payload_bytes().map_err(Error::Jws)?).map_err(Error::Claims)?;
    Ok(Token {
        jws,
        header,
        kind: typed.typ,
        claims,
    })
}

/// `claims` signed by `signer` as a JWT of the explicit type `kind`, its
/// header naming the key by `key_id` where one is given.
pub(crate) fn sign<C: Serialize>(
    signer: &dyn Signer,
    kind: &str,
    key_id: Option<&str>,
    claims: C,
) -> Result<Token<C>, Unsigned> {
    let typed = Typed {
        typ: Some(kind.to_owned()),
        kid: key_id.map(str::to_owned),
    };
    let jws = jose::sign(signer, &typed, &json::write(&claims)).map_err(Unsigned)?;
    Ok(Token {
        jws,
        header: Header {
            algorithm: signer.key().algorithm(),
            key: None,
            key_id: key_id.map(str::to_owned),
        },
        kind: Some(kind.to_owned()),
        claims,
    })
}

/// Whether `token` is signed by one of `keys`: the key its `kid` names, or
/// where it names none, any of the set.
pub(crate) fn signed_by<C>(token: &Token<C>, keys: &jose::JwkSet) -> bool {
    match &token.header.key_id {
        Some(id) => keys.find(id).is_some_and(|key| token.jws.verified_by(key)),
        None => keys
            .keys()
            .iter()
            .any(|identified| token.jws.verified_by(&identified.key)),
    }
}

/// An audience (RFC 7519 section 4.1.3): one value, or a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// One value, written as a string.
    One(String),
    /// A list, written as an array.
    Many(Vec<String>),
}

impl Audience {
    /// Its values.
    pub fn values(&self) -> impl Iterator<Item = &str> {
        let values: &[String] = match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        };
        values.iter().map(String::as_str)
    }

    /// Whether `value` is one of its values, by simple string comparison.
    #[must_use]
    pub fn contains(&self, value: &str) -> bool {
        self.values().any(|given| given == value)
    }

    /// Whether `value` is its sole value, as a string or a list of one.
    #[must_use]
    pub fn is_sole(&self, value: &str) -> bool {
        let mut values = self.values();
        values.next() == Some(value) && values.next().is_none()
    }
}

impl Serialize for Audience {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::One(value) => serializer.serialize_str(value),
            Self::Many(values) => values.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Audience {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The audience's two forms.
        struct Forms;

        impl<'de> serde::de::Visitor<'de> for Forms {
            type Value = Audience;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string or a list of strings")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Audience, E> {
                Ok(Audience::One(value.to_owned()))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut list: A,
            ) -> Result<Audience, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = list.next_element::<String>()? {
                    values.push(value);
                }
                Ok(Audience::Many(values))
            }
        }

        deserializer.deserialize_any(Forms)
    }
}

/// A `NumericDate`, read and written as whole seconds.
pub(crate) mod numeric_date {
    use jiff::Timestamp;
    use serde::{Deserialize, Deserializer, Serializer};

    /// `instant` written as seconds since the epoch.
    pub(crate) fn serialize<S: Serializer>(
        instant: &Timestamp,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(instant.as_second())
    }

    /// Seconds since the epoch read as an instant jiff can hold.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Timestamp, D::Error> {
        let seconds = i64::deserialize(deserializer)?;
        Timestamp::from_second(seconds)
            .map_err(|_| serde::de::Error::custom("an instant outside the calendar"))
    }

    /// An optional `NumericDate`: a member that is there must hold one.
    pub(crate) mod optional {
        use jiff::Timestamp;
        use serde::{Deserializer, Serialize, Serializer};

        /// `instant` written as seconds since the epoch, where there is one.
        #[expect(
            clippy::ref_option,
            reason = "serde's `with` hands the field's own type by reference"
        )]
        pub(crate) fn serialize<S: Serializer>(
            instant: &Option<Timestamp>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            instant.map(Timestamp::as_second).serialize(serializer)
        }

        /// A member that is there, read as an instant.
        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Timestamp>, D::Error> {
            super::deserialize(deserializer).map(Some)
        }
    }
}

/// Whether `instant` has passed at `now`: an expiry reached is passed (RFC
/// 7519 section 4.1.4, "on or after").
pub(crate) fn passed(instant: Timestamp, now: Timestamp) -> bool {
    now >= instant
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::{Audience, Error, numeric_date, read};

    /// A claim set of one time and one audience.
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Timed {
        #[serde(with = "numeric_date")]
        exp: jiff::Timestamp,
        #[serde(
            default,
            with = "numeric_date::optional",
            skip_serializing_if = "Option::is_none"
        )]
        iat: Option<jiff::Timestamp>,
        aud: Audience,
    }

    /// Verifies: REQ-IDENTITY-338, REQ-IDENTITY-339. Technique: partition. Oracle: specification.
    /// A token by its form (RFC 7519 sections 2 and 4.1.3).
    #[test]
    fn an_audience_is_one_value_or_a_list_and_a_time_whole_seconds() {
        let one: Timed =
            atomos_json::from_str("{\"exp\":1300819380,\"aud\":\"a\"}").expect("claims");
        assert_eq!(one.aud, Audience::One("a".to_owned()));
        assert!(one.aud.is_sole("a") && one.aud.contains("a"));
        assert_eq!(one.exp.as_second(), 1_300_819_380);
        assert_eq!(
            atomos_json::to_string(&one).expect("written"),
            "{\"exp\":1300819380,\"aud\":\"a\"}"
        );
        let many: Timed =
            atomos_json::from_str("{\"exp\":0,\"iat\":5,\"aud\":[\"a\",\"b\"]}").expect("claims");
        assert!(!many.aud.is_sole("a") && many.aud.contains("b"));
        assert_eq!(many.iat.map(jiff::Timestamp::as_second), Some(5));
        assert!(Audience::Many(vec!["a".to_owned()]).is_sole("a"));
        assert!(!Audience::Many(Vec::new()).is_sole("a"));
        for refused in [
            "{\"exp\":1.5,\"aud\":\"a\"}",
            "{\"exp\":\"1\",\"aud\":\"a\"}",
            "{\"exp\":1,\"aud\":1}",
            "{\"exp\":1,\"aud\":[1]}",
            "{\"exp\":1,\"iat\":null,\"aud\":\"a\"}",
            "{\"exp\":9223372036854775807,\"aud\":\"a\"}",
        ] {
            assert!(
                atomos_json::from_str::<Timed>(refused).is_err(),
                "{refused}"
            );
        }
    }

    /// Verifies: REQ-IDENTITY-338, REQ-IDENTITY-339. Technique: partition. Oracle: specification.
    /// RFC 7519 section 7.2; RFC 7515 section 4.1.1.
    #[test]
    fn a_jwt_is_compact_and_signed_by_an_algorithm_of_the_policy() {
        assert_eq!(
            read::<Timed>("a token", b" {\"protected\":\"\"}"),
            Err(Error::Compact)
        );
        // RFC 7519 section 6.1's unsecured JWT, `alg` `none`.
        let unsecured = b"eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.";
        assert!(matches!(
            read::<Timed>("a token", unsecured),
            Err(Error::Jws(_))
        ));
        assert!(matches!(
            read::<Timed>("a token", b"a.b"),
            Err(Error::Jws(_))
        ));
    }
}
