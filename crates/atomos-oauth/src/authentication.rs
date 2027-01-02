// SPDX-License-Identifier: Apache-2.0

//! A client's authentication at the provider's token, pushed
//! authorisation, device authorisation, introspection and revocation
//! endpoints, by the methods the provider takes (REQ-IDENTITY-174):
//!
//! - `tls_client_auth`: the client's certificate in the TLS handshake (RFC
//!   8705 section 2.1), which the endpoint's own TLS saw;
//! - `private_key_jwt`: a client assertion signed by a key the client
//!   registered (RFC 7523 section 2.2; OpenID Connect Core section 9;
//!   [`crate::assertion`]);
//! - `client_secret_basic` and `client_secret_post`: a secret in the
//!   `Authorization` field or in the form (RFC 6749 section 2.3.1);
//! - `none`: a public client, which names itself alone.
//!
//! A request reads the form's parameters into its [`Credentials`]; the
//! endpoint joins them with what the request's head and its TLS carried
//! ([`Credentials::presented`]), and a request that uses more than one
//! method -- a secret in the field and an assertion in the form -- is
//! refused (RFC 6749 section 2.3). A certificate alone is no second method:
//! a client that signs an assertion may present one too, to have its
//! tokens bound to it (RFC 8705 section 3).

use std::fmt;
use std::str::FromStr;

use atomos_cryptography::base64;

use crate::assertion::Assertion;
use crate::form::Parameters;
use crate::{Bearer, grammar};

/// `client_assertion_type`'s one value (RFC 7523 section 2.2).
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Why a client's authentication is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A client identifier holds a character outside `VSCHAR` (RFC 6749
    /// appendix A.1).
    #[error("the client identifier holds a character outside VSCHAR")]
    Identifier,
    /// A secret is given without the client it is of.
    #[error("a client secret is given without its client identifier")]
    Unnamed,
    /// `client_assertion_type` and `client_assertion` are not given
    /// together, or the type is not RFC 7523's.
    #[error("the client assertion is not given with RFC 7523's type")]
    AssertionType,
    /// The client assertion is no JWT atomos reads.
    #[error("the client assertion is unreadable")]
    Assertion(#[source] crate::assertion::Error),
    /// More than one method is used (RFC 6749 section 2.3).
    #[error("the request authenticates the client by more than one method")]
    Methods,
    /// The identifiers the methods name differ.
    #[error("the request names two clients")]
    Clients,
    /// No client is named at all.
    #[error("the request names no client")]
    Anonymous,
    /// The `Authorization` field is not `Basic` credentials of a form-encoded
    /// identifier and secret (RFC 6749 section 2.3.1; RFC 7617).
    #[error("the Authorization field is no Basic credentials of a client")]
    Basic,
}

impl Error {
    /// The OAuth error code the endpoint answers with (RFC 6749 section
    /// 5.2).
    #[must_use]
    pub const fn code(&self) -> crate::error_response::Code {
        match self {
            Self::Basic | Self::Anonymous | Self::Assertion(_) => {
                crate::error_response::Code::InvalidClient
            }
            _ => crate::error_response::Code::InvalidRequest,
        }
    }
}

/// A method a client authenticates by at the token endpoint, as RFC 7591
/// section 2 and the IANA registry name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// A public client: no authentication.
    None,
    /// A secret in the `Authorization` field.
    ClientSecretBasic,
    /// A secret in the form.
    ClientSecretPost,
    /// A client assertion (RFC 7523; OpenID Connect Core section 9).
    PrivateKeyJwt,
    /// The certificate of a public key infrastructure (RFC 8705 section
    /// 2.1).
    TlsClientAuth,
}

impl Method {
    /// Every method.
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::ClientSecretBasic,
        Self::ClientSecretPost,
        Self::PrivateKeyJwt,
        Self::TlsClientAuth,
    ];

    /// Its name, as metadata writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::TlsClientAuth => "tls_client_auth",
        }
    }
}

/// A word that names no method atomos takes: `client_secret_jwt`,
/// `self_signed_tls_client_auth` among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the method is none of none, client_secret_basic, client_secret_post, private_key_jwt and tls_client_auth"
)]
pub struct Unknown;

impl FromStr for Method {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|method| method.word() == word)
            .ok_or(Unknown)
    }
}

impl serde::Serialize for Method {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

impl<'de> serde::Deserialize<'de> for Method {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        word.parse().map_err(serde::de::Error::custom)
    }
}

/// The client authentication parameters a form holds (RFC 6749 section
/// 2.3.1; RFC 7523 section 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Credentials {
    /// `client_id`.
    pub client_id: Option<String>,
    /// `client_secret`.
    pub secret: Option<Bearer>,
    /// `client_assertion`, of `client_assertion_type` RFC 7523's.
    pub assertion: Option<Assertion>,
}

impl Credentials {
    /// The credentials `form` holds.
    pub(crate) fn from_form(form: &Parameters) -> Result<Self, Error> {
        let client_id = form.value("client_id").map(identifier).transpose()?;
        let secret = form.value("client_secret").map(Bearer::from);
        if secret.is_some() && client_id.is_none() {
            return Err(Error::Unnamed);
        }
        let assertion = match (
            form.value("client_assertion_type"),
            form.value("client_assertion"),
        ) {
            (None, None) => None,
            (Some(ASSERTION_TYPE), Some(assertion)) => {
                Some(Assertion::read(assertion.as_bytes()).map_err(Error::Assertion)?)
            }
            _ => return Err(Error::AssertionType),
        };
        Ok(Self {
            client_id,
            secret,
            assertion,
        })
    }

    /// The credentials written into `form`.
    pub(crate) fn write(&self, form: &mut Parameters) {
        form.set_some("client_id", self.client_id.clone());
        form.set_some("client_secret", self.secret.as_ref().map(Bearer::text));
        if let Some(assertion) = &self.assertion {
            form.set("client_assertion_type", ASSERTION_TYPE);
            form.set("client_assertion", assertion.compact());
        }
    }

    /// The one method the request authenticates by: these credentials, the
    /// `Basic` credentials its `Authorization` field carried, and whether
    /// its TLS handshake presented a client certificate.
    ///
    /// # Errors
    ///
    /// [`Error::Methods`] for more than one method, [`Error::Clients`]
    /// where they name two clients, [`Error::Anonymous`] where none names a
    /// client.
    pub fn presented(self, basic: Option<Basic>, certificate: bool) -> Result<Presented, Error> {
        let named = |client_id: &str| match &self.client_id {
            Some(given) if given != client_id => Err(Error::Clients),
            _ => Ok(()),
        };
        match (basic, self.secret.clone(), self.assertion.clone()) {
            (Some(basic), None, None) => {
                named(&basic.client_id)?;
                Ok(Presented::SecretBasic(basic))
            }
            (None, Some(secret), None) => Ok(Presented::SecretPost {
                client_id: self.client_id.clone().ok_or(Error::Unnamed)?,
                secret,
            }),
            (None, None, Some(assertion)) => {
                named(&assertion.claims().subject)?;
                Ok(Presented::PrivateKeyJwt(Box::new(assertion)))
            }
            (None, None, None) => {
                let client_id = self.client_id.ok_or(Error::Anonymous)?;
                Ok(if certificate {
                    Presented::TlsClientAuth { client_id }
                } else {
                    Presented::None { client_id }
                })
            }
            _ => Err(Error::Methods),
        }
    }
}

/// `text` as a client identifier: `VSCHAR` alone.
pub(crate) fn identifier(text: &str) -> Result<String, Error> {
    if grammar::visible(text) {
        Ok(text.to_owned())
    } else {
        Err(Error::Identifier)
    }
}

/// A client's identifier and secret in an `Authorization` field, `Basic`
/// and the base64 of the two, each form-encoded, a `:` between (RFC 6749
/// section 2.3.1; RFC 7617 section 2).
#[derive(Clone, PartialEq, Eq)]
pub struct Basic {
    /// The client's identifier.
    pub client_id: String,
    /// Its secret.
    pub secret: Bearer,
}

impl Basic {
    /// The credentials an `Authorization` field's value holds.
    ///
    /// # Errors
    ///
    /// [`Error::Basic`] where it holds none of a client.
    pub fn read(field: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(field).map_err(|_| Error::Basic)?;
        let (scheme, credentials) = text.split_once(' ').ok_or(Error::Basic)?;
        if !scheme.eq_ignore_ascii_case("Basic") {
            return Err(Error::Basic);
        }
        let decoded = base64::decode(credentials).map_err(|_| Error::Basic)?;
        let (identifier, secret) = decoded
            .iter()
            .position(|&byte| byte == b':')
            .map(|colon| decoded.split_at(colon))
            .ok_or(Error::Basic)?;
        // Each half is form-encoded (RFC 6749 section 2.3.1), so neither
        // holds a raw `&` or `=`, which would read as a parameter's edge.
        let secret = &secret[1..];
        if [identifier, secret]
            .iter()
            .any(|half| half.iter().any(|&byte| byte == b'&' || byte == b'='))
        {
            return Err(Error::Basic);
        }
        let identifier =
            Parameters::read(&[b"i=", identifier].concat()).map_err(|_| Error::Basic)?;
        let secret = Parameters::read(&[b"s=", secret].concat()).map_err(|_| Error::Basic)?;
        let client_id = identifier.value("i").ok_or(Error::Basic)?;
        Ok(Self {
            client_id: self::identifier(client_id)?,
            secret: Bearer::from(secret.value("s").ok_or(Error::Basic)?),
        })
    }

    /// The `Authorization` field's value that carries them.
    #[must_use]
    pub fn write(&self) -> String {
        let mut identifier = Parameters::default();
        identifier.set("i", self.client_id.clone());
        let mut secret = Parameters::default();
        secret.set("s", self.secret.text());
        let (identifier, secret) = (identifier.write(), secret.write());
        let pair = format!(
            "{}:{}",
            identifier.trim_start_matches("i="),
            secret.trim_start_matches("s=")
        );
        format!("Basic {}", base64::encode(pair.as_bytes()))
    }
}

impl fmt::Debug for Basic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Basic")
            .field("client_id", &self.client_id)
            .field("secret", &self.secret)
            .finish()
    }
}

/// How a request authenticated its client: the one method it used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presented {
    /// A public client, named.
    None {
        /// The client's identifier.
        client_id: String,
    },
    /// A secret in the `Authorization` field.
    SecretBasic(Basic),
    /// A secret in the form.
    SecretPost {
        /// The client's identifier.
        client_id: String,
        /// Its secret.
        secret: Bearer,
    },
    /// A client assertion, still to be checked ([`Assertion::checked`]).
    PrivateKeyJwt(Box<Assertion>),
    /// The TLS handshake's client certificate, still to be held to what
    /// the client registered.
    TlsClientAuth {
        /// The client's identifier.
        client_id: String,
    },
}

impl Presented {
    /// The client it names.
    #[must_use]
    pub fn client_id(&self) -> &str {
        match self {
            Self::None { client_id }
            | Self::SecretPost { client_id, .. }
            | Self::TlsClientAuth { client_id } => client_id,
            Self::SecretBasic(basic) => &basic.client_id,
            Self::PrivateKeyJwt(assertion) => &assertion.claims().subject,
        }
    }

    /// The method it used, which the client must have registered.
    #[must_use]
    pub const fn method(&self) -> Method {
        match self {
            Self::None { .. } => Method::None,
            Self::SecretBasic(_) => Method::ClientSecretBasic,
            Self::SecretPost { .. } => Method::ClientSecretPost,
            Self::PrivateKeyJwt(_) => Method::PrivateKeyJwt,
            Self::TlsClientAuth { .. } => Method::TlsClientAuth,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Basic, Credentials, Error, Method, Presented, Unknown};
    use crate::Bearer;
    use crate::form::Parameters;

    /// RFC 6749 section 4.1.3's `Authorization` field.
    const FIELD: &str = "Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW";

    /// The credentials `form` holds.
    fn credentials(form: &str) -> Result<Credentials, Error> {
        Credentials::from_form(&Parameters::read(form.as_bytes()).expect("a form"))
    }

    /// RFC 9126 section 2.1's client assertion, whose subject is
    /// `CLIENT1234`, as a form's parameters carry it.
    const ASSERTED: &str = "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=eyJraWQiOiI0MiIsImFsZyI6IkVTMjU2In0.eyJpc3MiOiJDTElFTlQxMjM0Iiwic3ViIjoiQ0xJRU5UMTIzNCIsImF1ZCI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tIiwiZXhwIjoxNjI1ODY4ODc4fQ.Igw8QrpAWRNPDGoWGRmJumLBMwbLjeIYwqWUu-ywgvvufl_0sQJftNs3bzjIrP0BV9rRG-3eI1Ksh0kQ1CwvzA";

    /// Verifies: REQ-IDENTITY-174. Technique: partition. Oracle: specification, relation.
    /// RFC 6749 sections 2.3.1 and 4.1.3's credentials read and written back.
    #[test]
    fn rfc_6749_s_basic_credentials_read_and_write_back() {
        let basic = Basic::read(FIELD.as_bytes()).expect("credentials");
        assert_eq!(basic.client_id, "s6BhdRkqt3");
        assert_eq!(basic.secret.text(), "gX1fBat3bV");
        assert_eq!(basic.write(), FIELD);
        assert_eq!(
            Basic::read(b"basic czZCaGRSa3F0MzpnWDFmQmF0M2JW"),
            Ok(basic.clone())
        );
        assert!(!format!("{basic:?}").contains("gX1fBat3bV"));
        // The identifier and the secret are form-encoded inside: a `:` of
        // the secret is escaped, a `%3A` of the identifier decoded.
        let colon = Basic {
            client_id: "a:b".to_owned(),
            secret: Bearer::from("c:d e"),
        };
        assert_eq!(Basic::read(colon.write().as_bytes()), Ok(colon));
        for refused in [
            "Bearer czZCaGRSa3F0MzpnWDFmQmF0M2JW",
            "Basic",
            "Basic !!!",
            "Basic YWJj",
            "Basic OmFiYw==",
            "Basic YTpiJQ==",
            // A raw `&` or `=` in either half, which form-encoding escapes.
            "Basic YzphYmMmeA==",
            "Basic YSZpPWI6cw==",
            "Basic YzphPWI=",
        ] {
            assert_eq!(
                Basic::read(refused.as_bytes()),
                Err(Error::Basic),
                "{refused}"
            );
        }
        assert_eq!(Basic::read(b"Basic \xff"), Err(Error::Basic));
    }

    /// Verifies: REQ-IDENTITY-174. Technique: decision-table. Oracle: specification.
    /// The methods a request carries, as RFC 6749 section 2.3 and RFC 8705
    /// sections 2 and 3 admit them.
    #[test]
    fn a_request_authenticates_by_one_method() {
        let basic = || Some(Basic::read(FIELD.as_bytes()).expect("credentials"));
        let public = credentials("client_id=c1").expect("credentials");
        assert_eq!(
            public.clone().presented(None, false),
            Ok(Presented::None {
                client_id: "c1".to_owned()
            })
        );
        assert_eq!(
            public
                .clone()
                .presented(None, false)
                .map(|presented| presented.method()),
            Ok(Method::None)
        );
        let certificate = public.clone().presented(None, true).expect("a certificate");
        assert_eq!(certificate.method(), Method::TlsClientAuth);
        assert_eq!(certificate.client_id(), "c1");
        let post = credentials("client_id=c1&client_secret=s").expect("credentials");
        let presented = post.clone().presented(None, true).expect("a secret");
        assert_eq!(
            (presented.method(), presented.client_id()),
            (Method::ClientSecretPost, "c1")
        );
        assert_eq!(post.presented(basic(), false), Err(Error::Methods));
        let field = Credentials::default()
            .presented(basic(), false)
            .expect("basic");
        assert_eq!(
            (field.method(), field.client_id()),
            (Method::ClientSecretBasic, "s6BhdRkqt3")
        );
        assert_eq!(public.presented(basic(), false), Err(Error::Clients));
        assert!(
            credentials("client_id=s6BhdRkqt3")
                .expect("credentials")
                .presented(basic(), false)
                .is_ok()
        );
        assert_eq!(
            Credentials::default().presented(None, true),
            Err(Error::Anonymous)
        );
        // An assertion names its client by its subject (RFC 7523 section
        // 3), which a `client_id` beside it must not contradict.
        let asserted =
            credentials(&format!("client_id=CLIENT1234&{ASSERTED}")).expect("credentials");
        let presented = asserted
            .clone()
            .presented(None, false)
            .expect("an assertion");
        assert_eq!(
            (presented.method(), presented.client_id()),
            (Method::PrivateKeyJwt, "CLIENT1234")
        );
        assert_eq!(asserted.presented(basic(), false), Err(Error::Methods));
        let other = credentials(&format!("client_id=other&{ASSERTED}")).expect("credentials");
        assert_eq!(other.presented(None, false), Err(Error::Clients));
        assert_eq!(credentials("client_secret=s"), Err(Error::Unnamed));
        assert_eq!(credentials("client_id=a%0Ab"), Err(Error::Identifier));
        assert_eq!(
            credentials("client_assertion=a.b.c"),
            Err(Error::AssertionType)
        );
        assert_eq!(
            credentials("client_assertion_type=urn%3Aother&client_assertion=a.b.c"),
            Err(Error::AssertionType)
        );
        assert!(matches!(
            credentials(
                "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=x"
            ),
            Err(Error::Assertion(_))
        ));
        assert_eq!(
            Error::Basic.code(),
            crate::error_response::Code::InvalidClient
        );
        assert_eq!(
            Error::Methods.code(),
            crate::error_response::Code::InvalidRequest
        );
    }

    /// Verifies: REQ-IDENTITY-174. Technique: partition. Oracle: specification.
    /// Each method, and words of none (IANA's OAuth Token Endpoint
    /// Authentication Methods).
    #[test]
    fn each_method_is_its_registered_word() {
        for method in Method::ALL {
            assert_eq!(method.word().parse::<Method>(), Ok(method));
        }
        for refused in [
            "client_secret_jwt",
            "self_signed_tls_client_auth",
            "None",
            "",
        ] {
            assert_eq!(refused.parse::<Method>(), Err(Unknown));
        }
        let read: Method = atomos_json::from_str("\"private_key_jwt\"").expect("JSON");
        assert_eq!(read, Method::PrivateKeyJwt);
        assert_eq!(
            atomos_json::to_string(&read).expect("written"),
            "\"private_key_jwt\""
        );
        assert!(atomos_json::from_str::<Method>("\"client_secret_jwt\"").is_err());
    }
}
