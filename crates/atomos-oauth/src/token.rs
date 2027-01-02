// SPDX-License-Identifier: Apache-2.0

//! The token endpoint's messages (RFC 6749 sections 4.1.3, 4.4.2, 5 and 6;
//! RFC 8628 section 3.4): a request by one of four grants, the client's
//! authentication beside it, and the tokens it is answered with.
//!
//! The grants are those RFC 9700 leaves: the authorisation code, always
//! with PKCE's verifier; the refresh token; the device code; and the
//! client's own credentials. The password grant and every other have no
//! value ([`GrantType`]), refused as `unsupported_grant_type`. An access
//! token is of the type `Bearer` alone (RFC 6750): a client may not use a
//! token of a type it does not understand (RFC 6749 section 7.1), so a
//! response of another is refused where it is read.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::authentication::{self, Credentials};
use crate::error_response::Code;
use crate::form::{self, Parameters};
use crate::json::{self, Malformed};
use crate::pkce::{self, Verifier};
use crate::scope::{self, Scope};
use crate::{Bearer, grammar};

/// Why a token request or response is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no form of parameters given once.
    #[error("the parameters are unreadable")]
    Form(#[source] form::Error),
    /// A parameter it needs is missing: its name.
    #[error("the parameter `{0}` is missing")]
    Missing(&'static str),
    /// A parameter holds a value outside its grammar: its name.
    #[error("the parameter `{0}` holds no value of its grammar")]
    Value(&'static str),
    /// The grant type is none of the four.
    #[error("the grant type is not taken")]
    GrantType,
    /// The PKCE verifier is refused.
    #[error("the code verifier is refused")]
    Pkce(#[source] pkce::Error),
    /// The scope is malformed.
    #[error("the scope is malformed")]
    Scope(#[source] scope::Error),
    /// The client's authentication is refused.
    #[error("the client's authentication is refused")]
    Authentication(#[source] authentication::Error),
    /// The response is no JSON object of a token response.
    #[error("the token response is unreadable")]
    Json(#[source] Malformed),
    /// The response's token is of another type than `Bearer`.
    #[error("the access token is of another type than Bearer")]
    TokenType,
}

impl Error {
    /// The OAuth error code the provider answers a refused request with.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::GrantType => Code::UnsupportedGrantType,
            Self::Scope(_) => Code::InvalidScope,
            Self::Authentication(refused) => refused.code(),
            _ => Code::InvalidRequest,
        }
    }
}

/// A grant type a client may use and register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GrantType {
    /// The authorisation code (RFC 6749 section 4.1).
    AuthorisationCode,
    /// The refresh token (RFC 6749 section 6).
    RefreshToken,
    /// The device code (RFC 8628 section 3.4).
    DeviceCode,
    /// The client's own credentials (RFC 6749 section 4.4).
    ClientCredentials,
}

impl GrantType {
    /// Every grant type.
    pub const ALL: [Self; 4] = [
        Self::AuthorisationCode,
        Self::RefreshToken,
        Self::DeviceCode,
        Self::ClientCredentials,
    ];

    /// Its name, as `grant_type` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AuthorisationCode => "authorization_code",
            Self::RefreshToken => "refresh_token",
            Self::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
            Self::ClientCredentials => "client_credentials",
        }
    }
}

impl FromStr for GrantType {
    type Err = Error;

    fn from_str(word: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|grant| grant.word() == word)
            .ok_or(Error::GrantType)
    }
}

impl Serialize for GrantType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

impl<'de> Deserialize<'de> for GrantType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        word.parse().map_err(serde::de::Error::custom)
    }
}

/// A grant, with what it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Grant {
    /// The authorisation code and PKCE's verifier of its request.
    AuthorisationCode {
        /// `code`.
        code: Bearer,
        /// `redirect_uri`, the authorisation request's where it named one.
        redirect_uri: Option<String>,
        /// `code_verifier`.
        verifier: Verifier,
    },
    /// A refresh token.
    RefreshToken {
        /// `refresh_token`.
        refresh_token: Bearer,
        /// `scope`: no wider than first granted.
        scope: Option<Scope>,
    },
    /// A device code.
    DeviceCode {
        /// `device_code`.
        device_code: Bearer,
    },
    /// The client's own credentials.
    ClientCredentials {
        /// `scope`.
        scope: Option<Scope>,
    },
}

impl Grant {
    /// Its type.
    #[must_use]
    pub const fn kind(&self) -> GrantType {
        match self {
            Self::AuthorisationCode { .. } => GrantType::AuthorisationCode,
            Self::RefreshToken { .. } => GrantType::RefreshToken,
            Self::DeviceCode { .. } => GrantType::DeviceCode,
            Self::ClientCredentials { .. } => GrantType::ClientCredentials,
        }
    }
}

/// A token request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The grant.
    pub grant: Grant,
    /// The client's authentication, as the form holds it.
    pub credentials: Credentials,
}

/// The value of `name` in `form`, held to `VSCHAR`, as a bearer value.
fn bearer(form: &Parameters, name: &'static str) -> Result<Bearer, Error> {
    let value = form.value(name).ok_or(Error::Missing(name))?;
    if grammar::visible(value) {
        Ok(Bearer::from(value))
    } else {
        Err(Error::Value(name))
    }
}

/// The scope `form` names, where it names one.
fn scope(form: &Parameters) -> Result<Option<Scope>, Error> {
    form.value("scope")
        .map(Scope::read)
        .transpose()
        .map_err(Error::Scope)
}

impl Request {
    /// The request the form body `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error`] where it holds none the provider takes.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let form = Parameters::read(body).map_err(Error::Form)?;
        let kind: GrantType = form
            .value("grant_type")
            .ok_or(Error::Missing("grant_type"))?
            .parse()?;
        let grant = match kind {
            GrantType::AuthorisationCode => Grant::AuthorisationCode {
                code: bearer(&form, "code")?,
                redirect_uri: form.value("redirect_uri").map(str::to_owned),
                verifier: form
                    .value("code_verifier")
                    .ok_or(Error::Missing("code_verifier"))
                    .and_then(|verifier| Verifier::read(verifier).map_err(Error::Pkce))?,
            },
            GrantType::RefreshToken => Grant::RefreshToken {
                refresh_token: bearer(&form, "refresh_token")?,
                scope: scope(&form)?,
            },
            GrantType::DeviceCode => Grant::DeviceCode {
                device_code: bearer(&form, "device_code")?,
            },
            GrantType::ClientCredentials => Grant::ClientCredentials {
                scope: scope(&form)?,
            },
        };
        Ok(Self {
            grant,
            credentials: Credentials::from_form(&form).map_err(Error::Authentication)?,
        })
    }

    /// The request as a form body.
    #[must_use]
    pub fn write(&self) -> String {
        let mut form = Parameters::default();
        form.set("grant_type", self.grant.kind().word());
        match &self.grant {
            Grant::AuthorisationCode {
                code,
                redirect_uri,
                verifier,
            } => {
                form.set("code", code.text());
                form.set_some("redirect_uri", redirect_uri.clone());
                form.set("code_verifier", verifier.text());
            }
            Grant::RefreshToken {
                refresh_token,
                scope,
            } => {
                form.set("refresh_token", refresh_token.text());
                form.set_some("scope", scope.as_ref().map(Scope::to_string));
            }
            Grant::DeviceCode { device_code } => form.set("device_code", device_code.text()),
            Grant::ClientCredentials { scope } => {
                form.set_some("scope", scope.as_ref().map(Scope::to_string));
            }
        }
        self.credentials.write(&mut form);
        form.write()
    }
}

/// `token_type_hint`'s values (RFC 7009 section 2.1; RFC 7662 section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Hint {
    /// An access token.
    AccessToken,
    /// A refresh token.
    RefreshToken,
}

impl Hint {
    /// Its name, as `token_type_hint` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AccessToken => "access_token",
            Self::RefreshToken => "refresh_token",
        }
    }

    /// The hint `form` gives: a hint of another value is none, since the
    /// provider searches every kind of token for it then (RFC 7009 section
    /// 2.1).
    pub(crate) fn from_form(form: &Parameters) -> Option<Self> {
        [Self::AccessToken, Self::RefreshToken]
            .into_iter()
            .find(|hint| form.value("token_type_hint") == Some(hint.word()))
    }
}

/// A successful token response (RFC 6749 section 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// `access_token`, of the type `Bearer`.
    pub access_token: Bearer,
    /// `expires_in`, in seconds.
    pub expires_in: Option<u64>,
    /// `refresh_token`.
    pub refresh_token: Option<Bearer>,
    /// `scope`, where it is not the one asked.
    pub scope: Option<Scope>,
    /// `id_token`, a JWT of OpenID Connect's, held as a bearer value:
    /// whoever holds it reads the person's claims, and may present it
    /// where an ID token is taken as a hint.
    pub id_token: Option<Bearer>,
}

/// The response as its JSON is.
#[derive(Serialize, Deserialize)]
struct Written {
    access_token: Bearer,
    token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_token: Option<Bearer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id_token: Option<Bearer>,
}

impl Response {
    /// The response `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] where it is none, [`Error::TokenType`] where its
    /// token is not `Bearer` (the type's name read in any case, RFC 6749
    /// section 5.1).
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let written: Written = json::read("a token response", body).map_err(Error::Json)?;
        if !written.token_type.eq_ignore_ascii_case("Bearer") {
            return Err(Error::TokenType);
        }
        Ok(Self {
            access_token: written.access_token,
            expires_in: written.expires_in,
            refresh_token: written.refresh_token,
            scope: written.scope,
            id_token: written.id_token,
        })
    }

    /// The response as JSON.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        json::write(&Written {
            access_token: self.access_token.clone(),
            token_type: "Bearer".to_owned(),
            expires_in: self.expires_in,
            refresh_token: self.refresh_token.clone(),
            scope: self.scope.clone(),
            id_token: self.id_token.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Grant, GrantType, Hint, Request, Response};
    use crate::Bearer;
    use crate::error_response::Code;
    use crate::form::Parameters;
    use crate::pkce;

    /// RFC 7636 appendix B's verifier.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification, relation.
    /// RFC 6749 sections 4.1.3 with RFC 7636 appendix B's verifier, 4.4.2 and
    /// 6, RFC 8628 section 3.4 and RFC 10070 section 4.1's form read and
    /// written back.
    #[test]
    fn the_rfcs_token_requests_read_and_write_back() {
        let code = format!(
            "grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA\
             &redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb&code_verifier={VERIFIER}"
        );
        let read = Request::read(code.as_bytes()).expect("RFC 6749's request");
        let Grant::AuthorisationCode {
            code,
            redirect_uri,
            verifier,
        } = &read.grant
        else {
            panic!("another grant");
        };
        assert_eq!(code, &Bearer::from("SplxlOBeZQQYbYS6WxSbIA"));
        assert_eq!(
            redirect_uri.as_deref(),
            Some("https://client.example.com/cb")
        );
        assert_eq!(verifier.text(), VERIFIER);
        assert_eq!(Request::read(read.write().as_bytes()), Ok(read));
        for (body, kind) in [
            (
                "grant_type=client_credentials",
                GrantType::ClientCredentials,
            ),
            (
                "grant_type=refresh_token&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA",
                GrantType::RefreshToken,
            ),
            (
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code\
                 &device_code=GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS&client_id=1406020730",
                GrantType::DeviceCode,
            ),
            (
                "grant_type=client_credentials&scope=a%20b",
                GrantType::ClientCredentials,
            ),
            (
                "grant_type=refresh_token&refresh_token=t&scope=a",
                GrantType::RefreshToken,
            ),
        ] {
            let read = Request::read(body.as_bytes()).expect("a request");
            assert_eq!(read.grant.kind(), kind);
            assert_eq!(Request::read(read.write().as_bytes()), Ok(read));
        }
        for kind in GrantType::ALL {
            assert_eq!(kind.word().parse::<GrantType>(), Ok(kind));
            let json = atomos_json::to_string(&kind).expect("written");
            assert_eq!(
                atomos_json::from_str::<GrantType>(&json).expect("read"),
                kind
            );
        }
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification.
    /// RFC 9700 sections 2.1.1 and 2.4; RFC 7636 section 4.5; RFC 6749 section
    /// 5.2.
    #[test]
    fn a_refused_grant_and_a_missing_verifier_are_refused() {
        for (body, why) in [
            (
                "grant_type=password&username=johndoe&password=A3ddj3w",
                Error::GrantType,
            ),
            ("grant_type=implicit", Error::GrantType),
            ("code=x", Error::Missing("grant_type")),
            (
                "grant_type=authorization_code&code=x",
                Error::Missing("code_verifier"),
            ),
            (
                "grant_type=authorization_code&code_verifier=x",
                Error::Missing("code"),
            ),
            (
                "grant_type=authorization_code&code=x&code_verifier=short",
                Error::Pkce(pkce::Error::Length(5)),
            ),
            ("grant_type=refresh_token", Error::Missing("refresh_token")),
            (
                "grant_type=refresh_token&refresh_token=%0A",
                Error::Value("refresh_token"),
            ),
            (
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
                Error::Missing("device_code"),
            ),
            (
                "grant_type=client_credentials&scope=%22",
                Error::Scope(crate::scope::Error::Token(0)),
            ),
            (
                "grant_type=client_credentials&client_secret=s",
                Error::Authentication(crate::authentication::Error::Unnamed),
            ),
        ] {
            assert_eq!(Request::read(body.as_bytes()), Err(why), "{body}");
        }
        assert!(matches!(Request::read(b"a=1&a=1"), Err(Error::Form(_))));
        assert_eq!(Error::GrantType.code(), Code::UnsupportedGrantType);
        assert_eq!(
            Error::Scope(crate::scope::Error::Empty).code(),
            Code::InvalidScope
        );
        assert_eq!(
            Error::Authentication(crate::authentication::Error::Basic).code(),
            Code::InvalidClient
        );
        assert_eq!(Error::Missing("code").code(), Code::InvalidRequest);
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification, relation.
    /// RFC 6749 sections 5.1 and 7.1's response read and written back, by token
    /// type (RFC 6750 section 4).
    #[test]
    fn a_token_response_is_of_bearer_tokens_alone() {
        // RFC 6749 section 5.1's example, whose type is a hypothetical
        // "example", which no client of atomos understands.
        let example = "{\n  \"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\n  \"token_type\":\"example\",\n  \"expires_in\":3600,\n  \"refresh_token\":\"tGzv3JOkF0XG5Qx2TlKWIA\",\n  \"example_parameter\":\"example_value\"\n}";
        assert_eq!(Response::read(example.as_bytes()), Err(Error::TokenType));
        let bearer = example.replace("\"example\"", "\"bearer\"");
        let read = Response::read(bearer.as_bytes()).expect("a Bearer response");
        assert_eq!(read.access_token, Bearer::from("2YotnFZFEjr1zCsicMWpAA"));
        assert_eq!(read.expires_in, Some(3600));
        assert_eq!(
            read.refresh_token,
            Some(Bearer::from("tGzv3JOkF0XG5Qx2TlKWIA"))
        );
        assert_eq!(
            read.write(),
            b"{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"refresh_token\":\"tGzv3JOkF0XG5Qx2TlKWIA\"}"
        );
        assert_eq!(Response::read(&read.write()), Ok(read));
        let full = Response {
            access_token: Bearer::from("a"),
            expires_in: None,
            refresh_token: None,
            scope: Some(crate::scope::Scope::read("openid").expect("a scope")),
            id_token: Some(Bearer::from("h.p.s")),
        };
        assert_eq!(Response::read(&full.write()), Ok(full));
        assert!(matches!(
            Response::read(b"{\"token_type\":\"Bearer\"}"),
            Err(Error::Json(_))
        ));
    }

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification.
    /// RFC 7009 section 2.1.
    #[test]
    fn a_hint_of_no_known_kind_is_none() {
        for (form, hint) in [
            ("token_type_hint=access_token", Some(Hint::AccessToken)),
            ("token_type_hint=refresh_token", Some(Hint::RefreshToken)),
            ("token_type_hint=id_token", None),
            ("", None),
        ] {
            let form = Parameters::read(form.as_bytes()).expect("a form");
            assert_eq!(Hint::from_form(&form), hint);
        }
        assert_eq!(Hint::AccessToken.word(), "access_token");
    }
}
