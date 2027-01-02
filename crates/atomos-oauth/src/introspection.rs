// SPDX-License-Identifier: Apache-2.0

//! The introspection endpoint's messages (RFC 7662): a protected resource
//! asks whether a token is active, and is answered with the token's claims
//! where it is, and with `active` alone where it is not -- nothing of an
//! inactive token is said, not even why (section 2.2).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::authentication::{self, Credentials};
use crate::claims::{Audience, numeric_date};
use crate::error_response::Code;
use crate::form::{self, Parameters};
use crate::json::{self, Malformed};
use crate::scope::Scope;
use crate::token::Hint;
use crate::{Bearer, grammar};

/// Why an introspection request or response is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no form of parameters given once.
    #[error("the parameters are unreadable")]
    Form(#[source] form::Error),
    /// It names no token, or one outside `VSCHAR`.
    #[error("the request names no token")]
    Token,
    /// The caller's authentication is refused.
    #[error("the caller's authentication is refused")]
    Authentication(#[source] authentication::Error),
    /// The response is no JSON object of an introspection response.
    #[error("the introspection response is unreadable")]
    Json(#[source] Malformed),
}

impl Error {
    /// The OAuth error code the provider answers a refused request with.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::Authentication(refused) => refused.code(),
            _ => Code::InvalidRequest,
        }
    }
}

/// The token `form` names, held to `VSCHAR`.
pub(crate) fn token(form: &Parameters) -> Option<Bearer> {
    form.value("token")
        .filter(|token| grammar::visible(token))
        .map(Bearer::from)
}

/// An introspection request (RFC 7662 section 2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `token`.
    pub token: Bearer,
    /// `token_type_hint`.
    pub hint: Option<Hint>,
    /// The caller's authentication, as the form holds it.
    pub credentials: Credentials,
}

impl Request {
    /// The request the form body `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error`] where it holds none.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let form = Parameters::read(body).map_err(Error::Form)?;
        Ok(Self {
            token: token(&form).ok_or(Error::Token)?,
            hint: Hint::from_form(&form),
            credentials: Credentials::from_form(&form).map_err(Error::Authentication)?,
        })
    }

    /// The request as a form body.
    #[must_use]
    pub fn write(&self) -> String {
        let mut form = Parameters::default();
        form.set("token", self.token.text());
        form.set_some("token_type_hint", self.hint.map(Hint::word));
        self.credentials.write(&mut form);
        form.write()
    }
}

/// What an active token is (RFC 7662 section 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Active {
    /// `scope`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// `client_id`: the client it was issued to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `username`: a name of the person, for people to read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// `token_type`: the kind of token, `Bearer` for atomos's.
    #[serde(
        rename = "token_type",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<String>,
    /// `exp`.
    #[serde(
        rename = "exp",
        default,
        with = "numeric_date::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires: Option<Timestamp>,
    /// `iat`.
    #[serde(
        rename = "iat",
        default,
        with = "numeric_date::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub issued_at: Option<Timestamp>,
    /// `nbf`.
    #[serde(
        rename = "nbf",
        default,
        with = "numeric_date::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub not_before: Option<Timestamp>,
    /// `sub`.
    #[serde(rename = "sub", default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// `aud`.
    #[serde(rename = "aud", default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<Audience>,
    /// `iss`.
    #[serde(rename = "iss", default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// `jti`.
    #[serde(rename = "jti", default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
}

/// An introspection response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// The token is active, and what it is.
    Active(Box<Active>),
    /// The token is not active -- expired, revoked, unknown, or not the
    /// caller's to ask about -- and nothing more is said.
    Inactive,
}

/// `active` alone, read before the rest.
#[derive(Serialize, Deserialize)]
struct Activity {
    active: bool,
}

/// An active token's response, as its JSON is.
#[derive(Serialize)]
struct Written<'a> {
    active: bool,
    #[serde(flatten)]
    claims: &'a Active,
}

impl Response {
    /// The response `body` holds; an inactive token's other members are
    /// passed over.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] where it holds none.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let activity: Activity =
            json::read("an introspection response", body).map_err(Error::Json)?;
        if !activity.active {
            return Ok(Self::Inactive);
        }
        json::read("an active token's claims", body)
            .map(|active| Self::Active(Box::new(active)))
            .map_err(Error::Json)
    }

    /// The response as JSON.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        match self {
            Self::Active(claims) => json::write(&Written {
                active: true,
                claims,
            }),
            Self::Inactive => json::write(&Activity { active: false }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Request, Response};
    use crate::Bearer;
    use crate::claims::Audience;
    use crate::error_response::Code;
    use crate::token::Hint;

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification, relation.
    /// RFC 7662 sections 2.1 and 2.2's messages read and written back.
    #[test]
    fn the_rfc_s_introspection_messages_read_and_write_back() {
        let plain = Request::read(b"token=2YotnFZFEjr1zCsicMWpAA").expect("RFC 7662's first");
        assert_eq!(
            (plain.token.clone(), plain.hint),
            (Bearer::from("2YotnFZFEjr1zCsicMWpAA"), None)
        );
        let hinted = Request::read(b"token=mF_9.B5f-4.1JqM&token_type_hint=access_token")
            .expect("RFC 7662's second");
        assert_eq!(hinted.hint, Some(Hint::AccessToken));
        assert_eq!(
            hinted.write(),
            "token=mF_9.B5f-4.1JqM&token_type_hint=access_token"
        );
        assert_eq!(Request::read(plain.write().as_bytes()), Ok(plain));
        let body = "{\n \"active\": true,\n \"client_id\": \"l238j323ds-23ij4\",\n \"username\": \"jdoe\",\n \"scope\": \"read write dolphin\",\n \"sub\": \"Z5O3upPC88QrAjx00dis\",\n \"aud\": \"https://protected.example.net/resource\",\n \"iss\": \"https://server.example.com/\",\n \"exp\": 1419356238,\n \"iat\": 1419350238,\n \"extension_field\": \"twenty-seven\"\n}";
        let Response::Active(active) =
            Response::read(body.as_bytes()).expect("RFC 7662's response")
        else {
            panic!("inactive");
        };
        assert_eq!(active.client_id.as_deref(), Some("l238j323ds-23ij4"));
        assert_eq!(
            active.audience,
            Some(Audience::One(
                "https://protected.example.net/resource".to_owned()
            ))
        );
        assert_eq!(
            active.expires.map(jiff::Timestamp::as_second),
            Some(1_419_356_238)
        );
        let response = Response::Active(active);
        let mut expected = atomos_json::from_str::<atomos_json::Value>(body).expect("JSON");
        if let atomos_json::Value::Object(members) = &mut expected {
            members.remove("extension_field");
        }
        assert_eq!(
            atomos_json::from_slice::<atomos_json::Value>(&response.write()).expect("JSON"),
            expected
        );
        assert_eq!(Response::read(&response.write()), Ok(response));
        assert_eq!(
            Response::read(b"{\n \"active\": false\n}"),
            Ok(Response::Inactive)
        );
        assert_eq!(Response::Inactive.write(), b"{\"active\":false}");
    }

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification.
    /// RFC 7662 sections 2.1 and 2.2.
    #[test]
    fn an_inactive_token_says_nothing_more_and_a_request_names_one_token() {
        assert_eq!(
            Response::read(b"{\"active\":false,\"sub\":\"someone\",\"exp\":\"later\"}"),
            Ok(Response::Inactive)
        );
        assert!(matches!(
            Response::read(b"{\"sub\":\"a\"}"),
            Err(Error::Json(_))
        ));
        assert!(matches!(
            Response::read(b"{\"active\":true,\"exp\":\"x\"}"),
            Err(Error::Json(_))
        ));
        assert_eq!(
            Request::read(b"token_type_hint=access_token"),
            Err(Error::Token)
        );
        assert_eq!(Request::read(b"token=%0A"), Err(Error::Token));
        assert!(matches!(
            Request::read(b"token=a&token=b"),
            Err(Error::Form(_))
        ));
        assert_eq!(
            Request::read(b"token=a&client_secret=s").map_err(|error| error.code()),
            Err(Code::InvalidRequest)
        );
        assert_eq!(Error::Token.code(), Code::InvalidRequest);
    }
}
