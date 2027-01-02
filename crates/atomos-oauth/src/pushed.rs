// SPDX-License-Identifier: Apache-2.0

//! Pushed authorisation requests (RFC 9126): the client posts its
//! authorisation request to the provider directly, authenticated, and is
//! answered with a reference it then sends the browser with
//! ([`crate::authorisation::Referenced`]).
//!
//! The pushed request is an authorisation request's parameters
//! ([`crate::authorisation::Request`], with all its refusals) and the
//! client's authentication; a `request_uri` in it is refused (section
//! 2.1), and so is a request object, which atomos does not take.

use serde::{Deserialize, Serialize};

use crate::authentication::{self, Credentials};
use crate::authorisation;
use crate::error_response::Code;
use crate::form::{self, Parameters};
use crate::json::{self, Malformed};

/// The prefix of the references the provider gives (RFC 9126 section 2.2).
pub const PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// Why a pushed request, its response or a reference is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no form of parameters given once.
    #[error("the parameters are unreadable")]
    Form(#[source] form::Error),
    /// The authorisation request it pushes is refused.
    #[error("the pushed authorisation request is refused")]
    Authorisation(#[source] authorisation::Error),
    /// The client's authentication is refused.
    #[error("the client's authentication is refused")]
    Authentication(#[source] authentication::Error),
    /// It holds a `request_uri` (RFC 9126 section 2.1).
    #[error("a pushed request holds a request_uri")]
    Nested,
    /// The response is no JSON object of a reference and its lifetime.
    #[error("the pushed request's response is unreadable")]
    Json(#[source] Malformed),
    /// A reference is no absolute URI.
    #[error("the request URI is no absolute URI")]
    RequestUri,
}

impl Error {
    /// The OAuth error code the provider answers a refused request with.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::Authorisation(refused) => refused.code(),
            Self::Authentication(refused) => refused.code(),
            _ => Code::InvalidRequest,
        }
    }
}

/// A reference to a pushed request: an absolute URI.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestUri(String);

impl RequestUri {
    /// The reference `text` is.
    ///
    /// # Errors
    ///
    /// [`Error::RequestUri`] where it is no absolute URI.
    pub fn read(text: &str) -> Result<Self, Error> {
        match atomos_uri::Reference::read(text) {
            Ok(reference) if reference.scheme().is_some() => Ok(Self(text.to_owned())),
            _ => Err(Error::RequestUri),
        }
    }

    /// The provider's reference of `reference`, its own text: base64url of
    /// enough randomness that it cannot be guessed (section 2.2).
    ///
    /// # Errors
    ///
    /// [`Error::RequestUri`] where `reference` holds a character no URI
    /// does.
    pub fn of(reference: &str) -> Result<Self, Error> {
        Self::read(&format!("{PREFIX}{reference}"))
    }

    /// Its text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for RequestUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RequestUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::read(&text).map_err(serde::de::Error::custom)
    }
}

/// A pushed authorisation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The authorisation request it pushes.
    pub authorisation: authorisation::Request,
    /// The client's authentication; its `client_id` is the request's.
    pub credentials: Credentials,
}

impl Request {
    /// The request the form body `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error`] where it holds none the provider takes.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let form = Parameters::read(body).map_err(Error::Form)?;
        if form.value("request_uri").is_some() {
            return Err(Error::Nested);
        }
        Ok(Self {
            authorisation: authorisation::Request::from_form(&form)
                .map_err(Error::Authorisation)?,
            credentials: Credentials::from_form(&form).map_err(Error::Authentication)?,
        })
    }

    /// The request as a form body.
    #[must_use]
    pub fn write(&self) -> String {
        let mut form = Parameters::default();
        self.authorisation.write_form(&mut form);
        self.credentials.write(&mut form);
        form.write()
    }
}

/// The provider's answer: the reference and how long it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    /// `request_uri`.
    pub request_uri: RequestUri,
    /// `expires_in`, in seconds.
    pub expires_in: u64,
}

impl Response {
    /// The response `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] where it holds none.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        json::read("a pushed request's response", body).map_err(Error::Json)
    }

    /// The response as JSON.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        json::write(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Request, RequestUri, Response};
    use crate::error_response::Code;

    /// RFC 9126 section 2.1's first example, as one line.
    const PUSHED: &str = "&response_type=code\
        &client_id=CLIENT1234&state=duk681S8n00GsJpe7n9boxdzen\
        &redirect_uri=https%3A%2F%2Fclient.example.org%2Fcb\
        &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
        &client_assertion=eyJraWQiOiI0MiIsImFsZyI6IkVTMjU2In0.eyJpc3MiOiJDTElFTlQxMjM0Iiwic3ViIjoiQ0xJRU5UMTIzNCIsImF1ZCI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tIiwiZXhwIjoxNjI1ODY4ODc4fQ.Igw8QrpAWRNPDGoWGRmJumLBMwbLjeIYwqWUu-ywgvvufl_0sQJftNs3bzjIrP0BV9rRG-3eI1Ksh0kQ1CwvzA";

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification, relation.
    /// RFC 9126 sections 2.1 and 2.2's messages read and written back; its
    /// example pushed without PKCE is refused by RFC 9700's floor, and read
    /// once the challenge is added.
    #[test]
    fn the_rfc_s_pushed_request_and_responses_read_and_write_back() {
        assert_eq!(
            Request::read(PUSHED.as_bytes()).map_err(|error| error.code()),
            Err(Code::InvalidRequest)
        );
        let with_pkce = format!(
            "{PUSHED}&code_challenge=K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U&code_challenge_method=S256"
        );
        let request = Request::read(with_pkce.as_bytes()).expect("RFC 9126's request");
        assert_eq!(request.authorisation.client_id, "CLIENT1234");
        assert_eq!(request.credentials.client_id.as_deref(), Some("CLIENT1234"));
        let assertion = request
            .credentials
            .assertion
            .as_ref()
            .expect("an assertion");
        assert_eq!(assertion.claims().subject, "CLIENT1234");
        assert_eq!(Request::read(request.write().as_bytes()), Ok(request));
        for (body, uri, seconds) in [
            (
                "{\n  \"request_uri\": \"urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2\",\n  \"expires_in\": 90\n}",
                "urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2",
                90,
            ),
            (
                "{\n \"request_uri\":\n   \"urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c\",\n \"expires_in\": 60\n}",
                "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c",
                60,
            ),
        ] {
            let response = Response::read(body.as_bytes()).expect("RFC 9126's response");
            assert_eq!(
                (response.request_uri.as_str(), response.expires_in),
                (uri, seconds)
            );
            assert_eq!(Response::read(&response.write()), Ok(response));
        }
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification.
    /// RFC 9126 sections 2.1 and 2.2; RFC 9101 section 6.2.
    #[test]
    fn a_pushed_request_holds_no_reference_and_no_request_object() {
        let nested = format!("{PUSHED}&request_uri=urn%3Aexample%3Ax");
        assert_eq!(Request::read(nested.as_bytes()), Err(Error::Nested));
        assert_eq!(Error::Nested.code(), Code::InvalidRequest);
        let object = format!("{PUSHED}&request=eyJ");
        assert_eq!(
            Request::read(object.as_bytes()).map_err(|error| error.code()),
            Err(Code::RequestNotSupported)
        );
        let methods = format!(
            "{PUSHED}&client_secret=s&code_challenge=K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U&code_challenge_method=S256"
        );
        let both = Request::read(methods.as_bytes()).expect("read; the methods are judged later");
        assert_eq!(
            both.credentials
                .presented(None, false)
                .map_err(|error| error.code()),
            Err(Code::InvalidRequest)
        );
        assert!(matches!(Request::read(b"a=1&a=2"), Err(Error::Form(_))));
        assert_eq!(
            Request::read(
                b"response_type=code&client_id=c&code_challenge=K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U&code_challenge_method=S256&client_assertion=x"
            )
            .map_err(|error| error.code()),
            Err(Code::InvalidRequest)
        );
        assert_eq!(
            RequestUri::of("6esc_11ACC5bwc014ltc14eY22c").map(|uri| uri.as_str().to_owned()),
            Ok("urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c".to_owned())
        );
        assert_eq!(RequestUri::read("relative"), Err(Error::RequestUri));
        assert_eq!(RequestUri::of("a b"), Err(Error::RequestUri));
        assert!(matches!(
            Response::read(b"{\"request_uri\":\"x\",\"expires_in\":1}"),
            Err(Error::Json(_))
        ));
        assert!(matches!(
            Response::read(b"{\"request_uri\":\"urn:a:b\"}"),
            Err(Error::Json(_))
        ));
    }
}
