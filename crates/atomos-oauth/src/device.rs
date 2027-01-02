// SPDX-License-Identifier: Apache-2.0

//! The device authorisation endpoint's messages (RFC 8628 sections 3.1 and
//! 3.2): a device without a browser asks for a code, a person enters its
//! user code on another, and the device then asks the token endpoint by
//! the device code ([`crate::token::Grant::DeviceCode`]).

use serde::{Deserialize, Serialize};

use crate::Bearer;
use crate::authentication::{self, Credentials};
use crate::error_response::Code;
use crate::form::{self, Parameters};
use crate::json::{self, Malformed};
use crate::provider::Endpoint;
use crate::scope::{self, Scope};

/// Why a device authorisation request or response is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no form of parameters given once.
    #[error("the parameters are unreadable")]
    Form(#[source] form::Error),
    /// The scope is malformed.
    #[error("the scope is malformed")]
    Scope(#[source] scope::Error),
    /// The client's authentication is refused.
    #[error("the client's authentication is refused")]
    Authentication(#[source] authentication::Error),
    /// The response is no JSON object of a device authorisation response.
    #[error("the device authorisation response is unreadable")]
    Json(#[source] Malformed),
    /// A verification URI is no [`Endpoint`]: no absolute `https` URI
    /// with a host, or one with user information or a fragment.
    #[error("a verification URI is no absolute https URI of a host alone")]
    Verification,
}

impl Error {
    /// The OAuth error code the provider answers a refused request with.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::Scope(_) => Code::InvalidScope,
            Self::Authentication(refused) => refused.code(),
            _ => Code::InvalidRequest,
        }
    }
}

/// A device authorisation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `scope`.
    pub scope: Option<Scope>,
    /// The client's authentication, or its `client_id` alone (RFC 8628
    /// section 3.1).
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
        Ok(Self {
            scope: form
                .value("scope")
                .map(Scope::read)
                .transpose()
                .map_err(Error::Scope)?,
            credentials: Credentials::from_form(&form).map_err(Error::Authentication)?,
        })
    }

    /// The request as a form body.
    #[must_use]
    pub fn write(&self) -> String {
        let mut form = Parameters::default();
        form.set_some("scope", self.scope.as_ref().map(Scope::to_string));
        self.credentials.write(&mut form);
        form.write()
    }
}

/// The provider's answer (RFC 8628 section 3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    /// `device_code`: what the device asks the token endpoint by.
    pub device_code: Bearer,
    /// `user_code`: what the person enters.
    pub user_code: String,
    /// `verification_uri`: where the person enters it.
    pub verification_uri: Endpoint,
    /// `verification_uri_complete`: the same, the code in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_uri_complete: Option<Endpoint>,
    /// `expires_in`, in seconds.
    pub expires_in: u64,
    /// `interval`, the fewest seconds between two polls; five where it is
    /// not given (section 3.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
}

/// The verification URIs of a response, as given, judged before the
/// response is read.
#[derive(Deserialize)]
struct Given {
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
}

impl Response {
    /// The response `body` holds: its verification URIs each an
    /// [`Endpoint`], as a person is sent to -- one with user information
    /// could show the provider's name and lead to another host (RFC 8628
    /// section 5.4).
    ///
    /// # Errors
    ///
    /// [`Error::Json`] where it is none, [`Error::Verification`] for a URI
    /// of another form.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let given: Given =
            json::read("a device authorisation response", body).map_err(Error::Json)?;
        if Endpoint::read(&given.verification_uri).is_err()
            || given
                .verification_uri_complete
                .as_deref()
                .is_some_and(|uri| Endpoint::read(uri).is_err())
        {
            return Err(Error::Verification);
        }
        json::read("a device authorisation response", body).map_err(Error::Json)
    }

    /// The response as JSON.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        json::write(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Request, Response};
    use crate::error_response::Code;

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification, relation.
    /// RFC 8628 sections 3.1 and 3.2's messages read and written back.
    #[test]
    fn the_rfc_s_device_messages_read_and_write_back() {
        let request =
            Request::read(b"client_id=1406020730&scope=example_scope").expect("RFC 8628's");
        assert_eq!(request.credentials.client_id.as_deref(), Some("1406020730"));
        assert_eq!(
            request.scope.as_ref().map(ToString::to_string).as_deref(),
            Some("example_scope")
        );
        assert_eq!(request.write(), "client_id=1406020730&scope=example_scope");
        let body = "{\n  \"device_code\": \"GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS\",\n  \"user_code\": \"WDJB-MJHT\",\n  \"verification_uri\": \"https://example.com/device\",\n  \"verification_uri_complete\":\n      \"https://example.com/device?user_code=WDJB-MJHT\",\n  \"expires_in\": 1800,\n  \"interval\": 5\n}";
        let response = Response::read(body.as_bytes()).expect("RFC 8628's response");
        assert_eq!(response.user_code, "WDJB-MJHT");
        assert_eq!(
            response.verification_uri.as_str(),
            "https://example.com/device"
        );
        assert_eq!((response.expires_in, response.interval), (1800, Some(5)));
        assert_eq!(
            atomos_json::from_slice::<atomos_json::Value>(&response.write()).expect("JSON"),
            atomos_json::from_str::<atomos_json::Value>(body).expect("JSON")
        );
        assert_eq!(Response::read(&response.write()), Ok(response));
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification.
    /// RFC 8628 sections 3.2 and 5.4.
    #[test]
    fn a_person_is_sent_to_https_alone() {
        for uri in [
            "http://example.com/device",
            "/device",
            "https:/device",
            "https:///device",
            "https://id.example.org@evil.example/device",
            "https://example.com/device#a",
        ] {
            let body = format!(
                "{{\"device_code\":\"d\",\"user_code\":\"u\",\"verification_uri\":\"{uri}\",\"expires_in\":1}}"
            );
            assert_eq!(
                Response::read(body.as_bytes()),
                Err(Error::Verification),
                "{uri}"
            );
        }
        let complete = "{\"device_code\":\"d\",\"user_code\":\"u\",\"verification_uri\":\"https://a.example/\",\"verification_uri_complete\":\"http://a.example/?u\",\"expires_in\":1}";
        assert_eq!(
            Response::read(complete.as_bytes()),
            Err(Error::Verification)
        );
        assert_eq!(Error::Verification.code(), Code::InvalidRequest);
        assert!(matches!(Response::read(b"{}"), Err(Error::Json(_))));
        // Its URIs admitted, a member it needs missing.
        assert!(matches!(
            Response::read(b"{\"verification_uri\":\"https://a.example/\"}"),
            Err(Error::Json(_))
        ));
        assert!(matches!(Request::read(b"a=1&a=2"), Err(Error::Form(_))));
        assert_eq!(
            Request::read(b"scope=").map(|request| request.scope),
            Ok(None)
        );
        assert_eq!(
            Request::read(b"scope=%22").map_err(|error| error.code()),
            Err(Code::InvalidScope)
        );
        assert_eq!(
            Request::read(b"client_secret=s").map_err(|error| error.code()),
            Err(Code::InvalidRequest)
        );
    }
}
