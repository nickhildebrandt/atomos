// SPDX-License-Identifier: Apache-2.0

//! The provider's metadata (RFC 8414 section 2; OpenID Connect Discovery
//! 1.0 section 3), with the members RFC 8628, RFC 9126, RFC 8705, RFC 9207
//! and OpenID Connect's logout add: what a client learns of the provider
//! before it asks anything.
//!
//! Read, the issuer is an `https` URI with neither query nor fragment
//! (RFC 8414 section 2), and the members RFC 8414 requires are there; the
//! client's one check of it is that its issuer is, character for
//! character, the one it was fetched for ([`Metadata::checked`], RFC 8414
//! section 3.3; OpenID Connect Discovery section 4.3). Lists of supported
//! values are read as written, words of other providers among them: the
//! provider says what it offers, and the client chooses among what it
//! understands.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::json::{self, Malformed};

/// OpenID Connect's well-known path (OpenID Connect Discovery section 4).
pub const OPENID_CONFIGURATION: &str = "/.well-known/openid-configuration";

/// Why the metadata are refused as read, or checked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// They are no JSON object of the metadata's members.
    #[error("the provider's metadata are unreadable")]
    Json(#[source] Malformed),
    /// The issuer is no `https` URI without query and fragment.
    #[error("the issuer is no https URI without query and fragment")]
    Issuer,
    /// The issuer is not the one they were fetched for.
    #[error("the metadata name another issuer than the one they were fetched for")]
    Mismatch,
    /// An endpoint is no absolute `https` URI without fragment.
    #[error("an endpoint is no absolute https URI without fragment")]
    Endpoint,
}

/// Where an endpoint or a document is reached: an absolute `https` URI
/// without fragment. RFC 6749 sections 3.1 and 3.2 ask TLS of the
/// authorisation and the token endpoint and no fragment of either, OpenID
/// Connect Discovery section 3 `https` of every endpoint and of the keys,
/// and OpenID Connect Back-Channel Logout section 2.2 an absolute URI
/// without fragment of a client's logout endpoint; atomos asks the same of
/// each, since a token or a key travels to or from every one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Endpoint(String);

impl Endpoint {
    /// The endpoint `text` names.
    ///
    /// # Errors
    ///
    /// [`Error::Endpoint`] where it is no absolute `https` URI with a host,
    /// without user information (RFC 9110 section 4.2.4) and without
    /// fragment.
    pub fn read(text: &str) -> Result<Self, Error> {
        let reference = atomos_uri::Reference::read(text).map_err(|_| Error::Endpoint)?;
        let hosted = reference
            .authority()
            .is_some_and(|authority| authority.host().is_some() && authority.userinfo().is_none());
        if reference.scheme() == Some("https") && hosted && reference.fragment().is_none() {
            Ok(Self(text.to_owned()))
        } else {
            Err(Error::Endpoint)
        }
    }

    /// Its text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Endpoint {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        Self::read(&text)
    }
}

impl From<Endpoint> for String {
    fn from(endpoint: Endpoint) -> Self {
        endpoint.0
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The provider's metadata.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a member the RFCs define as a JSON boolean"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// `issuer`.
    pub issuer: String,
    /// `authorization_endpoint`.
    pub authorization_endpoint: Endpoint,
    /// `token_endpoint`.
    pub token_endpoint: Endpoint,
    /// `jwks_uri`: the provider's keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<Endpoint>,
    /// `registration_endpoint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<Endpoint>,
    /// `scopes_supported`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    /// `response_types_supported`.
    pub response_types_supported: Vec<String>,
    /// `response_modes_supported`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_modes_supported: Vec<String>,
    /// `grant_types_supported`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_types_supported: Vec<String>,
    /// `token_endpoint_auth_methods_supported`: how a client may
    /// authenticate at the direct endpoints.
    #[serde(
        rename = "token_endpoint_auth_methods_supported",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub authentication_methods_supported: Vec<String>,
    /// `token_endpoint_auth_signing_alg_values_supported`: the algorithms
    /// a client assertion may be signed by.
    #[serde(
        rename = "token_endpoint_auth_signing_alg_values_supported",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub assertion_algorithms_supported: Vec<String>,
    /// `service_documentation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_documentation: Option<String>,
    /// `ui_locales_supported`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui_locales_supported: Vec<String>,
    /// `revocation_endpoint` (RFC 7009).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<Endpoint>,
    /// `introspection_endpoint` (RFC 7662).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_endpoint: Option<Endpoint>,
    /// `code_challenge_methods_supported` (RFC 7636).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_challenge_methods_supported: Vec<String>,
    /// `device_authorization_endpoint` (RFC 8628 section 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<Endpoint>,
    /// `pushed_authorization_request_endpoint` (RFC 9126 section 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_authorization_request_endpoint: Option<Endpoint>,
    /// `require_pushed_authorization_requests` (RFC 9126 section 5).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_pushed_authorization_requests: bool,
    /// `tls_client_certificate_bound_access_tokens` (RFC 8705 section 3.3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// `mtls_endpoint_aliases` (RFC 8705 section 5): the endpoints a client
    /// authenticating by its certificate asks instead, by their member's
    /// name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mtls_endpoint_aliases: BTreeMap<String, Endpoint>,
    /// `authorization_response_iss_parameter_supported` (RFC 9207 section
    /// 3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub authorization_response_iss_parameter_supported: bool,
    /// `userinfo_endpoint` (OpenID Connect Discovery section 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<Endpoint>,
    /// `subject_types_supported`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_types_supported: Vec<String>,
    /// `id_token_signing_alg_values_supported`: the algorithms the
    /// provider signs its ID tokens by.
    #[serde(
        rename = "id_token_signing_alg_values_supported",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub identity_algorithms_supported: Vec<String>,
    /// `claims_supported`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims_supported: Vec<String>,
    /// `end_session_endpoint` (OpenID Connect RP-Initiated Logout section
    /// 2.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<Endpoint>,
    /// `backchannel_logout_supported` (OpenID Connect Back-Channel Logout
    /// section 2.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backchannel_logout_supported: bool,
    /// `backchannel_logout_session_supported`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backchannel_logout_session_supported: bool,
}

impl Metadata {
    /// The metadata `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] where it holds none, or an endpoint that is no
    /// [`Endpoint`], [`Error::Issuer`] where the issuer is no `https` URI
    /// without query and fragment.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let metadata: Self = json::read("a provider's metadata", body).map_err(Error::Json)?;
        let issuer = atomos_uri::Reference::read(&metadata.issuer).map_err(|_| Error::Issuer)?;
        if issuer.scheme() != Some("https")
            || issuer.authority().is_none()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
        {
            return Err(Error::Issuer);
        }
        Ok(metadata)
    }

    /// The metadata as JSON.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        json::write(self)
    }

    /// The metadata, once their issuer is the one they were fetched for.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] where it is another.
    pub fn checked(&self, issuer: &str) -> Result<&Self, Error> {
        if self.issuer == issuer {
            Ok(self)
        } else {
            Err(Error::Mismatch)
        }
    }

    /// Where `issuer`'s OpenID Connect metadata are fetched: its identifier
    /// and the well-known path, a `/` at its end taken off first
    /// (OpenID Connect Discovery section 4.1).
    #[must_use]
    pub fn location(issuer: &str) -> String {
        format!("{}{OPENID_CONFIGURATION}", issuer.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::{Endpoint, Error, Metadata};

    /// RFC 8414 section 3.2's example response.
    const EXAMPLE: &str = "{\n \"issuer\":\n   \"https://server.example.com\",\n \"authorization_endpoint\":\n   \"https://server.example.com/authorize\",\n \"token_endpoint\":\n   \"https://server.example.com/token\",\n \"token_endpoint_auth_methods_supported\":\n   [\"client_secret_basic\", \"private_key_jwt\"],\n \"token_endpoint_auth_signing_alg_values_supported\":\n   [\"RS256\", \"ES256\"],\n \"userinfo_endpoint\":\n   \"https://server.example.com/userinfo\",\n \"jwks_uri\":\n   \"https://server.example.com/jwks.json\",\n \"registration_endpoint\":\n   \"https://server.example.com/register\",\n \"scopes_supported\":\n   [\"openid\", \"profile\", \"email\", \"address\",\n    \"phone\", \"offline_access\"],\n \"response_types_supported\":\n   [\"code\", \"code token\"],\n \"service_documentation\":\n   \"http://server.example.com/service_documentation.html\",\n \"ui_locales_supported\":\n   [\"en-US\", \"en-GB\", \"en-CA\", \"fr-FR\", \"fr-CA\"]\n}";

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification, relation.
    /// RFC 8414 section 3.2's metadata read and written back.
    #[test]
    fn the_rfc_s_metadata_read_and_write_back() {
        let metadata = Metadata::read(EXAMPLE.as_bytes()).expect("RFC 8414's metadata");
        assert_eq!(
            metadata.token_endpoint.as_str(),
            "https://server.example.com/token"
        );
        assert_eq!(metadata.response_types_supported, ["code", "code token"]);
        assert_eq!(
            atomos_json::from_slice::<atomos_json::Value>(&metadata.write()).expect("JSON"),
            atomos_json::from_str::<atomos_json::Value>(EXAMPLE).expect("JSON")
        );
        assert_eq!(Metadata::read(&metadata.write()), Ok(metadata.clone()));
        assert_eq!(
            metadata.checked("https://server.example.com"),
            Ok(&metadata)
        );
        assert_eq!(
            metadata.checked("https://server.example.com/"),
            Err(Error::Mismatch)
        );
    }

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: relation.
    /// The members atomos's provider adds, written, read as themselves.
    #[test]
    fn the_members_of_the_later_rfcs_read_as_written() {
        let mut metadata = Metadata::read(EXAMPLE.as_bytes()).expect("RFC 8414's metadata");
        metadata.require_pushed_authorization_requests = true;
        metadata.pushed_authorization_request_endpoint =
            Some(Endpoint::read("https://server.example.com/par").expect("an endpoint"));
        metadata.tls_client_certificate_bound_access_tokens = true;
        metadata.mtls_endpoint_aliases.insert(
            "token_endpoint".to_owned(),
            Endpoint::read("https://mtls.example.com/token").expect("an endpoint"),
        );
        metadata.authorization_response_iss_parameter_supported = true;
        metadata.backchannel_logout_supported = true;
        metadata.backchannel_logout_session_supported = true;
        metadata.code_challenge_methods_supported = vec!["S256".to_owned()];
        assert_eq!(Metadata::read(&metadata.write()), Ok(metadata));
    }

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification.
    /// RFC 8414 sections 2 and 3.3; OpenID Connect Discovery section 4.1.
    #[test]
    fn the_issuer_is_https_without_query_or_fragment() {
        for issuer in [
            "http://server.example.com",
            "https://server.example.com?a",
            "https://server.example.com#a",
            "https:/server",
            "/server",
            "https://a b",
        ] {
            let body =
                EXAMPLE.replace("\"https://server.example.com\",", &format!("\"{issuer}\","));
            assert_eq!(
                Metadata::read(body.as_bytes()),
                Err(Error::Issuer),
                "{issuer}"
            );
        }
        assert!(matches!(
            Metadata::read(b"{\"issuer\":\"https://a\"}"),
            Err(Error::Json(_))
        ));
        assert_eq!(
            Metadata::location("https://example.com/tenant/"),
            "https://example.com/tenant/.well-known/openid-configuration"
        );
        assert_eq!(
            Metadata::location("https://example.com"),
            "https://example.com/.well-known/openid-configuration"
        );
    }

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification.
    /// RFC 6749 sections 3.1 and 3.2; OpenID Connect Discovery section 3:
    /// an endpoint is an absolute `https` URI with a host and without
    /// fragment, and metadata naming another are refused.
    #[test]
    fn an_endpoint_is_an_absolute_https_uri_without_fragment() {
        for admitted in [
            "https://server.example.com/token",
            "https://server.example.com:8443/token?tenant=a",
            "https://[::1]/token",
        ] {
            assert_eq!(
                Endpoint::read(admitted).map(|endpoint| endpoint.to_string()),
                Ok(admitted.to_owned())
            );
        }
        for refused in [
            "http://server.example.com/token",
            "https://server.example.com/token#a",
            "https:///token",
            "https://user@server.example.com/token",
            "/token",
            "token",
            "",
        ] {
            assert_eq!(Endpoint::read(refused), Err(Error::Endpoint), "{refused}");
        }
        let plain = EXAMPLE.replace(
            "\"https://server.example.com/token\"",
            "\"http://server.example.com/token\"",
        );
        assert!(matches!(
            Metadata::read(plain.as_bytes()),
            Err(Error::Json(_))
        ));
    }
}
