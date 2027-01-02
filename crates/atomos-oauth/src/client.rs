// SPDX-License-Identifier: Apache-2.0

//! A client's metadata, as configuration delivers it (Q-356: clients are
//! configuration): the fields of RFC 7591 section 2 and those RFC 8705
//! section 2.1.2, OpenID Connect Back-Channel Logout section 2.2, OpenID
//! Connect RP-Initiated Logout section 3.1 and RFC 9126 section 6 add.
//!
//! Read, what no client of atomos may be is refused, each a refusal of its
//! own:
//!
//! - a redirect URI no client may register ([`crate::redirect`]);
//! - a response type other than `code`, a grant type the provider does not
//!   take (the implicit flow and the password have no value, [`GrantType`]),
//!   and a grant of codes without the response type `code` or without a
//!   redirect URI, or the other way round (RFC 7591 section 2.1);
//! - a public client, one that authenticates by `none`, granted the
//!   client's credentials, which RFC 6749 section 4.4 keeps to
//!   confidential clients;
//! - a key set's or a logout endpoint's location that is no [`Endpoint`]
//!   (OpenID Connect Back-Channel Logout section 2.2);
//! - keys given twice, as `jwks` and `jwks_uri` (section 2), or none for a
//!   client that authenticates by `private_key_jwt`;
//! - a client that authenticates by `tls_client_auth` without exactly one
//!   of the certificate's names it is known by (RFC 8705 section 2.1.2).
//!
//! The keys of `jwks` are read as `atomos_cryptography::jose` reads a JWK
//! Set: a key of a type or curve atomos does not verify by is left aside
//! (RFC 7517 section 5), so a client's RSA key, RFC 7591's example, and
//! its P-256 key, ES256's, authenticate nothing until the policy has their
//! rows (decision 0280 section 5's identitycrypto2): until then a client
//! assertion is ES384's alone.

use atomos_cryptography::jose::JwkSet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::authentication::Method;
use crate::json::{self, Malformed};
use crate::provider::Endpoint;
use crate::redirect::RedirectUri;
use crate::scope::Scope;
use crate::token::GrantType;

/// Why a client's metadata are refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// They are no JSON object of the metadata's fields, a redirect URI no
    /// client may register, a method or a grant not taken among them.
    #[error("the client's metadata are unreadable")]
    Json(#[source] Malformed),
    /// A response type other than `code`.
    #[error("a response type other than code is asked")]
    ResponseType,
    /// The response type `code` is asked without the grant of codes.
    #[error("the code response type is asked without the authorization_code grant")]
    Inconsistent,
    /// A client that is granted codes has no redirect URI.
    #[error("a client granted codes has no redirect URI")]
    RedirectUris,
    /// The keys are given both by value and by reference, or a client of
    /// `private_key_jwt` gives none.
    #[error("the keys are given twice, or a private_key_jwt client gives none")]
    Keys,
    /// A `tls_client_auth` client names not exactly one of its
    /// certificate's names.
    #[error("a tls_client_auth client names not exactly one of its certificate's names")]
    Certificate,
    /// A public client, one of `none`, is granted the client's credentials.
    #[error("a public client is granted the client_credentials grant")]
    Public,
}

/// A client's metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Metadata {
    /// `client_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `redirect_uris`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<RedirectUri>,
    /// `token_endpoint_auth_method`; RFC 7591's default, where it is left
    /// out, is `client_secret_basic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<Method>,
    /// `grant_types`; `authorization_code` where it is left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_types: Vec<GrantType>,
    /// `response_types`; `code` where it is left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_types: Vec<String>,
    /// `client_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// `client_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    /// `logo_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    /// `scope`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// `contacts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    /// `tos_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tos_uri: Option<String>,
    /// `policy_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_uri: Option<String>,
    /// `jwks_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<Endpoint>,
    /// `jwks`.
    #[serde(
        default,
        deserialize_with = "key_set",
        serialize_with = "written_key_set",
        skip_serializing_if = "Option::is_none"
    )]
    pub jwks: Option<JwkSet>,
    /// `software_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    /// `software_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
    /// `tls_client_auth_subject_dn` (RFC 8705 section 2.1.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_subject_dn: Option<String>,
    /// `tls_client_auth_san_dns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_dns: Option<String>,
    /// `tls_client_auth_san_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_uri: Option<String>,
    /// `tls_client_auth_san_ip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_ip: Option<String>,
    /// `tls_client_auth_san_email`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_email: Option<String>,
    /// `tls_client_certificate_bound_access_tokens` (RFC 8705 section 3.4).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// `require_pushed_authorization_requests` (RFC 9126 section 6).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_pushed_authorization_requests: bool,
    /// `backchannel_logout_uri` (OpenID Connect Back-Channel Logout
    /// section 2.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<Endpoint>,
    /// `backchannel_logout_session_required`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backchannel_logout_session_required: bool,
    /// `post_logout_redirect_uris` (OpenID Connect RP-Initiated Logout
    /// section 3.1), compared as redirect URIs are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<RedirectUri>,
}

/// `jwks`, read as a JWK Set is.
fn key_set<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<JwkSet>, D::Error> {
    let value = atomos_json::Value::deserialize(deserializer)?;
    let bytes = atomos_json::to_vec(&value).map_err(serde::de::Error::custom)?;
    JwkSet::read(&bytes)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("a JWK Set atomos does not read"))
}

/// `jwks`, written as a JWK Set writes itself.
#[expect(
    clippy::ref_option,
    reason = "serde's `serialize_with` hands the field's own type by reference"
)]
fn written_key_set<S: Serializer>(keys: &Option<JwkSet>, serializer: S) -> Result<S::Ok, S::Error> {
    let value = keys
        .as_ref()
        .map(|keys| atomos_json::from_slice::<atomos_json::Value>(&keys.write()))
        .transpose()
        .map_err(serde::ser::Error::custom)?;
    value.serialize(serializer)
}

impl Metadata {
    /// The metadata `body` holds.
    ///
    /// # Errors
    ///
    /// [`Error`] where they are no client's atomos takes.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let metadata: Self = json::read("a client's metadata", body).map_err(Error::Json)?;
        if metadata.response_types.iter().any(|kind| kind != "code") {
            return Err(Error::ResponseType);
        }
        let coded = metadata.grant_types.is_empty()
            || metadata.grant_types.contains(&GrantType::AuthorisationCode);
        // The response type `code` left out is `code` where codes are
        // granted (RFC 7591 section 2), and none where they are not.
        if !metadata.response_types.is_empty() && !coded {
            return Err(Error::Inconsistent);
        }
        if coded && metadata.redirect_uris.is_empty() {
            return Err(Error::RedirectUris);
        }
        if metadata.token_endpoint_auth_method == Some(Method::None)
            && metadata.grant_types.contains(&GrantType::ClientCredentials)
        {
            return Err(Error::Public);
        }
        let keys = usize::from(metadata.jwks.is_some()) + usize::from(metadata.jwks_uri.is_some());
        if keys > 1
            || (metadata.token_endpoint_auth_method == Some(Method::PrivateKeyJwt) && keys == 0)
        {
            return Err(Error::Keys);
        }
        let names = [
            &metadata.tls_client_auth_subject_dn,
            &metadata.tls_client_auth_san_dns,
            &metadata.tls_client_auth_san_uri,
            &metadata.tls_client_auth_san_ip,
            &metadata.tls_client_auth_san_email,
        ];
        if metadata.token_endpoint_auth_method == Some(Method::TlsClientAuth)
            && names.iter().filter(|name| name.is_some()).count() != 1
        {
            return Err(Error::Certificate);
        }
        Ok(metadata)
    }

    /// The metadata as JSON.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        json::write(self)
    }

    /// The grant types it is granted: its own, or `authorization_code`
    /// where it names none (RFC 7591 section 2).
    #[must_use]
    pub fn grants(&self) -> Vec<GrantType> {
        if self.grant_types.is_empty() {
            vec![GrantType::AuthorisationCode]
        } else {
            self.grant_types.clone()
        }
    }

    /// The registered redirect URI `requested` matches, where one does.
    #[must_use]
    pub fn redirect(&self, requested: &str) -> Option<&RedirectUri> {
        self.redirect_uris
            .iter()
            .find(|registered| registered.matches(requested))
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Metadata};
    use crate::authentication::Method;
    use crate::token::GrantType;

    /// RFC 7591 section 3.1's first request.
    const FIRST: &str = "{\n \"redirect_uris\": [\n   \"https://client.example.org/callback\",\n   \"https://client.example.org/callback2\"],\n \"client_name\": \"My Example Client\",\n \"client_name#ja-Jpan-JP\":\n    \"\\u30AF\\u30E9\\u30A4\\u30A2\\u30F3\\u30C8\\u540D\",\n \"token_endpoint_auth_method\": \"client_secret_basic\",\n \"logo_uri\": \"https://client.example.org/logo.png\",\n \"jwks_uri\": \"https://client.example.org/my_public_keys.jwks\",\n \"example_extension_parameter\": \"example_value\"\n}";

    /// Verifies: REQ-IDENTITY-173. Technique: partition. Oracle: specification, relation.
    /// RFC 7591 sections 3.1 and 3.2.1's metadata read and written back.
    #[test]
    fn the_rfc_s_client_metadata_read_and_write_back() {
        let first = Metadata::read(FIRST.as_bytes()).expect("RFC 7591's first request");
        assert_eq!(first.redirect_uris.len(), 2);
        assert_eq!(
            first.token_endpoint_auth_method,
            Some(Method::ClientSecretBasic)
        );
        assert_eq!(first.grants(), [GrantType::AuthorisationCode]);
        assert_eq!(
            first
                .redirect("https://client.example.org/callback2")
                .map(ToString::to_string)
                .as_deref(),
            Some("https://client.example.org/callback2")
        );
        assert_eq!(first.redirect("https://client.example.org/callback3"), None);
        assert_eq!(Metadata::read(&first.write()), Ok(first));
        let response = "{\n \"client_id\": \"s6BhdRkqt3\",\n \"client_secret\": \"cf136dc3c1fc93f31185e5885805d\",\n \"client_id_issued_at\": 2893256800,\n \"client_secret_expires_at\": 2893276800,\n \"redirect_uris\": [\n   \"https://client.example.org/callback\",\n   \"https://client.example.org/callback2\"],\n \"grant_types\": [\"authorization_code\", \"refresh_token\"],\n \"client_name\": \"My Example Client\",\n \"token_endpoint_auth_method\": \"client_secret_basic\",\n \"logo_uri\": \"https://client.example.org/logo.png\",\n \"jwks_uri\": \"https://client.example.org/my_public_keys.jwks\"\n}";
        let registered = Metadata::read(response.as_bytes()).expect("RFC 7591's response");
        assert_eq!(registered.client_id.as_deref(), Some("s6BhdRkqt3"));
        assert_eq!(
            registered.grants(),
            [GrantType::AuthorisationCode, GrantType::RefreshToken]
        );
        assert_eq!(Metadata::read(&registered.write()), Ok(registered));
        // The second request's key is RSA's: left aside, as a set of no key.
        let second = "{\"redirect_uris\":[\"https://client.example.org/callback\"],\"token_endpoint_auth_method\":\"client_secret_basic\",\"jwks\":{\"keys\":[{\"e\":\"AQAB\",\"n\":\"nj3YJwsLUFl9BmpAbkOswCNVx17Eh9wMO\",\"kty\":\"RSA\"}]}}";
        let keyed = Metadata::read(second.as_bytes()).expect("RFC 7591's second request");
        let keys = keyed.jwks.as_ref().expect("a set");
        assert_eq!((keys.keys().len(), keys.ignored()), (0, 1));
        assert!(Metadata::read(&keyed.write()).is_ok());
    }

    /// Verifies: REQ-IDENTITY-173, REQ-IDENTITY-174. Technique: decision-table. Oracle: specification.
    /// The fields that bind one another (RFC 7591 sections 2 and 2.1; RFC 8705
    /// section 2.1.2; RFC 9700 sections 2.1.2 and 2.4; RFC 6749 section 4.4).
    #[test]
    fn a_client_no_provider_of_atomos_takes_is_refused() {
        let with =
            |fields: &str| format!("{{\"redirect_uris\":[\"https://c.example/cb\"]{fields}}}");
        for (body, why) in [
            (
                with(",\"response_types\":[\"token\"]"),
                Some(Error::ResponseType),
            ),
            (
                with(",\"response_types\":[\"code id_token\"]"),
                Some(Error::ResponseType),
            ),
            (
                with(",\"grant_types\":[\"client_credentials\"],\"response_types\":[\"code\"]"),
                Some(Error::Inconsistent),
            ),
            (with(",\"grant_types\":[\"authorization_code\"]"), None),
            (
                with(",\"grant_types\":[\"authorization_code\"],\"response_types\":[\"code\"]"),
                None,
            ),
            ("{}".to_owned(), Some(Error::RedirectUris)),
            (
                "{\"grant_types\":[\"client_credentials\"]}".to_owned(),
                None,
            ),
            (
                "{\"grant_types\":[\"client_credentials\"],\"token_endpoint_auth_method\":\"none\"}"
                    .to_owned(),
                Some(Error::Public),
            ),
            (
                "{\"grant_types\":[\"client_credentials\"],\"token_endpoint_auth_method\":\"tls_client_auth\",\"tls_client_auth_subject_dn\":\"CN=a\"}"
                    .to_owned(),
                None,
            ),
            (
                with(",\"token_endpoint_auth_method\":\"none\""),
                None,
            ),
            (
                with(",\"backchannel_logout_uri\":\"https://c.example/logout\""),
                None,
            ),
            (
                with(",\"jwks_uri\":\"https://c.example/k\",\"jwks\":{\"keys\":[]}"),
                Some(Error::Keys),
            ),
            (
                with(",\"token_endpoint_auth_method\":\"private_key_jwt\""),
                Some(Error::Keys),
            ),
            (
                with(",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":{\"keys\":[]}"),
                None,
            ),
            (
                with(",\"token_endpoint_auth_method\":\"tls_client_auth\""),
                Some(Error::Certificate),
            ),
            (
                with(
                    ",\"token_endpoint_auth_method\":\"tls_client_auth\",\"tls_client_auth_san_dns\":\"a\",\"tls_client_auth_subject_dn\":\"CN=a\"",
                ),
                Some(Error::Certificate),
            ),
            (
                with(
                    ",\"token_endpoint_auth_method\":\"tls_client_auth\",\"tls_client_auth_subject_dn\":\"CN=a\",\"tls_client_certificate_bound_access_tokens\":true",
                ),
                None,
            ),
        ] {
            assert_eq!(Metadata::read(body.as_bytes()).err(), why, "{body}");
        }
        for unread in [
            with(",\"grant_types\":[\"password\"]"),
            with(",\"grant_types\":[\"implicit\"]"),
            with(",\"token_endpoint_auth_method\":\"client_secret_jwt\""),
            "{\"redirect_uris\":[\"http://c.example/cb\"]}".to_owned(),
            "{\"redirect_uris\":[\"myapp:/cb\"]}".to_owned(),
            with(",\"jwks\":{\"keys\":1}"),
            with(",\"scope\":\"a  b\""),
            with(",\"jwks_uri\":\"http://c.example/k\""),
            with(",\"backchannel_logout_uri\":\"https://c.example/logout#a\""),
            with(",\"backchannel_logout_uri\":\"/logout\""),
        ] {
            assert!(
                matches!(Metadata::read(unread.as_bytes()), Err(Error::Json(_))),
                "{unread}"
            );
        }
    }

    /// Verifies: REQ-IDENTITY-173. Technique: partition. Oracle: relation.
    /// Every field written reads as itself.
    #[test]
    fn every_field_reads_as_it_was_written() {
        let body = "{\"client_id\":\"c\",\"redirect_uris\":[\"http://127.0.0.1/cb\"],\"token_endpoint_auth_method\":\"none\",\"grant_types\":[\"authorization_code\",\"urn:ietf:params:oauth:grant-type:device_code\"],\"response_types\":[\"code\"],\"client_uri\":\"https://c.example\",\"scope\":\"openid\",\"contacts\":[\"operations\"],\"tos_uri\":\"https://c.example/tos\",\"policy_uri\":\"https://c.example/policy\",\"software_id\":\"s\",\"software_version\":\"1\",\"tls_client_auth_san_uri\":\"u\",\"tls_client_auth_san_ip\":\"192.0.2.1\",\"tls_client_auth_san_email\":\"e\",\"require_pushed_authorization_requests\":true,\"backchannel_logout_uri\":\"https://c.example/logout\",\"backchannel_logout_session_required\":true,\"post_logout_redirect_uris\":[\"https://c.example/bye\"]}";
        let metadata = Metadata::read(body.as_bytes()).expect("metadata");
        assert_eq!(
            atomos_json::from_slice::<atomos_json::Value>(&metadata.write()).expect("JSON"),
            atomos_json::from_str::<atomos_json::Value>(body).expect("JSON")
        );
        assert_eq!(Metadata::read(&metadata.write()), Ok(metadata));
    }
}
