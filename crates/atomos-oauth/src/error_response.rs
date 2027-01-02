// SPDX-License-Identifier: Apache-2.0

//! An error response (RFC 6749 sections 4.1.2.1 and 5.2): its code, a
//! description for the client's developer and a page about it, as JSON
//! from the token and the other direct endpoints, or as parameters of the
//! redirect an authorisation ends with ([`crate::authorisation`]).
//!
//! Its code is one of the registered ones a provider of atomos's answers
//! with, a closed list ([`Code`]); a description holds `NQSCHAR` alone
//! (appendix A.6), so that nothing a person may not see is written into
//! it.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::form::Parameters;
use crate::grammar;
use crate::json::{self, Malformed};

/// Why an error response is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no JSON object of an error response.
    #[error("the error response is unreadable")]
    Json(#[source] Malformed),
    /// It names no code, or one of no registered error.
    #[error("the error response names no known error code")]
    Code,
    /// Its description holds a character outside `NQSCHAR`.
    #[error("the error description holds a character outside NQSCHAR")]
    Description,
    /// Its page is no absolute URI.
    #[error("the error page is no absolute URI")]
    Page,
}

/// An error code (the IANA "OAuth Extensions Error Registry" and RFC 6749's
/// own).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Code {
    /// The request misses, repeats or malforms a parameter (RFC 6749).
    InvalidRequest,
    /// The client failed to authenticate (RFC 6749 section 5.2).
    InvalidClient,
    /// The grant is invalid, expired or revoked, or another client's (RFC
    /// 6749 section 5.2).
    InvalidGrant,
    /// The client may not use this grant or response type (RFC 6749).
    UnauthorizedClient,
    /// The grant type is not taken (RFC 6749 section 5.2).
    UnsupportedGrantType,
    /// The response type is not taken (RFC 6749 section 4.1.2.1).
    UnsupportedResponseType,
    /// The scope is invalid, unknown or wider than granted (RFC 6749).
    InvalidScope,
    /// The person or the provider denied the request (RFC 6749; RFC 8628).
    AccessDenied,
    /// The provider failed (RFC 6749 section 4.1.2.1).
    ServerError,
    /// The provider is overloaded or in maintenance (RFC 6749 section
    /// 4.1.2.1).
    TemporarilyUnavailable,
    /// The person has not yet decided on the device code (RFC 8628 section
    /// 3.5).
    AuthorizationPending,
    /// The device polls faster than its interval (RFC 8628 section 3.5).
    SlowDown,
    /// The device code expired (RFC 8628 section 3.5).
    ExpiredToken,
    /// The token's type cannot be revoked here (RFC 7009 section 2.2.1).
    UnsupportedTokenType,
    /// The `request_uri` is unknown or expired (RFC 9101 section 6.2).
    InvalidRequestUri,
    /// A request object is not taken (RFC 9101 section 6.2).
    RequestNotSupported,
    /// The person must log in (OpenID Connect Core section 3.1.2.6).
    LoginRequired,
    /// The person must interact (OpenID Connect Core section 3.1.2.6).
    InteractionRequired,
    /// The person must choose an account (OpenID Connect Core section
    /// 3.1.2.6).
    AccountSelectionRequired,
    /// The person must consent (OpenID Connect Core section 3.1.2.6).
    ConsentRequired,
    /// The request object is invalid (OpenID Connect Core section
    /// 3.1.2.6).
    InvalidRequestObject,
    /// A `request_uri` is not taken (OpenID Connect Core section 3.1.2.6).
    RequestUriNotSupported,
    /// A `registration` parameter is not taken (OpenID Connect Core section
    /// 3.1.2.6).
    RegistrationNotSupported,
    /// The resource asked for is invalid or unknown (RFC 8707 section 2).
    InvalidTarget,
    /// The access token is invalid, expired or revoked (RFC 6750 section
    /// 3.1).
    InvalidToken,
    /// The access token's scope is narrower than the request needs (RFC
    /// 6750 section 3.1).
    InsufficientScope,
    /// A client's software statement is invalid (RFC 7591 section 3.2.2).
    InvalidSoftwareStatement,
    /// A client's software statement is not approved (RFC 7591 section
    /// 3.2.2).
    UnapprovedSoftwareStatement,
    /// A redirect URI of the client's metadata is refused (RFC 7591 section
    /// 3.2.2).
    InvalidRedirectUri,
    /// A field of the client's metadata is refused (RFC 7591 section 3.2.2).
    InvalidClientMetadata,
}

impl Code {
    /// Every code.
    pub const ALL: [Self; 30] = [
        Self::InvalidRequest,
        Self::InvalidClient,
        Self::InvalidGrant,
        Self::UnauthorizedClient,
        Self::UnsupportedGrantType,
        Self::UnsupportedResponseType,
        Self::InvalidScope,
        Self::AccessDenied,
        Self::ServerError,
        Self::TemporarilyUnavailable,
        Self::AuthorizationPending,
        Self::SlowDown,
        Self::ExpiredToken,
        Self::UnsupportedTokenType,
        Self::InvalidRequestUri,
        Self::RequestNotSupported,
        Self::LoginRequired,
        Self::InteractionRequired,
        Self::AccountSelectionRequired,
        Self::ConsentRequired,
        Self::InvalidRequestObject,
        Self::RequestUriNotSupported,
        Self::RegistrationNotSupported,
        Self::InvalidTarget,
        Self::InvalidToken,
        Self::InsufficientScope,
        Self::InvalidSoftwareStatement,
        Self::UnapprovedSoftwareStatement,
        Self::InvalidRedirectUri,
        Self::InvalidClientMetadata,
    ];

    /// Its name, as `error` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidScope => "invalid_scope",
            Self::AccessDenied => "access_denied",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::ExpiredToken => "expired_token",
            Self::UnsupportedTokenType => "unsupported_token_type",
            Self::InvalidRequestUri => "invalid_request_uri",
            Self::RequestNotSupported => "request_not_supported",
            Self::LoginRequired => "login_required",
            Self::InteractionRequired => "interaction_required",
            Self::AccountSelectionRequired => "account_selection_required",
            Self::ConsentRequired => "consent_required",
            Self::InvalidRequestObject => "invalid_request_object",
            Self::RequestUriNotSupported => "request_uri_not_supported",
            Self::RegistrationNotSupported => "registration_not_supported",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidToken => "invalid_token",
            Self::InsufficientScope => "insufficient_scope",
            Self::InvalidSoftwareStatement => "invalid_software_statement",
            Self::UnapprovedSoftwareStatement => "unapproved_software_statement",
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidClientMetadata => "invalid_client_metadata",
        }
    }
}

impl FromStr for Code {
    type Err = Error;

    fn from_str(word: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|code| code.word() == word)
            .ok_or(Error::Code)
    }
}

impl fmt::Display for Code {
    /// Its name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// An error response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// `error`.
    pub code: Code,
    /// `error_description`: text for the client's developer.
    pub description: Option<String>,
    /// `error_uri`: a page about the error.
    pub page: Option<String>,
}

/// The response as its JSON is.
#[derive(Serialize, Deserialize)]
struct Written {
    error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_uri: Option<String>,
}

impl Response {
    /// The response of `code` alone.
    #[must_use]
    pub const fn of(code: Code) -> Self {
        Self {
            code,
            description: None,
            page: None,
        }
    }

    /// The error response `body` holds, a direct endpoint's JSON.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is none.
    pub fn read(body: &[u8]) -> Result<Self, Error> {
        let written: Written = json::read("an error response", body).map_err(Error::Json)?;
        Self::checked(&written.error, written.error_description, written.error_uri)
    }

    /// The response as JSON, as a direct endpoint answers it.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        json::write(&Written {
            error: self.code.word().to_owned(),
            error_description: self.description.clone(),
            error_uri: self.page.clone(),
        })
    }

    /// The response the parameters `form` hold, of a redirect: `None`
    /// where they name no `error`.
    pub(crate) fn from_form(form: &Parameters) -> Result<Option<Self>, Error> {
        form.value("error")
            .map(|code| {
                Self::checked(
                    code,
                    form.value("error_description").map(str::to_owned),
                    form.value("error_uri").map(str::to_owned),
                )
            })
            .transpose()
    }

    /// The response written into `form`.
    pub(crate) fn write_form(&self, form: &mut Parameters) {
        form.set("error", self.code.word());
        form.set_some("error_description", self.description.clone());
        form.set_some("error_uri", self.page.clone());
    }

    /// The response of `code`, `description` and `page`, each held to its
    /// grammar.
    fn checked(
        code: &str,
        description: Option<String>,
        page: Option<String>,
    ) -> Result<Self, Error> {
        if description
            .as_deref()
            .is_some_and(|text| !grammar::described(text))
        {
            return Err(Error::Description);
        }
        if page.as_deref().is_some_and(|text| {
            !atomos_uri::Reference::read(text).is_ok_and(|page| page.scheme().is_some())
        }) {
            return Err(Error::Page);
        }
        Ok(Self {
            code: code.parse()?,
            description,
            page,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Code, Error, Response};
    use crate::form::Parameters;

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification, relation.
    /// RFC 6749 section 5.2's example and RFC 9126 section 2.3's read and
    /// written back.
    #[test]
    fn the_rfcs_error_responses_read_and_write_back() {
        let plain = Response::read(b"{\n  \"error\":\"invalid_request\"\n}").expect("RFC 6749's");
        assert_eq!(plain, Response::of(Code::InvalidRequest));
        assert_eq!(plain.write(), b"{\"error\":\"invalid_request\"}");
        let described = Response::read(
            b"{\n  \"error\": \"invalid_request\",\n  \"error_description\":\n    \"The redirect_uri is not valid for the given client\"\n}",
        )
        .expect("RFC 9126's");
        assert_eq!(
            described.description.as_deref(),
            Some("The redirect_uri is not valid for the given client")
        );
        assert_eq!(Response::read(&described.write()), Ok(described));
    }

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification.
    /// RFC 6749 appendix A.5 to A.8; the IANA registry.
    #[test]
    fn a_code_is_a_registered_one_and_its_texts_keep_their_grammar() {
        for code in Code::ALL {
            assert_eq!(code.word().parse::<Code>(), Ok(code));
            assert_eq!(code.to_string(), code.word());
        }
        // RFC 9449's, DPoP's, which atomos does not speak.
        assert_eq!("invalid_dpop_proof".parse::<Code>(), Err(Error::Code));
        assert_eq!(Response::read(b"{\"error\":\"other\"}"), Err(Error::Code));
        assert_eq!(
            Response::read(b"{\"error\":\"server_error\",\"error_description\":\"a \\\"b\\\"\"}"),
            Err(Error::Description)
        );
        assert_eq!(
            Response::read(b"{\"error\":\"server_error\",\"error_uri\":\"/relative\"}"),
            Err(Error::Page)
        );
        let paged =
            Response::read(b"{\"error\":\"server_error\",\"error_uri\":\"https://a.example/e\"}")
                .expect("a page");
        assert_eq!(paged.page.as_deref(), Some("https://a.example/e"));
        assert!(matches!(Response::read(b"{}"), Err(Error::Json(_))));
        let form = Parameters::read(b"error=access_denied&state=xyz").expect("a form");
        assert_eq!(
            Response::from_form(&form),
            Ok(Some(Response::of(Code::AccessDenied)))
        );
        // A refusal of `prompt=none` (OpenID Connect Core section 3.1.2.6).
        let consent = Parameters::read(b"error=consent_required&state=s").expect("a form");
        assert_eq!(
            Response::from_form(&consent),
            Ok(Some(Response::of(Code::ConsentRequired)))
        );
        let none = Parameters::read(b"code=x").expect("a form");
        assert_eq!(Response::from_form(&none), Ok(None));
        let mut written = Parameters::default();
        paged.write_form(&mut written);
        assert_eq!(Response::from_form(&written), Ok(Some(paged)));
    }
}
