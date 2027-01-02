// SPDX-License-Identifier: Apache-2.0

//! The revocation endpoint's request (RFC 7009 section 2.1): a client asks
//! the provider to revoke one of its tokens. The provider answers `200`
//! with no body whether or not it knew the token (section 2.2), and
//! `unsupported_token_type` as an error response
//! ([`crate::error_response::Code::UnsupportedTokenType`]).

use crate::Bearer;
use crate::authentication::{self, Credentials};
use crate::error_response::Code;
use crate::form::{self, Parameters};
use crate::token::Hint;

/// Why a revocation request is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no form of parameters given once.
    #[error("the parameters are unreadable")]
    Form(#[source] form::Error),
    /// It names no token, or one outside `VSCHAR`.
    #[error("the request names no token")]
    Token,
    /// The client's authentication is refused.
    #[error("the client's authentication is refused")]
    Authentication(#[source] authentication::Error),
}

impl Error {
    /// The OAuth error code the provider answers a refused request with.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::Authentication(refused) => refused.code(),
            Self::Form(_) | Self::Token => Code::InvalidRequest,
        }
    }
}

/// A revocation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `token`.
    pub token: Bearer,
    /// `token_type_hint`.
    pub hint: Option<Hint>,
    /// The client's authentication, as the form holds it.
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
            token: crate::introspection::token(&form).ok_or(Error::Token)?,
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

#[cfg(test)]
mod tests {
    use super::{Error, Request};
    use crate::Bearer;
    use crate::error_response::Code;
    use crate::token::Hint;

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification, relation.
    /// RFC 7009 section 2.1's request read and written back.
    #[test]
    fn the_rfc_s_revocation_request_reads_and_writes_back() {
        let body = b"token=45ghiukldjahdnhzdauz&token_type_hint=refresh_token";
        let request = Request::read(body).expect("RFC 7009's request");
        assert_eq!(request.token, Bearer::from("45ghiukldjahdnhzdauz"));
        assert_eq!(request.hint, Some(Hint::RefreshToken));
        assert_eq!(request.write().as_bytes(), body);
        assert_eq!(
            Request::read(b"token_type_hint=refresh_token"),
            Err(Error::Token)
        );
        assert!(matches!(Request::read(b"%"), Err(Error::Form(_))));
        assert_eq!(
            Request::read(b"token=a&client_secret=s").map_err(|error| error.code()),
            Err(Code::InvalidRequest)
        );
        assert_eq!(Error::Token.code(), Code::InvalidRequest);
    }
}
