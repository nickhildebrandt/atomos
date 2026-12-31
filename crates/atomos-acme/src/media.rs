// SPDX-License-Identifier: Apache-2.0

//! The media types of the protocol's bodies. A message's own is read by
//! atomos-http's one reader of media types
//! ([`atomos_http::Fields::media_type`]) and compared with these by
//! [`is`], through [`atomos_http::MediaType::is`]. The messages themselves
//! are atomos-http's: a client's [`crate::client::Exchange`] carries an
//! [`atomos_http::Request`], a server is handed the
//! [`atomos_http::server::Inbound`] the HTTP server read and answers an
//! [`atomos_http::Response`], each beside its body. The transport is the
//! caller's -- atomos-https on a client, the CA's HTTP server on a server
//! -- and so are TLS and the connection's limits (RFC 8555 section 6.1).

use atomos_http::MediaType;

/// A request's body media type: a JWS (RFC 8555 section 6.2).
pub const JOSE: &str = "application/jose+json";

/// A problem document's media type (RFC 7807).
pub const PROBLEM: &str = "application/problem+json";

/// An object's media type.
pub const JSON: &str = "application/json";

/// A certificate chain's media type (RFC 8555 section 9.1).
pub const CHAIN: &str = "application/pem-certificate-chain";

/// Whether `media`, a message's own as atomos-http read it, is `essence`,
/// one of the `type/subtype`s above: both compared without regard to
/// case, the parameters aside, as [`MediaType::is`] compares them.
#[must_use]
pub fn is(media: &MediaType, essence: &str) -> bool {
    essence
        .split_once('/')
        .is_some_and(|(top_level, subtype)| media.is(top_level, subtype))
}
