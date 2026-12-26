// SPDX-License-Identifier: Apache-2.0

//! A nonce (RFC 8555 section 6.5): what the server hands out in each
//! response's `Replay-Nonce` and takes back once, in a request's protected
//! header, so that no request is accepted twice.

use std::fmt;

use atomos_cryptography::base64::{decode_url, encode_url};
use serde::{Deserialize, Serialize};

/// The header field a nonce is handed out in.
pub const HEADER: &str = "Replay-Nonce";

/// A nonce: base64url, not empty (RFC 8555 section 6.5.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Nonce(String);

impl Nonce {
    /// The nonce `bytes` are, written in base64url: what a server draws.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self(encode_url(bytes))
    }

    /// The nonce `text` writes, where it is base64url and not empty.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        match decode_url(text) {
            Ok(bytes) if !bytes.is_empty() => Some(Self(text.to_owned())),
            _ => None,
        }
    }

    /// Its text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Nonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::read(&text).ok_or_else(|| {
            serde::de::Error::custom("a nonce is base64url and not empty (RFC 8555 section 6.5.1)")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Nonce;

    /// Verifies: REQ-ACME-6. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_nonce_is_base64url_and_not_empty() {
        let nonce = Nonce::new(&[0xfb; 16]);
        assert_eq!(nonce.as_str(), "-_v7-_v7-_v7-_v7-_v7-w");
        assert_eq!(Nonce::read(nonce.as_str()), Some(nonce.clone()));
        assert_eq!(nonce.to_string(), "-_v7-_v7-_v7-_v7-_v7-w");
        for refused in ["", "+/v7", "oFvnlFP1wIhRlYS2jTaXbA==", "a b"] {
            assert_eq!(Nonce::read(refused), None, "{refused}");
        }
        assert_eq!(
            crate::json::read::<Nonce>("a nonce", "\"\"").map_err(|refused| refused.why),
            Err("a nonce is base64url and not empty (RFC 8555 section 6.5.1)".to_owned())
        );
        assert_eq!(
            crate::json::read::<Nonce>("a nonce", "\"oFvnlFP1wIhRlYS2jTaXbA\""),
            Ok(Nonce::read("oFvnlFP1wIhRlYS2jTaXbA").expect("a nonce"))
        );
    }
}
