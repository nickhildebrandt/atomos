// SPDX-License-Identifier: Apache-2.0

//! What a registry's token endpoint answers: a JSON object holding the
//! bearer token (the distribution specification's token authentication,
//! as Docker's registry documents it), read from a server somebody else
//! runs -- the one the registry's challenge names.

use atomos_secret::SecretString;
use serde::Deserialize;

atomos_error::error! {
    /// Why an answer is no token.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// The answer is no JSON object of the fields a token answer has, each
        /// of its type.
        #[error("its answer is not a token")]
        Unread,
        /// The answer names neither `token` nor `access_token`.
        #[error("its answer carries no token")]
        Tokenless,
    }
}

/// What a token endpoint answers with.
///
/// Two spellings of one thing: the specification says `token`, and Docker
/// Hub has always also sent `access_token`. Accepting both is one line here
/// and a confusing failure otherwise.
#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

/// The token `body` carries: its `token`, or its `access_token` where it
/// has none. Every other field is passed over.
///
/// The answer is JSON, and so UTF-8 (RFC 8259 section 8.1), all of it;
/// `atomos-json` reads a field it is not asked for as it reads one it is,
/// and refuses it where it would refuse that: bytes of no UTF-8, a lone
/// surrogate, nesting too deep, a number beyond a float. And it is an
/// object: `atomos-json` reads a struct from an array as well, by the order
/// of its fields, which no token endpoint writes.
///
/// # Errors
///
/// [`Refusal`]: the body is no token answer, or one without a token.
pub fn read(body: &[u8]) -> Result<SecretString, Refusal> {
    let text = std::str::from_utf8(body).map_err(|_| Refusal::Unread)?;
    // JSON's white space (RFC 8259 section 2) before the value's first byte.
    if !text
        .trim_start_matches([' ', '\t', '\n', '\r'])
        .starts_with('{')
    {
        return Err(Refusal::Unread);
    }
    let answer: Answer = atomos_json::from_str(text).map_err(|_| Refusal::Unread)?;
    // Both are held to be wiped, the one not taken included.
    let token = answer.token.map(SecretString::from);
    let access_token = answer.access_token.map(SecretString::from);
    token.or(access_token).ok_or(Refusal::Tokenless)
}

#[cfg(test)]
mod tests {
    use super::{Refusal, read};

    /// The token answer's fields (partition; oracle: the distribution
    /// specification's token response, `token` with Docker Hub's
    /// `access_token` beside or instead of it, other fields such as
    /// `expires_in` passed over, and JSON's white space around the object).
    #[test]
    fn a_token_is_the_token_field_or_else_the_access_token_field() {
        let answers: &[(&[u8], &str)] = &[
            (br#"{"token":"t0ken"}"#, "t0ken"),
            (b" \t\r\n{\"token\":\"t0ken\"}\n", "t0ken"),
            (br#"{"access_token":"t0ken"}"#, "t0ken"),
            (br#"{"token":"first","access_token":"second"}"#, "first"),
            (br#"{"token":null,"access_token":"second"}"#, "second"),
            (
                br#"{"token":"t0ken","expires_in":300,"issued_at":"2026-12-24T00:00:00Z"}"#,
                "t0ken",
            ),
        ];
        for &(body, token) in answers {
            assert_eq!(
                read(body).map(|token| token.expose_secret().to_owned()),
                Ok(token.to_owned()),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// What is no token answer (partition; oracle: the same specification:
    /// the answer is a JSON object whose token is a string).
    #[test]
    fn what_is_no_token_answer_is_refused_by_why() {
        let answers: &[(&[u8], Refusal)] = &[
            (b"not json", Refusal::Unread),
            (b"", Refusal::Unread),
            (b"[\"t0ken\"]", Refusal::Unread),
            (b" \t\r\n[\"t0ken\",null]", Refusal::Unread),
            (br#"{"token":7}"#, Refusal::Unread),
            (br#"{"token":"a","token":"b"}"#, Refusal::Unread),
            (b"{\"token\":\"t0ken\",\"other\":\"\x80\"}", Refusal::Unread),
            // An escape of a lone surrogate, which JSON's grammar allows
            // (RFC 8259 section 7) and whose meaning it leaves open (section
            // 8.2), in a field passed over: refused as the same text read
            // would be, as I-JSON asks (RFC 7493 section 2.1).
            (br#"{"token":"t0ken","other":"\ud800"}"#, Refusal::Unread),
            (b"{}", Refusal::Tokenless),
            (br#"{"expires_in":300}"#, Refusal::Tokenless),
            (br#"{"token":null}"#, Refusal::Tokenless),
        ];
        for &(body, refusal) in answers {
            assert_eq!(
                read(body).err(),
                Some(refusal),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(Refusal::Unread.to_string(), "its answer is not a token");
        assert_eq!(
            Refusal::Tokenless.to_string(),
            "its answer carries no token"
        );
    }
}
