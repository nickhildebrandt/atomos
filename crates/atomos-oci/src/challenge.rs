// SPDX-License-Identifier: Apache-2.0

//! How a registry says "you need a token, and here is where to get one".
//!
//! Every registry worth talking to answers an unauthenticated request with
//! `401` and a `WWW-Authenticate` header naming the service that issues
//! tokens. Following that header rather than hard-coding Docker Hub's token
//! endpoint is what makes one client work against Docker Hub, GitHub's
//! registry, Quay and a registry somebody runs themselves — all of which
//! answer the same challenge with different addresses.
//!
//! The header's syntax is `Bearer` followed by comma-separated `key="value"`
//! pairs, and the values are quoted because they contain commas and colons.
//! Splitting on commas without accounting for the quotes is the mistake this
//! module exists to not make.

use std::collections::BTreeMap;

/// What a registry asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// Where to ask for a token.
    pub realm: String,
    /// What to ask for it for.
    pub parameters: BTreeMap<String, String>,
}

/// Why a header is no challenge atomos can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A scheme other than `Bearer`.
    #[error("a scheme other than Bearer")]
    NotBearer,
    /// No realm: nowhere to ask for a token.
    #[error("no realm to ask for a token")]
    Realmless,
}

impl Challenge {
    /// Read a `WWW-Authenticate` header.
    ///
    /// # Errors
    ///
    /// [`Error::NotBearer`] for a scheme that is not `Bearer`: a registry
    /// asking for HTTP basic authentication is one atomos has no credentials
    /// for, and pretending to understand the challenge would turn that into a
    /// confusing failure later. [`Error::Realmless`] for one that names no
    /// realm.
    pub fn read(header: &str) -> Result<Self, Error> {
        let rest = header.strip_prefix("Bearer ").ok_or(Error::NotBearer)?;

        let mut parameters = BTreeMap::new();
        for (key, value) in fields(rest) {
            parameters.insert(key, value);
        }
        let realm = parameters.remove("realm").ok_or(Error::Realmless)?;
        Ok(Self { realm, parameters })
    }

    /// The address to ask for a token, with the challenge's own parameters on
    /// it.
    ///
    /// The parameters are passed back exactly as they arrived. A registry that
    /// asks for a scope gets that scope; inventing one here would be guessing
    /// what a registry we have never seen wants.
    #[must_use]
    pub fn token_url(&self) -> String {
        if self.parameters.is_empty() {
            return self.realm.clone();
        }
        let query: Vec<String> = self
            .parameters
            .iter()
            .map(|(key, value)| format!("{key}={}", escape(value)))
            .collect();
        let separator = if self.realm.contains('?') { '&' } else { '?' };
        format!("{}{separator}{}", self.realm, query.join("&"))
    }
}

/// The `key="value"` pairs, with commas inside quotes left alone.
fn fields(rest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut key = String::new();
    let mut value = String::new();
    let mut in_value = false;
    let mut in_quotes = false;

    for character in rest.chars() {
        match character {
            '"' => in_quotes = !in_quotes,
            '=' if !in_value && !in_quotes => in_value = true,
            ',' if !in_quotes => {
                push(&mut out, &mut key, &mut value, &mut in_value);
            }
            _ if in_value => value.push(character),
            _ => key.push(character),
        }
    }
    push(&mut out, &mut key, &mut value, &mut in_value);
    out
}

fn push(
    out: &mut Vec<(String, String)>,
    key: &mut String,
    value: &mut String,
    in_value: &mut bool,
) {
    let name = key.trim().to_owned();
    if !name.is_empty() {
        out.push((name, std::mem::take(value)));
    }
    key.clear();
    value.clear();
    *in_value = false;
}

/// Percent-escape the characters a query string cannot carry.
///
/// Only the ones that actually occur in a scope — a colon separates the parts
/// of `repository:library/debian:pull`, and a slash is inside the name.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            ' ' => out.push_str("%20"),
            '&' => out.push_str("%26"),
            '#' => out.push_str("%23"),
            '+' => out.push_str("%2B"),
            _ => out.push(character),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Challenge, Error};

    #[test]
    fn docker_hubs_challenge_is_read() {
        let challenge = Challenge::read(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#,
        )
        .expect("a bearer challenge");
        assert_eq!(challenge.realm, "https://auth.docker.io/token");
        assert_eq!(challenge.parameters["service"], "registry.docker.io");
    }

    #[test]
    fn an_equals_sign_inside_a_value_is_the_value_s() {
        // Base64 ends in them, quoted or not.
        let challenge = Challenge::read(
            r#"Bearer realm="https://auth.example/token",nonce=YWJj=,service="a=b""#,
        )
        .expect("a bearer challenge");
        assert_eq!(challenge.parameters["nonce"], "YWJj=");
        assert_eq!(challenge.parameters["service"], "a=b");
    }

    #[test]
    fn a_comma_inside_a_value_does_not_split_it() {
        // The mistake this module exists to not make. Scopes contain commas
        // when more than one is asked for.
        let challenge = Challenge::read(
            r#"Bearer realm="https://auth.example/token",scope="repository:a:pull,repository:b:pull""#,
        )
        .expect("a bearer challenge");
        assert_eq!(
            challenge.parameters["scope"],
            "repository:a:pull,repository:b:pull"
        );
        assert_eq!(challenge.parameters.len(), 1);
    }

    #[test]
    fn the_token_address_carries_the_parameters_back_unchanged() {
        // A registry that asks for a scope gets that scope. Inventing one here
        // would be guessing what a registry we have never seen wants.
        let challenge = Challenge::read(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/debian:pull""#,
        )
        .expect("a bearer challenge");
        assert_eq!(
            challenge.token_url(),
            "https://auth.docker.io/token\
             ?scope=repository:library/debian:pull&service=registry.docker.io"
        );
    }

    #[test]
    fn a_realm_that_already_has_a_query_gets_an_ampersand() {
        let challenge =
            Challenge::read(r#"Bearer realm="https://auth.example/token?v=2",service="s""#)
                .expect("a bearer challenge");
        assert_eq!(
            challenge.token_url(),
            "https://auth.example/token?v=2&service=s"
        );
    }

    #[test]
    fn a_realm_on_its_own_is_used_as_it_is() {
        let challenge =
            Challenge::read(r#"Bearer realm="https://auth.example/token""#).expect("a challenge");
        assert_eq!(challenge.token_url(), "https://auth.example/token");
    }

    #[test]
    fn a_scheme_we_have_no_credentials_for_is_not_pretended_to_be_understood() {
        // Turning this into a token request would produce a confusing failure
        // two steps later.
        assert_eq!(
            Challenge::read(r#"Basic realm="registry""#),
            Err(Error::NotBearer)
        );
        assert_eq!(Challenge::read("Bearer"), Err(Error::NotBearer));
        assert_eq!(Error::NotBearer.to_string(), "a scheme other than Bearer");
    }

    #[test]
    fn an_empty_field_between_commas_is_no_parameter() {
        // A trailing comma, or two in a row, leave a field with no name: it
        // is nothing to pass back, not a parameter called "".
        let challenge =
            Challenge::read(r#"Bearer realm="https://auth.example/token",,service="s","#)
                .expect("a challenge");
        assert_eq!(challenge.parameters.len(), 1);
        assert_eq!(
            challenge.token_url(),
            "https://auth.example/token?service=s"
        );
    }

    #[test]
    fn a_challenge_without_a_realm_is_not_one() {
        // There is nowhere to ask, so there is nothing to do with it.
        let refused = Challenge::read(r#"Bearer service="registry.docker.io""#);
        assert_eq!(refused, Err(Error::Realmless));
        assert_eq!(Error::Realmless.to_string(), "no realm to ask for a token");
    }

    #[test]
    fn characters_a_query_string_cannot_carry_are_escaped() {
        let challenge =
            Challenge::read(r#"Bearer realm="https://auth.example/token",scope="a b&c#d+e""#)
                .expect("a challenge");
        assert_eq!(
            challenge.token_url(),
            "https://auth.example/token?scope=a%20b%26c%23d%2Be"
        );
    }
}
