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
//! The header lists challenges (RFC 9110 section 11.6.1): a registry may
//! offer `Basic` beside `Bearer`, and the values are quoted because they
//! contain commas and colons. Splitting on commas without accounting for
//! the quotes is the mistake this module exists to not make; it reads the
//! header by atomos-http's one reader of challenges, which takes a quoted
//! string apart as every other reader of a field in atomos does (decision
//! 0336), compares names without regard to case and refuses a parameter
//! given twice -- two readers that took the first and the last would ask
//! two token services.

use std::collections::BTreeMap;

use atomos_uri::{Query, Reference};

/// What a registry asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// Where to ask for a token: a URI, read once.
    pub realm: Reference,
    /// What to ask for it for.
    pub parameters: BTreeMap<String, String>,
}

atomos_error::error! {
    /// Why a header is no challenge atomos can answer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A header that reads as no list of challenges.
        #[error("the challenge does not read")]
        Unreadable(#[source] atomos_http::Unreadable),
        /// No challenge of the scheme `Bearer`.
        #[error("a scheme other than Bearer")]
        NotBearer,
        /// No realm: nowhere to ask for a token.
        #[error("no realm to ask for a token")]
        Realmless,
        /// A realm that does not read as a URI reference.
        #[error("the realm is no address")]
        Realm(#[source] atomos_uri::Error),
        /// A realm without a scheme: an address relative to nothing.
        #[error("the realm is no absolute address")]
        RelativeRealm,
    }
}

impl Challenge {
    /// Read a `WWW-Authenticate` header: its `Bearer` challenge, among
    /// whatever others it lists. The parameters' names are kept in lower
    /// case, as they are compared without regard to it; their values as
    /// they arrived.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] for a header that lists no challenges that
    /// read -- a parameter given twice among them. [`Error::NotBearer`]
    /// where none is `Bearer`: a registry asking for HTTP basic
    /// authentication alone is one atomos has no credentials for, and
    /// pretending to understand the challenge would turn that into a
    /// confusing failure later. [`Error::Realmless`] for one that names no
    /// realm, [`Error::Realm`] for a realm that is no URI reference, and
    /// [`Error::RelativeRealm`] for one
    /// without a scheme: each is nowhere a token can be asked.
    pub fn read(header: &str) -> Result<Self, Error> {
        let bearer = atomos_http::challenges(header)
            .map_err(Error::Unreadable)?
            .into_iter()
            .find(|challenge| challenge.is("Bearer"))
            .ok_or(Error::NotBearer)?;
        let mut parameters: BTreeMap<String, String> = bearer
            .parameters
            .into_iter()
            .map(|parameter| (parameter.name.to_ascii_lowercase(), parameter.value))
            .collect();
        let realm = parameters.remove("realm").ok_or(Error::Realmless)?;
        let realm = Reference::read(&realm).map_err(Error::Realm)?;
        if realm.scheme().is_none() {
            return Err(Error::RelativeRealm);
        }
        Ok(Self { realm, parameters })
    }

    /// The address to ask for a token, with the challenge's own parameters on
    /// it.
    ///
    /// The parameters are passed back exactly as they arrived. A registry that
    /// asks for a scope gets that scope; inventing one here would be guessing
    /// what a registry we have never seen wants. They follow the realm's own
    /// query, kept as the registry wrote it, written by the one writer of a
    /// query, which escapes every byte of a name or a value but the
    /// unreserved characters (RFC 3986): a token service reads each value
    /// back as it arrived. A realm's fragment, which no request sends, is
    /// dropped.
    #[must_use]
    pub fn token_url(&self) -> String {
        let mut pairs = Query::default();
        for (name, value) in &self.parameters {
            pairs.push(name.as_str(), value.as_str());
        }
        self.realm.with_pairs(&pairs).to_string()
    }
}

#[cfg(test)]
mod tests {
    use atomos_uri::{Component, Fault, Query, Reference};

    use super::{Challenge, Error};

    #[test]
    fn docker_hubs_challenge_is_read() {
        let challenge = Challenge::read(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#,
        )
        .expect("a bearer challenge");
        assert_eq!(challenge.realm.to_string(), "https://auth.docker.io/token");
        assert_eq!(challenge.parameters["service"], "registry.docker.io");
    }

    #[test]
    fn an_equals_sign_inside_a_quoted_value_is_the_value_s_and_a_bare_one_is_refused() {
        // Base64 ends in them: quoted, they are the value's; bare, they are
        // no token (RFC 9110 section 5.6.2), and a reader that took them
        // anyway would read what another refuses.
        let challenge = Challenge::read(
            r#"Bearer realm="https://auth.example/token",nonce="YWJj=",service="a=b""#,
        )
        .expect("a bearer challenge");
        assert_eq!(challenge.parameters["nonce"], "YWJj=");
        assert_eq!(challenge.parameters["service"], "a=b");
        assert_eq!(
            Challenge::read(r#"Bearer realm="https://auth.example/token",nonce=YWJj="#),
            Err(Error::Unreadable(atomos_http::Unreadable::Separator {
                at: 52
            }))
        );
    }

    #[test]
    fn the_bearer_challenge_is_taken_among_several_and_names_are_read_case_aside() {
        // A registry may offer Basic beside Bearer, in one field; the
        // scheme and the names are compared without regard to case (RFC
        // 9110 sections 11.1 and 11.2).
        let challenge = Challenge::read(
            r#"Basic realm="registry", bearer Realm="https://auth.example/token", SERVICE=registry"#,
        )
        .expect("the bearer challenge");
        assert_eq!(challenge.realm.to_string(), "https://auth.example/token");
        assert_eq!(challenge.parameters["service"], "registry");
        assert_eq!(
            challenge.token_url(),
            "https://auth.example/token?service=registry"
        );
    }

    #[test]
    fn a_parameter_given_twice_is_refused() {
        // Two readers that took the first and the last would ask two token
        // services: neither is taken.
        let refused = Challenge::read(
            r#"Bearer realm="https://auth.example/token", realm="https://elsewhere.example/token""#,
        )
        .expect_err("given twice");
        assert_eq!(
            refused,
            Error::Unreadable(atomos_http::Unreadable::Twice {
                name: "realm".to_owned()
            })
        );
        assert_eq!(
            atomos_error::said(&refused),
            "the challenge does not read: the parameter realm is given twice"
        );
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
        let token_url = challenge.token_url();
        assert_eq!(
            token_url,
            "https://auth.docker.io/token\
             ?scope=repository%3Alibrary%2Fdebian%3Apull&service=registry.docker.io"
        );
        let asked = Reference::read(&token_url).expect("an address");
        let query = Query::read(asked.query().expect("a query")).expect("a query");
        assert_eq!(
            query.pairs().collect::<Vec<_>>(),
            [
                ("scope", "repository:library/debian:pull"),
                ("service", "registry.docker.io")
            ]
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
        assert_eq!(Challenge::read("Bearer"), Err(Error::Realmless));
        assert_eq!(
            Challenge::read(""),
            Err(Error::Unreadable(atomos_http::Unreadable::Empty))
        );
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
        // Partition: a space, `&`, `#`, `+` and `=` in a value, and a name
        // a registry wrote in capitals, kept in lower case. Oracle: RFC
        // 3986 sections 2.1 and 3.4.
        let challenge = Challenge::read(
            r#"Bearer realm="https://auth.example/token",scope="a b&c#d+e=f",Nonce="n""#,
        )
        .expect("a challenge");
        assert_eq!(
            challenge.token_url(),
            "https://auth.example/token?nonce=n&scope=a%20b%26c%23d%2Be%3Df"
        );
    }

    #[test]
    fn a_realm_s_own_query_is_kept_before_the_parameters() {
        // Partition: an escape, a pair without `=`, a `+` and a fragment,
        // which no request sends; and a query that is empty. Oracle: RFC
        // 3986 sections 3.4 and 5.2.2, a query written by its owner is
        // opaque to anyone else.
        let challenge = Challenge::read(
            r#"Bearer realm="https://Auth.Example/token?a=%7e&flag&b=c+d#part",service="s""#,
        )
        .expect("a bearer challenge");
        assert_eq!(
            challenge.token_url(),
            "https://auth.example/token?a=%7e&flag&b=c+d&service=s"
        );
        let challenge =
            Challenge::read(r#"Bearer realm="https://auth.example/token?",service="s""#)
                .expect("a bearer challenge");
        assert_eq!(
            challenge.token_url(),
            "https://auth.example/token?service=s"
        );
    }

    #[test]
    fn a_realm_that_is_no_absolute_address_is_refused() {
        // Partition: a realm that does not read, and one without a scheme;
        // and an IPv6 literal, read as one host. Oracle: RFC 3986 sections
        // 3.2.2, 3.4 and 4.3.
        for (header, fault, offset) in [
            (r#"Bearer realm="https://[::1/token""#, Fault::Unclosed, 12),
            (
                r#"Bearer realm="https://auth.example/token?a=%F""#,
                Fault::Escape(Component::Query),
                29,
            ),
        ] {
            let Err(Error::Realm(refused)) = Challenge::read(header) else {
                panic!("{header} was read");
            };
            assert_eq!((refused.fault, refused.offset), (fault, offset), "{header}");
        }
        assert_eq!(
            Challenge::read(r#"Bearer realm="/token""#),
            Err(Error::RelativeRealm)
        );
        let refused = Challenge::read(r#"Bearer realm="token?""#).expect_err("relative");
        assert_eq!(
            atomos_error::said(&refused),
            "the realm is no absolute address"
        );
        let challenge =
            Challenge::read(r#"Bearer realm="https://[2001:db8::1]:8443/token",service="s""#)
                .expect("a bearer challenge");
        assert_eq!(
            challenge.token_url(),
            "https://[2001:db8::1]:8443/token?service=s"
        );
        let said = atomos_error::said(
            &Challenge::read(r#"Bearer realm="https://a b""#).expect_err("no address"),
        );
        assert!(said.starts_with("the realm is no address: "), "{said}");
        // A challenge written by hand keeps every parameter: its realm is
        // a reference already, and nothing is dropped for want of a scheme.
        let challenge = Challenge {
            realm: Reference::read("/token#f").expect("a reference"),
            parameters: [("service".to_owned(), "s".to_owned())].into(),
        };
        assert_eq!(challenge.token_url(), "/token?service=s");
    }
}
