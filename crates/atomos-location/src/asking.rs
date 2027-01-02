// SPDX-License-Identifier: Apache-2.0

//! A lookup asked of the project's service over HTTPS, the one way out of
//! the service: a request [`crate::lookup::request`] made, posted to the
//! service's `geolocate` address with the program's name as its
//! User-Agent, under the location's policy
//! ([`atomos_http_agent::policy::LOCATION`]) -- HTTPS alone, so that the key is
//! never sent in the clear, a redirect to a plain address included -- and
//! the answer of a `2xx` read by [`crate::lookup::read`], at most
//! [`crate::lookup::LARGEST_ANSWER`] bytes of it.
//!
//! The key a service takes rides in the address's query, as Google's
//! Geolocation API asks it; so the address is never said: what fails is
//! said with the service's host alone, and never with what was sent.

use std::fmt;

use atomos_secret::SecretString;

use crate::lookup::{self, Answer, LARGEST_ANSWER};

/// The bound an answer is read within: [`LARGEST_ANSWER`] bytes, in the time
/// a whole lookup is given ([`crate::program::LOOKUP`]).
const ANSWER: atomos_http_agent::Bound =
    atomos_http_agent::Bound::new(LARGEST_ANSWER, crate::program::LOOKUP);

atomos_error::error! {
    /// What a lookup could not do.
    #[derive(Debug)]
    pub enum Error {
        /// The service could not be asked: said without the address, which
        /// carries the key (§6), the client's failure beneath naming the host
        /// and port it concerns.
        #[error("the location service could not be asked")]
        Unasked {
            /// Why.
            #[source]
            why: atomos_http_agent::Failure,
        },
        /// The service answered with an HTTP status other than its answer's.
        #[error("{host} answered with HTTP {status}")]
        Status {
            /// The service's host.
            host: String,
            /// The status.
            status: u16,
        },
        /// The answer could not be read whole: the client's refusal beneath
        /// naming the host and port it came from.
        #[error("the location service's answer could not be read")]
        Unread {
            /// Why.
            #[source]
            why: atomos_http_agent::Unread,
        },
        /// The answer is none the protocol has.
        #[error("{host}'s answer")]
        Answer {
            /// The service's host.
            host: String,
            /// Why.
            #[source]
            why: lookup::Error,
        },
    }
}

/// What a service is said by whose address does not read as a URI
/// reference: no part of it, which may be a secret.
const UNREAD: &str = "an address that does not read";

/// The service a lookup is asked of.
pub struct Asker {
    client: atomos_https::Client,
    /// The address asked, a secret where it carries the key.
    url: SecretString,
    host: String,
}

/// Its host alone: the address may carry a key.
impl fmt::Debug for Asker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Asker")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl Asker {
    /// A service at `url`, asked with `key` where it takes one, over
    /// `client`, which reaches `url`'s host
    /// ([`atomos_https::Client::reaching`]).
    ///
    /// The host is read by the one reader of URI references (RFC 3986): an
    /// IPv6 address in its brackets, a name in lower case. An address with
    /// no authority is said as it reads without what may be a secret
    /// ([`atomos_uri::Reference::said`]), and one that does not read at
    /// all is said by no part of it.
    #[must_use]
    pub fn new(client: atomos_https::Client, url: &str, key: Option<&str>) -> Self {
        let host = match atomos_uri::Reference::read(url) {
            Ok(reference) => reference
                .authority()
                .and_then(atomos_uri::Authority::host)
                .map_or_else(|| reference.said(), ToString::to_string),
            Err(_) => UNREAD.to_owned(),
        };
        // The key is escaped as the one writer of a query escapes a value,
        // every byte but the unreserved characters (RFC 3986), though not
        // through atomos_uri::Query, which holds its values in texts it never
        // wipes. Each text made here that holds the key is wiped when it
        // goes, and each is made at its length at once (`percent::write`
        // too): a text that grows leaves the key behind where it was.
        let url = match key {
            Some(key) => {
                let escaped = SecretString::from(atomos_uri::percent::write(
                    key.as_bytes(),
                    atomos_uri::percent::UNRESERVED,
                ));
                SecretString::from([url, "?key=", escaped.expose_secret()].concat())
            }
            None => SecretString::from(url),
        };
        Self { client, url, host }
    }

    /// The answer to the request `body`.
    ///
    /// # Errors
    ///
    /// [`Error`], where the service could not be asked, answered with
    /// another status than its answer's, or answered what is none.
    pub fn ask(&self, body: &[u8]) -> Result<Answer, Error> {
        let host = || self.host.clone();
        let answer = self
            .client
            .post(self.url.expose_secret())
            .header("User-Agent", crate::USER_AGENT)
            .header("Content-Type", "application/json")
            .send(body, ANSWER)
            .map_err(|why| Error::Unasked { why })?;
        match answer.status() {
            200..=299 => {}
            // The Geolocation API answers "not found" with 404, and that is
            // an answer.
            404 => return Ok(Answer::NotFound),
            status => {
                return Err(Error::Status {
                    host: host(),
                    status,
                });
            }
        }
        let body = answer.read().map_err(|why| Error::Unread { why })?;
        lookup::read(&body).map_err(|why| Error::Answer { host: host(), why })
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};

    use super::Asker;

    /// The program's client, under the location's policy, judging nothing
    /// by revocation: no server of these tests is reached.
    fn client() -> atomos_https::Client {
        atomos_https::Client::new(
            atomos_http_agent::policy::LOCATION,
            Checked::Not(Unchecked::TestAuthority),
        )
    }

    #[test]
    fn the_host_is_said_and_the_key_never() {
        let asker = Asker::new(
            client(),
            "https://www.googleapis.com/geolocation/v1/geolocate",
            Some("secret-key"),
        );
        let debug = format!("{asker:?}");
        assert!(!debug.contains("secret-key"), "{debug}");
        assert_eq!(debug, r#"Asker { host: "www.googleapis.com", .. }"#);
        assert_eq!(
            format!(
                "{:?}",
                Asker::new(client(), "http://127.0.0.1:8080/v1/geolocate", None)
            ),
            r#"Asker { host: "127.0.0.1", .. }"#
        );
        assert_eq!(
            format!("{:?}", Asker::new(client(), "nowhere", None)),
            r#"Asker { host: "nowhere", .. }"#
        );
        assert_eq!(
            format!(
                "{:?}",
                Asker::new(client(), "https://u:secret@Geo.Example.NET/v1", None)
            ),
            r#"Asker { host: "geo.example.net", .. }"#
        );
        assert_eq!(
            format!(
                "{:?}",
                Asker::new(client(), "https://[::1/v1?secret", Some("secret-key"))
            ),
            r#"Asker { host: "an address that does not read", .. }"#
        );
    }

    #[test]
    fn an_ipv6_literal_is_read_as_one_host() {
        // Boundary: an IPv6 address, whose colons the splitter before
        // atomos-uri took for a port's, cutting the host to `[2001`.
        // Oracle: RFC 3986 section 3.2.2.
        let asker = Asker::new(
            client(),
            "https://[2001:DB8::1]:8443/v1/geolocate",
            Some("secret-key"),
        );
        assert_eq!(
            format!("{asker:?}"),
            r#"Asker { host: "[2001:db8::1]", .. }"#
        );
        assert_eq!(
            asker.url.expose_secret(),
            "https://[2001:DB8::1]:8443/v1/geolocate?key=secret-key"
        );
    }

    #[test]
    fn a_key_holding_a_query_s_own_bytes_is_written_escaped() {
        // Partition: `&`, `=`, a space and `+`, each of which the query
        // would otherwise read as its own, and no key at all. Oracle: RFC
        // 3986 sections 2.1 and 3.4.
        let url = "https://geolocation.example.net/v1/geolocate";
        assert_eq!(
            Asker::new(client(), url, Some("a&b=c d+e"))
                .url
                .expose_secret(),
            "https://geolocation.example.net/v1/geolocate?key=a%26b%3Dc%20d%2Be"
        );
        assert_eq!(Asker::new(client(), url, None).url.expose_secret(), url);
    }

    /// §6: a service whose address is none a request is made to is said by
    /// its host, never with the key the address carries -- the HTTP
    /// library's own error would say the address whole (the oracle is the
    /// key); the client refuses it as no address, before its host is held
    /// to the policy, by why -- never by the address.
    #[test]
    fn a_service_that_cannot_be_asked_is_said_without_the_key() {
        let asker = Asker::new(client(), "nowhere", Some("secret-key"));
        let Err(refused) = asker.ask(b"{}") else {
            panic!("an address that is none was asked");
        };
        let said = atomos_error::said(&refused);
        assert_eq!(
            said,
            "the location service could not be asked: the address is none a request is made to: \
             it is no absolute http or https address"
        );
        assert!(!said.contains("secret-key"), "{said}");
    }
}
