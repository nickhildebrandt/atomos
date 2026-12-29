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

/// What a lookup could not do.
#[derive(Debug, thiserror::Error)]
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
    #[must_use]
    pub fn new(client: atomos_https::Client, url: &str, key: Option<&str>) -> Self {
        let host = url
            .split_once("://")
            .map_or(url, |(_, rest)| rest)
            .split(['/', ':'])
            .next()
            .unwrap_or_default()
            .to_owned();
        // Made at its length at once: a text that grows leaves the key
        // behind where it was.
        let url = match key {
            Some(key) => SecretString::from([url, "?key=", key].concat()),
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
    use super::Asker;

    /// The program's client, under the location's policy.
    fn client() -> atomos_https::Client {
        atomos_https::Client::new(atomos_http_agent::policy::LOCATION)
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
