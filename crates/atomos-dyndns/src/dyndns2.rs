// SPDX-License-Identifier: Apache-2.0

//! The dyndns2 update: `GET <server>?hostname=<domain>&myip=<address>` over
//! HTTPS with the account as Basic authentication, and the provider's answer
//! read as Dyn's Remote Access API documents its return codes -- which say
//! whether to go on, to wait, or to stop until somebody changes something
//! (help.dyn.com, "Return Codes").

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_secret::SecretString;

/// How long to wait after an answer that says to try later: Dyn's own
/// thirty minutes for `dnserr`, and the same for `911`, for which it names
/// no time.
pub const LATER: Duration = Duration::from_mins(30);

/// The most of a provider's answer read, and the time it is given: a
/// return code and an address are far less, and the service's whole
/// conversation is given as long (its policy's deadline).
pub const ANSWER: atomos_http_agent::Bound =
    atomos_http_agent::Bound::new(4096, atomos_http_agent::policy::DYNDNS.deadline());

atomos_error::error! {
    /// Why the provider could not be asked, or its answer not read. Each says
    /// the provider's server -- by the host and port the client's failure
    /// names, or by its address without its query, which may carry a token
    /// ([`crate::without_query`], §6) -- once.
    #[derive(Debug)]
    pub enum Error {
        /// It could not be asked: the client's failure beneath names the host
        /// and port it concerns.
        #[error("asking the provider's server")]
        Unasked {
            /// What the client said.
            #[source]
            why: atomos_http_agent::Failure,
        },
        /// It answered with a status that is neither a success (`2xx`) nor
        /// one the update reads as an outcome (`401`, `429`).
        #[error("{server} answered HTTP {status}")]
        Status {
            /// The provider's server.
            server: String,
            /// The status.
            status: u16,
        },
        /// Its answer could not be read: the client's refusal beneath names
        /// the host and port it came from.
        #[error("reading what the provider's server answered")]
        Unread {
            /// Why it was not read.
            #[source]
            why: atomos_http_agent::Unread,
        },
        /// Its answer is no text: a return code is written in ASCII.
        #[error("{server} answered something that is no UTF-8 text")]
        NotText {
            /// The provider's server.
            server: String,
        },
    }
}

/// What an answer means for what happens next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The record is the address now.
    Kept,
    /// The record was the address already (`nochg`): not to be repeated,
    /// which a provider counts as abuse.
    Unchanged,
    /// Nothing more until somebody changes the configuration: why.
    Stop(&'static str),
    /// Not now, and why.
    Later(Duration, &'static str),
}

/// The update's URL: `server` and the query of `hostname` and `myip`, in
/// that order, written by the one writer of a query, every byte of a value
/// but the unreserved characters escaped (RFC 3986).
#[must_use]
pub fn url(server: &str, domain: &str, address: Ipv4Addr) -> String {
    let mut query = atomos_uri::Query::default();
    query.push("hostname", domain);
    query.push("myip", address.to_string());
    format!("{server}?{query}")
}

/// What the provider's answer means: its first word.
#[must_use]
pub fn outcome(answer: &str) -> Outcome {
    match answer.split_whitespace().next().unwrap_or_default() {
        "good" => Outcome::Kept,
        "nochg" => Outcome::Unchanged,
        "badauth" => {
            Outcome::Stop("badauth: the account and password are not one the provider knows")
        }
        "!donator" => {
            Outcome::Stop("!donator: the update asked for what the account does not have")
        }
        "notfqdn" => Outcome::Stop("notfqdn: the domain is not a fully qualified name"),
        "nohost" => Outcome::Stop("nohost: the domain is not this account's to update"),
        "numhost" => Outcome::Stop("numhost: too many names in one update"),
        "abuse" => {
            Outcome::Stop("abuse: the provider has blocked the domain for updating too often")
        }
        "badagent" => Outcome::Stop("badagent: the provider refuses this client"),
        "dnserr" => Outcome::Later(LATER, "dnserr: the provider's DNS failed"),
        "911" => Outcome::Later(LATER, "911: the provider has a problem of its own"),
        _ => Outcome::Later(LATER, "an answer this client does not know"),
    }
}

/// Ask `server` to make `address` the domain's, as `username` with
/// `password`, by `client`, which reaches its host.
///
/// # Errors
///
/// [`Error`]: what went wrong asking -- the provider unreachable, or a
/// status other than a success, the refusal of the account, which is an
/// [`Outcome::Stop`], and too many requests, which is an [`Outcome::Later`].
pub fn send(
    client: &atomos_https::Client,
    server: &str,
    (username, password): (&str, &str),
    domain: &str,
    address: Ipv4Addr,
) -> Result<Outcome, Error> {
    // Each text of ours that holds the password is made at its length at
    // once and wiped when it goes: one that grows leaves it behind where it
    // was. The HTTP client's copies are not ours to wipe: atomos-https
    // copies the header into the request it builds, which it holds until
    // the answer's head is read -- before this function returns -- and
    // writes the request's head into a buffer of its own; neither is wiped.
    let pair = SecretString::from([username, ":", password].concat());
    let credentials = SecretString::from(atomos_cryptography::base64::encode(
        pair.expose_secret().as_bytes(),
    ));
    let authorization = SecretString::from(["Basic ", credentials.expose_secret()].concat());
    let said = || crate::without_query(server).to_owned();
    let answer = client
        .get(&url(server, domain, address))
        .header("User-Agent", crate::USER_AGENT)
        .header("Authorization", authorization.expose_secret())
        .call(ANSWER)
        .map_err(|why| Error::Unasked { why })?;
    match answer.status() {
        200..=299 => {}
        401 => {
            return Ok(Outcome::Stop(
                "HTTP 401: the account and password are not one the provider knows",
            ));
        }
        // Asked again a minute later, a provider that is counting would only
        // count on.
        429 => {
            return Ok(Outcome::Later(
                LATER,
                "HTTP 429: the provider asks to be asked less often",
            ));
        }
        status => {
            return Err(Error::Status {
                server: said(),
                status,
            });
        }
    }
    let body = answer.read().map_err(|why| Error::Unread { why })?;
    let body = String::from_utf8(body).map_err(|_| Error::NotText { server: said() })?;
    Ok(outcome(&body))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{LATER, Outcome, outcome, url};

    #[test]
    fn the_update_names_the_domain_and_the_address() {
        assert_eq!(
            url(
                "https://dyndns.example.net/nic/update",
                "office.example.com",
                Ipv4Addr::new(203, 0, 113, 7)
            ),
            "https://dyndns.example.net/nic/update?hostname=office.example.com&myip=203.0.113.7"
        );
    }

    #[test]
    fn a_domain_holding_a_query_s_own_bytes_is_written_escaped() {
        // Partition: `&`, `=`, a space and `+`, each of which a query
        // would otherwise read as its own. Oracle: RFC 3986 sections 2.1
        // and 3.4.
        assert_eq!(
            url(
                "https://dyndns.example.net/nic/update",
                "a&b=c d+e",
                Ipv4Addr::new(203, 0, 113, 7)
            ),
            "https://dyndns.example.net/nic/update?hostname=a%26b%3Dc%20d%2Be&myip=203.0.113.7"
        );
    }

    #[test]
    fn each_answer_says_whether_to_go_on_wait_or_stop() {
        assert_eq!(outcome("good 203.0.113.7"), Outcome::Kept);
        assert_eq!(outcome("nochg 203.0.113.7\n"), Outcome::Unchanged);
        for stop in [
            "badauth", "!donator", "notfqdn", "nohost", "numhost", "abuse", "badagent",
        ] {
            assert!(
                matches!(outcome(stop), Outcome::Stop(why) if why.starts_with(stop)),
                "{stop}"
            );
        }
        for later in ["dnserr", "911", "", "something new"] {
            assert!(
                matches!(outcome(later), Outcome::Later(wait, _) if wait == LATER),
                "{later:?}"
            );
        }
    }
}
