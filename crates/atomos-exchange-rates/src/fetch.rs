// SPDX-License-Identifier: Apache-2.0

//! The ECB asked for its reference rates over HTTPS -- the one way out of
//! the fetcher, through the one client atomos has ([`atomos_https`]):
//! OpenSSL with the machine's own trust store, HTTPS alone, over IPv4 --
//! IPv6 is off as a stack on every atomos machine, and the unit gives the
//! fetcher no IPv6 socket -- no redirect followed, the whole fetch within
//! [`DEADLINE`], and no more than [`LARGEST`] bytes read.
//!
//! **The request says nothing of anyone** (decision 0369): `GET` of
//! [`ECB`], the same for every machine, with the [`USER_AGENT`] that names
//! the client and the project and nothing of the machine or a person, and
//! no cookie, no condition and no query.
//!
//! **The address is the program's own.** The program makes its fetcher with
//! [`Fetcher::ecb`], and nothing it reads -- no argument, no variable of
//! its environment, no file -- names another: [`Fetcher::new`] takes an
//! address only from code that links the library, which is what a test
//! does to stand a publisher of its own on the loopback for the ECB.

use std::time::Duration;

use crate::rates::LARGEST;

/// The ECB's reference rates of the newest day, `eurofxref-daily.xml`.
pub const ECB: &str = "https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml";

/// How the fetcher introduces itself to the ECB: the client and where it
/// is described, and nothing of the machine or a person.
pub const USER_AGENT: &str = concat!(
    "atomos-exchange-rates/",
    env!("CARGO_PKG_VERSION"),
    " +https://atomos.ts13.de"
);

/// How long a whole fetch may take, from its connection to its answer's
/// last byte.
pub const DEADLINE: Duration = Duration::from_secs(30);

/// Why the ECB gave no document.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The ECB could not be asked, or did not answer in time.
    #[error("the ECB could not be asked")]
    Unasked(#[source] ureq::Error),
    /// Its answer was cut short, or did not come whole in time.
    #[error("the ECB's answer could not be read whole")]
    Unread(#[source] ureq::Error),
    /// It answered with another status than a document's.
    #[error("the ECB answered {0}")]
    Status(u16),
    /// Its answer is packed, which was not asked for.
    #[error("the ECB's answer is packed as {0:?}, which was not asked for")]
    Encoding(String),
    /// Its answer is longer than [`LARGEST`].
    #[error("the ECB's answer is longer than the 64 KiB read")]
    TooLarge,
}

/// What every agent the fetcher asks with is configured with: HTTPS alone,
/// IPv4 alone, no redirect, a status read here rather than an error of the
/// client's, the whole fetch within [`DEADLINE`], and no connection kept.
#[must_use]
pub fn configuration() -> atomos_https::Configuration {
    ureq::Agent::config_builder()
        .max_idle_connections(0)
        .https_only(true)
        .ip_family(ureq::config::IpFamily::Ipv4Only)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(DEADLINE))
}

/// The ECB, asked over one agent.
#[derive(Debug)]
pub struct Fetcher {
    agent: ureq::Agent,
    address: String,
}

impl Fetcher {
    /// The ECB itself, at [`ECB`], on the machine's trust store: the
    /// program's one fetcher.
    #[must_use]
    pub fn ecb() -> Self {
        Self::new(atomos_https::agent(configuration()), ECB)
    }

    /// The document at `address`, asked over `agent`: a publisher a test
    /// stands for the ECB, trusted alone.
    #[must_use]
    pub fn new(agent: ureq::Agent, address: &str) -> Self {
        Self {
            agent,
            address: address.to_owned(),
        }
    }

    /// The document the ECB answers with, as it came.
    ///
    /// # Errors
    ///
    /// [`Error`], where it could not be asked, answered otherwise than with
    /// 200, packed its answer or sent more than [`LARGEST`] bytes.
    pub fn fetch(&self) -> Result<Vec<u8>, Error> {
        let mut response = self
            .agent
            .get(&self.address)
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(Error::Unasked)?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(Error::Status(status));
        }
        if let Some(encoding) = response
            .headers()
            .get("content-encoding")
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .filter(|encoding| encoding != "identity")
        {
            return Err(Error::Encoding(encoding));
        }
        response
            .body_mut()
            .with_config()
            // One more than the largest: ureq refuses the read that would
            // find the end once the limit is read, so that an answer of the
            // largest length itself is read whole.
            .limit(u64::try_from(LARGEST).unwrap_or(u64::MAX) + 1)
            .read_to_vec()
            .map_err(|why| match why {
                ureq::Error::BodyExceedsLimit(_) => Error::TooLarge,
                why => Error::Unread(why),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{DEADLINE, ECB, USER_AGENT, configuration};

    /// Verifies: REQ-RATES-1. Technique: scenario, the agent's
    /// configuration. Oracle: specification, HTTPS alone, IPv4 alone, no
    /// redirect, a deadline.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test reads back the configuration atomos-https is handed, never making it an agent (CONTRIBUTING.md §5d rule 38)"
    )]
    fn the_ecb_is_asked_over_https_and_ipv4_alone_and_followed_nowhere() {
        let configured = configuration().build();
        assert!(configured.https_only());
        assert_eq!(configured.ip_family(), ureq::config::IpFamily::Ipv4Only);
        assert_eq!(configured.max_redirects(), 0);
        assert_eq!(configured.max_idle_connections(), 0);
        assert!(!configured.http_status_as_error());
        assert_eq!(configured.timeouts().global, Some(DEADLINE));
        assert!(ECB.starts_with("https://www.ecb.europa.eu/"));
        assert!(USER_AGENT.starts_with("atomos-exchange-rates/"));
        assert!(USER_AGENT.ends_with(" +https://atomos.ts13.de"));
    }
}
