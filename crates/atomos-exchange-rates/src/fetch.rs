// SPDX-License-Identifier: Apache-2.0

//! The ECB asked for its reference rates over HTTPS -- the one way out of
//! the fetcher, through the one client atomos has ([`atomos_https`]), held
//! to the exchange rates' policy ([`atomos_http_agent::policy::EXCHANGE_RATES`]):
//! OpenSSL with the machine's own trust store, HTTPS alone, the ECB's host
//! alone, over IPv4 -- IPv6 is off as a stack on every atomos machine, and
//! the unit gives the fetcher no IPv6 socket -- no redirect followed, no
//! connection kept, the whole fetch within [`DEADLINE`], and no more than
//! [`LARGEST`] bytes read.
//!
//! **The request says nothing of anyone** (decision 0369): `GET` of
//! [`ECB`], the same for every machine, with the [`USER_AGENT`] that names
//! the client and the project and nothing of the machine or a person,
//! nothing packed accepted (`Accept-Encoding: identity`, an answer in any
//! other coding refused by the one client's one table), and no cookie, no
//! condition and no query.
//!
//! **The address is the program's own.** The program makes its fetcher with
//! [`Fetcher::ecb`], and nothing it reads -- no argument, no variable of
//! its environment, no file -- names another: [`Fetcher::new`] takes an
//! address only from code that links the library, which is what a test
//! does to stand a publisher of its own on the loopback for the ECB.

use std::time::Duration;

use atomos_cryptography::tls::revocation::Checked;

use crate::rates::LARGEST;

/// The ECB's reference rates of the newest day, `eurofxref-daily.xml`.
pub const ECB: &str = "https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml";

/// How the fetcher introduces itself to the ECB: the client and where it
/// is described, and nothing of the machine or a person.
pub const USER_AGENT: &str = concat!(
    "atomos-exchange-rates/",
    env!("CARGO_PKG_VERSION"),
    " +",
    atomos_namespace::website!()
);

/// How long a whole fetch may take, from its connection to its answer's
/// last byte: the exchange rates' policy's deadline.
pub const DEADLINE: Duration = atomos_http_agent::policy::EXCHANGE_RATES.deadline();

/// The bound the ECB's answer is read within: [`LARGEST`] bytes, in the
/// time of the whole fetch (atomos-https's one bounded read).
const TRANSFER: atomos_http_agent::Bound = atomos_http_agent::Bound::new(LARGEST as u64, DEADLINE);

atomos_error::error! {
    /// Why the ECB gave no document.
    #[derive(Debug)]
    pub enum Error {
        /// The ECB could not be asked, or did not answer in time.
        #[error("the ECB could not be asked")]
        Unasked(#[source] atomos_http_agent::Failure),
        /// Its answer was cut short, or did not come whole in time.
        #[error("the ECB's answer could not be read whole")]
        Unread(#[source] atomos_http_agent::Unread),
        /// It answered with another status than a document's.
        #[error("the ECB answered {0}")]
        Status(u16),
        /// Its answer is packed, which was not asked for.
        #[error("the ECB's answer is packed, which was not asked for")]
        Encoding(#[source] atomos_http_agent::Unread),
        /// Its answer is longer than [`LARGEST`].
        #[error("the ECB's answer is longer than the 64 KiB read")]
        TooLarge,
    }
}

/// The ECB, asked over one client.
#[derive(Debug)]
pub struct Fetcher {
    client: atomos_https::Client,
    address: String,
}

impl Fetcher {
    /// The ECB itself, at [`ECB`], on the machine's trust store, its
    /// chain judged as `checked` says -- the machine's revocation source,
    /// made once in the program's `main`: the program's one fetcher.
    #[must_use]
    pub fn ecb(checked: Checked) -> Self {
        Self::new(
            atomos_https::Client::new(atomos_http_agent::policy::EXCHANGE_RATES, checked),
            ECB,
        )
    }

    /// The document at `address`, asked over `client`: a publisher a test
    /// stands for the ECB, trusted alone, and its host handed to the client
    /// ([`atomos_https::Client::reaching`]).
    #[must_use]
    pub fn new(client: atomos_https::Client, address: &str) -> Self {
        Self {
            client,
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
        let response = self
            .client
            .get(&self.address)
            .header("User-Agent", USER_AGENT)
            .accepting(atomos_http::coding::Accepted::identity())
            .call(TRANSFER)
            .map_err(Error::Unasked)?;
        let status = response.status();
        if status != 200 {
            return Err(Error::Status(status));
        }
        response.read().map_err(|why| match why {
            atomos_http_agent::Unread::Oversized { .. } => Error::TooLarge,
            atomos_http_agent::Unread::Coding(_) => Error::Encoding(why),
            why => Error::Unread(why),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_http_agent::Failure;
    use atomos_http_agent::policy::{EXCHANGE_RATES, Family};

    use super::{ECB, Error, Fetcher, USER_AGENT};

    /// Nothing judged by revocation: no server of these tests is reached.
    fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    /// Verifies: REQ-RATES-1. Technique: partition, the program's fetcher's
    /// address, another host's and a plain one handed to its client.
    /// Oracle: specification, the ECB's address over HTTPS alone: another
    /// host is not reached and a plain address not asked, both refused
    /// before anything is sent; its client's policy over IPv4, following no
    /// redirect, within 30 seconds (what a policy states is its client's
    /// agent's configuration: atomos-https's
    /// `every_policy_s_statements_are_its_agent_s_configuration`).
    #[test]
    fn the_ecb_is_asked_over_https_alone_and_no_other_host() {
        assert_eq!(
            (
                EXCHANGE_RATES.family(),
                EXCHANGE_RATES.redirects(),
                EXCHANGE_RATES.deadline().as_secs()
            ),
            (Family::V4, 0, 30)
        );
        assert!(ECB.starts_with("https://www.ecb.europa.eu/"));
        assert!(USER_AGENT.starts_with("atomos-exchange-rates/"));
        assert!(USER_AGENT.ends_with(" +https://atomos.ts13.de"));
        let elsewhere = "https://127.0.0.1:1/stats/eurofxref/eurofxref-daily.xml";
        let unreached = Fetcher::new(
            atomos_https::Client::new(EXCHANGE_RATES, unchecked()),
            elsewhere,
        )
        .fetch();
        assert!(
            matches!(unreached, Err(Error::Unasked(Failure::Unreached { .. }))),
            "{unreached:?}"
        );
        let plain = "http://127.0.0.1:1/stats/eurofxref/eurofxref-daily.xml";
        let insecure = Fetcher::new(
            atomos_https::Client::new(EXCHANGE_RATES, unchecked()).reaching(plain),
            plain,
        )
        .fetch();
        assert!(
            matches!(insecure, Err(Error::Unasked(Failure::Insecure { .. }))),
            "{insecure:?}"
        );
    }
}
