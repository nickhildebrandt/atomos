// SPDX-License-Identifier: Apache-2.0

//! The public address behind somebody else's NAT: an HTTPS service that
//! answers with the address alone (ipify's, icanhazip's), asked over the
//! program's one HTTPS client.
//!
//! [`read`] is pure, and fuzzed (§7).

use std::net::Ipv4Addr;

/// Why the address could not be had from where it is asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be asked.
    #[error("asking {url}: {why}")]
    Unasked {
        /// Where.
        url: String,
        /// What the client said.
        why: ureq::Error,
    },
    /// The answer could not be read.
    #[error("reading what {url} answered: {why}")]
    Unread {
        /// Where.
        url: String,
        /// What the client said.
        why: ureq::Error,
    },
    /// The answer is no address.
    #[error("{url} answered {body:?}, which is no IPv4 address")]
    NotAddress {
        /// Where.
        url: String,
        /// What it answered, trimmed.
        body: String,
    },
}

/// What `url` says the address is: the body, the address alone.
///
/// # Errors
///
/// [`Error`]: what went wrong asking, or a body that is no address.
pub fn asked(agent: &ureq::Agent, url: &str) -> Result<Ipv4Addr, Error> {
    let mut answer = agent
        .get(url)
        .header("User-Agent", crate::USER_AGENT)
        .call()
        .map_err(|why| Error::Unasked {
            url: url.to_owned(),
            why,
        })?;
    let body = answer
        .body_mut()
        .with_config()
        .limit(1024)
        .read_to_string()
        .map_err(|why| Error::Unread {
            url: url.to_owned(),
            why,
        })?;
    read(url, &body)
}

/// The address the body `url` answered with says: the address alone, in
/// IPv4's dotted form, with white space around it or none -- what an
/// address service answers (ipify's, icanhazip's).
///
/// # Errors
///
/// [`Error::NotAddress`] for a body that is anything else, said with the
/// body trimmed.
pub fn read(url: &str, body: &str) -> Result<Ipv4Addr, Error> {
    body.trim().parse().map_err(|_| Error::NotAddress {
        url: url.to_owned(),
        body: body.trim().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Error, read};

    /// An address service's answer (partition, boundary; oracle: such a
    /// service answers the address alone in IPv4's dotted form, RFC 791
    /// section 3.2's four bytes): the address with white space around it or
    /// none is read; anything else -- an IPv6 address, an octet past 255,
    /// two addresses, words, nothing -- is refused, said with its URL and
    /// the body trimmed.
    #[test]
    fn an_answer_is_the_address_alone_and_anything_else_is_refused() {
        let url = "https://api.ipify.example/";
        for (body, address) in [
            ("203.0.113.7", Ipv4Addr::new(203, 0, 113, 7)),
            ("203.0.113.7\n", Ipv4Addr::new(203, 0, 113, 7)),
            (" \t0.0.0.0\r\n", Ipv4Addr::UNSPECIFIED),
            ("255.255.255.255", Ipv4Addr::BROADCAST),
        ] {
            assert_eq!(read(url, body).ok(), Some(address), "{body:?}");
        }
        for body in [
            "",
            " \n",
            "256.0.0.1",
            "2001:db8::7",
            "203.0.113.7 203.0.113.8",
            "203.0.113",
            "<html>203.0.113.7</html>",
        ] {
            let Err(Error::NotAddress {
                url: said,
                body: kept,
            }) = read(url, body)
            else {
                panic!("{body:?} read as an address");
            };
            assert_eq!((said.as_str(), kept.as_str()), (url, body.trim()));
        }
        assert_eq!(
            read(url, " words\n").map_err(|error| error.to_string()),
            Err(format!(
                "{url} answered \"words\", which is no IPv4 address"
            ))
        );
    }
}
