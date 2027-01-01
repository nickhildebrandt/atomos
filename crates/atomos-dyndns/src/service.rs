// SPDX-License-Identifier: Apache-2.0

//! The public address behind somebody else's NAT: an HTTPS service that
//! answers with the address alone (ipify's, icanhazip's), asked over the
//! program's one HTTPS client.
//!
//! [`read`] is pure, and fuzzed (§7).

use std::net::Ipv4Addr;

atomos_error::error! {
    /// Why the address could not be had from where it is asked. Each says
    /// where once -- by the host and port the client's failure names, or by
    /// the address without its query, which may carry a token
    /// ([`crate::without_query`], §6).
    #[derive(Debug)]
    pub enum Error {
        /// It could not be asked: the client's failure beneath names the host
        /// and port it concerns.
        #[error("asking the address service")]
        Unasked {
            /// What the client said.
            #[source]
            why: atomos_http_agent::Failure,
        },
        /// It answered with a status that is no address: anything but a
        /// success (`2xx`).
        #[error("{url} answered HTTP {status}")]
        Status {
            /// Where.
            url: String,
            /// The status.
            status: u16,
        },
        /// The answer could not be read: the client's refusal beneath names
        /// the host and port it came from.
        #[error("reading what the address service answered")]
        Unread {
            /// Why it was not read.
            #[source]
            why: atomos_http_agent::Unread,
        },
        /// The answer is no text: an address is written in ASCII.
        #[error("{url} answered something that is no UTF-8 text")]
        NotText {
            /// Where.
            url: String,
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
}

/// The most of an answer read where the address is asked, and the time it
/// is given: an address in text and a line's end are far less, and the
/// service's whole conversation is given as long (its policy's deadline).
pub const ANSWER: atomos_http_agent::Bound =
    atomos_http_agent::Bound::new(1024, atomos_http_agent::policy::DYNDNS.deadline());

/// What `url` says the address is, asked by `client`, which reaches its
/// host: the body of a success, the address alone.
///
/// # Errors
///
/// [`Error`]: what went wrong asking, a status other than a success, a
/// body that is no text, or one that is no address.
pub fn asked(client: &atomos_https::Client, url: &str) -> Result<Ipv4Addr, Error> {
    let said = || crate::without_query(url).to_owned();
    let answer = client
        .get(url)
        .header("User-Agent", crate::USER_AGENT)
        .call(ANSWER)
        .map_err(|why| Error::Unasked { why })?;
    let status = answer.status();
    if !(200..300).contains(&status) {
        return Err(Error::Status {
            url: said(),
            status,
        });
    }
    let body = answer.read().map_err(|why| Error::Unread { why })?;
    let body = String::from_utf8(body).map_err(|_| Error::NotText { url: said() })?;
    read(&said(), &body)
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
