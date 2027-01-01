// SPDX-License-Identifier: Apache-2.0

//! A time server's addresses, asked of the machine's resolver with
//! checking disabled (RFC 4035 §3.2.2, the CD bit) -- for the names of NTS
//! servers, and nothing else.
//!
//! **Why.** A resolver that validates DNSSEC judges signatures by its
//! clock. A machine whose clock is far off -- a router whose real-time
//! clock lost its battery, an image booted months after it was built --
//! finds every signature not valid yet or no longer, and Unbound answers
//! SERVFAIL: the clock is never set, because the names of the servers that
//! would set it cannot be resolved (`docs/modules/unbound.md`, "No clock
//! gate yet"). Switching the resolver's dates off would weaken DNS for the
//! whole network a router serves. Asking with checking disabled weakens
//! nothing: NTS's key exchange proves the server's name with TLS, against
//! the machine's trust store, whatever address DNS gave -- a forged answer
//! leads to a handshake that fails, never to a clock that is set.
//!
//! This module writes the query and reads the addresses of the answer,
//! both pure, through `atomos-dns`'s message (decision 0271), and keeps
//! the time service's policy: both families asked of each `nameserver` of
//! `/etc/resolv.conf` in turn, with checking disabled. Each question is one
//! bounded exchange with one resolver, `atomos-dns-exchange`'s: over UDP,
//! over TCP where the answer comes truncated, and an answer held to the
//! query's id and question there.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use atomos_dns::edns;
use atomos_dns::message::{self, Data, Flag, Flags, Message, Question};
use atomos_dns::name::Name;

/// Where the machine says its resolvers are.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Which addresses are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4's, type A.
    Ipv4,
    /// IPv6's, type AAAA.
    Ipv6,
}

impl Family {
    /// The record type that holds such an address.
    const fn record_type(self) -> u16 {
        match self {
            Self::Ipv4 => message::TYPE_A,
            Self::Ipv6 => message::TYPE_AAAA,
        }
    }
}

atomos_error::error! {
    /// Why a name could not be asked, or an answer gives no address.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A name DNS cannot carry, or none a host is named by.
        #[error("{0:?} is no name DNS carries")]
        Name(String),
        /// The resolver's refusal, its whole response code (RFC 6891 section
        /// 6.1.3).
        #[error("the resolver answered with response code {0}")]
        Refused(u16),
    }
}

/// A query: the addresses it asks for, and its bytes as they are sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The addresses it asks for.
    family: Family,
    /// Its bytes.
    bytes: Vec<u8>,
}

impl Query {
    /// Its bytes, as they are sent.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The query for `name`'s addresses of `family`, under the identifier
/// `identifier` (drawn at random by the caller, RFC 5452): recursion
/// desired, checking disabled.
///
/// # Errors
///
/// [`Malformed::Name`] where `name` is no name DNS carries, or none of
/// ASCII a host is named by -- the root, or one of other characters.
pub fn query(name: &str, family: Family, identifier: u16) -> Result<Query, Malformed> {
    let refused = || Malformed::Name(name.to_owned());
    let asked: Name = name.parse().map_err(|_| refused())?;
    if asked.is_root() || !name.is_ascii() {
        return Err(refused());
    }
    let message = Message {
        id: identifier,
        // RD, and CD (RFC 4035 section 3.2.2).
        flags: Flags::default()
            .with(Flag::RecursionDesired, true)
            .with(Flag::CheckingDisabled, true),
        questions: vec![Question {
            name: asked,
            kind: family.record_type(),
            class: message::CLASS_IN,
        }],
        ..Message::default()
    };
    let bytes = message.bytes().map_err(|_| refused())?;
    Ok(Query { family, bytes })
}

/// The addresses `answer`, the answer to `asked`, gives: the records of
/// the type asked, in the order they come, wherever in the answer section
/// a chain of aliases leads.
///
/// # Errors
///
/// [`Malformed::Refused`] where the resolver answered with a code other
/// than NOERROR, read whole ([`edns::response_code`]): BADVERS, whose
/// header says NOERROR, among them.
pub fn read(answer: &Message, asked: &Query) -> Result<Vec<IpAddr>, Malformed> {
    let code = edns::response_code(answer);
    if code != u16::from(message::RCODE_NOERROR) {
        return Err(Malformed::Refused(code));
    }
    Ok(answer
        .answers
        .iter()
        .filter(|record| record.class == message::CLASS_IN)
        .filter_map(|record| match (asked.family, &record.data) {
            (Family::Ipv4, Data::Address4(address)) => Some(IpAddr::V4(*address)),
            (Family::Ipv6, Data::Address6(address)) => Some(IpAddr::V6(*address)),
            _ => None,
        })
        .collect())
}

atomos_error::error! {
    /// Why no address was found.
    #[derive(Debug)]
    pub enum Error {
        /// No resolver is named.
        #[error("no resolver is named in {RESOLV_CONF}")]
        Unnamed,
        /// The name is none DNS carries, or every resolver's answer was none.
        #[error(transparent)]
        Malformed(#[from] Malformed),
        /// A resolver could not be asked, did not answer in time, or gave an
        /// answer that does not read.
        #[error("the resolver gave no answer")]
        Unanswered(#[from] atomos_dns_exchange::Unanswered),
        /// Every resolver answered, and none with an address.
        #[error("{name} has no address")]
        Addressless {
            /// The name asked.
            name: String,
        },
        /// No identifier could be drawn for a query (RFC 5452): nothing is
        /// asked with one foretold, and the next round asks again.
        #[error("no query was asked")]
        Unrandom(#[from] atomos_cryptography::random::Unavailable),
    }
}

/// `name`'s addresses, IPv4's then IPv6's, asked of each of `resolvers` in
/// turn until one answers with any, with checking disabled, the whole
/// lookup within `within` -- every question, every resolver and a question
/// asked again over TCP sharing one deadline --; an address as `name` is
/// itself. `identifiers` draws each query's identifier (RFC 5452: at
/// random).
///
/// # Errors
///
/// [`Error`]: no resolver, a name DNS cannot carry, no identifier drawn,
/// or no answer with an address by the deadline -- the last resolver's
/// reason.
pub fn addresses(
    name: &str,
    resolvers: &[SocketAddr],
    within: Duration,
    identifiers: &mut dyn FnMut() -> Result<u16, atomos_cryptography::random::Unavailable>,
) -> Result<Vec<IpAddr>, Error> {
    if let Ok(address) = name.parse::<IpAddr>() {
        return Ok(vec![address]);
    }
    let deadline = Instant::now() + within;
    let mut last = None;
    for resolver in resolvers {
        let (mut found, mut failed) = (Vec::new(), None);
        for family in [Family::Ipv4, Family::Ipv6] {
            let asked = query(name, family, identifiers()?)?;
            match answered(&asked, *resolver, deadline) {
                Ok(given) => found.extend(given),
                Err(error) => failed = Some(error),
            }
        }
        if !found.is_empty() {
            return Ok(found);
        }
        last = Some(failed.unwrap_or_else(|| Error::Addressless {
            name: name.to_owned(),
        }));
    }
    Err(last.unwrap_or(Error::Unnamed))
}

/// The addresses the resolver at `resolver` answers `asked` with by
/// `deadline`: one exchange, over UDP and over TCP where the answer came
/// truncated, the whole of it by the lookup's one deadline.
fn answered(asked: &Query, resolver: SocketAddr, deadline: Instant) -> Result<Vec<IpAddr>, Error> {
    let answer = atomos_dns_exchange::ask(resolver, asked.bytes(), deadline)?;
    Ok(read(&answer.message, asked)?)
}

/// The resolvers `text`, a `resolv.conf(5)`, names, in its order: each
/// `nameserver` line's address, on DNS's port, the rest of the file
/// ignored.
#[must_use]
pub fn resolvers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next())
                .flatten()
                .and_then(|address| address.split('%').next()?.parse::<IpAddr>().ok())
                .map(|address| SocketAddr::new(address, atomos_dns::PORT))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use atomos_dns::message::{self, CLASS_IN, Data, Message, RCODE_SERVFAIL, Record};

    use super::{Family, Malformed, query, read, resolvers};

    /// The answer to `asked`, as a resolver makes it ([`Message::reply_to`]),
    /// with `records`, each owned by the question's name, of class `class`.
    fn answer(asked: &super::Query, class: u16, records: &[Data]) -> Message {
        let asked = message::read(asked.bytes()).expect("a query");
        let mut reply = Message::reply_to(&asked);
        for data in records {
            reply.answers.push(Record {
                name: asked.questions[0].name.clone(),
                class,
                ttl: 60,
                data: data.clone(),
            });
        }
        reply
    }

    /// Verifies: REQ-TIME-46. Technique: partition. Oracle: specification.
    #[test]
    fn a_query_asks_with_checking_disabled_and_recursion_desired() {
        let asked = query("ptbtime1.ptb.de.", Family::Ipv4, 0xbeef).expect("a name");
        let asked = asked.bytes();
        assert_eq!(&asked[0..4], &[0xbe, 0xef, 0x01, 0x10]);
        assert_eq!(&asked[4..6], &[0, 1]);
        assert_eq!(&asked[12..21], b"\x08ptbtime1");
        assert_eq!(&asked[asked.len() - 4..], &[0, 1, 0, 1]);
        let six = query("a.example", Family::Ipv6, 1).expect("a name");
        assert_eq!(&six.bytes()[six.bytes().len() - 4..], &[0, 28, 0, 1]);
    }

    /// Verifies: REQ-TIME-252. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_name_dns_cannot_carry_is_not_asked() {
        let long = "a".repeat(64);
        let longest = ["abc"; 70].join(".");
        for name in [
            "",
            ".",
            "a..b",
            long.as_str(),
            longest.as_str(),
            "\u{e9}.example",
        ] {
            assert_eq!(
                query(name, Family::Ipv4, 1),
                Err(Malformed::Name(name.to_owned())),
                "{name}"
            );
        }
    }

    /// Verifies: REQ-TIME-253. Technique: partition. Oracle: specification.
    #[test]
    fn the_addresses_asked_for_are_read_and_others_passed_over() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let given = answer(
            &asked,
            CLASS_IN,
            &[
                Data::CanonicalName("other.example".parse().expect("a name")),
                Data::Address4(Ipv4Addr::new(192, 0, 2, 1)),
                Data::Address6(Ipv6Addr::UNSPECIFIED),
                Data::Address4(Ipv4Addr::new(192, 0, 2, 2)),
            ],
        );
        assert_eq!(
            read(&given, &asked),
            Ok(vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            ])
        );
        let asked = query("nts.example", Family::Ipv6, 7).expect("a name");
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let given = answer(
            &asked,
            CLASS_IN,
            &[
                Data::Address4(Ipv4Addr::new(192, 0, 2, 1)),
                Data::Address6(address),
            ],
        );
        assert_eq!(read(&given, &asked), Ok(vec![IpAddr::V6(address)]));
        // Another class is passed over too: CHAOS.
        let chaos = answer(&asked, 3, &[Data::Address6(address)]);
        assert_eq!(read(&chaos, &asked), Ok(Vec::new()));
    }

    /// Verifies: REQ-TIME-171. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_is_said_with_its_code() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let mut failed = answer(&asked, CLASS_IN, &[]);
        failed.flags = failed.flags.with_rcode(RCODE_SERVFAIL);
        assert_eq!(read(&failed, &asked), Err(Malformed::Refused(2)));
        assert_eq!(
            Malformed::Refused(2).to_string(),
            "the resolver answered with response code 2"
        );
    }

    /// Verifies: REQ-TIME-171. A refusal is read by its whole response
    /// code: BADVERS, whose header says NOERROR and whose OPT says the rest,
    /// refuses, though its answer section holds an address. Technique: error
    /// guessing, a reply the exchange should never pass. Oracle: RFC 6891
    /// sections 6.1.3 and 9 (BADVERS is 16).
    #[test]
    fn a_refusal_is_read_by_its_whole_response_code() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let mut badvers = answer(
            &asked,
            CLASS_IN,
            &[Data::Address4(Ipv4Addr::new(192, 0, 2, 1))],
        );
        let edns = atomos_dns::edns::Edns {
            payload: 1232,
            extended_rcode: 1,
            version: 0,
            dnssec_ok: false,
            attributes: Vec::new(),
        };
        badvers.additionals.push(edns.record().expect("an OPT"));
        assert_eq!(
            read(&badvers, &asked),
            Err(Malformed::Refused(atomos_dns::edns::RCODE_BADVERS))
        );
    }

    /// Verifies: REQ-TIME-172. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn the_resolvers_are_the_nameserver_lines_in_their_order() {
        let text = "# by atomos\nsearch example\nnameserver 127.0.0.53\n\
                    nameserver fe80::1%eth0\nnameserver\nnameserver nonsense\noptions edns0\n";
        assert_eq!(
            resolvers(text),
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 53),
            ]
        );
    }
}
