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
//!
//! **Names over TLS** (decision 0207, the coordinator's ruling of
//! 2026-12-29). A machine whose own resolver forwards every name to the
//! project's resolvers over TLS -- a client of a router -- cannot have them
//! answered while its clock stands far behind: its resolver judges the
//! router's certificate by that clock, finds it not valid yet, and answers
//! SERVFAIL. There the program asks those resolvers itself, over TLS on
//! port 853 under each one's name ([`over_tls`], [`OverTls`]): its chain
//! proven against the project's root alone and named for the resolver, its
//! dates judged as the key exchange's are while the clock is not set
//! (`atomos_cryptography::tls::Dates`) -- and nothing asked in the clear.
//! The same resolvers are looked at once a day, the handshake alone
//! ([`look`]): when each one's chain ends, or why it was refused, for the
//! synchroniser to say ahead of the day its router's certificate ends and
//! after it (decision 0392, REQ-TIME-287, REQ-TIME-288).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{self, Dates, ResolverClient, Uninterrupted, Validity};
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
        /// A resolver over TLS took no connection, or did not answer in time.
        #[error("the resolver {name} at {address} did not answer over TLS")]
        Unreached {
            /// The name it proves.
            name: String,
            /// Where it was asked.
            address: SocketAddr,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A resolver over TLS was refused: its chain -- by its root, its name
        /// or its dates -- or its handshake.
        #[error("the resolver {name} at {address} was refused over TLS")]
        Unproven {
            /// The name it was to prove.
            name: String,
            /// Where it was asked.
            address: SocketAddr,
            /// Why, boxed: a TLS refusal is many times the size of every other
            /// way a name goes unanswered.
            #[source]
            source: Box<tls::Error>,
        },
    }
}

impl Error {
    /// The resolver over TLS refused for a certificate of its chain that
    /// ended -- its name, its address and that certificate -- where that
    /// is why no address was found: a router nobody updated for ninety
    /// days (decision 0392), which the synchroniser names as the why of a
    /// key exchange that failed (REQ-TIME-288). None for every other
    /// reason, a certificate not valid yet among them.
    #[must_use]
    pub fn ended(&self) -> Option<(&str, SocketAddr, tls::Untimely)> {
        match self {
            Self::Unproven {
                name,
                address,
                source,
            } => match source.as_ref() {
                tls::Error::OutOfTime { certificate, .. } if certificate.ended => {
                    Some((name.as_str(), *address, *certificate))
                }
                _ => None,
            },
            _ => None,
        }
    }
}

/// What a look at one of the project's resolvers over TLS found -- the
/// handshake alone, no question asked -- which the synchroniser's daily
/// look says ahead of the day and after it (REQ-TIME-287, REQ-TIME-288).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Looked {
    /// Its chain was taken, and ends as this says: its own certificate
    /// and the router's issuing intermediate above it.
    Presented(tls::Ends),
    /// Its chain was refused for a certificate's dates: ended, or not
    /// valid yet.
    OutOfTime(tls::Untimely),
    /// It took the connection and closed it, or reset it, before its
    /// handshake was done: what a router's own front does once its
    /// certificate is outside its time (decision 0392), and what a front
    /// cut off for any other reason does alike.
    Closed,
    /// Anything else -- no connection taken, a chain refused for its root
    /// or its name, a handshake refused -- said as it failed: what the
    /// failed lookups say already, and no claim of a date.
    Failed(String),
}

/// What `result`, a look's handshake as `ResolverClient::look` ended it,
/// found ([`Looked`]): a refusal of a certificate's dates told apart, and
/// a stream that ended or was reset inside the handshake with no
/// certificate refused read as a front that closed before it.
#[must_use]
pub fn looked_by(result: Result<tls::Ends, tls::Error>) -> Looked {
    match result {
        Ok(ends) => Looked::Presented(ends),
        Err(tls::Error::OutOfTime { certificate, .. }) => Looked::OutOfTime(certificate),
        Err(tls::Error::Transport { source, .. })
            if matches!(
                source.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Looked::Closed
        }
        Err(error) => Looked::Failed(atomos_error::said(&error)),
    }
}

/// A look at each of `over`'s resolvers in turn, its chain judged by
/// `dates`, each connection and its handshake within `within`: each
/// resolver by its address and its name, and what was found ([`Looked`]).
/// No question is asked: the look is the handshake alone (REQ-TIME-287).
#[must_use]
pub fn look(over: &OverTls, dates: Dates, within: Duration) -> Vec<(SocketAddr, String, Looked)> {
    over.resolvers
        .iter()
        .map(|(address, name)| {
            let found = match TcpStream::connect_timeout(address, within) {
                Ok(stream) => {
                    let mut bounded = Uninterrupted::new(stream, within);
                    bounded.set_deadline(Some(Instant::now() + within));
                    looked_by(over.client.look(name, bounded, dates))
                }
                Err(error) => Looked::Failed(atomos_error::said(&error)),
            };
            (*address, name.clone(), found)
        })
        .collect()
}

/// The resolvers a machine's names are asked of over TLS, and the client
/// they are asked with (decision 0207, "names over TLS"): each its address
/// on port 853 and the name its certificate proves, in the order they are
/// asked, and a client that trusts the project's root alone.
#[derive(Debug)]
pub struct OverTls {
    /// Each resolver's address, and its name.
    resolvers: Vec<(SocketAddr, String)>,
    /// The client.
    client: ResolverClient,
}

impl OverTls {
    /// The resolvers `resolvers`, each its address and its name, asked with
    /// `client`.
    #[must_use]
    pub const fn new(resolvers: Vec<(SocketAddr, String)>, client: ResolverClient) -> Self {
        Self { resolvers, client }
    }
}

/// Whom a server's name is asked of: the machine's resolvers, in the clear
/// on the machine's own loopback or its network, or the project's over TLS.
#[derive(Debug, Clone)]
pub enum Asked {
    /// The machine's resolvers, as `/etc/resolv.conf` names them.
    Machine(Vec<SocketAddr>),
    /// The project's, over TLS.
    OverTls(Arc<OverTls>),
}

/// `name`'s addresses as [`addresses`] finds them of the machine's
/// resolvers, or as [`over_tls`] does of the project's, their chain judged
/// by `dates`. How that chain was taken is the caller's key exchange's
/// too: both are judged by the same `dates`, and a key exchange made while
/// the clock is not set is made again once it is -- its names asked again
/// then, over a connection judged by the clock (decision 0207).
///
/// # Errors
///
/// [`Error`], as each says.
pub fn found(
    name: &str,
    asked: &Asked,
    dates: Dates,
    within: Duration,
    identifiers: &mut dyn FnMut() -> Result<u16, atomos_cryptography::random::Unavailable>,
) -> Result<Vec<IpAddr>, Error> {
    match asked {
        Asked::Machine(resolvers) => addresses(name, resolvers, within, identifiers),
        Asked::OverTls(over) => {
            over_tls(name, over, dates, within, identifiers).map(|(found, _)| found)
        }
    }
}

/// `name`'s addresses, IPv4's then IPv6's, asked of each of `over`'s
/// resolvers in turn until one answers with any -- over TLS (RFC 7858),
/// each question within `within`, with checking disabled -- and how the
/// resolver's chain was taken, judged by `dates`; an address as `name` is
/// itself, taken as current.
///
/// # Errors
///
/// [`Error`]: a name DNS cannot carry, no identifier drawn, a resolver
/// that took no connection or did not answer ([`Error::Unreached`]), one
/// refused over TLS ([`Error::Unproven`]), or no answer with an address --
/// the last resolver's reason.
pub fn over_tls(
    name: &str,
    over: &OverTls,
    dates: Dates,
    within: Duration,
    identifiers: &mut dyn FnMut() -> Result<u16, atomos_cryptography::random::Unavailable>,
) -> Result<(Vec<IpAddr>, Validity), Error> {
    if let Ok(address) = name.parse::<IpAddr>() {
        return Ok((vec![address], Validity::Current));
    }
    let mut last = None;
    for (address, proven) in &over.resolvers {
        // Both written before anybody is asked: a name DNS cannot carry is
        // refused before a connection is made.
        let questions = [
            query(name, Family::Ipv4, identifiers()?)?,
            query(name, Family::Ipv6, identifiers()?)?,
        ];
        let unreached = |source| Error::Unreached {
            name: proven.clone(),
            address: *address,
            source,
        };
        let stream = match TcpStream::connect_timeout(address, within) {
            Ok(stream) => stream,
            Err(source) => {
                last = Some(unreached(source));
                continue;
            }
        };
        let mut bounded = Uninterrupted::new(stream, within);
        bounded.set_deadline(Some(Instant::now() + within));
        let (mut stream, validity) = match over.client.connect(proven, bounded, dates) {
            Ok(connected) => connected,
            Err(tls::Error::Transport { source, .. }) => {
                last = Some(unreached(source));
                continue;
            }
            Err(source) => {
                last = Some(Error::Unproven {
                    name: proven.clone(),
                    address: *address,
                    source: Box::new(source),
                });
                continue;
            }
        };
        let (mut found, mut failed) = (Vec::new(), None);
        for asked in &questions {
            stream.get_mut().set_deadline(Some(Instant::now() + within));
            match framed(&mut stream, asked) {
                Ok(given) => found.extend(given),
                // A stream that failed or ended carries no further question.
                Err(Error::Unanswered(atomos_dns_exchange::Unanswered::Unreached(source))) => {
                    failed = Some(unreached(source));
                    break;
                }
                Err(error) => failed = Some(error),
            }
        }
        stream.close();
        if !found.is_empty() {
            return Ok((found, validity));
        }
        last = Some(failed.unwrap_or_else(|| Error::Addressless {
            name: name.to_owned(),
        }));
    }
    Err(last.unwrap_or(Error::Unnamed))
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

/// The addresses `asked` is answered with over `stream`, TLS's: one
/// exchange, each message after its length (RFC 7858 section 3.3).
fn framed(stream: &mut (impl Read + Write), asked: &Query) -> Result<Vec<IpAddr>, Error> {
    let answer = atomos_dns_exchange::ask_on(stream, asked.bytes())?;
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
