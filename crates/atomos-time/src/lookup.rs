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
//! This module writes the query and reads the answer, both pure, through
//! `atomos-dns`'s message (decision 0271); the program sends it over UDP to
//! each `nameserver` of `/etc/resolv.conf` in turn, and over TCP where an
//! answer comes truncated.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::message::{self, Data, Flag, Flags, Message, Question};
use atomos_dns::name::Name;

/// Where the machine says its resolvers are.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The longest answer read over UDP: EDNS(0)'s size is not offered, so
/// RFC 1035's 512 bytes.
pub const LONGEST_DATAGRAM: usize = 512;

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

/// Why a name could not be asked, or an answer is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A name DNS cannot carry, or none a host is named by.
    #[error("{0:?} is no name DNS carries")]
    Name(String),
    /// An answer that is no DNS message.
    #[error("the answer is no DNS message")]
    Unreadable(#[source] atomos_dns::Error),
    /// An answer to another query.
    #[error("an answer to another query")]
    Unasked,
    /// The resolver's refusal, its response code.
    #[error("the resolver answered with response code {0}")]
    Refused(u8),
    /// An answer the resolver cut short, to be asked again over TCP.
    #[error("the answer was cut short, to be asked again over TCP")]
    Truncated,
}

/// A query: the message, and its bytes as they are sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The addresses it asks for.
    family: Family,
    /// The message.
    message: Message,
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
    Ok(Query {
        family,
        message,
        bytes,
    })
}

/// The addresses `answer` gives for `asked`: the records of the type asked,
/// in the order they come, wherever in the answer section a chain of
/// aliases leads.
///
/// # Errors
///
/// [`Malformed`]: an answer to another query, one cut short, a refusal,
/// or bytes that are no answer.
pub fn read(answer: &[u8], asked: &Query) -> Result<Vec<IpAddr>, Malformed> {
    // Another query's identifier: passed over, whatever follows it.
    if answer.get(0..2) != Some(&asked.bytes[0..2]) {
        return Err(Malformed::Unasked);
    }
    let read = match message::read(answer) {
        Ok(read) => read,
        // Cut short where the resolver ran out of room, maybe inside a
        // record (RFC 2181 section 9): asked again over TCP.
        Err(_) if answer.get(2).is_some_and(|flags| flags & 0x02 != 0) => {
            return Err(Malformed::Truncated);
        }
        Err(error) => return Err(Malformed::Unreadable(error)),
    };
    // A response, to the question asked -- its name's case aside (RFC 4343).
    if !read.flags.has(Flag::Response) || read.questions != asked.message.questions {
        return Err(Malformed::Unasked);
    }
    if read.flags.has(Flag::Truncated) {
        return Err(Malformed::Truncated);
    }
    if read.flags.rcode() != message::RCODE_NOERROR {
        return Err(Malformed::Refused(read.flags.rcode()));
    }
    Ok(read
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

/// Why no address was found.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No resolver is named.
    #[error("no resolver is named in {RESOLV_CONF}")]
    Unnamed,
    /// The name is none DNS carries, or every resolver's answer was none.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// A resolver could not be asked, or did not answer in time.
    #[error("the resolver could not be asked")]
    Unasked(#[from] std::io::Error),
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

/// The answer to `asked` from the resolver at `resolver` by `deadline`:
/// over UDP, and over TCP where it came back truncated.
fn answered(asked: &Query, resolver: SocketAddr, deadline: Instant) -> Result<Vec<IpAddr>, Error> {
    let within = left(deadline)?;
    let local: SocketAddr = if resolver.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(resolver)?;
    socket.send(asked.bytes())?;
    let mut bounded = Uninterrupted::new(&socket, within);
    bounded.set_deadline(Some(deadline));
    let mut answer = [0_u8; LONGEST_DATAGRAM];
    // A datagram from another query's past, or another's forged, is
    // passed over until the bound is up -- the whole wait's, however many
    // come.
    loop {
        let length = bounded.received(|socket| socket.recv(&mut answer))?;
        match read(&answer[..length], asked) {
            Err(Malformed::Unasked) => {}
            Err(Malformed::Truncated) => return over_tcp(asked, resolver, deadline),
            other => return Ok(other?),
        }
    }
}

/// The answer to `asked` over TCP (RFC 7766), each message after its
/// length.
#[expect(
    clippy::disallowed_methods,
    reason = "the time service's own connection to a resolver, bounded by the patience its caller keeps -- a product's bound, no test's (CONTRIBUTING.md §5d rule 35)"
)]
fn over_tcp(asked: &Query, resolver: SocketAddr, deadline: Instant) -> Result<Vec<IpAddr>, Error> {
    let stream = TcpStream::connect_timeout(&resolver, left(deadline)?)?;
    let mut stream = Uninterrupted::new(stream, left(deadline)?);
    stream.set_deadline(Some(deadline));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a query of one name is far shorter than the 65,535 bytes a length says"
    )]
    let length = asked.bytes().len() as u16;
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(asked.bytes());
    stream.write_all(&framed)?;
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length)?;
    let mut answer = vec![0_u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer)?;
    Ok(read(&answer, asked)?)
}

/// What is left of a lookup until `deadline`.
///
/// # Errors
///
/// [`Error::Unasked`] of the kind `TimedOut` where nothing is left: the
/// lookup's bound is up, and nothing more is asked.
fn left(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Error::Unasked(std::io::ErrorKind::TimedOut.into()));
    }
    Ok(left)
}

/// The resolvers `text`, a `resolv.conf(5)`, names, in its order: each
/// `nameserver` line's address, on DNS's port 53, the rest of the file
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
                .map(|address| SocketAddr::new(address, 53))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use atomos_dns::Fault;
    use proptest::prelude::{prop_assert, proptest};

    use super::{Family, Malformed, query, read, resolvers};

    /// The answer to `asked`: its header made a response with `flags`, the
    /// question kept, and `records` after it, each owned by a pointer to
    /// the question's name.
    fn answer(asked: &[u8], flags: [u8; 2], records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = asked.to_vec();
        out[2] = flags[0];
        out[3] = flags[1];
        let count = u16::try_from(records.len()).expect("a few");
        out[6..8].copy_from_slice(&count.to_be_bytes());
        for (record_type, data) in records {
            out.extend_from_slice(&[0xc0, 12]);
            out.extend_from_slice(&record_type.to_be_bytes());
            out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            out.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    /// The fault `bytes` are refused for, as no DNS message.
    fn unreadable(bytes: &[u8], asked: &super::Query) -> Fault {
        match read(bytes, asked) {
            Err(Malformed::Unreadable(error)) => error.fault,
            other => panic!("unreadable, not {other:?}"),
        }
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
        let alias = b"\x05other\x07example\x00";
        let given = answer(
            asked.bytes(),
            [0x81, 0x80],
            &[
                (5, alias),
                (1, &[192, 0, 2, 1]),
                (28, &[0; 16]),
                (1, &[192, 0, 2, 2]),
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
            asked.bytes(),
            [0x81, 0x80],
            &[(1, &[192, 0, 2, 1]), (28, &address.octets())],
        );
        assert_eq!(read(&given, &asked), Ok(vec![IpAddr::V6(address)]));
        // Another class is passed over too.
        let mut chaos = answer(asked.bytes(), [0x81, 0x80], &[(28, &address.octets())]);
        let class = asked.bytes().len() + 4;
        chaos[class + 1] = 3;
        assert_eq!(read(&chaos, &asked), Ok(Vec::new()));
    }

    /// Verifies: REQ-TIME-169. Technique: syntax, decision-table. Oracle: specification.
    #[test]
    fn an_answer_that_is_not_the_one_asked_for_is_refused() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let fine = answer(asked.bytes(), [0x81, 0x80], &[(1, &[192, 0, 2, 1])]);
        let mut other = fine.clone();
        other[1] = 8;
        assert_eq!(read(&other, &asked), Err(Malformed::Unasked));
        assert_eq!(read(&fine[..1], &asked), Err(Malformed::Unasked));
        let mut query_not_answer = fine.clone();
        query_not_answer[2] = 0x01;
        assert_eq!(read(&query_not_answer, &asked), Err(Malformed::Unasked));
        let mut renamed = fine.clone();
        renamed[13] = b'x';
        assert_eq!(read(&renamed, &asked), Err(Malformed::Unasked));
        let mut retyped = fine.clone();
        retyped[asked.bytes().len() - 3] = 28;
        assert_eq!(read(&retyped, &asked), Err(Malformed::Unasked));
        // Two questions where one was asked: the second the first again.
        let mut two_questions = asked.bytes().to_vec();
        two_questions[2] = 0x81;
        two_questions[5] = 2;
        two_questions.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(read(&two_questions, &asked), Err(Malformed::Unasked));
        // Case is the name's, not the answer's to decide (RFC 4343).
        let mut shouted = fine.clone();
        shouted[13] = b'N';
        assert!(read(&shouted, &asked).is_ok());
    }

    /// Verifies: REQ-TIME-171. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_and_a_truncation_are_said_as_such() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let failed = answer(asked.bytes(), [0x81, 0x82], &[]);
        assert_eq!(read(&failed, &asked), Err(Malformed::Refused(2)));
        let cut = answer(asked.bytes(), [0x83, 0x80], &[]);
        assert_eq!(read(&cut, &asked), Err(Malformed::Truncated));
        // Cut inside a record, as a resolver out of room may cut it.
        let inside = answer(asked.bytes(), [0x83, 0x80], &[(1, &[192, 0, 2, 1])]);
        assert_eq!(
            read(&inside[..inside.len() - 2], &asked),
            Err(Malformed::Truncated)
        );
    }

    /// Verifies: REQ-TIME-253. Technique: syntax. Oracle: specification.
    #[test]
    fn records_that_end_early_or_point_forward_are_refused() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let length = asked.bytes().len();
        let fine = answer(asked.bytes(), [0x81, 0x80], &[(1, &[192, 0, 2, 1])]);
        assert_eq!(unreadable(&fine[..5], &asked), Fault::HeaderCutShort);
        assert_eq!(unreadable(&fine[..14], &asked), Fault::LabelPastEnd);
        assert_eq!(unreadable(&fine[..length], &asked), Fault::NamePastEnd);
        assert_eq!(unreadable(&fine[..=length], &asked), Fault::PointerCutShort);
        assert_eq!(unreadable(&fine[..length + 5], &asked), Fault::FieldPastEnd);
        assert_eq!(
            unreadable(&fine[..fine.len() - 1], &asked),
            Fault::DataPastEnd
        );
        let mut forward = fine.clone();
        forward[length + 1] = 200;
        assert_eq!(unreadable(&forward, &asked), Fault::PointerNotBackward);
        let mut reserved = fine.clone();
        reserved[length] = 0x80;
        assert_eq!(unreadable(&reserved, &asked), Fault::ReservedLabelType);
        let odd = answer(asked.bytes(), [0x81, 0x80], &[(1, &[192, 0, 2])]);
        assert_eq!(unreadable(&odd, &asked), Fault::DataLength);
        // An address of the other family's length, under the type asked.
        let sixteen = answer(asked.bytes(), [0x81, 0x80], &[(1, &[0; 16])]);
        assert_eq!(unreadable(&sixteen, &asked), Fault::DataLength);
        let six = query("nts.example", Family::Ipv6, 7).expect("a name");
        let four = answer(six.bytes(), [0x81, 0x80], &[(28, &[192, 0, 2, 1])]);
        assert_eq!(unreadable(&four, &six), Fault::DataLength);
        assert!(
            Malformed::Unreadable(atomos_dns::Error::new(5, Fault::DataLength))
                .to_string()
                .contains("no DNS message")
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

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-253. Technique: property. Oracle: invariant.
        #[test]
        fn every_resolver_s_bytes_are_read_or_refused_without_a_panic(
            tail in proptest::collection::vec(proptest::num::u8::ANY, 0..120),
            flags in proptest::num::u8::ANY,
        ) {
            let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
            let mut given = answer(asked.bytes(), [0x80 | flags, 0], &[]);
            given[7] = 3;
            given.extend_from_slice(&tail);
            if let Ok(addresses) = read(&given, &asked) {
                prop_assert!(addresses.len() <= 3);
            }
        }
    }
}
