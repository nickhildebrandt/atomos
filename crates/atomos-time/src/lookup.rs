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
//! This module writes the query and reads the answer, both pure; the
//! program sends it over UDP to each `nameserver` of `/etc/resolv.conf`
//! in turn, and over TCP where an answer comes truncated.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;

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
            Self::Ipv4 => 1,
            Self::Ipv6 => 28,
        }
    }
}

/// Why a name could not be asked, or an answer is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A name DNS cannot carry.
    #[error("{0:?} is no name DNS carries")]
    Name(String),
    /// An answer shorter than what it says it holds.
    #[error("the answer ends before what it says it holds")]
    Short,
    /// An answer to another query.
    #[error("an answer to another query")]
    Unasked,
    /// A name in the answer that points in a loop or forward.
    #[error("a name in the answer points where no name may")]
    Pointer,
    /// The resolver's refusal, its response code.
    #[error("the resolver answered with response code {0}")]
    Refused(u8),
    /// An answer the resolver cut short, to be asked again over TCP.
    #[error("the answer was cut short, to be asked again over TCP")]
    Truncated,
}

/// The query for `name`'s addresses of `family`, under the identifier
/// `identifier` (drawn at random by the caller, RFC 5452): recursion
/// desired, checking disabled.
///
/// # Errors
///
/// [`Malformed::Name`] where `name` is no name DNS carries.
pub fn query(name: &str, family: Family, identifier: u16) -> Result<Vec<u8>, Malformed> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let refused = || Malformed::Name(name.to_owned());
    if name.is_empty() || name.len() > 253 {
        return Err(refused());
    }
    let mut out = Vec::with_capacity(18 + name.len());
    out.extend_from_slice(&identifier.to_be_bytes());
    // RD, and CD (RFC 4035 §3.2.2); one question.
    out.extend_from_slice(&[0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let length = u8::try_from(label.len()).map_err(|_| refused())?;
        if length == 0 || length > 63 || !label.is_ascii() {
            return Err(refused());
        }
        out.push(length);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&family.record_type().to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    Ok(out)
}

/// The addresses `answer` gives for `asked`, the query it answers: the
/// records of the type asked, in the order they come, wherever in the
/// answer section a chain of aliases leads.
///
/// # Errors
///
/// [`Malformed`]: an answer to another query, one cut short, a refusal,
/// or bytes that are no answer.
pub fn read(answer: &[u8], asked: &[u8]) -> Result<Vec<IpAddr>, Malformed> {
    if answer.len() < 12 || asked.len() < 12 {
        return Err(Malformed::Short);
    }
    // The same identifier, a response, and the question asked, byte for
    // byte but for the case of its letters.
    let question = &asked[12..];
    if answer[0..2] != asked[0..2]
        || answer[2] & 0x80 == 0
        || answer.len() < 12 + question.len()
        || !answer[12..12 + question.len()].eq_ignore_ascii_case(question)
        || answer[4..6] != [0, 1]
    {
        return Err(Malformed::Unasked);
    }
    if answer[2] & 0x02 != 0 {
        return Err(Malformed::Truncated);
    }
    let code = answer[3] & 0x0f;
    if code != 0 {
        return Err(Malformed::Refused(code));
    }
    let wanted = u16::from_be_bytes([question[question.len() - 4], question[question.len() - 3]]);
    let count = u16::from_be_bytes([answer[6], answer[7]]);
    let mut at = 12 + question.len();
    let mut addresses = Vec::new();
    for _ in 0..count {
        at = past_name(answer, at)?;
        let fixed = answer.get(at..at + 10).ok_or(Malformed::Short)?;
        let record_type = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let length = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let data = answer
            .get(at + 10..at + 10 + length)
            .ok_or(Malformed::Short)?;
        at += 10 + length;
        if class != 1 || record_type != wanted {
            continue;
        }
        // An address as long as its type's: four bytes for an `A`, sixteen
        // for an `AAAA` -- the only types asked.
        let address = if wanted == Family::Ipv4.record_type() {
            <[u8; 4]>::try_from(data).map(|octets| IpAddr::V4(Ipv4Addr::from(octets)))
        } else {
            <[u8; 16]>::try_from(data).map(|octets| IpAddr::V6(Ipv6Addr::from(octets)))
        };
        addresses.push(address.map_err(|_| Malformed::Short)?);
    }
    Ok(addresses)
}

/// Where the name at `at` ends: past its labels and its zero, or past a
/// pointer (RFC 1035 §4.1.4), which may only point back.
fn past_name(answer: &[u8], mut at: usize) -> Result<usize, Malformed> {
    let start = at;
    loop {
        let length = *answer.get(at).ok_or(Malformed::Short)?;
        match length & 0xc0 {
            0x00 if length == 0 => return Ok(at + 1),
            0x00 => at += 1 + usize::from(length),
            0xc0 => {
                let low = *answer.get(at + 1).ok_or(Malformed::Short)?;
                let target = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                return if target < start {
                    Ok(at + 2)
                } else {
                    Err(Malformed::Pointer)
                };
            }
            _ => return Err(Malformed::Pointer),
        }
    }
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
}

/// `name`'s addresses, IPv4's then IPv6's, asked of each of `resolvers` in
/// turn until one answers with any, each question within `within`, with
/// checking disabled; an address as `name` is itself. `identifiers`
/// draws each query's identifier (RFC 5452: at random).
///
/// # Errors
///
/// [`Error`]: no resolver, a name DNS cannot carry, or no answer with an
/// address -- the last resolver's reason.
pub fn addresses(
    name: &str,
    resolvers: &[SocketAddr],
    within: Duration,
    identifiers: &mut dyn FnMut() -> u16,
) -> Result<Vec<IpAddr>, Error> {
    if let Ok(address) = name.parse::<IpAddr>() {
        return Ok(vec![address]);
    }
    let mut last = None;
    for resolver in resolvers {
        let (mut found, mut failed) = (Vec::new(), None);
        for family in [Family::Ipv4, Family::Ipv6] {
            let asked = query(name, family, identifiers())?;
            match answered(&asked, *resolver, within) {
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

/// The answer to `asked` from the resolver at `resolver`: over UDP, and
/// over TCP where it came back truncated.
fn answered(asked: &[u8], resolver: SocketAddr, within: Duration) -> Result<Vec<IpAddr>, Error> {
    let local: SocketAddr = if resolver.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(resolver)?;
    socket.send(asked)?;
    let mut bounded = Uninterrupted::new(&socket, within);
    bounded.set_deadline(Some(Instant::now() + within));
    let mut answer = [0_u8; LONGEST_DATAGRAM];
    // A datagram from another query's past, or another's forged, is
    // passed over until the bound is up -- the whole wait's, however many
    // come.
    loop {
        let length = bounded.received(|socket| socket.recv(&mut answer))?;
        match read(&answer[..length], asked) {
            Err(Malformed::Unasked) => {}
            Err(Malformed::Truncated) => return over_tcp(asked, resolver, within),
            other => return Ok(other?),
        }
    }
}

/// The answer to `asked` over TCP (RFC 7766), each message after its
/// length.
fn over_tcp(asked: &[u8], resolver: SocketAddr, within: Duration) -> Result<Vec<IpAddr>, Error> {
    let stream = TcpStream::connect_timeout(&resolver, within)?;
    let mut stream = Uninterrupted::new(stream, within);
    stream.set_deadline(Some(Instant::now() + within));
    let length = u16::try_from(asked.len()).map_err(|_| Malformed::Short)?;
    let mut message = length.to_be_bytes().to_vec();
    message.extend_from_slice(asked);
    stream.write_all(&message)?;
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length)?;
    let mut answer = vec![0_u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer)?;
    Ok(read(&answer, asked)?)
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

    use proptest::prelude::{prop_assert, proptest};

    use super::{Family, Malformed, past_name, query, read, resolvers};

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

    #[test]
    fn a_query_asks_with_checking_disabled_and_recursion_desired() {
        let asked = query("ptbtime1.ptb.de.", Family::Ipv4, 0xbeef).expect("a name");
        assert_eq!(&asked[0..4], &[0xbe, 0xef, 0x01, 0x10]);
        assert_eq!(&asked[12..21], b"\x08ptbtime1");
        assert_eq!(&asked[asked.len() - 4..], &[0, 1, 0, 1]);
        let six = query("a.example", Family::Ipv6, 1).expect("a name");
        assert_eq!(&six[six.len() - 4..], &[0, 28, 0, 1]);
    }

    #[test]
    fn a_name_dns_cannot_carry_is_not_asked() {
        let long = "a".repeat(64);
        let longest = ["abc"; 70].join(".");
        for name in [
            "",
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

    #[test]
    fn the_addresses_asked_for_are_read_and_others_passed_over() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let alias = b"\x05other\x07example\x00";
        let given = answer(
            &asked,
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
        let given = answer(&asked, [0x81, 0x80], &[(28, &address.octets())]);
        assert_eq!(read(&given, &asked), Ok(vec![IpAddr::V6(address)]));
        // Another class is passed over too.
        let mut chaos = answer(&asked, [0x81, 0x80], &[(28, &address.octets())]);
        let class = asked.len() + 4;
        chaos[class + 1] = 3;
        assert_eq!(read(&chaos, &asked), Ok(Vec::new()));
    }

    #[test]
    fn an_answer_that_is_not_the_one_asked_for_is_refused() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let fine = answer(&asked, [0x81, 0x80], &[(1, &[192, 0, 2, 1])]);
        let mut other = fine.clone();
        other[1] = 8;
        assert_eq!(read(&other, &asked), Err(Malformed::Unasked));
        let mut query_not_answer = fine.clone();
        query_not_answer[2] = 0x01;
        assert_eq!(read(&query_not_answer, &asked), Err(Malformed::Unasked));
        let mut renamed = fine.clone();
        renamed[13] = b'x';
        assert_eq!(read(&renamed, &asked), Err(Malformed::Unasked));
        let mut two_questions = fine.clone();
        two_questions[5] = 2;
        assert_eq!(read(&two_questions, &asked), Err(Malformed::Unasked));
        assert_eq!(read(&fine[..14], &asked), Err(Malformed::Unasked));
        assert_eq!(read(&fine[..5], &asked), Err(Malformed::Short));
        // Case is the name's, not the answer's to decide (RFC 4343).
        let mut shouted = fine.clone();
        shouted[13] = b'N';
        assert!(read(&shouted, &asked).is_ok());
    }

    #[test]
    fn a_refusal_and_a_truncation_are_said_as_such() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let failed = answer(&asked, [0x81, 0x82], &[]);
        assert_eq!(read(&failed, &asked), Err(Malformed::Refused(2)));
        let cut = answer(&asked, [0x83, 0x80], &[]);
        assert_eq!(read(&cut, &asked), Err(Malformed::Truncated));
    }

    #[test]
    fn records_that_end_early_or_point_forward_are_refused() {
        let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
        let fine = answer(&asked, [0x81, 0x80], &[(1, &[192, 0, 2, 1])]);
        for end in [
            asked.len(),
            asked.len() + 1,
            asked.len() + 5,
            fine.len() - 1,
        ] {
            assert_eq!(read(&fine[..end], &asked), Err(Malformed::Short), "{end}");
        }
        let mut forward = fine.clone();
        forward[asked.len() + 1] = 200;
        assert_eq!(read(&forward, &asked), Err(Malformed::Pointer));
        let mut reserved = fine.clone();
        reserved[asked.len()] = 0x80;
        assert_eq!(read(&reserved, &asked), Err(Malformed::Pointer));
        let odd = answer(&asked, [0x81, 0x80], &[(1, &[192, 0, 2])]);
        assert_eq!(read(&odd, &asked), Err(Malformed::Short));
        // An address of the other family's length, under the type asked.
        let sixteen = answer(&asked, [0x81, 0x80], &[(1, &[0; 16])]);
        assert_eq!(read(&sixteen, &asked), Err(Malformed::Short));
        let six = query("nts.example", Family::Ipv6, 7).expect("a name");
        let four = answer(&six, [0x81, 0x80], &[(28, &[192, 0, 2, 1])]);
        assert_eq!(read(&four, &six), Err(Malformed::Short));
        // A name of labels, not a pointer, is walked to its end.
        assert_eq!(past_name(b"\x01a\x00", 0), Ok(3));
    }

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
        #[test]
        fn every_resolver_s_bytes_are_read_or_refused_without_a_panic(
            tail in proptest::collection::vec(proptest::num::u8::ANY, 0..120),
            flags in proptest::num::u8::ANY,
        ) {
            let asked = query("nts.example", Family::Ipv4, 7).expect("a name");
            let mut given = answer(&asked, [0x80 | flags, 0], &[]);
            given[7] = 3;
            given.extend_from_slice(&tail);
            if let Ok(addresses) = read(&given, &asked) {
                prop_assert!(addresses.len() <= 3);
            }
        }
    }
}
