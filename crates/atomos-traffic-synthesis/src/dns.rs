// SPDX-License-Identifier: Apache-2.0

//! DNS's questions and answers (RFC 1035) as a flow carries them, written
//! by `atomos-dns`, the one writer of DNS's wire format (decision 0271): a
//! client's query of one question, recursion desired, and a resolver's
//! answer of one address; over UDP as they are, over TCP each after two
//! bytes of its length as `atomos_dns::tcp::write` frames it (RFC 1035
//! section 4.2.2).

use std::net::IpAddr;

use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Question, Record};
use atomos_dns::name::Name;

/// The seconds an answer's record may be kept: five minutes.
pub const TTL: u32 = 300;

/// The name `dotted` writes, its labels split at each `.`: one `.` at its
/// end, a name written whole (RFC 1034 section 3.1), is passed over, and
/// an empty name or `.` alone is the root.
///
/// # Errors
///
/// [`atomos_dns::Error`] for an empty label within the name, a label
/// longer than 63 bytes or a name longer than 255.
pub fn name(dotted: &[u8]) -> Result<Name, atomos_dns::Error> {
    let dotted = dotted.strip_suffix(b".").unwrap_or(dotted);
    if dotted.is_empty() {
        return Ok(Name::root());
    }
    Name::from_labels(dotted.split(|&byte| byte == b'.'))
}

/// The query `id` asks of a resolver: one question of type `kind` for
/// `name`, dotted ([`self::name`]), in the Internet class, recursion
/// desired (RFC 1035 section 4.1.1).
///
/// # Errors
///
/// [`atomos_dns::Error`] for a name that is none ([`self::name`]).
pub fn query(id: u16, name: &[u8], kind: u16) -> Result<Vec<u8>, atomos_dns::Error> {
    Message {
        id,
        flags: Flags::default().with(Flag::RecursionDesired, true),
        questions: vec![Question {
            name: self::name(name)?,
            kind,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
}

/// A resolver's answer to the query `id` for `name`'s address: the
/// question again -- of type A for an IPv4 address, AAAA for IPv6 (RFC
/// 3596) -- and one record of `address`, kept [`TTL`] seconds; recursion
/// desired echoed and available, no error (RFC 1035 section 4.1.1).
///
/// # Errors
///
/// [`atomos_dns::Error`] for a name that is none ([`self::name`]).
pub fn answer(id: u16, name: &[u8], address: IpAddr) -> Result<Vec<u8>, atomos_dns::Error> {
    let name = self::name(name)?;
    let data = match address {
        IpAddr::V4(address) => Data::Address4(address),
        IpAddr::V6(address) => Data::Address6(address),
    };
    Message {
        id,
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::RecursionDesired, true)
            .with(Flag::RecursionAvailable, true),
        questions: vec![Question {
            name: name.clone(),
            kind: data.kind(),
            class: CLASS_IN,
        }],
        answers: vec![Record {
            name,
            class: CLASS_IN,
            ttl: TTL,
            data,
        }],
        ..Message::default()
    }
    .bytes()
}

#[cfg(test)]
mod tests {
    //! Messages read back by `atomos-dns`'s own readers.

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_dns::Fault;
    use atomos_dns::message::{
        CLASS_IN, Data, Flag, OPCODE_QUERY, RCODE_NOERROR, TYPE_A, TYPE_AAAA, TYPE_MX, read,
    };
    use atomos_dns::name::Name;

    use super::{answer, name, query};

    /// A name's labels, each as text.
    fn labels(name: &Name) -> Vec<String> {
        name.labels()
            .map(|label| String::from_utf8_lossy(label).into_owned())
            .collect()
    }

    /// Verifies: REQ-IDS-35. Technique: example. Oracle: specification
    /// (RFC 1035 section 4.1.1: the id, QR clear, the opcode QUERY, RD set;
    /// section 4.1.2: the question's name, type and class).
    #[test]
    fn a_query_asks_one_question_with_recursion_desired() {
        let message = read(&query(0x1234, b"www.example.test", TYPE_AAAA).expect("written"))
            .expect("a message");
        assert_eq!(message.id, 0x1234);
        assert!(message.flags.has(Flag::RecursionDesired));
        assert!(!message.flags.has(Flag::Response));
        assert_eq!(message.flags.opcode(), OPCODE_QUERY);
        assert_eq!(message.questions.len(), 1);
        let question = &message.questions[0];
        assert_eq!(labels(&question.name), ["www", "example", "test"]);
        assert_eq!((question.kind, question.class), (TYPE_AAAA, CLASS_IN));
        assert_eq!(message.answers.len(), 0);
        assert!(message.authorities.is_empty() && message.additionals.is_empty());
    }

    /// Verifies: REQ-IDS-35. Technique: partition. Oracle: specification
    /// (RFC 1035 sections 3.4.1 and 4.1.3: an A record of four bytes;
    /// RFC 3596 section 2: AAAA of sixteen; section 4.1.1: QR set, the id
    /// echoed).
    #[test]
    fn an_answer_carries_its_question_and_one_address_of_its_family() {
        let cases = [
            (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), TYPE_A),
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
                TYPE_AAAA,
            ),
        ];
        for (address, kind) in cases {
            let message = read(&answer(77, b"host.example.test.", address).expect("written"))
                .expect("a message");
            assert_eq!(message.id, 77);
            assert!(message.flags.has(Flag::Response));
            assert!(message.flags.has(Flag::RecursionDesired));
            assert_eq!(message.flags.rcode(), RCODE_NOERROR);
            assert_eq!(
                labels(&message.questions[0].name),
                ["host", "example", "test"]
            );
            assert_eq!(message.questions[0].kind, kind);
            assert_eq!(message.answers.len(), 1);
            let record = &message.answers[0];
            assert_eq!(labels(&record.name), ["host", "example", "test"]);
            assert_eq!(
                (record.kind(), record.class, record.ttl),
                (kind, CLASS_IN, 300)
            );
            let read_address = match &record.data {
                Data::Address4(address) => IpAddr::V4(*address),
                Data::Address6(address) => IpAddr::V6(*address),
                other => panic!("no address: {other:?}"),
            };
            assert_eq!(read_address, address);
        }
    }

    /// Verifies: REQ-IDS-35. Technique: boundary. Oracle: specification
    /// (RFC 1034 section 3.1: a name written whole ends in a dot, the root
    /// is the empty label; RFC 1035 section 2.3.4: a label of at most 63
    /// bytes, and none empty but the root's).
    #[test]
    fn a_dotted_name_is_split_into_its_labels_within_their_bounds() {
        assert_eq!(
            query(1, b"example.test.", TYPE_MX).expect("written"),
            query(1, b"example.test", TYPE_MX).expect("written")
        );
        assert!(name(b"").expect("the root").is_root());
        assert!(name(b".").expect("the root").is_root());
        let longest = [b'a'; 63];
        assert_eq!(name(&longest).expect("a label of 63").label_count(), 1);
        let long = [b'a'; 64];
        assert_eq!(
            name(&long).map_err(|error| error.fault),
            Err(Fault::LabelTooLong)
        );
        assert_eq!(
            query(1, b"a..test", TYPE_A).map_err(|error| error.fault),
            Err(Fault::EmptyLabel)
        );
    }
}
