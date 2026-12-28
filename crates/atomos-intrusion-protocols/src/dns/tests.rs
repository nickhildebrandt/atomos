// SPDX-License-Identifier: Apache-2.0

//! DNS observed through `atomos-dns`: messages of UDP whole, of TCP however
//! their segments fall, and what does not read said.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_budget::{Budget, Limits};
use atomos_dns::message::{self, Data, Flag, Flags, Message, Question, Record};
use atomos_dns::name::Name;
use proptest::prelude::*;

use super::{Answer, Said, Seen, Stream, read, text};
use crate::Direction;
use crate::event::Event;

fn name(text: &str) -> Name {
    text.parse().expect("a name")
}

/// A question for `www.example.test`'s address, and its answer: an alias
/// and two addresses.
fn exchange() -> (Vec<u8>, Vec<u8>) {
    let question = Question {
        name: name("www.Example.test"),
        kind: message::TYPE_A,
        class: message::CLASS_IN,
    };
    let query = Message {
        id: 7,
        flags: Flags::default().with(Flag::RecursionDesired, true),
        questions: vec![question.clone()],
        ..Message::default()
    };
    let record = |owner: &str, data| Record {
        name: name(owner),
        class: message::CLASS_IN,
        ttl: 60,
        data,
    };
    let answer = Message {
        id: 7,
        flags: Flags::default().with(Flag::Response, true),
        questions: vec![question],
        answers: vec![
            record("www.Example.test", Data::CanonicalName(name("cdn.test"))),
            record("cdn.test", Data::Address4(Ipv4Addr::new(192, 0, 2, 1))),
            record("cdn.test", Data::Address6(Ipv6Addr::LOCALHOST)),
            record("cdn.test", Data::Text(vec![b"x".to_vec()])),
        ],
        ..Message::default()
    };
    (
        query.bytes().expect("written"),
        answer.bytes().expect("written"),
    )
}

/// Verifies: REQ-IDS-28. Technique: scenario. Oracle: specification.
#[test]
fn a_question_and_its_answer_are_read_as_a_rule_and_the_responder_read_them() {
    let (query, answer) = exchange();
    let mut events = Vec::new();
    assert_eq!(
        read(&query, &mut events),
        Some(Seen {
            id: 7,
            response: false,
            opcode: 0,
            rcode: 0,
            questions: vec![(b"www.Example.test".to_vec(), message::TYPE_A)],
            answers: Vec::new(),
        })
    );
    let seen = read(&answer, &mut events).expect("read");
    assert!(seen.response);
    assert_eq!(
        seen.answers,
        [
            Answer {
                name: b"www.Example.test".to_vec(),
                ttl: 60,
                said: Said::Alias(b"cdn.test".to_vec())
            },
            Answer {
                name: b"cdn.test".to_vec(),
                ttl: 60,
                said: Said::Address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            },
            Answer {
                name: b"cdn.test".to_vec(),
                ttl: 60,
                said: Said::Address(IpAddr::V6(Ipv6Addr::LOCALHOST))
            },
            Answer {
                name: b"cdn.test".to_vec(),
                ttl: 60,
                said: Said::Other(message::TYPE_TXT)
            },
        ]
    );
    assert_eq!(events, []);
    assert_eq!(text(&Name::root()), b"");
}

/// Verifies: REQ-IDS-28. Technique: partition. Oracle: specification.
#[test]
fn a_message_that_reads_in_part_or_not_at_all_is_said() {
    let (_, answer) = exchange();
    let mut events = Vec::new();
    // Cut within its second record: the question and the first answer read.
    let seen = read(&answer[..answer.len() - 30], &mut events).expect("in part");
    assert_eq!(seen.questions.len(), 1);
    assert!(!seen.answers.is_empty() && seen.answers.len() < 4);
    assert_eq!(events, [Event::DnsMalformed]);
    events.clear();
    assert_eq!(read(&[0; 5], &mut events), None);
    assert_eq!(events, [Event::DnsMalformed]);
    // The bit RFC 1035 reserves.
    let mut reserved = answer;
    reserved[3] |= 0x40;
    events.clear();
    assert!(read(&reserved, &mut events).is_some());
    assert_eq!(events, [Event::DnsReservedBit]);
}

/// `message` after its length on a stream.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(message.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(message);
    out
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-28. Technique: property. Oracle: relation.
    /// Messages on a stream read alike however its segments fall.
    #[test]
    fn messages_over_tcp_split_anywhere_read_as_whole(
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..6)
    ) {
        let (query, _) = exchange();
        let mut stream = framed(&query);
        stream.extend(framed(&query));
        let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut.index(stream.len() + 1)).collect();
        cuts.sort_unstable();
        let mut observer = Stream::new(Budget::new(Limits::UNLIMITED));
        let mut seen = Vec::new();
        let mut events = Vec::new();
        let mut from = 0;
        for cut in cuts.into_iter().chain([stream.len()]) {
            seen.extend(observer.read(Direction::ToServer, &stream[from..cut], &mut events));
            from = cut;
        }
        prop_assert_eq!(seen.len(), 2);
        prop_assert_eq!(&seen[0], &seen[1]);
        prop_assert!(events.is_empty());
    }

    /// Verifies: REQ-IDS-28. Technique: property. Oracle: invariant.
    /// No bytes make a reader panic.
    #[test]
    fn any_bytes_are_read_or_said(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = read(&bytes, &mut Vec::new());
        let mut observer = Stream::new(Budget::new(Limits::UNLIMITED));
        let _ = observer.read(Direction::ToClient, &bytes, &mut Vec::new());
    }
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_stream_whose_budget_is_spent_is_read_no_further() {
    let (query, _) = exchange();
    // Work: fewer units than one message's bytes.
    let mut observer = Stream::new(Budget::new(Limits {
        bytes: u64::MAX,
        work: 8,
    }));
    let mut events = Vec::new();
    assert_eq!(
        observer.read(Direction::ToServer, &framed(&query), &mut events),
        []
    );
    assert_eq!(events, [Event::Exhausted]);
    assert_eq!(
        observer.read(Direction::ToServer, &framed(&query), &mut events),
        []
    );
    assert_eq!(events, [Event::Exhausted]);
    // Memory: too little to hold half a message.
    let mut observer = Stream::new(Budget::new(Limits {
        bytes: 4,
        work: u64::MAX,
    }));
    let mut events = Vec::new();
    assert_eq!(
        observer.read(Direction::ToClient, &framed(&query)[..10], &mut events),
        []
    );
    assert_eq!(events, [Event::Exhausted]);
    assert_eq!(
        observer.read(Direction::ToClient, &framed(&query), &mut events),
        []
    );
    assert_eq!(events, [Event::Exhausted]);
}
