// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-26, REQ-IDS-28, REQ-IDS-32. Technique: fuzz. Oracle: invariant.
//! DNS as the intrusion detection engine observes it (§7: every parser
//! boundary; roadmap M5.258), by `atomos_intrusion_protocols::dns`: a
//! datagram read as one message, a stream's messages split off however its
//! segments fall. Anybody on a network may send it.
//!
//! The input's first octet chooses the arm and the place the stream is cut.
//! Raw, the rest is a datagram and a stream both. Written, the rest says a
//! message -- its identifier, flags, questions' labels and answers'
//! addresses -- that `atomos-dns`'s writer writes, so that the deep states
//! of a message that reads are reached: a written message reads back with
//! its questions as written, as a datagram and over TCP cut anywhere, and
//! no fault is said of it. Each reading ends in what was seen, never a
//! panic, and a stream holds no more than it was handed. Raw bytes longer
//! than a frame holds are framed as their first 65535.
//!
//! Its seeds are a raw query, a written answer and raw bytes longer than a
//! frame, a second message after the first frame's end.
//!
//! Checksums: none.

use std::net::Ipv4Addr;

use atomos_budget::{Budget, Limits};
use atomos_dns::message::{self, Data, Flags, Message, Question, Record};
use atomos_dns::name::Name;
use atomos_intrusion_protocols::Direction;
use atomos_intrusion_protocols::dns::{self, Stream};
use atomos_intrusion_protocols::event::Event;

/// The next octet of `rest`, none past its end.
fn next(rest: &mut &[u8]) -> u8 {
    let Some((&first, after)) = rest.split_first() else {
        return 0;
    };
    *rest = after;
    first
}

/// The message the bytes of `rest` say, as `atomos-dns`'s writer takes
/// one: none where its names do not make a name.
fn written(mut rest: &[u8]) -> Option<Message> {
    let id = u16::from_be_bytes([next(&mut rest), next(&mut rest)]);
    // The flags but the reserved bit, which a written message never sets.
    let flags = Flags::from_bits(u16::from_be_bytes([next(&mut rest), next(&mut rest)]) & !0x0040);
    let mut questions = Vec::new();
    for _ in 0..next(&mut rest) % 4 {
        let labels: Vec<Vec<u8>> = (0..next(&mut rest) % 4 + 1)
            .map(|_| {
                let length = usize::from(next(&mut rest) % 12 + 1);
                (0..length).map(|_| b'a' + next(&mut rest) % 26).collect()
            })
            .collect();
        questions.push(Question {
            name: Name::from_labels(labels).ok()?,
            kind: u16::from(next(&mut rest)),
            class: message::CLASS_IN,
        });
    }
    let answers = (0..next(&mut rest) % 4)
        .map(|_| {
            let address = Ipv4Addr::new(next(&mut rest), next(&mut rest), 0, 1);
            questions.first().map(|question| Record {
                name: question.name.clone(),
                class: message::CLASS_IN,
                ttl: u32::from(next(&mut rest)),
                data: Data::Address4(address),
            })
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default();
    Some(Message {
        id,
        flags,
        questions,
        answers,
        ..Message::default()
    })
}

/// `bytes` as one datagram, and as a stream cut at `cut`: what each saw,
/// and what each said of it.
fn observed(bytes: &[u8], cut: usize) -> (Option<dns::Seen>, Vec<dns::Seen>, Vec<Event>) {
    let mut events = Vec::new();
    let datagram = dns::read(bytes, &mut events);
    let mut stream = Stream::new(Budget::new(Limits {
        bytes: 1 << 20,
        work: 1 << 20,
    }));
    let mut framed = u16::try_from(bytes.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(bytes);
    let at = cut.min(framed.len());
    let mut seen = stream.read(Direction::ToServer, &framed[..at], &mut events);
    seen.extend(stream.read(Direction::ToServer, &framed[at..], &mut events));
    (datagram, seen, events)
}

/// One run: the arm and the cut, and the bytes or the message they say.
fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let cut = usize::from(first >> 1);
    if first & 1 == 0 {
        // A stream frames a message of at most 65535 bytes: what is longer
        // is cut there, so that it is one message framed.
        let rest = &rest[..rest.len().min(usize::from(u16::MAX))];
        let (_, seen, _) = observed(rest, cut);
        assert!(seen.len() <= 1, "one message framed, at most one seen");
        return;
    }
    let Some(message) = written(rest) else {
        return;
    };
    let Ok(bytes) = message.bytes() else {
        return;
    };
    let (datagram, seen, events) = observed(&bytes, cut);
    assert_eq!(events, [], "a written message is read without a fault");
    let questions: Vec<Vec<u8>> = message
        .questions
        .iter()
        .map(|question| dns::text(&question.name))
        .collect();
    let read = datagram.expect("a written message reads");
    let names: Vec<Vec<u8>> = read
        .questions
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(names, questions);
    assert_eq!(seen, [read], "the stream reads it as the datagram does");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
