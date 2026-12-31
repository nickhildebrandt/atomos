// SPDX-License-Identifier: Apache-2.0

//! Properties of the codec over generated input (decision 0271, §7): what
//! is written reads back as it was; any bytes are read or refused, never a
//! panic, and what is read writes and reads back alike; a name's text
//! names it again; and the canonical order is a total order consistent
//! with equality (RFC 4034 section 6.1).
//!
//! Technique: property-based testing with proptest; the oracles are the
//! round trips and the laws of an order.

mod common;

use std::cmp::Ordering;
use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_dns::Fault;
use atomos_dns::message::{
    self, CLASS_ANY, CLASS_NONE, Data, Flag, Flags, Message, Question, Record, TYPE_MX, TYPE_TSIG,
};
use atomos_dns::name::{self, Name};
use atomos_dns::tsig::{self, Signature, Signed};
use atomos_dns::writer::{Compression, Section, Writer};
use proptest::collection::vec;
use proptest::prelude::*;

use common::{a_name, hashed, label};

/// Data of every kind the crate reads, as written uncompressed; an
/// unknown type's bytes of a type the crate reads none of.
fn data() -> impl Strategy<Value = Data> {
    prop_oneof![
        any::<u32>().prop_map(|bits| Data::Address4(Ipv4Addr::from(bits))),
        any::<u128>().prop_map(|bits| Data::Address6(Ipv6Addr::from(bits))),
        a_name().prop_map(Data::NameServer),
        a_name().prop_map(Data::CanonicalName),
        a_name().prop_map(Data::Pointer),
        (a_name(), a_name(), any::<[u32; 5]>()).prop_map(|(primary, mailbox, numbers)| {
            Data::StartOfAuthority {
                primary,
                mailbox,
                serial: numbers[0],
                refresh: numbers[1],
                retry: numbers[2],
                expire: numbers[3],
                minimum: numbers[4],
            }
        }),
        // At least one string: of class ANY or NONE, no data names a type
        // alone (RFC 2136 section 2.5).
        vec(vec(any::<u8>(), 0..=40), 1..=4).prop_map(Data::Text),
        (any::<[u16; 3]>(), a_name()).prop_map(|(numbers, target)| Data::Service {
            priority: numbers[0],
            weight: numbers[1],
            port: numbers[2],
            target,
        }),
        (256_u16.., vec(any::<u8>(), 1..=40)).prop_map(|(kind, data)| Data::Other { kind, data }),
        // RFC 1035's other types with names, kept as their bytes with each
        // name whole (RFC 3597 section 4): one name, and MX's preference
        // before one.
        (prop::sample::select(vec![3_u16, 4, 7, 8, 9]), a_name()).prop_map(|(kind, name)| {
            Data::Other {
                kind,
                data: name.wire().to_vec(),
            }
        }),
        (any::<u16>(), a_name()).prop_map(|(preference, exchange)| Data::Other {
            kind: TYPE_MX,
            data: [&preference.to_be_bytes()[..], exchange.wire()].concat(),
        }),
    ]
}

/// A record of such data, of any class and time to live; or an update's
/// record that names a type alone, of class ANY or NONE and no data (RFC
/// 2136 section 2.5).
fn any_record() -> impl Strategy<Value = Record> {
    prop_oneof![
        (a_name(), any::<u16>(), any::<u32>(), data()).prop_map(|(name, class, ttl, data)| {
            Record {
                name,
                class,
                ttl,
                data,
            }
        }),
        (
            a_name(),
            prop::sample::select(vec![CLASS_ANY, CLASS_NONE]),
            any::<u16>().prop_filter("a signature always has data", |kind| *kind != TYPE_TSIG),
        )
            .prop_map(|(name, class, kind)| Record {
                name,
                class,
                ttl: 0,
                data: Data::Other {
                    kind,
                    data: Vec::new(),
                },
            }),
    ]
}

/// A signature of any fields.
fn any_transaction_signature() -> impl Strategy<Value = Signature> {
    (
        a_name(),
        0..(1_u64 << 48),
        any::<[u16; 3]>(),
        vec(any::<u8>(), 0..=64),
        vec(any::<u8>(), 0..=8),
    )
        .prop_map(|(algorithm, signed, numbers, mac, other)| Signature {
            algorithm,
            signed,
            fudge: numbers[0],
            mac,
            original_id: numbers[1],
            error: numbers[2],
            other,
        })
}

/// A message of up to three questions and records in each section, and no
/// signature.
fn a_plain_message() -> impl Strategy<Value = Message> {
    (
        any::<u16>(),
        any::<u16>(),
        vec(
            (a_name(), any::<u16>(), any::<u16>()).prop_map(|(name, kind, class)| Question {
                name,
                kind,
                class,
            }),
            0..=3,
        ),
        vec(any_record(), 0..=3),
        vec(any_record(), 0..=3),
        vec(any_record(), 0..=3),
    )
        .prop_map(
            |(id, bits, questions, answers, authorities, additionals)| Message {
                id,
                flags: Flags::from_bits(bits),
                questions,
                answers,
                authorities,
                additionals,
            },
        )
}

/// Such a message, or one that ends in a signature.
fn a_message() -> impl Strategy<Value = Message> {
    (
        a_plain_message(),
        proptest::option::of((a_name(), any_transaction_signature())),
    )
        .prop_map(|(mut message, signed)| {
            if let Some((key, signature)) = signed {
                message.additionals.push(Record {
                    name: key,
                    class: CLASS_ANY,
                    ttl: 0,
                    data: Data::TransactionSignature(signature),
                });
            }
            message
        })
}

/// `name` with the case of each ASCII letter flipped where `flips` says.
fn flipped(name: &Name, flips: &[bool]) -> Name {
    let mut flips = flips.iter().cycle();
    Name::from_labels(name.labels().map(|label| {
        label
            .iter()
            .map(|byte| match flips.next() {
                Some(true) if byte.is_ascii_lowercase() => byte.to_ascii_uppercase(),
                Some(true) => byte.to_ascii_lowercase(),
                _ => *byte,
            })
            .collect::<Vec<u8>>()
    }))
    .expect("as long as the name")
}

/// How many bytes `message`'s questions and records each end at, written
/// as its writer writes it: the header's twelve, then each in its order,
/// its names compressed against those before it.
fn ends(message: &Message) -> Vec<usize> {
    let mut writer = Writer::new(message.id, message.flags, Compression::Unicast);
    let mut out = Vec::new();
    for question in &message.questions {
        writer.question(question).expect("written");
        out.push(writer.size());
    }
    for (section, records) in [
        (Section::Answer, &message.answers),
        (Section::Authority, &message.authorities),
        (Section::Additional, &message.additionals),
    ] {
        for record in records {
            writer.record(section, record).expect("written");
            out.push(writer.size());
        }
    }
    out
}

/// How many bytes `message` takes with each question and record written as
/// if it were the message's only one: no name compressed against another
/// item's.
fn apart(message: &Message, compression: Compression) -> usize {
    let mut length = message::HEADER;
    for question in &message.questions {
        let mut writer = Writer::new(0, Flags::default(), compression);
        writer.question(question).expect("written");
        length += writer.size() - message::HEADER;
    }
    for record in message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
    {
        let mut writer = Writer::new(0, Flags::default(), compression);
        writer.record(Section::Answer, record).expect("written");
        length += writer.size() - message::HEADER;
    }
    length
}

/// `message` with only its first `kept` questions and records, in order.
fn first(message: &Message, kept: usize) -> Message {
    let questions = message.questions[..kept.min(message.questions.len())].to_vec();
    let mut left = kept - questions.len();
    let mut take = |items: &[Record]| {
        let taken = items[..left.min(items.len())].to_vec();
        left -= taken.len();
        taken
    };
    Message {
        id: message.id,
        flags: message.flags,
        questions,
        answers: take(&message.answers),
        authorities: take(&message.authorities),
        additionals: take(&message.additionals),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_message_cut_anywhere_is_read_as_far_as_it_lies_whole(
        message in a_message(),
        cut in any::<prop::sample::Index>(),
    ) {
        // Verifies: decision 0271 (one reader of DNS), RFC 1035 section
        // 4.1.
        // Technique: property-based, metamorphic -- the prefix of a
        // message's bytes, cut at any byte past its header, read against
        // the message whole. Oracle: the items the writer laid out wholly
        // before the cut, and the header's counts, which a cut leaves as
        // they were; cut nowhere, the message `read` reads.
        let bytes = message.bytes().expect("written");
        let at = message::HEADER + cut.index(bytes.len() - message::HEADER + 1);
        let whole = ends(&message).iter().filter(|end| **end <= at).count();
        let counts = [
            message.questions.len(),
            message.answers.len(),
            message.authorities.len(),
            message.additionals.len(),
        ]
        .map(|count| u16::try_from(count).expect("a few"));
        let prefix = message::read_prefix(&bytes[..at]).expect("a prefix is read");
        prop_assert_eq!(&prefix.message, &first(&message, whole));
        prop_assert_eq!(prefix.counts, counts);
        prop_assert_eq!(prefix.is_whole(), at == bytes.len());
        if at == bytes.len() {
            prop_assert_eq!(Ok(prefix.message), message::read(&bytes));
        }
    }

    #[test]
    fn what_a_prefix_reads_of_any_bytes_is_what_their_whole_message_holds(
        bytes in vec(any::<u8>(), 0..=300),
    ) {
        // Verifies: decision 0271.
        // Technique: property-based over any bytes. Oracle: `read`, the
        // whole message's reader -- bytes read whole are read alike, and
        // what is read of a prefix is a message whose items its header
        // counts at least.
        let prefix = message::read_prefix(&bytes);
        if let Ok(read) = message::read(&bytes) {
            let prefix = prefix.expect("a message is its own prefix");
            prop_assert!(prefix.is_whole());
            prop_assert_eq!(prefix.message, read);
        } else if let Ok(prefix) = prefix {
            prop_assert!(!prefix.is_whole(), "a whole message would be read");
            let read = [
                prefix.message.questions.len(),
                prefix.message.answers.len(),
                prefix.message.authorities.len(),
                prefix.message.additionals.len(),
            ];
            prop_assert!(
                read.iter()
                    .zip(prefix.counts)
                    .all(|(read, counted)| *read <= usize::from(counted))
            );
        }
    }

    #[test]
    fn a_message_written_reads_back_as_it_was(message in a_message()) {
        // Verifies: REQ-FORMAT-289; decision 0271 as amended 2026-12-30 -- the writer
        // compresses (RFC 1035 section 4.1.4) by unicast DNS's rules and by
        // multicast DNS's. Oracle: the one reader, which refuses a pointer
        // that does not point back (RFC 9267 section 2); the message
        // written again, the same bytes; and the items written apart, never
        // shorter than written together.
        for compression in [Compression::Unicast, Compression::Multicast] {
            let write = |message: &Message| match compression {
                Compression::Unicast => message.bytes(),
                Compression::Multicast => message.multicast_bytes(),
            };
            let bytes = write(&message).expect("written");
            let read = message::read(&bytes);
            prop_assert_eq!(&read, &Ok(message.clone()));
            prop_assert_eq!(read.and_then(|read| write(&read)), Ok(bytes.clone()), "byte for byte");
            prop_assert!(bytes.len() <= apart(&message, compression));
        }
    }

    /// Every reply [`Message::reply_to`] builds for any query reads back,
    /// through its bytes and the reader, with the query's id and questions,
    /// the response bit set and every section but the questions empty.
    /// Technique: property-based over any query -- any flags, questions and
    /// records. Oracle: RFC 1035 section 4.1.1 (the id is copied into the
    /// reply) and section 7.3 (a reply matched to its query by the id and
    /// the question section), and the reader as the writer's inverse.
    #[test]
    fn every_reply_to_any_query_reads_back_with_its_id_and_questions(
        query in a_plain_message(),
    ) {
        let reply = Message::reply_to(&query);
        let read = message::read(&reply.bytes().expect("written")).expect("a reply reads");
        prop_assert_eq!(read.id, query.id);
        prop_assert_eq!(&read.questions, &query.questions);
        prop_assert!(read.flags.has(Flag::Response));
        prop_assert!(read.answers.is_empty() && read.authorities.is_empty());
        prop_assert!(read.additionals.is_empty());
        prop_assert_eq!(read, reply);
    }

    #[test]
    fn a_signed_message_reads_back_as_it_was_signed(
        message in a_plain_message(),
        key in a_name(),
        signature in any_transaction_signature(),
        id in any::<u16>(),
    ) {
        let mut unsigned = message.bytes().expect("written");
        unsigned[..2].copy_from_slice(&signature.original_id.to_be_bytes());
        let mut signed = tsig::signed(&unsigned, &key, &signature).expect("signed");
        signed[..2].copy_from_slice(&id.to_be_bytes());
        prop_assert_eq!(
            tsig::read(&signed),
            Ok(Some(Signed { key, signature, unsigned }))
        );
    }

    #[test]
    fn any_bytes_are_read_or_refused_and_what_is_read_writes_alike(
        bytes in vec(any::<u8>(), 0..=300),
    ) {
        // What is read writes again -- or is refused as longer than any
        // message, the one refusal compressed names written whole may meet.
        if let Ok(read) = message::read(&bytes) {
            match read.bytes() {
                Ok(written) => {
                    let again = message::read(&written);
                    prop_assert_eq!(&again, &Ok(read));
                    prop_assert_eq!(
                        again.and_then(|again| again.bytes()),
                        Ok(written),
                        "byte for byte"
                    );
                }
                Err(error) => prop_assert_eq!(error.fault, Fault::MessageTooLong),
            }
        }
        let _ = tsig::read(&bytes);
    }

    #[test]
    fn any_bytes_are_a_name_within_its_bounds_or_refused(
        bytes in vec(any::<u8>(), 0..=300),
        at in 0_usize..=300,
        origin in 0_usize..=12,
    ) {
        if let Ok((read, after)) = name::read(&bytes, at, origin) {
            prop_assert!(after > at && after <= bytes.len());
            prop_assert!(read.wire_length() <= 255);
            prop_assert!(read.labels().all(|label| (1..=63).contains(&label.len())));
        }
    }

    #[test]
    fn a_name_s_text_names_it_again_byte_for_byte(name in a_name()) {
        let again: Name = name.to_string().parse().expect("a name's text");
        prop_assert_eq!(again.wire(), name.wire());
    }

    #[test]
    fn the_canonical_order_is_total_and_agrees_with_equality(
        names in vec(a_name(), 3),
    ) {
        let (a, b, c) = (&names[0], &names[1], &names[2]);
        prop_assert_eq!(a.cmp(b) == Ordering::Equal, a == b);
        prop_assert_eq!(a.cmp(b), b.cmp(a).reverse());
        prop_assert_eq!(a.cmp(b), a.lowercased().cmp(&b.lowercased()));
        if a <= b && b <= c {
            prop_assert!(a <= c);
        }
    }

    #[test]
    fn a_name_in_another_case_is_equal_hashes_alike_and_sorts_together(
        name in a_name(),
        flips in vec(any::<bool>(), 1..=64),
    ) {
        // RFC 4343: ASCII letters compare without regard to case; RFC 4034
        // section 6.2: the canonical form is the same name in lower case.
        let other = flipped(&name, &flips);
        prop_assert_eq!(&other, &name);
        prop_assert_eq!(other.cmp(&name), Ordering::Equal);
        prop_assert_eq!(hashed(&other), hashed(&name));
        prop_assert_eq!(other.canonical_wire(), name.canonical_wire());
        prop_assert!(other.wire().eq_ignore_ascii_case(name.wire()));
    }

    #[test]
    fn a_name_sorts_before_every_name_below_it(name in a_name(), label in label()) {
        let below = Name::below(&label, &name).expect("within 255 bytes");
        prop_assert!(name < below);
        prop_assert!(below.is_within(&name));
    }

    /// A host name's text names what its labels are, and the master file's
    /// reader names the same: RFC 1123's grammar generated, its last label
    /// no number -- a letter in it, and no `0x` before hexadecimal digits
    /// (RFC 3696 section 2) --, the round trip through the text the oracle.
    #[test]
    fn a_host_name_reads_as_its_labels_and_its_text_again(
        above in vec("[a-zA-Z0-9]([a-zA-Z0-9-]{0,12}[a-zA-Z0-9])?", 0..=7),
        last in "[a-zA-Z0-9]{0,6}[a-zA-Z]([a-zA-Z0-9-]{0,6}[a-zA-Z0-9])?".prop_filter(
            "no hexadecimal number",
            |last| {
                !last
                    .strip_prefix("0x")
                    .or_else(|| last.strip_prefix("0X"))
                    .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
            },
        ),
    ) {
        let mut labels = above;
        labels.push(last);
        let text = labels.join(".");
        let read = name::host(&text).expect("a host name");
        prop_assert_eq!(read.to_string(), text.clone());
        prop_assert_eq!(read.label_count(), labels.len());
        prop_assert_eq!(read, text.parse::<Name>().expect("a name"));
    }

    /// Any text is a host name or refused where a rule breaks, never a
    /// panic; what is taken holds RFC 1123's grammar character by
    /// character.
    #[test]
    fn any_text_is_a_host_name_or_refused_at_a_character_within_it(text in "\\PC{0,40}") {
        match name::host(&text) {
            Ok(read) => {
                prop_assert!(text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.'));
                prop_assert_eq!(read.to_string(), text);
            }
            Err(error) => prop_assert!(error.at <= text.len()),
        }
    }

    /// A label read off the wire is a host name's label exactly where its
    /// text, a label alone, is an LDH name: the wire's rule and the text's
    /// are one (metamorphic: the same bytes through both readers). A label
    /// alone may be a number, which a host's whole name may not end in
    /// ([`name::is_host_name`]).
    #[test]
    fn a_host_label_is_what_a_host_name_of_one_label_is(
        label in prop_oneof![
            vec(any::<u8>(), 0..70),
            "[a-zA-Z0-9-]{0,66}".prop_map(String::into_bytes),
        ],
    ) {
        let as_text = std::str::from_utf8(&label)
            .is_ok_and(|text| !text.contains('.') && name::is_ldh_name(text));
        prop_assert_eq!(name::is_host_label(&label), as_text);
    }
}
