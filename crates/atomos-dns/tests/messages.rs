// SPDX-License-Identifier: Apache-2.0

//! A DNS message (decision 0271): its header (RFC 1035 section 4.1.1),
//! questions and records (4.1.2, 4.1.3), each record's data by its type
//! (3.3, 3.4; RFC 3596, RFC 2782, RFC 8945), an update's records that name
//! a type alone (RFC 2136 section 2.5), and every way bytes are no message.
//!
//! The oracle is the wire layout the RFCs give, written here byte by byte
//! -- never the crate's writer -- and each refusal is one equivalence class
//! of malformed input at its boundary.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_dns::message::{
    self, CLASS_ANY, CLASS_IN, CLASS_NONE, Data, Flag, Flags, MULTICAST_BIT, Message, Question,
    Record, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_MX, TYPE_NS, TYPE_NSEC, TYPE_PTR, TYPE_SOA,
    TYPE_SRV, TYPE_TSIG, TYPE_TXT,
};
use atomos_dns::name::Name;
use atomos_dns::tsig::{Signature, hmac_sha256};
use atomos_dns::{Error, Fault};

use common::name;

/// A header of `flags` and the four counts.
fn header(flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34];
    bytes.extend_from_slice(&flags.to_be_bytes());
    for count in counts {
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    bytes
}

/// A record, as RFC 1035 section 4.1.3 lays it out: `owner` as it is on
/// the wire, its type, class and TTL, and `data` after its length.
fn record(owner: &[u8], kind: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = owner.to_vec();
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&class.to_be_bytes());
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// A response to one question for `example.com`, at 12, with `answers`
/// laid out as they are.
fn answering(answers: &[Vec<u8>]) -> Vec<u8> {
    let count = u16::try_from(answers.len()).expect("few");
    let mut bytes = header(0x8180, [1, count, 0, 0]);
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    for answer in answers {
        bytes.extend_from_slice(answer);
    }
    bytes
}

/// The rule `bytes` break, where they are no message.
fn fault(bytes: &[u8]) -> Option<Fault> {
    message::read(bytes).err().map(|error| error.fault)
}

/// A record of `data`, owned by `example.com`, of class IN, kept an hour.
fn answer(data: Data) -> Record {
    Record {
        name: name("example.com"),
        class: CLASS_IN,
        ttl: 3600,
        data,
    }
}

#[test]
fn every_record_type_read_says_what_its_data_says() {
    // The owner of each a pointer to the question's name at 12.
    let owner = b"\xC0\x0C";
    let bytes = answering(&[
        record(owner, TYPE_A, CLASS_IN, 3600, &[192, 0, 2, 7]),
        record(owner, TYPE_AAAA, CLASS_IN, 3600, &{
            let mut address = [0u8; 16];
            address[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            address[15] = 7;
            address
        }),
        record(owner, TYPE_NS, CLASS_IN, 3600, b"\x03ns1\xC0\x0C"),
        record(owner, TYPE_CNAME, CLASS_IN, 3600, b"\x03www\xC0\x0C"),
        record(owner, TYPE_PTR, CLASS_IN, 3600, b"\x04host\xC0\x0C"),
        record(owner, TYPE_SOA, CLASS_IN, 3600, &{
            let mut data = b"\x03ns1\xC0\x0C\x0Ahostmaster\xC0\x0C".to_vec();
            for number in [2026_u32, 3600, 600, 86_400, 60] {
                data.extend_from_slice(&number.to_be_bytes());
            }
            data
        }),
        record(owner, TYPE_TXT, CLASS_IN, 3600, b"\x07v=spf1 \x00\x03a=b"),
        record(
            owner,
            TYPE_SRV,
            CLASS_IN,
            3600,
            b"\x00\x0A\x00\x05\x1F\x90\x04host\xC0\x0C",
        ),
    ]);
    let read = message::read(&bytes).expect("a message");
    assert_eq!(read.id, 0x1234);
    assert!(read.flags.has(Flag::Response) && read.flags.has(Flag::RecursionAvailable));
    assert_eq!(
        read.questions,
        [Question {
            name: name("example.com"),
            kind: TYPE_A,
            class: CLASS_IN,
        }]
    );
    assert_eq!(
        read.answers,
        [
            answer(Data::Address4(Ipv4Addr::new(192, 0, 2, 7))),
            answer(Data::Address6(Ipv6Addr::new(
                0x2001, 0x0db8, 0, 0, 0, 0, 0, 7
            ))),
            answer(Data::NameServer(name("ns1.example.com"))),
            answer(Data::CanonicalName(name("www.example.com"))),
            answer(Data::Pointer(name("host.example.com"))),
            answer(Data::StartOfAuthority {
                primary: name("ns1.example.com"),
                mailbox: name("hostmaster.example.com"),
                serial: 2026,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 60,
            }),
            answer(Data::Text(vec![
                b"v=spf1 ".to_vec(),
                Vec::new(),
                b"a=b".to_vec()
            ])),
            answer(Data::Service {
                priority: 10,
                weight: 5,
                port: 8080,
                target: name("host.example.com"),
            }),
        ]
    );
    assert_eq!(
        read.answers.iter().map(Record::kind).collect::<Vec<_>>(),
        [
            TYPE_A, TYPE_AAAA, TYPE_NS, TYPE_CNAME, TYPE_PTR, TYPE_SOA, TYPE_TXT, TYPE_SRV
        ]
    );
}

#[test]
fn an_update_names_a_type_alone_by_class_any_or_none_and_no_data() {
    // RFC 2136 sections 2.4.1 and 2.5.2: an RRset that must exist, and one
    // deleted, each of a type with no data; section 2.5.4 deletes one
    // record by its data under class NONE.
    let mut bytes = header(0x2800, [1, 1, 2, 0]);
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(&record(b"\x01a\xC0\x0C", TYPE_A, CLASS_ANY, 0, &[]));
    bytes.extend_from_slice(&record(b"\x01a\xC0\x0C", TYPE_TXT, CLASS_ANY, 0, &[]));
    bytes.extend_from_slice(&record(
        b"\x01a\xC0\x0C",
        TYPE_A,
        CLASS_NONE,
        0,
        &[1, 2, 3, 4],
    ));
    let read = message::read(&bytes).expect("an update");
    assert_eq!(read.flags.opcode(), message::OPCODE_UPDATE);
    let owned = |class, data| Record {
        name: name("a.example.com"),
        class,
        ttl: 0,
        data,
    };
    let alone = |kind| Data::Other {
        kind,
        data: Vec::new(),
    };
    assert_eq!(read.answers, [owned(CLASS_ANY, alone(TYPE_A))]);
    assert_eq!(
        read.authorities,
        [
            owned(CLASS_ANY, alone(TYPE_TXT)),
            owned(CLASS_NONE, Data::Address4(Ipv4Addr::new(1, 2, 3, 4)))
        ]
    );
    // Of class IN, no data is no address.
    let empty = answering(&[record(b"\xC0\x0C", TYPE_A, CLASS_IN, 0, &[])]);
    assert_eq!(fault(&empty), Some(Fault::DataLength));
}

#[test]
fn the_compressed_names_of_rfc_1035_s_other_types_are_kept_whole() {
    // RFC 3597 section 4: names in the data of RFC 1035's types may be
    // compressed, and are written out whole so that no pointer is kept.
    let bytes = answering(&[
        record(b"\xC0\x0C", 7, CLASS_IN, 60, b"\x02mb\xC0\x0C"),
        record(b"\xC0\x0C", 14, CLASS_IN, 60, b"\x01r\xC0\x0C\x01e\xC0\x0C"),
        record(
            b"\xC0\x0C",
            TYPE_MX,
            CLASS_IN,
            60,
            b"\x00\x0A\x02mx\xC0\x0C",
        ),
        record(b"\xC0\x0C", 99, CLASS_IN, 60, b"\xC0\x0C"),
    ]);
    let read = message::read(&bytes).expect("a message");
    let whole = |text: &str| name(text).wire().to_vec();
    let kept: Vec<(u16, Vec<u8>)> = read
        .answers
        .iter()
        .map(|record| match &record.data {
            Data::Other { kind, data } => (*kind, data.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        kept,
        [
            (7, whole("mb.example.com")),
            (
                14,
                [whole("r.example.com"), whole("e.example.com")].concat()
            ),
            (TYPE_MX, [&[0, 10][..], &whole("mx.example.com")].concat()),
            (99, b"\xC0\x0C".to_vec()),
        ],
        "a type not of RFC 1035's kept as its bytes, whatever they look like"
    );
}

#[test]
fn an_nsec_s_next_name_compressed_by_multicast_dns_is_kept_whole() {
    // Technique: partition of an NSEC's next name (compressed against the
    // owner, as multicast DNS writes it; written whole, as unicast DNSSEC
    // does) and a round trip. Oracle: RFC 6762 section 18.14 -- multicast
    // DNS compresses the next name, the record's own -- and RFC 3597
    // section 4: what is written again holds no pointer, and the type
    // bitmap after the name is kept as it came.
    let bitmap = b"\x00\x04\x40\x00\x00\x08";
    let compressed = answering(&[record(
        b"\xC0\x0C",
        TYPE_NSEC,
        CLASS_IN,
        120,
        &[&b"\xC0\x0C"[..], bitmap].concat(),
    )]);
    let whole = answering(&[record(
        b"\xC0\x0C",
        TYPE_NSEC,
        CLASS_IN,
        120,
        &[name("example.com").wire(), bitmap].concat(),
    )]);
    let expected = [name("example.com").wire(), bitmap].concat();
    for bytes in [compressed, whole] {
        let read = message::read(&bytes).expect("a message");
        assert_eq!(
            read.answers[0].data,
            Data::Other {
                kind: TYPE_NSEC,
                data: expected.clone(),
            }
        );
        let again = message::read(&read.bytes().expect("written")).expect("read again");
        assert_eq!(again, read);
    }
}

#[test]
fn a_record_whose_data_does_not_fit_its_type_is_refused() {
    let owner = b"\xC0\x0C";
    for (kind, data, expected) in [
        (TYPE_A, &b"\x01\x02\x03"[..], Fault::DataLength),
        (TYPE_AAAA, &[0; 4][..], Fault::DataLength),
        (TYPE_PTR, b"\x01a\x00\x00", Fault::DataNotFilled),
        // A name that runs past the last byte runs on past its data.
        (TYPE_NS, b"\x01a", Fault::DataNotFilled),
        (TYPE_SRV, b"\x00\x00\x00", Fault::DataNotFilled),
        (
            TYPE_SRV,
            b"\x00\x00\x00\x00\x00\x50\x01a\x00\x07",
            Fault::DataNotFilled,
        ),
        (TYPE_SOA, b"\x00\x00\x00\x00\x00\x01", Fault::DataNotFilled),
        (TYPE_TXT, b"\x03ab", Fault::TextPastData),
        (TYPE_MX, b"\x00", Fault::DataNotFilled),
        (14, b"\x00", Fault::DataNotFilled),
        // A name of the data that breaks a rule of its own says that rule.
        (TYPE_PTR, b"\x40", Fault::ReservedLabelType),
    ] {
        let bytes = answering(&[record(owner, kind, CLASS_IN, 60, data)]);
        assert_eq!(fault(&bytes), Some(expected), "{kind} {data:?}");
    }
    // A name that runs on past its record's data, into what follows.
    let mut running_on = answering(&[record(owner, TYPE_PTR, CLASS_IN, 60, b"\x01a")]);
    running_on.push(0);
    assert_eq!(fault(&running_on), Some(Fault::DataNotFilled));
}

#[test]
fn a_message_s_prefix_is_read_up_to_the_first_question_or_record_it_ends_within() {
    // Verifies: decision 0271; the traffic classification's reading of a
    // datagram its capture cut (STD-SEC-59).
    // Technique: boundary values -- the cut at every byte of a response to
    // one question with two answers: within the header, at the end of it,
    // within and at the end of the question and of each answer. Oracle:
    // RFC 1035 section 4.1's layout, the items' ends counted here.
    let mut bytes = header(0x8400, [1, 2, 0, 0]);
    bytes.extend_from_slice(b"\x07printer\x05local\x00\x00\x01\x00\x01");
    let question_ends = bytes.len();
    bytes.extend(record(b"\xC0\x0C", TYPE_A, CLASS_IN, 120, &[192, 0, 2, 7]));
    let first_ends = bytes.len();
    bytes.extend(record(b"\xC0\x0C", TYPE_A, CLASS_IN, 120, &[192, 0, 2, 8]));
    let whole = message::read(&bytes).expect("a message");
    let read = |at: usize| message::read_prefix(&bytes[..at]);
    assert_eq!(read(11), Err(Error::new(0, Fault::HeaderCutShort)));
    for at in 12..bytes.len() {
        let prefix = read(at).expect("a prefix");
        let (questions, answers) = match at {
            _ if at < question_ends => (0, 0),
            _ if at < first_ends => (1, 0),
            _ => (1, 1),
        };
        assert_eq!(prefix.counts, [1, 2, 0, 0], "{at}");
        assert_eq!(prefix.message.id, 0x1234);
        assert_eq!(prefix.message.flags, Flags::from_bits(0x8400));
        assert_eq!(
            prefix.message.questions,
            whole.questions[..questions],
            "{at}"
        );
        assert_eq!(prefix.message.answers, whole.answers[..answers], "{at}");
        assert!(!prefix.is_whole(), "{at}");
    }
    let prefix = read(bytes.len()).expect("the whole message");
    assert!(prefix.is_whole());
    assert_eq!(prefix.message, whole);
}

#[test]
fn a_prefix_cut_where_a_name_of_a_record_s_data_leads_after_its_pointer_is_read_so_far() {
    // Verifies: decision 0271.
    // Technique: error guessing, the self-review's case -- a PTR whose
    // data is a pointer back to a TTL's first byte, from which the labels
    // run on past the record into the next and end at the message's last
    // byte; the message cut one byte short. Oracle: RFC 1035 section
    // 4.1.4 (a pointer replaces the rest of a name) with RFC 9267 section
    // 2 (it points back): the data's own bytes, the pointer, lie within
    // it, so the bytes ending is the cut's, not the record's fault.
    let mut bytes = header(0, [0, 2, 0, 0]);
    // The first answer: the root, a PTR, a TTL whose first byte is a
    // label's length of 8, and its data a pointer to that byte, 17.
    bytes.extend([
        0x00, 0x00, 0x0c, 0x00, 0x01, 0x08, 0, 0, 0, 0x00, 0x02, 0xc0, 0x11,
    ]);
    // The second: owned by a label of one byte, of a type no reader
    // decodes, its five bytes of data the last a root's zero -- where the
    // labels from 17, of 8 and 15 bytes, end.
    bytes.extend([0x01, 0x0f, 0x00, 0xff, 0x00, 0x00, 0x01, 0, 0, 0, 0]);
    bytes.extend([0x00, 0x05, 1, 2, 3, 4, 0x00]);
    let whole = message::read(&bytes).expect("a message");
    assert_eq!(whole.answers.len(), 2);
    assert_eq!(
        whole.answers[0].data,
        Data::Pointer(
            Name::from_labels([
                [0, 0, 0, 0x00, 0x02, 0xc0, 0x11, 0x01].as_slice(),
                &bytes[27..42]
            ])
            .expect("a name")
        )
    );
    let prefix = message::read_prefix(&bytes[..bytes.len() - 1]).expect("a prefix");
    assert_eq!(prefix.counts, [0, 2, 0, 0]);
    assert!(prefix.message.answers.is_empty(), "{prefix:?}");
}

#[test]
fn a_message_s_prefix_breaks_no_rule_before_its_bytes_end() {
    // Verifies: decision 0271.
    // Technique: equivalence partitioning of what a prefix holds before it
    // ends -- a record whose data, whole within it, does not fit its type;
    // a transaction signature read before it ends, which another record
    // follows; bytes after the last record counted. Oracle: RFC 1035
    // section 3.4.1 (an A is four bytes), RFC 8945 section 5.1 (a
    // signature is the last record).
    let mut bytes = answering(&[record(b"\xC0\x0C", TYPE_A, CLASS_IN, 60, &[192, 0, 2])]);
    bytes[7] = 2;
    assert_eq!(
        message::read_prefix(&bytes).map_err(|error| error.fault),
        Err(Fault::DataLength),
        "a second answer would follow, and the first is held whole"
    );
    let key = b"\x03key\x00";
    let mut signed = header(0, [0, 0, 0, 2]);
    signed.extend(record(key, TYPE_TSIG, CLASS_ANY, 0, &signature_data(1)));
    let signature_ends = signed.len();
    signed.extend(record(b"\xC0\x0C", TYPE_A, CLASS_IN, 60, &[192, 0, 2, 1]));
    assert_eq!(
        message::read_prefix(&signed[..signature_ends + 3]),
        Err(Error::new(12, Fault::SignatureNotLast))
    );
    let mut longer = answering(&[]);
    longer.push(0);
    assert_eq!(
        message::read_prefix(&longer).map_err(|error| error.fault),
        Err(Fault::TrailingBytes)
    );
    assert_eq!(
        message::read_prefix(&vec![0; 65_536]),
        Err(Error::new(65_535, Fault::MessageTooLong))
    );
}

#[test]
fn a_message_cut_short_or_with_bytes_left_over_is_refused() {
    assert_eq!(
        message::read(&[0; 11]),
        Err(Error::new(0, Fault::HeaderCutShort))
    );
    // RFC 1035 section 4.2: no transport carries more than 65,535 bytes.
    assert_eq!(
        message::read(&vec![0; 65_535]),
        Err(Error::new(12, Fault::TrailingBytes)),
        "the longest a message may be is read on"
    );
    assert_eq!(
        message::read(&vec![0; 65_536]),
        Err(Error::new(65_535, Fault::MessageTooLong))
    );
    let mut question = header(0, [1, 0, 0, 0]);
    question.extend_from_slice(b"\x05local\x00\x00\x0c");
    assert_eq!(fault(&question), Some(Fault::FieldPastEnd));
    question.extend_from_slice(b"\x00\x01");
    assert!(message::read(&question).is_ok());
    question.push(0);
    assert_eq!(
        message::read(&question),
        Err(Error::new(23, Fault::TrailingBytes))
    );
    let mut cut = answering(&[record(b"\xC0\x0C", TYPE_A, CLASS_IN, 60, &[192, 0, 2, 1])]);
    cut.pop();
    assert_eq!(fault(&cut), Some(Fault::DataPastEnd));
    let mut fixed = header(0, [0, 1, 0, 0]);
    fixed.extend_from_slice(b"\x00\x00\x01\x00\x01\x00\x00");
    assert_eq!(fault(&fixed), Some(Fault::FieldPastEnd));
    // A count of records said that are not there.
    assert_eq!(fault(&header(0, [0, 0, 0, 1])), Some(Fault::NamePastEnd));
}

/// A signature's record data at 48 bits' time `signed`: HMAC-SHA256's
/// name, the time, a fudge of 300, a MAC of two bytes, the id, no error and
/// no other data.
fn signature_data(signed: u64) -> Vec<u8> {
    let mut data = b"\x0Bhmac-sha256\x00".to_vec();
    data.extend_from_slice(&signed.to_be_bytes()[2..]);
    data.extend_from_slice(&[1, 44, 0, 2, 0xAB, 0xCD, 0x12, 0x34, 0, 0, 0, 0]);
    data
}

#[test]
fn a_transaction_signature_is_read_where_it_is_last_and_of_class_any() {
    // RFC 8945 sections 4.2 and 5.1.
    let key = b"\x03key\x00";
    let mut signed = header(0, [0, 0, 0, 1]);
    signed.extend_from_slice(&record(
        key,
        TYPE_TSIG,
        CLASS_ANY,
        0,
        &signature_data(0x0102_0304_0506),
    ));
    let read = message::read(&signed).expect("a signed message");
    assert_eq!(
        read.additionals,
        [Record {
            name: name("key"),
            class: CLASS_ANY,
            ttl: 0,
            data: Data::TransactionSignature(Signature {
                algorithm: hmac_sha256(),
                signed: 0x0102_0304_0506,
                fudge: 300,
                mac: vec![0xAB, 0xCD],
                original_id: 0x1234,
                error: 0,
                other: Vec::new(),
            }),
        }]
    );
    let refused = |counts: [u16; 4], records: &[Vec<u8>]| {
        let mut bytes = header(0, counts);
        for record in records {
            bytes.extend_from_slice(record);
        }
        fault(&bytes)
    };
    let tsig = record(key, TYPE_TSIG, CLASS_ANY, 0, &signature_data(1));
    let after = record(key, TYPE_A, CLASS_IN, 0, &[1, 2, 3, 4]);
    assert_eq!(
        refused([0, 1, 0, 0], std::slice::from_ref(&tsig)),
        Some(Fault::SignatureNotLast),
        "in the answers"
    );
    assert_eq!(
        refused([0, 0, 0, 2], &[tsig.clone(), after]),
        Some(Fault::SignatureNotLast),
        "before another record"
    );
    assert_eq!(
        refused([0, 0, 0, 2], &[tsig.clone(), tsig]),
        Some(Fault::SignatureNotLast),
        "two"
    );
    for (class, ttl) in [(CLASS_IN, 0), (CLASS_ANY, 1)] {
        assert_eq!(
            refused(
                [0, 0, 0, 1],
                &[record(key, TYPE_TSIG, class, ttl, &signature_data(1))]
            ),
            Some(Fault::SignatureClass),
            "{class} {ttl}"
        );
    }
    let mut longer = signature_data(1);
    longer.push(0);
    assert_eq!(
        refused(
            [0, 0, 0, 1],
            &[record(key, TYPE_TSIG, CLASS_ANY, 0, &longer)]
        ),
        Some(Fault::DataNotFilled)
    );
    assert_eq!(
        refused([0, 0, 0, 1], &[record(key, TYPE_TSIG, CLASS_ANY, 0, &[])]),
        Some(Fault::DataNotFilled),
        "no signature names a type alone: its algorithm's name runs past its data"
    );
    // RFC 8945 section 4.2 with RFC 3597 section 4: the algorithm's name is
    // never compressed -- here a pointer to the same name as the owner.
    let mut compressed = b"\xC0\x0C".to_vec();
    compressed.extend_from_slice(&signature_data(1)[13..]);
    let mut bytes = header(0, [0, 0, 0, 1]);
    bytes.extend_from_slice(&record(
        b"\x0Bhmac-sha256\x00",
        TYPE_TSIG,
        CLASS_ANY,
        0,
        &compressed,
    ));
    assert_eq!(
        message::read(&bytes),
        Err(Error::new(12 + 13 + 10, Fault::NameCompressed))
    );
}

#[test]
fn a_message_is_written_as_rfc_1035_lays_it_out() {
    let written = Message {
        id: 0x1234,
        flags: Flags::default().with(Flag::RecursionDesired, true),
        questions: vec![Question {
            name: name("Example.com"),
            kind: TYPE_TXT,
            class: CLASS_IN,
        }],
        answers: vec![answer(Data::Text(vec![b"a".to_vec()]))],
        authorities: Vec::new(),
        additionals: vec![Record {
            name: Name::root(),
            class: 1232,
            ttl: 0x8000,
            data: Data::Other {
                kind: message::TYPE_OPT,
                data: Vec::new(),
            },
        }],
    }
    .bytes()
    .expect("written");
    let mut expected = header(0x0100, [1, 1, 0, 1]);
    expected.extend_from_slice(b"\x07Example\x03com\x00\x00\x10\x00\x01");
    // The answer's owner equals the question's but for case: its first
    // label written as it is, its suffix `com` a pointer to the question's
    // at byte 20 (RFC 1035 section 4.1.4).
    expected.extend_from_slice(&record(
        b"\x07example\xC0\x14",
        TYPE_TXT,
        CLASS_IN,
        3600,
        b"\x01a",
    ));
    expected.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]);
    assert_eq!(written, expected);
}

#[test]
fn what_no_message_carries_is_refused_by_the_writer() {
    let with = |data: Data| Message {
        answers: vec![answer(data)],
        ..Message::default()
    };
    assert_eq!(
        with(Data::Text(vec![vec![b'x'; 256]])).bytes(),
        Err(Error::new(12 + 13 + 10, Fault::TextStringTooLong))
    );
    assert_eq!(
        with(Data::Text(vec![vec![b'x'; 255]; 300]))
            .bytes()
            .map_err(|error| error.fault),
        Err(Fault::DataTooLong)
    );
    let signature = Signature {
        algorithm: hmac_sha256(),
        signed: 1 << 48,
        fudge: 300,
        mac: Vec::new(),
        original_id: 0,
        error: 0,
        other: Vec::new(),
    };
    assert_eq!(
        with(Data::TransactionSignature(signature.clone()))
            .bytes()
            .map_err(|error| error.fault),
        Err(Fault::TimeBeyond48Bits)
    );
    assert_eq!(
        with(Data::TransactionSignature(Signature {
            signed: 0,
            mac: vec![0; 65_536],
            ..signature
        }))
        .bytes()
        .map_err(|error| error.fault),
        Err(Fault::DataTooLong)
    );
    let mut many = with(Data::Text(Vec::new()));
    many.answers = vec![many.answers[0].clone(); 65_536];
    assert_eq!(many.bytes(), Err(Error::new(6, Fault::SectionTooLong)));
}

#[test]
fn a_message_is_written_no_longer_than_65535_bytes() {
    // RFC 1035 section 4.2: the reader refuses a longer message, so the
    // writer writes none. Boundary values: 65,535 bytes and one more, of
    // a record of unknown type -- 12 of header, the root, 10 of fields.
    let of = |length: usize| Message {
        answers: vec![Record {
            name: Name::root(),
            class: CLASS_IN,
            ttl: 0,
            data: Data::Other {
                kind: 300,
                data: vec![0; length],
            },
        }],
        ..Message::default()
    };
    let longest = of(65_535 - 12 - 1 - 10)
        .bytes()
        .expect("the longest message");
    assert_eq!(longest.len(), 65_535);
    assert!(message::read(&longest).is_ok());
    assert_eq!(
        of(65_535 - 12 - 1 - 10 + 1).bytes(),
        Err(Error::new(65_535, Fault::MessageTooLong))
    );
    // Compressed, a message is read whose names, written whole, would make
    // it longer: 256 questions for one name of 255 bytes, each after the
    // first a pointer to it -- 1,801 bytes read, 66,316 written whole. The
    // writer compresses them as they came, byte for byte.
    let mut longest_name = b"\x01a".repeat(127);
    longest_name.push(0);
    let mut compressed = header(0, [256, 0, 0, 0]);
    compressed.extend_from_slice(&longest_name);
    compressed.extend_from_slice(&[0, 1, 0, 1]);
    for _ in 1..256 {
        compressed.extend_from_slice(b"\xC0\x0C\x00\x01\x00\x01");
    }
    assert_eq!(compressed.len(), 1_801);
    let read = message::read(&compressed).expect("a message");
    assert_eq!(read.questions.len(), 256);
    assert_eq!(read.bytes(), Ok(compressed), "written as it was read");
}

#[test]
fn each_flag_is_its_own_bit_of_the_header() {
    // RFC 1035 section 4.1.1, RFC 4035 section 3.2: QR, AA, TC, RD, RA, AD
    // and CD; the opcode four bits after QR, the response code the last.
    for (flag, bit) in [
        (Flag::Response, 0x8000),
        (Flag::Authoritative, 0x0400),
        (Flag::Truncated, 0x0200),
        (Flag::RecursionDesired, 0x0100),
        (Flag::RecursionAvailable, 0x0080),
        (Flag::AuthenticData, 0x0020),
        (Flag::CheckingDisabled, 0x0010),
    ] {
        let set = Flags::default().with(flag, true);
        assert_eq!(set.bits(), bit, "{flag:?}");
        assert!(set.has(flag));
        assert!(!Flags::from_bits(!bit).has(flag));
        assert_eq!(set.with(flag, false), Flags::default());
    }
    let flags = Flags::from_bits(0x2843);
    assert_eq!((flags.opcode(), flags.rcode()), (5, 3));
    assert_eq!(
        flags.with_opcode(0xF0).bits(),
        0x0043,
        "the low four bits alone"
    );
    assert_eq!(flags.with_rcode(0xF9).bits(), 0x2849);
}

#[test]
fn a_class_s_top_bit_is_multicast_dns_s_flag_alone() {
    // RFC 6762 sections 5.4 and 10.2.
    let question = Question {
        name: name("local"),
        kind: TYPE_PTR,
        class: CLASS_IN | MULTICAST_BIT,
    };
    assert!(question.unicast_response());
    assert_eq!(question.multicast_class(), CLASS_IN);
    let record = Record {
        class: CLASS_IN,
        ..answer(Data::Text(Vec::new()))
    };
    assert!(!record.cache_flush());
    assert_eq!(record.multicast_class(), CLASS_IN);
    let flushed = Record {
        class: CLASS_IN | MULTICAST_BIT,
        ..record
    };
    assert!(flushed.cache_flush());
    assert_eq!(flushed.multicast_class(), CLASS_IN);
}

/// A message's header is read of any bytes that begin with one: eleven
/// bytes refused, and a response cut within its answer -- which the
/// reader refuses -- read for its id, its flags and the counts it says.
/// Technique: boundary values -- eleven bytes and twelve -- and a cut
/// within a record. Oracle: RFC 1035 section 4.1.1's twelve octets, laid
/// out here byte by byte.
#[test]
fn a_header_is_read_of_its_twelve_bytes_whatever_follows_them() {
    assert_eq!(
        message::header(&[0; 11]),
        Err(Error::new(0, Fault::HeaderCutShort))
    );
    let mut cut = answering(&[record(b"\xC0\x0C", TYPE_A, CLASS_IN, 60, &[192, 0, 2, 1])]);
    cut.truncate(cut.len() - 2);
    assert_eq!(fault(&cut), Some(Fault::DataPastEnd));
    let said = message::Header {
        id: 0x1234,
        flags: Flags::from_bits(0x8180),
        counts: [1, 1, 0, 0],
    };
    assert_eq!(message::header(&cut), Ok(said));
    assert_eq!(message::header(&cut[..12]), Ok(said), "twelve bytes alone");
}

/// A reply copies of its query the id, the questions, the operation, RD
/// and CD, sets QR, and leaves AA, TC, RA, AD, the reserved bit, the
/// response code and every record to its caller. Technique: equivalence
/// classes -- a query with every bit of its flags set and records in every
/// section, and one with none. Oracle: RFC 1035 section 4.1.1 (the id, the
/// opcode and RD copied into the response) and RFC 4035 section 3.2.2
/// ("MUST copy the setting of the CD bit from a query to the corresponding
/// response").
#[test]
fn a_reply_copies_its_query_s_id_questions_operation_rd_and_cd_alone() {
    let query = Message {
        id: 0xBEEF,
        // Every bit but QR, the operation an update's.
        flags: Flags::from_bits(0x7FFF).with_opcode(message::OPCODE_UPDATE),
        questions: vec![Question {
            name: name("example.com"),
            kind: TYPE_SOA,
            class: CLASS_IN,
        }],
        answers: vec![answer(Data::Address4(Ipv4Addr::new(192, 0, 2, 1)))],
        authorities: vec![answer(Data::NameServer(name("ns.example.com")))],
        additionals: vec![answer(Data::Text(vec![b"k=v".to_vec()]))],
    };
    let reply = Message::reply_to(&query);
    assert_eq!(reply.id, 0xBEEF);
    assert_eq!(reply.questions, query.questions);
    // QR, the operation 5, RD and CD: no other bit.
    assert_eq!(reply.flags.bits(), 0x8000 | 0x2800 | 0x0100 | 0x0010);
    assert_eq!(reply.flags.opcode(), message::OPCODE_UPDATE);
    assert_eq!(reply.flags.rcode(), message::RCODE_NOERROR);
    for clear in [
        Flag::Authoritative,
        Flag::Truncated,
        Flag::RecursionAvailable,
        Flag::AuthenticData,
    ] {
        assert!(!reply.flags.has(clear), "{clear:?}");
    }
    assert!(reply.answers.is_empty() && reply.authorities.is_empty());
    assert_eq!(reply.additionals, Vec::<atomos_dns::message::Record>::new());
    let plain = Message {
        id: 7,
        ..Message::default()
    };
    assert_eq!(
        Message::reply_to(&plain),
        Message {
            id: 7,
            flags: Flags::default().with(Flag::Response, true),
            ..Message::default()
        },
        "neither RD nor CD where the query asks neither"
    );
}

/// The ports DNS is asked on and the longest message it carries.
/// Technique: the constants against their sources. Oracle: RFC 1035
/// section 4.2 (port 53 over UDP and TCP; a TCP message's two octets of
/// length), RFC 7858 section 3.1 (DNS over TLS on port 853).
#[test]
fn dns_is_asked_on_port_53_and_over_tls_on_853_and_no_message_exceeds_65535_bytes() {
    assert_eq!(atomos_dns::PORT, 53);
    assert_eq!(atomos_dns::TLS_PORT, 853);
    assert_eq!(message::LONGEST, usize::from(u16::MAX));
}
